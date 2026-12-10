"""Server-side Task target and Session binding validation."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from typing import Any

from ..core.device_manager import DeviceManager
from ..core.session_manager import SessionManager
from ..errors import RuntimeEngineError, conflict
from ..models import FridaSessionState, RuntimeSession, SessionState
from ..intents.models import IntentObservationTaskParameters
from ..intents.script_generator import IntentScriptGenerator
from ..scripts.models import FridaScriptContract, FridaScriptInput, compute_script_hash
from .models import RuntimeTask, TaskTarget, TaskType
from .registry import TaskTypeRegistry, get_task_registry


@dataclass
class ValidatedTask:
    task: RuntimeTask
    parameters: Any
    session: RuntimeSession
    script_contract: FridaScriptContract | None = None


class TaskValidator:
    def __init__(
        self,
        sessions: SessionManager,
        devices: DeviceManager,
        registry: TaskTypeRegistry | None = None,
        *,
        surface_tasks: dict[str, RuntimeTask] | None = None,
        surface_results: dict[str, Any] | None = None,
    ) -> None:
        self.sessions = sessions
        self.devices = devices
        self.registry = registry or get_task_registry()
        self.surface_tasks = surface_tasks if surface_tasks is not None else {}
        self.surface_results = surface_results if surface_results is not None else {}

    @staticmethod
    def _mismatch(code: str, message: str, **context: Any) -> RuntimeEngineError:
        return conflict(code, message, context)

    def _validate_target(self, session: RuntimeSession, target: TaskTarget) -> None:
        comparisons = (
            (target.device_serial != session.device_serial, "TARGET_DEVICE_MISMATCH", "Task device_serial differs from the Session binding"),
            (target.package_name != session.package_name, "TARGET_PACKAGE_MISMATCH", "Task package_name differs from the Session binding"),
            (target.process_name != session.process_name, "TARGET_PROCESS_MISMATCH", "Task process_name differs from the Session binding"),
            (target.pid != session.pid, "TARGET_PID_MISMATCH", "Task PID differs from the Session binding"),
        )
        for failed, code, message in comparisons:
            if failed:
                raise self._mismatch(
                    code,
                    message,
                    session_id=session.session_id,
                    expected={
                        "device_serial": session.device_serial,
                        "package_name": session.package_name,
                        "process_name": session.process_name,
                        "pid": session.pid,
                    },
                    actual=target.model_dump(),
                )
        if target.process_identity and target.process_identity != session.process_identity:
            raise self._mismatch(
                "PROCESS_IDENTITY_MISMATCH",
                "Task process_identity differs from the Session start-time identity",
                session_id=session.session_id,
                expected_process_identity=session.process_identity,
                actual_process_identity=target.process_identity,
            )

    @staticmethod
    def _validate_metadata_size(task: RuntimeTask) -> None:
        try:
            size = len(json.dumps(task.metadata, separators=(",", ":")).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            raise RuntimeEngineError(
                "INVALID_TASK_METADATA",
                "Task metadata must be JSON serializable",
                context={"task_id": task.task_id},
                http_status=422,
            ) from exc
        if size > 16_384:
            raise RuntimeEngineError(
                "INVALID_TASK_METADATA",
                "Task metadata exceeds 16 KiB",
                context={"task_id": task.task_id, "size": size},
                http_status=422,
            )

    def build_script_contract(
        self, task: RuntimeTask, parameters: FridaScriptInput
    ) -> FridaScriptContract:
        return FridaScriptContract(
            script_id=parameters.script_id or f"SCR_{uuid.uuid4().hex}",
            script_version=parameters.script_version,
            source=parameters.source,
            purpose=parameters.purpose,
            capabilities=parameters.capabilities,
            expected_observations=parameters.expected_observations,
            metadata=parameters.metadata,
            task_id=task.task_id,
            session_id=task.session_id,
            target=task.target,
            script_hash=compute_script_hash(parameters.source),
            timeout=task.timeout,
            created_at=task.created_at,
        )

    def build_observation_contract(
        self,
        task: RuntimeTask,
        parameters: IntentObservationTaskParameters,
    ) -> FridaScriptContract:
        generated = IntentScriptGenerator().build(
            parameters,
            task_id=task.task_id,
            session_id=task.session_id,
            package_name=task.target.package_name,
        )
        # ContractModel strips surrounding whitespace during validation. Hash
        # the same normalized source that is stored in the Contract.
        source = generated.source.strip()
        return FridaScriptContract(
            script_id=f"SCR_{uuid.uuid4().hex}",
            script_version=1,
            source=source,
            purpose=generated.purpose,
            capabilities=generated.capabilities,
            expected_observations=generated.expected_observations,
            metadata={"intent_runtime_observation": True, "surface_task_id": parameters.surface_task_id},
            task_id=task.task_id,
            session_id=task.session_id,
            target=task.target,
            script_hash=compute_script_hash(source),
            timeout=task.timeout,
            created_at=task.created_at,
        )

    def _validate_surface_reference(self, task: RuntimeTask, parameters: IntentObservationTaskParameters) -> None:
        surface_id = parameters.surface_task_id
        if surface_id is None:
            return
        surface_task = self.surface_tasks.get(surface_id)
        surface_result = self.surface_results.get(surface_id)
        if surface_task is None or surface_result is None:
            raise self._mismatch("INTENT_SURFACE_NOT_FOUND", "The referenced Phase 3B-1 discovery Task is unavailable", surface_task_id=surface_id)
        if surface_task.task_type != TaskType.INTENT_SURFACE_DISCOVERY or surface_result.status.value != "SUCCEEDED":
            raise self._mismatch("INTENT_SURFACE_TASK_MISMATCH", "The referenced Task is not a successful Intent Surface Discovery", surface_task_id=surface_id)
        if surface_task.session_id != task.session_id or surface_task.target != task.target:
            raise self._mismatch(
                "INTENT_SURFACE_TARGET_MISMATCH",
                "The discovery Task and observation Task must have the same Session and process identity",
                surface_task_id=surface_id,
            )

    def validate(self, task: RuntimeTask) -> ValidatedTask:
        self._validate_metadata_size(task)
        parameters = self.registry.validate_parameters(task.task_type, task.parameters)
        refresh = task.task_type != TaskType.FRIDA_SCRIPT_STOP
        session = self.sessions.get_session(task.session_id, refresh=refresh)
        self._validate_target(session, task.target)
        registration = self.registry.get(task.task_type)
        if registration.requires_attached:
            if session.status != SessionState.ATTACHED or not session.frida_attachment_id:
                raise conflict(
                    "SESSION_NOT_ATTACHED",
                    "This Task requires an ATTACHED Session with a live Frida attachment",
                    {"session_id": session.session_id, "status": session.status.value},
                )
            attachment = self.devices.get_frida_session_status(session.frida_attachment_id)
            if (
                attachment.status != FridaSessionState.ATTACHED
                or attachment.device_serial != session.device_serial
                or attachment.pid != session.pid
            ):
                raise conflict(
                    "FRIDA_ATTACHMENT_MISMATCH",
                    "The current Frida attachment does not belong to the validated Session target",
                    {
                        "session_id": session.session_id,
                        "frida_attachment_id": session.frida_attachment_id,
                    },
                )
            if not session.process_identity or not task.target.process_identity:
                raise conflict(
                    "PROCESS_IDENTITY_UNAVAILABLE",
                    "Dynamic Scripts require a start-time process_identity on both Session and Task target",
                    {"session_id": session.session_id},
                )
        script_contract = None
        if task.task_type == TaskType.FRIDA_SCRIPT_EXECUTE:
            assert isinstance(parameters, FridaScriptInput)
            script_contract = self.build_script_contract(task, parameters)
        elif task.task_type == TaskType.INTENT_RUNTIME_OBSERVATION:
            assert isinstance(parameters, IntentObservationTaskParameters)
            self._validate_surface_reference(task, parameters)
            script_contract = self.build_observation_contract(task, parameters)
        return ValidatedTask(
            task=task,
            parameters=parameters,
            session=session,
            script_contract=script_contract,
        )

"""Built-in non-Script Runtime Task handlers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..core.device_manager import DeviceManager
from ..core.runtime_inspector import RuntimeInspector
from ..core.session_manager import SessionManager
from ..errors import RuntimeEngineError, conflict
from ..intents.discovery import parse_package_dump
from ..intents.models import IntentSurfaceDiscoveryParameters
from ..scripts.executor import ScriptExecutor
from .models import TaskObservation, TaskType
from .validator import ValidatedTask


@dataclass
class HandlerOutcome:
    result: dict[str, Any] = field(default_factory=dict)
    observations: list[TaskObservation] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)


class TaskHandlers:
    def __init__(
        self,
        sessions: SessionManager,
        devices: DeviceManager,
        inspector: RuntimeInspector,
        scripts: ScriptExecutor,
    ) -> None:
        self.sessions = sessions
        self.devices = devices
        self.inspector = inspector
        self.scripts = scripts

    @staticmethod
    def _observation(validated: ValidatedTask, kind: str, data: dict[str, Any], confidence: str) -> TaskObservation:
        return TaskObservation(
            observation_type=kind,
            source=f"task://{validated.task.task_id}",
            target=validated.task.target,
            data=data,
            confidence=confidence,
            evidence_ref=f"task://{validated.task.task_id}/result",
        )

    def execute(self, validated: ValidatedTask) -> HandlerOutcome:
        task_type = validated.task.task_type
        if task_type == TaskType.DEVICE_INFO:
            return self.device_info(validated)
        if task_type == TaskType.APP_PROCESS_LIST:
            return self.process_list(validated)
        if task_type == TaskType.APP_PROCESS_INFO:
            return self.process_info(validated)
        if task_type == TaskType.RUNTIME_OBSERVATION:
            return self.runtime_observation(validated)
        if task_type == TaskType.APP_RUNTIME_ATTACH:
            return self.attach(validated)
        if task_type == TaskType.APP_RUNTIME_DETACH:
            return self.detach(validated)
        if task_type == TaskType.INTENT_SURFACE_DISCOVERY:
            return self.intent_surface_discovery(validated)
        if task_type == TaskType.FRIDA_SCRIPT_STOP:
            return self.stop_script(validated)
        raise RuntimeEngineError(
            "TASK_HANDLER_NOT_FOUND",
            f"No ordinary Task handler is registered for {task_type.value}",
            context={"task_id": validated.task.task_id, "task_type": task_type.value},
            http_status=501,
        )

    def device_info(self, validated: ValidatedTask) -> HandlerOutcome:
        serial = validated.session.device_serial
        device = self.devices.get_device_info(serial)
        uid = self.devices.get_adb_user_id(serial)
        data = {
            "android_version": device.android_version,
            "sdk": device.sdk,
            "model": device.model,
            "abi": device.abi,
            "root_status": "root" if uid == 0 else "not_root",
            "root_status_basis": "adb_id_u",
            "adb_connection_status": device.state,
            "frida_server_state": device.frida_server_state.value,
            "collection_errors": [error.model_dump(mode="json") for error in device.collection_errors],
        }
        return HandlerOutcome(
            result=data,
            observations=[self._observation(validated, "DEVICE_INFO", data, "VERIFIED_RUNTIME_METADATA")],
            evidence_refs=[f"task://{validated.task.task_id}/result"],
        )

    def process_list(self, validated: ValidatedTask) -> HandlerOutcome:
        serial = validated.session.device_serial
        running = self.inspector.list_running_apps(serial)
        detailed = self.devices.list_running_processes_with_uid(serial)
        uid_by_pid = {process.pid: process.uid for process in detailed}
        processes = [
            {
                "package_name": app.package_name,
                "process_name": app.process_name,
                "pid": app.pid,
                "uid": uid_by_pid.get(app.pid),
                "process_state": app.state,
            }
            for app in running.apps
        ]
        data = {
            "device_serial": serial,
            "processes": processes,
            "count": len(processes),
            "collection_errors": [error.model_dump(mode="json") for error in running.collection_errors],
        }
        return HandlerOutcome(
            result=data,
            observations=[self._observation(validated, "APP_PROCESS_LIST", data, "VERIFIED_RUNTIME_METADATA")],
            evidence_refs=[f"task://{validated.task.task_id}/result"],
        )

    def process_info(self, validated: ValidatedTask) -> HandlerOutcome:
        session = validated.session
        alive = True
        identity = None
        process_state = None
        uid = None
        collection_error = None
        try:
            target = self.inspector.resolve_target(
                session.device_serial, session.package_name, session.pid
            )
            identity = target.process_identity
            process_state = target.state
            details = self.devices.list_running_processes_with_uid(session.device_serial)
            uid = next((process.uid for process in details if process.pid == session.pid), None)
        except RuntimeEngineError as exc:
            alive = False
            collection_error = exc.to_dict()
        data = {
            "package_name": session.package_name,
            "process_name": session.process_name,
            "pid": session.pid,
            "uid": uid,
            "process_identity": identity,
            "session_process_identity": session.process_identity,
            "process_alive": alive,
            "process_state": process_state,
            "collection_error": collection_error,
        }
        return HandlerOutcome(
            result=data,
            observations=[self._observation(validated, "APP_PROCESS_INFO", data, "VERIFIED_RUNTIME_METADATA" if alive else "PROCESS_NOT_CONFIRMED")],
            evidence_refs=[f"task://{validated.task.task_id}/result"],
        )

    def runtime_observation(self, validated: ValidatedTask) -> HandlerOutcome:
        observation = self.sessions.get_observation(validated.session.session_id)
        data = observation.model_dump(mode="json")
        normalized = {
            "session_status": observation.session_status.value,
            "device": data["device"],
            "process": data["process"],
            "runtime": data["runtime"],
            "collection_errors": data["collection_errors"],
        }
        refs = [f"runtime://observation/{observation.observation_id}"]
        return HandlerOutcome(
            result=data,
            observations=[self._observation(validated, "RUNTIME_OBSERVATION", normalized, "VERIFIED_RUNTIME_METADATA")],
            evidence_refs=refs,
        )

    def attach(self, validated: ValidatedTask) -> HandlerOutcome:
        session = self.sessions.attach_session(validated.session.session_id)
        data = session.model_dump(mode="json")
        return HandlerOutcome(
            result=data,
            observations=[self._observation(validated, "SESSION_STATE", {"status": session.status.value, "frida_attachment_id": session.frida_attachment_id}, "VERIFIED_RUNTIME_METADATA")],
            evidence_refs=[f"session://{session.session_id}"],
        )

    def detach(self, validated: ValidatedTask) -> HandlerOutcome:
        session = self.sessions.detach_session(validated.session.session_id)
        data = session.model_dump(mode="json")
        return HandlerOutcome(
            result=data,
            observations=[self._observation(validated, "SESSION_STATE", {"status": session.status.value, "frida_attachment_id": session.frida_attachment_id}, "VERIFIED_RUNTIME_METADATA")],
            evidence_refs=[f"session://{session.session_id}"],
        )

    def intent_surface_discovery(self, validated: ValidatedTask) -> HandlerOutcome:
        parameters = validated.parameters
        if not isinstance(parameters, IntentSurfaceDiscoveryParameters):
            raise conflict(
                "INTENT_DISCOVERY_PARAMETERS_INVALID",
                "Intent surface discovery parameters were not validated",
                {"task_id": validated.task.task_id},
            )
        dump = self.devices.dump_package(
            validated.session.device_serial,
            validated.task.target.package_name,
            all_components=True,
            detailed_filters=True,
        )
        discovery = parse_package_dump(
            validated.task.target.package_name,
            dump,
            parameters,
        )
        data = discovery.model_dump(mode="json")
        observation = self._observation(
            validated,
            "INTENT_SURFACE_DISCOVERY",
            {
                "type": "intent_surface_discovery",
                "task_id": validated.task.task_id,
                "result": data,
            },
            "VERIFIED_PACKAGE_MANAGER_DECLARATION",
        )
        return HandlerOutcome(
            result=data,
            observations=[observation],
            evidence_refs=[f"task://{validated.task.task_id}/result"],
        )

    def stop_script(self, validated: ValidatedTask) -> HandlerOutcome:
        execution_id = validated.parameters.execution_id
        execution = self.scripts.get_execution(execution_id)
        contract = execution.contract
        if contract.session_id != validated.session.session_id or contract.target != validated.task.target:
            raise conflict(
                "SCRIPT_EXECUTION_TARGET_MISMATCH",
                "Script Stop target does not match the execution's Session and process identity",
                {"execution_id": execution_id, "session_id": validated.session.session_id},
            )
        stopped = self.scripts.stop_execution(execution_id)
        return HandlerOutcome(
            result={
                "execution_id": execution_id,
                "status": stopped.status.value,
                "operation_may_still_be_running": stopped.operation_may_still_be_running,
            },
            observations=stopped.observations,
            evidence_refs=stopped.evidence_refs,
        )

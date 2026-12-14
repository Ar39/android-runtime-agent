"""Local Runtime Task Manager with per-Session serialization and durable results."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from ..core.device_manager import DeviceManager
from ..core.runtime_inspector import RuntimeInspector
from ..core.session_manager import SessionManager
from ..errors import ErrorDetail, RuntimeEngineError, conflict, not_found
from ..intents.analysis import analyze_intent_observations
from ..intents.models import IntentDiscoveryResult
from ..models import utc_now
from ..scripts.evidence import ScriptEvidenceCollector
from ..scripts.executor import ScriptExecutor
from ..scripts.models import (
    ScriptCheck,
    ScriptExecutionRecord,
    ScriptExecutionStatus,
    ScriptValidationResult,
)
from ..scripts.validator import ScriptValidator
from .handlers import HandlerOutcome, TaskHandlers
from .models import (
    ObservationBatch,
    RuntimeTask,
    TaskResult,
    TaskStatus,
    TaskType,
    TaskTypeDescriptor,
)
from .registry import TaskTypeRegistry, get_task_registry
from .validator import TaskValidator

_ACTIVE = {
    TaskStatus.PENDING,
    TaskStatus.VALIDATING,
    TaskStatus.RUNNING,
    TaskStatus.CANCEL_REQUESTED,
    TaskStatus.TIMED_OUT,
    TaskStatus.STOP_UNCONFIRMED,
}
_SCRIPT_TASK_TYPES = {
    TaskType.FRIDA_SCRIPT_EXECUTE,
    TaskType.INTENT_RUNTIME_OBSERVATION,
}


@dataclass
class _SessionEntry:
    lock: threading.Lock = field(default_factory=threading.Lock)
    references: int = 0


class TaskManager:
    def __init__(
        self,
        sessions: SessionManager,
        devices: DeviceManager,
        inspector: RuntimeInspector,
        scripts: ScriptExecutor,
        script_validator: ScriptValidator,
        evidence: ScriptEvidenceCollector,
        state_dir: str | Path,
        *,
        max_workers: int = 4,
        registry: TaskTypeRegistry | None = None,
        validator: TaskValidator | None = None,
    ) -> None:
        self.sessions = sessions
        self.devices = devices
        self.inspector = inspector
        self.scripts = scripts
        self.script_validator = script_validator
        self.evidence = evidence
        self.state_dir = Path(state_dir)
        self.registry = registry or get_task_registry()
        self._tasks: dict[str, RuntimeTask] = {}
        self._results: dict[str, TaskResult] = {}
        self.validator = validator or TaskValidator(
            sessions,
            devices,
            self.registry,
            surface_tasks=self._tasks,
            surface_results=self._results,
        )
        self.handlers = TaskHandlers(sessions, devices, inspector, scripts)
        self._session_entries: dict[str, _SessionEntry] = {}
        self._cancel_events: dict[str, threading.Event] = {}
        self._done_events: dict[str, threading.Event] = {}
        self._intent_entries: dict[tuple[str, int], _SessionEntry] = {}
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix="android-runtime-task",
        )
        self._restore()

    def _restore(self) -> None:
        if not self.state_dir.exists():
            return
        for path in sorted(self.state_dir.glob("TASK_*.json")):
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
                task = RuntimeTask.model_validate(document["task"])
                result = TaskResult.model_validate(document["result"])
            except (OSError, ValueError, TypeError, KeyError) as exc:
                raise RuntimeEngineError(
                    "TASK_STATE_INVALID",
                    "A persisted Runtime Task document could not be restored",
                    context={"path": str(path), "reason": str(exc)},
                    http_status=500,
                ) from exc
            if result.status in _ACTIVE:
                restarted_error = ErrorDetail(
                    error_code="TASK_RUNTIME_RESTARTED",
                    error_message="Runtime restarted while this Task was active; no stale execution is claimed as running successfully",
                    retryable=False,
                    context={"task_id": task.task_id},
                )
                result.errors.append(restarted_error)
                if result.script_execution_id:
                    result.status = TaskStatus.STOP_UNCONFIRMED
                    result.operation_may_still_be_running = True
                    result.completed_at = None
                else:
                    result.status = TaskStatus.FAILED
                    result.operation_may_still_be_running = False
                    result.completed_at = utc_now()
            self._tasks[task.task_id] = task
            self._results[task.task_id] = result
            self._cancel_events[task.task_id] = threading.Event()
            self._done_events[task.task_id] = threading.Event()
            if result.status not in _ACTIVE:
                self._done_events[task.task_id].set()
            with self._lock:
                self._save_locked(task.task_id)

    def _save_locked(self, task_id: str) -> None:
        task = self._tasks[task_id]
        result = self._results[task_id]
        self.state_dir.mkdir(parents=True, exist_ok=True)
        path = self.state_dir / f"{task_id}.json"
        descriptor: int | None = None
        temporary: str | None = None
        try:
            descriptor, temporary = tempfile.mkstemp(prefix=f".{task_id}.", dir=self.state_dir)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                descriptor = None
                json.dump(
                    {
                        "schema_version": "1.0",
                        "task": task.model_dump(mode="json"),
                        "result": result.model_dump(mode="json"),
                    },
                    handle,
                    indent=2,
                    sort_keys=True,
                )
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, path)
            temporary = None
        except (OSError, TypeError, ValueError) as exc:
            raise RuntimeEngineError(
                "TASK_PERSISTENCE_FAILED",
                "Unable to persist Runtime Task state",
                retryable=True,
                context={"task_id": task_id, "reason": str(exc)},
                http_status=500,
            ) from exc
        finally:
            if descriptor is not None:
                os.close(descriptor)
            if temporary is not None and os.path.exists(temporary):
                try:
                    os.unlink(temporary)
                except OSError:
                    pass

    @contextmanager
    def _session_operation(self, session_id: str) -> Iterator[None]:
        with self._lock:
            entry = self._session_entries.get(session_id)
            if entry is None:
                entry = _SessionEntry()
                self._session_entries[session_id] = entry
            entry.references += 1
        entry.lock.acquire()
        try:
            yield
        finally:
            entry.lock.release()
            with self._lock:
                entry.references -= 1
                if entry.references == 0 and self._session_entries.get(session_id) is entry:
                    self._session_entries.pop(session_id, None)

    @contextmanager
    def _intent_observation_operation(self, task: RuntimeTask) -> Iterator[None]:
        """Serialize observation and private delivery across Sessions targeting one PID."""
        with self._session_operation(task.session_id):
            key = (task.target.device_serial, task.target.pid)
            with self._lock:
                entry = self._intent_entries.get(key)
                if entry is None:
                    entry = _SessionEntry()
                    self._intent_entries[key] = entry
                entry.references += 1
            entry.lock.acquire()
            try:
                yield
            finally:
                entry.lock.release()
                with self._lock:
                    entry.references -= 1
                    if entry.references == 0 and self._intent_entries.get(key) is entry:
                        self._intent_entries.pop(key, None)

    def submit_task(self, task: RuntimeTask) -> TaskResult:
        with self._lock:
            if task.task_id in self._results:
                raise conflict(
                    "TASK_ALREADY_EXISTS",
                    "The Runtime task_id already exists",
                    {"task_id": task.task_id},
                )
            execution_id = None
            initial_result: dict = {}
            if task.task_type in _SCRIPT_TASK_TYPES:
                if task.task_type == TaskType.FRIDA_SCRIPT_EXECUTE and not task.parameters.get("script_id"):
                    task.parameters["script_id"] = f"SCR_{uuid.uuid4().hex}"
                execution_id = f"EXE_{uuid.uuid4().hex}"
                initial_result = {"execution_id": execution_id}
            result = TaskResult(
                task_id=task.task_id,
                task_type=task.task_type,
                status=TaskStatus.PENDING,
                result=initial_result,
                script_execution_id=execution_id,
                operation_may_still_be_running=True,
                evidence_refs=[f"task://{task.task_id}/result"],
            )
            self._tasks[task.task_id] = task
            self._results[task.task_id] = result
            self._cancel_events[task.task_id] = threading.Event()
            self._done_events[task.task_id] = threading.Event()
            self._save_locked(task.task_id)
            self._executor.submit(self._run_task, task.task_id)
            return result.model_copy(deep=True)

    def get_task_definition(self, task_id: str) -> RuntimeTask:
        """Return an immutable snapshot of a persisted RuntimeTask definition."""
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                raise not_found("TASK_NOT_FOUND", "The Runtime Task does not exist", {"task_id": task_id})
            return task.model_copy(deep=True)

    @staticmethod
    def _same_task_definition(left: RuntimeTask, right: RuntimeTask) -> bool:
        return (
            left.task_type == right.task_type
            and left.session_id == right.session_id
            and left.target == right.target
            and left.parameters == right.parameters
            and left.timeout == right.timeout
            and left.metadata == right.metadata
        )

    def submit_task_idempotent(self, task: RuntimeTask) -> tuple[TaskResult, bool]:
        """Atomically create one Task or reuse an identical persisted definition."""
        with self._lock:
            existing = self._tasks.get(task.task_id)
            if existing is not None:
                if not self._same_task_definition(existing, task):
                    raise conflict(
                        "TASK_ID_PAYLOAD_MISMATCH",
                        "The deterministic Runtime task_id is already bound to different content",
                        {"task_id": task.task_id},
                    )
                return self.get_task(task.task_id), False
            return self.submit_task(task), True

    def _set_running(self, task_id: str, status: TaskStatus) -> None:
        with self._lock:
            result = self._results[task_id]
            result.status = status
            result.started_at = result.started_at or utc_now()
            result.operation_may_still_be_running = True
            self._save_locked(task_id)

    @staticmethod
    def _error_from(exc: Exception, task_id: str) -> RuntimeEngineError:
        if isinstance(exc, RuntimeEngineError):
            return exc
        return RuntimeEngineError(
            "TASK_HANDLER_FAILED",
            f"{type(exc).__name__}: {exc}",
            context={"task_id": task_id},
            http_status=500,
        )

    def _ensure_script_failure_record(
        self, task: RuntimeTask, error: RuntimeEngineError
    ) -> ErrorDetail | None:
        if task.task_type not in _SCRIPT_TASK_TYPES:
            return None
        with self._lock:
            execution_id = self._results[task.task_id].script_execution_id
        if not execution_id:
            return None
        try:
            self.scripts.get_execution(execution_id)
            return None
        except RuntimeEngineError as exc:
            if exc.error_code != "SCRIPT_EXECUTION_NOT_FOUND":
                return exc.detail
        try:
            parameters = self.registry.validate_parameters(task.task_type, task.parameters)
            if task.task_type == TaskType.INTENT_RUNTIME_OBSERVATION:
                contract = self.validator.build_observation_contract(task, parameters)
            else:
                contract = self.validator.build_script_contract(task, parameters)
            self.scripts.record_validation_failure(contract, error, execution_id)
        except RuntimeEngineError as evidence_error:
            return evidence_error.detail
        return None

    def _run_task(self, task_id: str) -> None:
        with self._lock:
            task = self._tasks[task_id]
        operation = (
            nullcontext()
            if task.task_type == TaskType.FRIDA_SCRIPT_STOP
            else self._intent_observation_operation(task)
            if (task.task_type == TaskType.INTENT_RUNTIME_OBSERVATION
                or task.metadata.get("capability") == "INTENT_DELIVERY_PROBE")
            else self._session_operation(task.session_id)
        )
        with operation:
            with self._lock:
                result = self._results[task_id]
                if result.status == TaskStatus.CANCELLED:
                    self._done_events[task_id].set()
                    return
            timer = threading.Timer(task.timeout, self._timeout_task, args=(task_id,))
            timer.daemon = True
            try:
                self._set_running(task_id, TaskStatus.VALIDATING)
                timer.start()
                validated = self.validator.validate(task)
                with self._lock:
                    current = self._results[task_id]
                    if (
                        current.status in {TaskStatus.CANCELLED, TaskStatus.CANCEL_REQUESTED, TaskStatus.TIMED_OUT}
                        and task.task_type not in _SCRIPT_TASK_TYPES
                    ):
                        raise RuntimeEngineError(
                            "TASK_CANCELLED_BEFORE_EXECUTION",
                            "Task was cancelled or timed out before its handler started",
                            retryable=False,
                            context={"task_id": task_id},
                            http_status=409,
                        )
                    cancellation_status = None
                    if current.status == TaskStatus.TIMED_OUT:
                        cancellation_status = ScriptExecutionStatus.SCRIPT_TIMED_OUT
                    elif current.status == TaskStatus.CANCEL_REQUESTED:
                        cancellation_status = ScriptExecutionStatus.SCRIPT_STOPPED
                    current.status = TaskStatus.RUNNING
                    self._save_locked(task_id)
                if task.task_type in _SCRIPT_TASK_TYPES:
                    assert validated.script_contract is not None and result.script_execution_id
                    validation = self.script_validator.validate(validated.script_contract)
                    execution = self.scripts.execute(
                        validated.script_contract,
                        validation,
                        result.script_execution_id,
                        cancel_event=self._cancel_events[task_id],
                        cancellation_status=cancellation_status,
                        before_load=(lambda: self.validator.validate(task)) if task.metadata.get("active_validation_id") else None,
                    )
                    outcome = HandlerOutcome(
                        result={
                            "execution_id": execution.execution_id,
                            "script_id": execution.contract.script_id,
                            "script_version": execution.contract.script_version,
                            "script_hash": execution.contract.script_hash,
                            "execution_source_hash": execution.execution_source_hash,
                            "status": execution.status.value,
                            "message_count": execution.message_count,
                            "dropped_message_count": execution.dropped_message_count,
                            "output_bytes": execution.output_bytes,
                            "operation_may_still_be_running": execution.operation_may_still_be_running,
                        },
                        observations=execution.observations,
                        evidence_refs=execution.evidence_refs,
                    )
                    if task.task_type == TaskType.INTENT_RUNTIME_OBSERVATION:
                        surface_result = None
                        surface_id = validated.parameters.surface_task_id
                        if surface_id is not None:
                            surface_result = self._results.get(surface_id)
                        surface = (
                            IntentDiscoveryResult.model_validate(surface_result.result)
                            if surface_result is not None
                            else None
                        )
                        outcome.result.update(analyze_intent_observations(
                            execution.observations,
                            surface,
                            task_id=task.task_id,
                        ))
                        outcome.result["surface_task_id"] = surface_id
                    self._apply_script_outcome(task_id, execution.status, outcome)
                else:
                    outcome = self.handlers.execute(validated)
                    if (
                        task.task_type == TaskType.FRIDA_SCRIPT_STOP
                        and outcome.result.get("status") == ScriptExecutionStatus.SCRIPT_STOP_UNCONFIRMED.value
                    ):
                        final_status = TaskStatus.STOP_UNCONFIRMED
                    else:
                        final_status = TaskStatus.SUCCEEDED
                    self._apply_outcome(task_id, final_status, outcome)
            except Exception as exc:
                error = self._error_from(exc, task_id)
                evidence_error = self._ensure_script_failure_record(task, error)
                with self._lock:
                    current = self._results[task_id]
                    if current.status == TaskStatus.TIMED_OUT:
                        final_status = TaskStatus.TIMED_OUT
                    elif current.status == TaskStatus.CANCEL_REQUESTED:
                        final_status = TaskStatus.CANCELLED
                    elif current.status == TaskStatus.STOP_UNCONFIRMED:
                        final_status = TaskStatus.STOP_UNCONFIRMED
                    else:
                        final_status = TaskStatus.FAILED
                    current.status = final_status
                    if evidence_error:
                        current.errors.append(evidence_error)
                    current.errors.append(error.detail)
                    current.result["error"] = error.to_dict()
                    self._save_locked(task_id)
            finally:
                timer.cancel()
                with self._lock:
                    result = self._results[task_id]
                    result.operation_may_still_be_running = result.status == TaskStatus.STOP_UNCONFIRMED
                    if result.status != TaskStatus.STOP_UNCONFIRMED:
                        result.completed_at = utc_now()
                    if result.started_at and result.completed_at:
                        result.duration_ms = max(
                            0,
                            round((result.completed_at - result.started_at).total_seconds() * 1000),
                        )
                    self._save_locked(task_id)
                    self._done_events[task_id].set()
                    self._condition.notify_all()

    def _apply_outcome(self, task_id: str, status: TaskStatus, outcome: HandlerOutcome) -> None:
        with self._lock:
            result = self._results[task_id]
            if result.status == TaskStatus.TIMED_OUT and status != TaskStatus.STOP_UNCONFIRMED:
                status = TaskStatus.TIMED_OUT
            elif result.status == TaskStatus.CANCEL_REQUESTED and status != TaskStatus.STOP_UNCONFIRMED:
                status = TaskStatus.CANCELLED
            result.status = status
            result.result.update(outcome.result)
            result.observations = outcome.observations[:128]
            evidence_refs = [*result.evidence_refs, *outcome.evidence_refs]
            if result.task_type == TaskType.INTENT_RUNTIME_OBSERVATION or self._tasks[task_id].metadata.get("active_validation_id"):
                evidence_refs.extend(
                    item.evidence_ref for item in result.observations if item.evidence_ref
                )
            result.evidence_refs = list(dict.fromkeys(evidence_refs))
            self._save_locked(task_id)

    def _apply_script_outcome(
        self,
        task_id: str,
        execution_status: ScriptExecutionStatus,
        outcome: HandlerOutcome,
    ) -> None:
        if execution_status == ScriptExecutionStatus.SCRIPT_COMPLETED:
            status = TaskStatus.SUCCEEDED
        elif execution_status == ScriptExecutionStatus.SCRIPT_TIMED_OUT:
            status = TaskStatus.TIMED_OUT
        elif execution_status == ScriptExecutionStatus.SCRIPT_STOP_UNCONFIRMED:
            status = TaskStatus.STOP_UNCONFIRMED
        elif execution_status == ScriptExecutionStatus.SCRIPT_FAILED:
            status = TaskStatus.FAILED
        else:
            status = TaskStatus.CANCELLED
        self._apply_outcome(task_id, status, outcome)

    def _timeout_task(self, task_id: str) -> None:
        with self._lock:
            result = self._results.get(task_id)
            if result is None or result.status not in _ACTIVE:
                return
            result.status = TaskStatus.TIMED_OUT
            result.operation_may_still_be_running = True
            result.errors.append(ErrorDetail(
                error_code="TASK_TIMEOUT",
                error_message="Task deadline expired; underlying work may still be running and cleanup was requested",
                retryable=True,
                context={"task_id": task_id},
            ))
            self._cancel_events[task_id].set()
            execution_id = result.script_execution_id
            self._save_locked(task_id)
        if execution_id:
            try:
                self.scripts.timeout_execution(execution_id)
            except RuntimeEngineError:
                pass

    def cancel_task(self, task_id: str) -> TaskResult:
        with self._lock:
            result = self._get_result(task_id)
            if result.status == TaskStatus.CANCELLED:
                return result.model_copy(deep=True)
            if result.status == TaskStatus.PENDING:
                result.status = TaskStatus.CANCELLED
                result.operation_may_still_be_running = False
                result.completed_at = utc_now()
                self._cancel_events[task_id].set()
                self._done_events[task_id].set()
                self._save_locked(task_id)
                return result.model_copy(deep=True)
            if result.status not in _ACTIVE:
                raise conflict(
                    "TASK_INVALID_STATE",
                    "A completed Task cannot be cancelled",
                    {"task_id": task_id, "status": result.status.value},
                )
            timeout_cleanup = result.status == TaskStatus.TIMED_OUT or any(
                error.error_code == "TASK_TIMEOUT" for error in result.errors
            )
            if timeout_cleanup and result.status != TaskStatus.STOP_UNCONFIRMED:
                result.status = TaskStatus.TIMED_OUT
            elif not timeout_cleanup:
                result.status = TaskStatus.CANCEL_REQUESTED
            result.operation_may_still_be_running = True
            self._cancel_events[task_id].set()
            execution_id = result.script_execution_id
            self._save_locked(task_id)
        if execution_id:
            if timeout_cleanup:
                execution = self.scripts.timeout_execution(execution_id)
            else:
                execution = self.scripts.cancel_execution(execution_id)
            if execution and execution.status == ScriptExecutionStatus.SCRIPT_STOP_UNCONFIRMED:
                with self._lock:
                    result.status = TaskStatus.STOP_UNCONFIRMED
                    result.completed_at = None
                    result.operation_may_still_be_running = True
                    self._save_locked(task_id)
        return self.get_task(task_id)

    def _get_result(self, task_id: str) -> TaskResult:
        result = self._results.get(task_id)
        if result is None:
            raise not_found("TASK_NOT_FOUND", "The Runtime Task does not exist", {"task_id": task_id})
        return result

    def get_task(self, task_id: str) -> TaskResult:
        with self._lock:
            result = self._get_result(task_id)
            execution_id = result.script_execution_id
        if execution_id:
            try:
                execution = self.scripts.get_execution(execution_id)
            except RuntimeEngineError:
                execution = None
            if execution:
                with self._lock:
                    result = self._get_result(task_id)
                    result.observations = execution.observations[:128]
                    evidence_refs = [*result.evidence_refs, *execution.evidence_refs]
                    if result.task_type == TaskType.INTENT_RUNTIME_OBSERVATION or self._tasks[task_id].metadata.get("active_validation_id"):
                        evidence_refs.extend(
                            item.evidence_ref for item in result.observations if item.evidence_ref
                        )
                    result.evidence_refs = list(dict.fromkeys(evidence_refs))
                    result.result.update({
                        "execution_id": execution.execution_id,
                        "script_id": execution.contract.script_id,
                        "script_version": execution.contract.script_version,
                        "script_hash": execution.contract.script_hash,
                        "execution_source_hash": execution.execution_source_hash,
                        "message_count": execution.message_count,
                        "dropped_message_count": execution.dropped_message_count,
                        "output_bytes": execution.output_bytes,
                    })
                    result.result["script_status"] = execution.status.value
                    result.result["operation_may_still_be_running"] = execution.operation_may_still_be_running
                    if (
                        not execution.operation_may_still_be_running
                        and self._done_events[task_id].is_set()
                    ):
                        if result.status == TaskStatus.TIMED_OUT:
                            pass
                        elif execution.status == ScriptExecutionStatus.SCRIPT_TIMED_OUT:
                            result.status = TaskStatus.TIMED_OUT
                        elif execution.status == ScriptExecutionStatus.SCRIPT_COMPLETED:
                            result.status = TaskStatus.SUCCEEDED
                        elif execution.status == ScriptExecutionStatus.SCRIPT_FAILED:
                            result.status = TaskStatus.FAILED
                        else:
                            result.status = TaskStatus.CANCELLED
                        result.completed_at = execution.execution_completed_at
                        result.operation_may_still_be_running = False
                    self._save_locked(task_id)
                    return result.model_copy(deep=True)
        with self._lock:
            return self._get_result(task_id).model_copy(deep=True)

    def wait_task(self, task_id: str, timeout: float = 35) -> TaskResult | None:
        with self._lock:
            self._get_result(task_id)
            event = self._done_events[task_id]
        if not event.wait(timeout):
            return None
        return self.get_task(task_id)

    def get_observations(self, task_id: str) -> ObservationBatch:
        result = self.get_task(task_id)
        return ObservationBatch(
            task_id=task_id,
            observations=result.observations,
            count=len(result.observations),
        )

    def get_script_execution(self, execution_id: str):
        try:
            return self.scripts.get_execution(execution_id)
        except RuntimeEngineError as exc:
            if exc.error_code != "SCRIPT_EXECUTION_NOT_FOUND":
                raise
            with self._lock:
                match = next(
                    (
                        (task, result)
                        for task, result in self._results.items()
                        if result.script_execution_id == execution_id
                    ),
                    None,
                )
                if match is None:
                    raise
                task_id, result = match
                task = self._tasks[task_id]
                if result.status == TaskStatus.STOP_UNCONFIRMED:
                    parameters = self.registry.validate_parameters(task.task_type, task.parameters)
                    contract = self.validator.build_script_contract(task, parameters)
                    return self.scripts.recover_execution(contract, execution_id, result)
                if result.status not in {
                    TaskStatus.PENDING,
                    TaskStatus.VALIDATING,
                    TaskStatus.RUNNING,
                    TaskStatus.CANCEL_REQUESTED,
                    TaskStatus.TIMED_OUT,
                }:
                    raise
            parameters = self.registry.validate_parameters(task.task_type, task.parameters)
            contract = self.validator.build_script_contract(task, parameters)
            return ScriptExecutionRecord(
                execution_id=execution_id,
                contract=contract,
                validation_result=ScriptValidationResult(
                    accepted=False,
                    syntax_method="NOT_VALIDATED",
                    checks=[ScriptCheck(
                        name="EXECUTION_PENDING",
                        status="WARN",
                        message="Task was accepted but the Script worker has not created its execution record yet",
                    )],
                ),
                status=ScriptExecutionStatus.SCRIPT_CREATED,
                created_at=task.created_at,
                execution_started_at=result.started_at,
                operation_may_still_be_running=True,
                evidence_refs=[],
            )

    def stop_script_execution(self, execution_id: str):
        execution = self.scripts.stop_execution(execution_id)
        with self._lock:
            task_ids = [
                task_id for task_id, result in self._results.items()
                if result.script_execution_id == execution_id
            ]
        for task_id in task_ids:
            self.get_task(task_id)
        return execution

    def get_script_evidence(self, execution_id: str):
        # Recovery is query-only and also handles missing/corrupt Evidence.
        self.get_script_execution(execution_id)
        return self.scripts.get_evidence(execution_id)

    def list_task_types(self) -> list[TaskTypeDescriptor]:
        return self.registry.descriptors()

    def shutdown(self) -> None:
        with self._lock:
            for event in self._cancel_events.values():
                event.set()
        self._executor.shutdown(wait=True, cancel_futures=True)
        self.scripts.shutdown()
        with self._lock:
            for task_id, result in self._results.items():
                if result.status == TaskStatus.PENDING:
                    result.status = TaskStatus.CANCELLED
                    result.operation_may_still_be_running = False
                    result.completed_at = utc_now()
                    self._save_locked(task_id)

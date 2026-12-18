"""Governed Frida Script execution, monitoring, stop, and observation capture."""

from __future__ import annotations

import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable

from ..core.device_manager import DeviceManager
from ..core.session_manager import SessionManager
from ..errors import ErrorDetail, RuntimeEngineError, conflict, not_found, sanitize_text
from ..models import FridaSessionState, SessionState, utc_now
from ..tasks.models import TaskObservation, TaskResult
from .bridges import ScriptBridgeManager
from .evidence import ScriptEvidenceCollector
from .models import (
    ConsoleOutputRecord,
    FridaMessageRecord,
    FridaScriptContract,
    ScriptCheck,
    ScriptEvidence,
    ScriptExecutionRecord,
    ScriptExecutionStatus,
    ScriptValidationResult,
)
from .validator import ScriptValidator

_TERMINAL_STOPPED = {
    ScriptExecutionStatus.SCRIPT_STOPPED,
    ScriptExecutionStatus.SCRIPT_COMPLETED,
    ScriptExecutionStatus.SCRIPT_FAILED,
    ScriptExecutionStatus.SCRIPT_TIMED_OUT,
}


@dataclass
class _Runtime:
    completion: threading.Event = field(default_factory=threading.Event)
    monitor_stop: threading.Event = field(default_factory=threading.Event)
    stop_lock: threading.Lock = field(default_factory=threading.Lock)
    messages: list[FridaMessageRecord] = field(default_factory=list)
    console: list[ConsoleOutputRecord] = field(default_factory=list)
    final_status: ScriptExecutionStatus = ScriptExecutionStatus.SCRIPT_STOPPED
    sequence: int = 0
    window_started: float = 0.0
    window_count: int = 0
    output_limited: bool = False
    script_created: bool = False
    cancel_event: threading.Event | None = None
    recovered: bool = False
    evidence_available: bool = True
    renderer_producer: Any = None


class ScriptExecutor:
    def __init__(
        self,
        sessions: SessionManager,
        devices: DeviceManager,
        validator: ScriptValidator,
        evidence: ScriptEvidenceCollector,
        *,
        output_max_bytes: int = 1_048_576,
        output_rate_per_second: int = 100,
        session_poll_seconds: float = 0.5,
        bridge_manager: ScriptBridgeManager | None = None,
    ) -> None:
        self.sessions = sessions
        self.devices = devices
        self.validator = validator
        self.evidence = evidence
        self.output_max_bytes = output_max_bytes
        self.output_rate_per_second = output_rate_per_second
        self.session_poll_seconds = session_poll_seconds
        self.bridges = bridge_manager or ScriptBridgeManager()
        self._records: dict[str, ScriptExecutionRecord] = {}
        self._runtime: dict[str, _Runtime] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _error(code: str, message: str, execution_id: str, *, retryable: bool = False) -> RuntimeEngineError:
        return RuntimeEngineError(
            code,
            message,
            retryable=retryable,
            context={"execution_id": execution_id},
            http_status=504 if retryable else 409,
        )

    def _snapshot(self, execution_id: str) -> ScriptExecutionRecord:
        record = self._records.get(execution_id)
        if record is None:
            raise not_found(
                "SCRIPT_EXECUTION_NOT_FOUND",
                "The Script execution does not exist",
                {"execution_id": execution_id},
            )
        return record.model_copy(deep=True)

    def _persist(self, execution_id: str) -> None:
        record = self._records[execution_id]
        runtime = self._runtime[execution_id]
        self.evidence.persist(record, runtime.messages, runtime.console)

    def _validate_target(self, contract: FridaScriptContract) -> str:
        session = self.sessions.get_session(contract.session_id)
        target = contract.target
        mismatches = (
            target.device_serial != session.device_serial,
            target.package_name != session.package_name,
            target.process_name != session.process_name,
            target.pid != session.pid,
        )
        if any(mismatches) or target.process_identity != session.process_identity:
            raise conflict(
                "SCRIPT_TARGET_MISMATCH",
                "Script target no longer matches the Session start-time identity",
                {
                    "task_id": contract.task_id,
                    "session_id": session.session_id,
                    "expected_process_identity": session.process_identity,
                    "actual_process_identity": target.process_identity,
                },
            )
        if session.status != SessionState.ATTACHED or not session.frida_attachment_id:
            raise conflict(
                "SESSION_NOT_ATTACHED",
                "Script execution requires an ATTACHED Session",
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
                "The Frida attachment is not live for the exact Script target",
                {"session_id": session.session_id, "frida_attachment_id": session.frida_attachment_id},
            )
        return session.frida_attachment_id

    def recover_execution(
        self,
        contract: FridaScriptContract,
        execution_id: str,
        task_result: TaskResult,
    ) -> ScriptExecutionRecord:
        """Rebuild a query-only record without restoring any Frida handle."""
        with self._lock:
            existing = self._records.get(execution_id)
            if existing is not None:
                return existing.model_copy(deep=True)
        stored = None
        recovery_error: ErrorDetail | None = None
        try:
            stored = self.evidence.get_evidence(execution_id)
            validation = stored.validation_result
        except RuntimeEngineError as exc:
            recovery_error = ErrorDetail(
                error_code="SCRIPT_EVIDENCE_UNAVAILABLE",
                error_message="Persisted Script Evidence is missing or unreadable; the recovered Script remains stop-unconfirmed",
                retryable=False,
                context={
                    "execution_id": execution_id,
                    "evidence_error_code": exc.error_code,
                },
            )
            validation = ScriptValidationResult(
                accepted=False,
                syntax_method="NOT_VALIDATED",
                checks=[ScriptCheck(
                    name="SCRIPT_EVIDENCE_UNAVAILABLE",
                    status="WARN",
                    message=recovery_error.error_message,
                )],
            )
        message_count = 0
        dropped_count = 0
        output_bytes = 0
        if stored is not None:
            message_count = stored.message_count if stored.message_count is not None else len(stored.frida_messages)
            dropped_count = stored.dropped_message_count or 0
            output_bytes = stored.output_bytes or 0
        execution_source_hash = (
            stored.execution_source_hash
            if stored is not None
            else task_result.result.get("execution_source_hash")
        )
        execution_source_ref = stored.execution_source_ref if stored is not None else None
        if execution_source_ref is None and execution_source_hash:
            execution_source_ref = self.evidence.execution_source_ref(execution_id)
        evidence_refs = list(task_result.evidence_refs)
        if stored is not None:
            evidence_refs.append(self.evidence.evidence_ref(execution_id))
        record = ScriptExecutionRecord(
            execution_id=execution_id,
            contract=contract,
            validation_result=validation,
            status=ScriptExecutionStatus.SCRIPT_STOP_UNCONFIRMED,
            created_at=contract.created_at,
            execution_started_at=(
                stored.execution_started_at if stored is not None else task_result.started_at
            ),
            execution_completed_at=None,
            stop_requested_at=stored.stop_requested_at if stored is not None else None,
            operation_may_still_be_running=True,
            message_count=message_count,
            dropped_message_count=dropped_count,
            output_bytes=output_bytes,
            execution_source_hash=execution_source_hash,
            execution_source_ref=execution_source_ref,
            runtime_bridge=stored.runtime_bridge if stored is not None else None,
            observations=task_result.observations,
            evidence_refs=list(dict.fromkeys(evidence_refs)),
            error=stored.error if stored is not None else recovery_error,
        )
        runtime = _Runtime(
            window_started=time.monotonic(),
            recovered=True,
            evidence_available=stored is not None,
            script_created=False,
        )
        if stored is not None:
            runtime.messages = list(stored.frida_messages)
            runtime.console = list(stored.console_output)
        with self._lock:
            existing = self._records.get(execution_id)
            if existing is not None:
                return existing.model_copy(deep=True)
            self._records[execution_id] = record
            self._runtime[execution_id] = runtime
            if stored is not None:
                # Persist only the conservative local recovery state. No Frida
                # device/adapter method is invoked by recovery or its queries.
                self._persist(execution_id)
            return record.model_copy(deep=True)

    def record_validation_failure(
        self,
        contract: FridaScriptContract,
        error: RuntimeEngineError,
        execution_id: str,
    ) -> ScriptExecutionRecord:
        """Persist an auditable failure that happened before Frida compilation."""
        validation = ScriptValidationResult(
            accepted=False,
            syntax_method="NOT_VALIDATED",
            checks=[ScriptCheck(
                name="TARGET_VALIDATION",
                status="FAIL",
                message=error.detail.error_message,
            )],
        )
        record = ScriptExecutionRecord(
            execution_id=execution_id,
            contract=contract,
            validation_result=validation,
            status=ScriptExecutionStatus.SCRIPT_FAILED,
            operation_may_still_be_running=False,
            execution_completed_at=utc_now(),
            error=error.detail,
            evidence_refs=[self.evidence.evidence_ref(execution_id)],
        )
        runtime = _Runtime(window_started=time.monotonic())
        execution_source, execution_hash, bridge_info = self.bridges.compose(contract)
        record.execution_source_hash = execution_hash
        record.execution_source_ref = self.evidence.execution_source_ref(execution_id)
        record.runtime_bridge = bridge_info
        with self._lock:
            if execution_id in self._records:
                return self._records[execution_id].model_copy(deep=True)
            self._records[execution_id] = record
            self._runtime[execution_id] = runtime
            runtime.completion.set()
            runtime.monitor_stop.set()
        self.evidence.initialize(record, execution_source)
        return record.model_copy(deep=True)

    def execute(
        self,
        contract: FridaScriptContract,
        validation_result: ScriptValidationResult,
        execution_id: str,
        cancel_event: threading.Event | None = None,
        cancellation_status: ScriptExecutionStatus | None = None,
        before_load: Callable[[], None] | None = None,
    ) -> ScriptExecutionRecord:
        record = ScriptExecutionRecord(
            execution_id=execution_id,
            contract=contract,
            validation_result=validation_result,
            status=ScriptExecutionStatus.SCRIPT_VALIDATING,
            operation_may_still_be_running=True,
            evidence_refs=[self.evidence.evidence_ref(execution_id)],
        )
        runtime = _Runtime(window_started=time.monotonic(), cancel_event=cancel_event)
        if cancellation_status is not None:
            runtime.final_status = cancellation_status
        if cancellation_status == ScriptExecutionStatus.SCRIPT_TIMED_OUT:
            record.error = self._error(
                "SCRIPT_EXECUTION_TIMEOUT",
                "Script exceeded its Task execution deadline before it was loaded",
                execution_id,
                retryable=True,
            ).detail
        with self._lock:
            if execution_id in self._records:
                raise conflict(
                    "SCRIPT_EXECUTION_EXISTS",
                    "The Script execution_id already exists",
                    {"execution_id": execution_id},
                )
            self._records[execution_id] = record
            self._runtime[execution_id] = runtime
        try:
            execution_source, execution_hash, bridge_info = self.bridges.compose(contract)
            record.execution_source_hash = execution_hash
            record.execution_source_ref = self.evidence.execution_source_ref(execution_id)
            record.runtime_bridge = bridge_info
            if cancel_event and cancel_event.is_set():
                raise self._error("SCRIPT_CANCELLED", "Script was cancelled before compilation", execution_id)
            self.evidence.initialize(record, execution_source)
            if not validation_result.accepted:
                raise self._error(
                    "SCRIPT_VALIDATION_FAILED",
                    "Script syntax/policy validation rejected execution",
                    execution_id,
                )
            attachment_id = self._validate_target(contract)
            # Serialize compile/load with external stop requests. Once a stop
            # can run, the Script either exists and is manageable or was never
            # created; no stop/load race is hidden inside the adapter.
            with runtime.stop_lock:
                if cancel_event and cancel_event.is_set():
                    raise self._error("SCRIPT_CANCELLED", "Script was cancelled before compilation", execution_id)
                create_options = (
                    {"cleanup_callback": "cleanup"}
                    if contract.metadata.get("controlled_file_access_fixture") is True else {}
                )
                self.devices.create_script(
                    attachment_id,
                    execution_id,
                    execution_source,
                    lambda message, data=None: self._on_message(execution_id, message),
                    **create_options,
                )
                runtime.script_created = True
                if contract.metadata.get("controlled_file_access_fixture") is True:
                    from ..active.renderer import RendererEvidenceProducer
                    runtime.renderer_producer = RendererEvidenceProducer(
                        self.devices, contract, execution_id,
                        lambda message: self._on_message(execution_id, message),
                    )
                    try:
                        runtime.renderer_producer.start()
                    except Exception as exc:
                        # A missing Renderer Hook can only degrade the scenario.
                        runtime.renderer_producer.diagnostics["status"] = "HOOK_INSTALL_FAILED"
                        runtime.renderer_producer.diagnostics["errors"].append({
                            "stage": "start", "detail": str(exc)[:500],
                        })
                        runtime.renderer_producer.close()
                with self._lock:
                    record.status = ScriptExecutionStatus.SCRIPT_READY
                    self._persist(execution_id)
                if before_load:
                    try:
                        before_load()
                    except RuntimeEngineError as exc:
                        raise self._error("ACTIVE_RECHECK_BLOCKED", f"{exc.error_code}: {exc.detail.error_message}", execution_id) from exc
                if cancel_event and cancel_event.is_set():
                    raise self._error("SCRIPT_CANCELLED", "Script was cancelled before load", execution_id)
                self.devices.load_script(execution_id)
                with self._lock:
                    record.status = ScriptExecutionStatus.SCRIPT_RUNNING
                    record.execution_started_at = utc_now()
                    self._persist(execution_id)
            monitor = threading.Thread(
                target=self._monitor,
                args=(execution_id,),
                name=f"script-monitor-{execution_id[-8:]}",
                daemon=True,
            )
            monitor.start()
            if not runtime.completion.wait(contract.timeout):
                timeout_error = self._error(
                    "SCRIPT_EXECUTION_TIMEOUT",
                    f"Script exceeded its {contract.timeout:g}s execution deadline; stop will be attempted",
                    execution_id,
                    retryable=True,
                )
                self._request_stop(
                    execution_id,
                    final_status=ScriptExecutionStatus.SCRIPT_TIMED_OUT,
                    error=timeout_error,
                )
        except Exception as exc:
            error = exc if isinstance(exc, RuntimeEngineError) else self._error(
                "SCRIPT_EXECUTION_FAILED", f"{type(exc).__name__}: {exc}", execution_id
            )
            cancellation_requested = bool(cancel_event and cancel_event.is_set())
            failure_status = cancellation_status or (
                ScriptExecutionStatus.SCRIPT_STOPPED
                if cancellation_requested
                else ScriptExecutionStatus.SCRIPT_FAILED
            )
            if runtime.script_created:
                self._request_stop(
                    execution_id,
                    final_status=failure_status,
                    error=error,
                )
            else:
                with self._lock:
                    record.status = failure_status
                    record.error = error.detail
                    record.operation_may_still_be_running = False
                    record.execution_completed_at = utc_now()
                    runtime.completion.set()
                    runtime.monitor_stop.set()
                    self._persist(execution_id)
        with self._lock:
            if not record.operation_may_still_be_running:
                runtime.monitor_stop.set()
            return record.model_copy(deep=True)

    def _on_message(self, execution_id: str, message: Any) -> None:
        with self._lock:
            record = self._records.get(execution_id)
            runtime = self._runtime.get(execution_id)
            if record is None or runtime is None:
                return
            runtime.sequence += 1
            sequence = runtime.sequence
            now = time.monotonic()
            if now - runtime.window_started >= 1.0:
                runtime.window_started = now
                runtime.window_count = 0
            runtime.window_count += 1
            if runtime.window_count > self.output_rate_per_second:
                record.dropped_message_count += 1
                return
            message_type = str(message.get("type", "unknown")) if isinstance(message, dict) else "raw"
            payload = message.get("payload") if isinstance(message, dict) else message
            if message_type == "error":
                payload = message if isinstance(message, dict) else {"error": payload}
            try:
                encoded = json.dumps(payload, default=str, separators=(",", ":"))
            except (TypeError, ValueError):
                encoded = json.dumps(str(payload))
            payload_size = len(encoded.encode("utf-8"))
            if record.output_bytes + payload_size > self.output_max_bytes:
                record.dropped_message_count += 1
                if not runtime.output_limited:
                    runtime.output_limited = True
                    error = self._error(
                        "SCRIPT_OUTPUT_LIMIT_EXCEEDED",
                        "Script output exceeded its configured byte limit; stop will be attempted",
                        execution_id,
                        retryable=True,
                    )
                    threading.Thread(
                        target=self._request_stop,
                        args=(execution_id,),
                        kwargs={"final_status": ScriptExecutionStatus.SCRIPT_FAILED, "error": error},
                        daemon=True,
                    ).start()
                return
            record.output_bytes += payload_size
            record.message_count += 1
            evidence_ref = f"script://{execution_id}/message/{sequence}"
            safe_payload = self._safe_payload(payload)
            if len(runtime.messages) < 1000:
                runtime.messages.append(FridaMessageRecord(
                    sequence=sequence,
                    message_type=message_type,
                    payload=safe_payload,
                    evidence_ref=evidence_ref,
                ))
            if message_type in {"log", "console"} and len(runtime.console) < 500:
                level = str(message.get("level", "info")) if isinstance(message, dict) else "info"
                runtime.console.append(ConsoleOutputRecord(
                    level=level,
                    message=sanitize_text(safe_payload, limit=16_384),
                ))
            if len(record.observations) < 128:
                record.observations.append(TaskObservation(
                    observation_type="FRIDA_SCRIPT_ERROR" if message_type == "error" else "FRIDA_MESSAGE",
                    source=f"frida://{execution_id}",
                    target=record.contract.target,
                    data={"message_type": message_type, "payload": safe_payload},
                    confidence="RUNTIME_REPORTED",
                    evidence_ref=evidence_ref,
                ))
            if record.message_count % 5 == 0:
                self._persist(execution_id)
            completion_signal = (
                message_type == "send"
                and isinstance(payload, dict)
                and payload.get("type") == "runtime_task_complete"
            )
            error_signal = message_type == "error"
        if completion_signal or error_signal:
            status = (
                ScriptExecutionStatus.SCRIPT_COMPLETED
                if completion_signal
                else ScriptExecutionStatus.SCRIPT_FAILED
            )
            error = None
            if error_signal:
                error = self._error(
                    "FRIDA_SCRIPT_RUNTIME_ERROR",
                    sanitize_text(payload, limit=800),
                    execution_id,
                )
            # Never unload synchronously on Frida's message callback thread.
            threading.Thread(
                target=self._request_stop,
                args=(execution_id,),
                kwargs={"final_status": status, "error": error},
                daemon=True,
            ).start()
        if message_type == "send" and isinstance(payload, dict) and payload.get("type") == "file_access_fixture_ready":
            producer = runtime.renderer_producer
            request = payload.get("request")
            binding = record.contract.metadata.get("active_delivery_binding")
            if producer is not None and isinstance(request, dict) and isinstance(request.get("webview_instance_id"), str) and isinstance(binding, dict):
                from ..active.canary import controlled_request_identity
                request_id = controlled_request_identity(binding, request["webview_instance_id"])
                bound_request = self.devices.frida.bind_file_access_request(execution_id, request_id)
                if not producer.bind_request(bound_request):
                    self._on_message(execution_id, {"type": "send", "payload": {
                        "type": "file_access_error", "binding": binding,
                        "fixture_id": binding["file_access_fixture"]["fixture_id"],
                        "detail": "Renderer Request binding failed",
                    }})
        if message_type == "send" and isinstance(payload, dict) and payload.get("type") == "hooks_installed":
            if runtime.renderer_producer is not None:
                runtime.renderer_producer.release()

    @staticmethod
    def _safe_payload(payload: Any) -> Any:
        from ..errors import _safe_context
        return _safe_context(payload)

    def _monitor(self, execution_id: str) -> None:
        runtime = self._runtime[execution_id]
        while not runtime.monitor_stop.wait(self.session_poll_seconds):
            if runtime.cancel_event and runtime.cancel_event.is_set():
                self._request_stop(
                    execution_id,
                    final_status=ScriptExecutionStatus.SCRIPT_STOPPED,
                    error=self._error("SCRIPT_CANCELLED", "Script cancellation was requested", execution_id),
                )
                return
            with self._lock:
                record = self._records[execution_id]
                if not record.operation_may_still_be_running:
                    return
                session_id = record.contract.session_id
            try:
                session = self.sessions.get_session(session_id)
                if session.status != SessionState.ATTACHED:
                    raise self._error(
                        "SESSION_INVALIDATED_DURING_SCRIPT",
                        f"Session entered {session.status.value}; Script stop will be attempted",
                        execution_id,
                        retryable=True,
                    )
            except Exception as exc:
                error = exc if isinstance(exc, RuntimeEngineError) else self._error(
                    "SESSION_MONITOR_FAILED", str(exc), execution_id, retryable=True
                )
                self._request_stop(
                    execution_id,
                    final_status=ScriptExecutionStatus.SCRIPT_FAILED,
                    error=error,
                )
                return
            try:
                status = self.devices.get_script_runtime_status(execution_id)
            except RuntimeEngineError:
                continue
            if status.destroyed:
                with self._lock:
                    record = self._records[execution_id]
                    if record.operation_may_still_be_running:
                        self._mark_stopped_locked(execution_id, runtime.final_status)
                return

    @staticmethod
    def _original_error(error: ErrorDetail) -> ErrorDetail:
        nested = error.context.get("previous_error")
        if isinstance(nested, dict):
            return ErrorDetail.model_validate(nested)
        return error

    def _mark_stopped_locked(self, execution_id: str, status: ScriptExecutionStatus) -> None:
        record = self._records[execution_id]
        runtime = self._runtime[execution_id]
        if record.error and isinstance(record.error.context.get("previous_error"), dict):
            record.error = self._original_error(record.error)
        record.status = status
        record.operation_may_still_be_running = False
        record.execution_completed_at = utc_now()
        runtime.completion.set()
        runtime.monitor_stop.set()
        self._persist(execution_id)

    def _request_stop(
        self,
        execution_id: str,
        *,
        final_status: ScriptExecutionStatus,
        error: RuntimeEngineError | None,
    ) -> ScriptExecutionRecord:
        with self._lock:
            record = self._snapshot(execution_id)
            runtime = self._runtime[execution_id]
        with runtime.stop_lock:
            with self._lock:
                record = self._records[execution_id]
                if runtime.recovered:
                    record.status = ScriptExecutionStatus.SCRIPT_STOP_UNCONFIRMED
                    record.operation_may_still_be_running = True
                    record.execution_completed_at = None
                    record.error = ErrorDetail(
                        error_code="SCRIPT_HANDLE_UNAVAILABLE_AFTER_RESTART",
                        error_message="The original Frida handle was not restored; no remote unload was attempted",
                        retryable=False,
                        context={"execution_id": execution_id},
                    )
                    return record.model_copy(deep=True)
                if not record.operation_may_still_be_running:
                    return record.model_copy(deep=True)
                previous_final_status = runtime.final_status
                if previous_final_status == ScriptExecutionStatus.SCRIPT_STOPPED:
                    runtime.final_status = final_status
                record.stop_requested_at = record.stop_requested_at or utc_now()
                record.status = ScriptExecutionStatus.SCRIPT_STOP_REQUESTED
                record.operation_may_still_be_running = True
                if error is not None and (
                    record.error is None or previous_final_status == ScriptExecutionStatus.SCRIPT_STOPPED
                ):
                    record.error = error.detail
                self._persist(execution_id)
            try:
                if runtime.renderer_producer is not None:
                    runtime.renderer_producer.close()
                self.devices.unload_script(execution_id)
            except Exception as exc:
                cleanup_error = exc if isinstance(exc, RuntimeEngineError) else self._error(
                    "FRIDA_SCRIPT_STOP_UNCONFIRMED", str(exc), execution_id, retryable=True
                )
                with self._lock:
                    record = self._records[execution_id]
                    context = dict(cleanup_error.detail.context)
                    if record.error is not None:
                        context["previous_error"] = self._original_error(record.error).model_dump(mode="json")
                    cleanup_error = RuntimeEngineError(
                        cleanup_error.error_code,
                        cleanup_error.detail.error_message,
                        retryable=True,
                        context=context,
                        http_status=cleanup_error.http_status,
                    )
                    record.status = ScriptExecutionStatus.SCRIPT_STOP_UNCONFIRMED
                    record.operation_may_still_be_running = True
                    record.execution_completed_at = None
                    record.error = cleanup_error.detail
                    runtime.completion.set()
                    self._persist(execution_id)
                    return record.model_copy(deep=True)

            with self._lock:
                self._mark_stopped_locked(execution_id, runtime.final_status)
                return self._records[execution_id].model_copy(deep=True)

    def get_renderer_diagnostics(self, execution_id: str) -> dict[str, Any]:
        with self._lock:
            runtime = self._runtime.get(execution_id)
            if runtime is None or runtime.renderer_producer is None:
                return {"status": "NOT_RUN"}
            return json.loads(json.dumps(runtime.renderer_producer.diagnostics, default=str))

    def timeout_execution(self, execution_id: str) -> ScriptExecutionRecord | None:
        timeout_error = self._error(
            "SCRIPT_EXECUTION_TIMEOUT",
            "Script exceeded its Task execution deadline; stop was requested",
            execution_id,
            retryable=True,
        )
        with self._lock:
            record = self._records.get(execution_id)
            if record is None:
                return None
            runtime = self._runtime[execution_id]
            if record.operation_may_still_be_running:
                # Record timeout intent before contending for stop_lock so a
                # monitor handling cancel_event cannot downgrade it to STOPPED.
                runtime.final_status = ScriptExecutionStatus.SCRIPT_TIMED_OUT
                record.error = timeout_error.detail
            elif record.status == ScriptExecutionStatus.SCRIPT_STOPPED:
                # The stop is already confirmed; record the original
                # timeout reason without claiming the Script is running.
                runtime.final_status = ScriptExecutionStatus.SCRIPT_TIMED_OUT
                record.status = ScriptExecutionStatus.SCRIPT_TIMED_OUT
                record.error = timeout_error.detail
                self._persist(execution_id)
                return record.model_copy(deep=True)
        return self._request_stop(
            execution_id,
            final_status=ScriptExecutionStatus.SCRIPT_TIMED_OUT,
            error=timeout_error,
        )

    def cancel_execution(self, execution_id: str) -> ScriptExecutionRecord | None:
        """Cancel when known; absence means pre-creation and is handled by cancel_event."""
        with self._lock:
            record = self._records.get(execution_id)
            if record is None:
                return None
            if not record.operation_may_still_be_running:
                return record.model_copy(deep=True)
        return self.stop_execution(execution_id)

    def stop_execution(self, execution_id: str) -> ScriptExecutionRecord:
        return self._request_stop(
            execution_id,
            final_status=ScriptExecutionStatus.SCRIPT_STOPPED,
            error=None,
        )

    def get_execution(self, execution_id: str) -> ScriptExecutionRecord:
        with self._lock:
            return self._snapshot(execution_id)

    def get_evidence(self, execution_id: str) -> ScriptEvidence:
        try:
            return self.evidence.get_evidence(execution_id)
        except RuntimeEngineError:
            with self._lock:
                record = self._records.get(execution_id)
                if record is None or record.status != ScriptExecutionStatus.SCRIPT_STOP_UNCONFIRMED:
                    raise
                runtime = self._runtime[execution_id]
                if record.error is None:
                    record.error = ErrorDetail(
                        error_code="SCRIPT_EVIDENCE_UNAVAILABLE",
                        error_message="Persisted Script Evidence is missing or unreadable; this view was rebuilt from Task state only",
                        retryable=False,
                        context={"execution_id": execution_id},
                    )
                return self.evidence.build(record, runtime.messages, runtime.console)

    def shutdown(self) -> None:
        with self._lock:
            identifiers = [
                execution_id for execution_id, record in self._records.items()
                if record.operation_may_still_be_running
            ]
        for execution_id in identifiers:
            try:
                self.stop_execution(execution_id)
            except RuntimeEngineError:
                continue
        with self._lock:
            for runtime in self._runtime.values():
                runtime.monitor_stop.set()

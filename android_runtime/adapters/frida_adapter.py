"""Frida Python API adapter for process discovery and connection-only Attach.

No Script, JavaScript, spawn/resume, Root, anti-anti-debug, or pinning bypass
functionality is exposed by this module.
"""

from __future__ import annotations

import math
import re
import threading
import uuid
from dataclasses import dataclass
from typing import Any, Callable

try:
    import frida
except ImportError:  # pragma: no cover - exercised with dependency injection in tests
    frida = None  # type: ignore[assignment]

from ..errors import RuntimeEngineError, conflict, invalid_argument, not_found, unavailable
from ..models import (
    ComponentStatus,
    FridaAttachment,
    FridaAttachmentStatus,
    FridaScriptRuntimeStatus,
    FridaSessionState,
    FridaStatus,
    ProcessInfo,
)
from ..validation import (
    frida_name_is_consistent_with_process,
    validate_attachment_id,
    validate_execution_id,
    validate_package_name,
    validate_pid,
    validate_process_name,
    validate_serial,
)


@dataclass
class _Attachment:
    device: Any
    session: Any
    device_serial: str
    pid: int
    process_name: str | None
    status: FridaSessionState = FridaSessionState.ATTACHED
    detached_reason: str | None = None
    lost_callback: Callable[..., None] | None = None


@dataclass
class _ScriptHandle:
    script: Any
    attachment_id: str
    execution_id: str
    loaded: bool = False
    destroyed: bool = False
    cleanup_callback: str | None = None


class FridaAdapter:
    def __init__(self, timeout_seconds: float = 10.0, frida_module: Any = None) -> None:
        self.timeout_seconds = float(timeout_seconds)
        self._frida = frida_module if frida_module is not None else frida
        self._manager: Any = None
        self._attachments: dict[str, _Attachment] = {}
        self._scripts: dict[str, _ScriptHandle] = {}
        self._spawn_gating_leases: dict[str, int] = {}
        self._renderer_process_leases: dict[tuple[str, int], str] = {}
        self._renderer_task_locks: dict[tuple[str, str], threading.Condition] = {}
        self._renderer_task_states: dict[tuple[str, str], bool] = {}
        self._spawn_listeners: dict[str, list[Callable[..., bool]]] = {}
        self._spawn_dispatchers: dict[str, Callable[..., None]] = {}
        self._lock = threading.RLock()

    def _require_client(self) -> Any:
        if self._frida is None:
            raise unavailable(
                "FRIDA_CLIENT_UNAVAILABLE",
                "Frida Python client is not installed in the Runtime environment",
                retryable=False,
            )
        return self._frida

    def _manager_instance(self) -> Any:
        client = self._require_client()
        if self._manager is None:
            self._manager = client.get_device_manager()
        return self._manager

    def check_frida_available(self) -> ComponentStatus:
        if self._frida is None:
            return ComponentStatus(available=False)
        return ComponentStatus(available=True, version=str(self._frida.__version__))

    def get_frida_version(self) -> str:
        return str(self._require_client().__version__)

    def acquire_renderer_task(self, serial: str, package_name: str, timeout: float = 30.0) -> None:
        """Serialize controlled Renderer work for one device/App target.

        TaskManager already serializes Tasks within one Session. Sessions for the
        same App can still run concurrently, while a Renderer PID is process-global.
        The existing evidence chain binds Renderer messages to one exact execution,
        so conflicting tasks are coordinated rather than silently dropping one.
        Cleanup may happen on Frida callback or stop threads, so ownership is not
        tied to the acquiring Python thread.
        """
        serial = validate_serial(serial)
        package_name = validate_package_name(package_name)
        key = (serial, package_name)
        with self._lock:
            condition = self._renderer_task_locks.get(key)
            if condition is None:
                condition = threading.Condition(self._lock)
                self._renderer_task_locks[key] = condition
        with condition:
            if not condition.wait_for(lambda: not self._renderer_task_states.get(key, False), timeout):
                raise conflict(
                    "RENDERER_TASK_TIMEOUT",
                    "Timed out waiting for another controlled Renderer task on this device/App",
                    {"device_serial": serial, "package_name": package_name},
                    http_status=504,
                )
            self._renderer_task_states[key] = True

    def release_renderer_task(self, serial: str, package_name: str) -> None:
        serial = validate_serial(serial)
        package_name = validate_package_name(package_name)
        key = (serial, package_name)
        with self._lock:
            condition = self._renderer_task_locks.get(key)
            if condition is None or not self._renderer_task_states.get(key, False):
                raise conflict(
                    "RENDERER_TASK_NOT_ACQUIRED",
                    "No controlled Renderer task lock is active for this device/App",
                    {"device_serial": serial, "package_name": package_name},
                )
            self._renderer_task_states[key] = False
            condition.notify_all()

    def register_spawn_listener(self, serial: str, callback: Callable[..., bool]) -> None:
        """Register one Producer callback behind a single device dispatcher.

        The dispatcher owns Resume responsibility. A callback returns True when
        it owns the Spawn and will Resume it after Attach/Hook setup; it returns
        False for another App's process so the dispatcher can Resume it once.
        """
        serial = validate_serial(serial)
        device = self._get_device(serial)
        create_dispatcher = False
        with self._lock:
            listeners = self._spawn_listeners.setdefault(serial, [])
            if callback not in listeners:
                listeners.append(callback)
            if serial not in self._spawn_dispatchers:
                def dispatch(spawn: Any, *, device_serial: str = serial) -> None:
                    self._dispatch_spawn(device_serial, spawn)
                self._spawn_dispatchers[serial] = dispatch
                create_dispatcher = True
        if create_dispatcher:
            device.on("spawn-added", self._spawn_dispatchers[serial])

    def unregister_spawn_listener(self, serial: str, callback: Callable[..., bool]) -> None:
        serial = validate_serial(serial)
        device = self._get_device(serial)
        remove_dispatcher = False
        dispatcher = None
        with self._lock:
            listeners = self._spawn_listeners.get(serial, [])
            if callback not in listeners:
                raise conflict(
                    "SPAWN_LISTENER_NOT_REGISTERED",
                    "The Spawn listener is not registered for this device",
                    {"device_serial": serial},
                )
            listeners.remove(callback)
            if not listeners:
                self._spawn_listeners.pop(serial, None)
                dispatcher = self._spawn_dispatchers.pop(serial, None)
                remove_dispatcher = dispatcher is not None
        if remove_dispatcher and dispatcher is not None:
            device.off("spawn-added", dispatcher)

    def _dispatch_spawn(self, serial: str, spawn: Any) -> None:
        device = self._get_device(serial)
        with self._lock:
            callbacks = list(self._spawn_listeners.get(serial, []))
        handled = False
        failure = None
        for callback in callbacks:
            try:
                if callback(spawn) is True:
                    handled = True
            except Exception as exc:
                failure = exc
        if not handled:
            pid = int(getattr(spawn, "pid", 0))
            try:
                self._call_with_deadline(device.resume, pid)
            except Exception as exc:
                failure = exc
        if failure is not None and not handled:
            raise failure
        if failure is not None:
            # An owning callback reported its own failure but is still responsible
            # for cleanup; do not turn this into an unhandled duplicate Resume.
            raise failure

    def acquire_spawn_gating(self, serial: str) -> None:
        """Acquire one reference-counted device-level Spawn Gating lease."""
        serial = validate_serial(serial)
        device = self._get_device(serial)
        with self._lock:
            leases = self._spawn_gating_leases.get(serial, 0)
            if leases == 0:
                try:
                    self._call_with_deadline(device.enable_spawn_gating)
                except Exception as exc:
                    raise self._translate_error(exc, serial=serial) from exc
            self._spawn_gating_leases[serial] = leases + 1

    def release_spawn_gating(self, serial: str) -> None:
        """Release one Spawn Gating lease; only the final lease disables it."""
        serial = validate_serial(serial)
        device = self._get_device(serial)
        with self._lock:
            leases = self._spawn_gating_leases.get(serial, 0)
            if leases <= 0:
                raise conflict(
                    "SPAWN_GATING_NOT_ACQUIRED",
                    "Spawn Gating has no active lease for this device",
                    {"device_serial": serial},
                )
            if leases > 1:
                self._spawn_gating_leases[serial] = leases - 1
                return
            self._spawn_gating_leases.pop(serial, None)
            try:
                self._call_with_deadline(device.disable_spawn_gating)
            except Exception as exc:
                # Retain the lease so a retry or Runtime shutdown can attempt the
                # final disable again; never decrement another Producer's lease.
                self._spawn_gating_leases[serial] = 1
                raise self._translate_error(exc, serial=serial) from exc

    def acquire_renderer_process(self, serial: str, pid: int, execution_id: str) -> bool:
        """Bind one Renderer PID to one auxiliary Execution, or return False for a duplicate event."""
        try:
            serial = validate_serial(serial)
            pid = validate_pid(pid)
            execution_id = validate_execution_id(execution_id)
        except ValueError as exc:
            raise invalid_argument("renderer_identity", exc) from exc
        key = (serial, pid)
        with self._lock:
            owner = self._renderer_process_leases.get(key)
            if owner == execution_id:
                return False
            if owner is not None:
                raise conflict(
                    "RENDERER_PROCESS_ALREADY_BOUND",
                    "The Renderer process is already bound to another auxiliary Execution",
                    {"device_serial": serial, "pid": pid, "execution_id": execution_id, "owner_execution_id": owner},
                )
            self._renderer_process_leases[key] = execution_id
            return True

    def release_renderer_process(self, serial: str, pid: int, execution_id: str) -> None:
        try:
            serial = validate_serial(serial)
            pid = validate_pid(pid)
            execution_id = validate_execution_id(execution_id)
        except ValueError as exc:
            raise invalid_argument("renderer_identity", exc) from exc
        key = (serial, pid)
        with self._lock:
            owner = self._renderer_process_leases.get(key)
            if owner != execution_id:
                raise conflict(
                    "RENDERER_PROCESS_NOT_OWNED",
                    "The Renderer process is not bound to this auxiliary Execution",
                    {"device_serial": serial, "pid": pid, "execution_id": execution_id, "owner_execution_id": owner},
                )
            self._renderer_process_leases.pop(key, None)


    def _call_with_deadline(self, function: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        client = self._require_client()
        cancellable = client.Cancellable()
        timer = threading.Timer(self.timeout_seconds, cancellable.cancel)
        timer.daemon = True
        timer.start()
        try:
            try:
                return function(*args, cancellable=cancellable, **kwargs)
            except (TypeError, AttributeError) as exc:
                # Frida 17.31 exposes some Device methods directly from C. It
                # either rejects the keyword or tries to set it on an options
                # object before entering the operation. Older Python wrappers
                # accept it. Retry only these argument-binding failures.
                message = str(exc)
                binding_failure = "unexpected keyword" in message or "no attribute" in message
                if "cancellable" not in message or not binding_failure:
                    raise
                # New direct methods still honor Frida's thread-local
                # Cancellable even though they reject the keyword/options key.
                with cancellable:
                    return function(*args, **kwargs)
        finally:
            timer.cancel()

    def _get_device(self, serial: str) -> Any:
        try:
            serial = validate_serial(serial)
        except ValueError as exc:
            raise invalid_argument("device_serial", exc, value=serial) from exc
        try:
            manager = self._manager_instance()
            device = manager.get_device(serial, timeout=max(1, math.ceil(self.timeout_seconds)))
        except Exception as exc:
            raise self._translate_error(exc, serial=serial) from exc
        if getattr(device, "id", serial) != serial:
            raise conflict(
                "FRIDA_DEVICE_IDENTITY_MISMATCH",
                "Frida returned a different device than the explicitly selected serial",
                {"device_serial": serial},
            )
        return device

    def _translate_error(
        self, exc: Exception, *, serial: str, pid: int | None = None
    ) -> RuntimeEngineError:
        name = type(exc).__name__
        message = str(exc)
        lower = message.lower()
        context: dict[str, Any] = {"device_serial": serial, "pid": pid, "reason": message}
        context = {key: value for key, value in context.items() if value is not None}
        if "version" in lower and ("match" in lower or "mismatch" in lower) or name == "ProtocolError":
            return RuntimeEngineError(
                "FRIDA_VERSION_INCOMPATIBLE",
                "Frida Client and Server could not negotiate a compatible protocol; install matching versions manually",
                context=context,
                http_status=409,
            )
        if name == "ProcessNotFoundError" or "process not found" in lower:
            return not_found("APP_PROCESS_NOT_FOUND", "The target process no longer exists", context)
        if name == "PermissionDeniedError" or "permission denied" in lower:
            return RuntimeEngineError(
                "FRIDA_PERMISSION_DENIED",
                "Frida Server denied access to the target process",
                context=context,
                http_status=403,
            )
        if name in {"TimedOutError", "OperationCancelledError"}:
            return RuntimeEngineError(
                "FRIDA_TIMEOUT",
                "Frida operation exceeded its deadline or was cancelled",
                retryable=True,
                context=context,
                http_status=504,
            )
        if name in {"ServerNotRunningError", "TransportError"} or "unable to connect" in lower:
            return unavailable(
                "FRIDA_SERVER_UNAVAILABLE",
                "Frida Server is not reachable on the selected device; start a compatible server manually",
                context=context,
            )
        if name == "InvalidArgumentError" and "device" in lower and "not found" in lower:
            return not_found("FRIDA_DEVICE_NOT_FOUND", "Frida does not see the selected ADB serial", context)
        if name == "InvalidOperationError" and ("lost" in lower or "disconnected" in lower):
            return conflict("DEVICE_DISCONNECTED", "The Frida device connection was lost", context)
        return RuntimeEngineError(
            "FRIDA_OPERATION_FAILED",
            f"Frida operation failed: {message or name}",
            retryable=True,
            context=context,
            http_status=502,
        )

    def get_device_frida_version(self, serial: str) -> FridaStatus:
        client_version = self.get_frida_version() if self._frida is not None else None
        try:
            device = self._get_device(serial)
            parameters = self._call_with_deadline(device.query_system_parameters)
        except Exception as exc:
            translated = exc if isinstance(exc, RuntimeEngineError) else self._translate_error(exc, serial=serial)
            return FridaStatus(
                device_serial=serial,
                client_available=self._frida is not None,
                client_version=client_version,
                server_reachable=False,
                compatible=False if translated.error_code == "FRIDA_VERSION_INCOMPATIBLE" else None,
                error=translated.detail,
            )

        # Frida's Device API does not expose a server version on every release.
        # Read only explicitly named Frida fields; never infer it from OS data.
        server_version = parameters.get("frida_version")
        if server_version is None and isinstance(parameters.get("frida"), dict):
            server_version = parameters["frida"].get("version")
        server_version = str(server_version) if server_version is not None else None
        compatible = None if server_version is None else server_version == client_version
        error = None
        if compatible is False:
            error = RuntimeEngineError(
                "FRIDA_VERSION_INCOMPATIBLE",
                "Frida Client and Server versions differ; install matching versions manually",
                context={"client_version": client_version, "server_version": server_version},
                http_status=409,
            ).detail
        return FridaStatus(
            device_serial=serial,
            client_available=True,
            client_version=client_version,
            server_reachable=True,
            server_version=server_version,
            compatible=compatible,
            error=error,
        )

    def enumerate_processes(self, serial: str) -> list[ProcessInfo]:
        device = self._get_device(serial)
        try:
            processes = self._call_with_deadline(device.enumerate_processes)
            return [ProcessInfo(pid=process.pid, name=process.name) for process in processes]
        except RuntimeEngineError:
            raise
        except Exception as exc:
            raise self._translate_error(exc, serial=serial) from exc

    def attach_process(
        self, serial: str, pid: int, *, expected_process_name: str | None = None
    ) -> FridaAttachment:
        try:
            serial = validate_serial(serial)
            pid = validate_pid(pid)
            if expected_process_name is not None:
                expected_process_name = validate_process_name(expected_process_name)
        except ValueError as exc:
            raise invalid_argument("serial/pid/process_name", exc) from exc

        candidates = [process for process in self.enumerate_processes(serial) if process.pid == pid]
        if not candidates:
            raise not_found(
                "APP_PROCESS_NOT_FOUND",
                "Frida cannot find the target PID on the selected device",
                {"device_serial": serial, "pid": pid},
            )
        actual_name = candidates[0].name
        if expected_process_name is not None and not frida_name_is_consistent_with_process(
            actual_name, expected_process_name
        ):
            raise conflict(
                "PROCESS_IDENTITY_MISMATCH",
                "The PID belongs to a different process than the one bound to the Runtime Session",
                {
                    "device_serial": serial,
                    "pid": pid,
                    "expected_process_name": expected_process_name,
                    "actual_process_name": actual_name,
                },
            )

        device = self._get_device(serial)
        try:
            session = self._call_with_deadline(device.attach, pid)
        except Exception as exc:
            translated = self._translate_error(exc, serial=serial, pid=pid)
            raise translated from exc

        attachment_id = f"FRS_{uuid.uuid4().hex}"
        attachment = _Attachment(
            device=device,
            session=session,
            device_serial=serial,
            pid=pid,
            process_name=actual_name,
        )

        def on_detached(*args: Any) -> None:
            with self._lock:
                current = self._attachments.get(attachment_id)
                if current is not None and current.status == FridaSessionState.ATTACHED:
                    current.status = FridaSessionState.DISCONNECTED
                    current.detached_reason = str(args[0]) if args else "process exited or Frida detached"

        def on_lost(*args: Any) -> None:
            with self._lock:
                current = self._attachments.get(attachment_id)
                if current is not None and current.status == FridaSessionState.ATTACHED:
                    current.status = FridaSessionState.DISCONNECTED
                    current.detached_reason = "Frida device connection lost"

        attachment.lost_callback = on_lost
        with self._lock:
            # Register ownership before installing callbacks so even a partial
            # callback-registration failure has a manageable attachment ID.
            self._attachments[attachment_id] = attachment
        try:
            session.on("detached", on_detached)
            device.on("lost", on_lost)
        except Exception as exc:
            callback_error = unavailable(
                "FRIDA_SESSION_CALLBACK_FAILED",
                "Unable to register Frida lifecycle callbacks; attachment cleanup was required",
                context={"device_serial": serial, "pid": pid},
            )
            try:
                self.detach_session(attachment_id)
            except RuntimeEngineError as cleanup_error:
                raise unavailable(
                    "FRIDA_SESSION_CALLBACK_FAILED",
                    "Callback registration failed and the Frida attachment remains bound for cleanup retry",
                    context={
                        "device_serial": serial,
                        "pid": pid,
                        "frida_attachment_id": attachment_id,
                        "cleanup_error": cleanup_error.to_dict(),
                        "callback_error": callback_error.to_dict(),
                    },
                ) from exc
            raise callback_error from exc
        return FridaAttachment(
            attachment_id=attachment_id,
            device_serial=serial,
            pid=pid,
            process_name=actual_name,
        )

    def detach_session(self, session_id: str) -> FridaAttachmentStatus:
        try:
            session_id = validate_attachment_id(session_id)
        except ValueError as exc:
            raise invalid_argument("frida_attachment_id", exc) from exc
        with self._lock:
            attachment = self._attachments.get(session_id)
            if attachment is None:
                raise not_found(
                    "FRIDA_SESSION_NOT_FOUND",
                    "The Frida attachment does not exist in this Runtime process",
                    {"frida_attachment_id": session_id},
                )
            should_detach = attachment.status == FridaSessionState.ATTACHED
            session = attachment.session
            device = attachment.device
            lost_callback = attachment.lost_callback

        detach_error: RuntimeEngineError | None = None
        if should_detach and session is not None:
            try:
                # Never hold the callback/data lock across this call. A
                # detached callback may confirm completion on another thread.
                self._call_with_deadline(session.detach)
            except Exception as exc:
                detach_error = (
                    exc if isinstance(exc, RuntimeEngineError)
                    else self._translate_error(exc, serial=attachment.device_serial, pid=attachment.pid)
                )

        with self._lock:
            detached_confirmed = attachment.status == FridaSessionState.DISCONNECTED
            if detach_error and not detached_confirmed:
                # Timeout/failure is not proof of detach. Retain live references
                # and callback registration so callers can query and retry.
                attachment.detached_reason = detach_error.detail.error_message
                raise detach_error
            attachment.status = FridaSessionState.CLOSED
            attachment.detached_reason = None
            result = FridaAttachmentStatus(
                attachment_id=session_id,
                device_serial=attachment.device_serial,
                pid=attachment.pid,
                status=attachment.status,
                detached_reason=None,
            )
            attachment.session = None
            attachment.device = None
            attachment.lost_callback = None

        if device is not None and lost_callback is not None:
            try:
                device.off("lost", lost_callback)
            except Exception:
                pass
        return result

    def get_session_status(self, session_id: str) -> FridaAttachmentStatus:
        try:
            session_id = validate_attachment_id(session_id)
        except ValueError as exc:
            raise invalid_argument("frida_attachment_id", exc) from exc
        with self._lock:
            attachment = self._attachments.get(session_id)
            if attachment is None:
                raise not_found(
                    "FRIDA_SESSION_NOT_FOUND",
                    "The Frida attachment does not exist in this Runtime process",
                    {"frida_attachment_id": session_id},
                )
            if attachment.status == FridaSessionState.ATTACHED and attachment.device.is_lost:
                attachment.status = FridaSessionState.DISCONNECTED
                attachment.detached_reason = "Frida device connection lost"
            return FridaAttachmentStatus(
                attachment_id=session_id,
                device_serial=attachment.device_serial,
                pid=attachment.pid,
                status=attachment.status,
                detached_reason=attachment.detached_reason,
            )

    def create_script(
        self,
        attachment_id: str,
        execution_id: str,
        source: str,
        message_handler: Callable[..., None],
        cleanup_callback: str | None = None,
    ) -> FridaScriptRuntimeStatus:
        """Compile and register a governed Script without loading it."""
        try:
            attachment_id = validate_attachment_id(attachment_id)
            execution_id = validate_execution_id(execution_id)
        except ValueError as exc:
            raise invalid_argument("attachment_id/execution_id", exc) from exc
        if not isinstance(source, str) or not source.strip() or len(source.encode("utf-8")) > 524_288:
            raise invalid_argument("source", "Composed Script source must be non-empty and at most 512 KiB")
        with self._lock:
            if execution_id in self._scripts:
                raise conflict(
                    "SCRIPT_EXECUTION_EXISTS",
                    "The script execution_id already exists",
                    {"execution_id": execution_id},
                )
            attachment = self._attachments.get(attachment_id)
            if attachment is None or attachment.status != FridaSessionState.ATTACHED:
                raise conflict(
                    "FRIDA_ATTACHMENT_MISMATCH",
                    "Script compilation requires a live attachment owned by this Runtime",
                    {"frida_attachment_id": attachment_id, "execution_id": execution_id},
                )
            session = attachment.session
        try:
            script = self._call_with_deadline(session.create_script, source)
        except Exception as exc:
            raise RuntimeEngineError(
                "FRIDA_SCRIPT_COMPILE_FAILED",
                f"Frida Script compilation failed: {exc}",
                context={"execution_id": execution_id, "frida_attachment_id": attachment_id},
                http_status=422,
            ) from exc
        handle = _ScriptHandle(
            script=script,
            attachment_id=attachment_id,
            execution_id=execution_id,
            cleanup_callback=cleanup_callback,
        )

        def on_destroyed(*args: Any) -> None:
            with self._lock:
                current = self._scripts.get(execution_id)
                if current is not None:
                    current.loaded = False
                    current.destroyed = True
                    current.script = None

        try:
            script.on("message", message_handler)
            script.on("destroyed", on_destroyed)
        except Exception as exc:
            try:
                self._call_with_deadline(script.unload)
            except Exception:
                pass
            with self._lock:
                self._scripts.pop(execution_id, None)
            raise RuntimeEngineError(
                "FRIDA_SCRIPT_CALLBACK_FAILED",
                f"Unable to register Script lifecycle callbacks: {exc}",
                context={"execution_id": execution_id},
                http_status=502,
            ) from exc
        with self._lock:
            self._scripts[execution_id] = handle
        return FridaScriptRuntimeStatus(
            execution_id=execution_id,
            attachment_id=attachment_id,
            loaded=False,
            destroyed=False,
        )

    def bind_file_access_request(self, execution_id: str, request_id: str) -> dict:
        """Set only the Python-computed Request ID on an active fixed Fixture."""
        if not isinstance(request_id, str) or not re.fullmatch(r"RFA_[0-9a-f]{32}", request_id):
            raise invalid_argument("request_id", "A canonical controlled Request ID is required")
        with self._lock:
            handle = self._scripts.get(execution_id)
            if handle is None or not handle.loaded or handle.destroyed or handle.script is None:
                raise conflict("SCRIPT_EXECUTION_NOT_READY", "The controlled Fixture Script is not actively loaded")
        result = self._call_with_deadline(handle.script.exports_sync.bind_request, request_id)
        if not isinstance(result, dict) or result.get("request_id") != request_id:
            raise RuntimeEngineError("FIXTURE_REQUEST_BINDING_FAILED", "The Fixture rejected the Python Request identity")
        return result

    def load_script(self, execution_id: str) -> FridaScriptRuntimeStatus:
        try:
            execution_id = validate_execution_id(execution_id)
        except ValueError as exc:
            raise invalid_argument("execution_id", exc) from exc
        with self._lock:
            handle = self._scripts.get(execution_id)
            if handle is None or handle.destroyed or handle.script is None:
                raise not_found(
                    "SCRIPT_EXECUTION_NOT_FOUND",
                    "The compiled Script no longer exists",
                    {"execution_id": execution_id},
                )
            attachment = self._attachments.get(handle.attachment_id)
            if attachment is None or attachment.status != FridaSessionState.ATTACHED:
                raise conflict(
                    "FRIDA_ATTACHMENT_MISMATCH",
                    "Script load requires the original live Frida attachment",
                    {"execution_id": execution_id, "frida_attachment_id": handle.attachment_id},
                )
            script = handle.script
        try:
            self._call_with_deadline(script.load)
        except Exception as exc:
            raise RuntimeEngineError(
                "FRIDA_SCRIPT_LOAD_FAILED",
                f"Frida Script load failed: {exc}",
                context={"execution_id": execution_id},
                http_status=502,
            ) from exc
        with self._lock:
            handle.loaded = True
            return FridaScriptRuntimeStatus(
                execution_id=execution_id,
                attachment_id=handle.attachment_id,
                loaded=handle.loaded,
                destroyed=handle.destroyed,
            )

    def unload_script(self, execution_id: str) -> FridaScriptRuntimeStatus:
        """Request unload; retain the handle when actual stop is unconfirmed."""
        try:
            execution_id = validate_execution_id(execution_id)
        except ValueError as exc:
            raise invalid_argument("execution_id", exc) from exc
        with self._lock:
            handle = self._scripts.get(execution_id)
            if handle is None:
                raise not_found(
                    "SCRIPT_EXECUTION_NOT_FOUND",
                    "The Script execution does not exist in this Runtime process",
                    {"execution_id": execution_id},
                )
            if handle.destroyed:
                return FridaScriptRuntimeStatus(
                    execution_id=execution_id,
                    attachment_id=handle.attachment_id,
                    loaded=False,
                    destroyed=True,
                )
            script = handle.script
        if script is not None:
            if handle.cleanup_callback:
                try:
                    exports = getattr(script, "exports_sync", None)
                    cleanup = getattr(exports, handle.cleanup_callback, None) if exports is not None else None
                    if callable(cleanup):
                        self._call_with_deadline(cleanup)
                except Exception:
                    # Cleanup Evidence is emitted by the fixed Fixture when possible.
                    # A cleanup failure must not replace the original execution result.
                    pass
            try:
                self._call_with_deadline(script.unload)
            except Exception as exc:
                with self._lock:
                    if not handle.destroyed:
                        raise RuntimeEngineError(
                            "FRIDA_SCRIPT_STOP_UNCONFIRMED",
                            f"Script unload was requested but actual stop is unconfirmed: {exc}",
                            retryable=True,
                            context={"execution_id": execution_id},
                            http_status=504,
                        ) from exc
        with self._lock:
            handle.loaded = False
            handle.destroyed = True
            handle.script = None
            return FridaScriptRuntimeStatus(
                execution_id=execution_id,
                attachment_id=handle.attachment_id,
                loaded=False,
                destroyed=True,
            )

    def get_script_runtime_status(self, execution_id: str) -> FridaScriptRuntimeStatus:
        try:
            execution_id = validate_execution_id(execution_id)
        except ValueError as exc:
            raise invalid_argument("execution_id", exc) from exc
        with self._lock:
            handle = self._scripts.get(execution_id)
            if handle is None:
                raise not_found(
                    "SCRIPT_EXECUTION_NOT_FOUND",
                    "The Script execution does not exist in this Runtime process",
                    {"execution_id": execution_id},
                )
            return FridaScriptRuntimeStatus(
                execution_id=execution_id,
                attachment_id=handle.attachment_id,
                loaded=handle.loaded and not handle.destroyed,
                destroyed=handle.destroyed,
            )

    def close_all(self) -> None:
        with self._lock:
            execution_ids = list(self._scripts)
            identifiers = list(self._attachments)
            renderer_leases = list(self._renderer_process_leases.items())
            spawn_serials = list(self._spawn_gating_leases)
        for execution_id in execution_ids:
            try:
                self.unload_script(execution_id)
            except RuntimeEngineError:
                continue
        for identifier in identifiers:
            try:
                self.detach_session(identifier)
            except RuntimeEngineError:
                continue
        for (serial, pid), execution_id in renderer_leases:
            try:
                self.release_renderer_process(serial, pid, execution_id)
            except RuntimeEngineError:
                continue
        for serial in spawn_serials:
            while True:
                try:
                    self.release_spawn_gating(serial)
                except RuntimeEngineError:
                    break
                with self._lock:
                    if not self._spawn_gating_leases.get(serial):
                        break

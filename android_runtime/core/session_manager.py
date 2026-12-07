"""Persistent Runtime Session lifecycle with device/PID identity enforcement."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import uuid
from pathlib import Path

from ..errors import ErrorDetail, RuntimeEngineError, conflict, invalid_argument, not_found
from ..models import (
    ApplicationObservation,
    DeviceObservation,
    FridaSessionState,
    FridaServerState,
    ProcessObservation,
    RuntimeCapabilities,
    RuntimeInfo,
    RuntimeObservation,
    RuntimeSession,
    SessionCreateRequest,
    SessionState,
    utc_now,
)
from ..validation import validate_session_id
from .device_manager import DeviceManager
from .runtime_inspector import RuntimeInspector

_ACTIVE_STATES = {
    SessionState.CREATED,
    SessionState.DEVICE_CONNECTED,
    SessionState.APP_IDENTIFIED,
    SessionState.FRIDA_READY,
    SessionState.ATTACHED,
}
_TRANSITIONS = {
    SessionState.CREATED: {SessionState.DEVICE_CONNECTED, SessionState.FAILED, SessionState.CLOSED},
    SessionState.DEVICE_CONNECTED: {
        SessionState.APP_IDENTIFIED,
        SessionState.DISCONNECTED,
        SessionState.FAILED,
        SessionState.CLOSED,
    },
    SessionState.APP_IDENTIFIED: {
        SessionState.FRIDA_READY,
        SessionState.DISCONNECTED,
        SessionState.FAILED,
        SessionState.CLOSED,
    },
    SessionState.FRIDA_READY: {
        SessionState.APP_IDENTIFIED,
        SessionState.ATTACHED,
        SessionState.DISCONNECTED,
        SessionState.FAILED,
        SessionState.CLOSED,
    },
    SessionState.ATTACHED: {
        SessionState.DISCONNECTED,
        SessionState.FAILED,
        SessionState.CLOSED,
    },
    SessionState.DISCONNECTED: {SessionState.CLOSED},
    SessionState.FAILED: {SessionState.CLOSED},
    SessionState.CLOSED: set(),
}
_DEVICE_FAILURE_CODES = {
    "DEVICE_NOT_FOUND",
    "DEVICE_NOT_READY",
    "DEVICE_OFFLINE",
    "DEVICE_UNAUTHORIZED",
    "DEVICE_DISCONNECTED",
    "FRIDA_DEVICE_NOT_FOUND",
}


class SessionManager:
    def __init__(
        self,
        device_manager: DeviceManager,
        inspector: RuntimeInspector,
        state_file: str | Path,
    ) -> None:
        self.devices = device_manager
        self.inspector = inspector
        self.state_file = Path(state_file)
        self._sessions: dict[str, RuntimeSession] = {}
        self._lock = threading.RLock()
        self._restore()

    def _restore(self) -> None:
        if not self.state_file.exists():
            return
        try:
            raw = json.loads(self.state_file.read_text(encoding="utf-8"))
            if raw.get("schema_version") != "1.0" or not isinstance(raw.get("sessions"), list):
                raise ValueError("unsupported session state document")
            recovered = False
            for item in raw["sessions"]:
                session = RuntimeSession.model_validate(item)
                if session.session_id in self._sessions:
                    raise ValueError("duplicate session_id")
                if session.status == SessionState.ATTACHED:
                    session.status = SessionState.DISCONNECTED
                    session.frida_attachment_id = None
                    session.updated_at = utc_now()
                    session.last_error = ErrorDetail(
                        error_code="SESSION_RECOVERED_DISCONNECTED",
                        error_message=(
                            "Runtime restarted; the previous Frida connection was not restored "
                            "and this Session is not marked ATTACHED"
                        ),
                        retryable=False,
                        context={"session_id": session.session_id},
                    )
                    recovered = True
                self._sessions[session.session_id] = session
            if recovered:
                self._save_locked()
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            raise RuntimeEngineError(
                "INVALID_SESSION_STATE",
                "Session state could not be restored; preserve and inspect the JSON file",
                context={"path": str(self.state_file), "reason": str(exc)[:300]},
                http_status=500,
            ) from exc

    def _save_locked(self) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": "1.0",
            "sessions": [
                session.model_dump(mode="json")
                for session in sorted(self._sessions.values(), key=lambda item: item.created_at)
            ],
        }
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{self.state_file.name}.", dir=self.state_file.parent
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary_name, 0o600)
            os.replace(temporary_name, self.state_file)
        finally:
            if os.path.exists(temporary_name):
                os.unlink(temporary_name)

    def _get_stored(self, session_id: str) -> RuntimeSession:
        try:
            session_id = validate_session_id(session_id)
        except ValueError as exc:
            raise invalid_argument("session_id", exc, value=session_id) from exc
        session = self._sessions.get(session_id)
        if session is None:
            raise not_found(
                "SESSION_NOT_FOUND",
                "The Runtime Session does not exist",
                {"session_id": session_id},
            )
        return session

    def _transition_locked(self, session: RuntimeSession, target: SessionState) -> None:
        if session.status == target:
            return
        if target not in _TRANSITIONS[session.status]:
            raise conflict(
                "SESSION_INVALID_TRANSITION",
                f"Cannot transition Runtime Session from {session.status.value} to {target.value}",
                {
                    "session_id": session.session_id,
                    "current_status": session.status.value,
                    "requested_status": target.value,
                },
            )
        session.status = target
        session.updated_at = utc_now()

    def create_session(
        self, device_serial: str, package_name: str, pid: int | None = None
    ) -> RuntimeSession:
        request = SessionCreateRequest(
            device_serial=device_serial, package_name=package_name, pid=pid
        )
        device = self.devices.get_device_info(request.device_serial)
        if device.android_version is None:
            raise RuntimeEngineError(
                "ANDROID_VERSION_UNKNOWN",
                "Cannot create a Session without a verified Android version",
                context={"device_serial": request.device_serial},
                http_status=502,
            )
        target = self.inspector.resolve_target(
            request.device_serial, request.package_name, request.pid
        )
        frida_status = self.devices.get_frida_status(request.device_serial)
        session = RuntimeSession(
            session_id=f"SES_{uuid.uuid4().hex}",
            device_serial=request.device_serial,
            package_name=request.package_name,
            process_name=target.process_name,
            pid=target.pid,
            android_version=device.android_version,
            frida_version=frida_status.server_version,
            frida_client_version=frida_status.client_version,
        )
        with self._lock:
            self._transition_locked(session, SessionState.DEVICE_CONNECTED)
            self._transition_locked(session, SessionState.APP_IDENTIFIED)
            if frida_status.server_reachable and frida_status.compatible is not False:
                self._transition_locked(session, SessionState.FRIDA_READY)
            else:
                session.last_error = frida_status.error or ErrorDetail(
                    error_code="FRIDA_SERVER_UNAVAILABLE",
                    error_message="Frida Server is not ready; attach is unavailable",
                    retryable=True,
                    context={"device_serial": request.device_serial},
                )
            self._sessions[session.session_id] = session
            self._save_locked()
            return session.model_copy(deep=True)

    def _mark_lost(self, session_id: str, error: RuntimeEngineError, *, failed: bool) -> None:
        with self._lock:
            session = self._get_stored(session_id)
            attachment_id = session.frida_attachment_id
        if attachment_id:
            try:
                self.devices.detach_frida_session(attachment_id)
            except RuntimeEngineError:
                pass
        with self._lock:
            session = self._get_stored(session_id)
            self._transition_locked(
                session, SessionState.FAILED if failed else SessionState.DISCONNECTED
            )
            session.frida_attachment_id = None
            session.last_error = error.detail
            session.updated_at = utc_now()
            self._save_locked()

    def _reconcile(self, session_id: str) -> None:
        with self._lock:
            session = self._get_stored(session_id)
            if session.status not in _ACTIVE_STATES:
                return
            snapshot = session.model_copy(deep=True)
        try:
            state = self.devices.get_device_state(snapshot.device_serial)
            self.devices.require_connected(state, snapshot.device_serial)
            verified_target = self.inspector.resolve_target(
                snapshot.device_serial, snapshot.package_name, snapshot.pid
            )
            if verified_target.process_name != snapshot.process_name:
                raise conflict(
                    "PROCESS_IDENTITY_MISMATCH",
                    "The bound PID now maps to a different process name",
                    {
                        "session_id": session_id,
                        "expected_process_name": snapshot.process_name,
                        "actual_process_name": verified_target.process_name,
                    },
                )
            frida_status = self.devices.get_frida_status(snapshot.device_serial)
            if snapshot.status == SessionState.ATTACHED:
                if not frida_status.server_reachable:
                    raise RuntimeEngineError(
                        "FRIDA_SERVER_UNAVAILABLE",
                        "Frida Server became unavailable during an attached Session",
                        retryable=True,
                        context={"session_id": session_id},
                        http_status=503,
                    )
                if not snapshot.frida_attachment_id:
                    raise RuntimeEngineError(
                        "FRIDA_SESSION_INVALID",
                        "Attached Session has no live Frida attachment identifier",
                        context={"session_id": session_id},
                        http_status=409,
                    )
                attachment = self.devices.get_frida_session_status(snapshot.frida_attachment_id)
                if attachment.status != FridaSessionState.ATTACHED:
                    raise RuntimeEngineError(
                        "FRIDA_SESSION_DETACHED",
                        attachment.detached_reason or "Frida Session detached",
                        retryable=True,
                        context={"session_id": session_id},
                        http_status=409,
                    )
            elif not frida_status.server_reachable or frida_status.compatible is False:
                with self._lock:
                    current = self._get_stored(session_id)
                    if current.status == SessionState.FRIDA_READY:
                        self._transition_locked(current, SessionState.APP_IDENTIFIED)
                    if frida_status.error:
                        current.last_error = frida_status.error
                    current.updated_at = utc_now()
                    self._save_locked()
            else:
                with self._lock:
                    current = self._get_stored(session_id)
                    if current.status == SessionState.APP_IDENTIFIED:
                        self._transition_locked(current, SessionState.FRIDA_READY)
                    if current.status == SessionState.FRIDA_READY:
                        current.frida_version = frida_status.server_version
                        current.frida_client_version = frida_status.client_version
                        current.updated_at = utc_now()
                        self._save_locked()
        except RuntimeEngineError as exc:
            if exc.error_code == "PROCESS_IDENTITY_MISMATCH":
                self._mark_lost(session_id, exc, failed=True)
            elif (
                exc.error_code in _DEVICE_FAILURE_CODES
                or exc.error_code == "APP_PROCESS_NOT_FOUND"
                or exc.error_code.startswith("FRIDA_SESSION_")
                or (snapshot.status == SessionState.ATTACHED and exc.error_code == "FRIDA_SERVER_UNAVAILABLE")
            ):
                self._mark_lost(session_id, exc, failed=False)
            else:
                with self._lock:
                    current = self._get_stored(session_id)
                    current.last_error = exc.detail
                    current.updated_at = utc_now()
                    self._save_locked()

    def get_session(self, session_id: str, *, refresh: bool = True) -> RuntimeSession:
        if refresh:
            self._reconcile(session_id)
        with self._lock:
            return self._get_stored(session_id).model_copy(deep=True)

    def attach_session(self, session_id: str) -> RuntimeSession:
        session = self.get_session(session_id)
        if session.status == SessionState.ATTACHED:
            raise conflict(
                "SESSION_ALREADY_ATTACHED",
                "The Runtime Session is already attached",
                {"session_id": session_id},
            )
        if session.status not in {SessionState.APP_IDENTIFIED, SessionState.FRIDA_READY}:
            raise conflict(
                "SESSION_INVALID_STATE",
                "Session cannot attach in its current state; create a new Session if it is stale",
                {"session_id": session_id, "status": session.status.value},
            )
        frida_status = self.devices.get_frida_status(session.device_serial)
        if not frida_status.server_reachable or frida_status.compatible is False:
            error = RuntimeEngineError(
                "FRIDA_SERVER_UNAVAILABLE" if frida_status.compatible is not False else "FRIDA_VERSION_INCOMPATIBLE",
                "Frida is not ready; use a manually started, compatible Frida Server",
                retryable=frida_status.compatible is not False,
                context={"session_id": session_id, "device_serial": session.device_serial},
                http_status=409 if frida_status.compatible is False else 503,
            )
            with self._lock:
                current = self._get_stored(session_id)
                current.last_error = frida_status.error or error.detail
                current.updated_at = utc_now()
                self._save_locked()
            raise error
        with self._lock:
            current = self._get_stored(session_id)
            if current.status == SessionState.APP_IDENTIFIED:
                self._transition_locked(current, SessionState.FRIDA_READY)
                self._save_locked()
        try:
            attachment = self.devices.attach_process(
                session.device_serial,
                session.pid,
                expected_process_name=session.process_name,
            )
        except RuntimeEngineError as exc:
            if exc.error_code == "PROCESS_IDENTITY_MISMATCH":
                self._mark_lost(session_id, exc, failed=True)
            elif exc.error_code in _DEVICE_FAILURE_CODES or exc.error_code == "APP_PROCESS_NOT_FOUND":
                self._mark_lost(session_id, exc, failed=False)
            else:
                with self._lock:
                    current = self._get_stored(session_id)
                    current.last_error = exc.detail
                    current.updated_at = utc_now()
                    self._save_locked()
            raise
        try:
            verified_target = self.inspector.resolve_target(
                session.device_serial, session.package_name, session.pid
            )
            if verified_target.process_name != session.process_name:
                raise conflict(
                    "PROCESS_IDENTITY_MISMATCH",
                    "Process identity changed while Frida Attach was being established",
                    {
                        "session_id": session_id,
                        "expected_process_name": session.process_name,
                        "actual_process_name": verified_target.process_name,
                    },
                )
        except RuntimeEngineError as exc:
            # Never retain a live attachment that could not be revalidated.
            try:
                self.devices.detach_frida_session(attachment.attachment_id)
            except RuntimeEngineError:
                pass
            if exc.error_code == "PROCESS_IDENTITY_MISMATCH":
                self._mark_lost(session_id, exc, failed=True)
            elif exc.error_code in _DEVICE_FAILURE_CODES or exc.error_code == "APP_PROCESS_NOT_FOUND":
                self._mark_lost(session_id, exc, failed=False)
            else:
                with self._lock:
                    current = self._get_stored(session_id)
                    current.last_error = exc.detail
                    current.updated_at = utc_now()
                    self._save_locked()
            raise
        with self._lock:
            current = self._get_stored(session_id)
            self._transition_locked(current, SessionState.ATTACHED)
            current.frida_attachment_id = attachment.attachment_id
            current.frida_version = frida_status.server_version
            current.frida_client_version = frida_status.client_version
            current.last_error = None
            self._save_locked()
            return current.model_copy(deep=True)

    def detach_session(self, session_id: str) -> RuntimeSession:
        session = self.get_session(session_id)
        if session.status == SessionState.CLOSED:
            return session
        attachment_id = session.frida_attachment_id
        detach_error: RuntimeEngineError | None = None
        if attachment_id:
            try:
                self.devices.detach_frida_session(attachment_id)
            except RuntimeEngineError as exc:
                detach_error = exc
        with self._lock:
            current = self._get_stored(session_id)
            self._transition_locked(
                current, SessionState.DISCONNECTED if detach_error else SessionState.CLOSED
            )
            current.frida_attachment_id = None
            if detach_error:
                current.last_error = detach_error.detail
            current.updated_at = utc_now()
            self._save_locked()
            result = current.model_copy(deep=True)
        if detach_error:
            raise detach_error
        return result

    def get_observation(self, session_id: str) -> RuntimeObservation:
        session = self.get_session(session_id)
        errors: list[ErrorDetail] = []
        if session.last_error is not None:
            errors.append(session.last_error)
        device_observation = DeviceObservation(
            serial=session.device_serial,
            android_version=session.android_version,
            state="unknown",
        )
        device_available = False
        try:
            device = self.devices.get_device_info(session.device_serial)
            device_observation = DeviceObservation(
                serial=device.serial,
                model=device.model,
                android_version=device.android_version,
                state=device.state,
            )
            errors.extend(device.collection_errors)
            device_available = True
        except RuntimeEngineError as exc:
            errors.append(exc.detail)
            device_observation.state = "disconnected"

        process_observation = ProcessObservation(
            pid=session.pid,
            name=session.process_name,
            running=False,
            identity_verified=False,
        )
        try:
            target = self.inspector.resolve_target(
                session.device_serial, session.package_name, session.pid
            )
            process_observation = ProcessObservation(
                pid=target.pid,
                name=target.process_name,
                state=target.state,
                running=True,
                identity_verified=True,
            )
        except RuntimeEngineError as exc:
            errors.append(exc.detail)

        foreground: bool | None = None
        if device_available:
            try:
                foreground_app = self.devices.get_foreground_app(session.device_serial)
                if foreground_app is not None:
                    foreground = foreground_app.package_name == session.package_name
            except RuntimeEngineError as exc:
                errors.append(exc.detail)
        frida_status = self.devices.get_frida_status(session.device_serial)
        if frida_status.error is not None and all(
            item.error_code != frida_status.error.error_code for item in errors
        ):
            errors.append(frida_status.error)
        frida_ready = frida_status.server_reachable and frida_status.compatible is not False
        return RuntimeObservation(
            observation_id=f"OBS_{uuid.uuid4().hex}",
            session_id=session.session_id,
            device=device_observation,
            application=ApplicationObservation(
                package_name=session.package_name,
                process_name=session.process_name,
                pid=session.pid,
                foreground=foreground,
            ),
            process=process_observation,
            runtime=RuntimeInfo(
                frida_available=frida_status.client_available and frida_ready,
                frida_server_reachable=frida_status.server_reachable,
                frida_attached=session.status == SessionState.ATTACHED,
                frida_client_version=frida_status.client_version,
                frida_server_version=frida_status.server_version,
                frida_compatible=frida_status.compatible,
            ),
            capabilities=RuntimeCapabilities(
                adb=device_available,
                frida=frida_ready,
                logcat=None,
            ),
            collection_errors=errors,
        )

    def shutdown(self) -> None:
        with self._lock:
            identifiers = [
                session.session_id
                for session in self._sessions.values()
                if session.status not in {SessionState.CLOSED, SessionState.DISCONNECTED, SessionState.FAILED}
            ]
        for identifier in identifiers:
            try:
                self.detach_session(identifier)
            except RuntimeEngineError:
                continue
        self.devices.frida.close_all()

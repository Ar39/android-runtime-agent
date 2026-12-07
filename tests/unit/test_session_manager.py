from __future__ import annotations

import json
import stat
from unittest.mock import Mock

import pytest

from android_runtime.core.device_manager import DeviceManager
from android_runtime.core.runtime_inspector import RuntimeInspector
from android_runtime.core.session_manager import SessionManager
from android_runtime.errors import RuntimeEngineError, conflict
from android_runtime.models import (
    DeviceInfo,
    ForegroundApp,
    FridaAttachment,
    FridaAttachmentStatus,
    FridaServerState,
    FridaSessionState,
    FridaStatus,
    RunningApp,
    SessionState,
)

SERIAL = "emulator-5554"
PACKAGE = "com.example.app"
PID = 1234
ATTACHMENT_ID = "FRS_" + "a" * 32


def ready_status(serial: str = SERIAL):
    return FridaStatus(
        device_serial=serial,
        client_available=True,
        client_version="17.0.0",
        server_reachable=True,
        server_version="17.0.0",
        compatible=True,
    )


def device_info(serial: str = SERIAL):
    return DeviceInfo(
        serial=serial,
        state="device",
        model="Pixel 6 Pro",
        android_version="12",
        frida_server_state=FridaServerState.READY,
        frida_server_version="17.0.0",
        frida_client_version="17.0.0",
        frida_compatible=True,
    )


def target():
    return RunningApp(
        package_name=PACKAGE,
        process_name=PACKAGE,
        pid=PID,
        state="S",
        frida_attachable=True,
    )


@pytest.fixture
def harness(tmp_path):
    devices = Mock(spec=DeviceManager)
    devices.get_device_info.side_effect = device_info
    devices.get_device_state.return_value = "device"
    devices.require_connected.side_effect = DeviceManager.require_connected
    devices.get_frida_status.side_effect = ready_status
    devices.attach_process.return_value = FridaAttachment(
        attachment_id=ATTACHMENT_ID,
        device_serial=SERIAL,
        pid=PID,
        process_name=PACKAGE,
    )
    devices.get_frida_session_status.return_value = FridaAttachmentStatus(
        attachment_id=ATTACHMENT_ID,
        device_serial=SERIAL,
        pid=PID,
        status=FridaSessionState.ATTACHED,
    )
    devices.detach_frida_session.return_value = FridaAttachmentStatus(
        attachment_id=ATTACHMENT_ID,
        device_serial=SERIAL,
        pid=PID,
        status=FridaSessionState.CLOSED,
    )
    devices.get_foreground_app.return_value = ForegroundApp(
        package_name=PACKAGE, activity_name=".MainActivity"
    )
    inspector = Mock(spec=RuntimeInspector)
    inspector.resolve_target.side_effect = lambda serial, package, pid=None: target()
    manager = SessionManager(devices, inspector, tmp_path / "sessions.json")
    return manager, devices, inspector, tmp_path / "sessions.json"


def test_session_creation_binds_device_package_pid_and_persists(harness):
    manager, devices, inspector, state_file = harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    assert session.status == SessionState.FRIDA_READY
    assert session.device_serial == SERIAL
    assert session.package_name == PACKAGE
    assert session.process_name == PACKAGE
    assert session.pid == PID
    assert session.android_version == "12"
    assert state_file.exists()
    assert stat.S_IMODE(state_file.stat().st_mode) == 0o600
    persisted = json.loads(state_file.read_text())
    assert persisted["sessions"][0]["session_id"] == session.session_id


def test_session_attach_uses_server_side_binding(harness):
    manager, devices, _, _ = harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    attached = manager.attach_session(session.session_id)
    assert attached.status == SessionState.ATTACHED
    assert attached.frida_attachment_id == ATTACHMENT_ID
    devices.attach_process.assert_called_once_with(
        SERIAL, PID, expected_process_name=PACKAGE
    )


def test_session_detach_releases_frida_and_closes(harness):
    manager, devices, _, _ = harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    manager.attach_session(session.session_id)
    detached = manager.detach_session(session.session_id)
    assert detached.status == SessionState.CLOSED
    assert detached.frida_attachment_id is None
    devices.detach_frida_session.assert_called_with(ATTACHMENT_ID)


def test_pid_identity_mismatch_fails_session_without_inheriting_new_pid(harness):
    manager, _, inspector, _ = harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    inspector.resolve_target.side_effect = conflict(
        "PROCESS_IDENTITY_MISMATCH",
        "PID belongs to another process",
        {"pid": PID, "actual_process_name": "com.other.app"},
    )
    current = manager.get_session(session.session_id)
    assert current.status == SessionState.FAILED
    assert current.pid == PID
    assert current.last_error.error_code == "PROCESS_IDENTITY_MISMATCH"


def test_process_exit_disconnects_and_cleans_frida(harness):
    manager, devices, inspector, _ = harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    manager.attach_session(session.session_id)
    inspector.resolve_target.side_effect = RuntimeEngineError(
        "APP_PROCESS_NOT_FOUND", "process exited", http_status=404
    )
    current = manager.get_session(session.session_id)
    assert current.status == SessionState.DISCONNECTED
    assert current.frida_attachment_id is None
    devices.detach_frida_session.assert_called_with(ATTACHMENT_ID)


def test_device_disconnect_updates_attached_session(harness):
    manager, devices, _, _ = harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    manager.attach_session(session.session_id)
    devices.get_device_state.return_value = "offline"
    current = manager.get_session(session.session_id)
    assert current.status == SessionState.DISCONNECTED
    assert current.last_error.error_code == "DEVICE_NOT_READY"


def test_frida_detached_event_updates_runtime_session(harness):
    manager, devices, _, _ = harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    manager.attach_session(session.session_id)
    devices.get_frida_session_status.return_value = FridaAttachmentStatus(
        attachment_id=ATTACHMENT_ID,
        device_serial=SERIAL,
        pid=PID,
        status=FridaSessionState.DISCONNECTED,
        detached_reason="process-terminated",
    )
    current = manager.get_session(session.session_id)
    assert current.status == SessionState.DISCONNECTED
    assert current.last_error.error_code == "FRIDA_SESSION_DETACHED"


def test_restart_never_restores_stale_frida_as_attached(harness):
    manager, _, _, state_file = harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    manager.attach_session(session.session_id)
    devices = Mock(spec=DeviceManager)
    inspector = Mock(spec=RuntimeInspector)
    restored_manager = SessionManager(devices, inspector, state_file)
    restored = restored_manager.get_session(session.session_id, refresh=False)
    assert restored.status == SessionState.DISCONNECTED
    assert restored.frida_attachment_id is None
    assert restored.last_error.error_code == "SESSION_RECOVERED_DISCONNECTED"
    devices.get_frida_session_status.assert_not_called()


def test_identity_change_during_attach_is_cleaned_and_failed(harness):
    manager, devices, inspector, _ = harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    inspector.resolve_target.side_effect = [
        target(),
        conflict(
            "PROCESS_IDENTITY_MISMATCH",
            "process changed during attach",
            {"pid": PID, "actual_process_name": "com.example.app:remote"},
        ),
    ]
    with pytest.raises(RuntimeEngineError) as caught:
        manager.attach_session(session.session_id)
    assert caught.value.error_code == "PROCESS_IDENTITY_MISMATCH"
    devices.detach_frida_session.assert_called_once_with(ATTACHMENT_ID)
    current = manager.get_session(session.session_id, refresh=False)
    assert current.status == SessionState.FAILED
    assert current.frida_attachment_id is None


def test_attach_failure_is_explicit_and_does_not_fake_attached(harness):
    manager, devices, _, _ = harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    devices.attach_process.side_effect = RuntimeEngineError(
        "FRIDA_PERMISSION_DENIED", "denied", http_status=403
    )
    with pytest.raises(RuntimeEngineError) as caught:
        manager.attach_session(session.session_id)
    assert caught.value.error_code == "FRIDA_PERMISSION_DENIED"
    current = manager.get_session(session.session_id)
    assert current.status == SessionState.FRIDA_READY
    assert current.frida_attachment_id is None
    assert current.last_error.error_code == "FRIDA_PERMISSION_DENIED"


def test_frida_unavailable_degrades_session_creation(harness):
    manager, devices, _, _ = harness
    devices.get_frida_status.side_effect = lambda serial: FridaStatus(
        device_serial=serial,
        client_available=True,
        client_version="17.0.0",
        server_reachable=False,
        compatible=None,
    )
    session = manager.create_session(SERIAL, PACKAGE, PID)
    assert session.status == SessionState.APP_IDENTIFIED
    assert session.last_error.error_code == "FRIDA_SERVER_UNAVAILABLE"
    with pytest.raises(RuntimeEngineError) as caught:
        manager.attach_session(session.session_id)
    assert caught.value.error_code == "FRIDA_SERVER_UNAVAILABLE"


def test_closed_session_cannot_be_reused(harness):
    manager, _, _, _ = harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    manager.detach_session(session.session_id)
    with pytest.raises(RuntimeEngineError) as caught:
        manager.attach_session(session.session_id)
    assert caught.value.error_code == "SESSION_INVALID_STATE"


def test_observation_contains_verified_process_and_no_unknown_logcat_claim(harness):
    manager, _, _, _ = harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    manager.attach_session(session.session_id)
    observation = manager.get_observation(session.session_id)
    assert observation.session_id == session.session_id
    assert observation.session_status == SessionState.ATTACHED
    assert observation.process.identity_verified is True
    assert observation.process.running is True
    assert observation.runtime.frida_attached is True
    assert observation.capabilities.logcat is None
    assert observation.application.foreground is True


def test_observation_identity_failure_never_reports_unverified_attachment(harness):
    manager, devices, inspector, _ = harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    manager.attach_session(session.session_id)
    # First identity check (reconcile) succeeds; the collection-time check
    # fails while the Frida detached event is still delayed.
    inspector.resolve_target.side_effect = [
        target(),
        RuntimeEngineError("ADB_TIMEOUT", "identity check timed out", retryable=True, http_status=504),
    ]
    devices.get_frida_session_status.return_value = FridaAttachmentStatus(
        attachment_id=ATTACHMENT_ID,
        device_serial=SERIAL,
        pid=PID,
        status=FridaSessionState.ATTACHED,
    )
    observation = manager.get_observation(session.session_id)
    assert observation.session_status == SessionState.ATTACHED
    assert observation.process.identity_verified is False
    assert observation.runtime.frida_attached is None
    assert any(
        error.error_code == "OBSERVATION_ATTACHMENT_UNVERIFIED"
        for error in observation.collection_errors
    )

    # A later detached event is reconciled independently of the earlier
    # Observation; the old Observation remains conservatively unknown.
    inspector.resolve_target.side_effect = lambda serial, package, pid=None: target()
    devices.get_frida_session_status.return_value = FridaAttachmentStatus(
        attachment_id=ATTACHMENT_ID,
        device_serial=SERIAL,
        pid=PID,
        status=FridaSessionState.DISCONNECTED,
        detached_reason="delayed-detached-event",
    )
    current = manager.get_session(session.session_id)
    assert current.status == SessionState.DISCONNECTED
    assert observation.runtime.frida_attached is None


def test_observation_identity_conflict_marks_session_failed_and_attachment_unknown(harness):
    manager, devices, inspector, _ = harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    manager.attach_session(session.session_id)
    inspector.resolve_target.side_effect = [
        target(),
        conflict("PROCESS_IDENTITY_MISMATCH", "PID reused", {"pid": PID}),
    ]
    observation = manager.get_observation(session.session_id)
    assert observation.session_status == SessionState.FAILED
    assert observation.process.identity_verified is False
    assert observation.runtime.frida_attached is None
    assert devices.detach_frida_session.call_count == 1


def test_invalid_session_id_is_structured(harness):
    manager, _, _, _ = harness
    with pytest.raises(RuntimeEngineError) as caught:
        manager.get_session("not-a-session")
    assert caught.value.error_code == "INVALID_ARGUMENT"
    with pytest.raises(RuntimeEngineError) as missing:
        manager.get_session("SES_" + "0" * 32)
    assert missing.value.error_code == "SESSION_NOT_FOUND"

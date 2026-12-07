from __future__ import annotations

import threading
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
    FridaSessionState,
    FridaStatus,
    RunningApp,
    SessionState,
)

SERIAL = "emulator-5554"
PACKAGE = "com.example.app"
PID = 1234
ATTACHMENT_ID = "FRS_" + "c" * 32


def target():
    return RunningApp(
        package_name=PACKAGE, process_name=PACKAGE, pid=PID, state="S", frida_attachable=True
    )


@pytest.fixture
def race_harness(tmp_path):
    devices = Mock(spec=DeviceManager)
    live: set[str] = set()

    devices.get_device_info.side_effect = lambda serial: DeviceInfo(
        serial=serial, state="device", android_version="12"
    )
    devices.get_device_state.return_value = "device"
    devices.require_connected.side_effect = DeviceManager.require_connected
    devices.get_frida_status.side_effect = lambda serial: FridaStatus(
        device_serial=serial,
        client_available=True,
        client_version="17.0.0",
        server_reachable=True,
        server_version="17.0.0",
        compatible=True,
    )
    devices.get_foreground_app.return_value = ForegroundApp(
        package_name=PACKAGE, activity_name=".Main"
    )

    def attach(serial, pid, *, expected_process_name):
        assert ATTACHMENT_ID not in live, "A second live attachment was created"
        live.add(ATTACHMENT_ID)
        return FridaAttachment(
            attachment_id=ATTACHMENT_ID,
            device_serial=serial,
            pid=pid,
            process_name=expected_process_name,
        )

    def detach(attachment_id):
        live.discard(attachment_id)
        return FridaAttachmentStatus(
            attachment_id=attachment_id,
            device_serial=SERIAL,
            pid=PID,
            status=FridaSessionState.CLOSED,
        )

    devices.attach_process.side_effect = attach
    devices.detach_frida_session.side_effect = detach
    devices.get_frida_session_status.side_effect = lambda attachment_id: FridaAttachmentStatus(
        attachment_id=attachment_id,
        device_serial=SERIAL,
        pid=PID,
        status=(FridaSessionState.ATTACHED if attachment_id in live else FridaSessionState.CLOSED),
    )
    inspector = Mock(spec=RuntimeInspector)
    inspector.resolve_target.side_effect = lambda serial, package, pid=None: target()
    manager = SessionManager(devices, inspector, tmp_path / "sessions.json")
    return manager, devices, inspector, live


def join_all(threads):
    for thread in threads:
        thread.join(timeout=5)
    assert all(not thread.is_alive() for thread in threads), "Concurrent lifecycle operation deadlocked"


def test_two_threads_attach_only_one_live_attachment(race_harness):
    manager, devices, _, live = race_harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    barrier = threading.Barrier(3)
    entered = threading.Event()
    release = threading.Event()
    attach_impl = devices.attach_process.side_effect

    def blocking_attach(*args, **kwargs):
        entered.set()
        assert release.wait(3)
        return attach_impl(*args, **kwargs)

    devices.attach_process.side_effect = blocking_attach
    outcomes = []

    def worker():
        barrier.wait()
        try:
            outcomes.append(("success", manager.attach_session(session.session_id)))
        except RuntimeEngineError as exc:
            outcomes.append(("error", exc))

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    barrier.wait()
    assert entered.wait(1)
    release.set()
    join_all(threads)

    successes = [value for kind, value in outcomes if kind == "success"]
    errors = [value for kind, value in outcomes if kind == "error"]
    assert len(successes) == 1
    assert len(errors) == 1
    assert errors[0].error_code in {"SESSION_ALREADY_ATTACHED", "SESSION_INVALID_STATE"}
    assert devices.attach_process.call_count == 1
    assert live == {ATTACHMENT_ID}
    current = manager.get_session(session.session_id, refresh=False)
    assert current.status == SessionState.ATTACHED
    assert current.frida_attachment_id == ATTACHMENT_ID


def test_attach_and_detach_are_serialized_and_release_attachment(race_harness):
    manager, devices, _, live = race_harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    entered = threading.Event()
    release = threading.Event()
    attach_impl = devices.attach_process.side_effect

    def blocking_attach(*args, **kwargs):
        entered.set()
        assert release.wait(3)
        return attach_impl(*args, **kwargs)

    devices.attach_process.side_effect = blocking_attach
    outcomes = []
    attach_thread = threading.Thread(
        target=lambda: outcomes.append(manager.attach_session(session.session_id))
    )
    attach_thread.start()
    assert entered.wait(1)
    detach_thread = threading.Thread(
        target=lambda: outcomes.append(manager.detach_session(session.session_id))
    )
    detach_thread.start()
    release.set()
    join_all([attach_thread, detach_thread])

    assert [session.status for session in outcomes] == [SessionState.ATTACHED, SessionState.CLOSED]
    assert devices.attach_process.call_count == 1
    assert devices.detach_frida_session.call_count == 1
    assert live == set()
    current = manager.get_session(session.session_id, refresh=False)
    assert current.status == SessionState.CLOSED
    assert current.frida_attachment_id is None
    assert manager._lifecycle_entries == {}


def test_two_threads_detach_idempotently_without_double_release(race_harness):
    manager, devices, _, live = race_harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    manager.attach_session(session.session_id)
    entered = threading.Event()
    release = threading.Event()
    detach_impl = devices.detach_frida_session.side_effect

    def blocking_detach(attachment_id):
        entered.set()
        assert release.wait(3)
        return detach_impl(attachment_id)

    devices.detach_frida_session.side_effect = blocking_detach
    outcomes = []
    errors = []

    def worker():
        try:
            outcomes.append(manager.detach_session(session.session_id))
        except RuntimeEngineError as exc:
            errors.append(exc)

    first = threading.Thread(target=worker)
    first.start()
    assert entered.wait(1)
    second = threading.Thread(target=worker)
    second.start()
    release.set()
    join_all([first, second])

    assert not errors
    assert [session.status for session in outcomes] == [SessionState.CLOSED, SessionState.CLOSED]
    assert devices.detach_frida_session.call_count == 1
    assert live == set()
    assert manager._lifecycle_entries == {}


def test_post_attach_identity_failure_rolls_back_live_reference(race_harness):
    manager, devices, inspector, live = race_harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    inspector.resolve_target.side_effect = [
        target(),
        conflict("PROCESS_IDENTITY_MISMATCH", "changed after Attach", {"pid": PID}),
    ]
    with pytest.raises(RuntimeEngineError) as caught:
        manager.attach_session(session.session_id)
    assert caught.value.error_code == "PROCESS_IDENTITY_MISMATCH"
    current = manager.get_session(session.session_id, refresh=False)
    assert current.status == SessionState.FAILED
    assert current.frida_attachment_id is None
    assert live == set()


def test_attach_state_commit_failure_rolls_back_live_reference(race_harness, monkeypatch):
    manager, devices, _, live = race_harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    original = manager._transition_locked

    def fail_commit(current, target_status):
        if target_status == SessionState.ATTACHED:
            raise conflict("SESSION_INVALID_TRANSITION", "injected commit failure")
        return original(current, target_status)

    monkeypatch.setattr(manager, "_transition_locked", fail_commit)
    with pytest.raises(RuntimeEngineError) as caught:
        manager.attach_session(session.session_id)
    assert caught.value.error_code == "SESSION_INVALID_TRANSITION"
    current = manager.get_session(session.session_id, refresh=False)
    assert current.status == SessionState.FRIDA_READY
    assert current.frida_attachment_id is None
    assert live == set()


def test_attach_persistence_failure_rolls_back_live_reference(race_harness, monkeypatch):
    manager, devices, _, live = race_harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    original = manager._save_locked
    failed = False

    def fail_once():
        nonlocal failed
        current_status = manager._sessions[session.session_id].status
        if not failed and current_status == SessionState.ATTACHED:
            failed = True
            raise RuntimeEngineError(
                "SESSION_PERSISTENCE_FAILED", "injected disk failure", retryable=True, http_status=500
            )
        return original()

    monkeypatch.setattr(manager, "_save_locked", fail_once)
    with pytest.raises(RuntimeEngineError) as caught:
        manager.attach_session(session.session_id)
    assert caught.value.error_code == "SESSION_PERSISTENCE_FAILED"
    current = manager.get_session(session.session_id, refresh=False)
    assert current.status == SessionState.FRIDA_READY
    assert current.frida_attachment_id is None
    assert current.last_error.error_code == "SESSION_PERSISTENCE_FAILED"
    assert live == set()


def test_rollback_cleanup_failure_stays_bound_with_structured_error(race_harness):
    manager, devices, inspector, live = race_harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    inspector.resolve_target.side_effect = [
        target(),
        conflict("PROCESS_IDENTITY_MISMATCH", "changed after Attach", {"pid": PID}),
    ]
    devices.detach_frida_session.side_effect = RuntimeEngineError(
        "FRIDA_TIMEOUT", "injected detach timeout", retryable=True, http_status=504
    )
    with pytest.raises(RuntimeEngineError) as caught:
        manager.attach_session(session.session_id)
    assert caught.value.error_code == "PROCESS_IDENTITY_MISMATCH"
    assert caught.value.detail.context["cleanup_required"] is True
    assert caught.value.detail.context["cleanup_error"]["error_code"] == "FRIDA_TIMEOUT"
    current = manager.get_session(session.session_id, refresh=False)
    assert current.status == SessionState.DISCONNECTED
    assert current.frida_attachment_id == ATTACHMENT_ID
    assert live == {ATTACHMENT_ID}


def test_detach_failure_retains_state_and_can_be_retried(race_harness):
    manager, devices, _, live = race_harness
    session = manager.create_session(SERIAL, PACKAGE, PID)
    manager.attach_session(session.session_id)
    detach_impl = devices.detach_frida_session.side_effect
    devices.detach_frida_session.side_effect = RuntimeEngineError(
        "FRIDA_TIMEOUT", "detach did not complete", retryable=True, http_status=504
    )
    with pytest.raises(RuntimeEngineError) as caught:
        manager.detach_session(session.session_id)
    assert caught.value.error_code == "FRIDA_TIMEOUT"
    current = manager.get_session(session.session_id, refresh=False)
    assert current.status == SessionState.ATTACHED
    assert current.frida_attachment_id == ATTACHMENT_ID
    assert current.last_error.error_code == "FRIDA_TIMEOUT"
    assert live == {ATTACHMENT_ID}

    devices.detach_frida_session.side_effect = detach_impl
    closed = manager.detach_session(session.session_id)
    assert closed.status == SessionState.CLOSED
    assert closed.frida_attachment_id is None
    assert live == set()

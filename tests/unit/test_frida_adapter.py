from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from android_runtime.adapters.frida_adapter import FridaAdapter
from android_runtime.errors import RuntimeEngineError
from android_runtime.models import FridaSessionState


class FakeCancellable:
    def __init__(self):
        self.cancelled = False

    def cancel(self):
        self.cancelled = True

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None


class FakeSession:
    def __init__(self):
        self.callbacks = {}
        self.detached = False

    def on(self, signal, callback):
        self.callbacks[signal] = callback

    def detach(self):
        self.detached = True


class FakeDevice:
    def __init__(self, serial="serial", processes=None, parameters=None, attach_error=None):
        self.id = serial
        self.processes = processes or [SimpleNamespace(pid=1234, name="com.example.app")]
        self.parameters = parameters if parameters is not None else {"frida_version": "17.0.0"}
        self.attach_error = attach_error
        self.is_lost = False
        self.callbacks = {}
        self.sessions = []
        self.attach_calls = 0

    def query_system_parameters(self, **kwargs):
        return self.parameters

    def enumerate_processes(self, **kwargs):
        return self.processes

    def attach(self, pid, **kwargs):
        self.attach_calls += 1
        if self.attach_error:
            raise self.attach_error
        session = FakeSession()
        self.sessions.append(session)
        return session

    def on(self, signal, callback):
        self.callbacks[signal] = callback

    def off(self, signal, callback):
        self.callbacks.pop(signal, None)


class FakeManager:
    def __init__(self, device):
        self.device = device

    def get_device(self, serial, timeout):
        if serial != self.device.id:
            error = ValueError("device not found")
            raise error
        return self.device


class FakeFrida:
    __version__ = "17.0.0"
    Cancellable = FakeCancellable

    def __init__(self, device):
        self.manager = FakeManager(device)

    def get_device_manager(self):
        return self.manager


def adapter_for(device) -> FridaAdapter:
    return FridaAdapter(timeout_seconds=0.2, frida_module=FakeFrida(device))


def test_frida_version_compatibility():
    assert adapter_for(FakeDevice()).get_device_frida_version("serial").compatible is True
    mismatch = FakeDevice(parameters={"frida_version": "16.7.0"})
    status = adapter_for(mismatch).get_device_frida_version("serial")
    assert status.server_reachable is True
    assert status.compatible is False
    assert status.error.error_code == "FRIDA_VERSION_INCOMPATIBLE"


def test_frida_unknown_server_version_is_not_invented():
    status = adapter_for(FakeDevice(parameters={"os": {"version": "13"}})).get_device_frida_version("serial")
    assert status.server_reachable is True
    assert status.server_version is None
    assert status.compatible is None


def test_frida_protocol_failure_is_incompatible():
    class ProtocolError(Exception):
        pass

    device = FakeDevice(attach_error=ProtocolError("protocol mismatch"))
    with pytest.raises(RuntimeEngineError) as caught:
        adapter_for(device).attach_process("serial", 1234)
    assert caught.value.error_code == "FRIDA_VERSION_INCOMPATIBLE"
    assert caught.value.detail.retryable is False


def test_frida_attach_permission_failure_is_explicit():
    class PermissionDeniedError(Exception):
        pass

    device = FakeDevice(attach_error=PermissionDeniedError("permission denied"))
    with pytest.raises(RuntimeEngineError) as caught:
        adapter_for(device).attach_process("serial", 1234)
    assert caught.value.error_code == "FRIDA_PERMISSION_DENIED"
    assert caught.value.http_status == 403


def test_frida_attach_checks_pid_identity_before_attaching():
    device = FakeDevice(processes=[SimpleNamespace(pid=1234, name="com.other.app")])
    with pytest.raises(RuntimeEngineError) as caught:
        adapter_for(device).attach_process(
            "serial", 1234, expected_process_name="com.example.app"
        )
    assert caught.value.error_code == "PROCESS_IDENTITY_MISMATCH"
    assert device.attach_calls == 0


def test_frida_display_label_is_not_mistaken_for_package_identity():
    device = FakeDevice(processes=[SimpleNamespace(pid=1234, name="Settings")])
    attachment = adapter_for(device).attach_process(
        "serial", 1234, expected_process_name="com.android.settings"
    )
    assert attachment.process_name == "Settings"
    assert device.attach_calls == 1


def test_frida_attach_detach_and_resource_cleanup():
    device = FakeDevice()
    adapter = adapter_for(device)
    attachment = adapter.attach_process(
        "serial", 1234, expected_process_name="com.example.app"
    )
    assert attachment.status == FridaSessionState.ATTACHED
    assert device.sessions[0].detached is False
    status = adapter.detach_session(attachment.attachment_id)
    assert status.status == FridaSessionState.CLOSED
    assert device.sessions[0].detached is True
    stored = adapter._attachments[attachment.attachment_id]
    assert stored.session is None
    assert stored.device is None


def test_frida_detach_does_not_deadlock_callback_thread():
    import threading

    class CallbackSession(FakeSession):
        def detach(self):
            thread = threading.Thread(target=self.callbacks["detached"], args=("closed",))
            thread.start()
            thread.join(timeout=1)
            assert not thread.is_alive(), "Frida callback deadlocked against detach lock"
            self.detached = True

    class CallbackDevice(FakeDevice):
        def attach(self, pid, **kwargs):
            self.attach_calls += 1
            session = CallbackSession()
            self.sessions.append(session)
            return session

    device = CallbackDevice()
    adapter = adapter_for(device)
    attachment = adapter.attach_process("serial", 1234)
    assert adapter.detach_session(attachment.attachment_id).status == FridaSessionState.CLOSED


def test_frida_detached_callback_changes_session_status():
    device = FakeDevice()
    adapter = adapter_for(device)
    attachment = adapter.attach_process("serial", 1234)
    device.sessions[0].callbacks["detached"]("process-terminated")
    status = adapter.get_session_status(attachment.attachment_id)
    assert status.status == FridaSessionState.DISCONNECTED
    assert status.detached_reason == "process-terminated"


def test_frida_device_lost_is_not_reported_attached():
    device = FakeDevice()
    adapter = adapter_for(device)
    attachment = adapter.attach_process("serial", 1234)
    device.callbacks["lost"]()
    assert adapter.get_session_status(attachment.attachment_id).status == FridaSessionState.DISCONNECTED


def test_frida_17_31_c_api_cancellable_fallback():
    class NewDevice(FakeDevice):
        def query_system_parameters(self):
            return {"frida_version": "17.0.0"}

        def enumerate_processes(self, **kwargs):
            if "cancellable" in kwargs:
                raise AttributeError("'_frida.ProcessQueryOptions' object has no attribute 'cancellable'")
            return self.processes

        def attach(self, pid):
            self.attach_calls += 1
            session = FakeSession()
            self.sessions.append(session)
            return session

    device = NewDevice()
    adapter = adapter_for(device)
    assert adapter.get_device_frida_version("serial").server_reachable is True
    assert adapter.enumerate_processes("serial")[0].pid == 1234
    assert adapter.attach_process("serial", 1234).status == FridaSessionState.ATTACHED


def test_frida_detach_failure_retains_live_reference_for_retry():
    class TimedOutError(Exception):
        pass

    device = FakeDevice()
    adapter = adapter_for(device)
    attachment = adapter.attach_process("serial", 1234)
    session = device.sessions[0]

    def fail_detach():
        raise TimedOutError("injected detach timeout")

    session.detach = fail_detach
    with pytest.raises(RuntimeEngineError) as caught:
        adapter.detach_session(attachment.attachment_id)
    assert caught.value.error_code == "FRIDA_TIMEOUT"
    stored = adapter._attachments[attachment.attachment_id]
    assert stored.status == FridaSessionState.ATTACHED
    assert stored.session is session
    assert stored.device is device
    assert "lost" in device.callbacks

    def successful_detach():
        session.detached = True

    session.detach = successful_detach
    assert adapter.detach_session(attachment.attachment_id).status == FridaSessionState.CLOSED
    assert stored.session is None
    assert stored.device is None


def test_frida_callback_registration_failure_cleans_attachment():
    class BrokenSession(FakeSession):
        def on(self, signal, callback):
            raise RuntimeError("callbacks unavailable")

    class BrokenDevice(FakeDevice):
        def attach(self, pid, **kwargs):
            session = BrokenSession()
            self.sessions.append(session)
            return session

    device = BrokenDevice()
    adapter = adapter_for(device)
    with pytest.raises(RuntimeEngineError) as caught:
        adapter.attach_process("serial", 1234)
    assert caught.value.error_code == "FRIDA_SESSION_CALLBACK_FAILED"
    stored = next(iter(adapter._attachments.values()))
    assert stored.status == FridaSessionState.CLOSED
    assert stored.session is None
    assert stored.device is None


def test_frida_callback_failure_and_cleanup_failure_are_both_structured():
    class TimedOutError(Exception):
        pass

    class BrokenSession(FakeSession):
        def on(self, signal, callback):
            raise RuntimeError("callbacks unavailable")

        def detach(self):
            raise TimedOutError("cleanup timeout")

    class BrokenDevice(FakeDevice):
        def attach(self, pid, **kwargs):
            session = BrokenSession()
            self.sessions.append(session)
            return session

    device = BrokenDevice()
    adapter = adapter_for(device)
    with pytest.raises(RuntimeEngineError) as caught:
        adapter.attach_process("serial", 1234)
    assert caught.value.error_code == "FRIDA_SESSION_CALLBACK_FAILED"
    attachment_id = caught.value.detail.context["frida_attachment_id"]
    assert caught.value.detail.context["cleanup_error"]["error_code"] == "FRIDA_TIMEOUT"
    stored = adapter._attachments[attachment_id]
    assert stored.status == FridaSessionState.ATTACHED
    assert stored.session is device.sessions[0]
    assert stored.device is device


def test_frida_server_failure_is_structured_not_raised_from_status():
    device = FakeDevice()
    device.query_system_parameters = lambda **kwargs: (_ for _ in ()).throw(Exception("unable to connect"))
    status = adapter_for(device).get_device_frida_version("serial")
    assert status.server_reachable is False
    assert status.error.error_code == "FRIDA_SERVER_UNAVAILABLE"


def test_fixed_file_access_fixture_cleanup_runs_before_unload():
    events = []

    class FakeScript:
        def __init__(self):
            self.exports_sync = SimpleNamespace(cleanup=lambda: events.append("cleanup"))

        def on(self, signal, callback):
            pass

        def unload(self):
            events.append("unload")

    class ScriptSession(FakeSession):
        def create_script(self, source):
            return FakeScript()

    class ScriptDevice(FakeDevice):
        def attach(self, pid, **kwargs):
            session = ScriptSession()
            self.sessions.append(session)
            return session

    adapter = adapter_for(ScriptDevice())
    attachment = adapter.attach_process("serial", 1234, expected_process_name="com.example.app")
    execution_id = "EXE_" + "a" * 32
    adapter.create_script(attachment.attachment_id, execution_id,
                          "rpc.exports.cleanup = function () {};", lambda *args: None, cleanup_callback="cleanup")
    adapter.unload_script(execution_id)
    assert events == ["cleanup", "unload"]


def test_fixture_cleanup_exception_does_not_replace_unload_result():
    unloaded = []

    class FakeScript:
        def __init__(self):
            def fail():
                raise RuntimeError("cleanup failed")
            self.exports_sync = SimpleNamespace(cleanup=fail)

        def on(self, signal, callback):
            pass

        def unload(self):
            unloaded.append(True)

    class ScriptSession(FakeSession):
        def create_script(self, source):
            return FakeScript()

    class ScriptDevice(FakeDevice):
        def attach(self, pid, **kwargs):
            session = ScriptSession()
            self.sessions.append(session)
            return session

    adapter = adapter_for(ScriptDevice())
    attachment = adapter.attach_process("serial", 1234, expected_process_name="com.example.app")
    execution_id = "EXE_" + "b" * 32
    adapter.create_script(attachment.attachment_id, execution_id,
                          "rpc.exports.cleanup = function () {};", lambda *args: None, cleanup_callback="cleanup")
    status = adapter.unload_script(execution_id)
    assert status.destroyed is True and unloaded == [True]


def test_spawn_gating_is_reference_counted_across_concurrent_owners():
    import threading

    class SpawnDevice(FakeDevice):
        def __init__(self):
            super().__init__()
            self.enable_calls = 0
            self.disable_calls = 0
            self.operation_lock = threading.Lock()

        def enable_spawn_gating(self, **kwargs):
            with self.operation_lock:
                self.enable_calls += 1

        def disable_spawn_gating(self, **kwargs):
            with self.operation_lock:
                self.disable_calls += 1

    device = SpawnDevice()
    adapter = adapter_for(device)
    barrier = threading.Barrier(2)
    errors = []

    def owner():
        try:
            adapter.acquire_spawn_gating("serial")
            barrier.wait(timeout=2)
            adapter.release_spawn_gating("serial")
        except Exception as exc:  # pragma: no cover - surfaced by assertion below
            errors.append(exc)

    threads = [threading.Thread(target=owner) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=3)
    assert not errors, errors
    assert not any(thread.is_alive() for thread in threads)
    assert device.enable_calls == 1
    assert device.disable_calls == 1
    assert adapter._spawn_gating_leases == {}


def test_renderer_process_lease_prevents_conflicting_auxiliary_executions():
    adapter = adapter_for(FakeDevice())
    assert adapter.acquire_renderer_process("serial", 4321, "EXE_" + "a" * 32) is True
    assert adapter.acquire_renderer_process("serial", 4321, "EXE_" + "a" * 32) is False
    with pytest.raises(RuntimeEngineError) as caught:
        adapter.acquire_renderer_process("serial", 4321, "EXE_" + "b" * 32)
    assert caught.value.error_code == "RENDERER_PROCESS_ALREADY_BOUND"
    adapter.release_renderer_process("serial", 4321, "EXE_" + "a" * 32)
    assert adapter.acquire_renderer_process("serial", 4321, "EXE_" + "b" * 32) is True
    adapter.release_renderer_process("serial", 4321, "EXE_" + "b" * 32)
    assert adapter._renderer_process_leases == {}


def test_spawn_gating_release_failure_retains_one_retry_lease():
    class FailedDisableDevice(FakeDevice):
        def __init__(self):
            super().__init__()
            self.disable_calls = 0

        def enable_spawn_gating(self, **kwargs):
            pass

        def disable_spawn_gating(self, **kwargs):
            self.disable_calls += 1
            raise RuntimeError("disable failed")

    device = FailedDisableDevice()
    adapter = adapter_for(device)
    adapter.acquire_spawn_gating("serial")
    with pytest.raises(RuntimeEngineError) as caught:
        adapter.release_spawn_gating("serial")
    assert caught.value.error_code == "FRIDA_OPERATION_FAILED"
    assert adapter._spawn_gating_leases == {"serial": 1}
    assert device.disable_calls == 1

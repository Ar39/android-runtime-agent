from __future__ import annotations

import threading
import time
from types import SimpleNamespace

import pytest

from android_runtime.active.renderer import RendererEvidenceProducer
from android_runtime.adapters.frida_adapter import FridaAdapter
from android_runtime.errors import RuntimeEngineError
from android_runtime.models import FridaSessionState
from android_runtime.scripts.models import FridaScriptContract, compute_script_hash
from android_runtime.tasks.models import TaskTarget


class FakeCancellable:
    def cancel(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None


class FakeScript:
    def __init__(self, device, pid):
        self.device = device
        self.pid = pid
        self.callbacks = {}
        self.loaded = False
        self.destroyed = False
        self.bound_value = None
        self.exports_sync = SimpleNamespace(bind_request=self._bind_request)

    def _bind_request(self, value):
        if self.bound_value is not None:
            raise RuntimeError("Renderer Request is already bound")
        self.bound_value = value
        return True

    def on(self, signal, callback):
        self.callbacks[signal] = callback

    def load(self):
        self.loaded = True
        self.device.log.append(f"renderer_load:{self.pid}")

    def unload(self):
        self.destroyed = True
        callback = self.callbacks.get("destroyed")
        if callback:
            callback()


class FakeSession:
    def __init__(self, device, pid):
        self.device = device
        self.pid = pid
        self.callbacks = {}
        self.detached = False

    def on(self, signal, callback):
        self.callbacks[signal] = callback

    def create_script(self, source):
        assert "spawn-added" not in source
        return FakeScript(self.device, self.pid)

    def detach(self):
        self.detached = True


class FakeDevice:
    def __init__(self, processes=None):
        self.id = "serial"
        self.is_lost = False
        self.callbacks = {}
        self.sessions = []
        self.processes = processes if processes is not None else [
            SimpleNamespace(pid=1234, name="com.insecureshop"),
            SimpleNamespace(
                pid=4321, name="com.google.android.webview:sandboxed_process0",
                parameters={"applications": ["com.insecureshop"]},
            ),
        ]
        self.parameters = {"frida_version": "17.0.0"}
        self.enable_calls = 0
        self.disable_calls = 0
        self.resume_calls = []
        self.log = []
        self.lock = threading.RLock()

    def query_system_parameters(self, **kwargs):
        return self.parameters

    def enumerate_processes(self, **kwargs):
        return list(self.processes)

    def attach(self, pid, **kwargs):
        session = FakeSession(self, pid)
        with self.lock:
            self.sessions.append(session)
        return session

    def on(self, signal, callback):
        with self.lock:
            self.callbacks.setdefault(signal, []).append(callback)

    def off(self, signal, callback):
        with self.lock:
            self.callbacks.get(signal, []).remove(callback)

    def enable_spawn_gating(self, **kwargs):
        with self.lock:
            self.enable_calls += 1

    def disable_spawn_gating(self, **kwargs):
        with self.lock:
            self.disable_calls += 1

    def resume(self, pid, **kwargs):
        with self.lock:
            self.resume_calls.append(pid)
            self.log.append(f"resume:{pid}")

    def emit_spawn(self, pid, identifier=None):
        process = next(item for item in self.processes if item.pid == pid)
        spawn = SimpleNamespace(
            identifier=identifier or process.name, pid=pid, parent=1234,
        )
        self.log.append(f"spawn:{pid}")
        with self.lock:
            callbacks = list(self.callbacks.get("spawn-added", []))
        for callback in callbacks:
            callback(spawn)


class FakeManager:
    def __init__(self, device):
        self.device = device

    def get_device(self, serial, timeout):
        assert serial == self.device.id
        return self.device


class FakeFrida:
    __version__ = "17.0.0"
    Cancellable = FakeCancellable

    def __init__(self, device):
        self.manager = FakeManager(device)

    def get_device_manager(self):
        return self.manager


def contract_for(execution_id, package="com.insecureshop", pid=1234):
    target = TaskTarget(
        device_serial="serial", package_name=package,
        process_name=package, pid=pid,
        process_identity=f"pi.v1.{pid}",
    )
    source = "send({type: 'renderer_fixture'});"
    return FridaScriptContract(
        script_id="SCR_" + execution_id[4:36], script_version=1, source=source,
        purpose="test renderer producer", capabilities=[],
        expected_observations=["renderer_fixture"], metadata={
            "active_delivery_binding": {
                "validation_id": "VAL_" + execution_id[4:36],
                "task_id": "TASK_" + execution_id[4:36],
                "session_id": "SES_" + execution_id[4:36],
                "dispatch_id": "DSP_" + execution_id[4:36],
                "file_access_fixture": {
                    "fixture_id": "FXF_" + execution_id[4:28], "scenario": "SAME_ORIGIN",
                },
            },
        },
        task_id="TASK_" + execution_id[4:36], session_id="SES_" + execution_id[4:36],
        target=target, script_hash=compute_script_hash(source), timeout=5,
    )


def producer_for(device, adapter, execution_id, package="com.insecureshop", pid=1234):
    devices = SimpleNamespace(
        frida=adapter,
        get_process_identity=lambda serial, package, process, pid: f"pi.v1.renderer-{pid}",
    )
    return RendererEvidenceProducer(
        devices, contract_for(execution_id, package, pid), execution_id, lambda message: None,
    )


def test_cross_app_spawn_dispatch_does_not_resume_before_owner_hook_installation():
    device = FakeDevice(processes=[
        SimpleNamespace(pid=1000, name="com.app.a"),
        SimpleNamespace(pid=2000, name="com.app.b"),
        SimpleNamespace(
            pid=4321, name="com.google.android.webview:sandboxed_process0",
            parameters={"applications": ["com.app.a"]},
        ),
        SimpleNamespace(pid=9999, name="com.android.unrelated"),
    ])
    adapter = FridaAdapter(timeout_seconds=0.2, frida_module=FakeFrida(device))
    # Register App B first so the non-owner callback runs before App A.
    non_owner = producer_for(device, adapter, "EXE_" + "b" * 32, "com.app.b", 2000)
    owner = producer_for(device, adapter, "EXE_" + "a" * 32, "com.app.a", 1000)
    non_owner.start()
    owner.start()
    original_non_owner = non_owner._owned_applications
    original_owner = owner._owned_applications
    non_owner._owned_applications = lambda pid: (
        device.log.append("classify:non_owner"), original_non_owner(pid),
    )[1]
    owner._owned_applications = lambda pid: (
        device.log.append("classify:owner"), original_owner(pid),
    )[1]

    device.emit_spawn(4321)
    # Callback order is reversed (non-owner first), but Resume remains after the
    # owner's Renderer Script load. There is exactly one Resume for this Spawn.
    assert device.log == [
        "spawn:4321", "classify:non_owner", "classify:owner",
        "renderer_load:4321", "resume:4321",
    ]
    assert device.resume_calls == [4321]
    assert len(adapter._attachments) == 1

    device.emit_spawn(9999)
    assert device.log[-2:] == ["spawn:9999", "resume:9999"]
    assert device.resume_calls == [4321, 9999]
    assert len(adapter._attachments) == 1

    owner.close()
    non_owner.close()
    assert adapter._spawn_gating_leases == {}
    assert adapter._spawn_listeners == {}
    assert all(not listeners for listeners in device.callbacks.values())


def test_spawn_identity_failure_still_resumes_once_and_does_not_leak_renderer_resources():
    device = FakeDevice()
    adapter = FridaAdapter(timeout_seconds=0.2, frida_module=FakeFrida(device))
    producer = producer_for(device, adapter, "EXE_" + "a" * 32)
    producer.start()

    def failing_identity(pid):
        raise RuntimeError("identity lookup failed")

    producer._owned_applications = failing_identity
    device.emit_spawn(4321)
    assert device.resume_calls == [4321]
    assert adapter._attachments == {}
    assert adapter._scripts == {}
    assert adapter._renderer_process_leases == {}
    producer.close()


def test_renderer_task_lock_is_released_after_listener_and_gating_cleanup():
    device = FakeDevice()
    adapter = FridaAdapter(timeout_seconds=0.2, frida_module=FakeFrida(device))
    first = producer_for(device, adapter, "EXE_" + "a" * 32)
    second = producer_for(device, adapter, "EXE_" + "b" * 32)
    first.start()
    device.emit_spawn(4321)
    assert len(adapter._attachments) == 1

    second_started = threading.Event()
    second_error = []
    def start_second():
        try:
            second.start()
            second_started.set()
        except Exception as exc:
            second_error.append(exc)

    unregister_started = threading.Event()
    unregister_release = threading.Event()
    original_unregister = adapter.unregister_spawn_listener

    def delayed_unregister(serial, callback):
        unregister_started.set()
        assert unregister_release.wait(3), "listener cleanup was not released"
        return original_unregister(serial, callback)

    second_thread = threading.Thread(target=start_second)
    second_thread.start()
    time.sleep(0.1)
    assert not second_started.is_set()

    adapter.unregister_spawn_listener = delayed_unregister
    close_thread = threading.Thread(target=first.close)
    close_thread.start()
    assert unregister_started.wait(3)
    time.sleep(0.1)
    # Task B is genuinely waiting on the same-App Renderer task lock while A's
    # listener is still registered and A's cleanup is incomplete.
    assert second_thread.is_alive()
    assert not second_started.is_set()
    assert adapter._renderer_task_states[("serial", "com.insecureshop")] is True

    unregister_release.set()
    close_thread.join(timeout=3)
    second_thread.join(timeout=3)
    assert not close_thread.is_alive()
    assert not second_thread.is_alive()
    assert not second_error, second_error
    assert second_started.is_set()

    # A late callback to the closed Producer cannot Attach or record an event.
    spawn_count = len(first.diagnostics["spawn_events"])
    attachments = len(adapter._attachments)
    first._on_spawn(SimpleNamespace(
        identifier="com.google.android.webview:sandboxed_process0",
        pid=4321, parent=1234,
    ))
    assert len(first.diagnostics["spawn_events"]) == spawn_count
    assert len(adapter._attachments) == attachments

    disable_calls = device.disable_calls
    first.close()
    assert device.disable_calls == disable_calls
    second.close()
    assert adapter._spawn_gating_leases == {}
    assert adapter._renderer_process_leases == {}
    assert adapter._spawn_listeners == {}
    assert all(handle.destroyed and not handle.loaded for handle in adapter._scripts.values())
    assert all(attachment.status == FridaSessionState.CLOSED for attachment in adapter._attachments.values())


def test_renderer_attach_failure_cleans_leases_and_resumes_spawn():
    class AttachFailureDevice(FakeDevice):
        def attach(self, pid, **kwargs):
            raise RuntimeError("attach failed")

    device = AttachFailureDevice()
    adapter = FridaAdapter(timeout_seconds=0.2, frida_module=FakeFrida(device))
    producer = producer_for(device, adapter, "EXE_" + "a" * 32)
    producer.start()
    device.emit_spawn(4321)
    assert device.resume_calls == [4321]
    assert adapter._attachments == {}
    assert adapter._scripts == {}
    assert adapter._renderer_process_leases == {}
    assert producer.diagnostics["errors"]
    producer.close()
    assert not adapter._renderer_task_states.get(("serial", "com.insecureshop"), False)


def test_renderer_script_load_failure_cleans_session_and_resumes_spawn():
    class LoadFailureDevice(FakeDevice):
        def attach(self, pid, **kwargs):
            session = FakeSession(self, pid)
            original = session.create_script

            def create_script(source):
                script = original(source)
                def load():
                    raise RuntimeError("renderer load failed")
                script.load = load
                return script

            session.create_script = create_script
            with self.lock:
                self.sessions.append(session)
            return session

    device = LoadFailureDevice()
    adapter = FridaAdapter(timeout_seconds=0.2, frida_module=FakeFrida(device))
    producer = producer_for(device, adapter, "EXE_" + "a" * 32)
    producer.start()
    device.emit_spawn(4321)
    assert device.resume_calls == [4321]
    assert all(handle.destroyed and not handle.loaded for handle in adapter._scripts.values())
    assert all(attachment.status == FridaSessionState.CLOSED for attachment in adapter._attachments.values())
    assert adapter._renderer_process_leases == {}
    assert all(session.detached for session in device.sessions)
    producer.close()
    assert not adapter._renderer_task_states.get(("serial", "com.insecureshop"), False)


def test_renderer_producer_start_failure_does_not_leave_task_lock_listener_or_gating():
    class FailedEnableDevice(FakeDevice):
        def enable_spawn_gating(self, **kwargs):
            raise RuntimeError("enable failed")

    device = FailedEnableDevice()
    adapter = FridaAdapter(timeout_seconds=0.2, frida_module=FakeFrida(device))
    producer = producer_for(device, adapter, "EXE_" + "a" * 32)
    with pytest.raises(RuntimeEngineError):
        producer.start()
    assert all(not listeners for listeners in device.callbacks.values())
    assert adapter._spawn_listeners == {}
    assert adapter._spawn_gating_leases == {}
    assert device.disable_calls == 0
    assert not adapter._renderer_task_states.get(("serial", "com.insecureshop"), False)


def spawn_for(pid=4321):
    return SimpleNamespace(
        identifier="com.google.android.webview:sandboxed_process0",
        pid=pid, parent=1234,
    )


def test_close_before_spawn_callback_starts_prevents_resource_creation_and_is_idempotent():
    device = FakeDevice()
    adapter = FridaAdapter(timeout_seconds=0.2, frida_module=FakeFrida(device))
    producer = producer_for(device, adapter, "EXE_" + "a" * 32)
    producer.start()

    producer.close()
    assert producer._on_spawn(spawn_for()) is False
    assert adapter._attachments == {}
    assert adapter._scripts == {}
    assert adapter._renderer_process_leases == {}
    assert producer.diagnostics["spawn_events"] == []
    assert producer.diagnostics["renderers"] == []

    disable_calls = device.disable_calls
    spawn_gating_leases = dict(adapter._spawn_gating_leases)
    producer.close()
    producer.close()
    assert device.disable_calls == disable_calls
    assert adapter._spawn_gating_leases == spawn_gating_leases
    assert adapter._spawn_listeners == {}
    assert not adapter._renderer_task_states.get(("serial", "com.insecureshop"), False)


def test_close_waits_for_active_spawn_callback_and_prevents_late_resource_creation():
    device = FakeDevice()
    adapter = FridaAdapter(timeout_seconds=0.2, frida_module=FakeFrida(device))
    producer = producer_for(device, adapter, "EXE_" + "a" * 32)
    producer.start()
    identity_entered = threading.Event()
    release_identity = threading.Event()
    original_identity = producer._owned_applications

    def blocking_identity(pid):
        identity_entered.set()
        assert release_identity.wait(3), "identity lookup was not released"
        return original_identity(pid)

    producer._owned_applications = blocking_identity
    callback_result = []
    callback_thread = threading.Thread(target=lambda: callback_result.append(producer._on_spawn(spawn_for())))
    callback_thread.start()
    assert identity_entered.wait(3)

    close_requested = threading.Event()
    close_done = threading.Event()

    def close_producer():
        close_requested.set()
        producer.close()
        close_done.set()

    close_thread = threading.Thread(target=close_producer)
    close_thread.start()
    assert close_requested.wait(3)
    # close() is genuinely waiting for the already-running callback. It must not
    # clean up and expose the Renderer Task lock while this callback is active.
    assert callback_thread.is_alive()
    assert not close_done.is_set()
    assert adapter._renderer_task_states[("serial", "com.insecureshop")] is True

    release_identity.set()
    callback_thread.join(timeout=3)
    close_thread.join(timeout=3)
    assert not callback_thread.is_alive()
    assert not close_thread.is_alive()
    assert close_done.is_set()
    assert callback_result == [False]
    assert adapter._attachments == {}
    assert adapter._scripts == {}
    assert adapter._renderer_process_leases == {}
    assert producer.diagnostics["renderers"] == []
    assert adapter._spawn_listeners == {}
    assert not adapter._renderer_task_states.get(("serial", "com.insecureshop"), False)


def test_close_waits_for_failing_spawn_callback_and_still_cleans_resources():
    device = FakeDevice()
    adapter = FridaAdapter(timeout_seconds=0.2, frida_module=FakeFrida(device))
    producer = producer_for(device, adapter, "EXE_" + "a" * 32)
    producer.start()
    identity_entered = threading.Event()

    def failing_identity(pid):
        identity_entered.set()
        raise RuntimeError("identity lookup failed")

    producer._owned_applications = failing_identity
    callback_thread = threading.Thread(target=lambda: producer._on_spawn(spawn_for()))
    callback_thread.start()
    assert identity_entered.wait(3)
    close_done = threading.Event()
    close_thread = threading.Thread(target=lambda: (producer.close(), close_done.set()))
    close_thread.start()
    callback_thread.join(timeout=3)
    close_thread.join(timeout=3)
    assert not callback_thread.is_alive()
    assert not close_thread.is_alive()
    assert close_done.is_set()
    assert adapter._attachments == {}
    assert adapter._scripts == {}
    assert adapter._renderer_process_leases == {}
    assert adapter._spawn_listeners == {}
    assert not adapter._renderer_task_states.get(("serial", "com.insecureshop"), False)
    assert any(item["stage"] == "identity" for item in producer.diagnostics["errors"])


def test_repeated_close_does_not_release_another_producer_spawn_gating_lease():
    device = FakeDevice()
    adapter = FridaAdapter(timeout_seconds=0.2, frida_module=FakeFrida(device))
    first = producer_for(device, adapter, "EXE_" + "a" * 32)
    first.start()
    first.close()

    second = producer_for(device, adapter, "EXE_" + "b" * 32)
    second.start()
    assert adapter._spawn_gating_leases == {"serial": 1}
    disable_calls = device.disable_calls

    first.close()
    first.close()
    assert adapter._spawn_gating_leases == {"serial": 1}
    assert device.disable_calls == disable_calls
    assert adapter._renderer_task_states[("serial", "com.insecureshop")] is True

    second.close()
    assert adapter._spawn_gating_leases == {}
    assert adapter._spawn_listeners == {}
    assert not adapter._renderer_task_states.get(("serial", "com.insecureshop"), False)


def test_single_app_producer_handles_multiple_renderer_pids_and_closes_all():
    device = FakeDevice()
    device.processes.append(SimpleNamespace(
        pid=4322, name="com.google.android.webview:sandboxed_process0",
        parameters={"applications": ["com.insecureshop"]},
    ))
    adapter = FridaAdapter(timeout_seconds=0.2, frida_module=FakeFrida(device))
    producer = producer_for(device, adapter, "EXE_" + "a" * 32)
    producer.start()
    assert producer._on_spawn(spawn_for(4321)) is True
    assert producer._on_spawn(spawn_for(4322)) is True
    assert adapter._renderer_process_leases == {("serial", 4321): producer.execution_id, ("serial", 4322): producer.execution_id}
    assert len(adapter._scripts) == 2
    assert len(adapter._attachments) == 2
    assert device.resume_calls == [4321, 4322]

    producer.close()
    assert adapter._renderer_process_leases == {}
    assert adapter._spawn_gating_leases == {}
    assert adapter._spawn_listeners == {}
    assert all(handle.destroyed and not handle.loaded for handle in adapter._scripts.values())
    assert all(attachment.status == FridaSessionState.CLOSED for attachment in adapter._attachments.values())


def test_multi_renderer_request_binding_and_single_actual_observation():
    device = FakeDevice()
    device.processes.append(SimpleNamespace(
        pid=4322, name="com.google.android.webview:sandboxed_process0",
        parameters={"applications": ["com.insecureshop"]},
    ))
    adapter = FridaAdapter(timeout_seconds=0.2, frida_module=FakeFrida(device))
    producer = producer_for(device, adapter, "EXE_" + "a" * 32)
    producer.start()
    assert producer._on_spawn(spawn_for(4321)) is True
    assert producer._on_spawn(spawn_for(4322)) is True

    common = {
        "fixture_id": producer.binding["file_access_fixture"]["fixture_id"],
        "scenario": "SAME_ORIGIN",
        "dispatch_id": producer.binding["dispatch_id"],
        "resource_uri": "file:///data/user/0/com.insecureshop/cache/phase3f2/fixture/canary.txt",
    }
    assert producer.bind_request(common) is True
    scripts = list(adapter._scripts.values())
    assert len(scripts) == 2
    # The actual Renderer emits a bound event only when it opens the Canary.
    actual = scripts[0].script
    actual.callbacks["message"]({"type": "send", "payload": {
        "type": "file_access_renderer_bound", "binding": producer.binding,
        "fixture_id": common["fixture_id"], "request_id": "RFA_" + "a" * 32,
    }}, None)
    actual.callbacks["message"]({"type": "send", "payload": {
        "type": "file_access_renderer_observation", "binding": producer.binding,
        "fixture_id": common["fixture_id"], "renderer_result": "ALLOWED",
        "renderer_evidence": True, "request_id": "RFA_" + "a" * 32,
    }}, None)
    assert sum(renderer["bound"] for renderer in producer._renderers.values()) == 1
    assert producer.bind_request(common) is False
    assert any(item["stage"] == "bind" for item in producer.diagnostics["errors"])
    producer.close()
    assert adapter._renderer_process_leases == {}
    assert all(handle.destroyed and not handle.loaded for handle in adapter._scripts.values())


def test_concurrent_close_waits_for_first_close_and_is_notified():
    device = FakeDevice()
    adapter = FridaAdapter(timeout_seconds=0.2, frida_module=FakeFrida(device))
    producer = producer_for(device, adapter, "EXE_" + "a" * 32)
    producer.start()
    unregister_entered = threading.Event()
    release_unregister = threading.Event()
    original_unregister = adapter.unregister_spawn_listener

    def delayed_unregister(serial, callback):
        unregister_entered.set()
        assert release_unregister.wait(3), "listener cleanup was not released"
        return original_unregister(serial, callback)

    adapter.unregister_spawn_listener = delayed_unregister
    first_done = threading.Event()
    first_error = []

    def first_close():
        try:
            producer.close()
        except Exception as exc:
            first_error.append(exc)
        finally:
            first_done.set()

    first = threading.Thread(target=first_close)
    first.start()
    assert unregister_entered.wait(3)
    second_started = time.monotonic()
    second_returned = threading.Event()

    def second_close():
        producer.close()
        second_returned.set()

    second = threading.Thread(target=second_close)
    second.start()
    time.sleep(0.1)
    assert not second_returned.is_set()

    release_unregister.set()
    first.join(timeout=3)
    second.join(timeout=3)
    assert first_done.is_set()
    assert second_returned.is_set()
    assert not first_error, first_error
    assert time.monotonic() - second_started < 2
    assert adapter._spawn_listeners == {}
    assert adapter._spawn_gating_leases == {}
    assert not adapter._renderer_task_states.get(("serial", "com.insecureshop"), False)

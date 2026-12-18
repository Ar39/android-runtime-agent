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
    def __init__(self):
        self.callbacks = {}
        self.loaded = False
        self.destroyed = False
        self.exports_sync = SimpleNamespace(bind_request=lambda value: True)

    def on(self, signal, callback):
        self.callbacks[signal] = callback

    def load(self):
        self.loaded = True

    def unload(self):
        self.destroyed = True
        callback = self.callbacks.get("destroyed")
        if callback:
            callback()


class FakeSession:
    def __init__(self):
        self.callbacks = {}
        self.detached = False

    def on(self, signal, callback):
        self.callbacks[signal] = callback

    def create_script(self, source):
        assert "spawn-added" not in source
        return FakeScript()

    def detach(self):
        self.detached = True


class FakeDevice:
    def __init__(self):
        self.id = "serial"
        self.is_lost = False
        self.callbacks = {}
        self.sessions = []
        self.processes = [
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
        self.lock = threading.RLock()

    def query_system_parameters(self, **kwargs):
        return self.parameters

    def enumerate_processes(self, **kwargs):
        return list(self.processes)

    def attach(self, pid, **kwargs):
        session = FakeSession()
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


def contract_for(execution_id):
    target = TaskTarget(
        device_serial="serial", package_name="com.insecureshop",
        process_name="com.insecureshop", pid=1234,
        process_identity="pi.v1.main",
    )
    source = "send({type: 'renderer_fixture'});"
    return FridaScriptContract(
        script_id="SCR_" + "a" * 32, script_version=1, source=source,
        purpose="test renderer producer", capabilities=[],
        expected_observations=["renderer_fixture"], metadata={
            "active_delivery_binding": {
                "validation_id": "VAL_" + "a" * 32,
                "task_id": "TASK_" + "a" * 32,
                "session_id": "SES_" + "a" * 32,
                "dispatch_id": "DSP_" + "a" * 32,
                "file_access_fixture": {
                    "fixture_id": "FXF_" + "a" * 24, "scenario": "SAME_ORIGIN",
                },
            },
        },
        task_id="TASK_" + "b" * 32, session_id="SES_" + "b" * 32,
        target=target, script_hash=compute_script_hash(source), timeout=5,
    )


def producer_for(device, adapter, execution_id):
    devices = SimpleNamespace(
        frida=adapter,
        get_process_identity=lambda serial, package, process, pid: "pi.v1.renderer",
    )
    return RendererEvidenceProducer(devices, contract_for(execution_id), execution_id, lambda message: None)


def test_renderer_tasks_for_one_app_are_coordinated_and_duplicate_spawns_do_not_resume():
    device = FakeDevice()
    adapter = FridaAdapter(timeout_seconds=0.2, frida_module=FakeFrida(device))
    first = producer_for(device, adapter, "EXE_" + "a" * 32)
    second = producer_for(device, adapter, "EXE_" + "b" * 32)
    first.start()
    spawn = SimpleNamespace(
        identifier="com.google.android.webview:sandboxed_process0",
        pid=4321, parent=1234,
    )
    first._on_spawn(spawn)
    first._on_spawn(spawn)
    assert len(adapter._attachments) == 1
    assert len(adapter._scripts) == 1
    assert len(adapter._renderer_process_leases) == 1
    assert device.resume_calls == [4321]

    second_started = threading.Event()
    second_error = []

    def start_second():
        try:
            second.start()
            second_started.set()
        except Exception as exc:  # pragma: no cover - surfaced by assertions below
            second_error.append(exc)

    thread = threading.Thread(target=start_second)
    thread.start()
    time.sleep(0.1)
    assert thread.is_alive()
    assert not second_started.is_set()
    assert len(adapter._attachments) == 1

    first.close()
    thread.join(timeout=3)
    assert not thread.is_alive()
    assert not second_error, second_error
    assert second_started.is_set()
    second._on_spawn(spawn)
    assert len(adapter._attachments) == 2
    assert len(adapter._scripts) == 2
    assert len(adapter._renderer_process_leases) == 1

    second.close()
    assert adapter._spawn_gating_leases == {}
    assert adapter._renderer_process_leases == {}
    assert all(handle.destroyed and not handle.loaded for handle in adapter._scripts.values())
    assert all(attachment.status == FridaSessionState.CLOSED for attachment in adapter._attachments.values())
    assert all(session.detached for session in device.sessions)
    assert device.resume_calls == [4321, 4321]
    assert device.enable_calls == 2
    assert device.disable_calls == 2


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
    assert adapter._spawn_gating_leases == {}
    assert device.disable_calls == 0
    assert not adapter._renderer_task_states.get(("serial", "com.insecureshop"), False)

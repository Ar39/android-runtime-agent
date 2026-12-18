from __future__ import annotations

import json
import re
import threading
import time
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from android_runtime.adapters.frida_adapter import FridaAdapter
from android_runtime.models import RuntimeSession, SessionState
from android_runtime.scripts.evidence import ScriptEvidenceCollector
from android_runtime.scripts.executor import ScriptExecutor
from android_runtime.scripts.models import compute_script_hash
from android_runtime.scripts.validator import ScriptValidator
from android_runtime.tasks.manager import TaskManager
from android_runtime.tasks.models import RuntimeTask, TaskStatus, TaskTarget, TaskType
from android_runtime.tasks.validator import TaskValidator


class FakeCancellable:
    def cancel(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None


class MainScript:
    def __init__(self, marker, controller, device):
        self.marker = marker
        self.controller = controller
        self.device = device
        self.callbacks = {}
        self.loaded = False
        self.destroyed = False
        self.exports_sync = SimpleNamespace(bind_request=self._bind_request)

    def _bind_request(self, request_id):
        request = dict(self.controller["fixture_request"])
        request["request_id"] = request_id
        request["request_uri"] = request["resource_uri"] + "?request_id=" + request_id
        return request

    def on(self, signal, callback):
        self.callbacks[signal] = callback

    def _send(self, payload):
        self.callbacks["message"]({"type": "send", "payload": payload}, None)

    def load(self):
        self.loaded = True
        barrier = self.controller.get("create_barrier")
        if barrier is not None:
            barrier.wait(3)
        if not self.controller.get("suppress_first_spawn", False) or self.marker != "hook-fail":
            pid = self.controller["spawn_pid"][self.marker]
            self.device.emit_spawn(pid)
            if self.controller.get("duplicate_spawn", False) and self.marker == "first":
                self.device.emit_spawn(pid)
        self.controller["started"][self.marker].set()
        self._send({"type": "hooks_installed"})
        fixture_request = self.controller.get("fixture_request")
        if fixture_request is not None:
            def send_fixture_and_complete():
                self._send({"type": "file_access_fixture_ready", "fixture_id": fixture_request["fixture_id"], "request": fixture_request})
                self._send({"type": "runtime_task_complete"})
            threading.Timer(0.1, send_fixture_and_complete).start()
            return
        waiter = self.controller["waiters"].get(self.marker)
        if waiter is not None:
            assert waiter.wait(3), f"main script {self.marker} was not released"
        self._send({"type": "runtime_task_complete"})

    def unload(self):
        self.destroyed = True
        callback = self.callbacks.get("destroyed")
        if callback:
            callback()


class RendererScript:
    def __init__(self, source, device):
        match = re.search(r"^const configuration = (.+);$", source, re.MULTILINE)
        assert match is not None
        self.configuration = json.loads(match.group(1))
        self.device = device
        self.callbacks = {}
        self.loaded = False
        self.destroyed = False
        self.exports_sync = SimpleNamespace(bind_request=self._bind_request)

    def _bind_request(self, value):
        if self.device.controller.get("renderer_bind_failure"):
            raise RuntimeError("injected renderer bind failure")
        return True

    def on(self, signal, callback):
        self.callbacks[signal] = callback

    def load(self):
        self.loaded = True
        self.device.log.append(f"renderer_load:{self.configuration['pid']}")
        config = self.configuration
        binding = config["binding"]
        self.callbacks["message"]({"type": "send", "payload": {
            "type": "file_access_renderer_ready",
            "binding": binding,
            "fixture_id": binding["file_access_fixture"]["fixture_id"],
            "execution_id": config["execution_id"],
            "process_identity": config["process_identity"],
            "source_process": {
                "pid": self.configuration["pid"],
                "name": config["process_name"],
                "arch": "arm64",
                "platform": "linux",
                "applications": config["applications"],
            },
            "hook": "chromium.renderer.CanaryAccess",
            "hook_identities": {
                "openat": f"native://openat@0x1234/pid/{self.configuration['pid']}",
            },
            "observation_timestamp": datetime.now(timezone.utc).isoformat(),
        }}, None)

    def unload(self):
        self.destroyed = True
        callback = self.callbacks.get("destroyed")
        if callback:
            callback()


class FakeSession:
    def __init__(self, device):
        self.device = device
        self.callbacks = {}
        self.detached = False

    def on(self, signal, callback):
        self.callbacks[signal] = callback

    def create_script(self, source):
        if "file_access_renderer_ready" in source:
            return RendererScript(source, self.device)
        marker = re.search(r"/\* (first|second|app-a|app-b|hook-fail) \*/", source)
        assert marker is not None, source
        marker = marker.group(1)
        gate = self.device.controller.get("allow_second")
        if marker == "second" and gate is not None:
            assert gate.wait(3), "second Task was not allowed to enter Script creation"
        self.device.controller.setdefault("created", {}).setdefault(marker, threading.Event()).set()
        return MainScript(marker, self.device.controller, self.device)

    def detach(self):
        self.detached = True


class FakeDevice:
    def __init__(self):
        self.id = "serial"
        self.is_lost = False
        self.callbacks = {}
        self.sessions = []
        self.processes = []
        self.parameters = {"frida_version": "17.0.0"}
        self.enable_calls = 0
        self.disable_calls = 0
        self.enable_failures_remaining = 0
        self.resume_calls = []
        self.attach_calls = {}
        self.renderer_pid = 4321
        self.current_spawn_pid = None
        self.log = []
        self.controller = {}
        self.lock = threading.RLock()

    def query_system_parameters(self, **kwargs):
        return self.parameters

    def enumerate_processes(self, **kwargs):
        return list(self.processes)

    def attach(self, pid, **kwargs):
        session = FakeSession(self)
        with self.lock:
            self.sessions.append(session)
            self.attach_calls[pid] = self.attach_calls.get(pid, 0) + 1
        return session

    def on(self, signal, callback):
        with self.lock:
            self.callbacks.setdefault(signal, []).append(callback)

    def off(self, signal, callback):
        with self.lock:
            self.callbacks.get(signal, []).remove(callback)

    def enable_spawn_gating(self, **kwargs):
        with self.lock:
            if self.enable_failures_remaining:
                self.enable_failures_remaining -= 1
                raise RuntimeError("injected enable failure")
            self.enable_calls += 1

    def disable_spawn_gating(self, **kwargs):
        with self.lock:
            self.disable_calls += 1

    def resume(self, pid, **kwargs):
        with self.lock:
            self.resume_calls.append(pid)
            self.log.append(f"resume:{pid}")

    def emit_spawn(self, pid):
        process = next(item for item in self.processes if item.pid == pid)
        spawn = SimpleNamespace(
            identifier=process.name, pid=pid, parent=1234,
        )
        self.current_spawn_pid = pid
        self.log.append(f"spawn:{pid}")
        for callback in list(self.callbacks.get("spawn-added", [])):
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


def add_process(device, pid, name, applications=None):
    device.processes.append(SimpleNamespace(
        pid=pid, name=name, parameters={"applications": applications or []},
    ))


def binding_for(task_id, session_id, fixture_id):
    return {
        "validation_id": "VAL_" + task_id[5:37],
        "task_id": task_id,
        "session_id": session_id,
        "dispatch_id": "DSP_" + task_id[5:37],
        "file_access_fixture": {
            "fixture_id": fixture_id, "scenario": "SAME_ORIGIN",
        },
    }


def build_harness(tmp_path, packages, *, mode="same_app", workers=4):
    device = FakeDevice()
    sessions_by_id = {}
    targets = {}
    for index, package in enumerate(packages):
        main_pid = 1200 + index
        renderer_pid = 4300 + index
        add_process(device, main_pid, package)
        add_process(
            device, renderer_pid,
            "com.google.android.webview:sandboxed_process0",
            applications=[package],
        )
        targets[package] = {
            "main_pid": main_pid, "renderer_pid": renderer_pid,
            "session_id": "SES_" + chr(ord("a") + index) * 32,
        }
    adapter = FridaAdapter(timeout_seconds=0.2, frida_module=FakeFrida(device))
    sessions = Mock()
    for package, item in targets.items():
        attachment = adapter.attach_process("serial", item["main_pid"])
        session = RuntimeSession(
            session_id=item["session_id"], device_serial="serial",
            package_name=package, process_name=package, pid=item["main_pid"],
            process_identity=f"pi.v1.{package.replace('.', '-')}",
            android_version="13", frida_attachment_id=attachment.attachment_id,
            status=SessionState.ATTACHED,
        )
        sessions_by_id[session.session_id] = session
    sessions.get_session.side_effect = lambda session_id, refresh=False: sessions_by_id[session_id]
    devices = SimpleNamespace(
        frida=adapter,
        get_frida_session_status=adapter.get_session_status,
        create_script=adapter.create_script,
        load_script=adapter.load_script,
        unload_script=adapter.unload_script,
        get_script_runtime_status=adapter.get_script_runtime_status,
        get_process_identity=lambda serial, package, process, pid: f"pi.v1.renderer-{pid}",
    )
    evidence = ScriptEvidenceCollector(tmp_path / "evidence")
    executor = ScriptExecutor(
        sessions, devices, ScriptValidator(), evidence,
        session_poll_seconds=0.02,
    )
    manager = TaskManager(
        sessions, devices, Mock(), executor, ScriptValidator(), evidence,
        tmp_path / "tasks", max_workers=workers, validator=TaskValidator(sessions, devices),
    )
    return device, adapter, sessions, executor, manager, targets


def add_second_session(adapter, sessions, package, target, session_id):
    attachment = adapter.attach_process("serial", target["main_pid"])
    session = RuntimeSession(
        session_id=session_id, device_serial="serial",
        package_name=package, process_name=package, pid=target["main_pid"],
        process_identity=f"pi.v1.{package.replace('.', '-')}",
        android_version="13", frida_attachment_id=attachment.attachment_id,
        status=SessionState.ATTACHED,
    )
    original = sessions.get_session.side_effect

    def get_session(value, refresh=False):
        if value == session_id:
            return session
        return original(value, refresh=refresh)

    sessions.get_session.side_effect = get_session


def make_task(package, target, marker, *, session_id=None, timeout=5):
    task_id = "TASK_" + f"{abs(hash((package, marker, session_id))):032x}"[-32:]
    actual_session = session_id or target["session_id"]
    source = f"/* {marker} */\nsend({{type: 'hooks_installed'}});\nsend({{type: 'runtime_task_complete'}});"
    binding = binding_for(task_id, actual_session, "FXF_" + marker.ljust(24, "a")[:24])
    return RuntimeTask(
        task_id=task_id,
        task_type=TaskType.FRIDA_SCRIPT_EXECUTE,
        session_id=actual_session,
        target=TaskTarget(
            device_serial="serial", package_name=package,
            process_name=package, pid=target["main_pid"],
            process_identity=f"pi.v1.{package.replace('.', '-')}",
        ),
        parameters={
            "script_version": 1,
            "source": source,
            "purpose": "Concurrent controlled Renderer fixture observation",
            "expected_observations": ["hooks_installed", "file_access_renderer_ready"],
            "metadata": {
                "controlled_file_access_fixture": True,
                "active_delivery_binding": binding,
            },
        },
        timeout=timeout,
        metadata={},
    )


def wait_created(device, marker, timeout=3):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        event = device.controller.get("created", {}).get(marker)
        if event is not None and event.wait(0.01):
            return
        time.sleep(0.01)
    raise AssertionError(f"main script {marker} was not created")


def evidence_types(manager, result):
    evidence = manager.get_script_evidence(result.script_execution_id)
    return [message.payload.get("type") for message in evidence.frida_messages]


def test_task_manager_coordinates_same_app_renderer_tasks_and_each_gets_evidence(tmp_path):
    package = "com.same.app"
    device, adapter, sessions, executor, manager, targets = build_harness(
        tmp_path, [package], workers=2,
    )
    target = targets[package]
    second_session_id = "SES_" + "b" * 32
    first = make_task(package, target, "first", timeout=10)
    second = make_task(package, target, "second", session_id=second_session_id, timeout=10)
    add_second_session(adapter, sessions, package, target, second_session_id)
    device.controller = {
        "spawn_pid": {"first": target["renderer_pid"], "second": target["renderer_pid"]},
        "created": {},
        "started": {"first": threading.Event(), "second": threading.Event()},
        "waiters": {"first": threading.Event(), "second": threading.Event()},
        "duplicate_spawn": True,
    }
    first_result = manager.submit_task(first)
    second_result = manager.submit_task(second)
    # Both Tasks have real worker threads and both have reached Script creation.
    wait_created(device, "first")
    wait_created(device, "second")
    deadline = time.monotonic() + 3
    holder = None
    while time.monotonic() < deadline:
        if device.controller["started"]["first"].is_set():
            holder = "first"
            break
        if device.controller["started"]["second"].is_set():
            holder = "second"
            break
        time.sleep(0.01)
    assert holder is not None
    other = "second" if holder == "first" else "first"
    time.sleep(0.1)
    # The other Task is blocked at the same-App Renderer task lock, not merely
    # queued by a one-worker TaskManager.
    assert not device.controller["started"][other].is_set()
    assert device.attach_calls[target["renderer_pid"]] == 1
    assert device.resume_calls == [target["renderer_pid"]]

    device.controller["waiters"][holder].set()
    tasks = {"first": first, "second": second}
    results = {"first": first_result, "second": second_result}
    holder_final = manager.wait_task(results[holder].task_id, timeout=5)
    assert device.controller["started"][other].wait(5)
    device.controller["waiters"][other].set()
    other_final = manager.wait_task(results[other].task_id, timeout=5)
    first_final = holder_final if holder == "first" else other_final
    second_final = other_final if holder == "first" else holder_final
    assert first_final.status == TaskStatus.SUCCEEDED, first_final.model_dump(mode="json")
    assert second_final.status == TaskStatus.SUCCEEDED, second_final.model_dump(mode="json")
    assert "file_access_renderer_ready" in evidence_types(manager, first_final)
    assert "file_access_renderer_ready" in evidence_types(manager, second_final)
    assert first_final.script_execution_id != second_final.script_execution_id
    assert device.attach_calls[target["renderer_pid"]] == 2
    assert device.resume_calls == [target["renderer_pid"], target["renderer_pid"]]
    assert adapter._spawn_gating_leases == {}
    assert adapter._renderer_process_leases == {}
    manager.shutdown()


def test_different_apps_run_in_parallel_without_cross_attribution(tmp_path):
    packages = ["com.app.a", "com.app.b"]
    device, adapter, sessions, _, manager, targets = build_harness(
        tmp_path, packages, mode="different_apps",
    )
    device.controller = {
        "spawn_pid": {
            "app-a": targets[packages[0]]["renderer_pid"],
            "app-b": targets[packages[1]]["renderer_pid"],
        },
        "started": {"app-a": threading.Event(), "app-b": threading.Event()},
        "waiters": {
            "app-a": threading.Event(), "app-b": threading.Event(),
        },
        "create_barrier": threading.Barrier(2),
    }
    first = make_task(packages[0], targets[packages[0]], "app-a")
    second = make_task(packages[1], targets[packages[1]], "app-b")
    first_result = manager.submit_task(first)
    second_result = manager.submit_task(second)
    assert device.controller["started"]["app-a"].wait(3)
    assert device.controller["started"]["app-b"].wait(3)
    assert device.attach_calls[targets[packages[0]]["renderer_pid"]] == 1
    assert device.attach_calls[targets[packages[1]]["renderer_pid"]] == 1
    assert adapter._spawn_gating_leases == {"serial": 2}
    first_pid = targets[packages[0]]["renderer_pid"]
    second_pid = targets[packages[1]]["renderer_pid"]
    first_load = device.log.index(f"renderer_load:{first_pid}")
    first_resume = device.log.index(f"resume:{first_pid}")
    second_load = device.log.index(f"renderer_load:{second_pid}")
    second_resume = device.log.index(f"resume:{second_pid}")
    assert device.log.index(f"spawn:{first_pid}") < first_load < first_resume
    assert device.log.index(f"spawn:{second_pid}") < second_load < second_resume

    for event in device.controller["waiters"].values():
        event.set()
    first_final = manager.wait_task(first_result.task_id, timeout=5)
    second_final = manager.wait_task(second_result.task_id, timeout=5)
    assert first_final.status == TaskStatus.SUCCEEDED
    assert second_final.status == TaskStatus.SUCCEEDED
    first_types = evidence_types(manager, first_final)
    second_types = evidence_types(manager, second_final)
    assert "file_access_renderer_ready" in first_types
    assert "file_access_renderer_ready" in second_types
    first_evidence = manager.get_script_evidence(first_final.script_execution_id)
    second_evidence = manager.get_script_evidence(second_final.script_execution_id)
    assert first_evidence.package_name == packages[0]
    assert second_evidence.package_name == packages[1]
    assert first_evidence.frida_messages[1].payload["binding"]["file_access_fixture"]["fixture_id"].startswith("FXF_app-")
    assert second_evidence.frida_messages[1].payload["binding"]["file_access_fixture"]["fixture_id"].startswith("FXF_app-")
    assert adapter._spawn_gating_leases == {}
    assert adapter._renderer_process_leases == {}
    manager.shutdown()


def test_one_renderer_hook_failure_does_not_break_the_next_task(tmp_path):
    package = "com.recovery.app"
    device, adapter, sessions, executor, manager, targets = build_harness(
        tmp_path, [package], workers=2,
    )
    target = targets[package]
    second_session_id = "SES_" + "c" * 32
    first = make_task(package, target, "hook-fail", timeout=10)
    second = make_task(package, target, "second", session_id=second_session_id, timeout=10)
    add_second_session(adapter, sessions, package, target, second_session_id)
    device.controller = {
        "spawn_pid": {
            "hook-fail": target["renderer_pid"],
            "second": target["renderer_pid"],
        },
        "started": {"hook-fail": threading.Event(), "second": threading.Event()},
        "waiters": {},
        "suppress_first_spawn": True,
        "allow_second": threading.Event(),
    }
    device.enable_failures_remaining = 1
    first_result = manager.submit_task(first)
    second_result = manager.submit_task(second)
    assert device.controller["started"]["hook-fail"].wait(5)
    device.controller["allow_second"].set()
    first_final = manager.wait_task(first_result.task_id, timeout=5)
    second_final = manager.wait_task(second_result.task_id, timeout=5)
    assert first_final.status == TaskStatus.SUCCEEDED, first_final.model_dump(mode="json")
    assert second_final.status == TaskStatus.SUCCEEDED, second_final.model_dump(mode="json")
    assert "file_access_renderer_ready" not in evidence_types(manager, first_final)
    assert "file_access_renderer_ready" in evidence_types(manager, second_final)
    diagnostics = executor.get_renderer_diagnostics(first_final.script_execution_id)
    assert diagnostics["status"] == "DEGRADED"
    assert diagnostics["errors"]
    assert any("injected enable failure" in item.get("detail", "") for item in diagnostics["errors"])
    assert adapter._spawn_gating_leases == {}
    assert adapter._renderer_process_leases == {}
    assert not adapter._renderer_task_states.get(("serial", package), False)
    manager.shutdown()



def test_renderer_request_binding_failure_is_recorded_and_does_not_continue_silently(tmp_path):
    package = "com.bind.failure.app"
    device, adapter, sessions, executor, manager, targets = build_harness(tmp_path, [package])
    target = targets[package]
    task = make_task(package, target, "first", timeout=10)
    fixture_request = {
        "fixture_id": "FXF_firstaaaaaaaaaaaaaaaaaaaa",
        "scenario": "SAME_ORIGIN",
        "webview_instance_id": "wv-1",
        "resource_uri": f"file:///data/user/0/{package}/cache/phase3f2/FXF_first/canary.txt",
    }
    task.parameters["source"] = (
        "/* first */\n"
        "send({type: 'hooks_installed'});\n"
        f"send({{type: 'file_access_fixture_ready', fixture_id: {json.dumps(fixture_request['fixture_id'])}, "
        f"request: {json.dumps(fixture_request)}}});\n"
        "send({type: 'runtime_task_complete'});"
    )
    device.controller = {
        "spawn_pid": {"first": target["renderer_pid"]},
        "created": {},
        "started": {"first": threading.Event()},
        "waiters": {},
        "fixture_request": fixture_request,
        "renderer_bind_failure": True,
    }
    result = manager.submit_task(task)
    final = manager.wait_task(result.task_id, timeout=5)
    assert final.status == TaskStatus.SUCCEEDED, final.model_dump(mode="json")
    types = evidence_types(manager, final)
    assert "file_access_renderer_ready" in types
    assert "file_access_error" in types
    diagnostics = executor.get_renderer_diagnostics(final.script_execution_id)
    assert any(item["stage"] == "bind" for item in diagnostics["errors"])
    assert adapter._renderer_process_leases == {}
    assert adapter._spawn_gating_leases == {}
    manager.shutdown()

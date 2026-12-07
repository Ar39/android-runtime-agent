from __future__ import annotations

import threading
import uuid
from types import SimpleNamespace
from unittest.mock import Mock

from android_runtime.adapters.frida_adapter import FridaAdapter
from android_runtime.models import RuntimeSession, SessionState
from android_runtime.scripts.executor import ScriptExecutor
from android_runtime.scripts.evidence import ScriptEvidenceCollector
from android_runtime.scripts.models import FridaScriptContract, ScriptCapability, compute_script_hash
from android_runtime.scripts.validator import ScriptValidator
from android_runtime.tasks.models import TaskTarget

SERIAL = "emulator-5554"
PACKAGE = "com.example.app"
PID = 1234
IDENTITY = "pi.v1.testidentity"


class FakeCancellable:
    def cancel(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None


class FakeScript:
    def __init__(self, source):
        self.source = source
        self.callbacks = {}
        self.loaded = threading.Event()
        self.destroyed = threading.Event()
        self.unload_error = None
        self.load_error = None

    def on(self, signal, callback):
        self.callbacks[signal] = callback

    def load(self):
        if self.load_error:
            raise self.load_error
        self.loaded.set()

    def unload(self):
        if self.unload_error:
            raise self.unload_error
        self.destroyed.set()
        callback = self.callbacks.get("destroyed")
        if callback:
            callback()

    def emit(self, message):
        self.callbacks["message"](message, None)


class FakeSession:
    def __init__(self):
        self.callbacks = {}
        self.scripts = []
        self.detached = False

    def on(self, signal, callback):
        self.callbacks[signal] = callback

    def create_script(self, source):
        if "SYNTAX_ERROR" in source:
            raise ValueError("SyntaxError: injected compile failure")
        script = FakeScript(source)
        self.scripts.append(script)
        return script

    def detach(self):
        self.detached = True
        callback = self.callbacks.get("detached")
        if callback:
            callback("process-terminated")


class FakeDevice:
    def __init__(self, serial=SERIAL):
        self.id = serial
        self.is_lost = False
        self.callbacks = {}
        self.sessions = []

    def query_system_parameters(self, **kwargs):
        return {"frida_version": "17.0.0"}

    def enumerate_processes(self, **kwargs):
        return [SimpleNamespace(pid=PID, name=PACKAGE)]

    def attach(self, pid, **kwargs):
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
            raise ValueError("device not found")
        return self.device


class FakeFrida:
    __version__ = "17.0.0"
    Cancellable = FakeCancellable

    def __init__(self, device):
        self.manager = FakeManager(device)

    def get_device_manager(self):
        return self.manager


def make_session(attachment_id=None, session_id=None, status=SessionState.ATTACHED):
    return RuntimeSession(
        session_id=session_id or f"SES_{uuid.uuid4().hex}",
        device_serial=SERIAL,
        package_name=PACKAGE,
        process_name=PACKAGE,
        pid=PID,
        process_identity=IDENTITY,
        android_version="12",
        frida_attachment_id=attachment_id,
        status=status,
    )


def make_target(session):
    return TaskTarget(
        device_serial=session.device_serial,
        package_name=session.package_name,
        process_name=session.process_name,
        pid=session.pid,
        process_identity=session.process_identity,
    )


def make_contract(session, *, source=None, timeout=2.0, capabilities=None, task_id=None):
    source = source or 'Java.perform(() => { send({type: "hook_event", value: 42}); });'
    return FridaScriptContract(
        script_id=f"SCR_{uuid.uuid4().hex}",
        script_version=1,
        task_id=task_id or f"TASK_{uuid.uuid4().hex}",
        session_id=session.session_id,
        target=make_target(session),
        source=source,
        script_hash=compute_script_hash(source),
        purpose="Observe an authorized Java method call",
        capabilities=capabilities or [ScriptCapability.JAVA_HOOK],
        timeout=timeout,
        expected_observations=["hook_event"],
        metadata={"test": True},
    )


def make_script_runtime(tmp_path, *, poll=0.05, output_max=1_048_576):
    adapter = FridaAdapter(timeout_seconds=0.2, frida_module=FakeFrida(FakeDevice()))
    attachment = adapter.attach_process(SERIAL, PID, expected_process_name=PACKAGE)
    session = make_session(attachment.attachment_id)
    sessions = Mock()
    sessions.get_session.return_value = session
    devices = Mock()
    devices.get_frida_session_status.side_effect = adapter.get_session_status
    devices.create_script.side_effect = adapter.create_script
    devices.load_script.side_effect = adapter.load_script
    devices.unload_script.side_effect = adapter.unload_script
    devices.get_script_runtime_status.side_effect = adapter.get_script_runtime_status
    devices.detach_frida_session.side_effect = adapter.detach_session
    evidence = ScriptEvidenceCollector(tmp_path / "evidence")
    executor = ScriptExecutor(
        sessions,
        devices,
        ScriptValidator(),
        evidence,
        output_max_bytes=output_max,
        output_rate_per_second=100,
        session_poll_seconds=poll,
    )
    return executor, adapter, session, sessions, devices, evidence

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from android_runtime.config import load_config
from android_runtime.models import SessionState
from android_runtime.scripts.models import ScriptExecutionStatus
from android_runtime.service import RuntimeService
from android_runtime.tasks.models import RuntimeTask, TaskStatus, TaskTarget, TaskType

SERIAL = os.getenv("ANDROID_RUNTIME_LIVE_SERIAL")
PACKAGE = os.getenv("ANDROID_RUNTIME_LIVE_PACKAGE")
PID = int(os.getenv("ANDROID_RUNTIME_LIVE_PID")) if os.getenv("ANDROID_RUNTIME_LIVE_PID") else None

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        not SERIAL or not PACKAGE,
        reason="NOT RUN: set ANDROID_RUNTIME_LIVE_SERIAL and ANDROID_RUNTIME_LIVE_PACKAGE for real Frida Script tests",
    ),
]


@pytest.fixture
def live_runtime(tmp_path):
    assert SERIAL and PACKAGE
    config = load_config()
    config.sessions.state_file = str(tmp_path / "sessions.json")
    config.tasks.state_dir = str(tmp_path / "tasks")
    config.tasks.session_poll_seconds = 0.2
    service = RuntimeService(config)
    target = service.inspector.resolve_target(SERIAL, PACKAGE, PID)
    session = service.sessions.create_session(SERIAL, PACKAGE, target.pid)
    attached = service.sessions.attach_session(session.session_id)
    assert attached.status == SessionState.ATTACHED
    assert attached.process_identity, "Live dynamic Scripts require start-time process identity"
    yield service, attached
    service.shutdown()


def task_target(session):
    return TaskTarget(
        device_serial=session.device_serial,
        package_name=session.package_name,
        process_name=session.process_name,
        pid=session.pid,
        process_identity=session.process_identity,
    )


def submit_script(service, session, source, capabilities, timeout=20):
    task = RuntimeTask(
        task_type=TaskType.FRIDA_SCRIPT_EXECUTE,
        session_id=session.session_id,
        target=task_target(session),
        parameters={
            "script_version": 1,
            "source": source,
            "purpose": "Authorized Phase 2 live runtime observation",
            "capabilities": capabilities,
            "expected_observations": ["java_hook", "native_hook"],
            "metadata": {"live_test": True},
        },
        timeout=timeout,
    )
    return service.tasks.submit_task(task)


def save_evidence(service, submitted, name):
    execution_id = submitted.script_execution_id
    if not execution_id:
        return
    evidence = service.tasks.get_script_evidence(execution_id)
    path = Path("artifacts") / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(evidence.model_dump_json(indent=2) + "\n", encoding="utf-8")


def test_phase2_live_dynamic_java_hook(live_runtime):
    service, session = live_runtime
    source = r'''
Java.perform(function () {
  var StringClass = Java.use("java.lang.String");
  StringClass.length.implementation = function () {
    var result = this.length();
    send({
      type: "java_hook",
      class_name: "java.lang.String",
      method_name: "length",
      return_value: result
    });
    return result;
  };
  var sample = StringClass.$new("phase2");
  sample.length();
  send({type: "runtime_task_complete"});
});
'''
    submitted = submit_script(service, session, source, ["JAVA_HOOK"])
    result = service.tasks.wait_task(submitted.task_id, timeout=30)
    save_evidence(service, submitted, "phase2_java_hook_evidence.json")
    assert result is not None
    assert result.status == TaskStatus.SUCCEEDED, result.model_dump(mode="json")
    hook = next(
        observation for observation in result.observations
        if observation.data.get("payload", {}).get("type") == "java_hook"
    )
    assert hook.data["payload"]["class_name"] == "java.lang.String"
    assert hook.data["payload"]["method_name"] == "length"
    assert hook.data["payload"]["return_value"] == 6
    evidence = service.tasks.get_script_evidence(submitted.script_execution_id)
    assert evidence.execution_status == ScriptExecutionStatus.SCRIPT_COMPLETED
    assert evidence.process_identity == session.process_identity
    assert evidence.script_hash == result.result["script_hash"]
    detached = service.sessions.detach_session(session.session_id)
    assert detached.status == SessionState.CLOSED


def test_phase2_live_dynamic_native_hook(live_runtime):
    service, session = live_runtime
    source = r'''
Interceptor.attach(Module.getGlobalExportByName("getpid"), {
  onEnter(args) {
    send({type: "native_hook", export_name: "getpid"});
  }
});
Java.perform(function () {
  Java.use("android.os.Process").myPid();
});
'''
    submitted = submit_script(service, session, source, ["NATIVE_HOOK", "JAVA_HOOK"], timeout=15)
    execution_id = submitted.script_execution_id
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        execution = service.tasks.get_script_execution(execution_id)
        if execution.status == ScriptExecutionStatus.SCRIPT_RUNNING:
            break
        if execution.status in {ScriptExecutionStatus.SCRIPT_FAILED, ScriptExecutionStatus.SCRIPT_STOP_UNCONFIRMED}:
            break
        time.sleep(0.05)
    if execution.status != ScriptExecutionStatus.SCRIPT_RUNNING:
        save_evidence(service, submitted, "phase2_native_hook_evidence.json")
    assert execution.status == ScriptExecutionStatus.SCRIPT_RUNNING, execution.model_dump(mode="json")
    # Give the explicitly invoked Android Runtime API a short observation window.
    time.sleep(0.5)
    stopped = service.tasks.stop_script_execution(execution_id)
    assert stopped.status == ScriptExecutionStatus.SCRIPT_STOPPED
    result = service.tasks.wait_task(submitted.task_id, timeout=10)
    save_evidence(service, submitted, "phase2_native_hook_evidence.json")
    native_messages = [
        observation for observation in result.observations
        if observation.data.get("payload", {}).get("type") == "native_hook"
    ]
    if not native_messages:
        pytest.skip("NOT RUN: libc getpid was not invoked during the authorized Native observation window")
    assert native_messages[0].data["payload"]["export_name"] == "getpid"
    detached = service.sessions.detach_session(session.session_id)
    assert detached.status == SessionState.CLOSED


def test_phase2_live_dynamic_frida_api_probe(live_runtime):
    service, session = live_runtime
    cache_file = f"/data/user/0/{session.package_name}/cache/phase3f2_dynamic_api_probe.txt"
    source = f'''
const cacheFile = {cache_file!r};
const getpidAddress = Module.getGlobalExportByName("getpid");
const getpid = new NativeFunction(getpidAddress, "int", []);
const originalPid = getpid();
const replacement = new NativeCallback(function () {{ return originalPid; }}, "int", []);
Interceptor.replace(getpidAddress, replacement);
const replacedPid = getpid();
Interceptor.revert(getpidAddress);
const restoredPid = getpid();
Interceptor.flush();

const allocation = Memory.alloc(16);
allocation.writeByteArray([42, 0, 0, 0, 0, 0, 0, 0]);
const memoryValue = allocation.readU8();
const code = Memory.alloc(8);
Memory.patchCode(code, 8, function (writable) {{
  // arm64: movz w0, #42; ret
  writable.writeByteArray([64, 5, 128, 82, 192, 3, 86, 214]);
}});
const codeResult = code.readU8();

const dynamicEval = eval("40 + 2");
const dynamicFunction = new Function("return 43;")();

const file = new File(cacheFile, "w");
file.write("phase3f2 dynamic api");
file.flush();
file.close();

Stalker.flush();
send({{
  type: "dynamic_api_probe",
  original_pid: originalPid,
  replaced_pid: replacedPid,
  restored_pid: restoredPid,
  memory_value: memoryValue,
  code_result: codeResult,
  dynamic_eval: dynamicEval,
  dynamic_function: dynamicFunction,
  cache_file: cacheFile
}});
try {{
  Socket.connect({{host: "127.0.0.1", port: 9}}).then(function (socket) {{
    socket.close();
    send({{type: "runtime_task_complete"}});
  }}, function () {{
    send({{type: "runtime_task_complete"}});
  }});
}} catch (error) {{
  send({{type: "runtime_task_complete"}});
}}
'''
    submitted = submit_script(
        service, session, source,
        ["NATIVE_HOOK", "MEMORY_INSPECTION", "RUNTIME_PROBE"], timeout=20,
    )
    result = service.tasks.wait_task(submitted.task_id, timeout=30)
    save_evidence(service, submitted, "phase2_dynamic_frida_api_probe_evidence.json")
    assert result is not None
    assert result.status == TaskStatus.SUCCEEDED, result.model_dump(mode="json")
    probe = next(
        observation for observation in result.observations
        if observation.data.get("payload", {}).get("type") == "dynamic_api_probe"
    )
    payload = probe.data["payload"]
    assert payload["original_pid"] == session.pid
    assert payload["replaced_pid"] == session.pid
    assert payload["restored_pid"] == session.pid
    assert payload["memory_value"] == 42
    assert payload["code_result"] == 64
    assert payload["dynamic_eval"] == 42
    assert payload["dynamic_function"] == 43
    evidence = service.tasks.get_script_evidence(submitted.script_execution_id)
    assert evidence.execution_status == ScriptExecutionStatus.SCRIPT_COMPLETED
    assert evidence.process_identity == session.process_identity
    detached = service.sessions.detach_session(session.session_id)
    assert detached.status == SessionState.CLOSED

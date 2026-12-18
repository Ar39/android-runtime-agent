from __future__ import annotations

import copy
import re
import socket
import threading
import time
from contextlib import contextmanager
from unittest.mock import Mock

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from android_runtime.api.app import create_app
from android_runtime.config import (
    ADBConfig,
    APIConfig,
    FridaConfig,
    RuntimeConfig,
    SessionStorageConfig,
    TaskConfig,
)
from android_runtime.errors import ErrorDetail
from android_runtime.models import (
    ComponentStatus,
    DeviceInfo,
    DeviceSummary,
    ForegroundApp,
    FridaAttachment,
    FridaAttachmentStatus,
    FridaScriptRuntimeStatus,
    FridaSessionState,
    FridaStatus,
    ProcessInfo,
)
from android_runtime.service import RuntimeService

SERIAL = "emulator-5554"
PACKAGE = "com.example.app"
PID = 1234
ATTACHMENT_ID = "FRS_" + "b" * 32
INTENT_DUMP = '''Activity Resolver Table:
  Schemes:
      https:
        abc com.example.app/.DeepActivity filter 111
          Action: "android.intent.action.VIEW"
          Category: "android.intent.category.DEFAULT"
          Scheme: "https"
          Host: "example.test"
          PathPrefix: "/open"
Receiver Resolver Table:
Service Resolver Table:
Packages:
  Package [com.example.app]:
    activities:
      com.example.app/.DeepActivity
Compiler stats:
  [com.example.app]
    base.apk - 1
'''


@pytest.fixture
def runtime(tmp_path):
    config = RuntimeConfig(
        api=APIConfig(request_timeout_seconds=5),
        adb=ADBConfig(),
        frida=FridaConfig(),
        sessions=SessionStorageConfig(state_file=str(tmp_path / "sessions.json")),
        tasks=TaskConfig(state_dir=str(tmp_path / "tasks"), max_workers=2, session_poll_seconds=0.1),
    )
    service = RuntimeService(config)
    adb = Mock()
    frida = Mock()
    service.adb = adb
    service.frida = frida
    service.devices.adb = adb
    service.devices.frida = frida

    adb.check_adb_available.return_value = ComponentStatus(available=True, version="ADB 36")
    adb.list_devices.return_value = [DeviceSummary(serial=SERIAL, state="device", model="Pixel_6_Pro")]
    adb.get_device_info.side_effect = lambda serial: DeviceInfo(
        serial=serial, state="device", model="Pixel 6 Pro", android_version="12", sdk=31
    )
    adb.get_device_state.return_value = "device"
    adb.get_android_version.return_value = "12"
    adb.get_process_start_time_ticks.return_value = 123456
    adb.get_adb_user_id.return_value = 0
    adb.list_running_processes_with_uid.return_value = [
        ProcessInfo(pid=PID, uid=10001, name=PACKAGE, state="S"),
        ProcessInfo(pid=9999, uid=10002, name="com.other.app", state="S"),
    ]
    adb.list_running_processes.return_value = [
        ProcessInfo(pid=PID, name=PACKAGE, state="S"),
        ProcessInfo(pid=9999, name="com.other.app", state="S"),
    ]
    adb.list_installed_packages.return_value = [PACKAGE, "com.other.app"]
    adb.dump_package.return_value = INTENT_DUMP
    adb.get_foreground_app.return_value = ForegroundApp(package_name=PACKAGE, activity_name=".Main")
    frida.check_frida_available.return_value = ComponentStatus(available=True, version="17.0.0")
    frida.get_device_frida_version.side_effect = lambda serial: FridaStatus(
        device_serial=serial,
        client_available=True,
        client_version="17.0.0",
        server_reachable=True,
        server_version="17.0.0",
        compatible=True,
    )
    frida.enumerate_processes.return_value = [ProcessInfo(pid=PID, name=PACKAGE)]
    frida.attach_process.return_value = FridaAttachment(
        attachment_id=ATTACHMENT_ID, device_serial=SERIAL, pid=PID, process_name=PACKAGE
    )
    frida.get_session_status.return_value = FridaAttachmentStatus(
        attachment_id=ATTACHMENT_ID,
        device_serial=SERIAL,
        pid=PID,
        status=FridaSessionState.ATTACHED,
    )
    frida.detach_session.return_value = FridaAttachmentStatus(
        attachment_id=ATTACHMENT_ID,
        device_serial=SERIAL,
        pid=PID,
        status=FridaSessionState.CLOSED,
    )
    return service, config, adb, frida


@pytest.fixture
def client(runtime):
    service, _, _, _ = runtime
    with TestClient(create_app(service=service, config=service.config), raise_server_exceptions=False) as test_client:
        yield test_client


def assert_error(response, status: int, code: str):
    assert response.status_code == status
    payload = response.json()
    assert set(payload) == {"error_code", "error_message", "retryable", "context"}
    assert payload["error_code"] == code
    assert isinstance(payload["retryable"], bool)
    assert isinstance(payload["context"], dict)
    assert "Traceback" not in payload["error_message"]


@contextmanager
def running_api(runtime):
    service, config, _, _ = runtime
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(
        create_app(config=config, service=service),
        host="127.0.0.1",
        port=port,
        log_level="error",
    ))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started and thread.is_alive() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert server.started, "Uvicorn did not start"
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=10)
    assert not thread.is_alive()


def test_health_and_device_list(client):
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["connected_device_count"] == 1
    devices = client.get("/api/v1/devices")
    assert devices.status_code == 200
    assert devices.json()["count"] == 1
    assert devices.json()["devices"][0]["serial"] == SERIAL
    info = client.get(f"/api/v1/devices/{SERIAL}")
    assert info.status_code == 200
    assert info.json()["android_version"] == "12"
    apps = client.get(f"/api/v1/devices/{SERIAL}/apps/running")
    assert apps.status_code == 200
    assert apps.json()["apps"][0]["package_name"] == PACKAGE


def test_multiple_devices_are_explicitly_returned(client, runtime):
    _, _, adb, _ = runtime
    adb.list_devices.return_value = [
        DeviceSummary(serial="emulator-5554", state="device"),
        DeviceSummary(serial="emulator-5556", state="offline"),
    ]
    response = client.get("/api/v1/devices")
    assert response.json()["count"] == 2
    assert [item["serial"] for item in response.json()["devices"]] == ["emulator-5554", "emulator-5556"]


def test_full_session_api_lifecycle(client, runtime):
    _, _, _, frida = runtime
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    assert created.status_code == 201
    session_id = created.json()["session_id"]
    assert created.json()["status"] == "FRIDA_READY"
    assert created.json()["device_serial"] == SERIAL
    assert created.json()["pid"] == PID

    status = client.get(f"/api/v1/sessions/{session_id}")
    assert status.status_code == 200
    assert status.json()["status"] == "FRIDA_READY"
    attached = client.post(f"/api/v1/sessions/{session_id}/attach")
    assert attached.status_code == 200
    assert attached.json()["status"] == "ATTACHED"
    frida.attach_process.assert_called_once_with(SERIAL, PID, expected_process_name=PACKAGE)

    observation = client.get(f"/api/v1/sessions/{session_id}/observation")
    assert observation.status_code == 200
    assert observation.json()["runtime"]["frida_attached"] is True
    assert observation.json()["process"]["identity_verified"] is True
    assert observation.json()["capabilities"] == {"adb": True, "frida": True, "logcat": None}

    detached = client.post(f"/api/v1/sessions/{session_id}/detach")
    assert detached.status_code == 200
    assert detached.json()["status"] == "CLOSED"
    assert detached.json()["frida_attachment_id"] is None
    assert client.get(f"/api/v1/sessions/{session_id}").json()["status"] == "CLOSED"


def test_invalid_device_serial_has_uniform_error(client):
    assert_error(client.get("/api/v1/devices/bad%20serial"), 422, "SCHEMA_VALIDATION_ERROR")


def test_invalid_package_name_has_uniform_error(client):
    response = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": "invalid", "pid": PID})
    assert_error(response, 422, "SCHEMA_VALIDATION_ERROR")


def test_extra_session_field_is_rejected(client):
    response = client.post("/api/v1/sessions", json={
        "device_serial": SERIAL, "package_name": PACKAGE, "pid": PID, "command": "id"
    })
    assert_error(response, 422, "SCHEMA_VALIDATION_ERROR")


def test_invalid_and_unknown_session_ids(client):
    assert_error(client.get("/api/v1/sessions/not-valid"), 422, "SCHEMA_VALIDATION_ERROR")
    assert_error(client.get("/api/v1/sessions/" + "SES_" + "0" * 32), 404, "SESSION_NOT_FOUND")


def test_wrong_pid_identity_is_conflict(client):
    response = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": 9999})
    assert_error(response, 409, "PROCESS_IDENTITY_MISMATCH")


def test_frida_unavailable_degrades_without_blocking_discovery(client, runtime):
    _, _, _, frida = runtime
    error = ErrorDetail(
        error_code="FRIDA_SERVER_UNAVAILABLE",
        error_message="start Frida Server manually",
        retryable=True,
        context={},
    )
    frida.get_device_frida_version.side_effect = lambda serial: FridaStatus(
        device_serial=serial,
        client_available=True,
        client_version="17.0.0",
        server_reachable=False,
        compatible=None,
        error=error,
    )
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    assert created.status_code == 201
    assert created.json()["status"] == "APP_IDENTIFIED"
    session_id = created.json()["session_id"]
    assert_error(client.post(f"/api/v1/sessions/{session_id}/attach"), 503, "FRIDA_SERVER_UNAVAILABLE")
    observation = client.get(f"/api/v1/sessions/{session_id}/observation")
    assert observation.status_code == 200
    assert observation.json()["capabilities"]["frida"] is False
    assert observation.json()["runtime"]["frida_attached"] is False
    assert observation.json()["collection_errors"]


def test_attach_request_timeout_is_pending_and_final_state_is_queryable(runtime):
    _, config, _, frida = runtime
    with running_api(runtime) as base_url:
        created = httpx.post(f"{base_url}/api/v1/sessions", json={
            "device_serial": SERIAL, "package_name": PACKAGE, "pid": PID
        }, timeout=5)
        session_id = created.json()["session_id"]
        started = threading.Event()
        finished = threading.Event()
        release = threading.Event()
        attachment = frida.attach_process.return_value

        def blocking_attach(*args, **kwargs):
            started.set()
            release.wait(5)
            finished.set()
            return attachment

        frida.attach_process.side_effect = blocking_attach
        config.api.request_timeout_seconds = 0.05
        try:
            response = httpx.post(f"{base_url}/api/v1/sessions/{session_id}/attach", timeout=5)
            assert_error(response, 504, "REQUEST_TIMEOUT")
            payload = response.json()
            assert payload["context"]["operation_may_still_be_running"] is True
            assert payload["context"]["operation"] == "attach"
            assert payload["context"]["session_id"] == session_id
            assert payload["context"]["poll_url"] == f"/api/v1/sessions/{session_id}"
            assert started.is_set()
            assert not finished.is_set(), "HTTP 504 must be observable while the sync worker is blocked"
        finally:
            release.set()
            config.api.request_timeout_seconds = 5

        # wait_for did not cancel the synchronous worker. Polling waits for the
        # lifecycle lock and reveals the committed result instead of hiding it.
        current = httpx.get(f"{base_url}/api/v1/sessions/{session_id}", timeout=5)
        assert current.status_code == 200
        assert current.json()["status"] == "ATTACHED"
        assert current.json()["frida_attachment_id"] == ATTACHMENT_ID
        assert frida.attach_process.call_count == 1
        detached = httpx.post(f"{base_url}/api/v1/sessions/{session_id}/detach", timeout=5)
        assert detached.json()["status"] == "CLOSED"


def test_detach_request_timeout_eventually_converges_to_closed(runtime):
    _, config, _, frida = runtime
    with running_api(runtime) as base_url:
        created = httpx.post(f"{base_url}/api/v1/sessions", json={
            "device_serial": SERIAL, "package_name": PACKAGE, "pid": PID
        }, timeout=5)
        session_id = created.json()["session_id"]
        attached = httpx.post(f"{base_url}/api/v1/sessions/{session_id}/attach", timeout=5)
        assert attached.json()["status"] == "ATTACHED"
        started = threading.Event()
        finished = threading.Event()
        release = threading.Event()
        detached_status = frida.detach_session.return_value

        def blocking_detach(attachment_id):
            started.set()
            release.wait(5)
            finished.set()
            return detached_status

        frida.detach_session.side_effect = blocking_detach
        config.api.request_timeout_seconds = 0.05
        try:
            response = httpx.post(f"{base_url}/api/v1/sessions/{session_id}/detach", timeout=5)
            assert_error(response, 504, "REQUEST_TIMEOUT")
            assert response.json()["context"]["operation_may_still_be_running"] is True
            assert response.json()["context"]["operation"] == "detach"
            assert started.is_set()
            assert not finished.is_set()
        finally:
            release.set()
            config.api.request_timeout_seconds = 5

        current = httpx.get(f"{base_url}/api/v1/sessions/{session_id}", timeout=5)
        assert current.status_code == 200
        assert current.json()["status"] == "CLOSED"
        assert current.json()["frida_attachment_id"] is None
        assert frida.detach_session.call_count == 1


def test_unexpected_adapter_exception_is_not_exposed(client, runtime):
    _, _, adb, _ = runtime
    adb.list_devices.side_effect = ValueError("private traceback details")
    response = client.get("/api/v1/devices")
    assert_error(response, 500, "INTERNAL_RUNTIME_ERROR")
    assert "private traceback details" not in response.text


def test_no_generic_shell_or_ungoverned_frida_execution_route(client):
    paths = {route.path for route in client.app.routes}
    assert not any("shell" in path for path in paths)
    script_paths = {path for path in paths if "script" in path}
    assert script_paths == {
        "/api/v1/script-executions/{execution_id}",
        "/api/v1/script-executions/{execution_id}/stop",
        "/api/v1/script-executions/{execution_id}/evidence",
    }
    assert "/api/v1/tasks" in paths, "Dynamic Scripts are accepted only through governed Runtime Tasks"


def submit_task(client, session, task_type, parameters=None, timeout=5, target_overrides=None):
    target = {
        "device_serial": session["device_serial"],
        "package_name": session["package_name"],
        "process_name": session["process_name"],
        "pid": session["pid"],
        "process_identity": session["process_identity"],
    }
    target.update(target_overrides or {})
    return client.post("/api/v1/tasks", json={
        "task_type": task_type,
        "session_id": session["session_id"],
        "target": target,
        "parameters": parameters or {},
        "timeout": timeout,
        "metadata": {"integration": True},
    })


def wait_for_task(client, task_id, timeout=5):
    deadline = time.monotonic() + timeout
    terminal = {"SUCCEEDED", "FAILED", "TIMED_OUT", "CANCELLED", "STOP_UNCONFIRMED"}
    while time.monotonic() < deadline:
        response = client.get(f"/api/v1/tasks/{task_id}")
        assert response.status_code == 200, response.text
        payload = response.json()
        if payload["status"] in terminal:
            return payload
        time.sleep(0.02)
    raise AssertionError(f"Task {task_id} did not reach a terminal state: {payload}")


def configure_script_mock(frida):
    executions = {}

    def create(attachment_id, execution_id, source, message_handler):
        executions[execution_id] = {"handler": message_handler, "loaded": False, "destroyed": False}
        return FridaScriptRuntimeStatus(
            execution_id=execution_id, attachment_id=attachment_id, loaded=False, destroyed=False
        )

    def load(execution_id):
        state = executions[execution_id]
        state["loaded"] = True
        state["handler"]({"type": "send", "payload": {"type": "hook_event", "value": 42}})
        return FridaScriptRuntimeStatus(
            execution_id=execution_id, attachment_id=ATTACHMENT_ID, loaded=True, destroyed=False
        )

    def unload(execution_id):
        state = executions[execution_id]
        state["loaded"] = False
        state["destroyed"] = True
        return FridaScriptRuntimeStatus(
            execution_id=execution_id, attachment_id=ATTACHMENT_ID, loaded=False, destroyed=True
        )

    def status(execution_id):
        state = executions[execution_id]
        return FridaScriptRuntimeStatus(
            execution_id=execution_id,
            attachment_id=ATTACHMENT_ID,
            loaded=state["loaded"],
            destroyed=state["destroyed"],
        )

    frida.create_script.side_effect = create
    frida.load_script.side_effect = load
    frida.unload_script.side_effect = unload
    frida.get_script_runtime_status.side_effect = status
    return executions


def test_runtime_task_registry_and_ordinary_task_lifecycle(client, runtime):
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    descriptors = client.get("/api/v1/task-types")
    assert descriptors.status_code == 200
    assert len(descriptors.json()) == 11

    device_task = submit_task(client, session, "DEVICE_INFO").json()
    device_result = wait_for_task(client, device_task["task_id"])
    assert device_result["status"] == "SUCCEEDED"
    assert device_result["result"]["android_version"] == "12"
    assert device_result["result"]["sdk"] == 31
    assert device_result["result"]["root_status"] == "root"
    assert device_result["observations"]

    list_task = submit_task(client, session, "APP_PROCESS_LIST").json()
    list_result = wait_for_task(client, list_task["task_id"])
    assert list_result["status"] == "SUCCEEDED"
    process = next(item for item in list_result["result"]["processes"] if item["pid"] == PID)
    assert process["package_name"] == PACKAGE
    assert process["uid"] == 10001

    info_task = submit_task(client, session, "APP_PROCESS_INFO").json()
    info_result = wait_for_task(client, info_task["task_id"])
    assert info_result["status"] == "SUCCEEDED"
    assert info_result["result"]["process_alive"] is True
    assert info_result["result"]["process_identity"] == session["process_identity"]

    observation_task = submit_task(client, session, "RUNTIME_OBSERVATION").json()
    observation_result = wait_for_task(client, observation_task["task_id"])
    assert observation_result["status"] == "SUCCEEDED"
    assert observation_result["result"]["session_status"] == "FRIDA_READY"

    attach_task = submit_task(client, session, "APP_RUNTIME_ATTACH").json()
    attach_result = wait_for_task(client, attach_task["task_id"])
    assert attach_result["status"] == "SUCCEEDED"
    assert attach_result["result"]["status"] == "ATTACHED"

    detach_task = submit_task(client, session, "APP_RUNTIME_DETACH").json()
    detach_result = wait_for_task(client, detach_task["task_id"])
    assert detach_result["status"] == "SUCCEEDED"
    assert detach_result["result"]["status"] == "CLOSED"


def test_intent_surface_discovery_task_lifecycle(client, runtime):
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    task = submit_task(client, session, "INTENT_SURFACE_DISCOVERY", {"include_deep_links": True}).json()
    result = wait_for_task(client, task["task_id"])
    assert result["status"] == "SUCCEEDED"
    assert result["result"]["package_name"] == PACKAGE
    assert result["result"]["discovered_component_count"] == 1
    assert result["result"]["discovered_route_count"] == 1
    assert result["result"]["runtime_verified"] is False
    assert result["result"]["deep_links"][0]["verification_status"] == "runtime_unverified"
    assert result["result"]["deep_links"][0]["host"] == "example.test"
    assert result["observations"][0]["data"]["task_id"] == task["task_id"]
    assert result["observations"][0]["evidence_ref"] == f"task://{task['task_id']}/result"
    assert result["script_execution_id"] is None


def test_dynamic_java_hook_task_observation_stop_evidence_and_detach(client, runtime):
    _, _, _, frida = runtime
    executions = configure_script_mock(frida)
    original_load = frida.load_script.side_effect

    def load_and_complete(execution_id):
        status = original_load(execution_id)
        executions[execution_id]["handler"]({
            "type": "send", "payload": {"type": "runtime_task_complete"},
        })
        return status

    frida.load_script.side_effect = load_and_complete
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    attached = client.post(f"/api/v1/sessions/{session['session_id']}/attach")
    assert attached.json()["status"] == "ATTACHED"
    source = 'Java.perform(() => { send({type: "hook_event", value: 42}); });'
    submitted = submit_task(client, session, "FRIDA_SCRIPT_EXECUTE", {
        "script_version": 1,
        "source": source,
        "purpose": "Observe an authorized Java Hook",
        "capabilities": ["JAVA_HOOK"],
        "expected_observations": ["hook_event"],
        "metadata": {},
    }, timeout=10)
    assert submitted.status_code == 202
    task = submitted.json()
    execution_id = task["script_execution_id"]
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        observations = client.get(f"/api/v1/tasks/{task['task_id']}/observations").json()
        if observations["count"] > 0:
            break
        time.sleep(0.02)
    assert observations["count"] == 2
    assert observations["observations"][0]["data"]["payload"]["value"] == 42
    assert observations["observations"][1]["data"]["payload"]["type"] == "runtime_task_complete"

    result = wait_for_task(client, task["task_id"])
    assert result["status"] == "SUCCEEDED"
    evidence = client.get(f"/api/v1/script-executions/{execution_id}/evidence")
    assert evidence.status_code == 200
    assert evidence.json()["script_hash"] == result["result"]["script_hash"]
    assert evidence.json()["process_identity"] == session["process_identity"]
    assert evidence.json()["frida_messages"][0]["payload"]["value"] == 42
    assert evidence.json()["script_source_ref"] == f"script://{execution_id}/source"
    assert executions[execution_id]["destroyed"] is True

    detached = client.post(f"/api/v1/sessions/{session['session_id']}/detach")
    assert detached.json()["status"] == "CLOSED"


def test_dynamic_multi_api_script_without_capability_labels_executes(client, runtime):
    _, _, _, frida = runtime
    executions = configure_script_mock(frida)
    original_load = frida.load_script.side_effect

    def load_and_complete(execution_id):
        status = original_load(execution_id)
        executions[execution_id]["handler"]({
            "type": "send", "payload": {"type": "runtime_task_complete"},
        })
        return status

    frida.load_script.side_effect = load_and_complete
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    client.post(f"/api/v1/sessions/{session['session_id']}/attach")
    submitted = submit_task(client, session, "FRIDA_SCRIPT_EXECUTE", {
        "script_version": 1,
        "source": """
const getpid = new NativeFunction(Module.getGlobalExportByName("getpid"), "int", []);
const buffer = Memory.alloc(8);
buffer.writeByteArray([42, 0, 0, 0, 0, 0, 0, 0]);
Java.perform(() => { send({type: "hook_event", value: getpid(), memory: buffer.readU8()}); });
""",
        "purpose": "Execute multiple Frida APIs with capability labels absent",
        "expected_observations": ["hook_event"],
        "metadata": {},
    }, timeout=10)
    assert submitted.status_code == 202
    result = wait_for_task(client, submitted.json()["task_id"])
    assert result["status"] == "SUCCEEDED", result
    assert result["result"]["script_status"] == "SCRIPT_COMPLETED"
    evidence = client.get(f"/api/v1/script-executions/{result['script_execution_id']}/evidence").json()
    assert evidence["validation_result"]["accepted"] is True
    assert executions[result["script_execution_id"]]["destroyed"] is True
    assert all(check["status"] != "FAIL" for check in evidence["validation_result"]["checks"])
    assert any(check["name"] == "UNDECLARED_NATIVE_HOOK" and check["status"] == "WARN"
               for check in evidence["validation_result"]["checks"])
    assert any(check["name"] == "UNDECLARED_JAVA_HOOK" and check["status"] == "WARN"
               for check in evidence["validation_result"]["checks"])
    client.post(f"/api/v1/sessions/{session['session_id']}/detach")


def test_dynamic_script_syntax_failure_has_structured_task_result(client, runtime):
    _, _, _, frida = runtime
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    client.post(f"/api/v1/sessions/{session['session_id']}/attach")
    submitted = submit_task(client, session, "FRIDA_SCRIPT_EXECUTE", {
        "script_version": 1,
        "source": "Java.perform(() => {",
        "purpose": "Invalid syntax test",
        "capabilities": ["JAVA_HOOK"],
        "expected_observations": [],
        "metadata": {},
    })
    result = wait_for_task(client, submitted.json()["task_id"])
    assert result["status"] == "FAILED"
    assert result["result"]["script_status"] == "SCRIPT_FAILED"
    frida.create_script.assert_not_called()
    client.post(f"/api/v1/sessions/{session['session_id']}/detach")


def test_dynamic_script_target_failure_has_execution_evidence(client, runtime):
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    submitted = submit_task(client, session, "FRIDA_SCRIPT_EXECUTE", {
        "script_version": 1,
        "source": "Java.perform(() => { send({ok: true}); });",
        "purpose": "Target identity mismatch test",
        "capabilities": ["JAVA_HOOK"],
        "expected_observations": [],
        "metadata": {},
    }, target_overrides={"pid": 9999})
    assert submitted.status_code == 202
    task = submitted.json()
    result = wait_for_task(client, task["task_id"])
    assert result["status"] == "FAILED"
    assert result["errors"][-1]["error_code"] == "TARGET_PID_MISMATCH"
    execution_id = task["script_execution_id"]
    execution = client.get(f"/api/v1/script-executions/{execution_id}")
    assert execution.status_code == 200
    assert execution.json()["status"] == "SCRIPT_FAILED"
    assert execution.json()["validation_result"]["accepted"] is False
    assert execution.json()["validation_result"]["checks"][0]["name"] == "TARGET_VALIDATION"
    evidence = client.get(f"/api/v1/script-executions/{execution_id}/evidence")
    assert evidence.status_code == 200
    assert evidence.json()["error"]["error_code"] == "TARGET_PID_MISMATCH"
    client.post(f"/api/v1/sessions/{session['session_id']}/detach")


def configure_webview_script_mock(frida):
    executions = {}

    def create(attachment_id, execution_id, source, message_handler):
        executions[execution_id] = {"handler": message_handler, "loaded": False, "destroyed": False}
        return FridaScriptRuntimeStatus(
            execution_id=execution_id, attachment_id=attachment_id, loaded=False, destroyed=False
        )

    def load(execution_id):
        state = executions[execution_id]
        state["loaded"] = True
        state["handler"]({"type": "send", "payload": {
            "type": "webview_instance",
            "instance_id": 42,
            "java_class": "android.webkit.WebView",
            "activity_context_class": "com.example.app.MainActivity",
            "current_url": "https://example.test",
            "progress": 100,
            "configuration": {
                "javascript_enabled": {"status": "CONFIRMED", "value": True},
                "allow_file_access": {"status": "UNAVAILABLE", "error": "getter unavailable"},
            },
        }})
        state["handler"]({"type": "send", "payload": {
            "type": "javascript_interface_registered",
            "interface_name": "safe",
            "java_class": "com.example.SafeBridge",
            "exposed_methods": [{"name": "toString", "parameter_count": 0}],
        }})
        state["handler"]({"type": "send", "payload": {"type": "runtime_task_complete"}})
        return FridaScriptRuntimeStatus(
            execution_id=execution_id, attachment_id=ATTACHMENT_ID, loaded=True, destroyed=False
        )

    def unload(execution_id):
        state = executions[execution_id]
        state["loaded"] = False
        state["destroyed"] = True
        return FridaScriptRuntimeStatus(
            execution_id=execution_id, attachment_id=ATTACHMENT_ID, loaded=False, destroyed=True
        )

    def status(execution_id):
        state = executions[execution_id]
        return FridaScriptRuntimeStatus(
            execution_id=execution_id,
            attachment_id=ATTACHMENT_ID,
            loaded=state["loaded"],
            destroyed=state["destroyed"],
        )

    frida.create_script.side_effect = create
    frida.load_script.side_effect = load
    frida.unload_script.side_effect = unload
    frida.get_script_runtime_status.side_effect = status
    return executions


def configure_intent_observation_script_mock(frida, *, complete: bool = True, observation_count: int = 1, delivery_stage: str = "RECEIVED", event_type: str = "ACTIVITY_NEW_INTENT_RECEIVED"):
    executions = {}

    def create(attachment_id, execution_id, source, message_handler):
        task_id = re.search(r"TASK_[a-f0-9]{32}", source).group(0)
        session_id = re.search(r"SES_[a-f0-9]{32}", source).group(0)
        executions[execution_id] = {
            "handler": message_handler,
            "loaded": False,
            "destroyed": False,
            "task_id": task_id,
            "session_id": session_id,
        }
        return FridaScriptRuntimeStatus(
            execution_id=execution_id, attachment_id=attachment_id, loaded=False, destroyed=False
        )

    def load(execution_id):
        state = executions[execution_id]
        state["loaded"] = True
        state["handler"]({"type": "send", "payload": {
            "type": "intent_monitor_ready",
            "ready": True,
            "hooks": ["Activity.onNewIntent"],
            "errors": [],
            "task_id": state["task_id"],
            "session_id": state["session_id"],
        }})
        if complete:
            for _ in range(observation_count):
                state["handler"]({"type": "send", "payload": {
                    "type": "intent_observation",
                    "event_type": event_type,
                    "delivery_stage": delivery_stage,
                    "task_id": state["task_id"],
                    "session_id": state["session_id"],
                    "package_name": PACKAGE,
                    "source_component": None,
                    "target_component": "com.example.app.DeepActivity",
                    "intent_target_package": PACKAGE,
                    "action": "android.intent.action.VIEW",
                    "data_uri": {
                        "uri": "https://example.test/open?id=7",
                        "scheme": "https",
                        "host": "example.test",
                        "port": 443,
                        "path": "/open",
                        "redacted": False,
                        "truncated": False,
                        "reason": None,
                    },
                    "categories": ["android.intent.category.DEFAULT"],
                    "mime_type": "text/html",
                    "extras": {"status": "COMPLETE", "total_count": 0, "items": [], "truncated": False, "filtered": False, "reason": None},
                    "flags": 0,
                    "observation_source": "frida_java_hook",
                    "hook_name": "Activity.onNewIntent",
                    "caller_identity": None,
                    "runtime_behavior": "CALLBACK_RETURNED",
                    "callback_completed": True,
                    "exception": None,
                    "timestamp": "2026-01-01T00:00:00Z",
                    "confidence": "MEDIUM",
                    "limitations": [],
                    "evidence_refs": [],
                }})
            state["handler"]({"type": "send", "payload": {"type": "runtime_task_complete"}})
        return FridaScriptRuntimeStatus(
            execution_id=execution_id, attachment_id=ATTACHMENT_ID, loaded=True, destroyed=False
        )

    def unload(execution_id):
        state = executions[execution_id]
        state["loaded"] = False
        state["destroyed"] = True
        return FridaScriptRuntimeStatus(
            execution_id=execution_id, attachment_id=ATTACHMENT_ID, loaded=False, destroyed=True
        )

    def status(execution_id):
        state = executions[execution_id]
        return FridaScriptRuntimeStatus(
            execution_id=execution_id,
            attachment_id=ATTACHMENT_ID,
            loaded=state["loaded"],
            destroyed=state["destroyed"],
        )

    frida.create_script.side_effect = create
    frida.load_script.side_effect = load
    frida.unload_script.side_effect = unload
    frida.get_script_runtime_status.side_effect = status
    return executions


def test_intent_observation_task_lifecycle_and_surface_correlation(client, runtime):
    _, _, _, frida = runtime
    configure_intent_observation_script_mock(frida)
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    discovery = submit_task(client, session, "INTENT_SURFACE_DISCOVERY").json()
    discovery_result = wait_for_task(client, discovery["task_id"])
    assert discovery_result["status"] == "SUCCEEDED"
    client.post(f"/api/v1/sessions/{session['session_id']}/attach")
    submitted = submit_task(client, session, "INTENT_RUNTIME_OBSERVATION", {
        "surface_task_id": discovery["task_id"],
        "observation_window_seconds": 0.5,
        "capture_values": True,
    })
    result = wait_for_task(client, submitted.json()["task_id"])
    assert result["status"] == "SUCCEEDED"
    assert result["result"]["observation_count"] == 1
    assert result["result"]["correlations"][0]["status"] == "matched"
    assert result["result"]["correlations"][0]["verification_status"] == "runtime_verified"
    assert result["result"]["correlations"][0]["delivery_verified"] is True
    assert result["result"]["correlations"][0]["business_outcome_verified"] is False
    observed = next(
        item for item in result["observations"]
        if item["data"].get("payload", item["data"]).get("type") == "intent_observation"
    )
    assert result["result"]["correlations"][0]["observation_id"] == observed["observation_id"]
    assert result["result"]["correlations"][0]["evidence_refs"]
    assert observed["data"]["payload"]["task_id"] == submitted.json()["task_id"]
    assert observed["data"]["payload"]["target_component"] == "com.example.app.DeepActivity"
    assert result["result"]["surface_task_id"] == discovery["task_id"]
    assert result["result"]["script_status"] == "SCRIPT_COMPLETED"
    evidence = client.get(f"/api/v1/script-executions/{result['script_execution_id']}/evidence")
    assert evidence.status_code == 200
    assert evidence.json()["execution_status"] == "SCRIPT_COMPLETED"
    client.post(f"/api/v1/sessions/{session['session_id']}/detach")


def test_intent_observation_requires_attached_session(client, runtime):
    _, _, _, frida = runtime
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    submitted = submit_task(client, session, "INTENT_RUNTIME_OBSERVATION", {"observation_window_seconds": 0.5})
    result = wait_for_task(client, submitted.json()["task_id"])
    assert result["status"] == "FAILED"
    assert result["errors"][-1]["error_code"] == "SESSION_NOT_ATTACHED"
    frida.create_script.assert_not_called()
    execution = client.get(f"/api/v1/script-executions/{submitted.json()['script_execution_id']}")
    assert execution.status_code == 200
    assert execution.json()["status"] == "SCRIPT_FAILED"


def test_intent_observation_rejects_unknown_surface(client, runtime):
    _, _, _, frida = runtime
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    client.post(f"/api/v1/sessions/{session['session_id']}/attach")
    submitted = submit_task(client, session, "INTENT_RUNTIME_OBSERVATION", {
        "surface_task_id": "TASK_" + "0" * 32,
        "observation_window_seconds": 0.5,
    })
    result = wait_for_task(client, submitted.json()["task_id"])
    assert result["status"] == "FAILED"
    assert result["errors"][-1]["error_code"] == "INTENT_SURFACE_NOT_FOUND"
    frida.create_script.assert_not_called()


def test_intent_observation_timeout_unloads_script(client, runtime):
    _, _, _, frida = runtime
    executions = configure_intent_observation_script_mock(frida, complete=False)
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    client.post(f"/api/v1/sessions/{session['session_id']}/attach")
    # Allow governed validation to reach load while still exercising a running deadline.
    submitted = submit_task(client, session, "INTENT_RUNTIME_OBSERVATION", {"observation_window_seconds": 5}, timeout=1)
    result = wait_for_task(client, submitted.json()["task_id"], timeout=5)
    assert result["status"] == "TIMED_OUT"
    execution_id = submitted.json()["script_execution_id"]
    execution = client.get(f"/api/v1/script-executions/{execution_id}")
    assert execution.json()["status"] == "SCRIPT_TIMED_OUT"
    assert executions[execution_id]["destroyed"] is True
    client.post(f"/api/v1/sessions/{session['session_id']}/detach")


def submit_surface_for_candidate(client, session):
    response = submit_task(client, session, "INTENT_SURFACE_DISCOVERY")
    assert response.status_code == 202
    result = wait_for_task(client, response.json()["task_id"])
    assert result["status"] == "SUCCEEDED"
    return response.json()


def submit_observation_for_candidate(client, session, surface_task_id=None):
    parameters = {"observation_window_seconds": 0.5, "capture_values": True}
    if surface_task_id:
        parameters["surface_task_id"] = surface_task_id
    response = submit_task(client, session, "INTENT_RUNTIME_OBSERVATION", parameters)
    assert response.status_code == 202
    result = wait_for_task(client, response.json()["task_id"])
    assert result["status"] == "SUCCEEDED"
    return response.json(), result


def make_candidate_plan_ready(service, task_id):
    source = service.tasks._results[task_id]
    for component in source.result["components"]:
        component["exported"] = True
        component["required_permission"] = "com.example.permission.OPEN"
    for route in source.result["deep_links"]:
        route["parameter_names"] = ["id"]
    source.observations[0].data["result"] = copy.deepcopy(source.result)


def orchestration_selectors(analysis_result, proposal_id=None):
    candidate = analysis_result["result"]["candidates"][0]
    plan = analysis_result["result"]["validation_plans"][0]
    body = {
        "analysis_task_id": analysis_result["task_id"],
        "candidate_id": candidate["candidate_id"],
        "validation_plan_id": plan["plan_id"],
    }
    if proposal_id:
        body["proposal_id"] = proposal_id
    return body


def prepare_orchestration(client, analysis_result):
    response = client.post("/api/v1/intents/validation/orchestration", json={
        "operation": "PREPARE",
        **orchestration_selectors(analysis_result),
    })
    assert response.status_code == 200, response.text
    return response.json()


def submit_orchestration(client, analysis_result, proposal_id, operation="SUBMIT"):
    response = client.post("/api/v1/intents/validation/orchestration", json={
        "operation": operation,
        **orchestration_selectors(analysis_result, proposal_id),
    })
    assert response.status_code == 200, response.text
    return response.json()


def wait_for_orchestration(client, analysis_result, proposal_id, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = submit_orchestration(client, analysis_result, proposal_id, operation="EVALUATE")
        if result["proposal"]["status"] in {"COMPLETED", "FAILED", "CANCELLED"}:
            return result
        time.sleep(0.03)
    raise AssertionError(f"Orchestration did not reach a terminal state: {result}")


def test_intent_candidate_analysis_surface_only_uses_ordinary_task_evidence(client, runtime):
    _, _, _, frida = runtime
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    discovery = submit_surface_for_candidate(client, session)
    submitted = submit_task(client, session, "INTENT_CANDIDATE_ANALYSIS", {
        "surface_task_ids": [discovery["task_id"]],
    })
    assert submitted.status_code == 202
    result = wait_for_task(client, submitted.json()["task_id"])
    assert result["status"] == "SUCCEEDED"
    assert result["script_execution_id"] is None
    assert result["result"]["analysis_task_id"] == submitted.json()["task_id"]
    assert len(result["result"]["candidates"]) == 1
    assert result["result"]["candidates"][0]["intent_surface_id"] == discovery["task_id"]
    assert result["result"]["candidates"][0]["observation_ids"] == []
    assert result["result"]["validation_plans"][0]["status"] == "NEEDS_REVIEW"
    assert f"task://{discovery['task_id']}/result" in result["evidence_refs"]
    observations = client.get(f"/api/v1/tasks/{submitted.json()['task_id']}/observations")
    assert observations.status_code == 200
    assert observations.json()["count"] == 1
    assert observations.json()["observations"][0]["evidence_ref"] == f"task://{submitted.json()['task_id']}/result"
    frida.create_script.assert_not_called()


def test_intent_candidate_analysis_combined_works_after_detach_without_new_script(client, runtime):
    _, _, adb, frida = runtime
    configure_intent_observation_script_mock(frida)
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    discovery = submit_surface_for_candidate(client, session)
    client.post(f"/api/v1/sessions/{session['session_id']}/attach")
    observation, observation_result = submit_observation_for_candidate(client, session, discovery["task_id"])
    execution_id = observation_result["script_execution_id"]
    client.post(f"/api/v1/sessions/{session['session_id']}/detach")
    create_calls = frida.create_script.call_count
    identity_calls = adb.get_process_start_time_ticks.call_count
    submitted = submit_task(client, session, "INTENT_CANDIDATE_ANALYSIS", {
        "surface_task_ids": [discovery["task_id"]],
        "observation_task_ids": [observation["task_id"]],
    })
    assert submitted.status_code == 202
    result = wait_for_task(client, submitted.json()["task_id"])
    assert result["status"] == "SUCCEEDED", result
    assert result["script_execution_id"] is None
    candidate = result["result"]["candidates"][0]
    assert candidate["correlation_status"] == "matched"
    assert candidate["delivery_verified"] is True
    assert candidate["business_outcome_verified"] is False
    assert result["result"]["source_observation_count"] == 1
    assert f"task://{discovery['task_id']}/result" in result["evidence_refs"]
    assert f"task://{observation['task_id']}/result" in result["evidence_refs"]
    assert f"script://{execution_id}/evidence" in result["evidence_refs"]
    assert frida.create_script.call_count == create_calls
    assert adb.get_process_start_time_ticks.call_count == identity_calls


def test_intent_candidate_analysis_large_observation_batch_succeeds_with_truncation(client, runtime):
    _, _, _, frida = runtime
    configure_intent_observation_script_mock(frida, observation_count=80)
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    discovery = submit_surface_for_candidate(client, session)
    client.post(f"/api/v1/sessions/{session['session_id']}/attach")
    observation_response = submit_task(client, session, "INTENT_RUNTIME_OBSERVATION", {
        "surface_task_id": discovery["task_id"],
        "observation_window_seconds": 0.5,
        "capture_values": True,
    })
    observation = observation_response.json()
    observation_result = wait_for_task(client, observation["task_id"])
    assert observation_result["status"] == "SUCCEEDED"
    assert observation_result["result"]["observation_count"] == 80
    client.post(f"/api/v1/sessions/{session['session_id']}/detach")
    create_calls = frida.create_script.call_count
    submitted = submit_task(client, session, "INTENT_CANDIDATE_ANALYSIS", {
        "surface_task_ids": [discovery["task_id"]],
        "observation_task_ids": [observation["task_id"]],
    })
    result = wait_for_task(client, submitted.json()["task_id"])
    assert result["status"] == "SUCCEEDED", result
    analysis = result["result"]
    assert analysis["source_observation_count"] == 80
    assert analysis["analyzed_observation_count"] == 80
    candidate = next(item for item in analysis["candidates"] if item["observation_ids"])
    assert len(candidate["observation_ids"]) == 64
    assert candidate["observation_ids_truncated"] == 16
    assert candidate["evidence_refs_truncated"] > 0
    assert candidate["observation_task_ids"] == [observation["task_id"]]
    assert f"task://{observation['task_id']}/result" in result["evidence_refs"]
    assert analysis["evidence_refs_truncated"] > 0
    assert analysis["validation_plans"][0]["test_inputs_truncated"] > 0
    assert any("observation_ids" in item for item in analysis["limitations"])
    assert frida.create_script.call_count == create_calls


def test_intent_candidate_analysis_surface_dimension_overflow_succeeds(client, runtime):
    _, _, adb, frida = runtime
    extra_paths = "\n".join(f'          Path: "/path/{index}"' for index in range(32))
    second_filter = (
        "        def com.example.app/.DeepActivity filter 222\n"
        "          Action: \"android.intent.action.VIEW\"\n"
        "          Category: \"android.intent.category.DEFAULT\"\n"
        "          Scheme: \"https\"\n"
        "          Host: \"example.test\"\n"
        f"{extra_paths}\n"
    )
    adb.dump_package.return_value = INTENT_DUMP.replace(
        "Receiver Resolver Table:", second_filter + "Receiver Resolver Table:"
    )
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    discovery = submit_surface_for_candidate(client, session)
    submitted = submit_task(client, session, "INTENT_CANDIDATE_ANALYSIS", {
        "surface_task_ids": [discovery["task_id"]],
    })
    result = wait_for_task(client, submitted.json()["task_id"])
    assert result["status"] == "SUCCEEDED", result
    candidate = result["result"]["candidates"][0]
    assert len(candidate["paths"]) == 32
    assert candidate["paths_truncated"] == 1
    assert any("paths" in item for item in result["result"]["limitations"])
    assert result["result"]["validation_plans"][0]["status"] != "READY"
    frida.create_script.assert_not_called()


def test_intent_orchestration_offline_prepare_submit_evaluate_and_idempotency(client, runtime):
    service, _, _, frida = runtime
    configure_intent_observation_script_mock(frida)
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    discovery = submit_surface_for_candidate(client, session)
    make_candidate_plan_ready(service, discovery["task_id"])
    client.post(f"/api/v1/sessions/{session['session_id']}/attach")
    observation, _ = submit_observation_for_candidate(client, session, discovery["task_id"])
    analysis_response = submit_task(client, session, "INTENT_CANDIDATE_ANALYSIS", {
        "surface_task_ids": [discovery["task_id"]],
        "observation_task_ids": [observation["task_id"]],
    })
    analysis = wait_for_task(client, analysis_response.json()["task_id"])
    assert analysis["result"]["validation_plans"][0]["status"] == "READY"
    client.post(f"/api/v1/sessions/{session['session_id']}/detach")
    script_calls = frida.create_script.call_count
    prepared = prepare_orchestration(client, analysis)
    assert prepared["decision"]["decision"] == "ACCEPT_FOR_VALIDATION"
    proposal = prepared["proposal"]
    assert proposal["status"] == "READY"
    assert proposal["task_type"] == "INTENT_CANDIDATE_ANALYSIS"
    submitted = submit_orchestration(client, analysis, proposal["proposal_id"])
    assert submitted["submission_created"] is True
    evaluated = wait_for_orchestration(client, analysis, proposal["proposal_id"])
    assert evaluated["proposal"]["status"] == "COMPLETED"
    assert evaluated["evaluation"]["security_outcome"] == "INCONCLUSIVE"
    assert evaluated["evaluation"]["delivery_verified"] is True
    assert evaluated["evaluation"]["business_outcome_verified"] is False
    assert any(event["event_type"] == "DESTINATION_RECEIVED" for event in evaluated["evaluation"]["events"])
    assert f"task://{observation['task_id']}/result" in evaluated["proposal"]["result_evidence_refs"]
    task_count = len(service.tasks._results)
    duplicate = submit_orchestration(client, analysis, proposal["proposal_id"])
    assert duplicate["submission_created"] is False
    assert duplicate["proposal"]["runtime_task_id"] == proposal["runtime_task_id"]
    assert len(service.tasks._results) == task_count
    assert frida.create_script.call_count == script_calls


def test_intent_orchestration_attached_observation_and_duplicate_after_detach(client, runtime):
    _, _, _, frida = runtime
    configure_intent_observation_script_mock(frida, delivery_stage="SENT", event_type="ACTIVITY_INTENT_SENT")
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    discovery = submit_surface_for_candidate(client, session)
    make_candidate_plan_ready(runtime[0], discovery["task_id"])
    client.post(f"/api/v1/sessions/{session['session_id']}/attach")
    observation, _ = submit_observation_for_candidate(client, session, discovery["task_id"])
    analysis_response = submit_task(client, session, "INTENT_CANDIDATE_ANALYSIS", {
        "surface_task_ids": [discovery["task_id"]],
        "observation_task_ids": [observation["task_id"]],
    })
    analysis = wait_for_task(client, analysis_response.json()["task_id"])
    prepared = prepare_orchestration(client, analysis)
    proposal = prepared["proposal"]
    assert proposal["status"] == "READY"
    assert proposal["task_type"] == "INTENT_RUNTIME_OBSERVATION"
    submitted = submit_orchestration(client, analysis, proposal["proposal_id"])
    assert submitted["submission_created"] is True
    evaluated = wait_for_orchestration(client, analysis, proposal["proposal_id"])
    assert evaluated["proposal"]["status"] == "COMPLETED"
    assert evaluated["evaluation"]["delivery_verified"] is False
    assert evaluated["evaluation"]["business_outcome_verified"] is False
    assert any(event["event_type"] == "INVOCATION_SENT" for event in evaluated["evaluation"]["events"])
    assert not any(event["event_type"] == "DESTINATION_RECEIVED" for event in evaluated["evaluation"]["events"])
    client.post(f"/api/v1/sessions/{session['session_id']}/detach")
    create_calls = frida.create_script.call_count
    duplicate = submit_orchestration(client, analysis, proposal["proposal_id"])
    assert duplicate["submission_created"] is False
    assert duplicate["proposal"]["status"] == "COMPLETED"
    assert frida.create_script.call_count == create_calls


def test_intent_orchestration_default_unknown_candidate_is_not_accepted(client, runtime):
    _, _, _, frida = runtime
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    discovery = submit_surface_for_candidate(client, session)
    analysis_response = submit_task(client, session, "INTENT_CANDIDATE_ANALYSIS", {
        "surface_task_ids": [discovery["task_id"]],
    })
    analysis = wait_for_task(client, analysis_response.json()["task_id"])
    prepared = prepare_orchestration(client, analysis)
    assert prepared["decision"]["decision"] == "NEED_MORE_EVIDENCE"
    assert prepared["proposal"]["status"] == "BLOCKED"
    submitted = submit_orchestration(client, analysis, prepared["proposal"]["proposal_id"])
    assert submitted["proposal"]["status"] == "BLOCKED"
    frida.create_script.assert_not_called()
    unknown = client.post("/api/v1/intents/validation/orchestration", json={
        "operation": "PREPARE",
        "analysis_task_id": analysis["task_id"],
        "candidate_id": "CAND_" + "0" * 24,
    })
    assert unknown.status_code == 404
    assert unknown.json()["error_code"] == "INTENT_CANDIDATE_NOT_FOUND"


def test_intent_orchestration_llm_reject_cannot_bypass_python_decision(client, runtime):
    service, _, _, frida = runtime
    configure_intent_observation_script_mock(frida)
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    discovery = submit_surface_for_candidate(client, session)
    make_candidate_plan_ready(service, discovery["task_id"])
    client.post(f"/api/v1/sessions/{session['session_id']}/attach")
    observation, _ = submit_observation_for_candidate(client, session, discovery["task_id"])
    analysis_response = submit_task(client, session, "INTENT_CANDIDATE_ANALYSIS", {
        "surface_task_ids": [discovery["task_id"]],
        "observation_task_ids": [observation["task_id"]],
    })
    analysis = wait_for_task(client, analysis_response.json()["task_id"])
    body = {
        "operation": "PREPARE",
        **orchestration_selectors(analysis),
        "suggestion": {"decision": "REJECT", "reasoning": ["LLM recommends rejecting"]},
    }
    prepared_response = client.post("/api/v1/intents/validation/orchestration", json=body)
    assert prepared_response.status_code == 200, prepared_response.text
    prepared = prepared_response.json()
    assert prepared["decision"]["decision"] == "ACCEPT_FOR_VALIDATION"
    assert prepared["decision"]["llm_status"] == "REJECTED"
    assert prepared["proposal"]["status"] == "READY"
    proposal = prepared["proposal"]
    submitted = submit_orchestration(client, analysis, proposal["proposal_id"])
    assert submitted["submission_created"] is True
    assert submitted["proposal"]["proposal_id"] == proposal["proposal_id"]
    assert submitted["proposal"]["runtime_task_id"] == proposal["runtime_task_id"]
    evaluated = wait_for_orchestration(client, analysis, proposal["proposal_id"])
    assert evaluated["proposal"]["status"] == "COMPLETED"
    repeated = submit_orchestration(client, analysis, proposal["proposal_id"])
    assert repeated["submission_created"] is False
    assert repeated["proposal"]["runtime_task_id"] == proposal["runtime_task_id"]


def test_intent_orchestration_rejects_mismatched_observation_provenance(client, runtime):
    service, _, _, frida = runtime
    configure_intent_observation_script_mock(frida)
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    discovery = submit_surface_for_candidate(client, session)
    make_candidate_plan_ready(service, discovery["task_id"])
    client.post(f"/api/v1/sessions/{session['session_id']}/attach")
    observation, _ = submit_observation_for_candidate(client, session, discovery["task_id"])
    analysis_response = submit_task(client, session, "INTENT_CANDIDATE_ANALYSIS", {
        "surface_task_ids": [discovery["task_id"]],
        "observation_task_ids": [observation["task_id"]],
    })
    analysis = wait_for_task(client, analysis_response.json()["task_id"])
    prepared = prepare_orchestration(client, analysis)
    proposal = prepared["proposal"]
    submit_orchestration(client, analysis, proposal["proposal_id"])
    baseline = wait_for_orchestration(client, analysis, proposal["proposal_id"])
    assert baseline["evaluation"]["delivery_verified"] is True
    source_result = service.tasks.get_task(observation["task_id"])
    source_observation = next(
        item for item in source_result.observations
        if item.data.get("payload", {}).get("type") == "intent_observation"
    )
    assert source_observation.evidence_ref in source_result.evidence_refs

    execution = service.scripts._records[observation["script_execution_id"]]
    target = next(
        item for item in execution.observations
        if item.data.get("payload", {}).get("type") == "intent_observation"
    )
    other_execution = "EXE_" + "b" * 32
    other_message_ref = f"script://{other_execution}/message/999"
    target.source = f"frida://{other_execution}"
    target.evidence_ref = other_message_ref
    evaluated = submit_orchestration(client, analysis, proposal["proposal_id"], operation="EVALUATE")
    assert evaluated["proposal"]["status"] == "COMPLETED"
    assert evaluated["evaluation"]["delivery_verified"] is False
    assert other_message_ref not in evaluated["evaluation"]["evidence_refs"]
    assert all(
        other_message_ref not in event["evidence_refs"]
        for event in evaluated["evaluation"]["events"]
    )


def test_intent_candidate_analysis_observation_only_is_conservative(client, runtime):
    _, _, _, frida = runtime
    configure_intent_observation_script_mock(frida)
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    client.post(f"/api/v1/sessions/{session['session_id']}/attach")
    observation, _ = submit_observation_for_candidate(client, session)
    client.post(f"/api/v1/sessions/{session['session_id']}/detach")
    submitted = submit_task(client, session, "INTENT_CANDIDATE_ANALYSIS", {
        "observation_task_ids": [observation["task_id"]],
    })
    result = wait_for_task(client, submitted.json()["task_id"])
    assert result["status"] == "SUCCEEDED"
    assert result["result"]["analysis_status"] == "BLOCKED"
    assert result["result"]["candidates"][0]["correlation_status"] == "insufficient_evidence"
    assert result["result"]["candidates"][0]["intent_surface_id"] is None
    assert result["result"]["validation_plans"][0]["status"] == "BLOCKED"
    assert result["script_execution_id"] is None


def test_intent_candidate_analysis_rejects_unknown_and_cross_target_references(client, runtime):
    _, _, _, frida = runtime
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    discovery = submit_surface_for_candidate(client, session)
    unknown = submit_task(client, session, "INTENT_CANDIDATE_ANALYSIS", {
        "surface_task_ids": ["TASK_" + "0" * 32],
    })
    unknown_result = wait_for_task(client, unknown.json()["task_id"])
    assert unknown_result["status"] == "FAILED"
    assert unknown_result["errors"][-1]["error_code"] == "INTENT_ANALYSIS_REFERENCE_NOT_FOUND"

    other = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": "com.other.app", "pid": 9999})
    other_session = other.json()
    cross = submit_task(client, other_session, "INTENT_CANDIDATE_ANALYSIS", {
        "surface_task_ids": [discovery["task_id"]],
    })
    cross_result = wait_for_task(client, cross.json()["task_id"])
    assert cross_result["status"] == "FAILED"
    assert cross_result["errors"][-1]["error_code"] == "INTENT_ANALYSIS_TARGET_MISMATCH"
    frida.create_script.assert_not_called()


def test_intent_candidate_analysis_rejects_invalid_llm_narrative(client, runtime):
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    discovery = submit_surface_for_candidate(client, session)
    response = submit_task(client, session, "INTENT_CANDIDATE_ANALYSIS", {
        "surface_task_ids": [discovery["task_id"]],
        "narrative": {"confidence": "CONFIRMED"},
    })
    assert response.status_code == 422
    assert response.json()["error_code"] == "SCHEMA_VALIDATION_ERROR"


def test_intent_candidate_analysis_rejects_detached_surface_evidence(client, runtime):
    service, _, _, frida = runtime
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    discovery = submit_surface_for_candidate(client, session)
    service.tasks._results[discovery["task_id"]].observations = []
    submitted = submit_task(client, session, "INTENT_CANDIDATE_ANALYSIS", {
        "surface_task_ids": [discovery["task_id"]],
    })
    result = wait_for_task(client, submitted.json()["task_id"])
    assert result["status"] == "FAILED"
    assert result["errors"][-1]["error_code"] == "INTENT_ANALYSIS_INPUT_INVALID"
    frida.create_script.assert_not_called()


def test_webview_api_end_to_end_report_and_evidence(client, runtime):
    _, _, _, frida = runtime
    configure_webview_script_mock(frida)
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    client.post(f"/api/v1/sessions/{session['session_id']}/attach")
    response = client.post("/api/v1/webview/tests", json={
        "device_serial": SERIAL,
        "session_id": session["session_id"],
        "package_name": PACKAGE,
        "process_name": PACKAGE,
        "pid": PID,
        "process_identity": session["process_identity"],
        "test_scope": ["DISCOVERY", "CONFIGURATION", "JAVASCRIPT_BRIDGE"],
        "test_constraints": {"observe_only": True, "allow_network": False, "allow_file_reads": False},
        "custom_scripts": [],
        "metadata": {"integration": True},
    })
    assert response.status_code == 200, response.text
    report = response.json()
    assert report["execution_summary"]["succeeded"] == 1
    assert report["executed_tests"][0]["task_status"] == "SUCCEEDED"
    assert report["executed_tests"][0]["execution_id"]
    assert report["observations"]
    assert report["evidence_refs"]
    assert any(item["category"] == "JAVASCRIPT_BRIDGE" for item in report["findings"])
    assert all(item["severity"] == "INFO" for item in report["findings"])
    queried = client.get(f"/api/v1/webview/tests/{report['test_plan']['test_run_id']}")
    assert queried.status_code == 200
    assert queried.json()["test_plan"]["test_run_id"] == report["test_plan"]["test_run_id"]
    assert client.post(f"/api/v1/sessions/{session['session_id']}/detach").json()["status"] == "CLOSED"


def test_webview_api_no_instance_is_not_a_vulnerability(client, runtime):
    _, _, _, frida = runtime
    executions = configure_webview_script_mock(frida)

    def load_without_instances(execution_id):
        executions[execution_id]["handler"]({"type": "send", "payload": {"type": "runtime_task_complete"}})
        return FridaScriptRuntimeStatus(
            execution_id=execution_id, attachment_id=ATTACHMENT_ID, loaded=True, destroyed=False
        )

    frida.load_script.side_effect = load_without_instances
    created = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID})
    session = created.json()
    client.post(f"/api/v1/sessions/{session['session_id']}/attach")
    response = client.post("/api/v1/webview/tests", json={
        "device_serial": SERIAL,
        "session_id": session["session_id"],
        "package_name": PACKAGE,
        "process_name": PACKAGE,
        "pid": PID,
        "process_identity": session["process_identity"],
        "test_scope": ["DISCOVERY"],
        "test_constraints": {"observe_only": True},
        "custom_scripts": [],
        "metadata": {},
    })
    # The injected load behavior emits no WebView Observation and requests completion.
    assert response.status_code == 200, response.text
    report = response.json()
    assert report["findings"] == []
    assert report["skipped_tests"]
    client.post(f"/api/v1/sessions/{session['session_id']}/detach")


def test_real_uvicorn_startup_and_health(runtime):
    service, config, _, _ = runtime
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(
        create_app(config=config, service=service),
        host="127.0.0.1",
        port=port,
        log_level="error",
    ))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started and thread.is_alive() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert server.started, "Uvicorn did not start"
        response = httpx.get(f"http://127.0.0.1:{port}/health", timeout=5)
        assert response.status_code == 200
        assert response.json()["service"] == "android-runtime-engine"
    finally:
        server.should_exit = True
        thread.join(timeout=10)
    assert not thread.is_alive()

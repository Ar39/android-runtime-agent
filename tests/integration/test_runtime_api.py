from __future__ import annotations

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
)
from android_runtime.errors import ErrorDetail
from android_runtime.models import (
    ComponentStatus,
    DeviceInfo,
    DeviceSummary,
    ForegroundApp,
    FridaAttachment,
    FridaAttachmentStatus,
    FridaSessionState,
    FridaStatus,
    ProcessInfo,
)
from android_runtime.service import RuntimeService

SERIAL = "emulator-5554"
PACKAGE = "com.example.app"
PID = 1234
ATTACHMENT_ID = "FRS_" + "b" * 32


@pytest.fixture
def runtime(tmp_path):
    config = RuntimeConfig(
        api=APIConfig(request_timeout_seconds=5),
        adb=ADBConfig(),
        frida=FridaConfig(),
        sessions=SessionStorageConfig(state_file=str(tmp_path / "sessions.json")),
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
    adb.list_running_processes.return_value = [
        ProcessInfo(pid=PID, name=PACKAGE, state="S"),
        ProcessInfo(pid=9999, name="com.other.app", state="S"),
    ]
    adb.list_installed_packages.return_value = [PACKAGE, "com.other.app"]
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
            assert payload["context"]["operation_pending"] is True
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
            assert response.json()["context"]["operation_pending"] is True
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


def test_no_generic_shell_or_frida_script_route(client):
    paths = {route.path for route in client.app.routes}
    assert not any("shell" in path or "script" in path or "execute" in path for path in paths)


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

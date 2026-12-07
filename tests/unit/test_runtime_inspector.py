from __future__ import annotations

from unittest.mock import Mock

import pytest

from android_runtime.core.device_manager import DeviceManager
from android_runtime.core.runtime_inspector import RuntimeInspector
from android_runtime.errors import RuntimeEngineError
from android_runtime.models import (
    DeviceInfo,
    ForegroundApp,
    FridaServerState,
    ProcessInfo,
)

SERIAL = "emulator-5554"


def manager(processes, packages=None, frida_processes=None):
    devices = Mock(spec=DeviceManager)
    devices.get_device_info.return_value = DeviceInfo(
        serial=SERIAL,
        state="device",
        android_version="12",
        frida_server_state=FridaServerState.READY,
    )
    devices.list_running_processes.return_value = processes
    devices.list_installed_packages.return_value = packages or ["com.example.app", "com.other.app"]
    devices.get_foreground_app.return_value = ForegroundApp(
        package_name="com.example.app", activity_name=".Main"
    )
    devices.enumerate_frida_processes.return_value = (
        processes if frida_processes is None else frida_processes
    )
    return devices


def test_running_apps_include_only_installed_app_processes():
    processes = [
        ProcessInfo(pid=1, name="init", state="S"),
        ProcessInfo(pid=1234, name="com.example.app", state="S"),
        ProcessInfo(pid=1235, name="com.example.app:remote", state="S"),
    ]
    inspector = RuntimeInspector(manager(processes))
    result = inspector.list_running_apps(SERIAL)
    assert [(app.pid, app.package_name) for app in result.apps] == [
        (1234, "com.example.app"), (1235, "com.example.app")
    ]
    assert all(app.frida_attachable for app in result.apps)


def test_multiple_app_processes_require_explicit_pid():
    processes = [
        ProcessInfo(pid=1234, name="com.example.app"),
        ProcessInfo(pid=1235, name="com.example.app:remote"),
    ]
    inspector = RuntimeInspector(manager(processes))
    with pytest.raises(RuntimeEngineError) as caught:
        inspector.resolve_target(SERIAL, "com.example.app")
    assert caught.value.error_code == "MULTIPLE_APP_PROCESSES"
    assert len(caught.value.detail.context["candidates"]) == 2
    assert inspector.resolve_target(SERIAL, "com.example.app", 1235).process_name.endswith(":remote")


def test_pid_from_another_package_is_identity_mismatch():
    processes = [
        ProcessInfo(pid=1234, name="com.example.app"),
        ProcessInfo(pid=9999, name="com.other.app"),
    ]
    inspector = RuntimeInspector(manager(processes))
    with pytest.raises(RuntimeEngineError) as caught:
        inspector.resolve_target(SERIAL, "com.example.app", 9999)
    assert caught.value.error_code == "PROCESS_IDENTITY_MISMATCH"


def test_no_running_target_is_not_defaulted_to_another_app():
    processes = [ProcessInfo(pid=9999, name="com.other.app")]
    inspector = RuntimeInspector(manager(processes))
    with pytest.raises(RuntimeEngineError) as caught:
        inspector.resolve_target(SERIAL, "com.example.app")
    assert caught.value.error_code == "APP_PROCESS_NOT_FOUND"


def test_native_process_names_do_not_break_app_discovery():
    processes = [
        ProcessInfo(pid=42, name=".dataservices"),
        ProcessInfo(pid=1234, name="com.example.app"),
    ]
    result = RuntimeInspector(manager(processes)).list_running_apps(SERIAL)
    assert [app.pid for app in result.apps] == [1234]


def test_frida_process_failure_is_collection_error_not_engine_crash():
    processes = [ProcessInfo(pid=1234, name="com.example.app")]
    devices = manager(processes)
    devices.enumerate_frida_processes.side_effect = RuntimeEngineError(
        "FRIDA_SERVER_UNAVAILABLE", "offline", retryable=True, http_status=503
    )
    result = RuntimeInspector(devices).list_running_apps(SERIAL)
    assert result.apps[0].frida_attachable is None
    assert result.collection_errors[-1].error_code == "FRIDA_SERVER_UNAVAILABLE"

from __future__ import annotations

import subprocess
from unittest.mock import patch

import pytest

from android_runtime.adapters.adb_adapter import ADBAdapter
from android_runtime.errors import RuntimeEngineError

COMPLETE_DUMP = '''Activity Resolver Table:
Receiver Resolver Table:
Service Resolver Table:
Packages:
  Package [com.example.app]:
Compiler stats:
  [com.example.app]
    base.apk - 1
'''


def completed(stdout: str = "", stderr: str = "", returncode: int = 0):
    return subprocess.CompletedProcess(["adb"], returncode, stdout, stderr)


def test_adb_serial_is_explicit_and_shell_is_disabled():
    adapter = ADBAdapter(timeout_seconds=3)
    with patch("android_runtime.adapters.adb_adapter.subprocess.run", return_value=completed("13\n")) as run:
        assert adapter.get_android_version("emulator-5554") == "13"
    command = run.call_args.args[0]
    assert command == [
        "adb", "-s", "emulator-5554", "shell", "getprop", "ro.build.version.release"
    ]
    assert run.call_args.kwargs["shell"] is False
    assert run.call_args.kwargs["timeout"] == 3


@pytest.mark.parametrize("serial", ["", "emulator 5554", "emulator;touch /tmp/x", "../device"])
def test_adb_rejects_invalid_serial_before_execution(serial):
    with patch("android_runtime.adapters.adb_adapter.subprocess.run") as run:
        with pytest.raises(RuntimeEngineError) as caught:
            adapter = ADBAdapter()
            adapter.get_device_state(serial)
    assert caught.value.error_code == "INVALID_ARGUMENT"
    run.assert_not_called()


def test_adb_timeout_is_structured():
    with patch(
        "android_runtime.adapters.adb_adapter.subprocess.run",
        side_effect=subprocess.TimeoutExpired(["adb"], 1),
    ):
        with pytest.raises(RuntimeEngineError) as caught:
            ADBAdapter(timeout_seconds=1).list_devices()
    assert caught.value.error_code == "ADB_TIMEOUT"
    assert caught.value.http_status == 504
    assert caught.value.detail.retryable is True


def test_adb_multiple_devices_are_all_returned_without_selection():
    output = (
        "List of devices attached\n"
        "emulator-5554 device product:sdk model:Pixel_6_Pro device:emu transport_id:1\n"
        "USB_TEST_SERIAL_001 device product:coral model:Pixel_4_XL device:coral transport_id:2\n"
    )
    with patch("android_runtime.adapters.adb_adapter.subprocess.run", return_value=completed(output)) as run:
        devices = ADBAdapter().list_devices()
    assert [device.serial for device in devices] == ["emulator-5554", "USB_TEST_SERIAL_001"]
    assert "-s" not in run.call_args.args[0]


def test_adb_multiple_device_error_is_not_silently_resolved():
    with patch(
        "android_runtime.adapters.adb_adapter.subprocess.run",
        return_value=completed(stderr="error: more than one device/emulator", returncode=1),
    ):
        with pytest.raises(RuntimeEngineError) as caught:
            ADBAdapter().get_device_state("emulator-5554")
    assert caught.value.error_code == "MULTIPLE_DEVICES"


def test_adb_nonzero_exit_and_sensitive_stderr_are_handled():
    with patch(
        "android_runtime.adapters.adb_adapter.subprocess.run",
        return_value=completed(stderr="failure token=supersecret", returncode=7),
    ):
        with pytest.raises(RuntimeEngineError) as caught:
            ADBAdapter().list_devices()
    assert caught.value.error_code == "ADB_COMMAND_FAILED"
    assert "supersecret" not in str(caught.value.to_dict())
    assert caught.value.to_dict()["context"]["exit_code"] == 7


def test_adb_unsupported_command_is_structured():
    with patch(
        "android_runtime.adapters.adb_adapter.subprocess.run",
        return_value=completed(stderr="ps: unknown command", returncode=1),
    ):
        with pytest.raises(RuntimeEngineError) as caught:
            ADBAdapter().list_running_processes("serial")
    assert caught.value.error_code == "ADB_COMMAND_UNSUPPORTED"


def test_adb_missing_executable():
    with patch("android_runtime.adapters.adb_adapter.subprocess.run", side_effect=FileNotFoundError):
        with pytest.raises(RuntimeEngineError) as caught:
            ADBAdapter().list_devices()
    assert caught.value.error_code == "ADB_NOT_INSTALLED"
    assert caught.value.detail.retryable is False


def test_adb_device_info_parses_real_getprop_shape():
    props = (
        "[ro.product.model]: [Pixel 6 Pro]\n"
        "[ro.product.manufacturer]: [Google]\n"
        "[ro.build.version.release]: [12]\n"
        "[ro.build.version.sdk]: [31]\n"
        "[ro.product.cpu.abi]: [arm64-v8a]\n"
    )
    with patch(
        "android_runtime.adapters.adb_adapter.subprocess.run",
        side_effect=[completed("device\n"), completed(props)],
    ):
        info = ADBAdapter().get_device_info("emulator-5554")
    assert info.model == "Pixel 6 Pro"
    assert info.android_version == "12"
    assert info.sdk == 31
    assert info.abi == "arm64-v8a"


def test_adb_process_and_package_parsers():
    ps = "  1234 S  com.example.app\n  1235 R  com.example.app:remote\n  10 S  [kworker/0:1]\n"
    packages = "package:com.example.app\npackage:com.android.settings\ninvalid\n"
    with patch(
        "android_runtime.adapters.adb_adapter.subprocess.run",
        side_effect=[completed(ps), completed(packages)],
    ) as run:
        adapter = ADBAdapter()
        processes = adapter.list_running_processes("serial")
        installed = adapter.list_installed_packages("serial")
    assert [(process.pid, process.name) for process in processes[:2]] == [
        (1234, "com.example.app"), (1235, "com.example.app:remote")
    ]
    assert installed == ["com.android.settings", "com.example.app"]
    commands = run.call_args_list
    assert commands[0].args[0][-1] == "PID=,STAT=,NAME="
    assert commands[1].args[0][-3:] == ["pm", "list", "packages"]


def test_adb_foreground_activity_parser():
    dumpsys = (
        "  topResumedActivity=ActivityRecord{abc u0 "
        "com.android.settings/.Settings$HomepageActivity t42}\n"
    )
    with patch("android_runtime.adapters.adb_adapter.subprocess.run", return_value=completed(dumpsys)):
        foreground = ADBAdapter().get_foreground_app("serial")
    assert foreground is not None
    assert foreground.package_name == "com.android.settings"
    assert foreground.activity_name == ".Settings$HomepageActivity"


def test_adb_dump_package_binds_serial_and_read_only_flags():
    with patch("android_runtime.adapters.adb_adapter.subprocess.run", return_value=completed(COMPLETE_DUMP)) as run:
        output = ADBAdapter().dump_package("emulator-5554", "com.example.app")
    assert output.startswith("Activity Resolver Table")
    assert run.call_args.args[0] == [
        "adb", "-s", "emulator-5554", "shell", "dumpsys", "package", "--all-components", "-f", "com.example.app"
    ]
    assert run.call_args.kwargs["shell"] is False


def test_adb_dump_package_can_disable_optional_metadata():
    with patch("android_runtime.adapters.adb_adapter.subprocess.run", return_value=completed(COMPLETE_DUMP)) as run:
        ADBAdapter().dump_package("emulator-5554", "com.example.app", all_components=False, detailed_filters=False)
    assert run.call_args.args[0][-4:] == ["shell", "dumpsys", "package", "com.example.app"]


def test_adb_dump_package_missing_package_is_structured():
    with patch(
        "android_runtime.adapters.adb_adapter.subprocess.run",
        return_value=completed("Unable to find package: com.example.app\n"),
    ):
        with pytest.raises(RuntimeEngineError) as caught:
            ADBAdapter().dump_package("emulator-5554", "com.example.app")
    assert caught.value.error_code == "INTENT_PACKAGE_NOT_FOUND"
    assert caught.value.http_status == 404


def test_adb_dump_package_rejects_invalid_package_before_execution():
    with patch("android_runtime.adapters.adb_adapter.subprocess.run") as run:
        with pytest.raises(RuntimeEngineError) as caught:
            ADBAdapter().dump_package("emulator-5554", "invalid")
    assert caught.value.error_code == "INVALID_ARGUMENT"
    run.assert_not_called()


def test_adb_dump_package_rejects_oversized_output():
    with patch("android_runtime.adapters.adb_adapter.subprocess.run", return_value=completed("x" * (4 * 1024 * 1024 + 1))):
        with pytest.raises(RuntimeEngineError) as caught:
            ADBAdapter().dump_package("emulator-5554", "com.example.app")
    assert caught.value.error_code == "INTENT_PACKAGE_DUMP_TOO_LARGE"
    assert caught.value.detail.retryable is False

#!/usr/bin/env python3
"""Emit a truthful, structured Phase 1 environment readiness report."""

from __future__ import annotations

import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from typing import Any

from android_runtime.adapters.adb_adapter import ADBAdapter
from android_runtime.adapters.frida_adapter import FridaAdapter
from android_runtime.errors import RuntimeEngineError, sanitize_text


PASS = "PASS"
FAIL = "FAIL"


def command_version(command: list[str], timeout: float = 15) -> tuple[str, str]:
    executable = shutil.which(command[0])
    if executable is None:
        return FAIL, f"{command[0]} is not installed or not on PATH"
    try:
        result = subprocess.run(
            [executable, *command[1:]],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return FAIL, sanitize_text(exc)
    output = (result.stdout or result.stderr).strip()
    if result.returncode != 0:
        return FAIL, sanitize_text(output or f"exit code {result.returncode}")
    return PASS, sanitize_text(output.splitlines()[0] if output else "available")


def main() -> int:
    statuses: dict[str, str] = {}
    details: dict[str, Any] = {}

    python_ready = sys.version_info[:2] == (3, 12)
    statuses["python"] = PASS if python_ready else FAIL
    details["python"] = {
        "version": platform.python_version(),
        "executable": sys.executable,
        "required": "3.12.x",
    }

    uv_status, uv_detail = command_version(["uv", "--version"])
    statuses["uv"] = uv_status
    details["uv"] = uv_detail

    adb = ADBAdapter(timeout_seconds=8)
    adb_status = adb.check_adb_available()
    statuses["adb"] = PASS if adb_status.available else FAIL
    details["adb"] = adb_status.model_dump(mode="json")

    devices = []
    if adb_status.available:
        try:
            devices = adb.list_devices()
            statuses["adb_server"] = PASS
            details["adb_server"] = {"responsive": True, "visible_device_count": len(devices)}
        except RuntimeEngineError as exc:
            statuses["adb_server"] = FAIL
            details["adb_server"] = exc.to_dict()
    else:
        statuses["adb_server"] = FAIL
        details["adb_server"] = "not checked because ADB is unavailable"

    connected = [device for device in devices if device.state == "device"]
    statuses["android_device"] = PASS if connected else FAIL
    details["android_device"] = {
        "ready_count": len(connected),
        "devices": [
            {"serial": device.serial, "state": device.state, "model": device.model}
            for device in devices
        ],
        "message": None if connected else "No authorized online Android device is connected",
    }

    frida = FridaAdapter(timeout_seconds=8)
    frida_client = frida.check_frida_available()
    statuses["frida_client"] = PASS if frida_client.available else FAIL
    details["frida_client"] = frida_client.model_dump(mode="json")

    server_results = []
    for device in connected:
        try:
            status = frida.get_device_frida_version(device.serial)
            server_results.append(status.model_dump(mode="json"))
        except Exception as exc:
            server_results.append({
                "device_serial": device.serial,
                "server_reachable": False,
                "error": sanitize_text(f"{type(exc).__name__}: {exc}"),
            })
    usable_server = any(
        result.get("server_reachable") and result.get("compatible") is not False
        for result in server_results
    )
    statuses["frida_server"] = PASS if usable_server else FAIL
    details["frida_server"] = {
        "devices": server_results,
        "message": None if usable_server else "No reachable compatible Frida Server on an online device",
    }

    hermes_status, hermes_detail = command_version(["hermes", "--version"], timeout=20)
    statuses["hermes"] = hermes_status
    details["hermes"] = hermes_detail

    if hermes_status == PASS:
        project = Path(__file__).resolve().parents[1]
        plugin = project / "hermes" / "plugin" / "android_runtime"
        try:
            doctor = subprocess.run(
                ["hermes", "plugins", "doctor", str(plugin), "--ci"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=90,
                check=False,
                shell=False,
            )
            statuses["hermes_plugin_api"] = PASS if doctor.returncode == 0 else FAIL
            details["hermes_plugin_api"] = {
                "doctor_exit_code": doctor.returncode,
                "output": sanitize_text(doctor.stdout or doctor.stderr, limit=800),
            }
        except (OSError, subprocess.TimeoutExpired) as exc:
            statuses["hermes_plugin_api"] = FAIL
            details["hermes_plugin_api"] = sanitize_text(exc)
    else:
        statuses["hermes_plugin_api"] = FAIL
        details["hermes_plugin_api"] = "not checked because Hermes is unavailable"

    required = (
        "python", "uv", "adb", "adb_server", "android_device",
        "frida_client", "frida_server", "hermes", "hermes_plugin_api",
    )
    overall = PASS if all(statuses[name] == PASS for name in required) else FAIL
    report = {**statuses, "overall": overall, "details": details}
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if overall == PASS else 1


if __name__ == "__main__":
    sys.exit(main())

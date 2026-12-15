"""Read-only Android Debug Bridge adapter.

Every device operation binds an explicit serial with ``-s``. External input is
never interpolated into a shell command and every subprocess has a deadline.
"""

from __future__ import annotations

import re
import subprocess
from typing import Any

from ..errors import (
    RuntimeEngineError,
    conflict,
    invalid_argument,
    not_found,
    sanitize_text,
    unavailable,
)
from ..models import ComponentStatus, DeviceInfo, DeviceSummary, ForegroundApp, ProcessInfo
from ..validation import validate_package_name, validate_pid, validate_serial

_PROP_RE = re.compile(r"^\[([^]]+)]:\s*\[(.*)]$")
_PACKAGE_RE = re.compile(
    r"(?:[A-Za-z_][A-Za-z0-9_]*\.)+[A-Za-z_][A-Za-z0-9_]*"
)
_ACTIVITY_RE = re.compile(
    rf"(?:topResumedActivity|mResumedActivity|mFocusedApp)[^\n]*?"
    rf"({_PACKAGE_RE.pattern})/([^\s}}]+)"
)


class ADBAdapter:
    def __init__(self, executable: str = "adb", timeout_seconds: float = 10.0) -> None:
        self.executable = executable
        self.timeout_seconds = float(timeout_seconds)

    @staticmethod
    def _serial(serial: str) -> str:
        try:
            return validate_serial(serial)
        except ValueError as exc:
            raise invalid_argument("device_serial", exc, value=serial) from exc

    def _run(
        self,
        arguments: list[str],
        *,
        serial: str | None = None,
        timeout_seconds: float | None = None,
    ) -> subprocess.CompletedProcess[str]:
        command = [self.executable]
        if serial is not None:
            command.extend(["-s", self._serial(serial)])
        command.extend(arguments)
        timeout = self.timeout_seconds if timeout_seconds is None else float(timeout_seconds)
        try:
            completed = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
                shell=False,
            )
        except FileNotFoundError as exc:
            raise unavailable(
                "ADB_NOT_INSTALLED",
                "ADB executable was not found; install Android platform-tools",
                retryable=False,
                context={"executable": self.executable},
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeEngineError(
                "ADB_TIMEOUT",
                f"ADB operation exceeded {timeout:g} seconds",
                retryable=True,
                context={"operation": arguments[0] if arguments else "unknown", "device_serial": serial},
                http_status=504,
            ) from exc
        except OSError as exc:
            raise unavailable(
                "ADB_EXECUTION_FAILED",
                f"ADB could not be executed: {sanitize_text(exc)}",
                context={"operation": arguments[0] if arguments else "unknown"},
            ) from exc

        if completed.returncode != 0:
            self._raise_command_error(completed, serial=serial, operation=arguments[0])
        return completed

    @staticmethod
    def _raise_command_error(
        completed: subprocess.CompletedProcess[str], *, serial: str | None, operation: str
    ) -> None:
        output = sanitize_text(completed.stderr or completed.stdout)
        lower = output.lower()
        context = {"device_serial": serial, "operation": operation, "detail": output}
        if "more than one device" in lower:
            raise conflict(
                "MULTIPLE_DEVICES",
                "ADB reported multiple devices; an explicit device_serial is required",
                context,
            )
        if "device" in lower and ("not found" in lower or "not connected" in lower):
            raise not_found("DEVICE_NOT_FOUND", "The explicitly selected ADB device was not found", context)
        if "unauthorized" in lower:
            raise conflict("DEVICE_UNAUTHORIZED", "Authorize this computer on the selected device", context)
        if "offline" in lower:
            raise conflict("DEVICE_OFFLINE", "The selected Android device is offline", context)
        if "unknown command" in lower or "not supported" in lower or "usage:" in lower:
            raise RuntimeEngineError(
                "ADB_COMMAND_UNSUPPORTED",
                "The selected device does not support this read-only ADB operation",
                context=context,
                http_status=422,
            )
        raise RuntimeEngineError(
            "ADB_COMMAND_FAILED",
            "ADB operation failed",
            retryable=True,
            context={**context, "exit_code": completed.returncode},
            http_status=502,
        )

    def check_adb_available(self) -> ComponentStatus:
        try:
            result = self._run(["version"], timeout_seconds=min(self.timeout_seconds, 5.0))
        except RuntimeEngineError as exc:
            return ComponentStatus(available=False, error=exc.detail)
        first_line = result.stdout.splitlines()[0] if result.stdout.splitlines() else "unknown"
        return ComponentStatus(available=True, version=sanitize_text(first_line, limit=120))

    def list_devices(self) -> list[DeviceSummary]:
        result = self._run(["devices", "-l"])
        devices: list[DeviceSummary] = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line or line.startswith("List of devices") or line.startswith("*"):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            serial, state = parts[0], parts[1]
            attributes: dict[str, str] = {}
            for token in parts[2:]:
                key, separator, value = token.partition(":")
                if separator:
                    attributes[key] = value
            try:
                devices.append(
                    DeviceSummary(
                        serial=serial,
                        state=state,
                        model=attributes.get("model"),
                        product=attributes.get("product"),
                        device=attributes.get("device"),
                        transport_id=attributes.get("transport_id"),
                    )
                )
            except ValueError as exc:
                raise RuntimeEngineError(
                    "ADB_RESPONSE_INVALID",
                    "ADB returned a device record with an unsupported format",
                    context={"operation": "devices"},
                    http_status=502,
                ) from exc
        return devices

    def get_device_info(self, serial: str) -> DeviceInfo:
        self._serial(serial)
        state = self.get_device_state(serial)
        result = self._run(["shell", "getprop"], serial=serial)
        properties: dict[str, str] = {}
        for line in result.stdout.splitlines():
            match = _PROP_RE.match(line.strip())
            if match:
                properties[match.group(1)] = match.group(2)
        sdk_raw = properties.get("ro.build.version.sdk")
        try:
            sdk = int(sdk_raw) if sdk_raw else None
        except ValueError:
            sdk = None
        version = properties.get("ro.build.version.release") or None
        return DeviceInfo(
            serial=serial,
            state=state,
            model=properties.get("ro.product.model") or None,
            manufacturer=properties.get("ro.product.manufacturer") or None,
            android_version=version,
            sdk=sdk,
            abi=properties.get("ro.product.cpu.abi") or None,
        )

    def get_android_version(self, serial: str) -> str:
        result = self._run(
            ["shell", "getprop", "ro.build.version.release"], serial=self._serial(serial)
        )
        version = result.stdout.strip()
        if not version or len(version) > 64:
            raise RuntimeEngineError(
                "ANDROID_VERSION_UNKNOWN",
                "The device did not return a usable Android version",
                context={"device_serial": serial},
                http_status=502,
            )
        return version

    def get_device_state(self, serial: str) -> str:
        result = self._run(["get-state"], serial=self._serial(serial))
        state = result.stdout.strip().lower()
        if not state or len(state) > 32:
            raise RuntimeEngineError(
                "DEVICE_STATE_UNKNOWN",
                "ADB did not return a usable device state",
                context={"device_serial": serial},
                http_status=502,
            )
        return state

    def list_running_processes(self, serial: str) -> list[ProcessInfo]:
        result = self._run(
            ["shell", "ps", "-A", "-o", "PID=,STAT=,NAME="], serial=self._serial(serial)
        )
        processes: list[ProcessInfo] = []
        for line in result.stdout.splitlines():
            parts = line.strip().split(None, 2)
            if len(parts) != 3 or not parts[0].isdigit():
                continue
            try:
                processes.append(ProcessInfo(pid=int(parts[0]), state=parts[1], name=parts[2].strip()))
            except ValueError:
                # Kernel pseudo-process names are not App targets; omit records
                # whose names cannot be represented by the process contract.
                continue
        if not processes and result.stdout.strip():
            raise RuntimeEngineError(
                "ADB_RESPONSE_INVALID",
                "Unable to parse the device process list",
                context={"device_serial": serial},
                http_status=502,
            )
        return processes

    def list_running_processes_with_uid(self, serial: str) -> list[ProcessInfo]:
        """Best-effort UID enrichment without weakening the existing ps fallback."""
        try:
            result = self._run(
                ["shell", "ps", "-A", "-o", "PID=,UID=,STAT=,NAME="],
                serial=self._serial(serial),
            )
        except RuntimeEngineError as exc:
            if exc.error_code != "ADB_COMMAND_UNSUPPORTED":
                raise
            return self.list_running_processes(serial)
        processes: list[ProcessInfo] = []
        for line in result.stdout.splitlines():
            parts = line.strip().split(None, 3)
            if len(parts) != 4 or not parts[0].isdigit() or not parts[1].isdigit():
                continue
            try:
                processes.append(ProcessInfo(
                    pid=int(parts[0]), uid=int(parts[1]), state=parts[2], name=parts[3].strip()
                ))
            except ValueError:
                continue
        return processes if processes else self.list_running_processes(serial)

    def get_process_start_time_ticks(self, serial: str, pid: int) -> int:
        """Read Linux start-time ticks to distinguish same-name PID reuse."""
        try:
            pid = validate_pid(pid)
        except ValueError as exc:
            raise invalid_argument("pid", exc, value=pid) from exc
        result = self._run(
            ["shell", "cat", f"/proc/{pid}/stat"], serial=self._serial(serial)
        )
        output = result.stdout.strip()
        try:
            fields = output.rsplit(")", 1)[1].strip().split()
            start_time = int(fields[19])  # Field 22 overall; field 3 is index 0 here.
        except (IndexError, ValueError) as exc:
            raise RuntimeEngineError(
                "PROCESS_IDENTITY_UNAVAILABLE",
                "Unable to parse the target process start-time identity",
                context={"device_serial": serial, "pid": pid},
                http_status=502,
            ) from exc
        if start_time < 0:
            raise RuntimeEngineError(
                "PROCESS_IDENTITY_UNAVAILABLE",
                "The target process returned an invalid start-time identity",
                context={"device_serial": serial, "pid": pid},
                http_status=502,
            )
        return start_time

    def get_adb_user_id(self, serial: str) -> int:
        """Detect the ADB shell UID without changing device/root configuration."""
        result = self._run(["shell", "id", "-u"], serial=self._serial(serial))
        try:
            return int(result.stdout.strip())
        except ValueError as exc:
            raise RuntimeEngineError(
                "ROOT_STATUS_UNKNOWN",
                "Unable to determine the ADB shell UID",
                context={"device_serial": serial},
                http_status=502,
            ) from exc

    def list_installed_packages(self, serial: str) -> list[str]:
        result = self._run(["shell", "pm", "list", "packages"], serial=self._serial(serial))
        packages: set[str] = set()
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line.startswith("package:"):
                continue
            candidate = line[len("package:") :].strip()
            try:
                packages.add(validate_package_name(candidate))
            except ValueError:
                continue
        return sorted(packages)

    def installed_apk_paths(self, serial: str, package_name: str) -> list[str]:
        serial = self._serial(serial)
        try:
            package_name = validate_package_name(package_name)
        except ValueError as exc:
            raise invalid_argument("package_name", exc, value=package_name) from exc
        result = self._run(["shell", "pm", "path", package_name], serial=serial)
        paths: list[str] = []
        for line in result.stdout.splitlines():
            if not line.startswith("package:"):
                if line.strip():
                    raise conflict("INSTALLED_APK_PATH_INVALID", "Package Manager returned an unrecognized APK path row", {})
                continue
            path = line.removeprefix("package:").strip()
            if (not path.startswith("/") or not path.endswith(".apk") or "\x00" in path
                    or any(part in {"", ".", ".."} for part in path.split("/")[1:])):
                raise conflict("INSTALLED_APK_PATH_INVALID", "Package Manager returned an unsafe or incomplete APK path", {})
            paths.append(path)
        # Package Manager versions may repeat a row.  Normalize before layout
        # validation so duplicates are not mistaken for installed splits.
        paths = list(dict.fromkeys(paths))
        if not paths:
            raise not_found("INSTALLED_APP_NOT_FOUND", "The selected package has no installed APK path", {"package_name": package_name})
        return paths

    def installed_apk_identity(self, serial: str, package_name: str) -> dict[str, Any]:
        paths = self.installed_apk_paths(serial, package_name)
        if len(paths) > 1:
            raise conflict(
                "UNSUPPORTED_TARGET_PACKAGE_LAYOUT",
                "Multiple installed APK paths are unsupported; split APK Active Validation is BLOCKED",
                {"package_name": package_name, "apk_path_count": len(paths), "status": "BLOCKED"},
            )
        base = paths[0]
        if not base.endswith("/base.apk"):
            raise conflict("INSTALLED_BASE_APK_UNKNOWN", "Exactly one installed base APK is required for Target Binding", {})
        output = self._run(["shell", "sha256sum", base], serial=serial).stdout.strip()
        match = re.fullmatch(r"([a-f0-9]{64})\s+\*?(.+)", output)
        if not match or match.group(2) != base:
            raise conflict("INSTALLED_APK_HASH_UNAVAILABLE", "Cannot verify the installed APK SHA-256", {})
        if self.installed_apk_paths(serial, package_name) != paths:
            raise conflict("INSTALLED_APK_CHANGED", "Installed APK paths changed during Target Discovery", {})
        return {"path": base, "paths": paths, "sha256": match.group(1)}

    def installed_apk_hash(self, serial: str, package_name: str) -> str:
        return self.installed_apk_identity(serial, package_name)["sha256"]

    def dump_package(
        self,
        serial: str,
        package_name: str,
        *,
        all_components: bool = True,
        detailed_filters: bool = True,
    ) -> str:
        """Read only the selected package's declaration and resolver metadata."""
        serial = self._serial(serial)
        try:
            package_name = validate_package_name(package_name)
        except ValueError as exc:
            raise invalid_argument("package_name", exc, value=package_name) from exc
        arguments = ["shell", "dumpsys", "package"]
        if all_components:
            arguments.append("--all-components")
        if detailed_filters:
            arguments.append("-f")
        arguments.append(package_name)
        result = self._run(arguments, serial=serial)
        if "Unable to find package" in result.stdout:
            raise not_found(
                "INTENT_PACKAGE_NOT_FOUND",
                "The selected package is not installed on the authorized device",
                {"device_serial": serial, "package_name": package_name},
            )
        if len(result.stdout.encode("utf-8")) > 4 * 1024 * 1024:
            raise RuntimeEngineError(
                "INTENT_PACKAGE_DUMP_TOO_LARGE",
                "Package metadata exceeds the 4 MiB discovery limit",
                retryable=False,
                context={"device_serial": serial, "package_name": package_name},
                http_status=422,
            )
        from ..intents.discovery import validate_package_dump, validate_package_dump_diagnostics
        validate_package_dump_diagnostics(package_name, result.stderr or "", device_serial=serial)
        validate_package_dump(package_name, result.stdout, device_serial=serial)
        return result.stdout

    def get_foreground_app(self, serial: str) -> ForegroundApp | None:
        result = self._run(["shell", "dumpsys", "activity", "activities"], serial=self._serial(serial))
        for line in result.stdout.splitlines():
            if not any(marker in line for marker in ("topResumedActivity", "mResumedActivity", "mFocusedApp")):
                continue
            match = _ACTIVITY_RE.search(line)
            if match:
                return ForegroundApp(package_name=match.group(1), activity_name=match.group(2))
        return None

    def get_runtime_diagnostics(self) -> dict[str, Any]:
        """Return only non-sensitive adapter configuration for diagnostics."""
        return {"timeout_seconds": self.timeout_seconds, "executable": self.executable}

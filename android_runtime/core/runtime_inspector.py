"""Read-only App runtime discovery built on the unified DeviceManager."""

from __future__ import annotations

from ..errors import RuntimeEngineError, conflict, not_found
from ..models import RunningApp, RunningAppsResult
from ..validation import (
    frida_name_is_consistent_with_process,
    process_belongs_to_package,
    validate_package_name,
    validate_pid,
    validate_serial,
)
from .device_manager import DeviceManager


class RuntimeInspector:
    def __init__(self, device_manager: DeviceManager) -> None:
        self.devices = device_manager

    def list_running_apps(self, serial: str) -> RunningAppsResult:
        serial = validate_serial(serial)
        device = self.devices.get_device_info(serial)
        processes = self.devices.list_running_processes(serial)
        packages = set(self.devices.list_installed_packages(serial))
        errors = list(device.collection_errors)

        foreground_package: str | None = None
        try:
            foreground = self.devices.get_foreground_app(serial)
            foreground_package = foreground.package_name if foreground else None
        except RuntimeEngineError as exc:
            errors.append(exc.detail)

        frida_pids: dict[int, str] = {}
        frida_known = device.frida_server_state.value == "ready"
        if frida_known:
            try:
                frida_pids = {
                    process.pid: process.name
                    for process in self.devices.enumerate_frida_processes(serial)
                }
            except RuntimeEngineError as exc:
                frida_known = False
                errors.append(exc.detail)

        apps: list[RunningApp] = []
        for process in processes:
            package_name = process.name.split(":", 1)[0]
            if package_name not in packages or not process_belongs_to_package(
                process.name, package_name
            ):
                continue
            attachable = None
            if frida_known:
                frida_name = frida_pids.get(process.pid)
                attachable = frida_name is not None and frida_name_is_consistent_with_process(
                    frida_name, process.name
                )
            apps.append(
                RunningApp(
                    package_name=package_name,
                    process_name=process.name,
                    pid=process.pid,
                    state=process.state,
                    foreground=(process.name == foreground_package) if foreground_package else None,
                    frida_attachable=attachable,
                )
            )
        apps.sort(key=lambda app: (app.package_name, app.pid, app.process_name))
        return RunningAppsResult(
            device_serial=serial,
            android_version=device.android_version,
            apps=apps,
            foreground_package=foreground_package,
            collection_errors=errors,
        )

    def _with_identity(self, serial: str, app: RunningApp) -> RunningApp:
        try:
            identity = self.devices.get_process_identity(
                serial, app.package_name, app.process_name, app.pid
            )
        except RuntimeEngineError:
            identity = None
        if not isinstance(identity, str):
            identity = None
        return app.model_copy(update={"process_identity": identity})

    def resolve_target(self, serial: str, package_name: str, pid: int | None = None) -> RunningApp:
        serial = validate_serial(serial)
        package_name = validate_package_name(package_name)
        if pid is not None:
            pid = validate_pid(pid)
        running = self.list_running_apps(serial)
        candidates = [app for app in running.apps if app.package_name == package_name]
        if pid is not None:
            for candidate in candidates:
                if candidate.pid == pid:
                    return self._with_identity(serial, candidate)
            for process in self.devices.list_running_processes(serial):
                if process.pid == pid:
                    raise conflict(
                        "PROCESS_IDENTITY_MISMATCH",
                        "The requested PID does not belong to the selected package",
                        {
                            "device_serial": serial,
                            "package_name": package_name,
                            "pid": pid,
                            "actual_process_name": process.name,
                        },
                    )
            raise not_found(
                "APP_PROCESS_NOT_FOUND",
                "The selected package/PID pair is not running on the selected device",
                {
                    "device_serial": serial,
                    "package_name": package_name,
                    "pid": pid,
                    "package_processes": [
                        {"pid": app.pid, "process_name": app.process_name} for app in candidates
                    ],
                },
            )
        if not candidates:
            raise not_found(
                "APP_PROCESS_NOT_FOUND",
                "The selected package has no running process on the selected device",
                {"device_serial": serial, "package_name": package_name},
            )
        if len(candidates) > 1:
            raise conflict(
                "MULTIPLE_APP_PROCESSES",
                "The package has multiple processes; explicitly select a PID",
                {
                    "device_serial": serial,
                    "package_name": package_name,
                    "candidates": [
                        {"pid": app.pid, "process_name": app.process_name} for app in candidates
                    ],
                },
            )
        return self._with_identity(serial, candidates[0])

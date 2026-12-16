"""Unified device access. Other core modules never call ADB/Frida directly."""

from __future__ import annotations

import hashlib
from typing import Callable, Any

from ..adapters.adb_adapter import ADBAdapter
from ..adapters.frida_adapter import FridaAdapter
from ..errors import RuntimeEngineError, conflict
from ..models import (
    DeviceInfo,
    DeviceListResponse,
    DeviceSummary,
    ForegroundApp,
    FridaAttachment,
    FridaAttachmentStatus,
    FridaServerState,
    FridaStatus,
    HealthResponse,
    ProcessInfo,
    ComponentStatus,
)
from .. import __version__


class DeviceManager:
    def __init__(self, adb: ADBAdapter, frida: FridaAdapter) -> None:
        self.adb = adb
        self.frida = frida

    @staticmethod
    def require_connected(state: str, serial: str) -> None:
        if state != "device":
            raise conflict(
                "DEVICE_NOT_READY",
                f"Selected device is not ready (state={state})",
                {"device_serial": serial, "state": state},
            )

    def list_devices(self) -> DeviceListResponse:
        devices = self.adb.list_devices()
        return DeviceListResponse(devices=devices, count=len(devices))

    def get_device_info(self, serial: str) -> DeviceInfo:
        device = self.adb.get_device_info(serial)
        self.require_connected(device.state, serial)
        frida_status = self.frida.get_device_frida_version(serial)
        device.frida_client_version = frida_status.client_version
        device.frida_server_version = frida_status.server_version
        device.frida_compatible = frida_status.compatible
        if frida_status.server_reachable:
            device.frida_server_state = (
                FridaServerState.INCOMPATIBLE
                if frida_status.compatible is False
                else FridaServerState.READY
            )
        else:
            device.frida_server_state = FridaServerState.UNAVAILABLE
        if frida_status.error is not None:
            device.collection_errors.append(frida_status.error)
        return device

    def get_device_state(self, serial: str) -> str:
        return self.adb.get_device_state(serial)

    def get_android_version(self, serial: str) -> str:
        return self.adb.get_android_version(serial)

    def list_running_processes(self, serial: str) -> list[ProcessInfo]:
        return self.adb.list_running_processes(serial)

    def list_running_processes_with_uid(self, serial: str) -> list[ProcessInfo]:
        return self.adb.list_running_processes_with_uid(serial)

    def get_process_identity(
        self, serial: str, package_name: str, process_name: str, pid: int
    ) -> str:
        start_time = self.adb.get_process_start_time_ticks(serial, pid)
        material = f"{serial}\0{package_name}\0{process_name}\0{pid}\0{start_time}"
        digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]
        return f"pi.v1.{digest}"

    def get_adb_user_id(self, serial: str) -> int:
        return self.adb.get_adb_user_id(serial)

    def list_installed_packages(self, serial: str) -> list[str]:
        return self.adb.list_installed_packages(serial)

    def dump_package(self, serial: str, package_name: str, *, all_components: bool = True, detailed_filters: bool = True) -> str:
        return self.adb.dump_package(
            serial,
            package_name,
            all_components=all_components,
            detailed_filters=detailed_filters,
        )

    def get_foreground_app(self, serial: str) -> ForegroundApp | None:
        return self.adb.get_foreground_app(serial)

    def get_frida_status(self, serial: str) -> FridaStatus:
        return self.frida.get_device_frida_version(serial)

    def enumerate_frida_processes(self, serial: str) -> list[ProcessInfo]:
        return self.frida.enumerate_processes(serial)

    def attach_process(
        self, serial: str, pid: int, *, expected_process_name: str
    ) -> FridaAttachment:
        return self.frida.attach_process(
            serial, pid, expected_process_name=expected_process_name
        )

    def detach_frida_session(self, attachment_id: str) -> FridaAttachmentStatus:
        return self.frida.detach_session(attachment_id)

    def get_frida_session_status(self, attachment_id: str) -> FridaAttachmentStatus:
        return self.frida.get_session_status(attachment_id)

    def create_script(self, attachment_id: str, execution_id: str, source: str, message_handler: Callable[..., Any],
                      cleanup_callback: str | None = None):
        if cleanup_callback is None:
            return self.frida.create_script(attachment_id, execution_id, source, message_handler)
        return self.frida.create_script(attachment_id, execution_id, source, message_handler,
                                        cleanup_callback=cleanup_callback)

    def load_script(self, execution_id: str):
        return self.frida.load_script(execution_id)

    def unload_script(self, execution_id: str):
        return self.frida.unload_script(execution_id)

    def get_script_runtime_status(self, execution_id: str):
        return self.frida.get_script_runtime_status(execution_id)

    def runtime_status(self) -> HealthResponse:
        adb_status = self.adb.check_adb_available()
        frida_status = self.frida.check_frida_available()
        errors = []
        if adb_status.error is not None:
            errors.append(adb_status.error)
        if frida_status.error is not None:
            errors.append(frida_status.error)
        device_count: int | None = None
        connected_count: int | None = None
        if adb_status.available:
            try:
                devices: list[DeviceSummary] = self.adb.list_devices()
            except RuntimeEngineError as exc:
                errors.append(exc.detail)
            else:
                device_count = len(devices)
                connected_count = sum(device.state == "device" for device in devices)
        return HealthResponse(
            version=__version__,
            adb=adb_status,
            frida=frida_status,
            device_count=device_count,
            connected_device_count=connected_count,
            collection_errors=errors,
        )

    @staticmethod
    def unavailable_status(error: RuntimeEngineError) -> ComponentStatus:
        return ComponentStatus(available=False, error=error.detail)

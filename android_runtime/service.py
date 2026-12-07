"""Dependency composition for the local Runtime Engine."""

from __future__ import annotations

from .adapters.adb_adapter import ADBAdapter
from .adapters.frida_adapter import FridaAdapter
from .config import RuntimeConfig
from .core.device_manager import DeviceManager
from .core.runtime_inspector import RuntimeInspector
from .core.session_manager import SessionManager


class RuntimeService:
    def __init__(self, config: RuntimeConfig) -> None:
        self.config = config
        self.adb = ADBAdapter(config.adb.executable, config.adb.timeout_seconds)
        self.frida = FridaAdapter(config.frida.timeout_seconds)
        self.devices = DeviceManager(self.adb, self.frida)
        self.inspector = RuntimeInspector(self.devices)
        self.sessions = SessionManager(self.devices, self.inspector, config.sessions.state_file)

    def shutdown(self) -> None:
        self.sessions.shutdown()

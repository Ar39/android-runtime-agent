"""Dependency composition for the local Runtime Engine."""

from __future__ import annotations

from .adapters.adb_adapter import ADBAdapter
from .adapters.frida_adapter import FridaAdapter
from .active.engine import ActiveValidationEngine
from .config import RuntimeConfig
from .core.device_manager import DeviceManager
from .core.runtime_inspector import RuntimeInspector
from .core.session_manager import SessionManager
from .intents.orchestration import IntentTaskOrchestrator
from .scripts.evidence import ScriptEvidenceCollector
from .scripts.executor import ScriptExecutor
from .scripts.validator import ScriptValidator
from .tasks.manager import TaskManager
from .webview.runner import WebViewTestRunner


class RuntimeService:
    def __init__(self, config: RuntimeConfig) -> None:
        self.config = config
        self.adb = ADBAdapter(config.adb.executable, config.adb.timeout_seconds)
        self.frida = FridaAdapter(config.frida.timeout_seconds)
        self.devices = DeviceManager(self.adb, self.frida)
        self.inspector = RuntimeInspector(self.devices)
        self.sessions = SessionManager(self.devices, self.inspector, config.sessions.state_file)
        self.script_evidence = ScriptEvidenceCollector(config.tasks.state_dir)
        self.script_validator = ScriptValidator()
        self.scripts = ScriptExecutor(
            self.sessions,
            self.devices,
            self.script_validator,
            self.script_evidence,
            output_max_bytes=config.tasks.script_output_max_bytes,
            output_rate_per_second=config.tasks.script_output_rate_per_second,
            session_poll_seconds=config.tasks.session_poll_seconds,
        )
        self.tasks = TaskManager(
            self.sessions,
            self.devices,
            self.inspector,
            self.scripts,
            self.script_validator,
            self.script_evidence,
            config.tasks.state_dir,
            max_workers=config.tasks.max_workers,
        )
        self.intent_orchestrator = IntentTaskOrchestrator(self.tasks, self.sessions)
        self.active_validation = ActiveValidationEngine(
            self.tasks,
            self.intent_orchestrator,
            f"{config.tasks.state_dir}/active-validations",
        )
        self.tasks.validator.active_validation = self.active_validation
        self.webview = WebViewTestRunner(
            self.tasks, self.sessions, config.tasks.state_dir,
            active_validation=self.active_validation,
        )

    def shutdown(self) -> None:
        self.tasks.shutdown()
        self.sessions.shutdown()

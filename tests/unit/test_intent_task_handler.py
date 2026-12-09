from __future__ import annotations

from pathlib import Path
from unittest.mock import Mock

from android_runtime.core.device_manager import DeviceManager
from android_runtime.intents.models import IntentSurfaceDiscoveryParameters
from android_runtime.tasks.handlers import TaskHandlers
from android_runtime.tasks.models import RuntimeTask, TaskType
from android_runtime.tasks.validator import ValidatedTask
from tests.fakes.frida import make_session, make_target

PROJECT = Path(__file__).resolve().parents[2]
DUMP = (PROJECT / "tests/fixtures/package_dump_nexuslauncher.txt").read_text()


def test_device_manager_forwards_read_only_package_dump():
    manager = DeviceManager(Mock(), Mock())
    manager.adb.dump_package.return_value = "dump"
    assert manager.dump_package("serial", "com.example.app", all_components=False, detailed_filters=False) == "dump"
    manager.adb.dump_package.assert_called_once_with(
        "serial", "com.example.app", all_components=False, detailed_filters=False
    )


def test_intent_surface_discovery_handler_returns_task_evidence():
    session = make_session().model_copy(update={
        "package_name": "com.google.android.apps.nexuslauncher",
        "process_name": "com.google.android.apps.nexuslauncher",
    })
    task = RuntimeTask(
        task_type=TaskType.INTENT_SURFACE_DISCOVERY,
        session_id=session.session_id,
        target=make_target(session),
        parameters={"include_deep_links": True, "max_components": 256, "max_routes": 256},
    )
    parameters = IntentSurfaceDiscoveryParameters.model_validate(task.parameters)
    devices = Mock()
    devices.dump_package.return_value = DUMP
    handler = TaskHandlers(Mock(), devices, Mock(), Mock())
    outcome = handler.intent_surface_discovery(ValidatedTask(task=task, parameters=parameters, session=session))
    assert outcome.result["package_name"] == session.package_name
    assert outcome.result["discovered_component_count"] == 19
    assert outcome.result["runtime_verified"] is False
    assert outcome.observations[0].data["task_id"] == task.task_id
    assert outcome.observations[0].data["type"] == "intent_surface_discovery"
    assert outcome.observations[0].evidence_ref == f"task://{task.task_id}/result"
    devices.dump_package.assert_called_once_with(
        session.device_serial,
        session.package_name,
        all_components=True,
        detailed_filters=True,
    )

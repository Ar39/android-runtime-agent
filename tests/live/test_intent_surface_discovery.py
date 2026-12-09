from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from android_runtime.config import load_config
from android_runtime.service import RuntimeService
from android_runtime.tasks.models import RuntimeTask, TaskStatus, TaskTarget, TaskType

SERIAL = os.getenv("ANDROID_RUNTIME_LIVE_SERIAL")
PACKAGE = os.getenv("ANDROID_RUNTIME_LIVE_PACKAGE", "com.google.android.apps.nexuslauncher")
PID = int(os.getenv("ANDROID_RUNTIME_LIVE_PID")) if os.getenv("ANDROID_RUNTIME_LIVE_PID") else None

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not SERIAL, reason="NOT RUN: an explicit authorized Android device is required for read-only Intent discovery"),
]


def test_live_intent_surface_discovery_is_read_only(tmp_path):
    """Package Manager discovery only; this test never dispatches an Intent."""
    assert SERIAL and PACKAGE
    config = load_config()
    config.sessions.state_file = str(tmp_path / "sessions.json")
    config.tasks.state_dir = str(tmp_path / "tasks")
    service = RuntimeService(config)
    try:
        target = service.inspector.resolve_target(SERIAL, PACKAGE, PID)
        session = service.sessions.create_session(SERIAL, PACKAGE, target.pid)
        task = RuntimeTask(
            task_type=TaskType.INTENT_SURFACE_DISCOVERY,
            session_id=session.session_id,
            target=TaskTarget(
                device_serial=session.device_serial,
                package_name=session.package_name,
                process_name=session.process_name,
                pid=session.pid,
                process_identity=session.process_identity,
            ),
            parameters={"include_deep_links": True, "max_components": 256, "max_routes": 256},
            timeout=20,
        )
        service.tasks.submit_task(task)
        result = service.tasks.wait_task(task.task_id, timeout=30)
        assert result is not None, "Intent discovery Task did not reach a result before its status deadline"
        artifact = Path("artifacts/phase3b_intent_discovery_live.json")
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
        assert result.status == TaskStatus.SUCCEEDED, result.model_dump(mode="json")
        assert result.result["package_name"] == PACKAGE
        assert result.result["runtime_verified"] is False
        assert result.observations
        assert result.observations[0].data["task_id"] == task.task_id
        assert result.observations[0].evidence_ref == f"task://{task.task_id}/result"
        assert all(
            route["verification_status"] == "runtime_unverified"
            for route in result.result["deep_links"]
        )
        assert result.script_execution_id is None
    finally:
        service.shutdown()

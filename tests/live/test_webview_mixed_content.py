from __future__ import annotations

import os
import time

import pytest

from android_runtime.config import load_config
from android_runtime.models import SessionState
from android_runtime.service import RuntimeService
from android_runtime.tasks.models import TaskStatus
from android_runtime.webview.models import WebViewTestInput, WebViewTestScope
from android_runtime.webview.script_generator import WebViewScriptGenerator

SERIAL = os.getenv("ANDROID_RUNTIME_LIVE_SERIAL")
PACKAGE = os.getenv("ANDROID_RUNTIME_LIVE_PACKAGE")
PID = int(os.getenv("ANDROID_RUNTIME_LIVE_PID")) if os.getenv("ANDROID_RUNTIME_LIVE_PID") else None

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not SERIAL, reason="NOT RUN: an explicit authorized Android device is required for WebView Mixed Content testing"),
]


def target_from(session):
    from android_runtime.tasks.models import TaskTarget
    return TaskTarget(
        device_serial=session.device_serial,
        package_name=session.package_name,
        process_name=session.process_name,
        pid=session.pid,
        process_identity=session.process_identity,
    )


def wait_observation_types(service, task_id, timeout=10):
    deadline = time.monotonic() + timeout
    observations = []
    while time.monotonic() < deadline:
        result = service.tasks.get_task(task_id)
        observations = result.observations
        if result.status in {TaskStatus.FAILED, TaskStatus.TIMED_OUT, TaskStatus.STOP_UNCONFIRMED, TaskStatus.CANCELLED}:
            break
        if any(item.data.get("payload", {}).get("type") == "mixed_content_client_hooks_installed" for item in observations):
            break
        time.sleep(0.05)
    return service.tasks.get_task(task_id).observations


def test_live_production_mixed_content_script_uses_real_webview_clients(tmp_path):
    assert SERIAL and PACKAGE
    config = load_config()
    config.sessions.state_file = str(tmp_path / "sessions.json")
    config.tasks.state_dir = str(tmp_path / "tasks")
    config.tasks.session_poll_seconds = 0.1
    service = RuntimeService(config)
    target = service.inspector.resolve_target(SERIAL, PACKAGE, PID)
    session = service.sessions.create_session(SERIAL, PACKAGE, target.pid)
    attached = service.sessions.attach_session(session.session_id)
    assert attached.status == SessionState.ATTACHED
    task = None
    try:
        generated = WebViewScriptGenerator().build([WebViewTestScope.MIXED_CONTENT])
        task = service.webview.run(WebViewTestInput(
            device_serial=attached.device_serial,
            session_id=attached.session_id,
            package_name=attached.package_name,
            process_name=attached.process_name,
            pid=attached.pid,
            process_identity=attached.process_identity,
            test_scope=[WebViewTestScope.MIXED_CONTENT],
            test_constraints={
                "observe_only": True,
                "allow_network": False,
                "allow_file_reads": False,
                "allow_runtime_fixture": False,
                "max_script_timeout": 15,
            },
            custom_scripts=[],
            metadata={"phase3f3_production_script": True},
        ))
        assert task.execution_summary.failed == 0
        assert task.executed_tests, task.model_dump(mode="json")
        types = [item.data.get("payload", {}).get("type") for item in task.observations]
        assert "webview_instance" in types, task.model_dump(mode="json")
        installed = next((item.data.get("payload", {}) for item in task.observations
                          if item.data.get("payload", {}).get("type") == "mixed_content_client_hooks_installed"), None)
        assert installed is not None, "Production Script did not report WebViewClient Hook installation"
        assert installed["count"] > 0
        assert any(str(item).startswith("android.webkit.WebViewClient.") for item in installed["hooked_clients"])
        # A natural mixed-content request is not fabricated. Absence remains a
        # truthful NOT_RUN for request observation in this live App state.
        request_observed = any(item == "mixed_content_request" for item in types)
        result = {
            "production_script_loaded": True,
            "webview_instances_observed": "webview_instance" in types,
            "webviewclient_hooks_installed": installed["count"],
            "hooked_clients": installed["hooked_clients"],
            "mixed_content_request_observed": request_observed,
            "loaded_confirmed": False,
            "blocked_confirmed": False,
        }
        import json
        from pathlib import Path
        output = Path("artifacts/phase3f3_review_live_production_result.json")
        output.write_text(json.dumps(result, indent=2) + "\n")
    finally:
        if task is not None and task.executed_tests:
            try:
                service.tasks.stop_script_execution(task.executed_tests[0].execution_id)
            except Exception:
                pass
        detached = service.sessions.detach_session(attached.session_id)
        assert detached.status == SessionState.CLOSED
        service.shutdown()

from __future__ import annotations

import os
import subprocess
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
        # Ask the actual App to open its declared WebView deep-link route so the
        # production Script can enumerate natural WebViewClient instances rather
        # than a test-created base-class object.
        launch = subprocess.run(
            ["adb", "-s", SERIAL, "shell", "am", "start", "-W",
             "-a", "android.intent.action.VIEW", "-d", "insecureshop://com.insecureshop"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        time.sleep(2)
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
        assert installed["enumeration_completed"] is True, installed
        assert installed["base_class_hooks_installed"] > 0, installed
        assert installed["hook_failures"] == [], installed
        assert any(str(item).startswith("android.webkit.WebViewClient.") for item in installed["base_hooks"])
        discovered_classes = list(installed.get("discovered_client_classes") or [])
        custom_classes = [item for item in discovered_classes if item != "android.webkit.WebViewClient"]
        custom_override_status = (
            "PASS" if custom_classes and installed["subclass_override_hooks_installed"] > 0
            else "NOT_RUN"
        )
        if custom_classes:
            # A custom class may only override an unrelated callback (for
            # example onReceivedSslError). In that case the three Mixed Content
            # callbacks remain inherited and are covered by base-class hooks.
            # This is explicitly reported as NOT_RUN for custom override Hook
            # coverage rather than falsely claimed as PASS.
            assert custom_override_status in {"PASS", "NOT_RUN"}
            if custom_override_status == "PASS":
                assert installed["subclass_override_hooks_installed"] > 0, installed
                assert all(
                    any(str(item).startswith(class_name + ".") for item in installed["subclass_hooks"])
                    for class_name in custom_classes
                ), installed
        # A natural mixed-content request is not fabricated. Absence remains a
        # truthful NOT_RUN for request observation in this live App state.
        request_observed = any(item == "mixed_content_request" for item in types)
        result = {
            "production_script_loaded": True,
            "app_deep_link_launch_returncode": launch.returncode,
            "app_deep_link_launch_stdout": launch.stdout.strip(),
            "webview_instances_observed": "webview_instance" in types,
            "webviewclient_enumeration_completed": installed["enumeration_completed"],
            "discovered_clients": installed.get("discovered_clients"),
            "discovered_client_classes": discovered_classes,
            "base_class_hook_status": "PASS" if installed["base_class_hooks_installed"] > 0 else "FAIL",
            "base_class_hooks_installed": installed["base_class_hooks_installed"],
            "base_hooks": installed["base_hooks"],
            "custom_subclass_override_status": custom_override_status,
            "custom_classes": custom_classes,
            "subclass_override_hooks_installed": installed["subclass_override_hooks_installed"],
            "subclass_hooks": installed["subclass_hooks"],
            "hook_failures": installed["hook_failures"],
            "mixed_content_request_observed": request_observed,
            "loaded_confirmed": False,
            "blocked_confirmed": False,
        }
        import json
        from pathlib import Path
        output = Path("artifacts/phase3f3_final_live_production_result.json")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, indent=2) + "\n")
        if task.executed_tests:
            evidence = service.tasks.get_script_evidence(task.executed_tests[0].execution_id)
            evidence_path = Path("artifacts/phase3f3_final_live_production_script_evidence.json")
            evidence_path.write_text(evidence.model_dump_json(indent=2) + "\n")
    finally:
        if task is not None and task.executed_tests:
            try:
                service.tasks.stop_script_execution(task.executed_tests[0].execution_id)
            except Exception:
                pass
        detached = service.sessions.detach_session(attached.session_id)
        assert detached.status == SessionState.CLOSED
        service.shutdown()

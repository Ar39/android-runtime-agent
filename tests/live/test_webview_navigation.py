from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import time

import pytest

from android_runtime.config import load_config
from android_runtime.models import SessionState
from android_runtime.service import RuntimeService
from android_runtime.webview.models import WebViewTestInput, WebViewTestScope

SERIAL = os.getenv("ANDROID_RUNTIME_LIVE_SERIAL")
PACKAGE = os.getenv("ANDROID_RUNTIME_LIVE_PACKAGE")
PID = int(os.getenv("ANDROID_RUNTIME_LIVE_PID")) if os.getenv("ANDROID_RUNTIME_LIVE_PID") else None
TEST_URL = os.getenv("ANDROID_RUNTIME_NAVIGATION_TEST_URL")

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        not SERIAL or not PACKAGE or not TEST_URL,
        reason="NOT RUN: an explicitly authorized device, package, and navigation_test_url are required",
    ),
]


def device_details(serial: str) -> dict:
    properties = ("ro.product.model", "ro.build.version.release", "ro.build.version.sdk")
    values = {}
    for item in properties:
        completed = subprocess.run(
            ["adb", "-s", serial, "shell", "getprop", item],
            capture_output=True, text=True, timeout=10, check=True,
        )
        values[item] = completed.stdout.strip()
    return values


def test_live_production_navigation_script_runs_all_entry_points(tmp_path):
    config = load_config()
    config.sessions.state_file = str(tmp_path / "sessions.json")
    config.tasks.state_dir = str(tmp_path / "tasks")
    config.tasks.session_poll_seconds = 0.1
    service = RuntimeService(config)
    attached = None
    report = None
    try:
        target = service.inspector.resolve_target(SERIAL, PACKAGE, PID)
        session = service.sessions.create_session(SERIAL, PACKAGE, target.pid)
        attached = service.sessions.attach_session(session.session_id)
        assert attached.status == SessionState.ATTACHED

        # Ask the actual App to open its declared WebView route so discovery
        # observes a natural instance before the Runtime Planner selects it.
        launch = subprocess.run(
            ["adb", "-s", SERIAL, "shell", "am", "start", "-W",
             "-a", "android.intent.action.VIEW", "-d", "insecureshop://com.insecureshop"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        time.sleep(2)
        report = service.webview.run(WebViewTestInput(
            device_serial=attached.device_serial,
            session_id=attached.session_id,
            package_name=attached.package_name,
            process_name=attached.process_name,
            pid=attached.pid,
            process_identity=attached.process_identity,
            test_scope=[WebViewTestScope.DISCOVERY, WebViewTestScope.NAVIGATION],
            test_constraints={
                "observe_only": True,
                "allow_network": TEST_URL.lower().startswith(("http://", "https://")),
                "allow_file_reads": False,
                "allow_runtime_fixture": False,
                "max_script_timeout": 12,
            },
            custom_scripts=[],
            metadata={"navigation_test_url": TEST_URL, "phase3f4_production_script": True},
        ))
        types = [item.data.get("payload", {}).get("type") for item in report.observations]
        installed = next(
            (item.data.get("payload", {}) for item in report.observations
             if item.data.get("payload", {}).get("type") == "webview_navigation_hook_installation"),
            None,
        )
        started_methods = {
            item.data.get("payload", {}).get("method")
            for item in report.observations
            if item.data.get("payload", {}).get("type") == "webview_navigation_test_started"
        }
        load_methods = {
            item.data.get("payload", {}).get("method")
            for item in report.observations
            if item.data.get("payload", {}).get("type") == "webview_url_load"
        }
        method_results = {
            item.data.get("payload", {}).get("method"): item.data.get("payload", {}).get("status")
            for item in report.observations
            if item.data.get("payload", {}).get("type") == "webview_navigation_test_started"
        }
        method_errors = {
            item.data.get("payload", {}).get("method"): item.data.get("payload", {}).get("error")
            for item in report.observations
            if item.data.get("payload", {}).get("type") == "webview_navigation_test_started"
        }
        assert installed is not None, "Production Script did not report navigation Hook installation"
        assert installed["enumeration_completed"] is True, installed
        assert installed["base_class_hooks_installed"] > 0, installed
        assert {"loadUrl", "postUrl", "loadDataWithBaseURL"}.issubset(started_methods), method_results
        if load_methods != started_methods:
            report.limitations = list(report.limitations) + [
                "Some navigation entry methods were attempted but their URL-load hook was not observed; actual method outcomes are retained in script evidence"
            ]
        if any(value != "METHOD_RETURNED" for value in method_results.values()):
            report.limitations = list(report.limitations) + [
                "Some navigation entry methods did not return normally; method-level failure evidence is retained and is not treated as page-load evidence"
            ]
        result = {
            "schema_version": 1,
            "source": "DEVICE_LIVE" if SERIAL and PACKAGE else "NOT_RUN",
            "device": {
                "serial": SERIAL,
                **device_details(SERIAL),
            },
            "package_name": PACKAGE,
            "app_deep_link_launch_returncode": launch.returncode,
            "app_deep_link_launch_stdout": launch.stdout.strip(),
            "navigation_test_url": TEST_URL,
            "execution_summary": report.execution_summary.model_dump(mode="json"),
            "executed_tests": [item.model_dump(mode="json") for item in report.executed_tests],
            "navigation_hook_installation": installed,
            "attempted_navigation_entry_methods": sorted(started_methods),
            "observed_navigation_url_load_methods": sorted(load_methods),
            "navigation_method_results": method_results,
            "navigation_method_errors": method_errors,
            "observed_navigation_event_types": sorted(item for item in types if item and item.startswith("webview_navigation")),
            "navigation_findings": [item.model_dump(mode="json") for item in report.findings if item.category == "WEBVIEW_NAVIGATION"],
            "limitations": report.limitations,
            "vulnerability_claimed": any(
                item.category == "WEBVIEW_NAVIGATION" and item.validation_status == "CONFIRMED"
                and item.severity != "INFO"
                for item in report.findings
            ),
        }
        output = Path("artifacts/phase3f4_live_navigation_result.json")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, indent=2) + "\n")
        evidence_outputs = []
        for index, executed in enumerate(report.executed_tests, start=1):
            evidence = service.tasks.get_script_evidence(executed.execution_id)
            evidence_path = Path(f"artifacts/phase3f4_live_navigation_script_{index}_evidence.json")
            evidence_path.write_text(evidence.model_dump_json(indent=2) + "\n")
            evidence_outputs.append(str(evidence_path))
        result["script_evidence_files"] = evidence_outputs
        output.write_text(json.dumps(result, indent=2) + "\n")
    finally:
        if attached is not None:
            service.sessions.detach_session(attached.session_id)
        service.shutdown()

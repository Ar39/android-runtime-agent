from __future__ import annotations

import stat
import uuid
from unittest.mock import Mock

from android_runtime.models import SessionState
from android_runtime.tasks.models import TaskResult, TaskStatus, TaskType
from android_runtime.webview.analysis import FindingValidator
from android_runtime.webview.models import (
    FindingSeverity,
    FindingValidationStatus,
    WebViewTestInput,
    WebViewTestScope,
)
from android_runtime.webview.planner import WebViewNavigationPlanner
from android_runtime.webview.runner import WebViewTestRunner
from android_runtime.webview.script_generator import WebViewScriptGenerator
from tests.fakes.frida import make_session, make_target

EXECUTION_ID = f"EXE_{uuid.uuid4().hex}"


def navigation_obs(kind, payload=None):
    target = make_target(make_session())
    from android_runtime.tasks.models import TaskObservation
    return TaskObservation(
        observation_type="FRIDA_MESSAGE",
        source=f"frida://{EXECUTION_ID}",
        target=target,
        data={"message_type": "send", "payload": {"type": kind, **(payload or {})}},
        confidence="RUNTIME_REPORTED",
        evidence_ref=f"script://{EXECUTION_ID}/message/{uuid.uuid4().hex}",
    )


def instance_obs(instance_id=42):
    return navigation_obs("webview_instance", {
        "webview_instance_id": instance_id,
        "java_class": "android.webkit.WebView",
        "current_url": "https://current.example",
    })


def test_navigation_script_covers_all_required_entry_points_and_custom_clients():
    generated = WebViewScriptGenerator().build([WebViewTestScope.NAVIGATION])
    source = generated.source
    for method in ("loadUrl", "postUrl", "loadDataWithBaseURL"):
        assert f'"{method}"' in source
    for field in (
        "navigation_id", "webview_instance_id", "url", "method", "scheme",
        "source", "untrusted_input", "timestamp", "event_monotonic_ms",
    ):
        assert field in source
    assert source.count("shouldOverrideUrlLoading") >= 2
    assert "getDeclaredMethods()" in source
    assert "Java.ClassFactory.get(loader).use(className)" in source
    assert "webview_navigation_hook_installation" in generated.expected_observations
    assert "IActivityTaskManager$Stub$Proxy" in source
    assert "IActivityManager$Stub$Proxy" in source


def test_navigation_script_distinguishes_allowed_and_blocked_return_values():
    source = WebViewScriptGenerator().build([WebViewTestScope.NAVIGATION]).source
    assert 'result === true ? "BLOCKED"' in source
    assert '(result === false ? "ALLOWED"' in source
    assert '"LOAD_STARTED"' in source
    assert '"LOADED"' in source
    assert "EXTERNAL_LAUNCHED" in source


def test_untrusted_loaded_navigation_is_confirmed_without_hook_only_claim():
    observations = [
        navigation_obs("webview_url_load", {
            "navigation_id": "NAV_1", "webview_instance_id": 42,
            "url": "javascript:alert(1)", "scheme": "javascript", "method": "loadUrl",
            "source": "com.example.app", "untrusted_input": True,
        }),
        navigation_obs("webview_navigation_callback", {
            "navigation_id": "NAV_1", "webview_instance_id": 42,
            "callback": "shouldOverrideUrlLoading", "url": "javascript:alert(1)",
            "decision": "ALLOWED", "java_class": "com.example.CustomWebViewClient",
            "runtime_override": True,
        }),
        navigation_obs("webview_navigation_callback", {
            "navigation_id": "NAV_1", "webview_instance_id": 42,
            "callback": "onPageFinished", "url": "javascript:alert(1)",
            "load_status": "LOADED",
        }),
    ]
    finding = FindingValidator().analyze(observations).findings[0]
    assert finding.navigation_id == "NAV_1"
    assert finding.navigation_status.value == "LOADED"
    assert finding.untrusted_input is True
    assert finding.webview_instance_id == "42"
    assert finding.validation_status == FindingValidationStatus.CONFIRMED
    assert finding.observation_refs


def test_untrusted_allowed_without_final_load_is_inconclusive():
    observations = [
        navigation_obs("webview_url_load", {
            "navigation_id": "NAV_2", "webview_instance_id": 42,
            "url": "https://untrusted.example", "scheme": "https", "method": "loadUrl",
            "source": "com.example.app", "untrusted_input": True,
        }),
        navigation_obs("webview_navigation_callback", {
            "navigation_id": "NAV_2", "webview_instance_id": 42,
            "callback": "shouldOverrideUrlLoading", "url": "https://untrusted.example",
            "decision": "ALLOWED",
        }),
    ]
    finding = next(item for item in FindingValidator().analyze(observations).findings
                   if item.title == "Untrusted WebView navigation result is inconclusive")
    assert finding.navigation_status.value == "ALLOWED"
    assert finding.validation_status == FindingValidationStatus.INCONCLUSIVE
    assert "The page load result was not observed" in finding.uncertain_facts


def test_untrusted_blocked_navigation_is_not_a_vulnerability():
    observations = [
        navigation_obs("webview_url_load", {
            "navigation_id": "NAV_3", "webview_instance_id": 42,
            "url": "intent://blocked", "scheme": "intent", "method": "loadUrl",
            "source": "com.example.app", "untrusted_input": True,
        }),
        navigation_obs("webview_navigation_callback", {
            "navigation_id": "NAV_3", "webview_instance_id": 42,
            "callback": "shouldOverrideUrlLoading", "url": "intent://blocked",
            "decision": "BLOCKED", "return_value": True,
        }),
    ]
    finding = FindingValidator().analyze(observations).findings[0]
    assert finding.title == "Untrusted WebView navigation was blocked"
    assert finding.severity == FindingSeverity.INFO
    assert finding.navigation_status.value == "BLOCKED"


def test_external_launch_requires_external_result_evidence():
    observations = [
        navigation_obs("webview_url_load", {
            "navigation_id": "NAV_4", "webview_instance_id": 42,
            "url": "intent://external", "scheme": "intent", "method": "loadUrl",
            "source": "com.example.app", "untrusted_input": True,
        }),
        navigation_obs("webview_navigation_callback", {
            "navigation_id": "NAV_4", "webview_instance_id": 42,
            "callback": "shouldOverrideUrlLoading", "url": "intent://external",
            "decision": "BLOCKED",
        }),
        navigation_obs("webview_external_navigation", {
            "navigation_id": "NAV_4", "url": "intent://external", "scheme": "intent",
            "target_package": "com.other.app", "own_package": "com.example.app",
            "target_is_external": True,
            "external_navigation": {
                "status": "EXTERNAL_LAUNCHED", "launcher_class": "android.app.IActivityTaskManager$Stub$Proxy",
                "launcher_method": "startActivity", "return_value": 0,
            },
        }),
    ]
    finding = FindingValidator().analyze(observations).findings[0]
    assert finding.title == "Untrusted WebView navigation launched an external application"
    assert finding.navigation_status.value == "EXTERNAL_LAUNCHED"
    assert finding.external_navigation["status"] == "EXTERNAL_LAUNCHED"


def input_for(session, **updates):
    values = {
        "device_serial": session.device_serial,
        "session_id": session.session_id,
        "package_name": session.package_name,
        "process_name": session.process_name,
        "pid": session.pid,
        "process_identity": session.process_identity,
        "test_scope": [WebViewTestScope.DISCOVERY, WebViewTestScope.NAVIGATION],
        "test_constraints": {
            "observe_only": True, "allow_network": True,
            "allow_file_reads": False, "allow_runtime_fixture": False,
            "max_script_timeout": 12,
        },
        "custom_scripts": [],
        "metadata": {"navigation_test_url": "https://runtime-planner.example"},
    }
    values.update(updates)
    return WebViewTestInput(**values)


def successful_result(task, observations):
    execution_id = f"EXE_{uuid.uuid4().hex}"
    return TaskResult(
        task_id=task.task_id,
        task_type=TaskType.FRIDA_SCRIPT_EXECUTE,
        status=TaskStatus.SUCCEEDED,
        result={"script_status": "SCRIPT_COMPLETED", "script_hash": "a" * 64},
        observations=observations,
        script_execution_id=execution_id,
        evidence_refs=[f"script://{execution_id}/evidence"],
        operation_may_still_be_running=False,
    )


def test_runner_passes_observation_to_planner_and_executes_active_navigation(tmp_path):
    session = make_session(status=SessionState.ATTACHED)
    first = [instance_obs(42)]
    second = [
        navigation_obs("webview_url_load", {
            "navigation_id": "NAV_1", "webview_instance_id": 42,
            "url": "https://runtime-planner.example", "scheme": "https", "method": "loadUrl",
            "source": "RUNTIME_NAVIGATION_PLANNER", "untrusted_input": True,
        }),
        navigation_obs("webview_navigation_callback", {
            "navigation_id": "NAV_1", "webview_instance_id": 42,
            "callback": "onPageFinished", "url": "https://runtime-planner.example",
            "load_status": "LOADED",
        }),
    ]
    results = [first, second]
    tasks = Mock()
    calls = []

    task_results = {}

    def submit(task):
        calls.append(task)
        result = successful_result(task, results[len(calls) - 1])
        task_results[task.task_id] = result
        return result

    tasks.submit_task.side_effect = submit
    tasks.wait_task.side_effect = lambda task_id, timeout=35: task_results[task_id]
    sessions = Mock()
    sessions.get_session.return_value = session
    runner = WebViewTestRunner(tasks, sessions, tmp_path)
    report = runner.run(input_for(session))
    assert len(calls) == 2
    assert 'postUrl' in calls[1].parameters["source"]
    assert calls[1].parameters["metadata"]["webview_navigation_active_test"] is True
    assert [item.test_name for item in report.executed_tests] == [
        "WEBVIEW_RUNTIME_DISCOVERY", "WEBVIEW_NAVIGATION_ACTIVE_TEST"
    ]
    assert any(item.title == "Untrusted WebView navigation result is inconclusive" for item in report.findings)
    persisted = runner.get_report(report.test_plan.test_run_id)
    assert persisted.test_plan.test_run_id == report.test_plan.test_run_id


def test_planner_reports_missing_webview_without_fabricating_a_task():
    session = make_session(status=SessionState.ATTACHED)
    result = WebViewNavigationPlanner().plan([], input_for(session))
    assert result.planned is None
    assert "No live WebView instance" in result.reason


def test_planner_respects_existing_network_constraint():
    session = make_session(status=SessionState.ATTACHED)
    test_input = input_for(
        session,
        test_constraints={"observe_only": True, "allow_network": False, "max_script_timeout": 12},
    )
    result = WebViewNavigationPlanner().plan([instance_obs(42)], test_input)
    assert result.planned is None
    assert "requires network access" in result.reason

from __future__ import annotations

import pytest
import stat
import uuid
from unittest.mock import Mock

from android_runtime.models import SessionState
from android_runtime.tasks.models import TaskObservation, TaskResult, TaskStatus, TaskType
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


def instance_obs(instance_id=42, **payload_updates):
    return navigation_obs("webview_instance", {
        "webview_instance_id": instance_id,
        "java_class": "android.webkit.WebView",
        "current_url": "https://current.example",
        **payload_updates,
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
    assert "START_REQUEST_ACCEPTED" in source


def test_harness_input_is_not_app_untrusted_input():
    observations = [
        navigation_obs("webview_url_load", {
            "navigation_id": "NAV_1", "webview_instance_id": 42,
            "url": "javascript:alert(1)", "scheme": "javascript", "method": "loadUrl",
            "source": "HARNESS_PROVIDED", "harness_input": True, "input_source": "HARNESS_PROVIDED",
            "untrusted_input": False,
        }),
        navigation_obs("webview_navigation_callback", {
            "navigation_id": "NAV_1", "webview_instance_id": 42,
            "callback": "onPageFinished", "url": "javascript:alert(1)", "load_status": "LOADED",
        }),
    ]
    finding = FindingValidator().analyze(observations).findings[0]
    assert finding.untrusted_input is False
    assert finding.validation_status == FindingValidationStatus.INCONCLUSIVE
    assert any("test harness" in item for item in finding.uncertain_facts)


def test_intent_provenance_can_be_app_untrusted_input():
    observations = [
        navigation_obs("webview_url_load", {
            "navigation_id": "NAV_1", "webview_instance_id": 42,
            "url": "intent://external", "scheme": "intent", "method": "loadUrl",
            "source": "INTENT_DEEP_LINK", "input_source": "INTENT_DEEP_LINK", "untrusted_input": True,
        }),
        navigation_obs("webview_external_navigation", {
            "navigation_id": "NAV_1", "url": "intent://external", "scheme": "intent",
            "target_is_external": True,
            "external_navigation": {"status": "EXTERNAL_OBSERVED", "observed_activity": "com.other.app/.Main"},
        }),
    ]
    finding = FindingValidator().analyze(observations).findings[0]
    assert finding.untrusted_input is True
    assert finding.navigation_status.value == "EXTERNAL_LAUNCHED"


def test_intent_data_uri_query_url_is_an_input_candidate_without_fixed_parameter_names():
    from types import SimpleNamespace
    event = SimpleNamespace(
        data_uri=SimpleNamespace(
            uri="insecureshop://com.insecureshop/web?destination=https%3A%2F%2Fexternal.example%2Fcanary&other=plain"
        ),
        extras=SimpleNamespace(items=[]),
    )
    candidates = FindingValidator._intent_input_urls(event)
    match = next(item for item in candidates if item["source"] == "DATA_URI_QUERY:destination")
    assert match["raw"] == "https://external.example/canary"
    assert match["normalized"] == "https://external.example/canary"
    assert all(item["raw"] != "plain" for item in candidates)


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
                   if item.title == "WebView navigation result is inconclusive")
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
    assert finding.title == "WebView navigation was handled by the App"
    assert finding.severity == FindingSeverity.INFO
    assert finding.navigation_status.value == "APP_HANDLED"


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
                "status": "EXTERNAL_OBSERVED", "launcher_class": "android.app.IActivityTaskManager$Stub$Proxy",
                "launcher_method": "startActivity", "return_value": 0,
            },
        }),
    ]
    finding = FindingValidator().analyze(observations).findings[0]
    assert finding.title == "Untrusted WebView navigation caused an observed external Activity launch"
    assert finding.navigation_status.value == "EXTERNAL_LAUNCHED"
    assert finding.external_navigation["status"] == "EXTERNAL_OBSERVED"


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


def test_runner_blocks_active_navigation_without_authorization(tmp_path):
    session = make_session(status=SessionState.ATTACHED)
    tasks = Mock()
    calls = []
    tasks.submit_task.side_effect = lambda task: calls.append(task) or successful_result(task, [instance_obs(42)])
    tasks.wait_task.side_effect = lambda task_id, timeout=35: successful_result(
        type("Task", (), {"task_id": task_id, "task_type": TaskType.FRIDA_SCRIPT_EXECUTE})(),
        [instance_obs(42)],
    )
    sessions = Mock()
    sessions.get_session.return_value = session
    runner = WebViewTestRunner(tasks, sessions, tmp_path)
    report = runner.run(input_for(session))
    assert len(calls) == 1
    assert any(item.test_name == "WEBVIEW_NAVIGATION_ACTIVE_TEST" and item.status == "BLOCKED" for item in report.skipped_tests)
    assert any("authorization is required" in item for item in report.limitations)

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


def test_navigation_id_is_unique_for_repeated_same_url_calls():
    source = WebViewScriptGenerator().build([WebViewTestScope.NAVIGATION]).source
    assert 'navigationSequence += 1;' in source
    assert 'navigationId = "NAV_" + navigationSequence;' in source
    assert 'navigationAssociations[key] = navigationId;' in source
    # The lookup no longer reuses an existing ID by URL.
    assert 'var navigationId = navigationAssociations[key];' not in source


def test_callback_association_records_latest_attempt_and_uncertainty():
    source = WebViewScriptGenerator().build([WebViewTestScope.NAVIGATION]).source
    assert 'var navigationId = navigationCurrentDecision;' in source
    assert '"AMBIGUOUS_CALLBACK" : "MATCHED_TO_ACTIVE_CALLBACK"' in source
    assert source.count('navigationAssociations[key] = navigationId;') == 1


def test_scheme_constraints_are_semantically_enforced():
    session = make_session(status=SessionState.ATTACHED)
    cases = {
        "https://network.test": "requires network access",
        "file:///data/local/tmp/test": "file/content access",
        "content://media/external/test": "file/content access",
        "javascript:alert(1)": "explicit Active Navigation Validation",
        "intent://example": "external-launch evidence",
        "myappscheme://example": "Custom scheme",
    }
    for url, expected in cases.items():
        result = WebViewNavigationPlanner().plan([instance_obs(42)], input_for(
            session,
            metadata={"navigation_test_url": url},
            test_constraints={"observe_only": True, "allow_network": False, "allow_file_reads": False, "max_script_timeout": 12},
        ))
        assert result.planned is None
        assert expected in result.reason
    allowed = WebViewNavigationPlanner().plan([instance_obs(42)], input_for(
        session,
        metadata={"navigation_test_url": "https://network.test"},
        test_constraints={"observe_only": True, "allow_network": True, "allow_file_reads": False, "max_script_timeout": 12},
    ))
    assert allowed.planned is not None


def test_external_start_acceptance_is_not_confirmed_launch():
    observations = [
        navigation_obs("webview_url_load", {
            "navigation_id": "NAV_5", "webview_instance_id": 42,
            "url": "intent://external", "scheme": "intent", "method": "loadUrl",
            "source": "INTENT_DEEP_LINK", "untrusted_input": True,
        }),
        navigation_obs("webview_external_navigation", {
            "navigation_id": "NAV_5", "url": "intent://external", "scheme": "intent",
            "target_is_external": True,
            "external_navigation": {"status": "START_REQUEST_ACCEPTED", "return_value": 0},
        }),
    ]
    finding = FindingValidator().analyze(observations).findings[0]
    assert finding.title == "WebView navigation result is inconclusive"
    assert finding.navigation_status.value == "EXTERNAL_START_ACCEPTED"
    assert finding.validation_status == FindingValidationStatus.INCONCLUSIVE
    assert "No external Activity launch evidence was observed" not in finding.uncertain_facts


def test_load_failure_is_not_policy_block():
    observations = [
        navigation_obs("webview_url_load", {
            "navigation_id": "NAV_6", "webview_instance_id": 42,
            "url": "https://down.test", "scheme": "https", "method": "loadUrl",
            "source": "APP_ORIGIN", "untrusted_input": True,
        }),
        navigation_obs("webview_navigation_callback", {
            "navigation_id": "NAV_6", "webview_instance_id": 42,
            "callback": "onReceivedError", "url": "https://down.test",
            "main_frame": True, "load_status": None,
        }),
    ]
    finding = FindingValidator().analyze(observations).findings[0]
    assert finding.title == "WebView navigation load failed"
    assert finding.navigation_status.value == "LOAD_FAILED"
    assert finding.severity == FindingSeverity.INFO


def test_authorized_active_navigation_runner_waits_for_terminal_task(tmp_path):
    from types import SimpleNamespace
    from android_runtime.active.models import ActiveExecutionResult, ActiveValidationStatus
    session = make_session(status=SessionState.ATTACHED)
    tasks = Mock()
    discovery_task = type("Task", (), {"task_id": f"TASK_{uuid.uuid4().hex}", "task_type": TaskType.FRIDA_SCRIPT_EXECUTE})()
    discovery_result = successful_result(discovery_task, [instance_obs(42)])
    active_task = type("Task", (), {"task_id": f"TASK_{uuid.uuid4().hex}", "task_type": TaskType.FRIDA_SCRIPT_EXECUTE, "timeout": 12.0})()
    active_result = successful_result(active_task, [
        navigation_obs("webview_url_load", {
            "navigation_id": "NAV_1", "webview_instance_id": 42,
            "url": "https://runtime-planner.example", "scheme": "https", "method": "loadUrl",
            "source": "HARNESS_PROVIDED", "harness_input": True, "untrusted_input": False,
        }),
    ])
    task_results = {active_task.task_id: active_result}
    wait_calls = []
    def submit_task(task):
        if task.metadata.get("test_name") == "WEBVIEW_RUNTIME_DISCOVERY":
            task_results[task.task_id] = discovery_result
            return discovery_result
        return active_result

    tasks.submit_task.side_effect = submit_task
    tasks.wait_task.side_effect = lambda task_id, timeout=35: wait_calls.append((task_id, timeout)) or task_results[task_id]
    tasks.get_task.side_effect = lambda task_id: task_results[task_id]
    tasks.get_task_definition.side_effect = lambda task_id: active_task if task_id == active_task.task_id else discovery_task
    sessions = Mock()
    sessions.get_session.return_value = session
    record = SimpleNamespace(
        validation_type="WEBVIEW_NAVIGATION_VALIDATION",
        status=ActiveValidationStatus.AUTHORIZED,
        session_id=session.session_id,
        target=make_target(session),
        script_artifact=SimpleNamespace(metadata={
            "webview_instance_id": 42,
            "navigation_test_url": "https://runtime-planner.example",
        }),
    )
    execution = ActiveExecutionResult(
        validation_id="VAL_" + "a" * 32,
        task_id=active_task.task_id,
        execution_id=active_result.script_execution_id,
        target_package=session.package_name,
        device_id=session.device_serial,
        session_id=session.session_id,
        execution_status=ActiveValidationStatus.RUNNING,
        evidence_chain_status="INSUFFICIENT_EVIDENCE",
    )
    response = Mock()
    response.validation = record
    response.execution = execution
    response.runtime_result = active_result
    active = Mock()
    active.get_status.return_value = response
    active.submit.return_value = response
    runner = WebViewTestRunner(tasks, sessions, tmp_path, active_validation=active)
    report = runner.run(input_for(session, metadata={
        "navigation_test_url": "https://runtime-planner.example",
        "active_validation_id": "VAL_" + "a" * 32,
    }))
    assert (active_task.task_id, 22.0) in wait_calls
    assert any(item.test_name == "WEBVIEW_NAVIGATION_ACTIVE_TEST" for item in report.executed_tests)
    assert report.executed_tests[-1].task_status == TaskStatus.SUCCEEDED
    assert any(item.observation_id == active_result.observations[0].observation_id for item in report.observations)


def test_planner_uses_explicit_second_webview_instance():
    session = make_session(status=SessionState.ATTACHED)
    observations = [instance_obs(1), instance_obs(2)]
    plan = WebViewNavigationPlanner().plan(observations, input_for(
        session,
        metadata={
            "navigation_test_url": "https://runtime-planner.example",
            "navigation_webview_instance_id": 2,
        },
    ))
    assert plan.planned is not None
    assert plan.planned.webview_instance_id == "2"
    assert "explicitly selected WebView instance 2" in plan.planned.reason
    assert 'var navigationTest = {"webview_instance_id": "2"' in plan.planned.script.source


def test_planner_automatically_selects_only_webview():
    session = make_session(status=SessionState.ATTACHED)
    plan = WebViewNavigationPlanner().plan([instance_obs(42)], input_for(session))
    assert plan.planned is not None
    assert plan.planned.webview_instance_id == "42"


def test_planner_selects_unique_resumed_activity_webview():
    session = make_session(status=SessionState.ATTACHED)
    observations = [
        instance_obs(1, activity_context_class="com.example.app.BackgroundActivity", activity_lifecycle_state="STOPPED"),
        instance_obs(2, activity_context_class="com.example.app.MainActivity", activity_lifecycle_state="RESUMED"),
    ]
    plan = WebViewNavigationPlanner().plan(observations, input_for(session))
    assert plan.planned is not None
    assert plan.planned.webview_instance_id == "2"
    assert "unique WebView associated with a RESUMED Activity" in plan.planned.reason


def test_planner_blocks_ambiguous_multiple_webviews_without_defaulting_to_first():
    session = make_session(status=SessionState.ATTACHED)
    plan = WebViewNavigationPlanner().plan([instance_obs(1), instance_obs(2)], input_for(session))
    assert plan.planned is None
    assert plan.reason.startswith("BLOCKED: Multiple WebView instances")
    assert "navigation_webview_instance_id is required" in plan.reason


def test_planner_rejects_missing_explicit_instance_without_fallback():
    session = make_session(status=SessionState.ATTACHED)
    result = WebViewNavigationPlanner().plan([instance_obs(1)], input_for(
        session,
        metadata={
            "navigation_test_url": "https://runtime-planner.example",
            "navigation_webview_instance_id": 999,
        },
    ))
    assert result.planned is None
    assert "instance 999 was not observed" in result.reason


def test_runner_does_not_use_nonterminal_active_navigation_observations(tmp_path):
    from types import SimpleNamespace
    from android_runtime.active.models import ActiveExecutionResult, ActiveValidationStatus
    session = make_session(status=SessionState.ATTACHED)
    tasks = Mock()
    discovery_task = type("Task", (), {"task_id": f"TASK_{uuid.uuid4().hex}", "task_type": TaskType.FRIDA_SCRIPT_EXECUTE})()
    discovery_result = successful_result(discovery_task, [instance_obs(42)])
    active_task = type("Task", (), {"task_id": f"TASK_{uuid.uuid4().hex}", "task_type": TaskType.FRIDA_SCRIPT_EXECUTE, "timeout": 12.0})()
    running_result = TaskResult(
        task_id=active_task.task_id,
        task_type=TaskType.FRIDA_SCRIPT_EXECUTE,
        status=TaskStatus.RUNNING,
        result={"script_status": "SCRIPT_RUNNING"},
        script_execution_id=f"EXE_{uuid.uuid4().hex}",
        operation_may_still_be_running=True,
    )
    task_results = {active_task.task_id: running_result}
    wait_calls = []
    tasks.submit_task.side_effect = lambda task: (
        task_results.__setitem__(task.task_id, discovery_result) or discovery_result
        if task.metadata.get("test_name") == "WEBVIEW_RUNTIME_DISCOVERY" else running_result
    )
    tasks.wait_task.side_effect = lambda task_id, timeout=35: wait_calls.append((task_id, timeout)) or task_results[task_id]
    tasks.get_task.side_effect = lambda task_id: task_results[task_id]
    tasks.get_task_definition.side_effect = lambda task_id: active_task
    sessions = Mock()
    sessions.get_session.return_value = session
    response = Mock()
    response.validation = SimpleNamespace(
        validation_type="WEBVIEW_NAVIGATION_VALIDATION",
        status=ActiveValidationStatus.AUTHORIZED,
        session_id=session.session_id,
        target=make_target(session),
        script_artifact=SimpleNamespace(metadata={
            "webview_instance_id": 42,
            "navigation_test_url": "https://runtime-planner.example",
        }),
    )
    response.execution = ActiveExecutionResult(
        validation_id="VAL_" + "a" * 32,
        task_id=active_task.task_id,
        execution_id=running_result.script_execution_id,
        target_package=session.package_name,
        device_id=session.device_serial,
        session_id=session.session_id,
        execution_status=ActiveValidationStatus.RUNNING,
        evidence_chain_status="INSUFFICIENT_EVIDENCE",
    )
    response.runtime_result = running_result
    active = Mock()
    active.get_status.return_value = response
    active.submit.return_value = response
    runner = WebViewTestRunner(tasks, sessions, tmp_path, active_validation=active)
    report = runner.run(input_for(session, metadata={
        "navigation_test_url": "https://runtime-planner.example",
        "active_validation_id": "VAL_" + "a" * 32,
    }))
    assert any(
        item.test_name == "WEBVIEW_NAVIGATION_ACTIVE_TEST" and item.status == "BLOCKED"
        for item in report.skipped_tests
    )
    assert all(
        item.data.get("payload", item.data).get("type") != "webview_url_load"
        for item in report.observations
    )
    assert any("task remained non-terminal" in item for item in report.limitations)



def test_same_url_different_navigation_apis_get_unique_ids_and_ambiguous_callback_is_not_confirmed():
    source = WebViewScriptGenerator().build([WebViewTestScope.NAVIGATION]).source
    # Each invocation increments the global sequence and includes the unique ID in its key.
    assert source.count("navigationSequence += 1;") == 1
    assert 'navigationAssociations[key] = navigationId;' in source
    assert 'navigationAssociations[instanceId + "\\u0000" + String(url)]' not in source
    # Callbacks use the active synchronous decision context; without it they are ambiguous.
    assert 'var navigationId = navigationCurrentDecision;' in source
    assert '"AMBIGUOUS_CALLBACK" : "MATCHED_TO_ACTIVE_CALLBACK"' in source

    observations = [
        navigation_obs("webview_url_load", {
            "navigation_id": "NAV_1", "webview_instance_id": 42, "url": "https://same.test",
            "method": "loadUrl", "harness_input": True, "untrusted_input": False,
        }),
        navigation_obs("webview_url_load", {
            "navigation_id": "NAV_2", "webview_instance_id": 42, "url": "https://same.test",
            "method": "postUrl", "harness_input": True, "untrusted_input": False,
        }),
        navigation_obs("webview_navigation_callback", {
            "navigation_id": None, "webview_instance_id": 42, "url": "https://same.test",
            "callback": "onPageFinished", "load_status": "LOADED",
            "association_status": "AMBIGUOUS_CALLBACK",
        }),
    ]
    findings = [item for item in FindingValidator().analyze(observations).findings if item.category == "WEBVIEW_NAVIGATION"]
    assert findings
    assert all(item.validation_status != FindingValidationStatus.CONFIRMED for item in findings)


def test_callback_and_external_observations_do_not_group_by_url_or_instance():
    observations = [
        navigation_obs("webview_url_load", {
            "navigation_id": "NAV_1", "webview_instance_id": 42,
            "url": "https://same.test", "method": "loadUrl",
        }),
        navigation_obs("webview_url_load", {
            "navigation_id": "NAV_2", "webview_instance_id": 42,
            "url": "https://same.test", "method": "postUrl",
        }),
        navigation_obs("webview_navigation_callback", {
            "navigation_id": None, "webview_instance_id": 42,
            "url": "https://same.test", "callback": "onPageFinished",
            "load_status": "LOADED", "association_status": "AMBIGUOUS_CALLBACK",
        }),
        navigation_obs("webview_external_navigation", {
            "navigation_id": None, "webview_instance_id": 42,
            "url": "https://same.test", "external_navigation": {"status": "EXTERNAL_OBSERVED"},
        }),
        navigation_obs("webview_navigation_callback", {
            "navigation_id": "NAV_2", "webview_instance_id": 42,
            "url": "https://same.test", "callback": "onPageFinished",
            "load_status": "LOADED", "association_status": "MATCHED_TO_ACTIVE_CALLBACK",
        }),
    ]
    findings = [item for item in FindingValidator().analyze(observations).findings if item.category == "WEBVIEW_NAVIGATION"]
    assert findings
    nav_1 = [item for item in findings if item.navigation_id == "NAV_1"]
    nav_2 = [item for item in findings if item.navigation_id == "NAV_2"]
    assert nav_1 and nav_1[0].navigation_status.value == "UNKNOWN"
    assert nav_1[0].validation_status == FindingValidationStatus.INCONCLUSIVE
    assert nav_2 and nav_2[0].navigation_status.value == "LOADED"


def test_external_observation_without_invocation_id_stays_independent():
    observations = [
        navigation_obs("webview_url_load", {
            "navigation_id": "NAV_1", "webview_instance_id": 42,
            "url": "https://external.test", "method": "loadUrl",
        }),
        navigation_obs("webview_external_navigation", {
            "navigation_id": None, "url": "https://external.test",
            "target_is_external": True,
            "external_navigation": {"status": "EXTERNAL_OBSERVED"},
        }),
    ]
    findings = [item for item in FindingValidator().analyze(observations).findings if item.category == "WEBVIEW_NAVIGATION"]
    assert findings
    assert all(item.navigation_status.value != "EXTERNAL_LAUNCHED" for item in findings)


def navigation_result_obs(method, status, navigation_id="NAV_1", instance=42, execution="EXE_" + "a"*32, ref_sequence=1):
    payload = {
        "type": "webview_navigation_test_result",
        "method": method,
        "status": status,
        "navigation_id": navigation_id,
        "webview_instance_id": instance,
        "url": "https://strict.test",
        "error": None,
    }
    return TaskObservation(
        observation_type="FRIDA_MESSAGE",
        source=f"frida://{execution}",
        target=make_target(make_session()),
        data={"message_type": "send", "payload": payload},
        confidence="RUNTIME_REPORTED",
        evidence_ref=f"script://{execution}/message/{ref_sequence}",
    )


def make_hook_obs(method, phase, navigation_id="NAV_1", execution="EXE_" + "a"*32, ref_sequence=1):
    observation = navigation_result_obs(
        method,
        "HOOK_INVOCATION",
        navigation_id=navigation_id,
        execution=execution,
        ref_sequence=ref_sequence,
    )
    observation.data["payload"]["type"] = "webview_url_load"
    observation.data["payload"]["hook_phase"] = phase
    if phase == "HOOK_RETURN":
        observation.data["payload"]["load_return_status"] = "RETURNED"
    return observation


def test_live_navigation_method_evidence_accepts_full_invocation_lifecycle():
    from scripts.phase3f4_live import navigation_method_evidence
    execution = "EXE_" + "a"*32
    observations = []
    sequence = 1
    for method in ("loadUrl", "postUrl", "loadDataWithBaseURL"):
        attempt = navigation_result_obs(method, "METHOD_ATTEMPTED", ref_sequence=sequence); sequence += 1
        returned_obs = navigation_result_obs(method, "METHOD_RETURNED", ref_sequence=sequence); sequence += 1
        entry = make_hook_obs(method, "HOOK_ENTRY", ref_sequence=sequence); sequence += 1
        hook_return = make_hook_obs(method, "HOOK_RETURN", ref_sequence=sequence); sequence += 1
        observations.extend([attempt, returned_obs, entry, hook_return])
    refs = {item.evidence_ref for item in observations}
    evidence = navigation_method_evidence(
        observations, execution_id=execution, selected_instance="42", evidence_refs=refs
    )
    assert evidence["returned_methods"] == {"loadUrl", "postUrl", "loadDataWithBaseURL"}
    assert evidence["attempted_invocations"] == evidence["returned_invocations"]
    assert evidence["hook_entry_invocations"] == evidence["returned_invocations"]
    assert evidence["hook_return_invocations"] == evidence["returned_invocations"]
    assert not evidence["failed_invocations"]
    assert not evidence["invalid"]


@pytest.mark.parametrize("duplicate_index", [0, 1, 2, 3])
def test_live_navigation_method_evidence_rejects_duplicate_invocation_evidence(duplicate_index):
    from scripts.phase3f4_live import navigation_method_evidence
    execution = "EXE_" + "a"*32
    observations = [
        navigation_result_obs("loadUrl", "METHOD_ATTEMPTED", ref_sequence=1),
        navigation_result_obs("loadUrl", "METHOD_RETURNED", ref_sequence=2),
        make_hook_obs("loadUrl", "HOOK_ENTRY", ref_sequence=3),
        make_hook_obs("loadUrl", "HOOK_RETURN", ref_sequence=4),
    ]
    duplicate = observations[duplicate_index].model_copy(deep=True)
    duplicate.evidence_ref = observations[duplicate_index].evidence_ref + "x"
    observations.append(duplicate)
    refs = {item.evidence_ref for item in observations}
    evidence = navigation_method_evidence(
        observations, execution_id=execution, selected_instance="42", evidence_refs=refs
    )
    assert evidence["invalid"]


def test_live_navigation_method_evidence_rejects_hook_identity_mismatch():
    from scripts.phase3f4_live import navigation_method_evidence
    execution = "EXE_" + "a"*32
    attempt = navigation_result_obs("loadUrl", "METHOD_ATTEMPTED", ref_sequence=1)
    returned_obs = navigation_result_obs("loadUrl", "METHOD_RETURNED", ref_sequence=2)
    entry = make_hook_obs("loadUrl", "HOOK_ENTRY", ref_sequence=3)
    hook_return = make_hook_obs("loadUrl", "HOOK_RETURN", ref_sequence=4)
    entry = entry.model_copy(update={"target": entry.target.model_copy(update={"pid": entry.target.pid + 1})})
    observations = [attempt, returned_obs, entry, hook_return]
    refs = {item.evidence_ref for item in observations}
    evidence = navigation_method_evidence(
        observations, execution_id=execution, selected_instance="42", evidence_refs=refs
    )
    assert evidence["invalid"]
    assert any(
        item["reason"] in {
            "Returned Observation target/source differs from Hook ENTRY",
            "Returned Observation target/source differs from Hook RETURN",
            "Hook Invocation target/source differs from Attempt",
        }
        for item in evidence["invalid"]
    )


def test_live_navigation_method_evidence_rejects_hook_execution_mismatch():
    from scripts.phase3f4_live import navigation_method_evidence
    execution = "EXE_" + "a"*32
    other = "EXE_" + "b"*32
    observations = [
        navigation_result_obs("loadUrl", "METHOD_ATTEMPTED", ref_sequence=1),
        navigation_result_obs("loadUrl", "METHOD_RETURNED", ref_sequence=2),
        make_hook_obs("loadUrl", "HOOK_ENTRY", execution=other, ref_sequence=3),
    ]
    refs = {item.evidence_ref for item in observations if item is not observations[2]}
    evidence = navigation_method_evidence(
        observations, execution_id=execution, selected_instance="42", evidence_refs=refs
    )
    assert evidence["invalid"]
    assert any("invalid Hook Invocation context" in item["reason"] for item in evidence["invalid"])


def test_live_navigation_method_evidence_rejects_partial_multi_invocation_return():
    from scripts.phase3f4_live import navigation_method_evidence
    execution = "EXE_" + "a"*32
    observations = []
    sequence = 1
    for navigation_id in ("NAV_1", "NAV_2"):
        attempt = navigation_result_obs("loadUrl", "METHOD_ATTEMPTED", navigation_id=navigation_id, ref_sequence=sequence); sequence += 1
        entry = make_hook_obs("loadUrl", "HOOK_ENTRY", navigation_id=navigation_id, ref_sequence=sequence); sequence += 1
        hook_return = make_hook_obs("loadUrl", "HOOK_RETURN", navigation_id=navigation_id, ref_sequence=sequence); sequence += 1
        observations.extend([attempt, entry, hook_return])
    observations.append(navigation_result_obs("loadUrl", "METHOD_RETURNED", navigation_id="NAV_1", ref_sequence=sequence))
    refs = {item.evidence_ref for item in observations}
    evidence = navigation_method_evidence(
        observations, execution_id=execution, selected_instance="42", evidence_refs=refs
    )
    assert evidence["attempted_invocations"] != evidence["returned_invocations"]
    assert evidence["invalid"]
    assert "METHOD_ATTEMPTED has no matching METHOD_RETURNED" in str(evidence["invalid"])


def test_live_navigation_method_evidence_rejects_failed_and_conflict():
    from scripts.phase3f4_live import navigation_method_evidence
    execution = "EXE_" + "a"*32
    observations = [
        navigation_result_obs("loadUrl", "METHOD_ATTEMPTED", ref_sequence=1),
        navigation_result_obs("loadUrl", "METHOD_FAILED", ref_sequence=2),
        navigation_result_obs("loadUrl", "METHOD_RETURNED", ref_sequence=3),
        make_hook_obs("loadUrl", "HOOK_ENTRY", ref_sequence=4),
        make_hook_obs("loadUrl", "HOOK_RETURN", ref_sequence=5),
    ]
    refs = {item.evidence_ref for item in observations}
    evidence = navigation_method_evidence(
        observations, execution_id=execution, selected_instance="42", evidence_refs=refs
    )
    assert "loadUrl" not in evidence["returned_methods"]
    assert ("loadUrl", "NAV_1") in evidence["failed_invocations"]
    assert evidence["invalid"]

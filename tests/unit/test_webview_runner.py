from __future__ import annotations

import stat
import uuid
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from android_runtime.errors import RuntimeEngineError
from android_runtime.models import SessionState
from android_runtime.tasks.models import TaskResult, TaskStatus, TaskType
from android_runtime.webview.models import WebViewTestInput, WebViewTestScope
from android_runtime.webview.runner import WebViewTestRunner
from tests.fakes.frida import make_session, make_target
from tests.unit.test_webview_analysis import instance, obs


def input_for(session, **updates):
    values = {
        "device_serial": session.device_serial,
        "session_id": session.session_id,
        "package_name": session.package_name,
        "process_name": session.process_name,
        "pid": session.pid,
        "process_identity": session.process_identity,
        "test_scope": [WebViewTestScope.DISCOVERY, WebViewTestScope.CONFIGURATION],
        "test_constraints": {"observe_only": True, "allow_network": False, "allow_file_reads": False},
        "custom_scripts": [],
        "metadata": {},
    }
    values.update(updates)
    return WebViewTestInput(**values)


def successful_result(task, observations):
    execution_id = f"EXE_{uuid.uuid4().hex}"
    return TaskResult(
        task_id=task.task_id,
        task_type=task.task_type,
        status=TaskStatus.SUCCEEDED,
        result={"script_status": "SCRIPT_COMPLETED", "script_hash": "a" * 64},
        observations=observations,
        script_execution_id=execution_id,
        evidence_refs=[f"script://{execution_id}/evidence"],
        operation_may_still_be_running=False,
    )


def manager_with_results(results):
    tasks = Mock()
    tasks.submit_task.side_effect = lambda task: results[task.task_id]
    tasks.wait_task.side_effect = lambda task_id, timeout=35: results[task_id]
    return tasks


def run_bound_navigation(
    tmp_path, *, session_updates=None, target_updates=None, validated_webview_id=42,
    validated_url="https://runtime-planner.example", runner_url=None, constraint_updates=None,
):
    session = make_session(status=SessionState.ATTACHED)
    discovery_task = type("Task", (), {
        "task_id": f"TASK_{uuid.uuid4().hex}", "task_type": TaskType.FRIDA_SCRIPT_EXECUTE,
    })()
    active_task = type("Task", (), {
        "task_id": f"TASK_{uuid.uuid4().hex}", "task_type": TaskType.FRIDA_SCRIPT_EXECUTE, "timeout": 12.0,
    })()
    discovery_result = successful_result(discovery_task, [instance(webview_instance_id=42)])
    wrong_validation_observation = obs("wrong_validation_observation", {"origin": "different-validation"})
    active_result = successful_result(active_task, [wrong_validation_observation])
    tasks = Mock()
    tasks.submit_task.return_value = discovery_result
    tasks.wait_task.side_effect = [discovery_result, active_result]
    tasks.get_task_definition.return_value = active_task
    sessions = Mock()
    sessions.get_session.return_value = session
    target = make_target(session).model_copy(update=target_updates or {})
    validation_values = {
        "validation_type": "WEBVIEW_NAVIGATION_VALIDATION",
        "status": "AUTHORIZED",
        "session_id": session.session_id,
        "target": target,
        "script_artifact": SimpleNamespace(metadata={
            "webview_instance_id": validated_webview_id,
            "navigation_test_url": validated_url,
        }),
    }
    validation_values.update(session_updates or {})
    response = SimpleNamespace(
        validation=SimpleNamespace(**validation_values),
        execution=SimpleNamespace(execution_id=active_result.script_execution_id),
        runtime_result=active_result,
    )
    active = Mock()
    active.get_status.return_value = response
    active.submit.return_value = response
    runner = WebViewTestRunner(tasks, sessions, tmp_path, active_validation=active)
    constraints = {"observe_only": True, "allow_network": True}
    constraints.update(constraint_updates or {})
    test_input = input_for(
        session,
        test_scope=[WebViewTestScope.DISCOVERY, WebViewTestScope.NAVIGATION],
        test_constraints=constraints,
        metadata={
            "navigation_test_url": runner_url if runner_url is not None else validated_url,
            "active_validation_id": "VAL_" + "a" * 32,
        },
    )
    report = runner.run(test_input)
    return report, active, wrong_validation_observation


def test_runner_executes_matching_active_validation_target(tmp_path):
    report, active, expected_observation = run_bound_navigation(tmp_path)
    active.submit.assert_called_once_with("VAL_" + "a" * 32)
    assert any(item.test_name == "WEBVIEW_NAVIGATION_ACTIVE_TEST" for item in report.executed_tests)
    assert expected_observation.observation_id in {item.observation_id for item in report.observations}


def test_runner_blocks_cross_session_active_validation_before_submit(tmp_path):
    report, active, wrong_observation = run_bound_navigation(
        tmp_path, session_updates={"session_id": make_session().session_id},
    )
    active.submit.assert_not_called()
    blocked = next(item for item in report.skipped_tests if item.test_name == "WEBVIEW_NAVIGATION_ACTIVE_TEST")
    assert blocked.status == "BLOCKED"
    assert "Session does not match" in blocked.reason
    assert wrong_observation.observation_id not in {item.observation_id for item in report.observations}


@pytest.mark.parametrize("field,value", [
    ("device_serial", "emulator-5555"),
    ("package_name", "com.other.app"),
    ("process_name", "com.example.app:other"),
    ("pid", 4321),
    ("process_identity", "pi.v1.otheridentity"),
])
def test_runner_blocks_mismatched_active_validation_task_target_before_submit(tmp_path, field, value):
    report, active, wrong_observation = run_bound_navigation(tmp_path, target_updates={field: value})
    active.submit.assert_not_called()
    blocked = next(item for item in report.skipped_tests if item.test_name == "WEBVIEW_NAVIGATION_ACTIVE_TEST")
    assert blocked.status == "BLOCKED"
    assert field in blocked.reason
    assert wrong_observation.observation_id not in {item.observation_id for item in report.observations}


def test_runner_blocks_validation_webview_missing_from_current_discovery(tmp_path):
    report, active, wrong_observation = run_bound_navigation(tmp_path, validated_webview_id=999)
    active.submit.assert_not_called()
    blocked = next(item for item in report.skipped_tests if item.test_name == "WEBVIEW_NAVIGATION_ACTIVE_TEST")
    assert blocked.status == "BLOCKED"
    assert "instance 999 is absent from the current Discovery result" in blocked.reason
    assert wrong_observation.observation_id not in {item.observation_id for item in report.observations}


def test_runner_blocks_active_validation_navigation_url_mismatch_before_submit(tmp_path):
    report, active, wrong_observation = run_bound_navigation(
        tmp_path,
        validated_url="https://runtime-planner.example/approved",
        runner_url="https://runtime-planner.example/current",
    )
    active.submit.assert_not_called()
    blocked = next(item for item in report.skipped_tests if item.test_name == "WEBVIEW_NAVIGATION_ACTIVE_TEST")
    assert blocked.status == "BLOCKED"
    assert "Navigation URL does not match" in blocked.reason
    assert wrong_observation.observation_id not in {item.observation_id for item in report.observations}


@pytest.mark.parametrize("url", ["http://runtime-planner.example", "https://runtime-planner.example"])
def test_runner_blocks_active_navigation_when_current_network_access_is_denied(tmp_path, url):
    report, active, wrong_observation = run_bound_navigation(
        tmp_path, validated_url=url, constraint_updates={"allow_network": False},
    )
    active.submit.assert_not_called()
    blocked = next(item for item in report.skipped_tests if item.test_name == "WEBVIEW_NAVIGATION_ACTIVE_TEST")
    assert blocked.status == "BLOCKED"
    assert "current test constraints" in blocked.reason
    assert "allow_network is false" in blocked.reason
    assert wrong_observation.observation_id not in {item.observation_id for item in report.observations}


def test_runner_blocks_active_navigation_when_current_file_access_is_denied(tmp_path):
    report, active, wrong_observation = run_bound_navigation(
        tmp_path,
        validated_url="file:///data/local/tmp/navigation.html",
        constraint_updates={"allow_file_reads": False},
    )
    active.submit.assert_not_called()
    blocked = next(item for item in report.skipped_tests if item.test_name == "WEBVIEW_NAVIGATION_ACTIVE_TEST")
    assert blocked.status == "BLOCKED"
    assert "current test constraints" in blocked.reason
    assert "allow_file_reads is false" in blocked.reason
    assert wrong_observation.observation_id not in {item.observation_id for item in report.observations}


@pytest.mark.parametrize("approved_url", [None, "", 42])
def test_runner_blocks_missing_or_invalid_approved_navigation_url(tmp_path, approved_url):
    report, active, wrong_observation = run_bound_navigation(
        tmp_path,
        validated_url=approved_url,
        runner_url="https://runtime-planner.example",
    )
    active.submit.assert_not_called()
    blocked = next(item for item in report.skipped_tests if item.test_name == "WEBVIEW_NAVIGATION_ACTIVE_TEST")
    assert blocked.status == "BLOCKED"
    assert "does not bind a valid Navigation URL" in blocked.reason
    assert wrong_observation.observation_id not in {item.observation_id for item in report.observations}


def test_runner_uses_existing_planner_rule_for_unsupported_navigation_scheme(tmp_path):
    report, active, wrong_observation = run_bound_navigation(
        tmp_path, validated_url="custom://runtime-planner.example",
    )
    active.submit.assert_not_called()
    blocked = next(item for item in report.skipped_tests if item.test_name == "WEBVIEW_NAVIGATION_ACTIVE_TEST")
    assert blocked.status == "BLOCKED"
    assert "Custom scheme custom" in blocked.reason
    assert wrong_observation.observation_id not in {item.observation_id for item in report.observations}


def test_runner_no_webview_completes_normally(tmp_path):
    session = make_session()
    tasks = Mock()
    task_result = successful_result(
        type("Task", (), {"task_id": f"TASK_{uuid.uuid4().hex}", "task_type": TaskType.FRIDA_SCRIPT_EXECUTE})(),
        [],
    )
    tasks.submit_task.return_value = task_result
    tasks.wait_task.return_value = task_result
    sessions = Mock()
    sessions.get_session.return_value = session
    runner = WebViewTestRunner(tasks, sessions, tmp_path)
    report = runner.run(input_for(session))
    assert report.execution_summary.succeeded == 1
    assert report.findings == []
    assert len(report.skipped_tests) == 1
    sessions.attach_session.assert_not_called()
    sessions.detach_session.assert_not_called()


def test_runner_executes_builtin_and_custom_tasks_with_evidence(tmp_path):
    session = make_session()
    observations = [
        instance({"javascript_enabled": {"status": "CONFIRMED", "value": True}}),
        obs("javascript_interface_registered", {
            "interface_name": "safe",
            "java_class": "com.example.SafeBridge",
            "exposed_methods": [{"name": "toString", "parameter_count": 0}],
        }),
    ]
    tasks = Mock()
    tasks.submit_task.side_effect = lambda task: successful_result(task, observations)
    tasks.wait_task.side_effect = lambda task_id, timeout=35: successful_result(
        type("Task", (), {"task_id": task_id, "task_type": TaskType.FRIDA_SCRIPT_EXECUTE})(),
        observations,
    )
    sessions = Mock()
    sessions.get_session.return_value = session
    runner = WebViewTestRunner(tasks, sessions, tmp_path)
    custom_source = 'Java.perform(() => { send({type: "custom_webview"}); });'
    test_input = input_for(session, custom_scripts=[{
        "script_version": 1,
        "source": custom_source,
        "purpose": "Observe a custom WebView behavior",
        "capabilities": ["JAVA_HOOK"],
        "expected_observations": ["custom_webview"],
        "metadata": {},
    }])
    report = runner.run(test_input)
    assert tasks.submit_task.call_count == 2
    assert len(report.executed_tests) == 2
    assert all(item.task_status == TaskStatus.SUCCEEDED for item in report.executed_tests)
    assert report.observations
    assert report.evidence_refs
    assert report.execution_summary.findings_count >= 1
    assert report.executed_tests[0].evidence_ref.startswith("script://")
    custom_task = tasks.submit_task.call_args_list[1].args[0]
    assert custom_task.parameters["source"] == custom_source
    persisted = runner.get_report(report.test_plan.test_run_id)
    assert persisted.test_plan.test_run_id == report.test_plan.test_run_id
    mode = stat.S_IMODE((tmp_path / "webview" / f"{report.test_plan.test_run_id}.json").stat().st_mode)
    assert mode == 0o600


def test_runner_rejects_target_mismatch_before_any_task(tmp_path):
    session = make_session()
    tasks = Mock()
    sessions = Mock()
    sessions.get_session.return_value = session
    runner = WebViewTestRunner(tasks, sessions, tmp_path)
    with pytest.raises(RuntimeEngineError) as caught:
        runner.run(input_for(session, pid=session.pid + 1))
    assert caught.value.error_code == "WEBVIEW_TARGET_MISMATCH"
    tasks.submit_task.assert_not_called()


def test_runner_timeout_is_limitation_not_success(tmp_path):
    session = make_session()
    result = TaskResult(
        task_id=f"TASK_{uuid.uuid4().hex}",
        task_type=TaskType.FRIDA_SCRIPT_EXECUTE,
        status=TaskStatus.TIMED_OUT,
        result={"script_status": "SCRIPT_TIMED_OUT"},
        script_execution_id=f"EXE_{uuid.uuid4().hex}",
        operation_may_still_be_running=False,
    )
    tasks = Mock()
    tasks.submit_task.return_value = result
    tasks.wait_task.return_value = result
    sessions = Mock()
    sessions.get_session.return_value = session
    runner = WebViewTestRunner(tasks, sessions, tmp_path)
    report = runner.run(input_for(session))
    assert report.execution_summary.succeeded == 0
    assert report.execution_summary.failed == 1
    assert report.findings == []
    assert report.skipped_tests
    assert report.limitations


def test_runner_attaches_and_detaches_only_when_needed(tmp_path):
    session = make_session(status=SessionState.FRIDA_READY)
    result = successful_result(
        type("Task", (), {"task_id": f"TASK_{uuid.uuid4().hex}", "task_type": TaskType.FRIDA_SCRIPT_EXECUTE})(),
        [],
    )
    tasks = Mock()
    tasks.submit_task.return_value = result
    tasks.wait_task.return_value = result
    sessions = Mock()
    sessions.get_session.return_value = session
    attached = session.model_copy(update={"status": SessionState.ATTACHED, "frida_attachment_id": "FRS_" + "a" * 32})
    sessions.attach_session.return_value = attached
    runner = WebViewTestRunner(tasks, sessions, tmp_path)
    runner.run(input_for(session))
    sessions.attach_session.assert_called_once_with(session.session_id)
    sessions.detach_session.assert_called_once_with(session.session_id)

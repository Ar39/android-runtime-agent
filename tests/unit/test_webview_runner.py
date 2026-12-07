from __future__ import annotations

import stat
import uuid
from unittest.mock import Mock

import pytest

from android_runtime.errors import RuntimeEngineError
from android_runtime.models import SessionState
from android_runtime.tasks.models import TaskResult, TaskStatus, TaskType
from android_runtime.webview.models import WebViewTestInput, WebViewTestScope
from android_runtime.webview.runner import WebViewTestRunner
from tests.fakes.frida import make_session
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

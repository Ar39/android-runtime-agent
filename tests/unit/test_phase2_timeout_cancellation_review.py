from __future__ import annotations

import threading
import time

from android_runtime.scripts.models import ScriptExecutionStatus
from android_runtime.tasks.models import TaskStatus
from tests.unit.test_phase2_review_recovery_cancellation import wait_for_script
from tests.unit.test_task_manager import dynamic_manager, script_task


def pause_validating(manager):
    entered = threading.Event()
    release = threading.Event()
    original = manager.validator.validate

    def blocking(task):
        entered.set()
        release.wait(2)
        return original(task)

    manager.validator.validate = blocking
    return entered, release


def wait_for_status(manager, task_id, status, timeout=2):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = manager.get_task(task_id)
        if result.status == status:
            return result
        time.sleep(0.01)
    raise AssertionError(f"Task {task_id} did not reach {status}: {result.status}")


def test_timeout_while_validating_preserves_timeout_and_never_loads(tmp_path):
    manager, adapter, session, scripts, evidence = dynamic_manager(tmp_path)
    entered, release = pause_validating(manager)
    task = script_task(session, timeout=30)
    submitted = manager.submit_task(task)
    assert entered.wait(1)
    manager._timeout_task(task.task_id)
    assert manager.get_task(task.task_id).status == TaskStatus.TIMED_OUT
    assert submitted.script_execution_id not in scripts._records
    release.set()
    result = manager.wait_task(task.task_id)
    execution = manager.get_script_execution(submitted.script_execution_id)
    assert result.status == TaskStatus.TIMED_OUT
    assert execution.status == ScriptExecutionStatus.SCRIPT_TIMED_OUT
    assert adapter._manager.device.sessions[0].scripts == []
    manager.shutdown()


def test_repeated_cancel_after_timeout_does_not_turn_into_cancelled(tmp_path):
    manager, adapter, session, scripts, evidence = dynamic_manager(tmp_path)
    entered, release = pause_validating(manager)
    task = script_task(session, timeout=30)
    submitted = manager.submit_task(task)
    assert entered.wait(1)
    manager._timeout_task(task.task_id)
    assert manager.get_task(task.task_id).status == TaskStatus.TIMED_OUT
    try:
        first = manager.cancel_task(task.task_id)
        second = manager.cancel_task(task.task_id)
        assert first.status == TaskStatus.TIMED_OUT
        assert second.status == TaskStatus.TIMED_OUT
    finally:
        release.set()
    result = manager.wait_task(task.task_id)
    execution = manager.get_script_execution(submitted.script_execution_id)
    assert result.status == TaskStatus.TIMED_OUT
    assert result.status != TaskStatus.CANCELLED
    assert execution.status == ScriptExecutionStatus.SCRIPT_TIMED_OUT
    assert adapter._manager.device.sessions[0].scripts == []
    manager.shutdown()


def test_running_script_timeout_unloads_and_preserves_timeout(tmp_path):
    manager, adapter, session, scripts, evidence = dynamic_manager(tmp_path)
    task = script_task(session, timeout=30)
    submitted = manager.submit_task(task)
    script = wait_for_script(adapter)
    manager._timeout_task(task.task_id)
    result = manager.wait_task(task.task_id)
    execution = manager.get_script_execution(submitted.script_execution_id)
    assert script.destroyed.is_set()
    assert execution.status == ScriptExecutionStatus.SCRIPT_TIMED_OUT
    assert execution.operation_may_still_be_running is False
    assert result.status == TaskStatus.TIMED_OUT
    assert result.operation_may_still_be_running is False
    manager.shutdown()


def test_timeout_unload_failure_retry_preserves_original_timeout(tmp_path):
    manager, adapter, session, scripts, evidence = dynamic_manager(tmp_path)
    task = script_task(session, timeout=30)
    submitted = manager.submit_task(task)
    script = wait_for_script(adapter)
    script.unload_error = TimeoutError("injected timeout unload failure")
    manager._timeout_task(task.task_id)
    current = wait_for_status(manager, task.task_id, TaskStatus.STOP_UNCONFIRMED)
    assert current.operation_may_still_be_running is True
    execution = manager.get_script_execution(submitted.script_execution_id)
    assert execution.status == ScriptExecutionStatus.SCRIPT_STOP_UNCONFIRMED
    assert execution.operation_may_still_be_running is True

    script.unload_error = None
    retried = manager.cancel_task(task.task_id)
    result = manager.wait_task(task.task_id)
    execution = manager.get_script_execution(submitted.script_execution_id)
    assert retried.status == TaskStatus.TIMED_OUT
    assert result.status == TaskStatus.TIMED_OUT
    assert result.status != TaskStatus.CANCELLED
    assert result.operation_may_still_be_running is False
    assert execution.status == ScriptExecutionStatus.SCRIPT_TIMED_OUT
    assert execution.operation_may_still_be_running is False
    assert execution.error.error_code == "SCRIPT_EXECUTION_TIMEOUT"
    assert script.destroyed.is_set()
    manager.shutdown()

from __future__ import annotations

import threading
import time
from unittest.mock import Mock

import pytest

from android_runtime.scripts.executor import ScriptExecutor
from android_runtime.scripts.models import ScriptExecutionStatus
from android_runtime.scripts.validator import ScriptValidator
from android_runtime.tasks.manager import TaskManager
from android_runtime.tasks.models import TaskStatus
from tests.unit.test_task_manager import dynamic_manager, script_task


def wait_for_script(adapter):
    device = adapter._manager.device
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if device.sessions and device.sessions[0].scripts:
            script = device.sessions[0].scripts[0]
            if script.loaded.wait(0.1):
                return script
        else:
            time.sleep(0.01)
    raise AssertionError("Script did not load")


@pytest.mark.parametrize("evidence_failure", [None, "missing", "corrupt"])
def test_runtime_restart_recovers_execution_and_evidence(tmp_path, evidence_failure):
    manager, adapter, session, scripts, evidence = dynamic_manager(tmp_path)
    task = script_task(session, timeout=30)
    submitted = manager.submit_task(task)
    execution_id = submitted.script_execution_id
    script = wait_for_script(adapter)
    for value in range(5):
        script.emit({"type": "send", "payload": {"type": "hook_event", "value": value}})
    assert manager.get_task(task.task_id).status == TaskStatus.RUNNING
    assert evidence.get_evidence(execution_id).frida_messages
    assert (tmp_path / "tasks" / f"{task.task_id}.json").is_file()
    evidence_path = tmp_path / "evidence" / f"{execution_id}.evidence.json"
    assert evidence_path.is_file()
    # Freeze the old monitor without stopping or unloading the old Frida Script.
    scripts._runtime[execution_id].monitor_stop.set()
    if evidence_failure == "missing":
        evidence_path.unlink()
    elif evidence_failure == "corrupt":
        evidence_path.write_text("{not-valid-json")

    new_sessions = Mock()
    new_devices = Mock()
    new_scripts = ScriptExecutor(
        new_sessions,
        new_devices,
        ScriptValidator(),
        evidence,
        session_poll_seconds=0.05,
    )
    new_manager = TaskManager(
        new_sessions,
        new_devices,
        Mock(),
        new_scripts,
        ScriptValidator(),
        evidence,
        tmp_path / "tasks",
        max_workers=2,
    )
    try:
        restored_task = new_manager.get_task(task.task_id)
        assert restored_task.status == TaskStatus.STOP_UNCONFIRMED
        assert restored_task.operation_may_still_be_running is True

        restored = new_manager.get_script_execution(execution_id)
        assert restored.execution_id == execution_id
        assert restored.status == ScriptExecutionStatus.SCRIPT_STOP_UNCONFIRMED
        assert restored.operation_may_still_be_running is True
        assert restored.contract.script_id == task.parameters["script_id"]
        assert restored.contract.script_version == 1
        assert restored.contract.task_id == task.task_id
        assert restored.contract.session_id == session.session_id
        assert restored.contract.target == task.target
        assert restored.contract.script_hash
        assert restored.execution_source_hash
        if evidence_failure:
            assert restored.error.error_code == "SCRIPT_EVIDENCE_UNAVAILABLE"
        else:
            assert restored.validation_result.accepted is True

        recovered_evidence = new_manager.get_script_evidence(execution_id)
        assert recovered_evidence.execution_id == execution_id
        assert recovered_evidence.script_hash == restored.contract.script_hash
        assert recovered_evidence.process_identity == task.target.process_identity
        if evidence_failure is None:
            assert recovered_evidence.execution_status == ScriptExecutionStatus.SCRIPT_STOP_UNCONFIRMED
            assert recovered_evidence.frida_messages
        else:
            assert recovered_evidence.error.error_code == "SCRIPT_EVIDENCE_UNAVAILABLE"

        runtime = new_scripts._runtime[execution_id]
        assert runtime.recovered is True
        assert runtime.script_created is False
        new_devices.create_script.assert_not_called()
        new_devices.unload_script.assert_not_called()
    finally:
        # Clean up the old fake Runtime only after all restart assertions.
        scripts.stop_execution(execution_id)
        manager.shutdown()
        new_manager.shutdown()


def test_cancel_while_validating_prevents_creation(tmp_path):
    manager, adapter, session, scripts, evidence = dynamic_manager(tmp_path)
    entered = threading.Event()
    release = threading.Event()
    original = manager.validator.validate

    def blocking_validate(task):
        entered.set()
        release.wait(2)
        return original(task)

    manager.validator.validate = blocking_validate
    task = script_task(session, timeout=10)
    manager.submit_task(task)
    assert entered.wait(1)
    assert manager.get_task(task.task_id).status == TaskStatus.VALIDATING
    try:
        requested = manager.cancel_task(task.task_id)
        assert requested.status == TaskStatus.CANCEL_REQUESTED
    finally:
        release.set()
    result = manager.wait_task(task.task_id)
    assert result.status == TaskStatus.CANCELLED
    execution = manager.get_script_execution(submitted_execution_id(manager, task.task_id))
    assert execution.status == ScriptExecutionStatus.SCRIPT_STOPPED
    assert adapter._manager.device.sessions[0].scripts == []
    manager.shutdown()


def submitted_execution_id(manager, task_id):
    return manager.get_task(task_id).script_execution_id


def test_cancel_created_but_not_loaded_cleans_without_load(tmp_path):
    manager, adapter, session, scripts, evidence = dynamic_manager(tmp_path)
    ready = threading.Event()
    release = threading.Event()
    original_persist = evidence.persist

    def pause_ready(record, messages, console):
        if record.status == ScriptExecutionStatus.SCRIPT_READY:
            ready.set()
            release.wait(2)
        return original_persist(record, messages, console)

    evidence.persist = pause_ready
    task = script_task(session, timeout=10)
    submitted = manager.submit_task(task)
    assert ready.wait(2)
    script = adapter._manager.device.sessions[0].scripts[0]
    assert script.loaded.is_set() is False
    errors = []

    def cancel():
        try:
            manager.cancel_task(task.task_id)
        except Exception as exc:
            errors.append(exc)

    cancel_thread = threading.Thread(target=cancel)
    cancel_thread.start()
    deadline = time.monotonic() + 1
    while not manager._cancel_events[task.task_id].is_set() and time.monotonic() < deadline:
        time.sleep(0.01)
    release.set()
    cancel_thread.join(timeout=3)
    assert not cancel_thread.is_alive()
    assert not errors
    result = manager.wait_task(task.task_id)
    assert result.status == TaskStatus.CANCELLED
    execution = manager.get_script_execution(submitted.script_execution_id)
    assert execution.status == ScriptExecutionStatus.SCRIPT_STOPPED
    assert script.destroyed.is_set()
    assert script.loaded.is_set() is False
    manager.shutdown()


def test_cancel_running_unloads_and_repeated_cancel_is_idempotent(tmp_path):
    manager, adapter, session, scripts, evidence = dynamic_manager(tmp_path)
    task = script_task(session, timeout=10)
    submitted = manager.submit_task(task)
    script = wait_for_script(adapter)
    calls = 0
    original_unload = script.unload

    def counted_unload():
        nonlocal calls
        calls += 1
        return original_unload()

    script.unload = counted_unload
    requested = manager.cancel_task(task.task_id)
    assert requested.status in {TaskStatus.CANCEL_REQUESTED, TaskStatus.CANCELLED}
    result = manager.wait_task(task.task_id)
    assert result.status == TaskStatus.CANCELLED
    assert script.destroyed.is_set()
    repeated = manager.cancel_task(task.task_id)
    assert repeated.status == TaskStatus.CANCELLED
    assert calls == 1
    manager.shutdown()


def test_cancel_unload_failure_is_unconfirmed_and_retryable(tmp_path):
    manager, adapter, session, scripts, evidence = dynamic_manager(tmp_path)
    task = script_task(session, timeout=10)
    submitted = manager.submit_task(task)
    script = wait_for_script(adapter)
    script.unload_error = TimeoutError("injected unload failure")
    requested = manager.cancel_task(task.task_id)
    assert requested.status == TaskStatus.STOP_UNCONFIRMED
    assert requested.operation_may_still_be_running is True
    execution = manager.get_script_execution(submitted.script_execution_id)
    assert execution.status == ScriptExecutionStatus.SCRIPT_STOP_UNCONFIRMED
    assert adapter._scripts[submitted.script_execution_id].script is script

    script.unload_error = None
    retried = manager.cancel_task(task.task_id)
    assert retried.status in {TaskStatus.CANCEL_REQUESTED, TaskStatus.CANCELLED}
    result = manager.wait_task(task.task_id)
    assert result.status == TaskStatus.CANCELLED
    assert script.destroyed.is_set()
    manager.shutdown()

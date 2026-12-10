from __future__ import annotations

import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from android_runtime.errors import RuntimeEngineError
from android_runtime.scripts.evidence import ScriptEvidenceCollector
from android_runtime.scripts.models import ScriptExecutionStatus
from android_runtime.scripts.validator import ScriptValidator
from android_runtime.tasks.handlers import HandlerOutcome
from android_runtime.tasks.manager import TaskManager
from android_runtime.tasks.models import (
    RuntimeTask,
    TaskObservation,
    TaskStatus,
    TaskType,
)
from android_runtime.tasks.validator import ValidatedTask
from tests.fakes.frida import make_contract, make_script_runtime, make_session, make_target


def make_task(session, task_type=TaskType.DEVICE_INFO, parameters=None, timeout=5):
    return RuntimeTask(
        task_type=task_type,
        session_id=session.session_id,
        target=make_target(session),
        parameters=parameters or {},
        timeout=timeout,
    )


def ordinary_manager(tmp_path, sessions, workers=2):
    scripts = Mock()
    manager = TaskManager(
        sessions,
        Mock(),
        Mock(),
        scripts,
        Mock(),
        ScriptEvidenceCollector(tmp_path / "evidence"),
        tmp_path / "tasks",
        max_workers=workers,
    )
    manager.validator = Mock()
    manager.validator.validate.side_effect = lambda task: ValidatedTask(
        task=task,
        parameters=None,
        session=sessions.get_session(task.session_id),
    )
    return manager


def test_task_success_result_and_persistence(tmp_path):
    session = make_session()
    sessions = Mock()
    sessions.get_session.return_value = session
    manager = ordinary_manager(tmp_path, sessions)
    observation = TaskObservation(
        observation_type="DEVICE_INFO",
        source="test",
        target=make_target(session),
        data={"android_version": "12"},
    )
    manager.handlers = SimpleNamespace(
        execute=lambda validated: HandlerOutcome(
            result={"android_version": "12"},
            observations=[observation],
            evidence_refs=["task://evidence"],
        )
    )
    task = make_task(session)
    submitted = manager.submit_task(task)
    result = manager.wait_task(task.task_id)
    assert submitted.status == TaskStatus.PENDING
    assert result.status == TaskStatus.SUCCEEDED
    assert result.result["android_version"] == "12"
    assert result.observations[0].data["android_version"] == "12"
    assert result.completed_at and result.duration_ms is not None
    assert (tmp_path / "tasks" / f"{task.task_id}.json").is_file()
    manager.shutdown()


def test_handler_failure_does_not_close_session(tmp_path):
    session = make_session(status=session_status_ready())
    sessions = Mock()
    sessions.get_session.return_value = session
    manager = ordinary_manager(tmp_path, sessions)

    def fail(validated):
        raise RuntimeEngineError("TASK_HANDLER_NOT_FOUND", "missing handler", http_status=501)

    manager.handlers = SimpleNamespace(execute=fail)
    task = make_task(session)
    manager.submit_task(task)
    result = manager.wait_task(task.task_id)
    assert result.status == TaskStatus.FAILED
    assert result.errors[-1].error_code == "TASK_HANDLER_NOT_FOUND"
    assert session.status.value == "FRIDA_READY"
    manager.shutdown()


def session_status_ready():
    from android_runtime.models import SessionState
    return SessionState.FRIDA_READY


def test_task_timeout_is_not_completion_until_worker_returns(tmp_path):
    session = make_session()
    sessions = Mock()
    sessions.get_session.return_value = session
    manager = ordinary_manager(tmp_path, sessions)
    started = threading.Event()
    release = threading.Event()

    def blocking(validated):
        started.set()
        release.wait(2)
        return HandlerOutcome(result={"late": True})

    manager.handlers = SimpleNamespace(execute=blocking)
    task = make_task(session, timeout=0.15)
    manager.submit_task(task)
    assert started.wait(1)
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        current = manager.get_task(task.task_id)
        if current.status == TaskStatus.TIMED_OUT:
            break
        time.sleep(0.01)
    assert current.status == TaskStatus.TIMED_OUT
    assert current.operation_may_still_be_running is True
    assert current.completed_at is None
    release.set()
    result = manager.wait_task(task.task_id)
    assert result.status == TaskStatus.TIMED_OUT
    assert result.operation_may_still_be_running is False
    assert result.completed_at is not None
    assert result.result["late"] is True
    manager.shutdown()


def test_task_cancel_records_actual_final_state(tmp_path):
    session = make_session()
    sessions = Mock()
    sessions.get_session.return_value = session
    manager = ordinary_manager(tmp_path, sessions)
    started = threading.Event()
    release = threading.Event()

    def blocking(validated):
        started.set()
        release.wait(2)
        return HandlerOutcome(result={"returned_after_cancel": True})

    manager.handlers = SimpleNamespace(execute=blocking)
    task = make_task(session, timeout=5)
    manager.submit_task(task)
    assert started.wait(1)
    requested = manager.cancel_task(task.task_id)
    assert requested.status == TaskStatus.CANCEL_REQUESTED
    release.set()
    result = manager.wait_task(task.task_id)
    assert result.status == TaskStatus.CANCELLED
    assert result.operation_may_still_be_running is False
    manager.shutdown()


def test_same_session_tasks_are_serialized(tmp_path):
    session = make_session()
    sessions = Mock()
    sessions.get_session.return_value = session
    manager = ordinary_manager(tmp_path, sessions, workers=2)
    active = 0
    maximum = 0
    lock = threading.Lock()

    def handler(validated):
        nonlocal active, maximum
        with lock:
            active += 1
            maximum = max(maximum, active)
        time.sleep(0.15)
        with lock:
            active -= 1
        return HandlerOutcome(result={})

    manager.handlers = SimpleNamespace(execute=handler)
    first = make_task(session)
    second = make_task(session)
    manager.submit_task(first)
    manager.submit_task(second)
    assert manager.wait_task(first.task_id).status == TaskStatus.SUCCEEDED
    assert manager.wait_task(second.task_id).status == TaskStatus.SUCCEEDED
    assert maximum == 1
    manager.shutdown()


def test_different_sessions_can_run_in_parallel(tmp_path):
    first_session = make_session()
    second_session = make_session()

    def get_session(session_id, **kwargs):
        return first_session if session_id == first_session.session_id else second_session

    sessions = Mock()
    sessions.get_session.side_effect = get_session
    manager = ordinary_manager(tmp_path, sessions, workers=2)
    barrier = threading.Barrier(2)
    active = 0
    maximum = 0
    lock = threading.Lock()

    def handler(validated):
        nonlocal active, maximum
        with lock:
            active += 1
            maximum = max(maximum, active)
        barrier.wait(2)
        with lock:
            active -= 1
        return HandlerOutcome(result={})

    manager.handlers = SimpleNamespace(execute=handler)
    first = make_task(first_session)
    second = make_task(second_session)
    manager.submit_task(first)
    manager.submit_task(second)
    assert manager.wait_task(first.task_id).status == TaskStatus.SUCCEEDED
    assert manager.wait_task(second.task_id).status == TaskStatus.SUCCEEDED
    assert maximum == 2
    manager.shutdown()


def dynamic_manager(tmp_path):
    scripts, adapter, session, sessions, devices, evidence = make_script_runtime(tmp_path)
    manager = TaskManager(
        sessions,
        devices,
        Mock(),
        scripts,
        ScriptValidator(),
        evidence,
        tmp_path / "tasks",
        max_workers=2,
    )
    return manager, adapter, session, scripts, evidence


def script_task(session, timeout=5):
    contract = make_contract(session, timeout=timeout)
    return RuntimeTask(
        task_type=TaskType.FRIDA_SCRIPT_EXECUTE,
        session_id=session.session_id,
        target=contract.target,
        parameters={
            "script_version": contract.script_version,
            "source": contract.source,
            "purpose": contract.purpose,
            "capabilities": [item.value for item in contract.capabilities],
            "expected_observations": contract.expected_observations,
            "metadata": {},
        },
        timeout=timeout,
    )


def test_dynamic_script_task_observation_stop_and_evidence(tmp_path):
    manager, adapter, session, scripts, evidence = dynamic_manager(tmp_path)
    task = script_task(session)
    submitted = manager.submit_task(task)
    execution_id = submitted.script_execution_id
    initial_execution = manager.get_script_execution(execution_id)
    assert initial_execution.status in {
        ScriptExecutionStatus.SCRIPT_CREATED,
        ScriptExecutionStatus.SCRIPT_VALIDATING,
        ScriptExecutionStatus.SCRIPT_READY,
        ScriptExecutionStatus.SCRIPT_RUNNING,
    }
    assert initial_execution.contract.script_id == task.parameters["script_id"]
    device = adapter._manager.device
    deadline = time.monotonic() + 2
    while not device.sessions[0].scripts and time.monotonic() < deadline:
        time.sleep(0.01)
    script = device.sessions[0].scripts[0]
    assert script.loaded.wait(2)
    script.emit({"type": "send", "payload": {"type": "hook_event", "value": 42}})
    current = manager.get_task(task.task_id)
    assert current.status == TaskStatus.RUNNING
    assert current.observations[0].data["payload"]["value"] == 42
    stopped = manager.stop_script_execution(execution_id)
    assert stopped.status == ScriptExecutionStatus.SCRIPT_STOPPED
    result = manager.wait_task(task.task_id)
    assert result.status == TaskStatus.CANCELLED
    assert result.result["script_hash"]
    assert evidence.get_evidence(execution_id).frida_messages
    assert session.status.value == "ATTACHED"
    manager.shutdown()


def test_dynamic_script_task_timeout_has_matching_script_evidence(tmp_path):
    manager, adapter, session, scripts, evidence = dynamic_manager(tmp_path)
    task = script_task(session, timeout=0.2)
    submitted = manager.submit_task(task)
    result = manager.wait_task(submitted.task_id, timeout=5)
    assert result.status == TaskStatus.TIMED_OUT
    execution = manager.get_script_execution(submitted.script_execution_id)
    assert execution.status == ScriptExecutionStatus.SCRIPT_TIMED_OUT
    assert execution.operation_may_still_be_running is False
    assert evidence.get_evidence(submitted.script_execution_id).execution_status == ScriptExecutionStatus.SCRIPT_TIMED_OUT
    manager.shutdown()


def test_frida_script_stop_task_can_stop_long_running_script(tmp_path):
    manager, adapter, session, scripts, evidence = dynamic_manager(tmp_path)
    execute_task = script_task(session, timeout=10)
    submitted = manager.submit_task(execute_task)
    execution_id = submitted.script_execution_id
    device = adapter._manager.device
    deadline = time.monotonic() + 2
    while not device.sessions[0].scripts and time.monotonic() < deadline:
        time.sleep(0.01)
    assert device.sessions[0].scripts[0].loaded.wait(2)
    stop_task = RuntimeTask(
        task_type=TaskType.FRIDA_SCRIPT_STOP,
        session_id=session.session_id,
        target=make_target(session),
        parameters={"execution_id": execution_id},
        timeout=5,
    )
    manager.submit_task(stop_task)
    stop_result = manager.wait_task(stop_task.task_id)
    execute_result = manager.wait_task(execute_task.task_id)
    assert stop_result.status == TaskStatus.SUCCEEDED
    assert stop_result.result["status"] == ScriptExecutionStatus.SCRIPT_STOPPED.value
    assert execute_result.status == TaskStatus.CANCELLED
    manager.shutdown()


def test_idempotent_submit_reuses_matching_task_and_rejects_changed_definition(tmp_path):
    session = make_session()
    sessions = Mock()
    sessions.get_session.return_value = session
    manager = ordinary_manager(tmp_path, sessions)
    task = make_task(session)
    manager.handlers = SimpleNamespace(execute=lambda validated: HandlerOutcome(result={"ok": True}))
    first, created = manager.submit_task_idempotent(task)
    assert created is True
    second, created_again = manager.submit_task_idempotent(task)
    assert created_again is False
    assert second.task_id == first.task_id
    with pytest.raises(RuntimeEngineError) as error:
        manager.submit_task_idempotent(task.model_copy(update={"timeout": task.timeout + 1}))
    assert error.value.error_code == "TASK_ID_PAYLOAD_MISMATCH"
    assert manager.wait_task(task.task_id).status == TaskStatus.SUCCEEDED
    manager.shutdown()


def test_idempotent_submit_is_atomic_under_concurrent_workers(tmp_path):
    session = make_session()
    sessions = Mock()
    sessions.get_session.return_value = session
    manager = ordinary_manager(tmp_path, sessions, workers=2)
    started = threading.Event()
    release = threading.Event()
    calls = []
    def execute(validated):
        calls.append(validated.task.task_id)
        started.set()
        release.wait(2)
        return HandlerOutcome(result={"ok": True})
    manager.handlers = SimpleNamespace(execute=execute)
    task = make_task(session)
    barrier = threading.Barrier(3)
    created = []
    def submit():
        barrier.wait()
        _, is_created = manager.submit_task_idempotent(task)
        created.append(is_created)
    workers = [threading.Thread(target=submit) for _ in range(2)]
    for worker in workers:
        worker.start()
    barrier.wait(1)
    release.set()
    for worker in workers:
        worker.join()
    assert started.wait(1)
    release.set()
    assert manager.wait_task(task.task_id).status == TaskStatus.SUCCEEDED
    assert sorted(created) == [False, True]
    assert len(manager._results) == 1
    assert calls.count(task.task_id) == 1
    assert started.is_set()
    manager.shutdown()

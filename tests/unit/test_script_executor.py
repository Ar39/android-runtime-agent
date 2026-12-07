from __future__ import annotations

import json
import threading
import time
import uuid

import pytest

from android_runtime.scripts.models import ScriptExecutionStatus
from android_runtime.scripts.validator import ScriptValidator
from tests.fakes.frida import make_contract, make_script_runtime


def start_execution(executor, contract, execution_id=None):
    execution_id = execution_id or f"EXE_{uuid.uuid4().hex}"
    validation = ScriptValidator().validate(contract)
    outcomes = []

    def worker():
        try:
            outcomes.append(executor.execute(contract, validation, execution_id))
        except Exception as exc:  # pragma: no cover - makes thread failures visible
            outcomes.append(exc)

    thread = threading.Thread(target=worker)
    thread.start()
    return execution_id, thread, outcomes


def loaded_script(adapter):
    device = adapter._manager.device
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if device.sessions and device.sessions[0].scripts:
            script = device.sessions[0].scripts[0]
            if script.loaded.wait(0.1):
                return script
        else:
            time.sleep(0.01)
    raise AssertionError("Script did not reach load state")


def finish(thread, outcomes):
    thread.join(timeout=5)
    assert not thread.is_alive(), "Script execution did not finish"
    assert outcomes and not isinstance(outcomes[0], Exception), outcomes[0]
    return outcomes[0]


def test_normal_execution_messages_observations_evidence_and_unload(tmp_path):
    executor, adapter, session, _, _, evidence = make_script_runtime(tmp_path)
    contract = make_contract(session, timeout=5)
    execution_id, thread, outcomes = start_execution(executor, contract)
    script = loaded_script(adapter)
    script.emit({"type": "send", "payload": {"type": "hook_event", "value": 42}})
    script.emit({"type": "send", "payload": {"type": "runtime_task_complete"}})
    record = finish(thread, outcomes)
    assert record.status == ScriptExecutionStatus.SCRIPT_COMPLETED
    assert record.operation_may_still_be_running is False
    assert record.observations[0].data["payload"]["value"] == 42
    assert script.destroyed.is_set()
    stored = evidence.get_evidence(execution_id)
    assert stored.script_hash == contract.script_hash
    assert stored.process_identity == session.process_identity
    assert stored.execution_status == ScriptExecutionStatus.SCRIPT_COMPLETED
    assert stored.frida_messages[0].payload["value"] == 42
    assert stored.runtime_bridge["provider"] == "frida-tools"
    assert stored.execution_source_hash != stored.script_hash
    execution_source = evidence.read_execution_source(execution_id)
    assert "var bridge=function()" in execution_source
    assert contract.source in execution_source
    assert evidence.read_source(execution_id) == contract.source


def test_script_timeout_unloads_and_preserves_timed_out_state(tmp_path):
    executor, adapter, session, _, _, _ = make_script_runtime(tmp_path)
    contract = make_contract(session, timeout=0.15)
    execution_id, thread, outcomes = start_execution(executor, contract)
    loaded_script(adapter)
    record = finish(thread, outcomes)
    assert record.status == ScriptExecutionStatus.SCRIPT_TIMED_OUT
    assert record.operation_may_still_be_running is False
    assert record.error.error_code == "SCRIPT_EXECUTION_TIMEOUT"
    assert adapter._scripts[execution_id].destroyed is True


def test_explicit_script_stop_is_observable(tmp_path):
    executor, adapter, session, _, _, _ = make_script_runtime(tmp_path)
    contract = make_contract(session, timeout=5)
    execution_id, thread, outcomes = start_execution(executor, contract)
    loaded_script(adapter)
    stopped = executor.stop_execution(execution_id)
    assert stopped.status == ScriptExecutionStatus.SCRIPT_STOPPED
    record = finish(thread, outcomes)
    assert record.status == ScriptExecutionStatus.SCRIPT_STOPPED
    assert record.execution_completed_at is not None
    assert adapter._scripts[execution_id].script is None


def test_stop_unconfirmed_retains_handle_and_can_be_retried(tmp_path):
    executor, adapter, session, _, _, evidence = make_script_runtime(tmp_path)
    contract = make_contract(session, timeout=5)
    execution_id, thread, outcomes = start_execution(executor, contract)
    script = loaded_script(adapter)
    script.unload_error = TimeoutError("injected unload timeout")
    stopped = executor.stop_execution(execution_id)
    assert stopped.status == ScriptExecutionStatus.SCRIPT_STOP_UNCONFIRMED
    assert stopped.operation_may_still_be_running is True
    assert stopped.execution_completed_at is None
    assert adapter._scripts[execution_id].script is script
    record = finish(thread, outcomes)
    assert record.status == ScriptExecutionStatus.SCRIPT_STOP_UNCONFIRMED
    assert evidence.get_evidence(execution_id).error.error_code == "FRIDA_SCRIPT_STOP_UNCONFIRMED"

    script.unload_error = None
    confirmed = executor.stop_execution(execution_id)
    assert confirmed.status == ScriptExecutionStatus.SCRIPT_STOPPED
    assert confirmed.operation_may_still_be_running is False
    assert adapter._scripts[execution_id].script is None


def test_invalid_script_fails_without_creating_frida_handle(tmp_path):
    executor, adapter, session, _, _, evidence = make_script_runtime(tmp_path)
    contract = make_contract(session, source="Java.perform(() => {")
    execution_id, thread, outcomes = start_execution(executor, contract)
    record = finish(thread, outcomes)
    assert record.status == ScriptExecutionStatus.SCRIPT_FAILED
    assert record.error.error_code == "SCRIPT_VALIDATION_FAILED"
    assert adapter._scripts == {}
    assert evidence.get_evidence(execution_id).execution_status == ScriptExecutionStatus.SCRIPT_FAILED


def test_frida_compile_failure_cleans_up(tmp_path):
    executor, adapter, session, _, _, _ = make_script_runtime(tmp_path)
    contract = make_contract(session, source='const marker = "SYNTAX_ERROR";')
    execution_id, thread, outcomes = start_execution(executor, contract)
    record = finish(thread, outcomes)
    assert record.status == ScriptExecutionStatus.SCRIPT_FAILED
    assert record.error.error_code == "FRIDA_SCRIPT_COMPILE_FAILED"
    assert adapter._scripts == {}


def test_script_runtime_error_is_captured_and_unloaded(tmp_path):
    executor, adapter, session, _, _, evidence = make_script_runtime(tmp_path)
    contract = make_contract(session, timeout=5)
    execution_id, thread, outcomes = start_execution(executor, contract)
    script = loaded_script(adapter)
    script.emit({"type": "error", "description": "injected JavaScript exception"})
    record = finish(thread, outcomes)
    assert record.status == ScriptExecutionStatus.SCRIPT_FAILED
    assert record.error.error_code == "FRIDA_SCRIPT_RUNTIME_ERROR"
    assert script.destroyed.is_set()
    assert evidence.get_evidence(execution_id).frida_messages


def test_output_limit_failure_stops_script(tmp_path):
    executor, adapter, session, _, _, _ = make_script_runtime(tmp_path, output_max=1024)
    contract = make_contract(session, timeout=5)
    execution_id, thread, outcomes = start_execution(executor, contract)
    script = loaded_script(adapter)
    script.emit({"type": "send", "payload": "x" * 2048})
    record = finish(thread, outcomes)
    assert record.status == ScriptExecutionStatus.SCRIPT_FAILED
    assert record.error.error_code == "SCRIPT_OUTPUT_LIMIT_EXCEEDED"
    assert record.dropped_message_count == 1
    assert script.destroyed.is_set()


def test_session_invalidation_during_execution_stops_script(tmp_path):
    executor, adapter, session, sessions, _, evidence = make_script_runtime(tmp_path)
    contract = make_contract(session, timeout=5)
    execution_id, thread, outcomes = start_execution(executor, contract)
    script = loaded_script(adapter)
    session.status = session.status.DISCONNECTED
    sessions.get_session.return_value = session
    record = finish(thread, outcomes)
    assert record.status == ScriptExecutionStatus.SCRIPT_FAILED
    assert record.error.error_code == "SESSION_INVALIDATED_DURING_SCRIPT"
    assert script.destroyed.is_set()
    assert evidence.get_evidence(execution_id).execution_status == ScriptExecutionStatus.SCRIPT_FAILED


def test_output_rate_limit_drops_messages_without_faking_observations(tmp_path):
    executor, adapter, session, _, _, _ = make_script_runtime(tmp_path)
    executor.output_rate_per_second = 2
    contract = make_contract(session, timeout=5)
    execution_id, thread, outcomes = start_execution(executor, contract)
    script = loaded_script(adapter)
    for value in range(3):
        script.emit({"type": "send", "payload": {"type": "hook_event", "value": value}})
    executor.stop_execution(execution_id)
    record = finish(thread, outcomes)
    assert record.message_count == 2
    assert record.dropped_message_count == 1
    hook_values = [
        item.data["payload"]["value"]
        for item in record.observations
        if item.data.get("payload", {}).get("type") == "hook_event"
    ]
    assert len(hook_values) == 2


def test_sensitive_message_fields_are_redacted_in_evidence(tmp_path):
    executor, adapter, session, _, _, evidence = make_script_runtime(tmp_path)
    contract = make_contract(session, timeout=5)
    execution_id, thread, outcomes = start_execution(executor, contract)
    script = loaded_script(adapter)
    script.emit({"type": "send", "payload": {"token": "secret-value", "safe": 1}})
    script.emit({"type": "send", "payload": {"type": "runtime_task_complete"}})
    finish(thread, outcomes)
    stored = evidence.get_evidence(execution_id)
    assert stored.frida_messages[0].payload["token"] == "[REDACTED]"
    raw = (tmp_path / "evidence" / f"{execution_id}.evidence.json").read_text()
    assert "secret-value" not in raw

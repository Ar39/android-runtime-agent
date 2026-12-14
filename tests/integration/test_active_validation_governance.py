from __future__ import annotations

import time

import pytest

from android_runtime.tasks.models import TaskStatus
from tests.integration.test_active_validation_api import (  # noqa: F401 - imported pytest fixtures
    analysis_binding,
    authorize_validation,
    client,
    prepare_validation,
    runtime,
    submit_validation,
    wait_validation,
)
from tests.integration.test_runtime_api import wait_for_task


def authorized(service, client, analysis, *, policy=None):
    prepared = prepare_validation(client, analysis, policy=policy)
    validation_id = prepared["validation"]["validation_id"]
    response = authorize_validation(client, validation_id)
    assert response.status_code == 200, response.text
    return validation_id, service.active_validation.store.get(validation_id)


def corrupt_record(service, record):
    """Inject corrupt in-memory state without adding a production authorization bypass."""
    store = service.active_validation.store
    with store._lock:
        store._records[record.validation_id] = record.model_copy(deep=True)


def test_authorization_is_bound_to_package_device_session_plan_process_and_capability(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime)
    cases = (
        ("target_package", "com.other.app"),
        ("device_id", "other-device"),
        ("session_id", "SES_" + "f" * 32),
        ("validation_plan_id", "IVP_" + "f" * 24),
        ("candidate_id", "CAND_" + "f" * 24),
        ("process_identity", "different-process-start"),
    )
    for field, value in cases:
        validation_id, record = authorized(service, client, analysis)
        record.authorization = record.authorization.model_copy(update={field: value})
        corrupt_record(service, record)
        response = submit_validation(client, validation_id)
        assert response.status_code == 403, (field, response.text)
        assert response.json()["error_code"] == "ACTIVE_AUTHORIZATION_BINDING_MISMATCH"

    validation_id, record = authorized(service, client, analysis)
    record.authorization = record.authorization.model_copy(update={"allowed_capabilities": []})
    corrupt_record(service, record)
    response = submit_validation(client, validation_id)
    assert response.status_code == 403
    assert response.json()["error_code"] == "ACTIVE_CAPABILITY_NOT_AUTHORIZED"
    assert not executions


def test_read_only_and_passive_levels_cannot_authorize_the_active_probe(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime)
    for level in ("READ_ONLY", "PASSIVE_OBSERVATION"):
        prepared = prepare_validation(client, analysis)
        validation_id = prepared["validation"]["validation_id"]
        response = authorize_validation(client, validation_id, level=level)
        assert response.status_code == 403
        assert response.json()["error_code"] == "ACTIVE_AUTHORIZATION_LEVEL_INSUFFICIENT"
        status = client.get(f"/api/v1/active-validations/{validation_id}").json()
        assert status["validation"]["status"] == "PENDING_AUTHORIZATION"
    assert not executions


def test_detached_or_process_changed_session_cannot_execute(client, runtime):
    service, session, analysis, executions = analysis_binding(client, runtime)
    validation_id, _ = authorized(service, client, analysis)
    client.post(f"/api/v1/sessions/{session['session_id']}/detach")
    response = submit_validation(client, validation_id)
    assert response.status_code == 409
    assert response.json()["error_code"] == "SESSION_NOT_ATTACHED"
    assert not executions


def test_process_identity_change_is_rejected_before_script_creation(client, runtime):
    service, session, analysis, executions = analysis_binding(client, runtime)
    validation_id, _ = authorized(service, client, analysis)
    service.sessions._sessions[session["session_id"]].process_identity = "changed-process-start"
    response = submit_validation(client, validation_id)
    assert response.status_code == 409, response.text
    assert response.json()["error_code"] == "PROCESS_IDENTITY_MISMATCH"
    assert not executions


@pytest.mark.parametrize(
    ("policy", "actions", "expected"),
    [
        ({"max_script_size": 16}, None, "ACTIVE_SCRIPT_SIZE_EXCEEDED"),
        ({"max_payload_size": 1}, [{"action": "RUNTIME_PROBE", "payload": {"x": "aa"}}], "ACTIVE_PAYLOAD_LIMIT_EXCEEDED"),
        ({"max_actions": 0}, None, "ACTIVE_ACTION_LIMIT_EXCEEDED"),
        ({"max_retries": 1}, None, "ACTIVE_RETRIES_UNSUPPORTED"),
        ({"network_access": True}, None, "ACTIVE_POLICY_REJECTED"),
        ({"file_access": True}, None, "ACTIVE_POLICY_REJECTED"),
        ({"process_access": False}, None, "ACTIVE_POLICY_REJECTED"),
        ({"requires_user_approval": False}, None, "ACTIVE_POLICY_REJECTED"),
    ],
)
def test_execution_policy_is_enforced_before_registration(client, runtime, policy, actions, expected):
    _, _, analysis, executions = analysis_binding(client, runtime)
    body = {
        "analysis_task_id": analysis["task_id"],
        "candidate_id": analysis["result"]["candidates"][0]["candidate_id"],
        "validation_plan_id": analysis["result"]["validation_plans"][0]["plan_id"],
        "validation_type": "RUNTIME_PROBE",
        "execution_policy": policy,
    }
    if actions is not None:
        body["requested_actions"] = actions
    response = client.post("/api/v1/active-validations/prepare", json=body)
    assert response.status_code == 422, response.text
    assert response.json()["error_code"] == expected
    assert not executions


def test_unknown_capability_and_action_fail_strict_schema(client, runtime):
    _, _, analysis, executions = analysis_binding(client, runtime)
    body = {
        "analysis_task_id": analysis["task_id"],
        "candidate_id": analysis["result"]["candidates"][0]["candidate_id"],
        "validation_plan_id": analysis["result"]["validation_plans"][0]["plan_id"],
        "validation_type": "RUNTIME_PROBE",
        "execution_policy": {"allowed_capabilities": ["ARBITRARY_NATIVE_CALL"]},
    }
    response = client.post("/api/v1/active-validations/prepare", json=body)
    assert response.status_code == 422
    assert response.json()["error_code"] == "SCHEMA_VALIDATION_ERROR"
    body["execution_policy"] = {}
    body["requested_actions"] = [{"action": "ARBITRARY_INTENT_DISPATCH", "payload": {}}]
    response = client.post("/api/v1/active-validations/prepare", json=body)
    assert response.status_code == 422
    assert response.json()["error_code"] == "SCHEMA_VALIDATION_ERROR"
    assert not executions


def test_unregistered_script_and_hash_mismatch_cannot_execute(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime)
    validation_id, record = authorized(service, client, analysis)
    record.script_artifact.status = "REVOKED"
    service.active_validation.store.save(record)
    response = submit_validation(client, validation_id)
    assert response.status_code == 409
    assert response.json()["error_code"] == "ACTIVE_SCRIPT_NOT_REGISTERED"

    validation_id, record = authorized(service, client, analysis)
    record = record.model_copy(update={
        "script_artifact": record.script_artifact.model_copy(update={"source": "send({type:'unregistered'});"})
    })
    service.active_validation.store.save(record)
    response = submit_validation(client, validation_id)
    assert response.status_code == 409
    assert response.json()["error_code"] == "ACTIVE_SCRIPT_HASH_MISMATCH"
    assert not executions


def test_task_validator_rechecks_tampered_artifact_inside_worker(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime)
    validation_id, record = authorized(service, client, analysis)
    task = service.active_validation._build_task(record)
    record = record.model_copy(update={
        "script_artifact": record.script_artifact.model_copy(update={"source": "send({type:'tampered'});"})
    })
    service.active_validation.store.save(record)
    service.tasks.submit_task(task)
    result = wait_for_task(client, task.task_id)
    assert result["status"] == "FAILED"
    assert result["errors"][-1]["error_code"] == "ACTIVE_SCRIPT_HASH_MISMATCH"
    assert not executions


def test_active_validation_timeout_preserves_runtime_status(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime, complete=False)
    validation_id, _ = authorized(service, client, analysis, policy={"max_execution_time": 0.2})
    response = submit_validation(client, validation_id)
    assert response.status_code == 202, response.text
    completed = wait_validation(client, validation_id)
    assert completed["validation"]["status"] == "FAILED"
    assert completed["execution"]["task_status"] == "TIMED_OUT"
    assert completed["execution"]["script_status"] == "SCRIPT_TIMED_OUT"
    assert completed["execution"]["evidence_chain_status"] == "NEEDS_REVIEW"
    deadline = time.monotonic() + 2
    while completed["execution"]["operation_may_still_be_running"] and time.monotonic() < deadline:
        time.sleep(0.02)
        completed = client.get(f"/api/v1/active-validations/{validation_id}").json()
    assert completed["execution"]["operation_may_still_be_running"] is False
    assert completed["execution"]["task_status"] == "TIMED_OUT"
    assert completed["execution"]["script_status"] == "SCRIPT_TIMED_OUT"
    assert len(executions) == 1


def test_cancel_running_validation_retains_partial_evidence(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime, complete=False)
    validation_id, _ = authorized(service, client, analysis)
    response = submit_validation(client, validation_id)
    assert response.status_code == 202, response.text
    deadline = time.monotonic() + 2
    while not executions and time.monotonic() < deadline:
        time.sleep(0.01)
    assert executions
    cancelled = client.post(f"/api/v1/active-validations/{validation_id}/cancel")
    assert cancelled.status_code == 200, cancelled.text
    completed = wait_validation(client, validation_id)
    assert completed["validation"]["status"] == "CANCELLED"
    assert completed["execution"]["task_status"] == "CANCELLED"
    assert completed["execution"]["script_status"] == "SCRIPT_STOPPED"
    assert completed["execution"]["evidence_chain_status"] == "NEEDS_REVIEW"
    assert completed["execution"]["observation_refs"]
    assert completed["execution"]["security_outcome"] == "NOT_EVALUATED"


def test_cancel_before_authorization_creates_no_execution(client, runtime):
    _, _, analysis, executions = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    response = client.post(f"/api/v1/active-validations/{validation_id}/cancel")
    assert response.status_code == 200
    assert response.json()["validation"]["status"] == "CANCELLED"
    assert response.json()["execution"]["execution_id"] is None
    assert response.json()["execution"]["evidence_chain_status"] == "INSUFFICIENT_EVIDENCE"
    assert submit_validation(client, validation_id).status_code == 403
    assert not executions


def test_authorization_expiring_after_registration_is_rejected(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    response = authorize_validation(client, validation_id, seconds=1)
    assert response.status_code == 200, response.text
    record = service.active_validation.store.get(validation_id)
    record.authorization.expires_at = record.authorization.expires_at.replace(year=2000)
    corrupt_record(service, record)
    response = submit_validation(client, validation_id)
    assert response.status_code == 403
    assert response.json()["error_code"] == "ACTIVE_AUTHORIZATION_EXPIRED"
    assert client.get(f"/api/v1/active-validations/{validation_id}").json()["validation"]["status"] == "EXPIRED"
    assert not executions


def test_naive_authorization_expiry_is_rejected_by_schema(client, runtime):
    _, _, analysis, executions = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    response = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json={
        "level": "ACTIVE_VALIDATION",
        "allowed_capabilities": ["RUNTIME_PROBE"],
        "expires_at": "2026-12-10T12:00:00",
        "approval_reference": "integration-explicit-human-approval",
        "confirmation": "EXPLICIT_HUMAN_APPROVAL",
    })
    assert response.status_code == 422
    assert response.json()["error_code"] == "SCHEMA_VALIDATION_ERROR"
    assert not executions


def test_direct_task_submission_cannot_bypass_active_registration(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime)
    validation_id, record = authorized(service, client, analysis)
    task = service.active_validation._build_task(record)
    record.authorization = None
    corrupt_record(service, record)
    service.tasks.submit_task(task)
    result = wait_for_task(client, task.task_id)
    assert result["status"] == TaskStatus.FAILED.value
    assert result["errors"][-1]["error_code"] == "ACTIVE_AUTHORIZATION_REQUIRED"
    assert not executions


def test_authorization_window_must_cover_the_entire_task_timeout(client, runtime):
    _, _, analysis, executions = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    response = authorize_validation(client, validation_id, seconds=0.5)
    assert response.status_code == 200, response.text
    response = submit_validation(client, validation_id)
    assert response.status_code == 403, response.text
    assert response.json()["error_code"] == "ACTIVE_AUTHORIZATION_WINDOW_TOO_SHORT"
    assert not executions


def test_tampered_human_confirmation_cannot_authorize_execution(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime)
    validation_id, record = authorized(service, client, analysis)
    record = record.model_copy(update={
        "authorization": record.authorization.model_copy(update={"confirmation": "LLM_APPROVED"})
    })
    corrupt_record(service, record)
    response = submit_validation(client, validation_id)
    assert response.status_code == 403, response.text
    assert response.json()["error_code"] == "ACTIVE_AUTHORIZATION_CONFIRMATION_INVALID"
    assert not executions

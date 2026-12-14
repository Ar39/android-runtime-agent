from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json

import pytest

from android_runtime.active.engine import ActiveValidationEngine
from android_runtime.active.models import (
    MAX_ACTIVE_VALIDATION_TTL_SECONDS,
    ActiveAuthorizationRequest,
    ActiveValidationStatus,
)
from android_runtime.active.store import ActiveValidationStore
from android_runtime.errors import RuntimeEngineError
from tests.integration.test_active_validation_api import (  # noqa: F401 - imported pytest fixtures
    analysis_binding,
    authorize_validation,
    client,
    issue_operator_token,
    prepare_validation,
    runtime,
)
from tests.integration.test_runtime_api import wait_for_task


class MutableClock:
    def __init__(self, value):
        self.value = value

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value = self.value + timedelta(seconds=seconds)


def _body(expiry, token):
    return {
        "level": "ACTIVE_VALIDATION",
        "allowed_capabilities": ["RUNTIME_PROBE"],
        "expires_at": expiry.isoformat(),
        "approval_token": token,
    }


def _prepared_at(client, analysis, clock):
    service = client.app.state.service
    service.active_validation._clock = clock
    prepared = prepare_validation(client, analysis)
    return service, prepared["validation"]["validation_id"]


def test_exact_max_ttl_is_allowed_and_over_max_is_rejected(client, runtime):
    _, _, analysis, executions = analysis_binding(client, runtime)
    clock = MutableClock(datetime(2026, 12, 11, 12, tzinfo=timezone.utc))
    service, validation_id = _prepared_at(client, analysis, clock)
    expiry = clock() + timedelta(seconds=MAX_ACTIVE_VALIDATION_TTL_SECONDS)
    request, token = issue_operator_token(client, validation_id, expiry, clock=clock)
    assert request.status_code == 200, request.text
    response = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=_body(expiry, token))
    assert response.status_code == 200, response.text
    record = service.active_validation.store.get(validation_id)
    assert record.authorization.created_at == clock()
    assert (record.authorization.expires_at - record.authorization.created_at).total_seconds() == 600

    _, other_id = _prepared_at(client, analysis, clock)
    over_expiry = clock() + timedelta(seconds=600, microseconds=1)
    over, token = issue_operator_token(client, other_id, over_expiry, clock=clock)
    assert over.status_code == 403
    assert over.json()["error_code"] == "ACTIVE_AUTHORIZATION_TTL_EXCEEDED"
    assert token is None
    assert service.active_validation.store.get(other_id).authorization is None
    assert not executions


def test_expired_token_at_exact_expiry_is_rejected(client, runtime):
    _, _, analysis, executions = analysis_binding(client, runtime)
    clock = MutableClock(datetime(2026, 12, 11, 12, tzinfo=timezone.utc))
    service, validation_id = _prepared_at(client, analysis, clock)
    expiry = clock() + timedelta(seconds=5)
    request, token = issue_operator_token(client, validation_id, expiry, clock=clock)
    assert request.status_code == 200
    clock.advance(5)
    response = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=_body(expiry, token))
    assert response.status_code == 403
    assert response.json()["error_code"] == "ACTIVE_AUTHORIZATION_EXPIRED"
    record = service.active_validation.store.get(validation_id)
    assert record.status == ActiveValidationStatus.PENDING_AUTHORIZATION
    assert record.authorization is None
    assert not executions

    recovery_expiry = clock() + timedelta(seconds=30)
    _request, fresh_token = issue_operator_token(client, validation_id, recovery_expiry, clock=clock)
    recovered = client.post(
        f"/api/v1/active-validations/{validation_id}/authorize",
        json=_body(recovery_expiry, fresh_token),
    )
    assert recovered.status_code == 200, recovered.text


@pytest.mark.parametrize("value", [None, "not-a-datetime", "2026-12-11T12:00:00"])
def test_missing_or_invalid_expiry_is_rejected(client, runtime, value):
    _, _, analysis, executions = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    payload = {
        "level": "ACTIVE_VALIDATION",
        "allowed_capabilities": ["RUNTIME_PROBE"],
        "approval_token": "A" * 43,
    }
    if value is not None:
        payload["expires_at"] = value
    response = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=payload)
    assert response.status_code == 422
    assert response.json()["error_code"] == "SCHEMA_VALIDATION_ERROR"
    assert not executions


def test_original_ttl_cannot_be_extended_even_when_remaining_is_short(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    response = authorize_validation(client, validation_id, seconds=600)
    assert response.status_code == 200, response.text
    record = service.active_validation.store.get(validation_id)
    extended = record.authorization.model_copy(update={
        "created_at": record.authorization.created_at - timedelta(seconds=1),
    })
    corrupted = record.model_copy(update={"authorization": extended})
    store = service.active_validation.store
    with store._lock:
        store._records[validation_id] = corrupted
    response = client.post(f"/api/v1/active-validations/{validation_id}/submit")
    assert response.status_code == 403
    assert response.json()["error_code"] == "ACTIVE_AUTHORIZATION_TTL_EXCEEDED"
    assert not executions


def test_repeat_authorization_cannot_extend_existing_window(client, runtime):
    service, _, analysis, _ = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    expiry = datetime.now(timezone.utc) + timedelta(seconds=60)
    _request, token = issue_operator_token(client, validation_id, expiry)
    first = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=_body(expiry, token))
    assert first.status_code == 200, first.text
    original = service.active_validation.store.get(validation_id).authorization
    replay = client.post(
        f"/api/v1/active-validations/{validation_id}/authorize",
        json=_body(expiry + timedelta(minutes=1), token),
    )
    assert replay.status_code == 409
    assert replay.json()["error_code"] == "ACTIVE_AUTHORIZATION_STATE_INVALID"
    current = service.active_validation.store.get(validation_id).authorization
    assert current.expires_at == original.expires_at
    assert current.authorization_id == original.authorization_id


@pytest.mark.parametrize(
    ("advance_seconds", "expected_error"),
    [
        (11, "ACTIVE_AUTHORIZATION_EXPIRED"),
        (6, "ACTIVE_AUTHORIZATION_WINDOW_TOO_SHORT"),
    ],
)
def test_worker_rechecks_expiry_and_full_window_before_script_creation(client, runtime, advance_seconds, expected_error):
    _, _, analysis, executions = analysis_binding(client, runtime)
    clock = MutableClock(datetime(2026, 12, 11, 12, tzinfo=timezone.utc))
    service, validation_id = _prepared_at(client, analysis, clock)
    expiry = clock() + timedelta(seconds=10)
    _request, token = issue_operator_token(client, validation_id, expiry, clock=clock)
    response = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=_body(expiry, token))
    assert response.status_code == 200, response.text
    record = service.active_validation.store.get(validation_id)
    task = service.active_validation._build_task(record)
    service.tasks.validator.validate(task)
    clock.advance(advance_seconds)
    service.tasks.submit_task(task)
    result = wait_for_task(client, task.task_id)
    assert result["status"] == "FAILED"
    assert result["errors"][-1]["error_code"] == expected_error
    assert not executions


def test_restart_invalidates_unused_token(client, runtime):
    service, _, analysis, _ = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    expiry = datetime.now(timezone.utc) + timedelta(seconds=60)
    _request, token = issue_operator_token(client, validation_id, expiry)
    old_store = service.active_validation.store
    restored_store = ActiveValidationStore(old_store.state_dir)
    restored_engine = ActiveValidationEngine(
        service.tasks,
        service.intent_orchestrator,
        str(old_store.state_dir),
        store=restored_store,
    )
    with pytest.raises(RuntimeEngineError) as caught:
        restored_engine.authorize(validation_id, ActiveAuthorizationRequest(**_body(expiry, token)))
    assert caught.value.error_code == "ACTIVE_APPROVAL_TOKEN_INVALID"
    assert restored_store.get(validation_id).authorization is None


def test_restart_without_consumed_grant_cannot_execute(client, runtime):
    service, _, analysis, _ = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    response = authorize_validation(client, validation_id)
    assert response.status_code == 200, response.text
    old_store = service.active_validation.store
    restored_store = ActiveValidationStore(old_store.state_dir)
    restored_engine = ActiveValidationEngine(
        service.tasks,
        service.intent_orchestrator,
        str(old_store.state_dir),
        store=restored_store,
    )
    with pytest.raises(RuntimeEngineError) as caught:
        restored_engine._require_authorization(restored_store.get(validation_id))
    assert caught.value.error_code == "ACTIVE_APPROVAL_GRANT_UNAVAILABLE"


def test_legacy_self_declared_authorization_restores_but_cannot_execute(client, runtime):
    service, _, analysis, _ = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    response = authorize_validation(client, validation_id)
    assert response.status_code == 200, response.text
    path = service.active_validation.store.state_dir / f"{validation_id}.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    authorization = document["validation"]["authorization"]
    authorization.pop("approval_provenance")
    authorization.pop("approval_context_hash")
    authorization.pop("approval_target_hash")
    authorization["approval_reference"] = "legacy-self-declared"
    authorization["confirmation"] = "EXPLICIT_HUMAN_APPROVAL"
    path.write_text(json.dumps(document), encoding="utf-8")
    restored_store = ActiveValidationStore(path.parent)
    restored = restored_store.get(validation_id)
    assert restored.authorization.approval_provenance.value == "LEGACY_UNVERIFIED"
    restored_engine = ActiveValidationEngine(
        service.tasks,
        service.intent_orchestrator,
        str(path.parent),
        store=restored_store,
    )
    with pytest.raises(RuntimeEngineError) as caught:
        restored_engine._require_authorization(restored)
    assert caught.value.error_code == "ACTIVE_AUTHORIZATION_PROVENANCE_INVALID"


def test_persistence_failure_burns_token_without_installing_grant(client, runtime, monkeypatch):
    service, _, analysis, _ = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    expiry = datetime.now(timezone.utc) + timedelta(seconds=60)
    _request, token = issue_operator_token(client, validation_id, expiry)
    store = service.active_validation.store

    def fail_save(_record):
        raise RuntimeEngineError(
            "ACTIVE_VALIDATION_PERSISTENCE_FAILED",
            "Injected persistence failure",
            http_status=500,
        )

    with monkeypatch.context() as patch:
        patch.setattr(store, "_save_locked", fail_save)
        response = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=_body(expiry, token))
        assert response.status_code == 500
        assert response.json()["error_code"] == "ACTIVE_VALIDATION_PERSISTENCE_FAILED"
    assert store.get(validation_id).authorization is None
    assert not store._grants_by_authorization_id
    replay = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=_body(expiry, token))
    assert replay.status_code == 409
    assert replay.json()["error_code"] == "ACTIVE_APPROVAL_TOKEN_REPLAYED"

    _request, fresh_token = issue_operator_token(client, validation_id, expiry)
    recovered = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=_body(expiry, fresh_token))
    assert recovered.status_code == 200, recovered.text
    record = store.get(validation_id)
    assert store.verify_consumed_grant(record, datetime.now(timezone.utc)).authorization_id == record.authorization.authorization_id

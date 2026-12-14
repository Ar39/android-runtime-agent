from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from android_runtime.active.models import ActiveValidationStatus
from android_runtime.active.operator import TrustedOperatorConsole
from android_runtime.errors import RuntimeEngineError
from tests.integration.test_active_validation_api import (  # noqa: F401 - imported fixtures
    _TTYBuffer,
    analysis_binding,
    authorize_validation,
    client,
    issue_operator_token,
    prepare_validation,
    runtime,
)
from tests.integration.test_active_validation_recovery_ttl import MutableClock


def _body(expiry, token, *, level="ACTIVE_VALIDATION"):
    return {
        "level": level,
        "allowed_capabilities": ["RUNTIME_PROBE"],
        "expires_at": expiry.isoformat(),
        "approval_token": token,
    }


def test_expired_cross_validation_token_cannot_poison_target(client, runtime):
    _, _, analysis, executions = analysis_binding(client, runtime)
    clock = MutableClock(datetime(2026, 12, 11, 12, tzinfo=timezone.utc))
    service = client.app.state.service
    service.active_validation._clock = clock
    validation_a = prepare_validation(client, analysis)["validation"]["validation_id"]
    validation_b = prepare_validation(client, analysis)["validation"]["validation_id"]
    expiry_a = clock() + timedelta(seconds=5)
    expiry_b = clock() + timedelta(seconds=60)
    _request_a, token_a = issue_operator_token(client, validation_a, expiry_a, clock=clock)
    request_b, token_b = issue_operator_token(client, validation_b, expiry_b, clock=clock)
    request_id_b = request_b.json()["approval_request_id"]

    clock.advance(10)
    response = client.post(f"/api/v1/active-validations/{validation_b}/authorize", json=_body(expiry_a, token_a))
    assert response.status_code == 403
    record_b = service.active_validation.store.get(validation_b)
    assert record_b.status == ActiveValidationStatus.PENDING_AUTHORIZATION
    assert record_b.authorization is None
    assert service.active_validation.store._live_approval_by_validation[validation_b] == request_id_b
    assert service.active_validation.store.get_approval_request(request_id_b, clock()).status.value == "ISSUED"

    recovered = client.post(f"/api/v1/active-validations/{validation_b}/authorize", json=_body(expiry_b, token_b))
    assert recovered.status_code == 200, recovered.text
    assert not executions


def test_bad_inputs_do_not_terminate_pending_validation_or_live_approval(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime)
    validation_id = prepare_validation(client, analysis)["validation"]["validation_id"]
    expiry = datetime.now(timezone.utc) + timedelta(seconds=60)
    _request, token = issue_operator_token(client, validation_id, expiry)
    request_id = service.active_validation.store._live_approval_by_validation[validation_id]

    past = client.post(
        f"/api/v1/active-validations/{validation_id}/approval-request",
        json={"expires_at": "2020-01-01T00:00:00+00:00"},
    )
    assert past.status_code == 503  # no console is attached after the helper closes
    record = service.active_validation.store.get(validation_id)
    assert record.status == ActiveValidationStatus.PENDING_AUTHORIZATION

    for level in ("DESTRUCTIVE_ACTION", "READ_ONLY", "PASSIVE_OBSERVATION"):
        response = client.post(
            f"/api/v1/active-validations/{validation_id}/authorize",
            json=_body(expiry, "A" * 43, level=level),
        )
        assert response.status_code == 403
        record = service.active_validation.store.get(validation_id)
        assert record.status == ActiveValidationStatus.PENDING_AUTHORIZATION
        assert record.authorization is None
        assert record.finished_at is None
        assert service.active_validation.store._live_approval_by_validation[validation_id] == request_id

    forged = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=_body(expiry, "A" * 43))
    assert forged.status_code == 403
    assert service.active_validation.store.get(validation_id).status == ActiveValidationStatus.PENDING_AUTHORIZATION
    recovered = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=_body(expiry, token))
    assert recovered.status_code == 200, recovered.text
    assert not executions


def test_past_approval_request_preserves_live_request_when_console_is_attached(client, runtime):
    service, _, analysis, _ = analysis_binding(client, runtime)
    validation_id = prepare_validation(client, analysis)["validation"]["validation_id"]
    expiry = datetime.now(timezone.utc) + timedelta(seconds=60)
    console = TrustedOperatorConsole(service.active_validation.store, _TTYBuffer(), _TTYBuffer())
    console.attach()
    try:
        response = client.post(
            f"/api/v1/active-validations/{validation_id}/approval-request",
            json={"expires_at": expiry.isoformat()},
        )
        request_id = response.json()["approval_request_id"]
        past = client.post(
            f"/api/v1/active-validations/{validation_id}/approval-request",
            json={"expires_at": "2020-01-01T00:00:00+00:00"},
        )
        assert past.status_code == 403
        assert past.json()["error_code"] == "ACTIVE_AUTHORIZATION_EXPIRED"
        record = service.active_validation.store.get(validation_id)
        assert record.status == ActiveValidationStatus.PENDING_AUTHORIZATION
        assert service.active_validation.store._live_approval_by_validation[validation_id] == request_id
    finally:
        console.close()


def test_headless_error_order_and_terminal_state_precedence(client, runtime):
    service, _, analysis, _ = analysis_binding(client, runtime)
    unknown = client.post(
        f"/api/v1/active-validations/VAL_{'a' * 32}/approval-request",
        json={"expires_at": "2020-01-01T00:00:00+00:00"},
    )
    assert unknown.status_code == 404

    validation_id = prepare_validation(client, analysis)["validation"]["validation_id"]
    pending = client.post(
        f"/api/v1/active-validations/{validation_id}/approval-request",
        json={"expires_at": "2020-01-01T00:00:00+00:00"},
    )
    assert pending.status_code == 503
    assert pending.json()["error_code"] == "ACTIVE_OPERATOR_APPROVAL_UNAVAILABLE"
    assert not service.active_validation.store._approval_requests

    cancelled = client.post(f"/api/v1/active-validations/{validation_id}/cancel")
    assert cancelled.status_code == 200
    terminal = client.post(
        f"/api/v1/active-validations/{validation_id}/approval-request",
        json={"expires_at": "2020-01-01T00:00:00+00:00"},
    )
    assert terminal.status_code == 409
    assert terminal.json()["error_code"] == "ACTIVE_AUTHORIZATION_STATE_INVALID"


def test_plan_binding_is_rechecked_before_issue_and_consume(client, runtime, monkeypatch):
    service, _, analysis, executions = analysis_binding(client, runtime)
    validation_id = prepare_validation(client, analysis)["validation"]["validation_id"]
    expiry = datetime.now(timezone.utc) + timedelta(seconds=60)
    console = TrustedOperatorConsole(service.active_validation.store, _TTYBuffer(), _TTYBuffer())
    console.attach()
    try:
        response = client.post(
            f"/api/v1/active-validations/{validation_id}/approval-request",
            json={"expires_at": expiry.isoformat()},
        )
        request_id = response.json()["approval_request_id"]

        def stale_plan(_record):
            raise RuntimeEngineError("ACTIVE_PLAN_BINDING_MISMATCH", "Plan binding is stale", http_status=403)

        with monkeypatch.context() as patch:
            patch.setattr(service.active_validation, "_candidate_binding", stale_plan)
            console.reader.write(f"APPROVE {request_id}\n")
            console.reader.seek(0)
            with pytest.raises(RuntimeEngineError) as caught:
                console.approve(request_id)
            assert caught.value.error_code == "ACTIVE_PLAN_BINDING_MISMATCH"
        assert "APPROVAL_TOKEN=" not in console.writer.getvalue()
        assert not service.active_validation.store._tokens_by_digest
    finally:
        console.close()

    _request, token = issue_operator_token(client, validation_id, expiry)
    with monkeypatch.context() as patch:
        patch.setattr(service.active_validation, "_candidate_binding", stale_plan)
        denied = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=_body(expiry, token))
        assert denied.status_code == 403
        assert denied.json()["error_code"] == "ACTIVE_PLAN_BINDING_MISMATCH"
    assert service.active_validation.store.get(validation_id).authorization is None
    recovered = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=_body(expiry, token))
    assert recovered.status_code == 200, recovered.text
    assert not executions


def test_stale_cancel_and_status_refresh_retry_without_losing_authorization(client, runtime, monkeypatch):
    service, _, analysis, _ = analysis_binding(client, runtime)
    validation_id = prepare_validation(client, analysis)["validation"]["validation_id"]
    response = authorize_validation(client, validation_id)
    assert response.status_code == 200, response.text
    store = service.active_validation.store
    authorized = store.get(validation_id)
    stale = authorized.model_copy(update={
        "authorization": None,
        "status": ActiveValidationStatus.PENDING_AUTHORIZATION,
    })
    original_get = store.get

    def stale_once(validation_id):
        if stale_once.calls == 0:
            stale_once.calls += 1
            return stale
        return original_get(validation_id)

    stale_once.calls = 0
    with monkeypatch.context() as patch:
        patch.setattr(store, "get", stale_once)
        status = service.active_validation.get_status(validation_id)
        assert status.validation.authorization.authorization_id == authorized.authorization.authorization_id

    stale_once.calls = 0
    with monkeypatch.context() as patch:
        patch.setattr(store, "get", stale_once)
        cancelled = service.active_validation.cancel(validation_id)
        assert cancelled.validation.status == ActiveValidationStatus.CANCELLED
    current = store.get(validation_id)
    assert current.authorization.authorization_id == authorized.authorization.authorization_id
    assert current.cancellation_requested is True

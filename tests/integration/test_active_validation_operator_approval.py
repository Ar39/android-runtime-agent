from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import io
import json
import os
import pty
import re
import secrets
import secrets
from pathlib import Path
import select
import threading
import time

import pytest

from android_runtime.active.approval import approval_token_digest
from android_runtime.active.models import ActiveAuthorizationRequest, ActiveCapability
from android_runtime.active.operator import TrustedOperatorConsole
from android_runtime.errors import RuntimeEngineError
from tests.integration.test_active_validation_api import (  # noqa: F401 - imported pytest fixtures
    _TTYBuffer,
    analysis_binding,
    authorize_validation,
    client,
    issue_operator_token,
    prepare_validation,
    runtime,
    submit_validation,
    wait_validation,
)


def _body(expiry, token):
    return {
        "level": "ACTIVE_VALIDATION",
        "allowed_capabilities": ["RUNTIME_PROBE"],
        "expires_at": expiry.isoformat(),
        "approval_token": token,
    }


def _issued(client, analysis, *, expiry=None):
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    expiry = expiry or (datetime.now(timezone.utc) + timedelta(seconds=60))
    response, token = issue_operator_token(client, validation_id, expiry)
    assert response.status_code == 200, response.text
    assert token is not None
    return validation_id, expiry, token


def test_self_declared_and_forged_approval_is_rejected(client, runtime):
    _, _, analysis, executions = analysis_binding(client, runtime)
    expiry = datetime.now(timezone.utc) + timedelta(seconds=30)
    for payload in (
        {
            "level": "ACTIVE_VALIDATION",
            "allowed_capabilities": ["RUNTIME_PROBE"],
            "expires_at": expiry.isoformat(),
            "approval_reference": "self-declared",
            "confirmation": "EXPLICIT_HUMAN_APPROVAL",
        },
        {**_body(expiry, "A" * 43), "operator_approved": True},
        _body(expiry, "A" * 43),
    ):
        prepared = prepare_validation(client, analysis)
        validation_id = prepared["validation"]["validation_id"]
        response = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=payload)
        assert response.status_code in {403, 422}
        if "operator_approved" not in payload and "confirmation" not in payload:
            assert response.json()["error_code"] == "ACTIVE_APPROVAL_TOKEN_INVALID"
        record = client.app.state.service.active_validation.store.get(validation_id)
        assert record.authorization is None
    assert not executions


def test_engine_rejects_missing_token_even_when_schema_is_bypassed(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    request = ActiveAuthorizationRequest.model_construct(
        level="ACTIVE_VALIDATION",
        allowed_capabilities=[ActiveCapability.RUNTIME_PROBE],
        expires_at=datetime.now(timezone.utc) + timedelta(seconds=30),
        confirmation="EXPLICIT_HUMAN_APPROVAL",
        approval_reference="self-declared",
    )
    with pytest.raises(RuntimeEngineError) as caught:
        service.active_validation.authorize(validation_id, request)
    assert caught.value.error_code == "ACTIVE_APPROVAL_TOKEN_INVALID"
    assert service.active_validation.store.get(validation_id).authorization is None
    assert not executions


def test_legacy_fields_cannot_override_server_recorded_provenance(client, runtime):
    service, _, analysis, _ = analysis_binding(client, runtime)
    validation_id, expiry, token = _issued(client, analysis)
    payload = {
        **_body(expiry, token),
        "approval_reference": "caller-controlled-reference",
        "confirmation": "EXPLICIT_HUMAN_APPROVAL",
    }
    response = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=payload)
    assert response.status_code == 200, response.text
    record = service.active_validation.store.get(validation_id)
    assert record.authorization.approval_reference.startswith("APR_")
    assert record.authorization.approval_reference != "caller-controlled-reference"
    assert record.authorization.approval_provenance.value == "TRUSTED_OPERATOR_CONSOLE"


def test_token_cannot_cross_validation_and_wrong_context_does_not_burn_it(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime)
    validation_a, expiry, token = _issued(client, analysis)
    validation_b = prepare_validation(client, analysis)["validation"]["validation_id"]
    wrong = client.post(f"/api/v1/active-validations/{validation_b}/authorize", json=_body(expiry, token))
    assert wrong.status_code == 403
    assert wrong.json()["error_code"] == "ACTIVE_APPROVAL_CONTEXT_MISMATCH"
    assert service.active_validation.store.get(validation_b).authorization is None
    correct = client.post(f"/api/v1/active-validations/{validation_a}/authorize", json=_body(expiry, token))
    assert correct.status_code == 200, correct.text
    assert not executions


def test_token_rechecks_mutable_validation_context(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime)
    mutations = []
    for field, value in (
        ("device_id", "other-device"),
        ("target_package", "com.other.app"),
        ("session_id", "SES_" + "f" * 32),
        ("candidate_id", "CAND_" + "f" * 24),
        ("validation_plan_id", "IVP_" + "f" * 24),
    ):
        mutations.append((field, lambda record, field=field, value=value: record.model_copy(update={field: value})))
    mutations.extend([
        ("target", lambda record: record.model_copy(update={"target": record.target.model_copy(update={"pid": record.target.pid + 1})})),
        ("script_hash", lambda record: record.model_copy(update={"script_artifact": record.script_artifact.model_copy(update={"script_hash": "0" * 64})})),
        ("expires_at", None),
    ])
    for field, mutate in mutations:
        validation_id, expiry, token = _issued(client, analysis)
        requested_expiry = expiry
        if field == "expires_at":
            requested_expiry = expiry + timedelta(seconds=1)
        else:
            record = service.active_validation.store.get(validation_id)
            service.active_validation.store.save(mutate(record))
        response = client.post(
            f"/api/v1/active-validations/{validation_id}/authorize",
            json=_body(requested_expiry, token),
        )
        assert response.status_code == 403, (field, response.text)
        assert service.active_validation.store.get(validation_id).authorization is None

    validation_id, expiry, token = _issued(client, analysis)
    record = service.active_validation.store.get(validation_id)
    service.active_validation.store.save(record.model_copy(update={"allowed_capabilities": []}))
    response = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=_body(expiry, token))
    assert response.status_code == 403
    assert response.json()["error_code"] == "ACTIVE_CAPABILITY_NOT_AUTHORIZED"
    assert not executions


def test_replay_and_concurrent_consumption_have_exactly_one_winner(client, runtime):
    service, _, analysis, _ = analysis_binding(client, runtime)
    validation_id, expiry, token = _issued(client, analysis)
    digest = approval_token_digest(token)

    def consume():
        return service.active_validation.store.consume_approval_and_authorize(
            validation_id,
            digest,
            level="ACTIVE_VALIDATION",
            allowed_capabilities=[ActiveCapability.RUNTIME_PROBE],
            expires_at=expiry,
            now=datetime.now(timezone.utc),
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(consume) for _ in range(8)]
    successes = []
    failures = []
    for future in futures:
        try:
            successes.append(future.result())
        except RuntimeEngineError as exc:
            failures.append(exc)
    assert len(successes) == 1
    assert len(failures) == 7
    assert {exc.error_code for exc in failures} == {"ACTIVE_APPROVAL_TOKEN_REPLAYED"}
    assert service.active_validation.store.get(validation_id).authorization is not None


def test_authorization_immutability_and_missing_grant_fail_closed(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime)
    validation_id, record = _authorized_record(service, client, analysis)
    replacement = record.authorization.model_copy(update={"authorization_id": "AUT_" + "f" * 32})
    with pytest.raises(RuntimeEngineError) as caught:
        service.active_validation.store.save(record.model_copy(update={"authorization": replacement}))
    assert caught.value.error_code == "ACTIVE_AUTHORIZATION_IMMUTABLE"
    with pytest.raises(RuntimeEngineError) as caught:
        service.active_validation.store.save(record.model_copy(update={"authorization": None}))
    assert caught.value.error_code == "ACTIVE_AUTHORIZATION_IMMUTABLE"

    store = service.active_validation.store
    with store._lock:
        store._records[validation_id] = record.model_copy(update={"authorization": replacement})
    with pytest.raises(RuntimeEngineError) as caught:
        store.verify_consumed_grant(store.get(validation_id), datetime.now(timezone.utc))
    assert caught.value.error_code == "ACTIVE_APPROVAL_GRANT_UNAVAILABLE"
    replacement_record = store.get(validation_id)
    assert replacement_record.authorization.approval_provenance.value == "TRUSTED_OPERATOR_CONSOLE"
    assert not executions


def _authorized_record(service, client, analysis):
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    response = authorize_validation(client, validation_id)
    assert response.status_code == 200, response.text
    return validation_id, service.active_validation.store.get(validation_id)


def test_approval_requests_are_idempotent_and_conflicts_are_rejected(client, runtime):
    service, _, analysis, _ = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    now = datetime.now(timezone.utc)
    expiry = now + timedelta(seconds=60)
    console = TrustedOperatorConsole(service.active_validation.store, _TTYBuffer(), _TTYBuffer())
    console.attach()
    try:
        def create():
            return service.active_validation.store.create_approval_request(validation_id, expiry, now)

        with ThreadPoolExecutor(max_workers=6) as pool:
            views = list(pool.map(lambda _: create(), range(6)))
        assert len({view.approval_request_id for view in views}) == 1
        with pytest.raises(RuntimeEngineError) as caught:
            service.active_validation.store.create_approval_request(validation_id, expiry + timedelta(seconds=1), now)
        assert caught.value.error_code == "ACTIVE_APPROVAL_REQUEST_CONFLICT"
    finally:
        console.close()


def test_issued_request_cannot_generate_a_second_token(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime)
    validation_id, expiry, _token = _issued(client, analysis)
    reader = _TTYBuffer()
    writer = _TTYBuffer()
    console = TrustedOperatorConsole(service.active_validation.store, reader, writer)
    console.attach()
    try:
        repeated = client.post(
            f"/api/v1/active-validations/{validation_id}/approval-request",
            json={"expires_at": expiry.isoformat()},
        )
        assert repeated.status_code == 200
        assert repeated.json()["status"] == "ISSUED"
        assert "APPROVAL_TOKEN=" not in repeated.text
        with pytest.raises(RuntimeEngineError) as caught:
            console.approve(repeated.json()["approval_request_id"])
        assert caught.value.error_code == "ACTIVE_APPROVAL_REQUEST_CONFLICT"
    finally:
        console.close()
    assert len(service.active_validation.store._tokens_by_digest) == 1
    assert not executions


def test_headless_and_wrong_confirmation_never_generate_a_token(client, runtime, monkeypatch):
    service, _, analysis, executions = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    expiry = datetime.now(timezone.utc) + timedelta(seconds=60)
    denied = client.post(
        f"/api/v1/active-validations/{validation_id}/approval-request",
        json={"expires_at": expiry.isoformat()},
    )
    assert denied.status_code == 503
    assert denied.json()["error_code"] == "ACTIVE_OPERATOR_APPROVAL_UNAVAILABLE"

    generated = []
    original = secrets.token_urlsafe
    def spy(size):
        generated.append(size)
        return original(size)
    monkeypatch.setattr("android_runtime.active.operator.secrets.token_urlsafe", spy)
    with pytest.raises(RuntimeEngineError):
        TrustedOperatorConsole(service.active_validation.store, io.StringIO(), io.StringIO())

    reader = _TTYBuffer()
    writer = _TTYBuffer()
    console = TrustedOperatorConsole(service.active_validation.store, reader, writer)
    console.attach()
    try:
        response = client.post(
            f"/api/v1/active-validations/{validation_id}/approval-request",
            json={"expires_at": expiry.isoformat()},
        )
        request_id = response.json()["approval_request_id"]
        reader.write("NO\n")
        reader.seek(0)
        with pytest.raises(RuntimeEngineError) as caught:
            console.approve(request_id)
        assert caught.value.error_code == "ACTIVE_OPERATOR_CONFIRMATION_REQUIRED"
    finally:
        console.close()
    assert generated == []
    assert not executions


def test_token_write_failure_revokes_undelivered_credential(client, runtime, monkeypatch):
    service, _, analysis, executions = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    expiry = datetime.now(timezone.utc) + timedelta(seconds=60)
    generated = []
    original = secrets.token_urlsafe
    def spy(size):
        token = original(size)
        generated.append(token)
        return token
    monkeypatch.setattr("android_runtime.active.operator.secrets.token_urlsafe", spy)

    class FailingWriter(_TTYBuffer):
        def write(self, value):
            if value.startswith("APPROVAL_TOKEN="):
                raise OSError("simulated TTY write failure")
            return super().write(value)

    reader = _TTYBuffer()
    console = TrustedOperatorConsole(service.active_validation.store, reader, FailingWriter())
    console.attach()
    try:
        response = client.post(
            f"/api/v1/active-validations/{validation_id}/approval-request",
            json={"expires_at": expiry.isoformat()},
        )
        request_id = response.json()["approval_request_id"]
        reader.write(f"APPROVE {request_id}\n")
        reader.seek(0)
        with pytest.raises(OSError):
            console.approve(request_id)
    finally:
        console.close()
    assert len(generated) == 1
    denied = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=_body(expiry, generated[0]))
    assert denied.status_code == 403
    assert denied.json()["error_code"] == "ACTIVE_APPROVAL_TOKEN_INVALID"
    assert service.active_validation.store.get(validation_id).authorization is None
    assert not executions


def _read_until(master_fd, pattern, buffer, timeout=5):
    deadline = time.monotonic() + timeout
    while pattern not in buffer and time.monotonic() < deadline:
        ready, _, _ = select.select([master_fd], [], [], 0.1)
        if not ready:
            continue
        try:
            buffer.extend(os.read(master_fd, 8192))
        except OSError:
            break
    return buffer


def test_real_pty_operator_chain_executes_and_keeps_token_out_of_state(client, runtime, monkeypatch, caplog):
    service, _, analysis, executions = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    expiry = datetime.now(timezone.utc) + timedelta(seconds=60)
    master_fd, slave_fd = pty.openpty()
    reader = os.fdopen(os.dup(slave_fd), "r", encoding="utf-8", buffering=1)
    writer = os.fdopen(os.dup(slave_fd), "w", encoding="utf-8", buffering=1)
    console = TrustedOperatorConsole(service.active_validation.store, reader, writer)
    generated_sizes = []
    original = secrets.token_urlsafe
    def spy(size):
        generated_sizes.append(size)
        return original(size)
    monkeypatch.setattr("android_runtime.active.operator.secrets.token_urlsafe", spy)
    errors = []
    buffer = bytearray()
    try:
        console.attach()
        response = client.post(
            f"/api/v1/active-validations/{validation_id}/approval-request",
            json={"expires_at": expiry.isoformat()},
        )
        assert response.status_code == 200, response.text
        request_id = response.json()["approval_request_id"]
        thread = threading.Thread(target=lambda: _capture(errors, console.approve, request_id))
        thread.start()
        _read_until(master_fd, f"Type APPROVE {request_id}".encode(), buffer)
        os.write(master_fd, f"APPROVE {request_id}\n".encode())
        thread.join(timeout=5)
        assert not thread.is_alive()
        assert not errors
        _read_until(master_fd, b"APPROVAL_TOKEN=", buffer)
        match = re.search(rb"APPROVAL_TOKEN=([A-Za-z0-9_-]{43})", buffer)
        assert match is not None
        token = match.group(1).decode()
    finally:
        console.close()
        os.close(master_fd)
        os.close(slave_fd)

    assert generated_sizes == [32]
    authorized = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=_body(expiry, token))
    assert authorized.status_code == 200, authorized.text
    record = service.active_validation.store.get(validation_id)
    grant = service.active_validation.store.verify_consumed_grant(record, datetime.now(timezone.utc))
    assert grant.authorization_id == record.authorization.authorization_id
    assert grant.context.context_hash == record.authorization.approval_context_hash
    submitted = submit_validation(client, validation_id)
    assert submitted.status_code == 202, submitted.text
    completed = wait_validation(client, validation_id)
    assert completed["validation"]["status"] == "COMPLETED"
    assert completed["execution"]["security_outcome"] == "NOT_EVALUATED"
    assert completed["execution"]["business_outcome_verified"] is False
    assert len(executions) == 1

    token_hits = []
    for path in Path(service.config.tasks.state_dir).rglob("*.json"):
        if token in path.read_text(encoding="utf-8"):
            token_hits.append(str(path))
    assert not token_hits
    assert token not in caplog.text
    assert token not in json.dumps(completed)
    assert token not in repr(vars(service.active_validation.store))


def _capture(errors, function, *args):
    try:
        function(*args)
    except Exception as exc:  # test thread forwards failures to the main assertion
        errors.append(exc)

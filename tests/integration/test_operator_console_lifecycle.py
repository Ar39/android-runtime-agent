from __future__ import annotations

from datetime import datetime, timedelta, timezone
import io
import os
import pty
import secrets
import threading
import time
import tty
from unittest.mock import Mock, call

import pytest

from android_runtime.active.approval import TokenStatus, approval_token_digest
from android_runtime.active.models import ApprovalRequestStatus
from android_runtime.active.operator import TrustedOperatorConsole
from android_runtime.errors import RuntimeEngineError
from tests.integration.test_active_validation_api import (  # noqa: F401 - imported fixtures
    _TTYBuffer,
    analysis_binding,
    client,
    issue_operator_token,
    prepare_validation,
    runtime,
)


def _body(expiry, token):
    return {
        "level": "ACTIVE_VALIDATION",
        "allowed_capabilities": ["RUNTIME_PROBE"],
        "expires_at": expiry.isoformat(),
        "approval_token": token,
    }


def _request(client, analysis, console):
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    expiry = datetime.now(timezone.utc) + timedelta(seconds=60)
    response = client.post(
        f"/api/v1/active-validations/{validation_id}/approval-request",
        json={"expires_at": expiry.isoformat()},
    )
    assert response.status_code == 200, response.text
    return validation_id, expiry, response.json()["approval_request_id"]


def _wait_for(predicate, timeout=3):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return False


def _read_available(master_fd):
    os.set_blocking(master_fd, False)
    output = bytearray()
    while True:
        try:
            value = os.read(master_fd, 65536)
            if not value:
                break
            output.extend(value)
        except BlockingIOError:
            break
        except OSError:
            break
    return bytes(output)


def _wait_with_reader(master_fd, output, predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        output.extend(_read_available(master_fd))
        if predicate():
            return True
        time.sleep(0.01)
    return False


def _pty_console(store):
    master_fd, slave_fd = pty.openpty()
    tty.setraw(slave_fd)
    reader = os.fdopen(os.dup(slave_fd), "rb", buffering=0)
    writer = os.fdopen(os.dup(slave_fd), "wb", buffering=0)
    return master_fd, slave_fd, TrustedOperatorConsole(store, reader, writer)


def test_console_loop_handles_coalesced_commands_and_revoke(client, runtime):
    service, _, analysis, _ = analysis_binding(client, runtime)
    master_fd, slave_fd, console = _pty_console(service.active_validation.store)
    output = bytearray()
    try:
        console.start()
        validation_id, _expiry, request_id = _request(client, analysis, console)
        os.write(master_fd, f"list\nrevoke {request_id}\nquit\n".encode())
        assert _wait_with_reader(
            master_fd,
            output,
            lambda: service.active_validation.store._approval_requests[request_id].status == ApprovalRequestStatus.REVOKED,
        )
        console._thread.join(timeout=2)
        assert _wait_with_reader(master_fd, output, lambda: not console._thread.is_alive(), timeout=10)
        assert not console._thread.is_alive()
        output.extend(_read_available(master_fd))
        text = output.decode(errors="replace")
        assert request_id in text
        assert "REVOKED" in text
        assert not service.active_validation.store.operator_console_available
        assert service.active_validation.store.get(validation_id).authorization is None
    finally:
        console.close()
        os.close(master_fd)
        os.close(slave_fd)


def test_console_loop_discards_overlong_line_before_next_command(client, runtime):
    service, _, analysis, _ = analysis_binding(client, runtime)
    master_fd, slave_fd, console = _pty_console(service.active_validation.store)
    output = bytearray()
    try:
        console.start()
        _validation_id, _expiry, request_id = _request(client, analysis, console)
        os.write(master_fd, b"x" * 5000 + f"\nlist\nquit\n".encode())
        assert _wait_with_reader(master_fd, output, lambda: not console._thread.is_alive(), timeout=10)
        output.extend(_read_available(master_fd))
        text = output.decode(errors="replace")
        assert "ACTIVE_OPERATOR_INPUT_TOO_LONG" in text
        assert request_id in text
        assert not service.active_validation.store.operator_console_available
    finally:
        console.close()
        os.close(master_fd)
        os.close(slave_fd)


def test_operator_can_revoke_delivered_token_and_approve_replacement(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime)
    validation_id = prepare_validation(client, analysis)["validation"]["validation_id"]
    expiry = datetime.now(timezone.utc) + timedelta(seconds=60)
    _request, old_token = issue_operator_token(client, validation_id, expiry)
    store = service.active_validation.store
    request_id = store._live_approval_by_validation[validation_id]
    console = TrustedOperatorConsole(store, _TTYBuffer(), _TTYBuffer())
    console.attach()
    try:
        console.revoke(request_id)
    finally:
        console.close()
    denied = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=_body(expiry, old_token))
    assert denied.status_code == 403
    assert denied.json()["error_code"] == "ACTIVE_APPROVAL_TOKEN_INVALID"

    new_expiry = datetime.now(timezone.utc) + timedelta(seconds=90)
    _request, new_token = issue_operator_token(client, validation_id, new_expiry)
    approved = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=_body(new_expiry, new_token))
    assert approved.status_code == 200, approved.text
    assert not executions

    record = store.get(validation_id)
    consumed_request_id = record.authorization.approval_reference
    console = TrustedOperatorConsole(store, _TTYBuffer(), _TTYBuffer())
    console.attach()
    try:
        with pytest.raises(RuntimeEngineError) as caught:
            console.revoke(consumed_request_id)
        assert caught.value.error_code == "ACTIVE_APPROVAL_TOKEN_REPLAYED"
    finally:
        console.close()
    assert store.verify_consumed_grant(record, datetime.now(timezone.utc)).authorization_id == record.authorization.authorization_id


class _TokenFdWriter(_TTYBuffer):
    def __init__(self, descriptor):
        super().__init__()
        self.descriptor = descriptor
        self.calls = 0

    def fileno(self):
        self.calls += 1
        if self.calls <= 2:
            raise io.UnsupportedOperation("fallback to the test text stream")
        return self.descriptor


def _full_pipe():
    reader, writer = os.pipe()
    os.set_blocking(writer, False)
    try:
        while True:
            os.write(writer, b"x" * 4096)
    except BlockingIOError:
        pass
    return reader, writer


def _capture_token(monkeypatch):
    generated = []
    original = secrets.token_urlsafe

    def spy(size):
        token = original(size)
        generated.append(token)
        return token

    monkeypatch.setattr("android_runtime.active.operator.secrets.token_urlsafe", spy)
    return generated


def test_token_write_timeout_revokes_credential(client, runtime, monkeypatch):
    service, _, analysis, _ = analysis_binding(client, runtime)
    pipe_reader, pipe_writer = _full_pipe()
    writer = _TokenFdWriter(pipe_writer)
    reader = _TTYBuffer()
    console = TrustedOperatorConsole(service.active_validation.store, reader, writer, write_timeout=0.1)
    generated = _capture_token(monkeypatch)
    console.attach()
    try:
        validation_id, expiry, request_id = _request(client, analysis, console)
        reader.write(f"APPROVE {request_id}\n")
        reader.seek(0)
        with pytest.raises(TimeoutError):
            console.approve(request_id)
        assert len(generated) == 1
        token_entry = service.active_validation.store._tokens_by_digest[approval_token_digest(generated[0])]
        assert token_entry.status == TokenStatus.REVOKED
        assert service.active_validation.store._approval_requests[request_id].status == ApprovalRequestStatus.REVOKED
        denied = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json=_body(expiry, generated[0]))
        assert denied.status_code == 403
    finally:
        console.close()
        os.close(pipe_reader)
        os.close(pipe_writer)


def test_close_interrupts_blocked_token_write(client, runtime, monkeypatch):
    service, _, analysis, _ = analysis_binding(client, runtime)
    pipe_reader, pipe_writer = _full_pipe()
    writer = _TokenFdWriter(pipe_writer)
    reader = _TTYBuffer()
    console = TrustedOperatorConsole(service.active_validation.store, reader, writer)
    generated = _capture_token(monkeypatch)
    console.attach()
    errors = []
    try:
        _validation_id, _expiry, request_id = _request(client, analysis, console)
        reader.write(f"APPROVE {request_id}\n")
        reader.seek(0)

        def approve():
            try:
                console.approve(request_id)
            except Exception as exc:
                errors.append(exc)

        thread = threading.Thread(target=approve)
        thread.start()
        assert _wait_for(lambda: bool(service.active_validation.store._tokens_by_digest))
        console.close()
        thread.join(timeout=2)
        assert not thread.is_alive()
        assert errors
        token_entry = service.active_validation.store._tokens_by_digest[approval_token_digest(generated[0])]
        assert token_entry.status == TokenStatus.REVOKED
        assert not service.active_validation.store.operator_console_available
    finally:
        console.close()
        os.close(pipe_reader)
        os.close(pipe_writer)


def test_console_start_failure_rolls_back_attachment(monkeypatch):
    store = Mock()
    console = TrustedOperatorConsole(store, _TTYBuffer(), _TTYBuffer())
    monkeypatch.setattr(threading.Thread, "start", Mock(side_effect=RuntimeError("can't start new thread")))
    with pytest.raises(RuntimeError):
        console.start()
    assert store.set_operator_console_available.call_args_list == [call(True), call(False)]
    assert console._thread is None
    console.close()

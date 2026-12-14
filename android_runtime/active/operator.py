"""Controlling-TTY Operator console; the only production Token generation entry."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
import json
import os
import re
import secrets
import select
import threading
import time
from typing import Any

from ..errors import RuntimeEngineError
from ..models import utc_now
from .approval import approval_token_digest
from .models import ActiveApprovalRequestView, ApprovalRequestStatus
from .store import ActiveValidationStore

_REQUEST_ID_RE = re.compile(r"^APR_[a-f0-9]{32}$")
_MAX_LINE_BYTES = 4096
_TOKEN_WRITE_TIMEOUT_SECONDS = 5.0


def _console_error(code: str, message: str, *, status: int = 503) -> RuntimeEngineError:
    return RuntimeEngineError(code, message, http_status=status)


class TrustedOperatorConsole:
    def __init__(
        self,
        store: ActiveValidationStore,
        reader: Any,
        writer: Any,
        *,
        clock: Callable[[], datetime] | None = None,
        write_timeout: float = _TOKEN_WRITE_TIMEOUT_SECONDS,
    ) -> None:
        if not reader.isatty() or not writer.isatty():
            raise _console_error(
                "ACTIVE_OPERATOR_APPROVAL_UNAVAILABLE",
                "Trusted Operator approval requires an interactive controlling TTY",
            )
        if write_timeout <= 0:
            raise ValueError("write_timeout must be positive")
        self.store = store
        self.reader = reader
        self.writer = writer
        self._clock = clock
        self._write_timeout = write_timeout
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._attached = False
        self._closed = False
        self._operation_lock = threading.RLock()

    @classmethod
    def from_controlling_tty(
        cls,
        store: ActiveValidationStore,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> "TrustedOperatorConsole":
        reader: Any = None
        writer: Any = None
        try:
            reader = open("/dev/tty", "rb", buffering=0)
            writer = open("/dev/tty", "wb", buffering=0)
            return cls(store, reader, writer, clock=clock)
        except (OSError, RuntimeEngineError) as exc:
            if reader is not None:
                reader.close()
            if writer is not None:
                writer.close()
            if isinstance(exc, RuntimeEngineError):
                raise
            raise _console_error(
                "ACTIVE_OPERATOR_APPROVAL_UNAVAILABLE",
                "Unable to open the Runtime controlling TTY; Operator approval is disabled",
            ) from exc

    def _now(self) -> datetime:
        return self._clock() if self._clock is not None else utc_now()

    def _ensure_active(self) -> None:
        if self._closed or self._stop.is_set() or not self._attached:
            raise _console_error(
                "ACTIVE_OPERATOR_APPROVAL_UNAVAILABLE",
                "The trusted Operator console is not active",
            )

    def attach(self) -> None:
        with self._operation_lock:
            if self._closed or self._stop.is_set() or not self.reader.isatty() or not self.writer.isatty():
                raise _console_error(
                    "ACTIVE_OPERATOR_APPROVAL_UNAVAILABLE",
                    "The trusted Operator TTY is unavailable",
                )
            if not self._attached:
                self.store.set_operator_console_available(True)
                self._attached = True

    def start(self) -> None:
        self.attach()
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, name="trusted-operator-console", daemon=True)
        try:
            self._thread.start()
        except Exception:
            self._thread = None
            self._detach()
            raise

    def _detach(self) -> None:
        if self._attached:
            self.store.set_operator_console_available(False)
            self._attached = False

    def close(self) -> None:
        if self._closed:
            return
        self._stop.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=max(2.0, self._write_timeout + 1.0))
        with self._operation_lock:
            if self._closed:
                return
            self._closed = True
            self._detach()
            self.reader.close()
            self.writer.close()

    def _write(self, text: str) -> None:
        with self._operation_lock:
            try:
                descriptor = self.writer.fileno()
            except (AttributeError, OSError, ValueError):
                descriptor = None
            if descriptor is None:
                self.writer.write(text)
                self.writer.flush()
                return
            self._write_fd(descriptor, text.encode("utf-8"))

    def _write_fd(self, descriptor: int, data: bytes) -> None:
        original_blocking = os.get_blocking(descriptor)
        os.set_blocking(descriptor, False)
        remaining_data = memoryview(data)
        deadline = time.monotonic() + self._write_timeout
        try:
            while remaining_data:
                if self._stop.is_set():
                    raise OSError("Operator console is closing")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Timed out writing to the Operator TTY")
                _, writable, _ = select.select([], [descriptor], [], min(0.2, remaining))
                if not writable:
                    continue
                written = os.write(descriptor, remaining_data)
                if written <= 0:
                    raise OSError("Operator TTY write made no progress")
                remaining_data = remaining_data[written:]
        finally:
            os.set_blocking(descriptor, original_blocking)

    def _read_byte(self) -> bytes:
        try:
            descriptor = self.reader.fileno()
        except (AttributeError, OSError, ValueError):
            descriptor = None
        if descriptor is None:
            value = self.reader.read(1)
            if not value:
                raise EOFError
            return value.encode("utf-8") if isinstance(value, str) else value
        while True:
            if self._stop.is_set():
                raise EOFError
            readable, _, _ = select.select([descriptor], [], [], 0.2)
            if not readable:
                continue
            value = os.read(descriptor, 1)
            if not value:
                raise EOFError
            return value

    def _readline(self) -> str:
        line = bytearray()
        while True:
            value = self._read_byte()
            if value in {b"\n", b"\r"}:
                return line.decode("utf-8").strip()
            if len(line) >= _MAX_LINE_BYTES:
                while value not in {b"\n", b"\r"}:
                    value = self._read_byte()
                raise _console_error(
                    "ACTIVE_OPERATOR_INPUT_TOO_LONG",
                    "Operator input exceeds the bounded command length",
                    status=400,
                )
            line.extend(value)

    def _write_view(self, view: ActiveApprovalRequestView) -> None:
        document = view.model_dump(mode="json")
        self._write(json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n")

    def approve(self, request_id: str) -> None:
        with self._operation_lock:
            self.attach()
            if not _REQUEST_ID_RE.fullmatch(request_id):
                raise _console_error("ACTIVE_APPROVAL_REQUEST_NOT_FOUND", "Approval request ID is invalid", status=404)
            view = self.store.get_approval_request(request_id, self._now())
            if view.status != ApprovalRequestStatus.PENDING:
                raise _console_error(
                    "ACTIVE_APPROVAL_REQUEST_CONFLICT",
                    "Only a pending approval request can be approved",
                    status=409,
                )
            self._write_view(view)
            self._write(f"Type APPROVE {request_id} to confirm: ")
            try:
                confirmation = self._readline()
            except EOFError as exc:
                raise _console_error("ACTIVE_OPERATOR_APPROVAL_UNAVAILABLE", "Operator TTY reached EOF") from exc
            if confirmation != f"APPROVE {request_id}":
                raise _console_error(
                    "ACTIVE_OPERATOR_CONFIRMATION_REQUIRED",
                    "Operator confirmation did not match the displayed approval request",
                    status=403,
                )
            self._ensure_active()
            raw_token = secrets.token_urlsafe(32)
            digest = approval_token_digest(raw_token)
            self.store.issue_approval_token(request_id, digest, self._now())
            try:
                self._write(f"APPROVAL_TOKEN={raw_token}\n")
                self.store.activate_approval_token(request_id, digest, self._now())
            except Exception:
                self.store.revoke_approval_token(request_id, digest)
                raise

    def revoke(self, request_id: str) -> None:
        with self._operation_lock:
            self.attach()
            if not _REQUEST_ID_RE.fullmatch(request_id):
                raise _console_error("ACTIVE_APPROVAL_REQUEST_NOT_FOUND", "Approval request ID is invalid", status=404)
            view = self.store.revoke_approval_request(request_id, self._now())
            self._write_view(view)

    def _handle(self, command: str) -> None:
        name, _, argument = command.partition(" ")
        if name == "list":
            views = self.store.list_approval_requests(self._now())
            documents = [view.model_dump(mode="json") for view in views]
            self._write(json.dumps(documents, sort_keys=True) + "\n")
            return
        if name == "show":
            self._write_view(self.store.get_approval_request(argument, self._now()))
            return
        if name == "approve":
            self.approve(argument)
            return
        if name == "revoke":
            self.revoke(argument)
            return
        if name == "quit":
            self._stop.set()
            return
        raise _console_error(
            "ACTIVE_OPERATOR_COMMAND_INVALID",
            "Use list, show, approve, revoke, or quit with an APR_... identifier",
            status=400,
        )

    def _run(self) -> None:
        try:
            self._write("Trusted Operator console: list | show | approve | revoke | quit\n")
            while not self._stop.is_set():
                try:
                    command = self._readline()
                except EOFError:
                    break
                except RuntimeEngineError as exc:
                    self._write(f"ERROR {exc.error_code}: {exc.detail.error_message}\n")
                    continue
                if not command:
                    continue
                try:
                    self._handle(command)
                except RuntimeEngineError as exc:
                    self._write(f"ERROR {exc.error_code}: {exc.detail.error_message}\n")
                except (OSError, ValueError):
                    self._write("ERROR ACTIVE_OPERATOR_APPROVAL_UNAVAILABLE: Operator TTY operation failed\n")
                    break
        except (OSError, ValueError):
            pass
        finally:
            self._detach()

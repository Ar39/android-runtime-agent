"""Controlling-TTY Operator console; the only production Token generation entry."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
import json
import re
import secrets
import select
import threading
from typing import TextIO

from ..errors import RuntimeEngineError
from ..models import utc_now
from .approval import approval_token_digest
from .models import ActiveApprovalRequestView, ApprovalRequestStatus
from .store import ActiveValidationStore

_REQUEST_ID_RE = re.compile(r"^APR_[a-f0-9]{32}$")


def _console_error(code: str, message: str, *, status: int = 503) -> RuntimeEngineError:
    return RuntimeEngineError(code, message, http_status=status)


class TrustedOperatorConsole:
    def __init__(
        self,
        store: ActiveValidationStore,
        reader: TextIO,
        writer: TextIO,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not reader.isatty() or not writer.isatty():
            raise _console_error(
                "ACTIVE_OPERATOR_APPROVAL_UNAVAILABLE",
                "Trusted Operator approval requires an interactive controlling TTY",
            )
        self.store = store
        self.reader = reader
        self.writer = writer
        self._clock = clock
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._attached = False
        self._closed = False

    @classmethod
    def from_controlling_tty(
        cls,
        store: ActiveValidationStore,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> "TrustedOperatorConsole":
        reader: TextIO | None = None
        writer: TextIO | None = None
        try:
            reader = open("/dev/tty", "r", encoding="utf-8", buffering=1)
            writer = open("/dev/tty", "w", encoding="utf-8", buffering=1)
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

    def attach(self) -> None:
        if self._closed or not self.reader.isatty() or not self.writer.isatty():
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
        self._thread.start()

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
            thread.join(timeout=2.0)
        self._detach()
        self.reader.close()
        self.writer.close()
        self._closed = True

    def _write(self, text: str) -> None:
        self.writer.write(text)
        self.writer.flush()

    def _readline(self) -> str:
        line = self.reader.readline(4096)
        if not line:
            raise _console_error("ACTIVE_OPERATOR_APPROVAL_UNAVAILABLE", "Operator TTY reached EOF")
        if len(line) >= 4095:
            raise _console_error("ACTIVE_OPERATOR_CONFIRMATION_REQUIRED", "Operator input is too long", status=400)
        return line.strip()

    def _write_view(self, view: ActiveApprovalRequestView) -> None:
        document = view.model_dump(mode="json")
        self._write(json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n")

    def approve(self, request_id: str) -> None:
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
        confirmation = self._readline()
        if confirmation != f"APPROVE {request_id}":
            raise _console_error(
                "ACTIVE_OPERATOR_CONFIRMATION_REQUIRED",
                "Operator confirmation did not match the displayed approval request",
                status=403,
            )
        raw_token = secrets.token_urlsafe(32)
        digest = approval_token_digest(raw_token)
        self.store.issue_approval_token(request_id, digest, self._now())
        try:
            self._write(f"APPROVAL_TOKEN={raw_token}\n")
            self.store.activate_approval_token(request_id, digest, self._now())
        except Exception:
            self.store.revoke_approval_token(request_id, digest)
            raise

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
        if name == "quit":
            self._stop.set()
            return
        raise _console_error(
            "ACTIVE_OPERATOR_COMMAND_INVALID",
            "Use list, show APR_..., approve APR_..., or quit",
            status=400,
        )

    def _run(self) -> None:
        try:
            self._write("Trusted Operator console: list | show APR_... | approve APR_... | quit\n")
            while not self._stop.is_set():
                ready, _, _ = select.select([self.reader], [], [], 0.2)
                if not ready:
                    continue
                line = self.reader.readline(4096)
                if not line:
                    break
                command = line.strip()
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

"""Atomic JSON Validation store plus process-local Operator approval state."""

from __future__ import annotations

from collections.abc import Callable
import hmac
import json
import os
from pathlib import Path
import tempfile
import threading
import uuid

from ..errors import RuntimeEngineError, not_found
from .approval import (
    ApprovalRequestEntry,
    ApprovalTokenEntry,
    ConsumedApprovalGrant,
    TokenStatus,
    approval_request_view,
    build_approval_context,
    normalize_utc,
    require_record,
    require_token_digest,
    validate_authorization_window,
    validate_original_lifetime,
)
from .models import (
    ActiveApprovalRequestView,
    ActiveAuthorization,
    ActiveValidation,
    ActiveValidationStatus,
    ApprovalProvenance,
    ApprovalRequestStatus,
    AuthorizationLevel,
)


def _error(code: str, message: str, *, status: int = 403) -> RuntimeEngineError:
    return RuntimeEngineError(code, message, http_status=status)


class ActiveValidationStore:
    def __init__(self, state_dir: str | Path) -> None:
        self.state_dir = Path(state_dir)
        self._records: dict[str, ActiveValidation] = {}
        self._approval_requests: dict[str, ApprovalRequestEntry] = {}
        self._live_approval_by_validation: dict[str, str] = {}
        self._tokens_by_digest: dict[str, ApprovalTokenEntry] = {}
        self._grants_by_authorization_id: dict[str, ConsumedApprovalGrant] = {}
        self._operator_console_available = False
        self._approval_context_guard: Callable[[ActiveValidation], None] | None = None
        self._lock = threading.RLock()
        self._restore()

    def _restore(self) -> None:
        if not self.state_dir.exists():
            return
        for path in sorted(self.state_dir.glob("VAL_*.json")):
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
                if document.get("schema_version") != "1.0":
                    raise ValueError("unsupported Active Validation state document")
                record = ActiveValidation.model_validate(document["validation"])
            except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
                raise RuntimeEngineError(
                    "ACTIVE_VALIDATION_STATE_INVALID",
                    "A persisted Active Validation record could not be restored",
                    context={"path": str(path), "reason": str(exc)[:300]},
                    http_status=500,
                ) from exc
            if path.stem != record.validation_id or record.validation_id in self._records:
                raise RuntimeEngineError(
                    "ACTIVE_VALIDATION_STATE_INVALID",
                    "Active Validation identity is inconsistent or duplicated",
                    context={"path": str(path)},
                    http_status=500,
                )
            self._records[record.validation_id] = record

    def _save_locked(self, record: ActiveValidation) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        path = self.state_dir / f"{record.validation_id}.json"
        descriptor: int | None = None
        temporary: str | None = None
        try:
            descriptor, temporary = tempfile.mkstemp(prefix=f".{record.validation_id}.", dir=self.state_dir)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                descriptor = None
                json.dump(
                    {"schema_version": "1.0", "validation": record.model_dump(mode="json")},
                    handle,
                    indent=2,
                    sort_keys=True,
                )
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, path)
            temporary = None
        except (OSError, TypeError, ValueError) as exc:
            raise RuntimeEngineError(
                "ACTIVE_VALIDATION_PERSISTENCE_FAILED",
                "Unable to persist Active Validation state",
                context={"validation_id": record.validation_id, "reason": str(exc)},
                http_status=500,
            ) from exc
        finally:
            if descriptor is not None:
                os.close(descriptor)
            if temporary is not None and os.path.exists(temporary):
                try:
                    os.unlink(temporary)
                except OSError:
                    pass

    def set_operator_console_available(self, available: bool) -> None:
        with self._lock:
            if available and self._operator_console_available:
                raise _error(
                    "ACTIVE_OPERATOR_CONSOLE_ALREADY_ATTACHED",
                    "Only one trusted Operator console may attach to this Runtime",
                    status=409,
                )
            self._operator_console_available = available
            if not available:
                for token in self._tokens_by_digest.values():
                    if token.status != TokenStatus.PENDING_DELIVERY:
                        continue
                    token.status = TokenStatus.REVOKED
                    entry = self._approval_requests.get(token.approval_request_id)
                    if entry is not None:
                        entry.status = ApprovalRequestStatus.REVOKED
                        if self._live_approval_by_validation.get(entry.context.validation_id) == token.approval_request_id:
                            self._live_approval_by_validation.pop(entry.context.validation_id, None)

    @property
    def operator_console_available(self) -> bool:
        with self._lock:
            return self._operator_console_available

    def set_approval_context_guard(self, guard: Callable[[ActiveValidation], None]) -> None:
        with self._lock:
            if self._approval_context_guard is not None and self._approval_context_guard != guard:
                raise _error(
                    "ACTIVE_APPROVAL_CONTEXT_GUARD_CONFLICT",
                    "A different approval context guard is already installed",
                    status=409,
                )
            self._approval_context_guard = guard

    def _require_operator_console_locked(self) -> None:
        if not self._operator_console_available:
            raise _error(
                "ACTIVE_OPERATOR_APPROVAL_UNAVAILABLE",
                "Trusted Operator approval requires an attached controlling TTY console",
                status=503,
            )

    def _validate_with_guard_locked(self, record: ActiveValidation) -> None:
        guard = self._approval_context_guard
        if guard is None:
            raise _error(
                "ACTIVE_APPROVAL_CONTEXT_UNAVAILABLE",
                "The Runtime approval context guard is unavailable",
                status=503,
            )
        guard(record.model_copy(deep=True))

    def add(self, record: ActiveValidation) -> ActiveValidation:
        with self._lock:
            if record.authorization is not None:
                raise _error(
                    "ACTIVE_AUTHORIZATION_IMMUTABLE",
                    "Authorization can only be created by consuming a trusted Operator Token",
                    status=409,
                )
            if record.validation_id in self._records:
                raise RuntimeEngineError(
                    "ACTIVE_VALIDATION_ALREADY_EXISTS",
                    "The Active Validation ID already exists",
                    context={"validation_id": record.validation_id},
                    http_status=409,
                )
            committed = record.model_copy(deep=True)
            self._save_locked(record)
            self._records[record.validation_id] = committed
            return record.model_copy(deep=True)

    def get(self, validation_id: str) -> ActiveValidation:
        with self._lock:
            return require_record(self._records, validation_id).model_copy(deep=True)

    def save(self, record: ActiveValidation) -> ActiveValidation:
        with self._lock:
            current = require_record(self._records, record.validation_id)
            if current.authorization != record.authorization:
                raise _error(
                    "ACTIVE_AUTHORIZATION_IMMUTABLE",
                    "Existing authorization cannot be added, replaced, or erased outside Token consumption",
                    status=409,
                )
            committed = record.model_copy(deep=True)
            self._save_locked(record)
            self._records[record.validation_id] = committed
            return record.model_copy(deep=True)

    def create_approval_request(
        self,
        validation_id: str,
        expires_at,
        now,
    ) -> ActiveApprovalRequestView:
        with self._lock:
            current = normalize_utc(now, field="now")
            record = require_record(self._records, validation_id)
            if record.status != ActiveValidationStatus.PENDING_AUTHORIZATION:
                raise _error(
                    "ACTIVE_AUTHORIZATION_STATE_INVALID",
                    "Only a PENDING_AUTHORIZATION Validation can request Operator approval",
                    status=409,
                )
            self._require_operator_console_locked()
            expiry = normalize_utc(expires_at)
            validate_authorization_window(expiry, current)
            context = build_approval_context(record, expiry)
            self._validate_with_guard_locked(record)
            live_id = self._live_approval_by_validation.get(validation_id)
            if live_id:
                existing = self._approval_requests[live_id]
                live_statuses = {
                    ApprovalRequestStatus.PENDING,
                    ApprovalRequestStatus.ISSUING,
                    ApprovalRequestStatus.ISSUED,
                }
                if existing.status in live_statuses:
                    if current < existing.context.expires_at:
                        if existing.context != context:
                            raise _error(
                                "ACTIVE_APPROVAL_REQUEST_CONFLICT",
                                "A different live approval request already exists for this Validation",
                                status=409,
                            )
                        return approval_request_view(existing, current)
                    existing.status = ApprovalRequestStatus.EXPIRED
                    if existing.token_digest:
                        token = self._tokens_by_digest.get(existing.token_digest)
                        if token is not None and token.status != TokenStatus.CONSUMED:
                            token.status = TokenStatus.EXPIRED
                self._live_approval_by_validation.pop(validation_id, None)
            request_id = f"APR_{uuid.uuid4().hex}"
            entry = ApprovalRequestEntry(
                approval_request_id=request_id,
                context=context,
                requested_at=current,
            )
            self._approval_requests[request_id] = entry
            self._live_approval_by_validation[validation_id] = request_id
            return approval_request_view(entry, current)

    def get_approval_request(self, request_id: str, now) -> ActiveApprovalRequestView:
        with self._lock:
            entry = self._approval_requests.get(request_id)
            if entry is None:
                raise not_found(
                    "ACTIVE_APPROVAL_REQUEST_NOT_FOUND",
                    "The Operator approval request does not exist",
                    {"approval_request_id": request_id},
                )
            return approval_request_view(entry, normalize_utc(now, field="now"))

    def list_approval_requests(self, now) -> list[ActiveApprovalRequestView]:
        with self._lock:
            current = normalize_utc(now, field="now")
            entries = sorted(self._approval_requests.values(), key=lambda item: item.requested_at)
            return [approval_request_view(entry, current) for entry in entries]

    def _request_for_issuance_locked(self, request_id: str) -> ApprovalRequestEntry:
        entry = self._approval_requests.get(request_id)
        if entry is None:
            raise not_found(
                "ACTIVE_APPROVAL_REQUEST_NOT_FOUND",
                "The Operator approval request does not exist",
                {"approval_request_id": request_id},
            )
        if entry.status != ApprovalRequestStatus.PENDING or entry.token_digest is not None:
            raise _error(
                "ACTIVE_APPROVAL_TOKEN_ALREADY_ISSUED",
                "This approval request cannot issue another Token",
                status=409,
            )
        return entry

    def _validate_issuance_context_locked(self, entry: ApprovalRequestEntry, now) -> datetime:
        current = normalize_utc(now, field="now")
        validate_authorization_window(entry.context.expires_at, current)
        record = require_record(self._records, entry.context.validation_id)
        if record.status != ActiveValidationStatus.PENDING_AUTHORIZATION:
            raise _error(
                "ACTIVE_AUTHORIZATION_STATE_INVALID",
                "The Validation no longer permits Operator approval",
                status=409,
            )
        current_context = build_approval_context(record, entry.context.expires_at)
        if current_context != entry.context:
            raise _error(
                "ACTIVE_APPROVAL_CONTEXT_MISMATCH",
                "The Validation context changed after Operator approval was requested",
            )
        self._validate_with_guard_locked(record)
        return current

    def issue_approval_token(self, request_id: str, token_digest: str, now) -> None:
        """Register a pending-delivery digest; only the trusted console may call this."""
        digest = require_token_digest(token_digest)
        with self._lock:
            entry = self._request_for_issuance_locked(request_id)
            self._require_operator_console_locked()
            current = self._validate_issuance_context_locked(entry, now)
            if digest in self._tokens_by_digest:
                raise _error("ACTIVE_APPROVAL_TOKEN_INVALID", "Operator Token digest is not unique", status=409)
            token = ApprovalTokenEntry(
                token_digest=digest,
                approval_request_id=request_id,
                context=entry.context,
                issued_at=current,
                status=TokenStatus.PENDING_DELIVERY,
            )
            self._tokens_by_digest[digest] = token
            entry.token_digest = digest
            entry.status = ApprovalRequestStatus.ISSUING

    def activate_approval_token(self, request_id: str, token_digest: str, now) -> None:
        digest = require_token_digest(token_digest)
        with self._lock:
            token = self._tokens_by_digest.get(digest)
            entry = self._approval_requests.get(request_id)
            if (
                token is None
                or entry is None
                or token.approval_request_id != request_id
                or entry.token_digest != digest
                or token.status != TokenStatus.PENDING_DELIVERY
            ):
                raise _error("ACTIVE_APPROVAL_TOKEN_INVALID", "Operator Token cannot be activated")
            self._require_operator_console_locked()
            self._validate_issuance_context_locked(entry, now)
            token.status = TokenStatus.ISSUED
            entry.status = ApprovalRequestStatus.ISSUED

    def revoke_approval_token(self, request_id: str, token_digest: str) -> None:
        digest = require_token_digest(token_digest)
        with self._lock:
            token = self._tokens_by_digest.get(digest)
            if token is None or token.approval_request_id != request_id:
                return
            if token.status == TokenStatus.CONSUMED:
                raise _error("ACTIVE_APPROVAL_TOKEN_REPLAYED", "A consumed Token cannot be revoked", status=409)
            token.status = TokenStatus.REVOKED
            entry = self._approval_requests.get(request_id)
            if entry is not None:
                entry.status = ApprovalRequestStatus.REVOKED
                if self._live_approval_by_validation.get(entry.context.validation_id) == request_id:
                    self._live_approval_by_validation.pop(entry.context.validation_id, None)

    def revoke_approval_request(self, request_id: str, now) -> ActiveApprovalRequestView:
        """Revoke a pending or delivered-but-unconsumed request from the trusted console."""
        with self._lock:
            self._require_operator_console_locked()
            entry = self._approval_requests.get(request_id)
            if entry is None:
                raise not_found(
                    "ACTIVE_APPROVAL_REQUEST_NOT_FOUND",
                    "The Operator approval request does not exist",
                    {"approval_request_id": request_id},
                )
            token = self._tokens_by_digest.get(entry.token_digest) if entry.token_digest else None
            if entry.status == ApprovalRequestStatus.CONSUMED or (token and token.status == TokenStatus.CONSUMED):
                raise _error(
                    "ACTIVE_APPROVAL_TOKEN_REPLAYED",
                    "A consumed Operator grant cannot be revoked",
                    status=409,
                )
            entry.status = ApprovalRequestStatus.REVOKED
            if token is not None:
                token.status = TokenStatus.REVOKED
            if self._live_approval_by_validation.get(entry.context.validation_id) == request_id:
                self._live_approval_by_validation.pop(entry.context.validation_id, None)
            return approval_request_view(entry, normalize_utc(now, field="now"))

    def consume_approval_and_authorize(
        self,
        validation_id: str,
        token_digest: str,
        *,
        level: AuthorizationLevel,
        allowed_capabilities,
        expires_at,
        now,
    ) -> ActiveValidation:
        digest = require_token_digest(token_digest)
        with self._lock:
            token = self._tokens_by_digest.get(digest)
            if token is None or token.status not in {TokenStatus.ISSUED, TokenStatus.CONSUMED}:
                raise _error("ACTIVE_APPROVAL_TOKEN_INVALID", "Operator Approval Token is invalid")
            if token.status == TokenStatus.CONSUMED:
                raise _error("ACTIVE_APPROVAL_TOKEN_REPLAYED", "Operator Approval Token was already consumed", status=409)
            record = require_record(self._records, validation_id)
            if record.status != ActiveValidationStatus.PENDING_AUTHORIZATION:
                raise _error(
                    "ACTIVE_AUTHORIZATION_STATE_INVALID",
                    "Only a PENDING_AUTHORIZATION Validation can accept its single authorization record",
                    status=409,
                )
            current = normalize_utc(now, field="now")
            expiry, remaining = validate_authorization_window(expires_at, current)
            context = build_approval_context(record, expiry)
            capabilities = tuple(sorted(capability.value for capability in allowed_capabilities))
            if (
                level != AuthorizationLevel.ACTIVE_VALIDATION
                or capabilities != context.allowed_capabilities
                or context != token.context
                or not hmac.compare_digest(context.context_hash, token.context.context_hash)
                or not hmac.compare_digest(context.target_hash, token.context.target_hash)
            ):
                raise _error(
                    "ACTIVE_APPROVAL_CONTEXT_MISMATCH",
                    "Operator Approval Token is bound to a different Validation context",
                )
            request_entry = self._approval_requests[token.approval_request_id]
            if (token.context.expires_at - current).total_seconds() <= 0:
                token.status = TokenStatus.EXPIRED
                request_entry.status = ApprovalRequestStatus.EXPIRED
                if self._live_approval_by_validation.get(validation_id) == token.approval_request_id:
                    self._live_approval_by_validation.pop(validation_id, None)
                raise _error("ACTIVE_AUTHORIZATION_EXPIRED", "Authorization expiry must be in the future")
            validate_original_lifetime(token.issued_at, token.context.expires_at, current)
            self._validate_with_guard_locked(record)
            authorization_id = f"AUT_{uuid.uuid4().hex}"
            while authorization_id in self._grants_by_authorization_id:
                authorization_id = f"AUT_{uuid.uuid4().hex}"
            authorization = ActiveAuthorization(
                authorization_id=authorization_id,
                validation_id=record.validation_id,
                level=AuthorizationLevel.ACTIVE_VALIDATION,
                target_package=record.target_package,
                target_process=record.target_process,
                device_id=record.device_id,
                session_id=record.session_id,
                process_identity=record.target.process_identity,
                candidate_id=record.candidate_id,
                validation_plan_id=record.validation_plan_id,
                intent=record.intent,
                allowed_capabilities=list(context.allowed_capabilities),
                expires_at=expiry,
                approval_reference=token.approval_request_id,
                confirmation="EXPLICIT_HUMAN_APPROVAL",
                approval_provenance=ApprovalProvenance.TRUSTED_OPERATOR_CONSOLE,
                approval_context_hash=context.context_hash,
                approval_target_hash=context.target_hash,
                created_at=current,
            )
            updated = record.model_copy(deep=True)
            updated.authorization = authorization
            updated.execution_timeout = min(record.execution_policy.max_execution_time, remaining)
            updated.status = ActiveValidationStatus.AUTHORIZED
            updated.failure_reason = None
            updated.updated_at = current
            committed = updated.model_copy(deep=True)
            grant = ConsumedApprovalGrant(
                authorization_id=authorization_id,
                approval_request_id=token.approval_request_id,
                token_digest=digest,
                context=context,
                issued_at=current,
                consumed_at=current,
            )
            token.status = TokenStatus.CONSUMED
            token.consumed_at = current
            token.authorization_id = authorization_id
            request_entry.status = ApprovalRequestStatus.CONSUMED
            if self._live_approval_by_validation.get(validation_id) == token.approval_request_id:
                self._live_approval_by_validation.pop(validation_id, None)
            # A persistence failure deliberately leaves the Token burned and installs no grant.
            self._save_locked(updated)
            self._records[validation_id] = committed
            self._grants_by_authorization_id[authorization_id] = grant
            return updated.model_copy(deep=True)

    def verify_consumed_grant(self, record: ActiveValidation, now) -> ConsumedApprovalGrant:
        authorization = record.authorization
        if authorization is None:
            raise _error("ACTIVE_AUTHORIZATION_REQUIRED", "Active Validation authorization is required")
        if (
            authorization.approval_provenance != ApprovalProvenance.TRUSTED_OPERATOR_CONSOLE
            or not authorization.approval_context_hash
            or not authorization.approval_target_hash
        ):
            raise _error(
                "ACTIVE_AUTHORIZATION_PROVENANCE_INVALID",
                "Authorization lacks trusted Operator approval provenance",
            )
        with self._lock:
            grant = self._grants_by_authorization_id.get(authorization.authorization_id)
            if grant is None:
                raise _error(
                    "ACTIVE_APPROVAL_GRANT_UNAVAILABLE",
                    "The process-local consumed Operator grant is unavailable",
                )
            token = self._tokens_by_digest.get(grant.token_digest)
            if token is None:
                raise _error("ACTIVE_APPROVAL_GRANT_UNAVAILABLE", "The consumed Operator Token entry is unavailable")
            current = normalize_utc(now, field="now")
            issued, expiry = validate_original_lifetime(authorization.created_at, authorization.expires_at, current)
            if (expiry - current).total_seconds() <= 0:
                raise _error("ACTIVE_AUTHORIZATION_EXPIRED", "Active Validation authorization has expired")
            context = build_approval_context(record, authorization.expires_at)
            capabilities = tuple(sorted(capability.value for capability in authorization.allowed_capabilities))
            valid = (
                grant.approval_request_id == authorization.approval_reference
                and grant.context.validation_id == record.validation_id
                and grant.context == context
                and grant.context == token.context
                and grant.issued_at == issued
                and grant.consumed_at == issued
                and grant.context.expires_at == expiry
                and token.status == TokenStatus.CONSUMED
                and token.authorization_id == authorization.authorization_id
                and token.consumed_at == grant.consumed_at
                and token.issued_at <= grant.issued_at
                and authorization.level == AuthorizationLevel.ACTIVE_VALIDATION
                and capabilities == context.allowed_capabilities
                and hmac.compare_digest(grant.context.context_hash, authorization.approval_context_hash)
                and hmac.compare_digest(grant.context.target_hash, authorization.approval_target_hash)
            )
            if not valid:
                raise _error(
                    "ACTIVE_APPROVAL_GRANT_MISMATCH",
                    "Authorization does not match its consumed Operator grant",
                )
            validate_original_lifetime(token.issued_at, token.context.expires_at, current)
            return grant

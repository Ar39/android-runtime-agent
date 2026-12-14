"""Trusted Operator approval primitives; raw tokens never belong in this module's records."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import re
from typing import Any

from ..errors import RuntimeEngineError, not_found
from .models import (
    MAX_ACTIVE_VALIDATION_TTL_SECONDS,
    ActiveApprovalRequestView,
    ActiveValidation,
    ApprovalRequestStatus,
    AuthorizationLevel,
    IntentBinding,
)

_DIGEST_RE = re.compile(r"^[a-f0-9]{64}$")


def _error(code: str, message: str, *, status: int = 403) -> RuntimeEngineError:
    return RuntimeEngineError(code, message, http_status=status)


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _digest(domain: str, document: str) -> str:
    return hashlib.sha256(f"{domain}\0{document}".encode("utf-8")).hexdigest()


def approval_token_digest(token: str) -> str:
    """Hash a transient raw token; callers must never log or persist the input."""
    return _digest("android-runtime/operator-token/v1", token)


def require_token_digest(value: str) -> str:
    if not isinstance(value, str) or not _DIGEST_RE.fullmatch(value):
        raise _error("ACTIVE_APPROVAL_TOKEN_INVALID", "Operator Approval Token is invalid")
    return value


def normalize_utc(value: datetime, *, field: str = "expires_at") -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise _error(
            "ACTIVE_AUTHORIZATION_EXPIRY_INVALID",
            f"{field} must be a datetime with an explicit timezone",
            status=422,
        )
    return value.astimezone(timezone.utc)


def validate_authorization_window(expires_at: datetime, now: datetime) -> tuple[datetime, float]:
    expiry = normalize_utc(expires_at)
    current = normalize_utc(now, field="now")
    remaining = (expiry - current).total_seconds()
    if remaining <= 0:
        raise _error("ACTIVE_AUTHORIZATION_EXPIRED", "Authorization expiry must be in the future")
    if remaining > MAX_ACTIVE_VALIDATION_TTL_SECONDS:
        raise _error(
            "ACTIVE_AUTHORIZATION_TTL_EXCEEDED",
            f"Authorization TTL cannot exceed {MAX_ACTIVE_VALIDATION_TTL_SECONDS} seconds",
        )
    if remaining <= 0.1:
        raise _error(
            "ACTIVE_AUTHORIZATION_WINDOW_TOO_SHORT",
            "Authorization must leave more than 0.1 seconds for governed execution",
        )
    return expiry, remaining


def validate_original_lifetime(issued_at: datetime, expires_at: datetime, now: datetime) -> tuple[datetime, datetime]:
    issued = normalize_utc(issued_at, field="created_at")
    expiry = normalize_utc(expires_at)
    current = normalize_utc(now, field="now")
    if issued > current:
        raise _error("ACTIVE_AUTHORIZATION_ISSUED_AT_INVALID", "Authorization issuance time cannot be in the future")
    lifetime = (expiry - issued).total_seconds()
    if lifetime <= 0:
        raise _error("ACTIVE_AUTHORIZATION_WINDOW_INVALID", "Authorization expiry must follow its issuance time")
    if lifetime > MAX_ACTIVE_VALIDATION_TTL_SECONDS:
        raise _error(
            "ACTIVE_AUTHORIZATION_TTL_EXCEEDED",
            f"Authorization TTL cannot exceed {MAX_ACTIVE_VALIDATION_TTL_SECONDS} seconds",
        )
    return issued, expiry


@dataclass(frozen=True)
class ApprovalContext:
    validation_id: str
    analysis_task_id: str
    candidate_id: str
    validation_plan_id: str
    session_id: str
    level: str
    allowed_capabilities: tuple[str, ...]
    target_document: str
    target_hash: str
    device_id: str
    package_name: str
    process_name: str
    process_identity: str
    script_hash: str
    expires_at: datetime
    context_hash: str
    intent: IntentBinding | None = None


class TokenStatus(str, Enum):
    PENDING_DELIVERY = "PENDING_DELIVERY"
    ISSUED = "ISSUED"
    CONSUMED = "CONSUMED"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


@dataclass
class ApprovalRequestEntry:
    approval_request_id: str
    context: ApprovalContext
    requested_at: datetime
    status: ApprovalRequestStatus = ApprovalRequestStatus.PENDING
    token_digest: str | None = None


@dataclass
class ApprovalTokenEntry:
    token_digest: str
    approval_request_id: str
    context: ApprovalContext
    issued_at: datetime
    status: TokenStatus = TokenStatus.ISSUED
    consumed_at: datetime | None = None
    authorization_id: str | None = None


@dataclass(frozen=True)
class ConsumedApprovalGrant:
    authorization_id: str
    approval_request_id: str
    token_digest: str
    context: ApprovalContext
    issued_at: datetime
    consumed_at: datetime


def build_approval_context(record: ActiveValidation, expires_at: datetime) -> ApprovalContext:
    expiry = normalize_utc(expires_at)
    target_document = canonical_json(record.target.model_dump(mode="json"))
    target_hash = _digest("android-runtime/operator-target/v1", target_document)
    identity = record.target.process_identity
    if not isinstance(identity, str) or not identity:
        raise _error("ACTIVE_TARGET_IDENTITY_UNAVAILABLE", "Active Validation requires process identity")
    values = {
        "validation_id": record.validation_id,
        "analysis_task_id": record.analysis_task_id,
        "candidate_id": record.candidate_id,
        "validation_plan_id": record.validation_plan_id,
        "session_id": record.session_id,
        "level": AuthorizationLevel.ACTIVE_VALIDATION.value,
        "allowed_capabilities": sorted(capability.value for capability in record.allowed_capabilities),
        "target": json.loads(target_document),
        "target_hash": target_hash,
        "device_id": record.device_id,
        "package_name": record.target_package,
        "process_name": record.target_process,
        "process_identity": identity,
        "script_hash": record.script_artifact.script_hash,
        "expires_at": expiry.isoformat(),
    }
    if record.intent:
        values["intent"] = record.intent.model_dump(mode="json")
        values["policy"] = record.execution_policy.model_dump(mode="json")
    context_hash = _digest("android-runtime/operator-context/v1", canonical_json(values))
    return ApprovalContext(
        validation_id=record.validation_id,
        analysis_task_id=record.analysis_task_id,
        candidate_id=record.candidate_id,
        validation_plan_id=record.validation_plan_id,
        session_id=record.session_id,
        level=AuthorizationLevel.ACTIVE_VALIDATION.value,
        allowed_capabilities=tuple(sorted(capability.value for capability in record.allowed_capabilities)),
        target_document=target_document,
        target_hash=target_hash,
        device_id=record.device_id,
        package_name=record.target_package,
        process_name=record.target_process,
        process_identity=identity,
        script_hash=record.script_artifact.script_hash,
        expires_at=expiry,
        context_hash=context_hash,
        intent=record.intent.model_copy(deep=True) if record.intent else None,
    )


def approval_request_view(entry: ApprovalRequestEntry, now: datetime) -> ActiveApprovalRequestView:
    status = entry.status
    if status in {
        ApprovalRequestStatus.PENDING,
        ApprovalRequestStatus.ISSUING,
        ApprovalRequestStatus.ISSUED,
    } and now >= entry.context.expires_at:
        status = ApprovalRequestStatus.EXPIRED
    return ActiveApprovalRequestView(
        approval_request_id=entry.approval_request_id,
        validation_id=entry.context.validation_id,
        analysis_task_id=entry.context.analysis_task_id,
        candidate_id=entry.context.candidate_id,
        validation_plan_id=entry.context.validation_plan_id,
        session_id=entry.context.session_id,
        level=AuthorizationLevel.ACTIVE_VALIDATION,
        allowed_capabilities=list(entry.context.allowed_capabilities),
        target=json.loads(entry.context.target_document),
        target_hash=entry.context.target_hash,
        context_hash=entry.context.context_hash,
        script_hash=entry.context.script_hash,
        intent=entry.context.intent.model_copy(deep=True) if entry.context.intent else None,
        status=status,
        requested_at=entry.requested_at,
        expires_at=entry.context.expires_at,
    )


def require_record(records: dict[str, ActiveValidation], validation_id: str) -> ActiveValidation:
    record = records.get(validation_id)
    if record is None:
        raise not_found(
            "ACTIVE_VALIDATION_NOT_FOUND",
            "The Active Validation record does not exist",
            {"validation_id": validation_id},
        )
    return record

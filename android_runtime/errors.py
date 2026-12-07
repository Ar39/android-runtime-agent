"""Structured, non-sensitive errors shared across every Runtime boundary."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

_SECRET_RE = re.compile(
    r"(?i)(authorization|proxy-authorization|password|passwd|token|api[_-]?key|secret)"
    r"(\s*[:=]\s*)([^\s,;]+)"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
_SECRET_KEY_RE = re.compile(r"(?i)(authorization|password|passwd|token|api[_-]?key|secret)")


def _safe_context(value: Any, *, depth: int = 0) -> Any:
    if depth > 4:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        result = {}
        for key, item in list(value.items())[:50]:
            key_text = str(key)
            result[key_text] = "[REDACTED]" if _SECRET_KEY_RE.search(key_text) else _safe_context(item, depth=depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [_safe_context(item, depth=depth + 1) for item in value[:50]]
    if isinstance(value, str):
        return sanitize_text(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return sanitize_text(value)


def sanitize_text(value: object, *, limit: int = 500) -> str:
    """Return bounded text without credentials or process tracebacks."""
    text = str(value or "").strip()
    text = _SECRET_RE.sub(r"\1\2[REDACTED]", text)
    text = _BEARER_RE.sub("Bearer [REDACTED]", text)
    if "Traceback (most recent call last)" in text:
        text = text.split("Traceback (most recent call last)", 1)[0].strip()
    return text[:limit]


class ErrorDetail(BaseModel):
    model_config = ConfigDict(extra="forbid")

    error_code: str
    error_message: str = Field(max_length=1000)
    retryable: bool
    context: dict[str, Any] = Field(default_factory=dict)


class RuntimeEngineError(Exception):
    """An expected failure that can safely cross the API and Plugin boundary."""

    def __init__(
        self,
        error_code: str,
        error_message: str,
        *,
        retryable: bool = False,
        context: dict[str, Any] | None = None,
        http_status: int = 400,
    ) -> None:
        super().__init__(error_message)
        self.detail = ErrorDetail(
            error_code=error_code,
            error_message=sanitize_text(error_message, limit=1000),
            retryable=retryable,
            context=_safe_context(context or {}),
        )
        self.http_status = http_status

    @property
    def error_code(self) -> str:
        return self.detail.error_code

    def to_dict(self) -> dict[str, Any]:
        return self.detail.model_dump(mode="json")


def invalid_argument(field: str, reason: object, *, value: object | None = None) -> RuntimeEngineError:
    context: dict[str, Any] = {"field": field}
    if value is not None and isinstance(value, (str, int)) and len(str(value)) <= 255:
        context["value"] = value
    return RuntimeEngineError(
        "INVALID_ARGUMENT",
        f"Invalid {field}: {sanitize_text(reason)}",
        context=context,
        http_status=422,
    )


def not_found(code: str, message: str, context: dict[str, Any] | None = None) -> RuntimeEngineError:
    return RuntimeEngineError(code, message, context=context, http_status=404)


def conflict(code: str, message: str, context: dict[str, Any] | None = None) -> RuntimeEngineError:
    return RuntimeEngineError(code, message, context=context, http_status=409)


def unavailable(
    code: str,
    message: str,
    *,
    retryable: bool = True,
    context: dict[str, Any] | None = None,
) -> RuntimeEngineError:
    return RuntimeEngineError(code, message, retryable=retryable, context=context, http_status=503)

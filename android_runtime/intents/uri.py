"""Bounded URI parsing and non-destructive normalization for Deep Link planning."""

from __future__ import annotations

import re
from urllib.parse import unquote_plus, urlsplit, urlunsplit

from pydantic import Field, field_validator

from ..models import ContractModel

_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")
_DOUBLE_ENCODING_RE = re.compile(r"%25[0-9A-Fa-f]{2}")
_INVALID_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


class UriQueryParameter(ContractModel):
    position: int = Field(ge=0)
    raw_name: str
    raw_value: str | None
    name: str
    value: str | None


class UriNormalizationResult(ContractModel):
    raw_uri: str = Field(min_length=1, max_length=8192)
    normalized_uri: str
    scheme: str | None
    host: str | None
    port: int | None = Field(default=None, ge=1, le=65535)
    path: str
    query_parameters: list[UriQueryParameter] = Field(default_factory=list, max_length=256)
    fragment: str | None
    userinfo_present: bool
    has_double_encoding: bool
    invalid_percent_encoding: bool

    @property
    def parameter_names(self) -> list[str]:
        return list(dict.fromkeys(item.name for item in self.query_parameters))


def _decode(value: str) -> str:
    # Decode exactly once. A second layer is reported, never recursively decoded.
    return unquote_plus(value, encoding="utf-8", errors="replace")


def _query_parameters(query: str) -> list[UriQueryParameter]:
    if not query:
        return []
    parameters = []
    for position, item in enumerate(query.split("&")):
        raw_name, separator, raw_value = item.partition("=")
        parameters.append(UriQueryParameter(
            position=position,
            raw_name=raw_name,
            raw_value=raw_value if separator else None,
            name=_decode(raw_name),
            value=_decode(raw_value) if separator else None,
        ))
    return parameters


def _normalized_netloc(parts) -> tuple[str, bool]:
    hostname = parts.hostname
    if hostname is None:
        return parts.netloc, bool(parts.username or parts.password)
    host = hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parts.port
    if port is not None and not (
        (parts.scheme.lower() == "http" and port == 80)
        or (parts.scheme.lower() == "https" and port == 443)
    ):
        host = f"{host}:{port}"
    # Userinfo is not needed for route matching and may contain credentials.
    return host, bool(parts.username or parts.password)


def normalize_uri(uri: str) -> UriNormalizationResult:
    if not isinstance(uri, str) or not uri or len(uri.encode("utf-8")) > 8192:
        raise ValueError("uri must be non-empty and at most 8192 UTF-8 bytes")
    if _CONTROL_RE.search(uri):
        raise ValueError("uri must not contain raw control characters")
    try:
        parts = urlsplit(uri)
        if parts.scheme and not _SCHEME_RE.fullmatch(parts.scheme):
            raise ValueError("uri scheme is invalid")
        # Accessing port validates malformed/non-numeric/out-of-range values.
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"uri could not be parsed: {exc}") from exc
    netloc, userinfo_present = _normalized_netloc(parts)
    normalized = urlunsplit((parts.scheme.lower(), netloc, parts.path, parts.query, parts.fragment))
    return UriNormalizationResult(
        raw_uri=uri,
        normalized_uri=normalized,
        scheme=parts.scheme.lower() or None,
        host=parts.hostname.lower() if parts.hostname else None,
        port=port,
        path=parts.path,
        query_parameters=_query_parameters(parts.query),
        fragment=parts.fragment or None,
        userinfo_present=userinfo_present,
        has_double_encoding=bool(_DOUBLE_ENCODING_RE.search(uri)),
        invalid_percent_encoding=bool(_INVALID_PERCENT_RE.search(uri)),
    )

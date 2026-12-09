"""Strict discovery contracts for Intent components and Deep Link routes."""

from __future__ import annotations

import hashlib
import re
from enum import Enum
from typing import Literal

from pydantic import Field, field_validator

from ..models import ContractModel
from ..validation import validate_package_name
from ..webview.models import FindingConfidence

_COMPONENT_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_$]*)+$")


class IntentComponentType(str, Enum):
    ACTIVITY = "ACTIVITY"
    SERVICE = "SERVICE"
    BROADCAST_RECEIVER = "BROADCAST_RECEIVER"


class IntentDiscoverySource(str, Enum):
    PACKAGE_MANAGER = "PACKAGE_MANAGER"
    RUNTIME_HOOK = "RUNTIME_HOOK"
    CONTROLLED_FIXTURE = "CONTROLLED_FIXTURE"


class RouteVerificationStatus(str, Enum):
    RUNTIME_UNVERIFIED = "runtime_unverified"
    RUNTIME_VERIFIED = "runtime_verified"
    BLOCKED = "blocked"


def normalize_component_name(package_name: str, raw_component: str) -> str:
    """Normalize only components explicitly belonging to the selected package."""
    package_name = validate_package_name(package_name)
    if not isinstance(raw_component, str) or raw_component.count("/") != 1:
        raise ValueError("component must use package/class notation")
    owner, class_name = raw_component.split("/", 1)
    if owner != package_name:
        raise ValueError("component package differs from the selected package")
    if class_name.startswith("."):
        full_name = package_name + class_name
    elif "." not in class_name:
        full_name = f"{package_name}.{class_name}"
    else:
        full_name = class_name
    if not _COMPONENT_ID_RE.fullmatch(full_name):
        raise ValueError("component_name must be a qualified Java class name")
    return full_name


def component_identifier(package_name: str, component_name: str, component_type: IntentComponentType) -> str:
    material = f"{package_name}\0{component_name}\0{component_type.value}"
    return "CMP_" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


def route_identifier(
    package_name: str,
    component_name: str,
    intent_action: str | None,
    categories: list[str],
    scheme: str,
    host: str | None,
    path: str | None,
    path_prefix: str | None,
    path_pattern: str | None,
    port: str | None = None,
    mime_types: list[str] | None = None,
    auto_verify: bool | None = None,
) -> str:
    material = "\0".join([
        package_name,
        component_name,
        intent_action or "",
        "\x1f".join(sorted(categories)),
        scheme,
        host or "",
        port or "",
        path or "",
        path_prefix or "",
        path_pattern or "",
        "\x1f".join(sorted(mime_types or [])),
        "null" if auto_verify is None else str(auto_verify).lower(),
    ])
    return "DLR_" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


class IntentFilter(ContractModel):
    resolver_filter_id: str | None = Field(default=None, max_length=64)
    required_permission: str | None = Field(default=None, max_length=255)
    permission_protection_level: str | None = Field(default=None, max_length=128)
    actions: list[str] = Field(default_factory=list, max_length=32)
    categories: list[str] = Field(default_factory=list, max_length=32)
    mime_types: list[str] = Field(default_factory=list, max_length=16)
    schemes: list[str] = Field(default_factory=list, max_length=16)
    hosts: list[str] = Field(default_factory=list, max_length=32)
    ports: list[str] = Field(default_factory=list, max_length=16)
    paths: list[str] = Field(default_factory=list, max_length=32)
    path_prefixes: list[str] = Field(default_factory=list, max_length=32)
    path_patterns: list[str] = Field(default_factory=list, max_length=32)
    auto_verify: bool | None = None


class IntentComponent(ContractModel):
    component_id: str = Field(pattern=r"^CMP_[a-f0-9]{24}$")
    package_name: str
    component_name: str
    component_type: IntentComponentType
    exported: bool | None = None
    required_permission: str | None = Field(default=None, max_length=255)
    permission_protection_level: str | None = Field(default=None, max_length=128)
    intent_filters: list[IntentFilter] = Field(default_factory=list, max_length=64)
    discovery_source: IntentDiscoverySource
    confidence: FindingConfidence
    verification_status: RouteVerificationStatus = RouteVerificationStatus.RUNTIME_UNVERIFIED

    @field_validator("package_name")
    @classmethod
    def _package(cls, value: str) -> str:
        return validate_package_name(value)

    @field_validator("component_name")
    @classmethod
    def _component(cls, value: str) -> str:
        if "." not in value or not _COMPONENT_ID_RE.fullmatch(value):
            raise ValueError("component_name must be a qualified Java class name")
        return value

    @field_validator("intent_filters")
    @classmethod
    def _unique_filters(cls, value: list[IntentFilter]) -> list[IntentFilter]:
        signatures = [item.model_dump_json() for item in value]
        if len(set(signatures)) != len(signatures):
            raise ValueError("intent_filters must not contain duplicates")
        return value

    def model_post_init(self, __context) -> None:
        expected = component_identifier(self.package_name, self.component_name, self.component_type)
        if self.component_id != expected:
            raise ValueError("component_id does not match the target component identity")


class DeepLinkRoute(ContractModel):
    route_id: str = Field(pattern=r"^DLR_[a-f0-9]{24}$")
    component_id: str = Field(pattern=r"^CMP_[a-f0-9]{24}$")
    package_name: str
    component_name: str
    scheme: str = Field(min_length=1, max_length=128)
    host: str | None = Field(default=None, max_length=255)
    port: str | None = Field(default=None, max_length=16)
    path: str | None = Field(default=None, max_length=4096)
    path_prefix: str | None = Field(default=None, max_length=4096)
    path_pattern: str | None = Field(default=None, max_length=4096)
    parameter_names: list[str] = Field(default_factory=list, max_length=64)
    intent_action: str | None = Field(default=None, max_length=255)
    categories: list[str] = Field(default_factory=list, max_length=32)
    mime_types: list[str] = Field(default_factory=list, max_length=16)
    auto_verify: bool | None = None
    discovery_source: IntentDiscoverySource
    confidence: FindingConfidence
    verification_status: RouteVerificationStatus = RouteVerificationStatus.RUNTIME_UNVERIFIED

    @field_validator("package_name")
    @classmethod
    def _package(cls, value: str) -> str:
        return validate_package_name(value)

    @field_validator("component_name")
    @classmethod
    def _component(cls, value: str) -> str:
        if "." not in value or not _COMPONENT_ID_RE.fullmatch(value):
            raise ValueError("component_name must be a qualified Java class name")
        return value

    @field_validator("scheme")
    @classmethod
    def _scheme(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*", value):
            raise ValueError("scheme must be a valid URI scheme")
        return value.lower()

    @field_validator("parameter_names")
    @classmethod
    def _parameter_names(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("parameter_names must be unique")
        if any(not item or len(item) > 255 for item in value):
            raise ValueError("parameter_names must be non-empty and bounded")
        return value

    def model_post_init(self, __context) -> None:
        expected_component_id = component_identifier(
            self.package_name,
            self.component_name,
            IntentComponentType.ACTIVITY,
        )
        if self.component_id != expected_component_id:
            raise ValueError("component_id does not match the route's Activity identity")
        expected_route_id = route_identifier(
            self.package_name,
            self.component_name,
            self.intent_action,
            self.categories,
            self.scheme,
            self.host,
            self.path,
            self.path_prefix,
            self.path_pattern,
            self.port,
            self.mime_types,
            self.auto_verify,
        )
        if self.route_id != expected_route_id:
            raise ValueError("route_id does not match the Deep Link route identity")


class IntentSurfaceDiscoveryParameters(ContractModel):
    component_types: list[IntentComponentType] = Field(default_factory=list, max_length=3)
    include_deep_links: bool = True
    max_components: int = Field(default=256, ge=1, le=1024)
    max_routes: int = Field(default=256, ge=1, le=1024)

    @field_validator("component_types")
    @classmethod
    def _unique_types(cls, value: list[IntentComponentType]) -> list[IntentComponentType]:
        if len(set(value)) != len(value):
            raise ValueError("component_types must be unique")
        return value


class IntentDiscoveryResult(ContractModel):
    package_name: str
    components: list[IntentComponent] = Field(default_factory=list, max_length=1024)
    deep_links: list[DeepLinkRoute] = Field(default_factory=list, max_length=1024)
    discovered_component_count: int = Field(ge=0)
    discovered_route_count: int = Field(ge=0)
    components_truncated: int = Field(ge=0)
    routes_truncated: int = Field(ge=0)
    limitations: list[str] = Field(default_factory=list, max_length=64)
    source_dump_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    runtime_verified: Literal[False] = False

    @field_validator("package_name")
    @classmethod
    def _package(cls, value: str) -> str:
        return validate_package_name(value)

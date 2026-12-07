"""Typed contracts used by adapters, core services, API, and JSON Schema export."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .errors import ErrorDetail
from .validation import (
    validate_package_name,
    validate_pid,
    validate_process_name,
    validate_serial,
    validate_session_id,
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True, str_strip_whitespace=True)


class ComponentStatus(ContractModel):
    available: bool
    version: str | None = None
    error: ErrorDetail | None = None


class DeviceSummary(ContractModel):
    serial: str
    state: str
    model: str | None = None
    product: str | None = None
    device: str | None = None
    transport_id: str | None = None

    @field_validator("serial")
    @classmethod
    def _serial(cls, value: str) -> str:
        return validate_serial(value)


class FridaServerState(str, Enum):
    UNKNOWN = "unknown"
    READY = "ready"
    UNAVAILABLE = "unavailable"
    INCOMPATIBLE = "incompatible"
    DISCONNECTED = "disconnected"


class DeviceInfo(ContractModel):
    serial: str
    state: str
    model: str | None = None
    manufacturer: str | None = None
    android_version: str | None = None
    sdk: int | None = Field(default=None, ge=1)
    abi: str | None = None
    frida_server_state: FridaServerState = FridaServerState.UNKNOWN
    frida_server_version: str | None = None
    frida_client_version: str | None = None
    frida_compatible: bool | None = None
    collection_errors: list[ErrorDetail] = Field(default_factory=list)

    @field_validator("serial")
    @classmethod
    def _serial(cls, value: str) -> str:
        return validate_serial(value)


class ForegroundApp(ContractModel):
    package_name: str
    activity_name: str

    @field_validator("package_name")
    @classmethod
    def _package(cls, value: str) -> str:
        return validate_package_name(value)


class ProcessInfo(ContractModel):
    pid: int
    name: str
    state: str | None = None
    uid: int | None = Field(default=None, ge=0)

    @field_validator("pid")
    @classmethod
    def _pid(cls, value: int) -> int:
        return validate_pid(value)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        return validate_process_name(value)


class RunningApp(ContractModel):
    package_name: str
    process_name: str
    pid: int
    state: str | None = None
    foreground: bool | None = None
    frida_attachable: bool | None = None
    process_identity: str | None = Field(default=None, max_length=80)

    @field_validator("package_name")
    @classmethod
    def _package(cls, value: str) -> str:
        return validate_package_name(value)

    @field_validator("process_name")
    @classmethod
    def _process(cls, value: str) -> str:
        return validate_process_name(value)

    @field_validator("pid")
    @classmethod
    def _pid(cls, value: int) -> int:
        return validate_pid(value)


class RunningAppsResult(ContractModel):
    device_serial: str
    android_version: str | None = None
    apps: list[RunningApp] = Field(default_factory=list)
    foreground_package: str | None = None
    collection_errors: list[ErrorDetail] = Field(default_factory=list)

    @field_validator("device_serial")
    @classmethod
    def _serial(cls, value: str) -> str:
        return validate_serial(value)


class FridaStatus(ContractModel):
    device_serial: str
    client_available: bool
    client_version: str | None = None
    server_reachable: bool
    server_version: str | None = None
    compatible: bool | None = None
    error: ErrorDetail | None = None

    @field_validator("device_serial")
    @classmethod
    def _serial(cls, value: str) -> str:
        return validate_serial(value)


class FridaSessionState(str, Enum):
    ATTACHED = "ATTACHED"
    DISCONNECTED = "DISCONNECTED"
    CLOSED = "CLOSED"


class FridaAttachment(ContractModel):
    attachment_id: str
    device_serial: str
    pid: int
    process_name: str | None = None
    status: FridaSessionState = FridaSessionState.ATTACHED


class FridaAttachmentStatus(ContractModel):
    attachment_id: str
    device_serial: str
    pid: int
    status: FridaSessionState
    detached_reason: str | None = None


class FridaScriptRuntimeStatus(ContractModel):
    execution_id: str
    attachment_id: str
    loaded: bool
    destroyed: bool


class SessionState(str, Enum):
    CREATED = "CREATED"
    DEVICE_CONNECTED = "DEVICE_CONNECTED"
    APP_IDENTIFIED = "APP_IDENTIFIED"
    FRIDA_READY = "FRIDA_READY"
    ATTACHED = "ATTACHED"
    DISCONNECTED = "DISCONNECTED"
    FAILED = "FAILED"
    CLOSED = "CLOSED"


class SessionCreateRequest(ContractModel):
    device_serial: str
    package_name: str
    pid: int | None = None

    @field_validator("device_serial")
    @classmethod
    def _serial(cls, value: str) -> str:
        return validate_serial(value)

    @field_validator("package_name")
    @classmethod
    def _package(cls, value: str) -> str:
        return validate_package_name(value)

    @field_validator("pid")
    @classmethod
    def _pid(cls, value: int | None) -> int | None:
        return validate_pid(value) if value is not None else None


class RuntimeSession(ContractModel):
    session_id: str
    device_serial: str
    package_name: str
    process_name: str
    pid: int
    android_version: str
    process_identity: str | None = Field(default=None, max_length=80)
    frida_version: str | None = None
    frida_client_version: str | None = None
    frida_attachment_id: str | None = None
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    status: SessionState = SessionState.CREATED
    last_error: ErrorDetail | None = None

    @field_validator("session_id")
    @classmethod
    def _session(cls, value: str) -> str:
        return validate_session_id(value)

    @field_validator("device_serial")
    @classmethod
    def _serial(cls, value: str) -> str:
        return validate_serial(value)

    @field_validator("package_name")
    @classmethod
    def _package(cls, value: str) -> str:
        return validate_package_name(value)

    @field_validator("process_name")
    @classmethod
    def _process(cls, value: str) -> str:
        return validate_process_name(value)

    @field_validator("pid")
    @classmethod
    def _pid(cls, value: int) -> int:
        return validate_pid(value)

    @field_validator("android_version")
    @classmethod
    def _version(cls, value: str) -> str:
        if not value or len(value) > 64:
            raise ValueError("android_version must be a non-empty, bounded string")
        return value

    @field_validator("created_at", "updated_at")
    @classmethod
    def _timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("timestamps must include a timezone")
        return value.astimezone(timezone.utc)


class DeviceObservation(ContractModel):
    serial: str
    model: str | None = None
    android_version: str | None = None
    state: str = "unknown"

    @field_validator("serial")
    @classmethod
    def _serial(cls, value: str) -> str:
        return validate_serial(value)


class ApplicationObservation(ContractModel):
    package_name: str
    process_name: str
    pid: int
    foreground: bool | None = None

    @field_validator("package_name")
    @classmethod
    def _package(cls, value: str) -> str:
        return validate_package_name(value)

    @field_validator("process_name")
    @classmethod
    def _process(cls, value: str) -> str:
        return validate_process_name(value)

    @field_validator("pid")
    @classmethod
    def _pid(cls, value: int) -> int:
        return validate_pid(value)


class ProcessObservation(ContractModel):
    pid: int
    name: str
    state: str | None = None
    running: bool
    identity_verified: bool
    process_identity: str | None = Field(default=None, max_length=80)

    @field_validator("pid")
    @classmethod
    def _pid(cls, value: int) -> int:
        return validate_pid(value)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        return validate_process_name(value)


class RuntimeInfo(ContractModel):
    frida_available: bool
    frida_server_reachable: bool
    frida_attached: bool | None
    frida_client_version: str | None = None
    frida_server_version: str | None = None
    frida_compatible: bool | None = None


class RuntimeCapabilities(ContractModel):
    adb: bool
    frida: bool
    logcat: bool | None = None


class RuntimeObservation(ContractModel):
    observation_id: str = Field(pattern=r"^OBS_[a-f0-9]{32}$")
    session_id: str
    session_status: SessionState
    timestamp: datetime = Field(default_factory=utc_now)
    device: DeviceObservation
    application: ApplicationObservation
    process: ProcessObservation
    runtime: RuntimeInfo
    capabilities: RuntimeCapabilities
    collection_errors: list[ErrorDetail] = Field(default_factory=list)

    @field_validator("session_id")
    @classmethod
    def _session(cls, value: str) -> str:
        return validate_session_id(value)

    @field_validator("timestamp")
    @classmethod
    def _timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("timestamp must include a timezone")
        return value.astimezone(timezone.utc)


class DeviceListResponse(ContractModel):
    devices: list[DeviceSummary]
    count: int = Field(ge=0)
    collection_errors: list[ErrorDetail] = Field(default_factory=list)


class HealthResponse(ContractModel):
    status: Literal["ok"] = "ok"
    service: str = "android-runtime-engine"
    version: str
    timestamp: datetime = Field(default_factory=utc_now)
    adb: ComponentStatus
    frida: ComponentStatus
    device_count: int | None = Field(default=None, ge=0)
    connected_device_count: int | None = Field(default=None, ge=0)
    collection_errors: list[ErrorDetail] = Field(default_factory=list)


class ObservationDocument(ContractModel):
    """Versioned wrapper used only by the standalone JSON Schema artifact."""

    schema_version: Literal["1.0"] = "1.0"
    observation: RuntimeObservation


def error_context(**items: Any) -> dict[str, Any]:
    """Small convenience helper that omits unknown values from error contexts."""
    return {key: value for key, value in items.items() if value is not None}

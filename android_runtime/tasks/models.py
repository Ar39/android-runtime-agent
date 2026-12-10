"""Runtime Task, per-type parameters, results, and normalized Observations."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import Field, field_validator, model_validator

from ..models import ContractModel, ErrorDetail, utc_now
from ..validation import (
    validate_package_name,
    validate_pid,
    validate_process_name,
    validate_serial,
    validate_session_id,
)


class TaskType(str, Enum):
    DEVICE_INFO = "DEVICE_INFO"
    APP_PROCESS_LIST = "APP_PROCESS_LIST"
    APP_PROCESS_INFO = "APP_PROCESS_INFO"
    RUNTIME_OBSERVATION = "RUNTIME_OBSERVATION"
    APP_RUNTIME_ATTACH = "APP_RUNTIME_ATTACH"
    APP_RUNTIME_DETACH = "APP_RUNTIME_DETACH"
    INTENT_SURFACE_DISCOVERY = "INTENT_SURFACE_DISCOVERY"
    INTENT_RUNTIME_OBSERVATION = "INTENT_RUNTIME_OBSERVATION"
    INTENT_CANDIDATE_ANALYSIS = "INTENT_CANDIDATE_ANALYSIS"
    FRIDA_SCRIPT_EXECUTE = "FRIDA_SCRIPT_EXECUTE"
    FRIDA_SCRIPT_STOP = "FRIDA_SCRIPT_STOP"


class TaskStatus(str, Enum):
    PENDING = "PENDING"
    VALIDATING = "VALIDATING"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    CANCEL_REQUESTED = "CANCEL_REQUESTED"
    CANCELLED = "CANCELLED"
    STOP_UNCONFIRMED = "STOP_UNCONFIRMED"


class TaskTarget(ContractModel):
    device_serial: str
    package_name: str
    process_name: str
    pid: int
    process_identity: str | None = Field(default=None, max_length=80)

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


class EmptyTaskParameters(ContractModel):
    pass


class DeviceInfoParameters(EmptyTaskParameters):
    pass


class AppProcessListParameters(EmptyTaskParameters):
    pass


class AppProcessInfoParameters(EmptyTaskParameters):
    pass


class RuntimeObservationParameters(EmptyTaskParameters):
    pass


class AppRuntimeAttachParameters(EmptyTaskParameters):
    pass


class AppRuntimeDetachParameters(EmptyTaskParameters):
    pass


class FridaScriptStopParameters(ContractModel):
    execution_id: str = Field(pattern=r"^EXE_[a-f0-9]{32}$")


class RuntimeTask(ContractModel):
    task_id: str = Field(default_factory=lambda: f"TASK_{uuid.uuid4().hex}", pattern=r"^TASK_[a-f0-9]{32}$")
    task_type: TaskType
    session_id: str
    target: TaskTarget
    parameters: dict[str, Any] = Field(default_factory=dict)
    timeout: float = Field(default=30.0, gt=0.1, le=300)
    created_at: datetime = Field(default_factory=utc_now)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("session_id")
    @classmethod
    def _session(cls, value: str) -> str:
        return validate_session_id(value)

    @model_validator(mode="after")
    def _validate_per_type_parameters(self):
        # Lazy import avoids a module cycle while keeping API/Pydantic and
        # standalone JSON Schema validation on the same registry rules.
        from .registry import get_task_registry
        get_task_registry().validate_parameters(self.task_type, self.parameters)
        return self


class TaskObservation(ContractModel):
    observation_id: str = Field(default_factory=lambda: f"OBS_{uuid.uuid4().hex}", pattern=r"^OBS_[a-f0-9]{32}$")
    observation_type: str = Field(pattern=r"^[A-Z][A-Z0-9_]{1,80}$")
    timestamp: datetime = Field(default_factory=utc_now)
    source: str = Field(max_length=300)
    target: TaskTarget
    data: dict[str, Any]
    confidence: str | None = Field(default=None, max_length=40)
    evidence_ref: str | None = Field(default=None, max_length=300)


class TaskResult(ContractModel):
    task_id: str
    task_type: TaskType
    status: TaskStatus
    started_at: datetime | None = None
    completed_at: datetime | None = None
    duration_ms: int | None = Field(default=None, ge=0)
    result: dict[str, Any] = Field(default_factory=dict)
    observations: list[TaskObservation] = Field(default_factory=list, max_length=128)
    errors: list[ErrorDetail] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    script_execution_id: str | None = Field(default=None, pattern=r"^EXE_[a-f0-9]{32}$")
    operation_may_still_be_running: bool = False


class TaskTypeDescriptor(ContractModel):
    task_type: TaskType
    description: str
    requires_attached: bool
    dynamic_script: bool
    parameter_schema: dict[str, Any]


class ObservationBatch(ContractModel):
    task_id: str
    observations: list[TaskObservation]
    count: int = Field(ge=0)


TaskObservation.model_rebuild()

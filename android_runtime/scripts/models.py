"""Contracts for governed dynamic Frida Scripts and their runtime evidence."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from ..models import ContractModel, ErrorDetail, utc_now
from ..tasks.models import TaskObservation, TaskTarget
from ..validation import validate_session_id


def compute_script_hash(source: str) -> str:
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


class ScriptCapability(str, Enum):
    JAVA_HOOK = "JAVA_HOOK"
    NATIVE_HOOK = "NATIVE_HOOK"
    METHOD_TRACE = "METHOD_TRACE"
    ARGUMENT_INSPECTION = "ARGUMENT_INSPECTION"
    RETURN_VALUE_INSPECTION = "RETURN_VALUE_INSPECTION"
    STACK_TRACE = "STACK_TRACE"
    MEMORY_INSPECTION = "MEMORY_INSPECTION"
    RUNTIME_PROBE = "RUNTIME_PROBE"


class ScriptExecutionStatus(str, Enum):
    SCRIPT_CREATED = "SCRIPT_CREATED"
    SCRIPT_VALIDATING = "SCRIPT_VALIDATING"
    SCRIPT_READY = "SCRIPT_READY"
    SCRIPT_RUNNING = "SCRIPT_RUNNING"
    SCRIPT_STOP_REQUESTED = "SCRIPT_STOP_REQUESTED"
    SCRIPT_STOPPED = "SCRIPT_STOPPED"
    SCRIPT_COMPLETED = "SCRIPT_COMPLETED"
    SCRIPT_FAILED = "SCRIPT_FAILED"
    SCRIPT_TIMED_OUT = "SCRIPT_TIMED_OUT"
    SCRIPT_STOP_UNCONFIRMED = "SCRIPT_STOP_UNCONFIRMED"


class FridaScriptInput(ContractModel):
    script_id: str = Field(default="")
    script_version: int = Field(ge=1, le=1_000_000)
    source: str = Field(min_length=1, max_length=131_072)
    purpose: str = Field(min_length=1, max_length=500)
    capabilities: list[str] = Field(default_factory=list)
    expected_observations: list[str] = Field(default_factory=list, max_length=32)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("script_id")
    @classmethod
    def _optional_id(cls, value: str) -> str:
        if value and not re.fullmatch(r"SCR_[a-f0-9]{32}", value):
            raise ValueError("script_id must be empty or SCR_ followed by 32 lowercase hex characters")
        return value

    @field_validator("source")
    @classmethod
    def _nonblank_source(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Frida Script source must not be blank")
        return value

    @field_validator("capabilities")
    @classmethod
    def _bounded_capability_labels(cls, value: list[str]) -> list[str]:
        for item in value:
            if not isinstance(item, str) or not item.strip() or len(item) > 128:
                raise ValueError("capability labels must be non-empty strings of at most 128 characters")
        return value

    @field_validator("expected_observations")
    @classmethod
    def _bounded_expectations(cls, value: list[str]) -> list[str]:
        for item in value:
            if not item.strip() or len(item) > 200:
                raise ValueError("expected_observations entries must be non-empty and at most 200 characters")
        return value


class FridaScriptContract(FridaScriptInput):
    script_id: str = Field(pattern=r"^SCR_[a-f0-9]{32}$")
    task_id: str = Field(pattern=r"^TASK_[a-f0-9]{32}$")
    session_id: str
    target: "TaskTarget"
    script_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    timeout: float = Field(gt=0.1, le=300)
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("session_id")
    @classmethod
    def _session(cls, value: str) -> str:
        return validate_session_id(value)

    @model_validator(mode="after")
    def _hash_is_server_computed(self):
        if self.script_hash != compute_script_hash(self.source):
            raise ValueError("script_hash does not match the actual source")
        return self


class ScriptCheck(ContractModel):
    name: str
    status: Literal["PASS", "FAIL", "WARN"]
    message: str = Field(max_length=1000)


class ScriptValidationResult(ContractModel):
    accepted: bool
    syntax_method: Literal["NODE_AND_FRIDA_COMPILE", "FRIDA_COMPILE_ONLY", "NOT_VALIDATED"]
    checks: list[ScriptCheck]
    sandbox_guarantee: Literal["NOT_GUARANTEED"] = "NOT_GUARANTEED"
    resource_isolation: Literal["NOT_GUARANTEED"] = "NOT_GUARANTEED"


class FridaMessageRecord(ContractModel):
    sequence: int = Field(ge=1)
    timestamp: datetime = Field(default_factory=utc_now)
    message_type: str
    payload: Any = None
    evidence_ref: str


class ConsoleOutputRecord(ContractModel):
    timestamp: datetime = Field(default_factory=utc_now)
    level: str
    message: str = Field(max_length=16_384)


class ScriptExecutionRecord(ContractModel):
    execution_id: str = Field(pattern=r"^EXE_[a-f0-9]{32}$")
    contract: FridaScriptContract
    validation_result: ScriptValidationResult
    status: ScriptExecutionStatus = ScriptExecutionStatus.SCRIPT_CREATED
    created_at: datetime = Field(default_factory=utc_now)
    execution_started_at: datetime | None = None
    execution_completed_at: datetime | None = None
    stop_requested_at: datetime | None = None
    operation_may_still_be_running: bool = False
    message_count: int = Field(default=0, ge=0)
    dropped_message_count: int = Field(default=0, ge=0)
    output_bytes: int = Field(default=0, ge=0)
    execution_source_hash: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    execution_source_ref: str | None = None
    runtime_bridge: dict[str, Any] | None = None
    observations: list["TaskObservation"] = Field(default_factory=list, max_length=128)
    evidence_refs: list[str] = Field(default_factory=list)
    error: ErrorDetail | None = None


class ScriptEvidence(ContractModel):
    script_id: str
    script_version: int = Field(ge=1)
    execution_id: str
    task_id: str
    session_id: str
    device_serial: str
    package_name: str
    process_name: str
    pid: int = Field(ge=1)
    process_identity: str | None = None
    script_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    script_source_ref: str
    execution_source_hash: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    execution_source_ref: str | None = None
    runtime_bridge: dict[str, Any] | None = None
    capabilities: list[str]
    validation_result: ScriptValidationResult
    execution_started_at: datetime | None = None
    execution_completed_at: datetime | None = None
    execution_status: ScriptExecutionStatus
    message_count: int | None = Field(default=None, ge=0)
    dropped_message_count: int | None = Field(default=None, ge=0)
    output_bytes: int | None = Field(default=None, ge=0)
    stop_requested_at: datetime | None = None
    frida_messages: list[FridaMessageRecord] = Field(default_factory=list)
    console_output: list[ConsoleOutputRecord] = Field(default_factory=list)
    error: ErrorDetail | None = None
    observation_refs: list[str] = Field(default_factory=list)


FridaScriptContract.model_rebuild()
ScriptExecutionRecord.model_rebuild()

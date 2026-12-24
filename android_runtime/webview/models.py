"""Input, Finding, Observation, and report contracts for WebView security tests."""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import Field, field_validator

from ..models import ContractModel, utc_now
from ..scripts.models import ScriptExecutionStatus
from ..tasks.models import TaskObservation, TaskStatus, TaskTarget
from ..validation import validate_package_name, validate_pid, validate_process_name, validate_serial, validate_session_id


class WebViewTestScope(str, Enum):
    DISCOVERY = "DISCOVERY"
    CONFIGURATION = "CONFIGURATION"
    JAVASCRIPT_BRIDGE = "JAVASCRIPT_BRIDGE"
    NAVIGATION = "NAVIGATION"
    SSL = "SSL"
    FILE_ACCESS = "FILE_ACCESS"
    MIXED_CONTENT = "MIXED_CONTENT"


class WebViewTestConstraints(ContractModel):
    # Passive observation and an explicitly authorized active navigation test
    # are separate workflows. observe_only remains immutable in this contract.
    observe_only: Literal[True] = True
    allow_network: bool = False
    allow_file_reads: bool = False
    allow_runtime_fixture: bool = False
    max_script_timeout: float = Field(default=30.0, gt=0.1, le=300)
    max_findings: int = Field(default=50, ge=1, le=200)


class WebViewCustomScript(ContractModel):
    script_id: str = Field(default="")
    script_version: int = Field(default=1, ge=1, le=1_000_000)
    source: str = Field(min_length=1, max_length=131_072)
    purpose: str = Field(min_length=1, max_length=500)
    capabilities: list[str] = Field(default_factory=list)
    expected_observations: list[str] = Field(default_factory=list, max_length=32)
    timeout: float | None = Field(default=None, gt=0.1, le=300)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("script_id")
    @classmethod
    def _id(cls, value: str) -> str:
        if value and not re.fullmatch(r"SCR_[a-f0-9]{32}", value):
            raise ValueError("script_id must be empty or SCR_ followed by 32 hex characters")
        return value

    @field_validator("source")
    @classmethod
    def _source(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Custom Script source must not be blank")
        return value

    @field_validator("capabilities")
    @classmethod
    def _capabilities(cls, value: list[str]) -> list[str]:
        for item in value:
            if not isinstance(item, str) or not item.strip() or len(item) > 128:
                raise ValueError("capabilities must contain non-empty labels of at most 128 characters")
        return value


class WebViewTestInput(ContractModel):
    device_serial: str
    session_id: str
    package_name: str
    process_name: str
    pid: int
    process_identity: str = Field(min_length=1, max_length=80)
    test_scope: list[WebViewTestScope] = Field(min_length=1, max_length=7)
    test_constraints: WebViewTestConstraints = WebViewTestConstraints()
    custom_scripts: list[WebViewCustomScript] = Field(default_factory=list, max_length=8)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("device_serial")
    @classmethod
    def _serial(cls, value: str) -> str:
        return validate_serial(value)

    @field_validator("session_id")
    @classmethod
    def _session(cls, value: str) -> str:
        return validate_session_id(value)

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

    @field_validator("test_scope")
    @classmethod
    def _scope(cls, value: list[WebViewTestScope]) -> list[WebViewTestScope]:
        if len(set(value)) != len(value):
            raise ValueError("test_scope entries must be unique")
        return value

    def task_target(self) -> TaskTarget:
        return TaskTarget(
            device_serial=self.device_serial,
            package_name=self.package_name,
            process_name=self.process_name,
            pid=self.pid,
            process_identity=self.process_identity,
        )


class WebViewTestPlan(ContractModel):
    test_run_id: str = Field(pattern=r"^WVR_[a-f0-9]{32}$")
    target: TaskTarget
    planned_tests: list[str]
    created_at: datetime = Field(default_factory=utc_now)


class ExecutedWebViewTest(ContractModel):
    test_name: str
    task_id: str
    execution_id: str
    task_status: TaskStatus
    script_status: ScriptExecutionStatus | None = None
    evidence_ref: str | None = None


class FindingSeverity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class NavigationOutcome(str, Enum):
    ATTEMPTED = "ATTEMPTED"
    ALLOWED = "ALLOWED"
    APP_HANDLED = "APP_HANDLED"
    LOADED = "LOADED"
    LOAD_FAILED = "LOAD_FAILED"
    EXTERNAL_START_ACCEPTED = "EXTERNAL_START_ACCEPTED"
    EXTERNAL_LAUNCHED = "EXTERNAL_LAUNCHED"
    UNKNOWN = "UNKNOWN"


class FindingConfidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class FindingValidationStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    POTENTIAL = "POTENTIAL"
    NOT_REPRODUCED = "NOT_REPRODUCED"
    INCONCLUSIVE = "INCONCLUSIVE"


class WebViewFinding(ContractModel):
    finding_id: str = Field(pattern=r"^FND_[a-f0-9]{24}$")
    title: str
    category: str
    severity: FindingSeverity
    confidence: FindingConfidence
    affected_component: str
    package_name: str
    process_name: str
    evidence_refs: list[str] = Field(min_length=1)
    observation_refs: list[str] = Field(min_length=1)
    root_cause: str
    impact: str
    validation_status: FindingValidationStatus
    remediation: str
    limitations: list[str] = Field(default_factory=list)
    page_url: str | None = None
    resource_url: str | None = None
    resource_type: str | None = None
    webview_configuration: dict[str, Any] | None = None
    observed_result: str | None = None
    renderer_pid: int | None = None
    webview_instance_id: str | int | None = None
    navigation_id: str | None = Field(default=None, max_length=80)
    navigation_status: NavigationOutcome | None = None
    navigation_source: str | None = Field(default=None, max_length=300)
    untrusted_input: bool | None = None
    external_navigation: dict[str, Any] | None = None
    data_flow: dict[str, Any] | None = None
    uncertain_facts: list[str] = Field(default_factory=list)


class SkippedWebViewTest(ContractModel):
    test_name: str
    reason: str
    status: Literal["NOT_RUN", "BLOCKED"] = "NOT_RUN"


class WebViewExecutionSummary(ContractModel):
    total_tests: int = Field(ge=0)
    succeeded: int = Field(ge=0)
    failed: int = Field(ge=0)
    skipped: int = Field(ge=0)
    findings_count: int = Field(ge=0)
    started_at: datetime
    completed_at: datetime | None = None


class WebViewTestReport(ContractModel):
    test_plan: WebViewTestPlan
    executed_tests: list[ExecutedWebViewTest]
    observations: list[TaskObservation]
    observations_total: int = Field(ge=0)
    observations_retained: int = Field(ge=0)
    observations_truncated: int = Field(ge=0)
    truncation_reason: str | None = None
    observation_artifact_ref: str | None = None
    integrity_warning: str | None = None
    findings: list[WebViewFinding]
    evidence_refs: list[str]
    skipped_tests: list[SkippedWebViewTest]
    limitations: list[str]
    execution_summary: WebViewExecutionSummary


def new_test_run_id() -> str:
    return f"WVR_{uuid.uuid4().hex}"

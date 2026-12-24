"""Strict contracts for explicitly authorized, bounded Active Validation."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import math
import re
from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator, model_validator

from ..intents.models import IntentObservationPayload
from ..models import ContractModel, utc_now
from ..scripts.models import ScriptExecutionStatus, compute_script_hash
from ..tasks.models import TaskResult, TaskStatus, TaskTarget
from ..validation import validate_package_name, validate_process_name, validate_serial, validate_session_id
from ..webview.models import WebViewFinding

ValidationId = Annotated[str, Field(pattern=r"^VAL_[a-f0-9]{32}$")]
AuthorizationId = Annotated[str, Field(pattern=r"^AUT_[a-f0-9]{32}$")]
ArtifactId = Annotated[str, Field(pattern=r"^ASA_[a-f0-9]{32}$")]
AnalysisTaskId = Annotated[str, Field(pattern=r"^TASK_[a-f0-9]{32}$")]
CandidateId = Annotated[str, Field(pattern=r"^CAND_[a-f0-9]{24}$")]
ValidationPlanId = Annotated[str, Field(pattern=r"^IVP_[a-f0-9]{24}$")]
ApprovalRequestId = Annotated[str, Field(pattern=r"^APR_[a-f0-9]{32}$")]
JsonScalar = str | int | float | bool | None

MAX_ACTIVE_VALIDATION_TTL_SECONDS = 600
_APPROVAL_TOKEN_PATTERN = r"^[A-Za-z0-9_-]{43}$"


class AuthorizationLevel(str, Enum):
    READ_ONLY = "READ_ONLY"
    PASSIVE_OBSERVATION = "PASSIVE_OBSERVATION"
    ACTIVE_VALIDATION = "ACTIVE_VALIDATION"
    DESTRUCTIVE_ACTION = "DESTRUCTIVE_ACTION"


class ApprovalProvenance(str, Enum):
    TRUSTED_OPERATOR_CONSOLE = "TRUSTED_OPERATOR_CONSOLE"
    LEGACY_UNVERIFIED = "LEGACY_UNVERIFIED"


class ApprovalRequestStatus(str, Enum):
    PENDING = "PENDING"
    ISSUING = "ISSUING"
    ISSUED = "ISSUED"
    CONSUMED = "CONSUMED"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"


class ActiveCapability(str, Enum):
    """Server-registered capabilities, not free-form labels."""

    RUNTIME_PROBE = "RUNTIME_PROBE"
    INTENT_DELIVERY_PROBE = "INTENT_DELIVERY_PROBE"
    WEBVIEW_FILE_ACCESS_VALIDATION = "WEBVIEW_FILE_ACCESS_VALIDATION"
    WEBVIEW_NAVIGATION_VALIDATION = "WEBVIEW_NAVIGATION_VALIDATION"


class ActiveValidationType(str, Enum):
    RUNTIME_PROBE = "RUNTIME_PROBE"
    INTENT_DELIVERY_PROBE = "INTENT_DELIVERY_PROBE"
    WEBVIEW_FILE_ACCESS_VALIDATION = "WEBVIEW_FILE_ACCESS_VALIDATION"
    WEBVIEW_NAVIGATION_VALIDATION = "WEBVIEW_NAVIGATION_VALIDATION"


class FileAccessScenario(str, Enum):
    SAME_ORIGIN = "SAME_ORIGIN"
    CROSS_ORIGIN_DENIED = "CROSS_ORIGIN_DENIED"
    RISKY_FILE_ORIGIN_ACCESS = "RISKY_FILE_ORIGIN_ACCESS"
    FILE_ORIGIN = "FILE_ORIGIN"
    CONTENT_URI = "CONTENT_URI"
    CONFIG_ENABLED_NO_ACCESS = "CONFIG_ENABLED_NO_ACCESS"
    CONFIG_DISABLED_DENIED = "CONFIG_DISABLED_DENIED"


class FileAccessFixtureBinding(ContractModel):
    """A fixed Canary scenario; callers cannot supply paths, URIs, code or authorities."""

    fixture_id: str = Field(pattern=r"^FXF_[a-f0-9]{24}$")
    scenario: FileAccessScenario


from .canary import FILE_ACCESS_CANARY_CONTENT, FILE_ACCESS_CONTENT_AUTHORITY


class IntentBinding(ContractModel):
    candidate_id: CandidateId
    plan_id: ValidationPlanId
    package_name: str
    device_id: str
    process_id: int = Field(ge=1)
    dispatch_id: str = Field(pattern=r"^DSP_[a-f0-9]{32}$")
    target_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    input_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    component: str = Field(min_length=3, max_length=512)
    action: str | None = Field(default=None, max_length=255)
    categories: tuple[str, ...] = Field(default_factory=tuple, max_length=16)
    data_uri: str | None = Field(default=None, max_length=4096)
    string_extras: dict[str, str] = Field(default_factory=dict, max_length=16)
    mime_type: None = None
    intent_type: Literal["EXPLICIT_ACTIVITY", "DEEP_LINK"]
    resolver_required: bool = False
    apk_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")

    @field_validator("package_name")
    @classmethod
    def _package(cls, value: str) -> str:
        return validate_package_name(value)

    @field_validator("device_id")
    @classmethod
    def _device(cls, value: str) -> str:
        return validate_serial(value)

    @field_validator("component")
    @classmethod
    def _component(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_$]*)+", value):
            raise ValueError("component must be a discovered qualified Activity class")
        return value

    @field_validator("action", "categories")
    @classmethod
    def _intent_names(cls, value):
        if value is None:
            return None
        values = value if isinstance(value, tuple) else (value,)
        if len(set(values)) != len(values) or any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]{0,254}", item) for item in values):
            raise ValueError("Intent action/categories must be bounded discovered Android identifiers")
        return value

    @model_validator(mode="after")
    def _route_is_coherent(self):
        linked = self.intent_type == "DEEP_LINK"
        if linked != (self.data_uri is not None) or linked != self.resolver_required:
            raise ValueError("Deep Link delivery requires a URI and the system Resolver; Explicit delivery forbids both")
        if linked and "android.intent.category.DEFAULT" not in self.categories:
            raise ValueError("Deep Link Resolver queries require the discovered DEFAULT category")
        if self.data_uri is not None and any(ord(char) < 32 for char in self.data_uri):
            raise ValueError("Intent URI contains control characters")
        return self

    @field_validator("string_extras")
    @classmethod
    def _string_extras_valid(cls, value):
        for name, item in value.items():
            if not name or len(name) > 255 or not isinstance(item, str) or len(item) > 4096:
                raise ValueError("Intent string extras must be bounded name/value pairs")
            if any(ord(char) < 32 for char in name + item):
                raise ValueError("Intent string extras cannot contain control characters")
        return value


class ActivityDispatchReceipt(ContractModel):
    dispatch_id: str = Field(pattern=r"^DSP_[a-f0-9]{32}$")
    activity_class: str = Field(min_length=3, max_length=512)
    activity_instance_id: str = Field(min_length=1, max_length=128)
    received_wall_time: datetime
    received_monotonic_time: int = Field(ge=0)


class RuntimeObservationEvidence(ContractModel):
    process_identity: str = Field(min_length=1, max_length=80)
    dispatch_id: str | None = Field(default=None, pattern=r"^DSP_[a-f0-9]{32}$")
    # Legacy activity/webview fields remain for consumers of schema v1.  New
    # attribution decisions use the explicit fields below, never these aliases.
    activity: str | None = Field(default=None, max_length=512)
    activity_class: str | None = Field(default=None, max_length=512)
    activity_instance_id: str | None = Field(default=None, max_length=128)
    activity_lifecycle_state: str | None = Field(default=None, max_length=64)
    context_class: str | None = Field(default=None, max_length=512)
    webview_instance: str | None = Field(default=None, max_length=128)
    webview_instance_id: str | None = Field(default=None, max_length=128)
    hook_name: str = Field(min_length=1, max_length=255)
    hook_status: Literal["INVOKED", "UNAVAILABLE", "FAILED"]
    method_invocation: str | None = Field(default=None, max_length=255)
    observed_url: str | None = Field(default=None, max_length=4096)
    current_url: str | None = Field(default=None, max_length=4096)
    call_stack: str | None = Field(default=None, max_length=8192)
    timestamp: datetime
    event_timestamp: datetime | None = None
    event_monotonic_ms: int | None = Field(default=None, ge=0)
    received_wall_time: datetime | None = None
    received_monotonic_time: int | None = Field(default=None, ge=0)
    attribution: Literal[
        "TARGET_ACTIVITY_OBSERVED",
        "PROCESS_LEVEL_OBSERVATION",
        "AMBIGUOUS_ATTRIBUTION",
        "UNATTRIBUTED",
    ] = "UNATTRIBUTED"
    attribution_reason: str = Field(default="No trustworthy Activity attribution is available", max_length=1000)
    source: Literal["FRIDA_RUNTIME"] = "FRIDA_RUNTIME"
    artifact_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    evidence_ref: str = Field(pattern=r"^script://EXE_[a-f0-9]{32}/message/[0-9]+$")
    detail: str | None = Field(default=None, max_length=1000)


class IntentDispatchObservation(IntentBinding):
    resolved_component: str | None = None
    resolver_status: Literal["NOT_REQUIRED", "PENDING", "RESOLVER_MATCHED", "AMBIGUOUS", "NO_MATCH", "FAILED"] = "PENDING"
    resolver_candidates: list[str] = Field(default_factory=list, max_length=32)
    hook_statuses: dict[str, Literal["INSTALLED", "UNAVAILABLE", "FAILED"]] = Field(default_factory=dict)
    events: list[IntentObservationPayload] = Field(default_factory=list, max_length=16)
    runtime_events: list[RuntimeObservationEvidence] = Field(default_factory=list, max_length=64)
    activity_receipts: list[ActivityDispatchReceipt] = Field(default_factory=list, max_length=16)
    findings: list[WebViewFinding] = Field(default_factory=list, max_length=32)
    capability: Literal["INTENT_DELIVERY_PROBE"] = "INTENT_DELIVERY_PROBE"
    dispatch_status: Literal["PREPARED", "AUTHORIZED", "SUBMITTED", "SENT", "BLOCKED", "FAILED", "TIMEOUT", "CANCELLED"]
    observation_status: Literal["INSUFFICIENT_EVIDENCE", "RECEIVED", "PROCESSING", "HANDLED"] = "INSUFFICIENT_EVIDENCE"
    dispatch_started_at: datetime | None = None
    dispatch_monotonic_ms: int | None = Field(default=None, ge=0)
    dispatched_at: datetime | None = None
    webview_excluded_event_count: int = Field(default=0, ge=0)
    observed_at: datetime | None = None
    received_at: datetime | None = None
    handled_at: datetime | None = None
    observation_source: str | None = None


class ActiveValidationStatus(str, Enum):
    PENDING_AUTHORIZATION = "PENDING_AUTHORIZATION"
    AUTHORIZED = "AUTHORIZED"
    REJECTED = "REJECTED"
    READY = "READY"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    EXPIRED = "EXPIRED"


class ScriptArtifactStatus(str, Enum):
    REGISTERED = "REGISTERED"
    REVOKED = "REVOKED"


class EvidenceChainStatus(str, Enum):
    COMPLETE = "COMPLETE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    NEEDS_REVIEW = "NEEDS_REVIEW"


class ActiveValidationAction(ContractModel):
    model_config = {"json_schema_extra": {
        "if": {"properties": {"action": {"const": "INTENT_DELIVERY_PROBE"}}},
        "then": {"properties": {"payload": {"maxProperties": 0}}},
    }}
    action: ActiveCapability
    payload: dict[str, JsonScalar] = Field(default_factory=dict)

    @field_validator("payload")
    @classmethod
    def _bounded_payload(cls, value: dict[str, JsonScalar]) -> dict[str, JsonScalar]:
        if len(value) > 8:
            raise ValueError("an action payload can contain at most 8 fields")
        for key, item in value.items():
            if not key or len(key) > 64:
                raise ValueError("action payload keys must contain 1 to 64 characters")
            if isinstance(item, float) and not math.isfinite(item):
                raise ValueError("action payload numbers must be finite")
        return value

    @model_validator(mode="after")
    def _fixed_intent(self):
        if self.action == ActiveCapability.INTENT_DELIVERY_PROBE and self.payload:
            raise ValueError("Installed-app Intent delivery accepts no caller payload")
        return self


class ActiveExecutionPolicy(ContractModel):
    max_execution_time: float = Field(default=5.0, gt=0.1, le=30.0)
    max_script_size: int = Field(default=4096, ge=1, le=131_072)
    max_payload_size: int = Field(default=1024, ge=1, le=16_384)
    max_actions: int = Field(default=1, ge=0, le=8)
    max_retries: int = Field(default=0, ge=0, le=3)
    allowed_capabilities: list[ActiveCapability] = Field(
        default_factory=lambda: [ActiveCapability.RUNTIME_PROBE], min_length=1, max_length=4
    )
    network_access: bool = False
    file_access: bool = False
    process_access: bool = True
    requires_user_approval: bool = True

    @field_validator("allowed_capabilities")
    @classmethod
    def _unique_capabilities(cls, value: list[ActiveCapability]) -> list[ActiveCapability]:
        if len(set(value)) != len(value):
            raise ValueError("allowed_capabilities must not contain duplicates")
        return value


def _aware_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must include an explicit timezone")
    return value.astimezone(timezone.utc)


class ActiveValidationPrepareRequest(ContractModel):
    analysis_task_id: AnalysisTaskId
    candidate_id: CandidateId | None = None
    validation_plan_id: ValidationPlanId | None = None
    validation_type: ActiveValidationType = ActiveValidationType.RUNTIME_PROBE
    execution_policy: ActiveExecutionPolicy = Field(default_factory=ActiveExecutionPolicy)
    requested_actions: list[ActiveValidationAction] = Field(
        default_factory=lambda: [ActiveValidationAction(action=ActiveCapability.RUNTIME_PROBE)],
        min_length=1,
        max_length=8,
    )
    file_access_fixture: FileAccessFixtureBinding | None = None

    @model_validator(mode="after")
    def _intent_defaults(self):
        if self.validation_type in {ActiveValidationType.INTENT_DELIVERY_PROBE,
                                    ActiveValidationType.WEBVIEW_FILE_ACCESS_VALIDATION,
                                    ActiveValidationType.WEBVIEW_NAVIGATION_VALIDATION}:
            capability = ActiveCapability(self.validation_type.value)
            if "requested_actions" not in self.model_fields_set:
                self.requested_actions = [ActiveValidationAction(action=capability)]
            if "allowed_capabilities" not in self.execution_policy.model_fields_set:
                self.execution_policy.allowed_capabilities = [capability]
            if "max_script_size" not in self.execution_policy.model_fields_set:
                self.execution_policy.max_script_size = (
                    131072 if self.validation_type == ActiveValidationType.WEBVIEW_NAVIGATION_VALIDATION else 32768
                )
            if (self.validation_type == ActiveValidationType.WEBVIEW_NAVIGATION_VALIDATION
                    and "max_execution_time" not in self.execution_policy.model_fields_set):
                self.execution_policy.max_execution_time = 12.0
        if self.validation_type == ActiveValidationType.WEBVIEW_FILE_ACCESS_VALIDATION:
            if self.file_access_fixture is None:
                raise ValueError("File Access Validation requires a fixed Canary Fixture Binding")
        elif self.file_access_fixture is not None:
            raise ValueError("A File Access Fixture requires the dedicated Validation Capability")
        return self


class ActiveApprovalRequest(ContractModel):
    expires_at: datetime

    @field_validator("expires_at")
    @classmethod
    def _timezone_aware(cls, value: datetime) -> datetime:
        return _aware_utc(value)


class ActiveApprovalRequestView(ContractModel):
    intent: IntentBinding | None = None
    approval_request_id: ApprovalRequestId
    validation_id: ValidationId
    analysis_task_id: AnalysisTaskId
    candidate_id: CandidateId | None = None
    validation_plan_id: ValidationPlanId | None = None
    session_id: str
    level: Literal[AuthorizationLevel.ACTIVE_VALIDATION]
    allowed_capabilities: list[ActiveCapability] = Field(min_length=1, max_length=4)
    target: TaskTarget
    target_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    context_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    script_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    status: ApprovalRequestStatus
    requested_at: datetime
    expires_at: datetime

    @field_validator("requested_at", "expires_at")
    @classmethod
    def _timezone_aware(cls, value: datetime) -> datetime:
        return _aware_utc(value)

    @field_validator("session_id")
    @classmethod
    def _session(cls, value: str) -> str:
        return validate_session_id(value)


class ActiveAuthorizationRequest(ContractModel):
    level: AuthorizationLevel
    allowed_capabilities: list[ActiveCapability] = Field(
        default_factory=lambda: [ActiveCapability.RUNTIME_PROBE], min_length=1, max_length=4
    )
    expires_at: datetime
    approval_token: SecretStr = Field(
        min_length=43,
        max_length=43,
        repr=False,
        exclude=True,
        json_schema_extra={"pattern": _APPROVAL_TOKEN_PATTERN},
    )
    # Compatibility-only assertions. They never establish trusted approval.
    approval_reference: str | None = Field(default=None, min_length=1, max_length=200)
    confirmation: Literal["EXPLICIT_HUMAN_APPROVAL"] | None = None

    @field_validator("approval_token", mode="before")
    @classmethod
    def _token_format(cls, value: object) -> object:
        raw = value.get_secret_value() if isinstance(value, SecretStr) else value
        if not isinstance(raw, str) or not re.fullmatch(_APPROVAL_TOKEN_PATTERN, raw):
            raise ValueError("approval_token must contain exactly 43 URL-safe characters")
        return value

    @field_validator("expires_at")
    @classmethod
    def _timezone_aware(cls, value: datetime) -> datetime:
        return _aware_utc(value)

    @field_validator("allowed_capabilities")
    @classmethod
    def _unique_capabilities(cls, value: list[ActiveCapability]) -> list[ActiveCapability]:
        if len(set(value)) != len(value):
            raise ValueError("allowed_capabilities must not contain duplicates")
        return value


class ActiveAuthorization(ContractModel):
    authorization_id: AuthorizationId
    validation_id: ValidationId
    level: AuthorizationLevel
    target_package: str
    target_process: str
    device_id: str
    session_id: str
    process_identity: str
    candidate_id: CandidateId | None = None
    validation_plan_id: ValidationPlanId | None = None
    intent: IntentBinding | None = None
    allowed_capabilities: list[ActiveCapability] = Field(min_length=1, max_length=4)
    expires_at: datetime
    approval_reference: str = Field(min_length=1, max_length=200)
    confirmation: Literal["EXPLICIT_HUMAN_APPROVAL"]
    approval_provenance: ApprovalProvenance = ApprovalProvenance.LEGACY_UNVERIFIED
    approval_context_hash: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    approval_target_hash: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("expires_at", "created_at")
    @classmethod
    def _timezone_aware(cls, value: datetime) -> datetime:
        return _aware_utc(value)

    @field_validator("target_package")
    @classmethod
    def _package(cls, value: str) -> str:
        return validate_package_name(value)

    @field_validator("target_process")
    @classmethod
    def _process(cls, value: str) -> str:
        return validate_process_name(value)

    @field_validator("device_id")
    @classmethod
    def _device(cls, value: str) -> str:
        return validate_serial(value)

    @field_validator("session_id")
    @classmethod
    def _session(cls, value: str) -> str:
        return validate_session_id(value)

    @field_validator("process_identity")
    @classmethod
    def _identity(cls, value: str) -> str:
        if not value or len(value) > 80:
            raise ValueError("process_identity is required and bounded to 80 characters")
        return value


class ActiveValidationProbeObservation(ContractModel):
    type: Literal["active_validation_probe"]
    validation_id: ValidationId
    task_id: str = Field(pattern=r"^TASK_[a-f0-9]{32}$")
    session_id: str
    action: ActiveCapability
    parameters: dict[str, JsonScalar] = Field(default_factory=dict)
    active_dispatch: Literal[False] = False
    app_state_mutation: Literal[False] = False


class ActiveScriptArtifact(ContractModel):
    artifact_id: ArtifactId
    script_id: str = Field(pattern=r"^SCR_[a-f0-9]{32}$")
    validation_id: ValidationId
    candidate_id: CandidateId | None = None
    validation_plan_id: ValidationPlanId | None = None
    session_id: str
    target: TaskTarget
    capabilities: list[ActiveCapability] = Field(min_length=1, max_length=4)
    source: str = Field(min_length=1, max_length=131_072)
    script_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    purpose: str = Field(min_length=1, max_length=500)
    expected_observations: list[str] = Field(default_factory=list, max_length=8)
    metadata: dict[str, JsonScalar] = Field(default_factory=dict)
    status: ScriptArtifactStatus = ScriptArtifactStatus.REGISTERED
    execution_id: str | None = Field(default=None, pattern=r"^EXE_[a-f0-9]{32}$")
    registered_at: datetime = Field(default_factory=utc_now)

    @field_validator("session_id")
    @classmethod
    def _session(cls, value: str) -> str:
        return validate_session_id(value)

    @model_validator(mode="after")
    def _hash_matches_source(self):
        if self.script_hash != compute_script_hash(self.source):
            raise ValueError("script_hash does not match the registered source")
        return self


class ActiveValidation(ContractModel):
    intent: IntentBinding | None = None
    file_access_fixture: FileAccessFixtureBinding | None = None
    validation_id: ValidationId
    analysis_task_id: AnalysisTaskId
    candidate_id: CandidateId | None = None
    validation_plan_id: ValidationPlanId | None = None
    target_package: str
    target_process: str
    device_id: str
    session_id: str
    target: TaskTarget
    authorization: ActiveAuthorization | None = None
    validation_type: ActiveValidationType
    execution_policy: ActiveExecutionPolicy
    requested_actions: list[ActiveValidationAction] = Field(min_length=1, max_length=8)
    allowed_capabilities: list[ActiveCapability] = Field(min_length=1, max_length=4)
    script_artifact: ActiveScriptArtifact
    runtime_task_id: str = Field(pattern=r"^TASK_[a-f0-9]{32}$")
    execution_timeout: float | None = Field(default=None, gt=0.1, le=30.0)
    execution_id: str | None = Field(default=None, pattern=r"^EXE_[a-f0-9]{32}$")
    status: ActiveValidationStatus = ActiveValidationStatus.PENDING_AUTHORIZATION
    cancellation_requested: bool = False
    evidence_refs: list[str] = Field(default_factory=list, max_length=32)
    observation_refs: list[str] = Field(default_factory=list, max_length=32)
    failure_reason: str | None = Field(default=None, max_length=1000)
    limitations: list[str] = Field(default_factory=list, max_length=32)
    operation_may_still_be_running: bool = False
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    started_at: datetime | None = None
    finished_at: datetime | None = None

    @field_validator("target_package")
    @classmethod
    def _package(cls, value: str) -> str:
        return validate_package_name(value)

    @field_validator("target_process")
    @classmethod
    def _process(cls, value: str) -> str:
        return validate_process_name(value)

    @field_validator("device_id")
    @classmethod
    def _device(cls, value: str) -> str:
        return validate_serial(value)

    @field_validator("session_id")
    @classmethod
    def _session(cls, value: str) -> str:
        return validate_session_id(value)


class ActiveExecutionResult(ContractModel):
    intent: IntentDispatchObservation | None = None
    validation_id: ValidationId
    task_id: str | None = Field(default=None, pattern=r"^TASK_[a-f0-9]{32}$")
    execution_id: str | None = Field(default=None, pattern=r"^EXE_[a-f0-9]{32}$")
    script_hash: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    target_package: str
    device_id: str
    session_id: str
    started_at: datetime | None = None
    finished_at: datetime | None = None
    execution_status: ActiveValidationStatus
    task_status: TaskStatus | None = None
    script_status: ScriptExecutionStatus | None = None
    evidence_chain_status: EvidenceChainStatus
    evidence_refs: list[str] = Field(default_factory=list, max_length=32)
    observation_refs: list[str] = Field(default_factory=list, max_length=32)
    failure_reason: str | None = Field(default=None, max_length=1000)
    limitations: list[str] = Field(default_factory=list, max_length=32)
    security_outcome: Literal["NOT_EVALUATED"] = "NOT_EVALUATED"
    business_outcome_verified: Literal[False] = False
    operation_may_still_be_running: bool = False


class ActiveValidationResponse(ContractModel):
    validation: ActiveValidation
    execution: ActiveExecutionResult
    runtime_result: TaskResult | None = None

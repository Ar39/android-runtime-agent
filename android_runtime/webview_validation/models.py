"""Candidate, Plan, Capability and Result contracts for boundary validation."""

from datetime import datetime
from typing import Literal

from pydantic import Field

from ..active.models import FileAccessFixtureBinding
from ..models import ContractModel, utc_now
from ..webview_assessment.models import PostureObservation

CAPABILITIES = Literal[
    "WEBVIEW_BRIDGE_REGISTRATION_VALIDATION", "WEBVIEW_FILE_ACCESS_BOUNDARY_VALIDATION",
    "WEBVIEW_MIXED_CONTENT_VALIDATION", "WEBVIEW_NAVIGATION_BOUNDARY_VALIDATION",
]


class ValidationTargetBinding(ContractModel):
    device_id: str
    package_name: str
    apk_sha256: str
    session_id: str
    process_identity: str
    dispatch_id: str


class ArtifactBinding(ContractModel):
    artifact_id: str
    script_hash: str
    execution_id: str | None = None


class WebViewValidationCandidate(ContractModel):
    candidate_id: str
    assessment_id: str
    execution_id: str
    device_id: str
    package_name: str
    apk_sha256: str
    activity_instance_id: str
    webview_instance_id: str
    navigation_context: list[PostureObservation] = Field(default_factory=list)
    validation_category: CAPABILITIES
    observed_evidence_refs: list[str] = Field(min_length=1)
    risk_level: Literal["INFO", "LOW", "MEDIUM", "HIGH"]
    confidence: Literal["HIGH", "MEDIUM", "LOW"]
    limitations: list[str] = Field(default_factory=list)
    runtime_candidate_id: str
    runtime_plan_id: str
    source_webview_instance_id: str | None = None
    source_activity_instance_id: str | None = None


class AuthorizationRequirement(ContractModel):
    operator_approval: Literal[True] = True
    one_time_token: Literal[True] = True
    max_ttl_seconds: Literal[600] = 600
    worker_reauthorization: Literal[True] = True


class WebViewValidationPlan(ContractModel):
    plan_id: str
    candidate_id: str
    validation_capability: CAPABILITIES
    target_binding: ValidationTargetBinding
    required_authorization: AuthorizationRequirement
    registered_script_artifact: ArtifactBinding
    expected_observations: list[str]
    timeout: float = Field(gt=0.1, le=5)
    evidence_requirements: list[str]
    success_criteria: list[str]
    failure_criteria: list[str]
    stop_conditions: list[str]
    runtime_validation_id: str
    runtime_candidate_id: str
    runtime_plan_id: str
    activity_class: str | None = None
    navigation_context_required: Literal[False] = False
    file_access_fixture: FileAccessFixtureBinding | None = None
    created_at: datetime = Field(default_factory=utc_now)


class WebViewValidationResult(ContractModel):
    assessment_id: str
    candidate_id: str
    plan_id: str
    validation_capability: CAPABILITIES
    status: Literal["VERIFIED", "NOT_REPRODUCED", "NEED_MORE_EVIDENCE", "BLOCKED", "UNSUPPORTED", "ERROR", "PARTIAL"]
    target: ValidationTargetBinding
    script_artifact: ArtifactBinding
    observations: list[PostureObservation] = Field(default_factory=list)
    evidence_refs: list[str]
    verification_checks: dict[str, bool]
    limitations: list[str]
    source: Literal["UNIT_TEST", "INTEGRATION_TEST", "SIMULATED", "DEVICE_PREFLIGHT", "DEVICE_LIVE"]
    security_outcome: Literal["NOT_EVALUATED"] = "NOT_EVALUATED"
    vulnerability_verified: Literal[False] = False
    business_outcome_verified: Literal[False] = False
    created_at: datetime = Field(default_factory=utc_now)


class CapabilityDescriptor(ContractModel):
    capability_id: CAPABILITIES
    supported_platform: Literal["ANDROID"] = "ANDROID"
    supported_android_versions: str
    required_hooks: list[str]
    required_observations: list[str]
    allowed_actions: list[str]
    forbidden_actions: list[str]
    required_authorization: AuthorizationRequirement
    timeout_limit: float
    evidence_schema: str
    verification_rules: list[str]
    executable_this_phase: bool
    unsupported_reason: str | None = None


class RuntimeWebViewCorrelation(ContractModel):
    status: Literal["VERIFIED", "NEED_MORE_EVIDENCE", "BLOCKED"]
    source_webview_instance_id: str
    source_activity_instance_id: str
    current_webview_instance_id: str | None = None
    current_activity_instance_id: str | None = None
    execution_id: str
    dispatch_id: str
    candidate_instance_ids: list[str] = Field(default_factory=list)
    matched_instance_ids: list[str] = Field(default_factory=list)
    reason: str


class FileAccessEvidence(ContractModel):
    evidence_id: str
    evidence_ref: str
    execution_id: str
    dispatch_id: str
    device_id: str
    package_name: str
    apk_sha256: str
    session_id: str
    process_id: int
    process_identity: str
    candidate_id: str
    plan_id: str
    runtime_candidate_id: str
    runtime_plan_id: str
    script_artifact_id: str
    runtime_webview_instance_id: str
    runtime_activity_instance_id: str
    fixture_id: str
    scenario: str
    request_id: str
    canary_id: str
    resource_uri: str | None
    request_uri: str | None
    source_origin: str | None
    target_origin: str | None
    access_type: Literal["FILE", "CONTENT"]
    access_attempted: bool
    access_observed: bool
    access_result: Literal["ATTEMPTED", "ALLOWED", "DENIED", "NOT_OBSERVED", "ERROR"]
    observation_scope: Literal["WEBVIEW_REQUEST", "APP_PROCESS_ONLY", "RENDERER", "CALLBACK", "LIFECYCLE"]
    observed_content_hash: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    source_process: dict | None = None
    observation_timestamp: datetime | None = None
    renderer_result: Literal["ALLOWED", "DENIED"] | None = None
    hook_identity: str | None = None
    callback_content_independently_verified: bool = False
    timestamp: datetime
    event_monotonic_ms: int = Field(ge=0)
    evidence_source: Literal["RAW_FRIDA_MESSAGE"] = "RAW_FRIDA_MESSAGE"
    confidence: Literal["HIGH", "MEDIUM", "LOW"]
    limitations: list[str] = Field(default_factory=list)


class FileAccessBoundaryResult(ContractModel):
    assessment_id: str
    candidate_id: str
    plan_id: str
    validation_capability: Literal["WEBVIEW_FILE_ACCESS_BOUNDARY_VALIDATION"]
    status: Literal[
        "ACCESS_ALLOWED", "ACCESS_DENIED", "ACCESS_ATTEMPTED", "ACCESS_NOT_OBSERVED",
        "INSUFFICIENT_EVIDENCE", "BLOCKED", "UNSUPPORTED", "NOT_REPRODUCED",
    ]
    expected_access: Literal["ACCESS_ALLOWED", "ACCESS_DENIED", "NO_ACCESS_EXPECTED"]
    access_attempted: bool = False
    access_observed: bool = False
    boundary_violation: bool = False
    configuration_posture: dict[str, bool | None]
    configuration_risk: Literal["NONE", "CONFIGURATION_RISK"]
    renderer_evidence_status: Literal["VERIFIED", "UNAVAILABLE"]
    request_id: str | None
    cleanup_status: Literal["NOT_REQUIRED", "PENDING", "COMPLETE", "FAILED"]
    platform_behavior_only: Literal[True] = True
    target: ValidationTargetBinding
    script_artifact: ArtifactBinding
    fixture: FileAccessFixtureBinding | None
    observations: list[FileAccessEvidence]
    evidence_refs: list[str]
    verification_checks: dict[str, bool]
    limitations: list[str]
    source: Literal["UNIT_TEST", "INTEGRATION_TEST", "SIMULATED", "DEVICE_PREFLIGHT", "DEVICE_LIVE"]
    security_outcome: Literal[
        "BOUNDARY_VIOLATION_VERIFIED", "NO_BOUNDARY_VIOLATION_OBSERVED", "NOT_EVALUATED",
    ]
    vulnerability_verified: Literal[False] = False
    created_at: datetime = Field(default_factory=utc_now)

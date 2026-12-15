"""Contracts for configuration observations, not exploit verdicts."""

from datetime import datetime
from typing import Literal

from pydantic import Field

from ..models import ContractModel


class PostureObservation(ContractModel):
    observation_type: Literal["SETTING", "DEBUGGING", "INTERFACE", "NAVIGATION"]
    property: str
    observed_value: bool | int | str | None
    collection_status: Literal["OBSERVED", "UNSUPPORTED", "UNAVAILABLE", "ERROR"]
    error: str | None = None
    source_method: str
    webview_instance_id: str | None
    activity_instance_id: str | None
    dispatch_id: str
    timestamp: datetime
    event_monotonic_ms: int | None
    evidence_ref: str
    scope: Literal["TARGET_ACTIVITY", "PROCESS_GLOBAL", "PROCESS_LEVEL"]
    interface_event: Literal["REGISTERED", "REMOVED"] | None = None
    interface_class: str | None = None
    interface_name: str | None = None
    url_parse_status: Literal["PARSED", "INVALID", "UNAVAILABLE"] | None = None
    url_scheme: str | None = None
    url_host: str | None = None
    is_https: bool | None = None
    is_file: bool | None = None
    is_content: bool | None = None


class PostureFinding(ContractModel):
    finding_id: str
    rule_id: str
    finding_type: Literal["CAPABILITY_STATE", "CONFIGURATION_RISK", "EXPOSURE_OBSERVATION"]
    severity: Literal["INFO", "LOW", "MEDIUM", "HIGH"]
    confidence: Literal["HIGH", "MEDIUM", "LOW"]
    title: str
    description: str
    evidence_refs: list[str] = Field(min_length=1)
    reasoning: str
    limitations: list[str]
    remediation: str
    webview_instance_id: str | None
    activity_instance_id: str | None
    vulnerability_verified: Literal[False] = False


class WebViewInstanceSummary(ContractModel):
    webview_instance_id: str
    activity_instance_id: str
    collection_status: Literal["COMPLETE", "PARTIAL"]
    evidence_refs: list[str]


class WebViewPostureAssessment(ContractModel):
    assessment_id: str
    task_id: str
    execution_id: str
    validation_id: str
    device_id: str | None = None
    package_name: str | None = None
    apk_sha256: str | None = None
    session_id: str
    candidate_id: str
    plan_id: str
    dispatch_id: str
    script_artifact_id: str
    script_hash: str
    observed_at: datetime
    assessment_status: Literal["COMPLETE", "PARTIAL", "BLOCKED", "FAILED"]
    instances: list[WebViewInstanceSummary]
    observations: list[PostureObservation]
    findings: list[PostureFinding]
    limitations: list[str]
    evidence_refs: list[str]
    independent_evidence_valid: bool
    source: Literal["UNIT_TEST", "INTEGRATION_TEST", "SIMULATED", "DEVICE_LIVE"] = "SIMULATED"
    security_outcome: Literal["NOT_EVALUATED"] = "NOT_EVALUATED"
    business_outcome_verified: Literal[False] = False

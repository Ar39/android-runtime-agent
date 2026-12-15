"""Contracts for configuration observations, not exploit verdicts."""

from datetime import datetime
import re
from typing import Literal

from pydantic import Field

from ..models import ContractModel


IDENTITY_PATTERNS = {
    "task_id": r"TASK_[a-f0-9]{32}", "execution_id": r"EXE_[a-f0-9]{32}",
    "validation_id": r"VAL_[a-f0-9]{32}", "session_id": r"SES_[a-f0-9]{32}",
    "candidate_id": r"CAND_[a-f0-9]{24}", "plan_id": r"IVP_[a-f0-9]{24}",
    "dispatch_id": r"DSP_[a-f0-9]{32}", "script_artifact_id": r"ASA_[a-f0-9]{32}",
}


def verified_identity_errors(identity) -> list[str]:
    if not isinstance(identity, dict):
        return ["Verified Identity must be an object"]
    errors = []
    for field, pattern in IDENTITY_PATTERNS.items():
        value = identity.get(field)
        if not isinstance(value, str) or re.fullmatch(pattern, value) is None:
            errors.append(f"{field} is missing or has an invalid format")
    for field in ("device_id", "package_name"):
        value = identity.get(field)
        if not isinstance(value, str) or not value or value.strip() != value:
            errors.append(f"{field} is missing or invalid")
    for field in ("apk_sha256", "script_hash"):
        value = identity.get(field)
        if not isinstance(value, str) or re.fullmatch(r"[a-f0-9]{64}", value) is None:
            errors.append(f"{field} must be a 64-character lowercase SHA-256")
    return errors


class PostureObservation(ContractModel):
    observation_type: Literal["SETTING", "DEBUGGING", "INTERFACE", "NAVIGATION"]
    property: str
    observed_value: bool | int | str | None
    collection_status: Literal["OBSERVED", "UNSUPPORTED", "UNAVAILABLE", "ERROR"]
    error: str | None = None
    source_method: str
    webview_instance_id: str | None
    activity_instance_id: str | None
    dispatch_id: str | None = None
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
    task_id: str | None = None
    execution_id: str | None = None
    validation_id: str | None = None
    device_id: str | None = None
    package_name: str | None = None
    apk_sha256: str | None = None
    session_id: str | None = None
    candidate_id: str | None = None
    plan_id: str | None = None
    dispatch_id: str | None = None
    script_artifact_id: str | None = None
    script_hash: str | None = None
    observed_at: datetime
    assessment_status: Literal["COMPLETE", "PARTIAL", "BLOCKED", "FAILED"]
    identity_status: Literal["VERIFIED", "UNRESOLVED"] = "VERIFIED"
    instances: list[WebViewInstanceSummary]
    observations: list[PostureObservation]
    findings: list[PostureFinding]
    limitations: list[str]
    evidence_refs: list[str]
    independent_evidence_valid: bool
    source: Literal["UNIT_TEST", "INTEGRATION_TEST", "SIMULATED", "DEVICE_LIVE"] = "SIMULATED"
    security_outcome: Literal["NOT_EVALUATED"] = "NOT_EVALUATED"
    business_outcome_verified: Literal[False] = False

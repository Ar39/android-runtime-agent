"""Strict offline Candidate, Risk Assessment, and Validation Plan contracts."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from ..models import ContractModel, utc_now
from ..tasks.models import TaskTarget
from ..validation import validate_package_name, validate_session_id
from ..webview.models import FindingConfidence
from .models import IntentComponentType, IntentDeliveryStage, IntentExtrasSnapshot, IntentUriSnapshot

TaskRef = Annotated[str, Field(pattern=r"^TASK_[a-f0-9]{32}$")]
ObservationRef = Annotated[str, Field(pattern=r"^OBS_[a-f0-9]{32}$")]
ComponentRef = Annotated[str, Field(pattern=r"^CMP_[a-f0-9]{24}$")]
RouteRef = Annotated[str, Field(pattern=r"^DLR_[a-f0-9]{24}$")]


class CandidateCorrelationStatus(str, Enum):
    MATCHED = "matched"
    PARTIAL_MATCH = "partial_match"
    UNMATCHED = "unmatched"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    AMBIGUOUS = "ambiguous"


class IntentAnalysisStatus(str, Enum):
    ANALYZED = "ANALYZED"
    PARTIAL = "PARTIAL"
    BLOCKED = "BLOCKED"
    NEEDS_REVIEW = "NEEDS_REVIEW"


class IntentRiskLevel(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class IntentValidationPlanStatus(str, Enum):
    READY = "READY"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    BLOCKED = "BLOCKED"


class IntentRiskReason(ContractModel):
    code: str = Field(min_length=1, max_length=80)
    message: str = Field(min_length=1, max_length=1000)
    supporting_evidence_refs: list[str] = Field(default_factory=list, max_length=32)
    supporting_evidence_refs_truncated: int = Field(default=0, ge=0)
    missing_evidence: list[str] = Field(default_factory=list, max_length=32)


class IntentRiskAssessment(ContractModel):
    risk_level: IntentRiskLevel
    risk_reasons: list[IntentRiskReason] = Field(default_factory=list, max_length=32)
    confidence: FindingConfidence
    evidence_refs: list[str] = Field(default_factory=list, max_length=64)
    missing_evidence: list[str] = Field(default_factory=list, max_length=32)


class IntentObservedEndpoint(ContractModel):
    package_name: str | None = None
    component_name: str | None = None
    status: Literal["REPORTED", "UNAVAILABLE", "UNVERIFIED"]
    verified: Literal[False] = False
    evidence_refs: list[str] = Field(default_factory=list, max_length=32)
    evidence_refs_truncated: int = Field(default=0, ge=0)

    @field_validator("package_name")
    @classmethod
    def _package(cls, value: str | None) -> str | None:
        return validate_package_name(value) if value is not None else None


class IntentValidationInput(ContractModel):
    source: Literal["SURFACE", "OBSERVATION"]
    route_id: RouteRef | None = None
    observation_id: ObservationRef | None = None
    action: str | None = Field(default=None, max_length=255)
    categories: list[str] | None = Field(default=None, max_length=32)
    data_uri: IntentUriSnapshot | None = None
    path_prefix: str | None = Field(default=None, max_length=4096)
    path_pattern: str | None = Field(default=None, max_length=4096)
    parameter_names: list[str] = Field(default_factory=list, max_length=64)
    parameter_names_status: Literal["DECLARED", "NOT_DECLARED", "UNAVAILABLE"] = "UNAVAILABLE"
    extras: IntentExtrasSnapshot | None = None

    @model_validator(mode="after")
    def _source_reference(self):
        if self.source == "SURFACE" and self.route_id is None and self.observation_id is None:
            raise ValueError("a Surface validation input needs a route or observation reference")
        if self.source == "OBSERVATION" and self.observation_id is None:
            raise ValueError("an Observation validation input needs observation_id")
        return self


class IntentValidationPlan(ContractModel):
    plan_id: str = Field(pattern=r"^IVP_[a-f0-9]{24}$")
    candidate_id: str = Field(pattern=r"^CAND_[a-f0-9]{24}$")
    objective: str = Field(min_length=1, max_length=500)
    preconditions: list[str] = Field(default_factory=list, max_length=32)
    test_inputs: list[IntentValidationInput] = Field(default_factory=list, max_length=16)
    test_inputs_truncated: int = Field(default=0, ge=0)
    test_inputs_unavailable_reasons: list[str] = Field(default_factory=list, max_length=16)
    validation_steps: list[str] = Field(default_factory=list, max_length=32)
    expected_secure_behavior: str = Field(min_length=1, max_length=1000)
    potential_security_impact: str = Field(min_length=1, max_length=1000)
    required_permissions: list[str] = Field(default_factory=list, max_length=16)
    evidence_to_collect: list[str] = Field(default_factory=list, max_length=32)
    safety_constraints: list[str] = Field(min_length=1, max_length=32)
    priority: IntentRiskLevel
    confidence: FindingConfidence
    blocked_reasons: list[str] = Field(default_factory=list, max_length=32)
    status: IntentValidationPlanStatus
    evidence_refs: list[str] = Field(default_factory=list, max_length=64)
    evidence_refs_truncated: int = Field(default=0, ge=0)
    llm_suggestions: list[str] = Field(default_factory=list, max_length=16)
    created_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def _blocked_state_is_consistent(self):
        if self.status == IntentValidationPlanStatus.READY and (
            self.blocked_reasons
            or self.test_inputs_truncated
            or self.test_inputs_unavailable_reasons
            or self.evidence_refs_truncated
        ):
            raise ValueError("a READY Validation Plan must have complete inputs, evidence, and no blocked_reasons")
        if self.status == IntentValidationPlanStatus.READY and self.test_inputs_truncated:
            raise ValueError("a READY Validation Plan cannot have truncated test_inputs")
        if self.status == IntentValidationPlanStatus.READY and self.test_inputs_unavailable_reasons:
            raise ValueError("a READY Validation Plan cannot have unavailable test input evidence")
        if self.status != IntentValidationPlanStatus.BLOCKED and not self.evidence_refs:
            raise ValueError("a non-BLOCKED Validation Plan requires evidence_refs")
        return self


class IntentSecurityCandidate(IntentRiskAssessment):
    candidate_id: str = Field(pattern=r"^CAND_[a-f0-9]{24}$")
    package_name: str | None
    component_name: str | None = None
    component_type: IntentComponentType | None = None
    intent_surface_id: TaskRef | None = None
    surface_task_ids: list[TaskRef] = Field(default_factory=list, max_length=8)
    observation_task_ids: list[TaskRef] = Field(default_factory=list, max_length=16)
    observation_ids: list[ObservationRef] = Field(default_factory=list, max_length=64)
    observation_ids_truncated: int = Field(default=0, ge=0)
    component_id: ComponentRef | None = None
    route_ids: list[RouteRef] = Field(default_factory=list, max_length=64)
    route_ids_truncated: int = Field(default=0, ge=0)
    schemes: list[str] | None = Field(default=None, max_length=16)
    schemes_truncated: int = Field(default=0, ge=0)
    hosts: list[str] | None = Field(default=None, max_length=32)
    hosts_truncated: int = Field(default=0, ge=0)
    paths: list[str] | None = Field(default=None, max_length=32)
    paths_truncated: int = Field(default=0, ge=0)
    actions: list[str] | None = Field(default=None, max_length=32)
    actions_truncated: int = Field(default=0, ge=0)
    categories: list[str] | None = Field(default=None, max_length=32)
    categories_truncated: int = Field(default=0, ge=0)
    exported_status: bool | None = None
    permission_requirement: str | None = Field(default=None, max_length=255)
    permission_protection_level: str | None = Field(default=None, max_length=128)
    observed_source: IntentObservedEndpoint | None = None
    observed_destination: IntentObservedEndpoint | None = None
    surface_evidence_refs: list[str] = Field(default_factory=list, max_length=32)
    surface_evidence_refs_truncated: int = Field(default=0, ge=0)
    observation_evidence_refs: list[str] = Field(default_factory=list, max_length=64)
    observation_evidence_refs_truncated: int = Field(default=0, ge=0)
    evidence_refs_truncated: int = Field(default=0, ge=0)
    correlation_status: CandidateCorrelationStatus
    match_reasons: list[str] = Field(default_factory=list, max_length=32)
    match_reasons_truncated: int = Field(default=0, ge=0)
    mismatch_reasons: list[str] = Field(default_factory=list, max_length=32)
    mismatch_reasons_truncated: int = Field(default=0, ge=0)
    analysis_status: IntentAnalysisStatus
    missing_evidence_truncated: int = Field(default=0, ge=0)
    delivery_verified: bool = False
    business_outcome_verified: Literal[False] = False

    @field_validator("package_name")
    @classmethod
    def _package(cls, value: str | None) -> str | None:
        return validate_package_name(value) if value is not None else None

    @field_validator("surface_task_ids", "observation_task_ids", "observation_ids", "route_ids")
    @classmethod
    def _unique_ids(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("candidate references must be unique")
        return value

    @model_validator(mode="after")
    def _evidence_is_required_for_analysis(self):
        if self.analysis_status != IntentAnalysisStatus.BLOCKED and not self.evidence_refs:
            raise ValueError("a non-BLOCKED Candidate requires evidence_refs")
        if self.delivery_verified and (
            self.correlation_status != CandidateCorrelationStatus.MATCHED
            or self.analysis_status == IntentAnalysisStatus.BLOCKED
        ):
            raise ValueError("delivery verification requires an unblocked unique MATCHED Candidate")
        if self.delivery_verified and self.business_outcome_verified:
            raise ValueError("delivery evidence cannot prove business outcome")
        return self


class IntentCandidateNarrative(ContractModel):
    """Narrative-only LLM suggestions; facts and verdicts are not accepted here."""

    summary: str | None = Field(default=None, max_length=1000)
    risk_explanation: str | None = Field(default=None, max_length=2000)
    objective: str | None = Field(default=None, max_length=500)
    suggested_steps: list[str] = Field(default_factory=list, max_length=16)

    @field_validator("suggested_steps")
    @classmethod
    def _bounded_steps(cls, value: list[str]) -> list[str]:
        if any(not item.strip() or len(item) > 500 for item in value):
            raise ValueError("suggested_steps must be non-empty and bounded")
        return value


class IntentCandidateAnalysisParameters(ContractModel):
    surface_task_ids: list[TaskRef] = Field(default_factory=list, max_length=8)
    observation_task_ids: list[TaskRef] = Field(default_factory=list, max_length=16)
    narrative: IntentCandidateNarrative | None = None
    max_candidates: int = Field(default=64, ge=1, le=128)

    @model_validator(mode="after")
    def _source_is_present_and_unique(self):
        if not self.surface_task_ids and not self.observation_task_ids:
            raise ValueError("at least one Surface or Observation Task is required")
        if len(set(self.surface_task_ids)) != len(self.surface_task_ids):
            raise ValueError("surface_task_ids must be unique")
        if len(set(self.observation_task_ids)) != len(self.observation_task_ids):
            raise ValueError("observation_task_ids must be unique")
        return self


class IntentCandidateAnalysisResult(ContractModel):
    analysis_task_id: TaskRef
    session_id: str
    target: TaskTarget
    package_name: str
    candidates: list[IntentSecurityCandidate] = Field(default_factory=list, max_length=128)
    validation_plans: list[IntentValidationPlan] = Field(default_factory=list, max_length=128)
    analysis_status: IntentAnalysisStatus
    limitations: list[str] = Field(default_factory=list, max_length=64)
    limitations_truncated: int = Field(default=0, ge=0)
    surface_task_ids: list[TaskRef] = Field(default_factory=list, max_length=8)
    observation_task_ids: list[TaskRef] = Field(default_factory=list, max_length=16)
    evidence_refs: list[str] = Field(default_factory=list, max_length=64)
    evidence_refs_truncated: int = Field(default=0, ge=0)
    source_observation_count: int = Field(default=0, ge=0)
    analyzed_observation_count: int = Field(default=0, ge=0)
    candidates_truncated: int = Field(default=0, ge=0)
    plans_truncated: int = Field(default=0, ge=0)
    narrative_notes: list[str] = Field(default_factory=list, max_length=16)
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("session_id")
    @classmethod
    def _session(cls, value: str) -> str:
        return validate_session_id(value)

    @field_validator("package_name")
    @classmethod
    def _package(cls, value: str | None) -> str | None:
        return validate_package_name(value) if value is not None else None

    @model_validator(mode="after")
    def _counts_and_references(self):
        if self.analyzed_observation_count > self.source_observation_count:
            raise ValueError("analyzed_observation_count exceeds source_observation_count")
        if self.candidates_truncated < 0 or self.plans_truncated < 0:
            raise ValueError("truncation counts cannot be negative")
        candidate_ids = {item.candidate_id for item in self.candidates}
        if any(plan.candidate_id not in candidate_ids for plan in self.validation_plans):
            raise ValueError("every Validation Plan must reference a retained Candidate")
        return self

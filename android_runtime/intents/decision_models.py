"""Strict contracts for Intent Agent Decisions, Proposals, and Evaluation."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Annotated, Any, Literal

from pydantic import Field, field_validator, model_validator

from ..models import ContractModel, utc_now
from ..tasks.models import TaskResult, TaskStatus, TaskTarget
from ..validation import validate_package_name, validate_session_id
from ..webview.models import FindingConfidence
from .candidate_models import IntentRiskLevel, ObservationRef, TaskRef

CandidateRef = Annotated[str, Field(pattern=r"^CAND_[a-f0-9]{24}$")]
PlanRef = Annotated[str, Field(pattern=r"^IVP_[a-f0-9]{24}$")]
DecisionRef = Annotated[str, Field(pattern=r"^DEC_[a-f0-9]{24}$")]
ProposalRef = Annotated[str, Field(pattern=r"^PRP_[a-f0-9]{24}$")]
EvaluationRef = Annotated[str, Field(pattern=r"^EVA_[a-f0-9]{24}$")]


class IntentDecisionAction(str, Enum):
    ACCEPT_FOR_VALIDATION = "ACCEPT_FOR_VALIDATION"
    NEED_MORE_EVIDENCE = "NEED_MORE_EVIDENCE"
    DEFER = "DEFER"
    REJECT = "REJECT"
    BLOCKED = "BLOCKED"


class IntentLLMStatus(str, Enum):
    NOT_USED = "NOT_USED"
    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"
    UNAVAILABLE = "UNAVAILABLE"


class IntentProposalTaskType(str, Enum):
    OBSERVATION = "INTENT_RUNTIME_OBSERVATION"
    CANDIDATE_ANALYSIS = "INTENT_CANDIDATE_ANALYSIS"


class IntentProposalStatus(str, Enum):
    CREATED = "CREATED"
    READY = "READY"
    BLOCKED = "BLOCKED"
    SUBMITTED = "SUBMITTED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class IntentValidationEventType(str, Enum):
    PLAN_CREATED = "PLAN_CREATED"
    TASK_SUBMITTED = "TASK_SUBMITTED"
    TASK_STARTED = "TASK_STARTED"
    INVOCATION_SENT = "INVOCATION_SENT"
    DESTINATION_RECEIVED = "DESTINATION_RECEIVED"
    DESTINATION_PROCESSING = "DESTINATION_PROCESSING"
    SECURITY_BEHAVIOR_OBSERVED = "SECURITY_BEHAVIOR_OBSERVED"
    BUSINESS_OUTCOME_VERIFIED = "BUSINESS_OUTCOME_VERIFIED"


class IntentSecurityOutcome(str, Enum):
    NOT_EVALUATED = "NOT_EVALUATED"
    INCONCLUSIVE = "INCONCLUSIVE"
    CONFIRMED = "CONFIRMED"


class IntentDecisionSuggestion(ContractModel):
    decision: IntentDecisionAction
    reasoning: list[str] = Field(default_factory=list, max_length=16)

    @field_validator("reasoning")
    @classmethod
    def _bounded_reasoning(cls, value: list[str]) -> list[str]:
        if any(not item.strip() or len(item) > 500 for item in value):
            raise ValueError("suggestion reasoning must be non-empty and bounded")
        return value


class IntentAgentDecision(ContractModel):
    decision_id: DecisionRef
    candidate_id: CandidateRef
    analysis_task_id: TaskRef
    decision: IntentDecisionAction
    priority: IntentRiskLevel
    confidence: FindingConfidence
    reasoning: list[str] = Field(default_factory=list, max_length=32)
    supporting_evidence_refs: list[str] = Field(default_factory=list, max_length=64)
    supporting_evidence_refs_truncated: int = Field(default=0, ge=0)
    missing_evidence: list[str] = Field(default_factory=list, max_length=32)
    required_capabilities: list[str] = Field(default_factory=list, max_length=16)
    required_preconditions: list[str] = Field(default_factory=list, max_length=32)
    blocked_reasons: list[str] = Field(default_factory=list, max_length=32)
    llm_status: IntentLLMStatus = IntentLLMStatus.NOT_USED
    created_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def _accepted_decision_has_evidence(self):
        if self.decision == IntentDecisionAction.ACCEPT_FOR_VALIDATION and not self.supporting_evidence_refs:
            raise ValueError("an accepted Decision requires supporting Evidence")
        if self.decision == IntentDecisionAction.ACCEPT_FOR_VALIDATION and self.blocked_reasons:
            raise ValueError("an accepted Decision cannot have blocked_reasons")
        return self


class IntentValidationTaskProposal(ContractModel):
    proposal_id: ProposalRef
    candidate_id: CandidateRef
    decision_id: DecisionRef
    validation_plan_id: PlanRef | None = None
    analysis_task_id: TaskRef
    task_type: IntentProposalTaskType
    target: TaskTarget
    session_id: str
    package_name: str | None = None
    component_name: str | None = None
    required_evidence_refs: list[str] = Field(default_factory=list, max_length=64)
    required_evidence_refs_truncated: int = Field(default=0, ge=0)
    preconditions: list[str] = Field(default_factory=list, max_length=32)
    validation_objective: str = Field(min_length=1, max_length=500)
    safety_constraints: list[str] = Field(min_length=1, max_length=32)
    surface_task_ids: list[TaskRef] = Field(default_factory=list, max_length=8)
    observation_task_ids: list[TaskRef] = Field(default_factory=list, max_length=16)
    parameters: dict[str, Any] = Field(default_factory=dict)
    runtime_task_id: TaskRef
    status: IntentProposalStatus = IntentProposalStatus.CREATED
    failure_reason: str | None = Field(default=None, max_length=1000)
    result_evidence_refs: list[str] = Field(default_factory=list, max_length=64)
    result_evidence_refs_truncated: int = Field(default=0, ge=0)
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
    def _ready_proposal_is_bound(self):
        if self.status == IntentProposalStatus.READY:
            if not self.required_evidence_refs or not self.package_name or not self.component_name:
                raise ValueError("a READY Proposal requires package, component, and Evidence")
            if not self.validation_plan_id:
                raise ValueError("a READY Proposal requires a Validation Plan")
            if self.failure_reason:
                raise ValueError("a READY Proposal cannot have failure_reason")
        if self.status == IntentProposalStatus.COMPLETED and not self.result_evidence_refs:
            raise ValueError("a COMPLETED Proposal requires result Evidence")
        return self


class IntentValidationEvent(ContractModel):
    event_type: IntentValidationEventType
    task_id: TaskRef
    observation_id: ObservationRef | None = None
    evidence_refs: list[str] = Field(default_factory=list, max_length=64)
    package_name: str | None = None
    component_name: str | None = None
    timestamp: datetime | None = None

    @field_validator("package_name")
    @classmethod
    def _package(cls, value: str | None) -> str | None:
        return validate_package_name(value) if value is not None else None


class IntentValidationEvaluation(ContractModel):
    evaluation_id: EvaluationRef
    proposal_id: ProposalRef
    candidate_id: CandidateRef
    runtime_task_id: TaskRef
    task_status: TaskStatus | None = None
    proposal_status: IntentProposalStatus
    security_outcome: IntentSecurityOutcome
    delivery_verified: bool = False
    business_outcome_verified: Literal[False] = False
    events: list[IntentValidationEvent] = Field(default_factory=list, max_length=128)
    evidence_refs: list[str] = Field(default_factory=list, max_length=64)
    evidence_refs_truncated: int = Field(default=0, ge=0)
    source_task_ids: list[TaskRef] = Field(default_factory=list, max_length=16)
    limitations: list[str] = Field(default_factory=list, max_length=64)
    operation_may_still_be_running: bool = False
    created_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def _confirmed_requires_business_impact(self):
        if self.security_outcome == IntentSecurityOutcome.CONFIRMED and not self.business_outcome_verified:
            raise ValueError("CONFIRMED security outcome requires independently verified business impact")
        if self.delivery_verified and not any(
            item.event_type in {
                IntentValidationEventType.DESTINATION_RECEIVED,
                IntentValidationEventType.DESTINATION_PROCESSING,
            }
            for item in self.events
        ):
            raise ValueError("delivery_verified requires a RECEIVED or PROCESSING event")
        return self


class IntentOrchestrationRequest(ContractModel):
    operation: Literal["PREPARE", "SUBMIT", "EVALUATE"]
    analysis_task_id: TaskRef | None = None
    candidate_id: CandidateRef | None = None
    validation_plan_id: PlanRef | None = None
    proposal_id: ProposalRef | None = None
    suggestion: IntentDecisionSuggestion | None = None

    @model_validator(mode="after")
    def _operation_selectors(self):
        if self.operation == "PREPARE":
            if not self.analysis_task_id or not self.candidate_id or self.proposal_id:
                raise ValueError("PREPARE requires analysis_task_id and candidate_id and forbids proposal_id")
        else:
            if not self.analysis_task_id or not self.candidate_id or not self.proposal_id:
                raise ValueError("SUBMIT/EVALUATE require analysis_task_id, candidate_id, and proposal_id")
            if self.suggestion is not None:
                raise ValueError("suggestion is accepted only during PREPARE")
        return self


class IntentOrchestrationResponse(ContractModel):
    decision: IntentAgentDecision
    proposal: IntentValidationTaskProposal
    evaluation: IntentValidationEvaluation | None = None
    task_result: TaskResult | None = None
    submission_created: bool | None = None

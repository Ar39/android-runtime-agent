"""Deterministic Candidate-to-Decision and Runtime Task Proposal rules."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from typing import Any

from ..tasks.models import RuntimeTask, TaskType
from ..webview.models import FindingConfidence
from .candidate_models import (
    CandidateCorrelationStatus,
    IntentAnalysisStatus,
    IntentCandidateAnalysisResult,
    IntentCandidateNarrative,
    IntentSecurityCandidate,
    IntentValidationPlan,
    IntentValidationPlanStatus,
)
from .decision_models import (
    IntentAgentDecision,
    IntentDecisionAction,
    IntentDecisionSuggestion,
    IntentLLMStatus,
    IntentProposalStatus,
    IntentProposalTaskType,
    IntentValidationTaskProposal,
)


class DecisionInputError(ValueError):
    """The requested Candidate/Plan selectors or input evidence are invalid."""


def _id(prefix: str, material: str) -> str:
    return f"{prefix}_{hashlib.sha256(material.encode('utf-8')).hexdigest()[:24 if prefix != 'TASK' else 32]}"


def _unique(values: list[str]) -> list[str]:
    return list(dict.fromkeys(value for value in values if value))


def _bounded_evidence(values: list[str]) -> tuple[list[str], int]:
    unique = _unique(values)
    return unique[:64], max(0, len(unique) - 64)


def build_runtime_task(proposal: IntentValidationTaskProposal) -> RuntimeTask:
    """Convert only a server-generated Proposal into an existing RuntimeTask."""
    return RuntimeTask(
        task_id=proposal.runtime_task_id,
        task_type=TaskType(proposal.task_type.value),
        session_id=proposal.session_id,
        target=proposal.target,
        parameters=dict(proposal.parameters),
        timeout=30.0,
        metadata={"proposal_id": proposal.proposal_id, "decision_id": proposal.decision_id},
    )


class DecisionEngine:
    def __init__(
        self,
        suggester: Callable[[IntentCandidateAnalysisResult, str], IntentDecisionSuggestion | Mapping[str, Any]] | None = None,
    ) -> None:
        self.suggester = suggester

    @staticmethod
    def _candidate(result: IntentCandidateAnalysisResult, candidate_id: str) -> IntentSecurityCandidate:
        matches = [item for item in result.candidates if item.candidate_id == candidate_id]
        if len(matches) != 1:
            raise DecisionInputError("candidate_id is not present exactly once in the persisted analysis")
        return matches[0]

    @staticmethod
    def _plan(
        result: IntentCandidateAnalysisResult,
        candidate_id: str,
        plan_id: str | None,
    ) -> IntentValidationPlan | None:
        plans = [item for item in result.validation_plans if item.candidate_id == candidate_id]
        if plan_id is not None:
            matches = [item for item in plans if item.plan_id == plan_id]
            if len(matches) != 1:
                raise DecisionInputError("validation_plan_id does not belong to the selected Candidate")
            return matches[0]
        if len(plans) > 1:
            raise DecisionInputError("multiple Validation Plans require an explicit validation_plan_id")
        return plans[0] if plans else None

    @staticmethod
    def _task_type(candidate: IntentSecurityCandidate) -> IntentProposalTaskType:
        if candidate.delivery_verified:
            return IntentProposalTaskType.CANDIDATE_ANALYSIS
        return IntentProposalTaskType.OBSERVATION

    def decide(
        self,
        result: IntentCandidateAnalysisResult,
        candidate_id: str,
        validation_plan_id: str | None = None,
        *,
        session_attached: bool | None = None,
        suggestion: IntentDecisionSuggestion | Mapping[str, Any] | None = None,
    ) -> tuple[IntentAgentDecision, IntentValidationTaskProposal]:
        candidate = self._candidate(result, candidate_id)
        plan = self._plan(result, candidate_id, validation_plan_id)
        decision_id = _id("DEC", f"{result.analysis_task_id}\0{candidate_id}\0{plan.plan_id if plan else ''}")
        task_type = self._task_type(candidate)
        decision_action = IntentDecisionAction.ACCEPT_FOR_VALIDATION
        reasons: list[str] = []
        missing: list[str] = []
        required_preconditions = ["SOURCE_TASKS_SUCCEEDED", "EXACT_SESSION_TARGET", "CANONICAL_EVIDENCE"]
        if task_type == IntentProposalTaskType.OBSERVATION:
            required_preconditions.append("ATTACHED_SESSION")
        required_preconditions.append("NO_ACTIVE_INTENT_DISPATCH")

        if candidate.correlation_status == CandidateCorrelationStatus.AMBIGUOUS:
            decision_action = IntentDecisionAction.DEFER
            reasons.append("Multiple Surface/component attributions remain possible")
        elif candidate.correlation_status == CandidateCorrelationStatus.UNMATCHED:
            decision_action = IntentDecisionAction.REJECT
            reasons.append("The Observation does not match this Surface")
        elif candidate.correlation_status == CandidateCorrelationStatus.INSUFFICIENT_EVIDENCE:
            decision_action = IntentDecisionAction.NEED_MORE_EVIDENCE
            reasons.append("Correlation evidence is insufficient")
        elif candidate.correlation_status == CandidateCorrelationStatus.PARTIAL_MATCH:
            decision_action = IntentDecisionAction.NEED_MORE_EVIDENCE
            reasons.append("Only partial correlation evidence is available")
        elif candidate.analysis_status == IntentAnalysisStatus.BLOCKED:
            decision_action = IntentDecisionAction.BLOCKED
            reasons.append("Candidate analysis is blocked")
        elif candidate.analysis_status == IntentAnalysisStatus.PARTIAL:
            decision_action = IntentDecisionAction.DEFER
            reasons.append("Candidate analysis contains unresolved evidence")
        elif candidate.analysis_status == IntentAnalysisStatus.NEEDS_REVIEW:
            decision_action = IntentDecisionAction.NEED_MORE_EVIDENCE
            reasons.append("Candidate requires additional review evidence")
        elif not candidate.package_name or not candidate.component_name:
            decision_action = IntentDecisionAction.NEED_MORE_EVIDENCE
            missing.append("Destination package or component is unavailable")
        elif candidate.package_name != result.target.package_name:
            decision_action = IntentDecisionAction.BLOCKED
            reasons.append("Candidate destination package differs from the bound analysis target")
        elif not candidate.evidence_refs:
            decision_action = IntentDecisionAction.NEED_MORE_EVIDENCE
            missing.append("Candidate has no supporting Evidence references")
        elif candidate.confidence in {FindingConfidence.LOW, FindingConfidence.UNKNOWN}:
            decision_action = IntentDecisionAction.NEED_MORE_EVIDENCE
            reasons.append("Candidate confidence is insufficient for a validation Proposal")
        elif plan is None:
            decision_action = IntentDecisionAction.NEED_MORE_EVIDENCE
            missing.append("No Validation Plan is associated with the Candidate")
        elif plan.status == IntentValidationPlanStatus.BLOCKED:
            decision_action = IntentDecisionAction.BLOCKED
            reasons.extend(plan.blocked_reasons or ["Validation Plan is blocked"])
        elif plan.status == IntentValidationPlanStatus.NEEDS_REVIEW:
            decision_action = IntentDecisionAction.NEED_MORE_EVIDENCE
            reasons.extend(plan.blocked_reasons or ["Validation Plan requires review"])
        elif plan.test_inputs_truncated or plan.test_inputs_unavailable_reasons or plan.evidence_refs_truncated:
            decision_action = IntentDecisionAction.NEED_MORE_EVIDENCE
            missing.append("Validation Plan inputs or Evidence are incomplete")
        elif not plan.evidence_refs:
            decision_action = IntentDecisionAction.NEED_MORE_EVIDENCE
            missing.append("Validation Plan has no Evidence references")
        elif any(ref not in set(result.evidence_refs) for ref in plan.evidence_refs):
            decision_action = IntentDecisionAction.BLOCKED
            reasons.append("Validation Plan contains an Evidence reference outside the persisted analysis result")
        elif task_type == IntentProposalTaskType.OBSERVATION and not candidate.intent_surface_id:
            decision_action = IntentDecisionAction.BLOCKED
            reasons.append("A unique Surface Task is required for passive Observation")
        elif task_type == IntentProposalTaskType.OBSERVATION and candidate.intent_surface_id not in result.surface_task_ids:
            decision_action = IntentDecisionAction.BLOCKED
            reasons.append("The Candidate Surface Task is outside the persisted analysis result")
        elif task_type == IntentProposalTaskType.OBSERVATION and session_attached is not True:
            decision_action = IntentDecisionAction.BLOCKED
            reasons.append("Passive Observation requires a live ATTACHED Session and Frida attachment")
        elif not (candidate.surface_task_ids or result.surface_task_ids):
            decision_action = IntentDecisionAction.NEED_MORE_EVIDENCE
            missing.append("No successful Surface Task is available for the proposed Runtime Task")

        if decision_action != IntentDecisionAction.ACCEPT_FOR_VALIDATION and not reasons and not missing:
            reasons.append("Candidate does not satisfy deterministic validation preconditions")
        proposal_id = _id("PRP", f"{decision_id}\0{task_type.value}")
        runtime_task_id = _id("TASK", proposal_id)
        surface_ids = candidate.surface_task_ids or list(result.surface_task_ids)
        observation_ids = candidate.observation_task_ids or list(result.observation_task_ids)
        parameters: dict[str, Any]
        if task_type == IntentProposalTaskType.OBSERVATION:
            parameters = {
                "surface_task_id": candidate.intent_surface_id,
                "observation_window_seconds": 5.0,
                "include_current_state": True,
                "capture_values": False,
            }
        else:
            parameters = {
                "surface_task_ids": surface_ids,
                "observation_task_ids": observation_ids,
                "max_candidates": min(128, max(1, len(result.candidates))),
            }
        evidence_refs, evidence_omitted = _bounded_evidence([
            f"task://{result.analysis_task_id}/result",
            *candidate.evidence_refs,
            *(plan.evidence_refs if plan else []),
        ])
        if evidence_omitted:
            reasons.append(f"{evidence_omitted} supporting Evidence refs were omitted by output capacity; canonical analysis Evidence was retained")
        proposal = IntentValidationTaskProposal(
            proposal_id=proposal_id,
            candidate_id=candidate.candidate_id,
            decision_id=decision_id,
            validation_plan_id=plan.plan_id if plan else None,
            analysis_task_id=result.analysis_task_id,
            task_type=task_type,
            target=result.target,
            session_id=result.session_id,
            package_name=candidate.package_name,
            component_name=candidate.component_name,
            required_evidence_refs=evidence_refs,
            required_evidence_refs_truncated=evidence_omitted,
            preconditions=required_preconditions,
            validation_objective=plan.objective if plan else "Review Candidate evidence and missing prerequisites",
            safety_constraints=[
                "NO_ACTIVE_INTENT_DISPATCH",
                "NO_COMPONENT_START",
                "NO_BUSINESS_OUTCOME_INFERENCE",
                "NO_TARGET_OVERRIDE",
                "NO_EVIDENCE_FABRICATION",
                "HUMAN_AUTHORIZATION_REQUIRED_FOR_ACTIVE_VALIDATION",
            ],
            surface_task_ids=surface_ids,
            observation_task_ids=observation_ids,
            parameters=parameters,
            runtime_task_id=runtime_task_id,
            status=IntentProposalStatus.READY if decision_action == IntentDecisionAction.ACCEPT_FOR_VALIDATION else IntentProposalStatus.BLOCKED,
        )
        decision = IntentAgentDecision(
            decision_id=decision_id,
            candidate_id=candidate.candidate_id,
            analysis_task_id=result.analysis_task_id,
            decision=decision_action,
            priority=candidate.risk_level,
            confidence=candidate.confidence,
            reasoning=_unique(reasons) or ["Candidate satisfies the limited deterministic Runtime capability preconditions"],
            supporting_evidence_refs=evidence_refs,
            supporting_evidence_refs_truncated=evidence_omitted,
            missing_evidence=_unique(missing),
            required_capabilities=[task_type.value],
            required_preconditions=required_preconditions,
            blocked_reasons=_unique(reasons) if decision_action != IntentDecisionAction.ACCEPT_FOR_VALIDATION else [],
        )
        if decision_action != IntentDecisionAction.ACCEPT_FOR_VALIDATION:
            proposal.status = IntentProposalStatus.BLOCKED
        self._apply_suggestion(result, candidate_id, suggestion, decision, proposal)
        return decision, proposal

    def _apply_suggestion(
        self,
        result: IntentCandidateAnalysisResult,
        candidate_id: str,
        suggestion: IntentDecisionSuggestion | Mapping[str, Any] | None,
        decision: IntentAgentDecision,
        proposal: IntentValidationTaskProposal,
    ) -> None:
        selected = suggestion
        if selected is None and self.suggester is not None:
            try:
                selected = self.suggester(result, candidate_id)
            except Exception:
                decision.llm_status = IntentLLMStatus.UNAVAILABLE
                decision.missing_evidence = _unique([*decision.missing_evidence, "Optional LLM decision support was unavailable"])
                if decision.decision == IntentDecisionAction.ACCEPT_FOR_VALIDATION:
                    decision.decision = IntentDecisionAction.NEED_MORE_EVIDENCE
                    decision.blocked_reasons = ["LLM decision support was unavailable; deterministic acceptance was downgraded"]
                    proposal.status = IntentProposalStatus.BLOCKED
                return
        if selected is None and self.suggester is not None:
            decision.llm_status = IntentLLMStatus.UNAVAILABLE
            decision.missing_evidence = _unique([*decision.missing_evidence, "Optional LLM decision support returned no usable Decision"])
            if decision.decision == IntentDecisionAction.ACCEPT_FOR_VALIDATION:
                decision.decision = IntentDecisionAction.NEED_MORE_EVIDENCE
                decision.blocked_reasons = ["LLM decision support returned no usable Decision; deterministic acceptance was downgraded"]
                proposal.status = IntentProposalStatus.BLOCKED
            return
        if selected is None:
            return
        try:
            parsed = IntentDecisionSuggestion.model_validate(selected)
        except Exception as exc:
            raise DecisionInputError("The optional LLM Decision suggestion failed strict validation") from exc
        if parsed.decision != decision.decision:
            decision.llm_status = IntentLLMStatus.REJECTED
            difference = (
                f"LLM suggested {parsed.decision.value}, but the Python Decision remains "
                f"{decision.decision.value}; the suggestion was not adopted"
            )
            decision.reasoning = _unique([*decision.reasoning, difference, *parsed.reasoning])
            # Suggestions are explanatory only. They never alter Python's
            # authorization decision, Proposal status, target, or TaskType.
            return
        decision.llm_status = IntentLLMStatus.ACCEPTED
        decision.reasoning = _unique([*decision.reasoning, *parsed.reasoning])

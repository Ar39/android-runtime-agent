from __future__ import annotations

import pytest

from android_runtime.intents.decision_engine import DecisionEngine, DecisionInputError, build_runtime_task
from android_runtime.intents.decision_models import (
    IntentDecisionAction,
    IntentLLMStatus,
    IntentProposalStatus,
    IntentProposalTaskType,
)
from android_runtime.intents.candidate_models import IntentAnalysisStatus
from android_runtime.webview.models import FindingConfidence
from tests.unit.test_intent_candidate_analysis import (
    analyze as candidate_analyze,
    make_observation,
    make_surface,
    partial_surface,
)


def ready_result(**observation_updates):
    return candidate_analyze(
        surface_value=make_surface(exported=True, required_permission="com.example.permission.OPEN"),
        observation_values=[make_observation(**observation_updates)],
    )


def test_delivery_verified_candidate_selects_offline_analysis_with_original_sources():
    result = ready_result()
    candidate = result.candidates[0]
    plan = result.validation_plans[0]
    decision, proposal = DecisionEngine().decide(result, candidate.candidate_id, plan.plan_id)
    assert decision.decision == IntentDecisionAction.ACCEPT_FOR_VALIDATION
    assert proposal.task_type == IntentProposalTaskType.CANDIDATE_ANALYSIS
    assert proposal.status == IntentProposalStatus.READY
    assert proposal.parameters["surface_task_ids"] == result.surface_task_ids
    assert proposal.parameters["observation_task_ids"] == result.observation_task_ids
    assert result.analysis_task_id not in proposal.parameters["surface_task_ids"]
    assert result.analysis_task_id not in proposal.parameters["observation_task_ids"]
    runtime_task = build_runtime_task(proposal)
    assert runtime_task.task_id == proposal.runtime_task_id
    assert runtime_task.session_id == result.session_id
    assert runtime_task.target == result.target


def test_sent_candidate_selects_only_attached_passive_observation():
    result = ready_result(delivery_stage="SENT", event_type="ACTIVITY_INTENT_SENT")
    candidate = result.candidates[0]
    plan = result.validation_plans[0]
    decision, proposal = DecisionEngine().decide(
        result, candidate.candidate_id, plan.plan_id, session_attached=True
    )
    assert decision.decision == IntentDecisionAction.ACCEPT_FOR_VALIDATION
    assert proposal.task_type == IntentProposalTaskType.OBSERVATION
    assert proposal.parameters["capture_values"] is False
    assert proposal.parameters["surface_task_id"] == candidate.intent_surface_id
    detached_decision, detached_proposal = DecisionEngine().decide(
        result, candidate.candidate_id, plan.plan_id, session_attached=False
    )
    assert detached_decision.decision == IntentDecisionAction.BLOCKED
    assert detached_proposal.status == IntentProposalStatus.BLOCKED
    assert detached_proposal.proposal_id == proposal.proposal_id
    assert detached_proposal.runtime_task_id == proposal.runtime_task_id


def test_ambiguous_unmatched_insufficient_and_blocked_are_not_accepted():
    ambiguous_result = candidate_analyze(
        surface_value=make_surface(exported=True, required_permission="com.example.permission.OPEN"),
        observation_values=[make_observation()],
        surfaces=[
            __import__("android_runtime.intents.candidate_analysis", fromlist=["SurfaceInput"]).SurfaceInput(
                "TASK_" + "b" * 32,
                make_surface(exported=True, required_permission="com.example.permission.OPEN"),
            ),
            partial_surface(),
        ],
    )
    ambiguous = next(item for item in ambiguous_result.candidates if item.observation_ids)
    decision, proposal = DecisionEngine().decide(ambiguous_result, ambiguous.candidate_id)
    assert decision.decision == IntentDecisionAction.DEFER
    assert proposal.status == IntentProposalStatus.BLOCKED

    unmatched_result = candidate_analyze(
        surface_value=make_surface(),
        observation_values=[make_observation(intent_target_package="com.other.app")],
    )
    unmatched = next(item for item in unmatched_result.candidates if item.observation_ids)
    decision, _ = DecisionEngine().decide(unmatched_result, unmatched.candidate_id)
    assert decision.decision == IntentDecisionAction.REJECT

    insufficient_result = candidate_analyze(
        surface_value=make_surface(),
        observation_values=[make_observation(intent_target_package=None)],
    )
    insufficient = next(item for item in insufficient_result.candidates if item.observation_ids)
    decision, _ = DecisionEngine().decide(insufficient_result, insufficient.candidate_id)
    assert decision.decision == IntentDecisionAction.NEED_MORE_EVIDENCE

    observation = make_observation()
    observation.evidence_ref = None
    blocked_result = candidate_analyze(surface_value=make_surface(), observation_values=[observation])
    blocked = next(item for item in blocked_result.candidates if item.observation_ids)
    decision, _ = DecisionEngine().decide(blocked_result, blocked.candidate_id)
    assert decision.decision == IntentDecisionAction.BLOCKED


def test_low_confidence_missing_plan_and_missing_evidence_require_more_evidence():
    result = ready_result()
    result.candidates[0].confidence = FindingConfidence.LOW
    decision, _ = DecisionEngine().decide(result, result.candidates[0].candidate_id)
    assert decision.decision == IntentDecisionAction.NEED_MORE_EVIDENCE

    result = ready_result()
    result.validation_plans = []
    decision, proposal = DecisionEngine().decide(result, result.candidates[0].candidate_id)
    assert decision.decision == IntentDecisionAction.NEED_MORE_EVIDENCE
    assert proposal.status == IntentProposalStatus.BLOCKED

    result = ready_result()
    result.candidates[0] = result.candidates[0].model_copy(update={"evidence_refs": []})
    decision, _ = DecisionEngine().decide(result, result.candidates[0].candidate_id)
    assert decision.decision == IntentDecisionAction.NEED_MORE_EVIDENCE


def test_wrong_candidate_plan_and_plan_evidence_are_rejected():
    result = ready_result()
    with pytest.raises(DecisionInputError):
        DecisionEngine().decide(result, "CAND_" + "0" * 24)
    with pytest.raises(DecisionInputError):
        DecisionEngine().decide(result, result.candidates[0].candidate_id, "IVP_" + "0" * 24)
    result.validation_plans[0] = result.validation_plans[0].model_copy(
        update={"evidence_refs": ["script://EXE_unknown/evidence"]}
    )
    decision, proposal = DecisionEngine().decide(result, result.candidates[0].candidate_id)
    assert decision.decision == IntentDecisionAction.BLOCKED
    assert proposal.status == IntentProposalStatus.BLOCKED


def test_llm_invalid_conflict_and_timeout_cannot_authorize_execution():
    result = ready_result()
    candidate_id = result.candidates[0].candidate_id
    with pytest.raises(DecisionInputError):
        DecisionEngine().decide(result, candidate_id, suggestion={"decision": "CONFIRMED"})
    decision, proposal = DecisionEngine().decide(
        result,
        candidate_id,
        suggestion={"decision": "REJECT", "reasoning": ["unsupported by evidence"],
        },
    )
    assert decision.decision == IntentDecisionAction.ACCEPT_FOR_VALIDATION
    assert decision.llm_status == IntentLLMStatus.REJECTED
    assert any("Python Decision remains ACCEPT_FOR_VALIDATION" in reason for reason in decision.reasoning)
    assert proposal.status == IntentProposalStatus.READY

    def unavailable(*_args):
        raise TimeoutError("model timeout")

    decision, proposal = DecisionEngine(suggester=unavailable).decide(result, candidate_id)
    assert decision.decision == IntentDecisionAction.NEED_MORE_EVIDENCE
    assert decision.llm_status == IntentLLMStatus.UNAVAILABLE
    assert proposal.status == IntentProposalStatus.BLOCKED

    empty_decision, empty_proposal = DecisionEngine(suggester=lambda *_: None).decide(result, candidate_id)
    assert empty_decision.decision == IntentDecisionAction.NEED_MORE_EVIDENCE
    assert empty_decision.llm_status == IntentLLMStatus.UNAVAILABLE
    assert empty_proposal.status == IntentProposalStatus.BLOCKED


def test_low_confidence_and_blocked_candidates_cannot_be_accepted():
    low = ready_result()
    low.candidates[0].confidence = FindingConfidence.LOW
    decision, proposal = DecisionEngine().decide(low, low.candidates[0].candidate_id)
    assert decision.decision == IntentDecisionAction.NEED_MORE_EVIDENCE
    assert proposal.status == IntentProposalStatus.BLOCKED

    blocked = ready_result()
    blocked.candidates[0] = blocked.candidates[0].model_copy(update={
        "analysis_status": IntentAnalysisStatus.BLOCKED,
        "delivery_verified": False,
    })
    decision, proposal = DecisionEngine().decide(blocked, blocked.candidates[0].candidate_id)
    assert decision.decision == IntentDecisionAction.BLOCKED
    assert proposal.status == IntentProposalStatus.BLOCKED


def test_missing_target_component_requires_more_evidence():
    result = ready_result()
    result.candidates[0].package_name = None
    decision, proposal = DecisionEngine().decide(result, result.candidates[0].candidate_id)
    assert decision.decision == IntentDecisionAction.NEED_MORE_EVIDENCE
    assert proposal.status == IntentProposalStatus.BLOCKED


def test_evidence_capacity_preserves_canonical_analysis_ref_and_count():
    result = ready_result()
    refs = [f"script://EXE_extra/message/{index}" for index in range(64)]
    result.evidence_refs = list(refs)
    result.candidates[0].evidence_refs = refs[:32]
    result.validation_plans[0].evidence_refs = list(refs)
    decision, proposal = DecisionEngine().decide(result, result.candidates[0].candidate_id)
    assert decision.supporting_evidence_refs[0] == f"task://{result.analysis_task_id}/result"
    assert len(decision.supporting_evidence_refs) == 64
    assert decision.supporting_evidence_refs_truncated == 1
    assert proposal.required_evidence_refs_truncated == 1
    assert proposal.required_evidence_refs[0] == f"task://{result.analysis_task_id}/result"


def test_python_blocked_or_deferred_decision_cannot_be_changed_by_llm_accept():
    blocked = ready_result()
    blocked.candidates[0] = blocked.candidates[0].model_copy(update={
        "analysis_status": IntentAnalysisStatus.BLOCKED,
        "delivery_verified": False,
    })
    decision, proposal = DecisionEngine().decide(
        blocked,
        blocked.candidates[0].candidate_id,
        suggestion={"decision": "ACCEPT_FOR_VALIDATION", "reasoning": ["try to override"],
        },
    )
    assert decision.decision == IntentDecisionAction.BLOCKED
    assert decision.llm_status == IntentLLMStatus.REJECTED
    assert proposal.status == IntentProposalStatus.BLOCKED

    deferred = ready_result()
    deferred.candidates[0].analysis_status = IntentAnalysisStatus.PARTIAL
    decision, proposal = DecisionEngine().decide(
        deferred,
        deferred.candidates[0].candidate_id,
        suggestion={"decision": "ACCEPT_FOR_VALIDATION", "reasoning": ["try to override"],
        },
    )
    assert decision.decision == IntentDecisionAction.DEFER
    assert decision.llm_status == IntentLLMStatus.REJECTED
    assert proposal.status == IntentProposalStatus.BLOCKED


def test_matching_llm_suggestion_is_narrative_only_and_ids_are_stable():
    result = ready_result()
    candidate_id = result.candidates[0].candidate_id
    first_decision, first_proposal = DecisionEngine().decide(result, candidate_id)
    second_decision, second_proposal = DecisionEngine().decide(
        result,
        candidate_id,
        suggestion={"decision": "ACCEPT_FOR_VALIDATION", "reasoning": ["Review the declared evidence"]},
    )
    assert second_decision.llm_status == IntentLLMStatus.ACCEPTED
    assert "Review the declared evidence" in second_decision.reasoning
    assert second_decision.decision_id == first_decision.decision_id
    assert second_proposal.proposal_id == first_proposal.proposal_id
    assert second_proposal.runtime_task_id == first_proposal.runtime_task_id
    assert second_proposal.target == first_proposal.target

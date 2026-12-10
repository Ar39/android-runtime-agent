"""Evaluate Runtime Task results without conflating delivery and security impact."""

from __future__ import annotations

from collections.abc import Mapping
import re

from ..tasks.models import TaskObservation, TaskResult, TaskStatus, TaskType
from .candidate_models import IntentCandidateAnalysisResult
from .decision_models import (
    IntentProposalStatus,
    IntentProposalTaskType,
    IntentSecurityOutcome,
    IntentValidationEvent,
    IntentValidationEventType,
    IntentValidationEvaluation,
    IntentValidationTaskProposal,
)
from .models import IntentDeliveryStage, IntentObservationPayload, IntentSurfaceCorrelation

_ACTIVE = {
    TaskStatus.PENDING,
    TaskStatus.VALIDATING,
    TaskStatus.RUNNING,
    TaskStatus.CANCEL_REQUESTED,
}
_EVENT_BY_STAGE = {
    IntentDeliveryStage.SENT: IntentValidationEventType.INVOCATION_SENT,
    IntentDeliveryStage.RECEIVED: IntentValidationEventType.DESTINATION_RECEIVED,
    IntentDeliveryStage.PROCESSING: IntentValidationEventType.DESTINATION_PROCESSING,
}
_SCRIPT_MESSAGE_RE = re.compile(r"^script://(EXE_[a-f0-9]{32})/message/(\d+)$")


def _unique(values: list[str]) -> list[str]:
    return list(dict.fromkeys(value for value in values if value))


def _bounded_refs(values: list[str]) -> tuple[list[str], int]:
    unique = _unique(values)
    return unique[:64], max(0, len(unique) - 64)


def _task_ref(task_id: str) -> str:
    return f"task://{task_id}/result"


def _script_completed(result: TaskResult) -> bool:
    return bool(
        result.script_execution_id
        and (result.result.get("script_status") or result.result.get("status")) == "SCRIPT_COMPLETED"
    )


def _source_evidence_refs(result: TaskResult) -> set[str]:
    return {
        *result.evidence_refs,
        *(item.evidence_ref for item in result.observations if item.evidence_ref),
    }


def _message_execution_id(evidence_ref: str | None) -> str | None:
    if not evidence_ref:
        return None
    match = _SCRIPT_MESSAGE_RE.fullmatch(evidence_ref)
    return match.group(1) if match else None


def _canonical_observation(result: TaskResult) -> bool:
    canonical = _task_ref(result.task_id)
    if canonical not in result.evidence_refs:
        return False
    if result.task_type == TaskType.INTENT_RUNTIME_OBSERVATION:
        execution = result.script_execution_id
        if not execution or f"script://{execution}/evidence" not in result.evidence_refs:
            return False
        return any(
            item.source == f"frida://{execution}"
            and item.evidence_ref in _source_evidence_refs(result)
            and _message_execution_id(item.evidence_ref) == execution
            for item in result.observations
        )
    return any(item.evidence_ref for item in result.observations)


def _valid_result_envelope(proposal: IntentValidationTaskProposal, result: TaskResult) -> tuple[bool, str | None]:
    if result.task_id != proposal.runtime_task_id or result.task_type.value != proposal.task_type.value:
        return False, "Task identity or TaskType differs from the Proposal"
    if result.status != TaskStatus.SUCCEEDED:
        return True, None
    if not result.result:
        return False, "Task completed without a result body"
    if not _canonical_observation(result):
        return False, "Task completed without canonical result Observation Evidence"
    if proposal.task_type == IntentProposalTaskType.OBSERVATION and not _script_completed(result):
        return False, "Observation Task lacks a completed governed Script"
    if proposal.task_type == IntentProposalTaskType.CANDIDATE_ANALYSIS:
        try:
            analysis = IntentCandidateAnalysisResult.model_validate(result.result)
        except Exception:
            return False, "Candidate Analysis result failed strict validation"
        if analysis.analysis_task_id != result.task_id or analysis.session_id != proposal.session_id or analysis.target != proposal.target:
            return False, "Candidate Analysis result no longer matches the Proposal binding"
        if not any(item.candidate_id == proposal.candidate_id for item in analysis.candidates):
            return False, "The selected Candidate is absent from the completed analysis result"
        if not any(
            item.evidence_ref == _task_ref(result.task_id)
            and item.data.get("type") == "intent_candidate_analysis"
            and item.data.get("result") == result.result
            for item in result.observations
        ):
            return False, "Candidate Analysis canonical Observation does not match the persisted result"
    return True, None


def _trusted_result_refs(proposal: IntentValidationTaskProposal, result: TaskResult) -> list[str]:
    if proposal.task_type == IntentProposalTaskType.OBSERVATION:
        allowed = {_task_ref(result.task_id)}
        if result.script_execution_id:
            allowed.add(f"script://{result.script_execution_id}/evidence")
        return [ref for ref in result.evidence_refs if ref in allowed]
    try:
        analysis = IntentCandidateAnalysisResult.model_validate(result.result)
    except Exception:
        return []
    allowed = {*analysis.evidence_refs, _task_ref(result.task_id)}
    return [ref for ref in result.evidence_refs if ref in allowed]


def _verified_observation_pairs(results: list[TaskResult]) -> set[tuple[str, str]]:
    verified: set[tuple[str, str]] = set()
    for result in results:
        for value in result.result.get("correlations", []):
            try:
                correlation = IntentSurfaceCorrelation.model_validate(value)
            except Exception:
                continue
            if (
                correlation.status.value == "matched"
                and correlation.delivery_verified
                and correlation.observation_id
                and correlation.evidence_refs
            ):
                for evidence_ref in correlation.evidence_refs:
                    verified.add((correlation.observation_id, evidence_ref))
    return verified


def _event_from_observation(
    observation: TaskObservation,
    source: TaskResult,
    proposal: IntentValidationTaskProposal,
    verified_pairs: set[tuple[str, str]],
    limitations: list[str],
) -> tuple[IntentValidationEvent | None, bool]:
    value = observation.data.get("payload", observation.data)
    if not isinstance(value, dict) or value.get("type") != "intent_observation":
        return None, False
    try:
        payload = IntentObservationPayload.model_validate(value)
    except Exception:
        limitations.append(f"Observation {observation.observation_id} failed strict Intent payload validation")
        return None, False
    if (
        payload.task_id != source.task_id
        or payload.session_id != proposal.session_id
        or payload.package_name != proposal.target.package_name
        or observation.target != proposal.target
    ):
        limitations.append(f"Observation {observation.observation_id} does not match the Proposal binding")
        return None, False
    event_type = _EVENT_BY_STAGE.get(payload.delivery_stage)
    if event_type is None:
        return None, False
    execution = source.script_execution_id
    message_execution = _message_execution_id(observation.evidence_ref)
    provenance_valid = bool(
        observation.evidence_ref
        and observation.evidence_ref in _source_evidence_refs(source)
        and execution
        and message_execution == execution
        and observation.source == f"frida://{execution}"
    )
    canonical_refs = [_task_ref(source.task_id)]
    if execution:
        canonical_refs.append(f"script://{execution}/evidence")
    if not provenance_valid:
        limitations.append(f"Observation {observation.observation_id} has incomplete Evidence provenance")
        return IntentValidationEvent(
            event_type=event_type,
            task_id=source.task_id,
            observation_id=observation.observation_id,
            evidence_refs=canonical_refs,
            package_name=payload.package_name,
            component_name=payload.target_component or payload.source_component,
            timestamp=payload.timestamp,
        ), False
    refs = _unique([
        *canonical_refs,
        observation.evidence_ref,
    ])
    event = IntentValidationEvent(
        event_type=event_type,
        task_id=source.task_id,
        observation_id=observation.observation_id,
        evidence_refs=refs,
        package_name=payload.package_name,
        component_name=payload.target_component or payload.source_component,
        timestamp=payload.timestamp,
    )
    verified = (
        (observation.observation_id, observation.evidence_ref) in verified_pairs
        and payload.delivery_stage in {IntentDeliveryStage.RECEIVED, IntentDeliveryStage.PROCESSING}
        and provenance_valid
    )
    return event, verified


def evaluate_task_result(
    proposal: IntentValidationTaskProposal,
    result: TaskResult | None,
    *,
    source_results: Mapping[str, TaskResult] | None = None,
) -> IntentValidationEvaluation:
    """Evaluate actual task evidence and return a separate, auditable outcome."""
    source_results = source_results or {}
    events: list[IntentValidationEvent] = [
        IntentValidationEvent(
            event_type=IntentValidationEventType.PLAN_CREATED,
            task_id=proposal.analysis_task_id,
            evidence_refs=list(proposal.required_evidence_refs),
            package_name=proposal.package_name,
            component_name=proposal.component_name,
            timestamp=proposal.created_at,
        )
    ]
    limitations: list[str] = []
    proposal_status = proposal.status
    security = IntentSecurityOutcome.NOT_EVALUATED
    delivery_verified = False
    result_refs: list[str] = []
    operation_may_still_be_running = False
    if result is None:
        return IntentValidationEvaluation(
            evaluation_id=f"EVA_{proposal.proposal_id.removeprefix('PRP_')}",
            proposal_id=proposal.proposal_id,
            candidate_id=proposal.candidate_id,
            runtime_task_id=proposal.runtime_task_id,
            task_status=None,
            proposal_status=proposal_status,
            security_outcome=security,
            delivery_verified=False,
            events=events,
            evidence_refs=[],
            source_task_ids=[],
            limitations=limitations,
            operation_may_still_be_running=False,
        )
    operation_may_still_be_running = result.operation_may_still_be_running
    result_refs = _trusted_result_refs(proposal, result)
    if result.task_id != proposal.runtime_task_id or result.task_type.value != proposal.task_type.value:
        proposal_status = IntentProposalStatus.FAILED
        limitations.append("Task identity or TaskType differs from the Proposal")
        result_refs = []
    elif result.status in _ACTIVE:
        proposal_status = IntentProposalStatus.SUBMITTED
        events.append(IntentValidationEvent(
            event_type=IntentValidationEventType.TASK_SUBMITTED,
            task_id=result.task_id,
            evidence_refs=_trusted_result_refs(proposal, result),
            package_name=proposal.package_name,
            component_name=proposal.component_name,
            timestamp=result.started_at,
        ))
        if result.started_at:
            events.append(IntentValidationEvent(
                event_type=IntentValidationEventType.TASK_STARTED,
                task_id=result.task_id,
                evidence_refs=_trusted_result_refs(proposal, result),
                package_name=proposal.package_name,
                component_name=proposal.component_name,
                timestamp=result.started_at,
            ))
    elif result.status == TaskStatus.CANCELLED:
        proposal_status = IntentProposalStatus.CANCELLED
        limitations.append("Task was cancelled; no validation conclusion is inferred")
    elif result.status in {TaskStatus.FAILED, TaskStatus.TIMED_OUT, TaskStatus.STOP_UNCONFIRMED}:
        proposal_status = IntentProposalStatus.FAILED
        if result.errors:
            limitations.append(result.errors[-1].error_message)
        else:
            limitations.append(f"Task ended in {result.status.value}; no validation conclusion is inferred")
    else:
        valid, reason = _valid_result_envelope(proposal, result)
        if not valid:
            proposal_status = IntentProposalStatus.FAILED
            limitations.append(reason or "Task result Evidence is invalid")
            result_refs = []
        else:
            proposal_status = IntentProposalStatus.COMPLETED
            security = IntentSecurityOutcome.INCONCLUSIVE
            events.append(IntentValidationEvent(
                event_type=IntentValidationEventType.TASK_SUBMITTED,
                task_id=result.task_id,
                evidence_refs=_trusted_result_refs(proposal, result),
                package_name=proposal.package_name,
                component_name=proposal.component_name,
                timestamp=result.started_at,
            ))
            if result.started_at:
                events.append(IntentValidationEvent(
                    event_type=IntentValidationEventType.TASK_STARTED,
                    task_id=result.task_id,
                    evidence_refs=_trusted_result_refs(proposal, result),
                    package_name=proposal.package_name,
                    component_name=proposal.component_name,
                    timestamp=result.started_at,
                ))
            observation_results = [result] if proposal.task_type == IntentProposalTaskType.OBSERVATION else [
                source_results[task_id] for task_id in proposal.observation_task_ids if task_id in source_results
            ]
            if proposal.task_type == IntentProposalTaskType.CANDIDATE_ANALYSIS and len(observation_results) != len(proposal.observation_task_ids):
                limitations.append("One or more source Observation Tasks were unavailable for event evaluation")
            verified_pairs = _verified_observation_pairs(observation_results)
            for source in observation_results:
                for observation in source.observations:
                    event, verified = _event_from_observation(observation, source, proposal, verified_pairs, limitations)
                    if event is not None:
                        events.append(event)
                        delivery_verified = delivery_verified or verified
            if not delivery_verified:
                limitations.append("No unique matched RECEIVED/PROCESSING evidence verified destination delivery")
    bounded_refs, omitted = _bounded_refs(result_refs)
    if omitted:
        limitations.append(f"Evaluation Evidence refs were truncated by 64-entry capacity: {omitted}")
    return IntentValidationEvaluation(
        evaluation_id=f"EVA_{proposal.proposal_id.removeprefix('PRP_')}",
        proposal_id=proposal.proposal_id,
        candidate_id=proposal.candidate_id,
        runtime_task_id=proposal.runtime_task_id,
        task_status=result.status,
        proposal_status=proposal_status,
        security_outcome=security,
        delivery_verified=delivery_verified,
        events=events,
        evidence_refs=bounded_refs,
        evidence_refs_truncated=omitted,
        source_task_ids=[result.task_id, *proposal.observation_task_ids],
        limitations=_unique(limitations),
        operation_may_still_be_running=operation_may_still_be_running,
    )

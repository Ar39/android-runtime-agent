"""Evaluate Runtime Task results without conflating delivery and security impact."""

from __future__ import annotations

from collections.abc import Mapping

from ..tasks.models import TaskObservation, TaskResult, TaskStatus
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


def _canonical_observation(result: TaskResult) -> bool:
    canonical = _task_ref(result.task_id)
    # Candidate Analysis has a task:// canonical Observation; Frida Tasks
    # instead retain script:// message Evidence on their Observations.
    return canonical in result.evidence_refs and any(
        item.evidence_ref for item in result.observations
    )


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


def _verified_observation_ids(results: list[TaskResult]) -> set[str]:
    verified: set[str] = set()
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
                verified.add(correlation.observation_id)
    return verified


def _event_from_observation(
    observation: TaskObservation,
    source: TaskResult,
    proposal: IntentValidationTaskProposal,
    verified_ids: set[str],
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
    refs = _unique([
        *source.evidence_refs,
        *([observation.evidence_ref] if observation.evidence_ref else []),
        _task_ref(source.task_id),
    ])
    if observation.evidence_ref is None:
        limitations.append(f"Observation {observation.observation_id} has no message Evidence ref")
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
        observation.observation_id in verified_ids
        and payload.delivery_stage in {IntentDeliveryStage.RECEIVED, IntentDeliveryStage.PROCESSING}
        and observation.evidence_ref is not None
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
    result_refs = list(result.evidence_refs)
    if result.task_id != proposal.runtime_task_id or result.task_type.value != proposal.task_type.value:
        proposal_status = IntentProposalStatus.FAILED
        limitations.append("Task identity or TaskType differs from the Proposal")
        result_refs = []
    elif result.status in _ACTIVE:
        proposal_status = IntentProposalStatus.SUBMITTED
        events.append(IntentValidationEvent(
            event_type=IntentValidationEventType.TASK_SUBMITTED,
            task_id=result.task_id,
            evidence_refs=list(result.evidence_refs),
            package_name=proposal.package_name,
            component_name=proposal.component_name,
            timestamp=result.started_at,
        ))
        if result.started_at:
            events.append(IntentValidationEvent(
                event_type=IntentValidationEventType.TASK_STARTED,
                task_id=result.task_id,
                evidence_refs=list(result.evidence_refs),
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
                evidence_refs=list(result.evidence_refs),
                package_name=proposal.package_name,
                component_name=proposal.component_name,
                timestamp=result.started_at,
            ))
            if result.started_at:
                events.append(IntentValidationEvent(
                    event_type=IntentValidationEventType.TASK_STARTED,
                    task_id=result.task_id,
                    evidence_refs=list(result.evidence_refs),
                    package_name=proposal.package_name,
                    component_name=proposal.component_name,
                    timestamp=result.started_at,
                ))
            observation_results = [result] if proposal.task_type == IntentProposalTaskType.OBSERVATION else [
                source_results[task_id] for task_id in proposal.observation_task_ids if task_id in source_results
            ]
            if proposal.task_type == IntentProposalTaskType.CANDIDATE_ANALYSIS and len(observation_results) != len(proposal.observation_task_ids):
                limitations.append("One or more source Observation Tasks were unavailable for event evaluation")
            verified_ids = _verified_observation_ids(observation_results)
            for source in observation_results:
                for observation in source.observations:
                    event, verified = _event_from_observation(observation, source, proposal, verified_ids, limitations)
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

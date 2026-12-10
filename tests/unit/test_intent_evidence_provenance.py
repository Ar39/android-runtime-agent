from __future__ import annotations

from android_runtime.intents.decision_models import IntentProposalStatus
from android_runtime.intents.result_evaluation import _event_from_observation, evaluate_task_result
from android_runtime.tasks.models import TaskResult
from tests.unit.test_intent_orchestration import EXECUTION_ID, observation_result


OTHER_EXECUTION_ID = "EXE_" + "b" * 32


def observation_case(*, sent: bool = False) -> tuple:
    proposal = observation_result(sent=sent)
    return proposal


def test_canonical_ref_does_not_authorize_other_task_observation():
    result = observation_case()
    result.observations[0].evidence_ref = f"script://{OTHER_EXECUTION_ID}/message/999"
    evaluation = evaluate_task_result(_proposal(result), result)
    assert evaluation.proposal_status == IntentProposalStatus.FAILED
    assert evaluation.delivery_verified is False


def test_observation_ref_must_be_in_source_evidence_set():
    source = observation_case()
    observation = source.observations[0]
    source.evidence_refs.remove(observation.evidence_ref)
    limitations = []
    event, verified = _event_from_observation(
        observation,
        source,
        _proposal(source),
        {(observation.observation_id, observation.evidence_ref)},
        limitations,
    )
    assert verified is False
    assert observation.evidence_ref not in source.evidence_refs
    assert observation.evidence_ref not in event.evidence_refs
    assert any("incomplete Evidence provenance" in item for item in limitations)


def test_observation_from_other_script_execution_is_rejected():
    result = observation_case()
    result.observations[0].evidence_ref = f"script://{OTHER_EXECUTION_ID}/message/1"
    result.observations[0].source = f"frida://{OTHER_EXECUTION_ID}"
    result.evidence_refs.append(result.observations[0].evidence_ref)
    evaluation = evaluate_task_result(_proposal(result), result)
    assert evaluation.proposal_status == IntentProposalStatus.FAILED
    assert evaluation.delivery_verified is False


def test_correlation_observation_id_without_matching_message_ref_is_not_verified():
    result = observation_case()
    result.result["correlations"][0]["evidence_refs"] = [f"script://{OTHER_EXECUTION_ID}/message/999"]
    evaluation = evaluate_task_result(_proposal(result), result)
    assert evaluation.proposal_status == IntentProposalStatus.COMPLETED
    assert evaluation.delivery_verified is False
    received = next(item for item in evaluation.events if item.observation_id)
    assert result.observations[0].evidence_ref in received.evidence_refs
    assert f"script://{OTHER_EXECUTION_ID}/message/999" not in received.evidence_refs


def test_correlation_evidence_without_message_reference_is_not_verified():
    result = observation_case()
    result.result["correlations"][0]["evidence_refs"] = []
    evaluation = evaluate_task_result(_proposal(result), result)
    assert evaluation.proposal_status == IntentProposalStatus.COMPLETED
    assert evaluation.delivery_verified is False


def test_fully_matching_task_execution_and_message_evidence_is_verified():
    result = observation_case()
    evaluation = evaluate_task_result(_proposal(result), result)
    assert evaluation.proposal_status == IntentProposalStatus.COMPLETED
    assert evaluation.delivery_verified is True
    received = next(item for item in evaluation.events if item.observation_id)
    executed_ref = result.observations[0].evidence_ref
    assert executed_ref in received.evidence_refs
    assert f"script://{EXECUTION_ID}/evidence" in received.evidence_refs


def test_missing_message_evidence_cannot_verify_delivery():
    result = observation_case()
    result.observations[0].evidence_ref = None
    evaluation = evaluate_task_result(_proposal(result), result)
    assert evaluation.proposal_status == IntentProposalStatus.FAILED
    assert evaluation.delivery_verified is False


def test_unrelated_result_and_event_evidence_refs_are_not_trusted():
    result = observation_case()
    result.evidence_refs.append(f"script://{OTHER_EXECUTION_ID}/evidence")
    evaluation = evaluate_task_result(_proposal(result), result)
    assert f"script://{OTHER_EXECUTION_ID}/evidence" not in evaluation.evidence_refs
    assert all(f"script://{OTHER_EXECUTION_ID}/evidence" not in item.evidence_refs for item in evaluation.events)


def _proposal(result: TaskResult):
    from tests.unit.test_intent_orchestration import bundle, request
    orchestrator, _, analysis, _ = bundle(sent=True)
    proposal = orchestrator.prepare(request("PREPARE", analysis)).proposal
    return proposal.model_copy(update={"runtime_task_id": result.task_id})

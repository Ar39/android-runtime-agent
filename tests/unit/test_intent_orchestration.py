from __future__ import annotations

import json
import threading
from pathlib import Path
from types import SimpleNamespace

import jsonschema
import pytest
from pydantic import ValidationError

from android_runtime.errors import ErrorDetail, RuntimeEngineError
from android_runtime.intents.decision_engine import DecisionEngine, build_runtime_task
from android_runtime.intents.decision_models import (
    IntentAgentDecision,
    IntentDecisionAction,
    IntentOrchestrationRequest,
    IntentOrchestrationResponse,
    IntentProposalStatus,
    IntentProposalTaskType,
    IntentValidationEvaluation,
    IntentValidationTaskProposal,
)
from android_runtime.intents.orchestration import IntentTaskOrchestrator
from android_runtime.intents.result_evaluation import evaluate_task_result
from android_runtime.intents.candidate_models import IntentCandidateAnalysisResult
from android_runtime.intents.correlation import correlate_observation
from android_runtime.intents.models import IntentObservationPayload
from android_runtime.tasks.models import RuntimeTask, TaskResult, TaskStatus, TaskType
from tests.fakes.frida import make_session, make_target
from tests.unit.test_intent_candidate_analysis import (
    ANALYSIS_TASK,
    OBSERVATION_TASK,
    OTHER_SURFACE_TASK,
    SESSION_ID,
    SURFACE_TASK,
    analyze,
    make_observation,
    make_surface,
)

EXECUTION_ID = "EXE_" + "a" * 32


def _replace_execution(value):
    if isinstance(value, dict):
        return {key: _replace_execution(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_replace_execution(item) for item in value]
    if isinstance(value, str):
        return value.replace("EXE_candidate", EXECUTION_ID)
    return value


def semantic(task):
    value = task.model_dump(mode="json")
    value.pop("created_at", None)
    return value


class Preflight:
    def __init__(self):
        self.fail_observation = False
        self.calls = []

    def validate(self, task):
        self.calls.append(task)
        if self.fail_observation and task.task_type == TaskType.INTENT_RUNTIME_OBSERVATION:
            raise RuntimeEngineError("SESSION_NOT_ATTACHED", "The Session is not attached", http_status=409)
        return SimpleNamespace()


class InMemoryTasks:
    def __init__(self, definitions, results):
        self.definitions = dict(definitions)
        self.results = dict(results)
        self.validator = Preflight()
        self.submit_calls = []
        self.lock = threading.Lock()

    def get_task_definition(self, task_id):
        try:
            return self.definitions[task_id]
        except KeyError as exc:
            raise RuntimeEngineError("TASK_NOT_FOUND", "Task not found", http_status=404) from exc

    def get_task(self, task_id):
        try:
            return self.results[task_id]
        except KeyError as exc:
            raise RuntimeEngineError("TASK_NOT_FOUND", "Task not found", http_status=404) from exc

    def submit_task_idempotent(self, task):
        with self.lock:
            existing = self.definitions.get(task.task_id)
            if existing is not None:
                if semantic(existing) != semantic(task):
                    raise RuntimeEngineError("TASK_ID_PAYLOAD_MISMATCH", "Task ID payload mismatch", http_status=409)
                return self.results[task.task_id], False
            result = TaskResult(
                task_id=task.task_id,
                task_type=task.task_type,
                status=TaskStatus.PENDING,
                evidence_refs=[f"task://{task.task_id}/result"],
            )
            self.definitions[task.task_id] = task
            self.results[task.task_id] = result
            self.submit_calls.append(task)
            return result, True


def observation_result(task_id=OBSERVATION_TASK, *, sent=False):
    observation = make_observation(
        task_id=task_id,
        delivery_stage="SENT" if sent else "RECEIVED",
        event_type="ACTIVITY_INTENT_SENT" if sent else "ACTIVITY_NEW_INTENT_RECEIVED",
    )
    payload = IntentObservationPayload.model_validate(observation.data["payload"])
    observation.evidence_ref = f"script://{EXECUTION_ID}/message/1"
    observation.source = f"frida://{EXECUTION_ID}"
    correlation = correlate_observation(
        make_surface(exported=True, required_permission="com.example.permission.OPEN"),
        payload,
        observation_id=observation.observation_id,
        evidence_refs=[observation.evidence_ref],
    )
    result = TaskResult(
        task_id=task_id,
        task_type=TaskType.INTENT_RUNTIME_OBSERVATION,
        status=TaskStatus.SUCCEEDED,
        result={
            "script_status": "SCRIPT_COMPLETED",
            "surface_task_id": SURFACE_TASK,
            "correlations": [correlation.model_dump(mode="json")],
            "observation_count": 1,
        },
        observations=[observation],
        script_execution_id=EXECUTION_ID,
        evidence_refs=[
            f"task://{task_id}/result",
            f"script://{EXECUTION_ID}/evidence",
            observation.evidence_ref,
        ],
    )
    return result


def bundle(*, sent=False):
    session = make_session(session_id=SESSION_ID)
    target = make_target(session)
    surface_value = make_surface(exported=True, required_permission="com.example.permission.OPEN")
    observation = make_observation(
        delivery_stage="SENT" if sent else "RECEIVED",
        event_type="ACTIVITY_INTENT_SENT" if sent else "ACTIVITY_NEW_INTENT_RECEIVED",
    )
    analysis = analyze(surface_value=surface_value, observation_values=[observation])
    analysis = IntentCandidateAnalysisResult.model_validate(_replace_execution(analysis.model_dump()))
    surface_task = RuntimeTask(
        task_id=SURFACE_TASK,
        task_type=TaskType.INTENT_SURFACE_DISCOVERY,
        session_id=SESSION_ID,
        target=target,
        parameters={},
    )
    observation_task = RuntimeTask(
        task_id=OBSERVATION_TASK,
        task_type=TaskType.INTENT_RUNTIME_OBSERVATION,
        session_id=SESSION_ID,
        target=target,
        parameters={"surface_task_id": SURFACE_TASK},
    )
    analysis_task = RuntimeTask(
        task_id=ANALYSIS_TASK,
        task_type=TaskType.INTENT_CANDIDATE_ANALYSIS,
        session_id=SESSION_ID,
        target=target,
        parameters={"surface_task_ids": [SURFACE_TASK], "observation_task_ids": [OBSERVATION_TASK]},
    )
    surface_result = TaskResult(
        task_id=SURFACE_TASK,
        task_type=TaskType.INTENT_SURFACE_DISCOVERY,
        status=TaskStatus.SUCCEEDED,
        result=surface_value.model_dump(mode="json"),
        observations=[
            __import__("android_runtime.tasks.models", fromlist=["TaskObservation"]).TaskObservation(
                observation_type="INTENT_SURFACE_DISCOVERY",
                source=f"task://{SURFACE_TASK}",
                target=target,
                data={"type": "intent_surface_discovery", "task_id": SURFACE_TASK, "result": surface_value.model_dump(mode="json")},
                evidence_ref=f"task://{SURFACE_TASK}/result",
            )
        ],
        evidence_refs=[f"task://{SURFACE_TASK}/result"],
    )
    observation_source = observation_result(sent=sent)
    analysis_observation = __import__("android_runtime.tasks.models", fromlist=["TaskObservation"]).TaskObservation(
        observation_type="INTENT_CANDIDATE_ANALYSIS",
        source=f"task://{ANALYSIS_TASK}",
        target=target,
        data={"type": "intent_candidate_analysis", "result": analysis.model_dump(mode="json")},
        evidence_ref=f"task://{ANALYSIS_TASK}/result",
    )
    analysis_result = TaskResult(
        task_id=ANALYSIS_TASK,
        task_type=TaskType.INTENT_CANDIDATE_ANALYSIS,
        status=TaskStatus.SUCCEEDED,
        result=analysis.model_dump(mode="json"),
        observations=[analysis_observation],
        evidence_refs=list(analysis.evidence_refs),
    )
    tasks = InMemoryTasks(
        {item.task_id: item for item in (surface_task, observation_task, analysis_task)},
        {item.task_id: item for item in (surface_result, observation_source, analysis_result)},
    )
    orchestrator = IntentTaskOrchestrator(tasks, SimpleNamespace())
    return orchestrator, tasks, analysis, observation_source


def selectors(analysis, *, proposal_id=None):
    candidate = analysis.candidates[0]
    plan = analysis.validation_plans[0]
    return {
        "analysis_task_id": ANALYSIS_TASK,
        "candidate_id": candidate.candidate_id,
        "validation_plan_id": plan.plan_id,
        **({"proposal_id": proposal_id} if proposal_id else {}),
    }


def request(operation, analysis, **kwargs):
    return IntentOrchestrationRequest(operation=operation, **selectors(analysis, **kwargs))


def complete_analysis_task(tasks, task_id, analysis):
    result = analysis.model_copy(update={"analysis_task_id": task_id})
    target = result.target
    observation = __import__("android_runtime.tasks.models", fromlist=["TaskObservation"]).TaskObservation(
        observation_type="INTENT_CANDIDATE_ANALYSIS",
        source=f"task://{task_id}",
        target=target,
        data={"type": "intent_candidate_analysis", "result": result.model_dump(mode="json")},
        evidence_ref=f"task://{task_id}/result",
    )
    tasks.results[task_id] = TaskResult(
        task_id=task_id,
        task_type=TaskType.INTENT_CANDIDATE_ANALYSIS,
        status=TaskStatus.SUCCEEDED,
        result=result.model_dump(mode="json"),
        observations=[observation],
        evidence_refs=list(dict.fromkeys([f"task://{task_id}/result", *result.evidence_refs])),
    )


def test_prepare_submit_evaluate_offline_analysis_and_duplicate_reuse():
    orchestrator, tasks, analysis, _ = bundle()
    prepared = orchestrator.prepare(request("PREPARE", analysis))
    assert prepared.proposal.status == IntentProposalStatus.READY
    proposal_id = prepared.proposal.proposal_id
    submitted = orchestrator.submit(request("SUBMIT", analysis, proposal_id=proposal_id))
    assert submitted.submission_created is True
    complete_analysis_task(tasks, prepared.proposal.runtime_task_id, analysis)
    evaluated = orchestrator.evaluate(request("EVALUATE", analysis, proposal_id=proposal_id))
    assert evaluated.proposal.status == IntentProposalStatus.COMPLETED
    assert evaluated.evaluation.delivery_verified is True
    assert evaluated.evaluation.business_outcome_verified is False
    assert any(item.event_type.value == "DESTINATION_RECEIVED" for item in evaluated.evaluation.events)
    duplicate = orchestrator.submit(request("SUBMIT", analysis, proposal_id=proposal_id))
    assert duplicate.submission_created is False
    assert duplicate.proposal.runtime_task_id == prepared.proposal.runtime_task_id
    assert len(tasks.submit_calls) == 1


def test_observation_detached_is_blocked_without_task_creation():
    orchestrator, tasks, analysis, _ = bundle(sent=True)
    tasks.validator.fail_observation = True
    prepared = orchestrator.prepare(request("PREPARE", analysis))
    assert prepared.proposal.status == IntentProposalStatus.BLOCKED
    assert not tasks.submit_calls
    submitted = orchestrator.submit(request("SUBMIT", analysis, proposal_id=prepared.proposal.proposal_id))
    assert submitted.proposal.status == IntentProposalStatus.FAILED
    assert "attached" in submitted.proposal.failure_reason.lower()
    assert not tasks.submit_calls


def test_existing_observation_can_be_reused_after_detach():
    orchestrator, tasks, analysis, _ = bundle(sent=True)
    prepared = orchestrator.prepare(request("PREPARE", analysis))
    submitted = orchestrator.submit(request("SUBMIT", analysis, proposal_id=prepared.proposal.proposal_id))
    tasks.results[prepared.proposal.runtime_task_id] = observation_result(prepared.proposal.runtime_task_id, sent=True)
    tasks.validator.fail_observation = True
    duplicate = orchestrator.submit(request("SUBMIT", analysis, proposal_id=prepared.proposal.proposal_id))
    assert duplicate.submission_created is False
    assert len(tasks.submit_calls) == 1
    assert duplicate.proposal.status == IntentProposalStatus.COMPLETED
    reprepared = orchestrator.prepare(request("PREPARE", analysis))
    assert reprepared.proposal.status == IntentProposalStatus.COMPLETED


def test_submission_failure_preserves_reason():
    orchestrator, tasks, analysis, _ = bundle()
    prepared = orchestrator.prepare(request("PREPARE", analysis))
    def fail(_task):
        raise RuntimeEngineError("INJECTED_SUBMIT_FAILURE", "injected submission failure", http_status=500)
    tasks.submit_task_idempotent = fail
    result = orchestrator.submit(request("SUBMIT", analysis, proposal_id=prepared.proposal.proposal_id))
    assert result.proposal.status == IntentProposalStatus.FAILED
    assert "injected submission failure" in result.proposal.failure_reason


def test_task_execution_failure_and_missing_result_evidence_are_not_success():
    orchestrator, tasks, analysis, _ = bundle()
    prepared = orchestrator.prepare(request("PREPARE", analysis))
    task_id = prepared.proposal.runtime_task_id
    tasks.results[task_id] = TaskResult(
        task_id=task_id,
        task_type=TaskType.INTENT_CANDIDATE_ANALYSIS,
        status=TaskStatus.FAILED,
        errors=[ErrorDetail(error_code="TASK_HANDLER_FAILED", error_message="worker failed", retryable=False, context={})],
        evidence_refs=[],
    )
    failed = orchestrator.evaluate(request("EVALUATE", analysis, proposal_id=prepared.proposal.proposal_id))
    assert failed.proposal.status == IntentProposalStatus.FAILED
    assert failed.evaluation.security_outcome.value == "NOT_EVALUATED"
    complete_analysis_task(tasks, task_id, analysis)
    tasks.results[task_id].evidence_refs = []
    missing = orchestrator.evaluate(request("EVALUATE", analysis, proposal_id=prepared.proposal.proposal_id))
    assert missing.proposal.status == IntentProposalStatus.FAILED
    assert missing.evaluation.evidence_refs == []


def test_sent_result_does_not_verify_delivery_or_business_outcome():
    orchestrator, tasks, analysis, _ = bundle(sent=True)
    prepared = orchestrator.prepare(request("PREPARE", analysis))
    tasks.results[prepared.proposal.runtime_task_id] = observation_result(prepared.proposal.runtime_task_id, sent=True)
    evaluated = orchestrator.evaluate(request("EVALUATE", analysis, proposal_id=prepared.proposal.proposal_id))
    assert evaluated.proposal.status == IntentProposalStatus.COMPLETED
    assert evaluated.evaluation.delivery_verified is False
    assert evaluated.evaluation.business_outcome_verified is False
    assert any(item.event_type.value == "INVOCATION_SENT" for item in evaluated.evaluation.events)
    assert not any(item.event_type.value == "DESTINATION_RECEIVED" for item in evaluated.evaluation.events)


def test_concurrent_duplicate_submit_creates_only_one_task():
    orchestrator, tasks, analysis, _ = bundle()
    prepared = orchestrator.prepare(request("PREPARE", analysis))
    barrier = threading.Barrier(2)
    created = []
    def worker():
        barrier.wait()
        created.append(orchestrator.submit(request("SUBMIT", analysis, proposal_id=prepared.proposal.proposal_id)).submission_created)
    first = threading.Thread(target=worker)
    second = threading.Thread(target=worker)
    first.start(); second.start(); first.join(); second.join()
    assert sorted(created) == [False, True]
    assert len(tasks.submit_calls) == 1


def test_proposal_identity_mismatches_and_unsupported_type_are_rejected():
    orchestrator, _, analysis, _ = bundle()
    context = orchestrator._load_analysis(ANALYSIS_TASK)
    candidate = context.analysis.candidates[0]
    plan = context.analysis.validation_plans[0]
    decision, proposal = DecisionEngine().decide(context.analysis, candidate.candidate_id)
    with pytest.raises(RuntimeEngineError):
        orchestrator._validate_proposal_identity(context, candidate, plan, proposal.model_copy(update={"package_name": "com.other.app"}))
    with pytest.raises(RuntimeEngineError):
        orchestrator._validate_proposal_identity(context, candidate, plan, proposal.model_copy(update={"component_name": "com.other.app.Activity"}))
    with pytest.raises(RuntimeEngineError):
        orchestrator._validate_proposal_identity(context, candidate, plan, proposal.model_copy(update={"session_id": "SES_" + "f" * 32}))
    with pytest.raises(RuntimeEngineError):
        orchestrator._validate_proposal_identity(context, candidate, plan, proposal.model_copy(update={"target": proposal.target.model_copy(update={"pid": 9999})}))
    with pytest.raises(RuntimeEngineError):
        orchestrator._validate_proposal_identity(context, candidate, plan, proposal.model_copy(update={"required_evidence_refs": ["task://TASK_" + "0" * 32 + "/result"]}))
    with pytest.raises(RuntimeEngineError):
        orchestrator._validate_proposal_identity(context, candidate, plan, proposal.model_copy(update={"required_evidence_refs": ["script://EXE_other/evidence"]}))
    with pytest.raises(Exception):
        IntentValidationTaskProposal.model_validate({**proposal.model_dump(), "task_type": "FRIDA_SCRIPT_EXECUTE"})


def test_missing_canonical_analysis_evidence_fails_prepare():
    orchestrator, tasks, analysis, _ = bundle()
    tasks.results[ANALYSIS_TASK].observations = []
    with pytest.raises(RuntimeEngineError) as error:
        orchestrator.prepare(request("PREPARE", analysis))
    assert error.value.error_code == "INTENT_ANALYSIS_EVIDENCE_INVALID"


def test_llm_conflict_is_consistent_across_prepare_submit_evaluate_and_repeat():
    orchestrator, tasks, analysis, _ = bundle()
    prepare_request = request("PREPARE", analysis)
    prepare_request.suggestion = {"decision": "REJECT", "reasoning": ["LLM disagrees"]
    }
    prepared = orchestrator.prepare(prepare_request)
    assert prepared.decision.decision == IntentDecisionAction.ACCEPT_FOR_VALIDATION
    assert prepared.decision.llm_status.value == "REJECTED"
    assert prepared.proposal.status == IntentProposalStatus.READY
    proposal_id = prepared.proposal.proposal_id
    submitted = orchestrator.submit(request("SUBMIT", analysis, proposal_id=proposal_id))
    assert submitted.decision.decision == prepared.decision.decision
    assert submitted.proposal.runtime_task_id == prepared.proposal.runtime_task_id
    complete_analysis_task(tasks, prepared.proposal.runtime_task_id, analysis)
    evaluated = orchestrator.evaluate(request("EVALUATE", analysis, proposal_id=proposal_id))
    assert evaluated.decision.decision == prepared.decision.decision
    assert evaluated.proposal.status == IntentProposalStatus.COMPLETED
    repeated = orchestrator.submit(request("SUBMIT", analysis, proposal_id=proposal_id))
    assert repeated.submission_created is False
    assert repeated.decision.decision == prepared.decision.decision
    assert len(tasks.submit_calls) == 1


PROJECT = Path(__file__).resolve().parents[2]


def test_decision_proposal_evaluation_and_orchestration_schema_parity():
    orchestrator, tasks, analysis, _ = bundle()
    prepared = orchestrator.prepare(request("PREPARE", analysis))
    complete_analysis_task(tasks, prepared.proposal.runtime_task_id, analysis)
    evaluated = orchestrator.evaluate(request("EVALUATE", analysis, proposal_id=prepared.proposal.proposal_id))
    examples = {
        "intent_agent_decision.schema.json": prepared.decision,
        "intent_task_proposal.schema.json": evaluated.proposal,
        "intent_validation_evaluation.schema.json": evaluated.evaluation,
        "intent_orchestration.schema.json": request("PREPARE", analysis),
        "intent_orchestration_response.schema.json": evaluated,
    }
    for filename, model in examples.items():
        schema = json.loads((PROJECT / "contracts" / filename).read_text())
        jsonschema.Draft202012Validator(schema).validate(model.model_dump(mode="json"))
    models = {
        "intent_agent_decision.schema.json": IntentAgentDecision,
        "intent_task_proposal.schema.json": IntentValidationTaskProposal,
        "intent_validation_evaluation.schema.json": IntentValidationEvaluation,
        "intent_orchestration.schema.json": IntentOrchestrationRequest,
        "intent_orchestration_response.schema.json": IntentOrchestrationResponse,
    }
    for filename, model in models.items():
        schema = json.loads((PROJECT / "contracts" / filename).read_text())
        assert {key: value for key, value in schema.items() if key not in {"$schema", "$id"}} == model.model_json_schema()


def test_orchestration_request_rejects_missing_selectors_and_extra_fields():
    with pytest.raises(ValidationError):
        IntentOrchestrationRequest(operation="PREPARE")
    with pytest.raises(ValidationError):
        IntentOrchestrationRequest(operation="PREPARE", analysis_task_id=ANALYSIS_TASK, candidate_id="CAND_" + "0" * 24, target={})


@pytest.mark.parametrize("status", [TaskStatus.PENDING, TaskStatus.VALIDATING, TaskStatus.RUNNING, TaskStatus.CANCEL_REQUESTED])
def test_evaluation_active_statuses_remain_submitted_not_completed(status):
    _, _, analysis, _ = bundle()
    proposal = DecisionEngine().decide(analysis, analysis.candidates[0].candidate_id)[1]
    result = TaskResult(
        task_id=proposal.runtime_task_id,
        task_type=proposal.task_type,
        status=status,
        evidence_refs=[f"task://{proposal.runtime_task_id}/result"],
    )
    evaluation = evaluate_task_result(proposal, result)
    assert evaluation.proposal_status == IntentProposalStatus.SUBMITTED
    assert evaluation.security_outcome.value == "NOT_EVALUATED"
    assert evaluation.delivery_verified is False
    assert evaluation.business_outcome_verified is False


@pytest.mark.parametrize(("status", "expected"), [
    (TaskStatus.FAILED, IntentProposalStatus.FAILED),
    (TaskStatus.TIMED_OUT, IntentProposalStatus.FAILED),
    (TaskStatus.STOP_UNCONFIRMED, IntentProposalStatus.FAILED),
    (TaskStatus.CANCELLED, IntentProposalStatus.CANCELLED),
])
def test_evaluation_failure_statuses_do_not_confirm_security(status, expected):
    _, _, analysis, _ = bundle()
    proposal = DecisionEngine().decide(analysis, analysis.candidates[0].candidate_id)[1]
    result = TaskResult(
        task_id=proposal.runtime_task_id,
        task_type=proposal.task_type,
        status=status,
        evidence_refs=[],
    )
    evaluation = evaluate_task_result(proposal, result)
    assert evaluation.proposal_status == expected
    assert evaluation.security_outcome.value == "NOT_EVALUATED"
    assert evaluation.delivery_verified is False
    assert evaluation.business_outcome_verified is False


def test_evaluation_rejects_wrong_task_identity():
    _, _, analysis, _ = bundle()
    proposal = DecisionEngine().decide(analysis, analysis.candidates[0].candidate_id)[1]
    result = TaskResult(
        task_id="TASK_" + "0" * 32,
        task_type=proposal.task_type,
        status=TaskStatus.SUCCEEDED,
        result={"unexpected": True},
        evidence_refs=[],
    )
    evaluation = evaluate_task_result(proposal, result)
    assert evaluation.proposal_status == IntentProposalStatus.FAILED
    assert evaluation.evidence_refs == []
    assert evaluation.security_outcome.value == "NOT_EVALUATED"

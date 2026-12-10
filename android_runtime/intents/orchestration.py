"""Service-level Intent Decision and Runtime Task orchestration."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..core.session_manager import SessionManager
from ..errors import RuntimeEngineError
from ..tasks.manager import TaskManager
from ..tasks.models import RuntimeTask, TaskResult, TaskType
from .candidate_models import (
    IntentCandidateAnalysisResult,
    IntentSecurityCandidate,
    IntentValidationPlan,
)
from .decision_engine import DecisionEngine, DecisionInputError, build_runtime_task
from .decision_models import (
    IntentAgentDecision,
    IntentDecisionAction,
    IntentOrchestrationRequest,
    IntentOrchestrationResponse,
    IntentProposalStatus,
    IntentProposalTaskType,
    IntentValidationTaskProposal,
)
from .result_evaluation import evaluate_task_result


@dataclass(frozen=True)
class _AnalysisContext:
    definition: RuntimeTask
    result: TaskResult
    analysis: IntentCandidateAnalysisResult


def _error(code: str, message: str, *, status: int = 409, context: dict[str, Any] | None = None) -> RuntimeEngineError:
    return RuntimeEngineError(code, message, context=context, http_status=status)


def _semantic_task(task: RuntimeTask) -> dict[str, Any]:
    value = task.model_dump(mode="json")
    value.pop("created_at", None)
    return value


class IntentTaskOrchestrator:
    def __init__(self, tasks: TaskManager, sessions: SessionManager, decision_engine: DecisionEngine | None = None) -> None:
        self.tasks = tasks
        self.sessions = sessions
        self.decision_engine = decision_engine or DecisionEngine()

    def _task_or_none(self, task_id: str) -> TaskResult | None:
        try:
            return self.tasks.get_task(task_id)
        except RuntimeEngineError as exc:
            if exc.error_code == "TASK_NOT_FOUND":
                return None
            raise

    def _definition_or_none(self, task_id: str) -> RuntimeTask | None:
        try:
            return self.tasks.get_task_definition(task_id)
        except RuntimeEngineError as exc:
            if exc.error_code == "TASK_NOT_FOUND":
                return None
            raise

    def _load_analysis(self, task_id: str) -> _AnalysisContext:
        definition = self._definition_or_none(task_id)
        result = self._task_or_none(task_id)
        if definition is None or result is None:
            raise _error("INTENT_ANALYSIS_TASK_NOT_FOUND", "The Candidate Analysis Task is unavailable", status=404)
        if definition.task_type != TaskType.INTENT_CANDIDATE_ANALYSIS or result.task_type != TaskType.INTENT_CANDIDATE_ANALYSIS:
            raise _error("INTENT_ANALYSIS_TASK_TYPE_MISMATCH", "The selected Task is not a Candidate Analysis Task")
        if result.status.value != "SUCCEEDED":
            raise _error("INTENT_ANALYSIS_TASK_NOT_SUCCEEDED", "Only a successful Candidate Analysis Task can drive orchestration")
        canonical_ref = f"task://{task_id}/result"
        canonical = any(
            item.evidence_ref == canonical_ref
            and item.data.get("type") == "intent_candidate_analysis"
            and item.data.get("result") == result.result
            and item.target == definition.target
            for item in result.observations
        )
        if not canonical or canonical_ref not in result.evidence_refs:
            raise _error("INTENT_ANALYSIS_EVIDENCE_INVALID", "Candidate Analysis canonical Observation and persisted result do not match")
        try:
            analysis = IntentCandidateAnalysisResult.model_validate(result.result)
        except Exception as exc:
            raise _error("INTENT_ANALYSIS_RESULT_INVALID", "The persisted Candidate Analysis result failed strict validation") from exc
        if (
            analysis.analysis_task_id != task_id
            or analysis.session_id != definition.session_id
            or analysis.target != definition.target
            or analysis.package_name != definition.target.package_name
        ):
            raise _error("INTENT_ANALYSIS_TARGET_MISMATCH", "Candidate Analysis identity differs from its persisted Task definition")
        return _AnalysisContext(definition, result, analysis)

    @staticmethod
    def _candidate(context: _AnalysisContext, candidate_id: str) -> IntentSecurityCandidate:
        matches = [item for item in context.analysis.candidates if item.candidate_id == candidate_id]
        if len(matches) != 1:
            raise _error("INTENT_CANDIDATE_NOT_FOUND", "The selected Candidate is not present exactly once", status=404)
        return matches[0]

    @staticmethod
    def _plan(context: _AnalysisContext, candidate_id: str, plan_id: str | None) -> IntentValidationPlan | None:
        plans = [item for item in context.analysis.validation_plans if item.candidate_id == candidate_id]
        if plan_id is not None:
            matches = [item for item in plans if item.plan_id == plan_id]
            if len(matches) != 1:
                raise _error("INTENT_VALIDATION_PLAN_NOT_FOUND", "The selected Validation Plan does not belong to the Candidate", status=404)
            return matches[0]
        if len(plans) > 1:
            raise _error("INTENT_VALIDATION_PLAN_AMBIGUOUS", "Multiple Validation Plans require an explicit validation_plan_id")
        return plans[0] if plans else None

    def load_candidate_plan(self, task_id: str, candidate_id: str, plan_id: str | None):
        """Load canonical persisted Candidate/Plan binding for governed consumers."""
        context = self._load_analysis(task_id)
        candidate = self._candidate(context, candidate_id)
        plan = self._plan(context, candidate_id, plan_id)
        return context, candidate, plan

    def _decide(
        self,
        context: _AnalysisContext,
        candidate_id: str,
        plan_id: str | None,
        *,
        attached: bool | None,
        suggestion=None,
    ) -> tuple[IntentAgentDecision, IntentValidationTaskProposal, IntentSecurityCandidate, IntentValidationPlan | None]:
        candidate = self._candidate(context, candidate_id)
        plan = self._plan(context, candidate_id, plan_id)
        try:
            decision, proposal = self.decision_engine.decide(
                context.analysis,
                candidate_id,
                plan_id,
                session_attached=attached,
                suggestion=suggestion,
            )
        except DecisionInputError as exc:
            raise _error("INTENT_DECISION_INPUT_INVALID", str(exc), status=422) from exc
        self._validate_proposal_identity(context, candidate, plan, proposal)
        return decision, proposal, candidate, plan

    def _validate_proposal_identity(
        self,
        context: _AnalysisContext,
        candidate: IntentSecurityCandidate,
        plan: IntentValidationPlan | None,
        proposal: IntentValidationTaskProposal,
    ) -> None:
        if (
            proposal.analysis_task_id != context.analysis.analysis_task_id
            or proposal.candidate_id != candidate.candidate_id
            or proposal.session_id != context.analysis.session_id
            or proposal.target != context.analysis.target
            or proposal.package_name != candidate.package_name
            or proposal.component_name != candidate.component_name
            or proposal.validation_plan_id != (plan.plan_id if plan else None)
        ):
            raise _error("INTENT_PROPOSAL_BINDING_INVALID", "Proposal identity differs from the persisted Candidate/Plan binding")
        if proposal.task_type == IntentProposalTaskType.OBSERVATION and proposal.parameters.get("surface_task_id") != candidate.intent_surface_id:
            raise _error("INTENT_PROPOSAL_SURFACE_MISMATCH", "Observation Proposal does not use the Candidate's unique Surface")
        if proposal.task_type == IntentProposalTaskType.CANDIDATE_ANALYSIS:
            expected_surface = candidate.surface_task_ids or context.analysis.surface_task_ids
            expected_observations = candidate.observation_task_ids or context.analysis.observation_task_ids
            if proposal.parameters.get("surface_task_ids") != expected_surface or proposal.parameters.get("observation_task_ids") != expected_observations:
                raise _error("INTENT_PROPOSAL_SOURCE_MISMATCH", "Candidate Analysis Proposal sources differ from the selected Candidate")
        allowed_task_ids = {
            context.analysis.analysis_task_id,
            *context.analysis.surface_task_ids,
            *context.analysis.observation_task_ids,
        }
        allowed_refs = {
            *context.analysis.evidence_refs,
            *candidate.evidence_refs,
            *(plan.evidence_refs if plan else []),
            f"task://{context.analysis.analysis_task_id}/result",
        }
        for ref in proposal.required_evidence_refs:
            if ref not in allowed_refs:
                raise _error("INTENT_PROPOSAL_EVIDENCE_MISMATCH", "Proposal contains an Evidence reference outside the persisted analysis graph")
            if ref.startswith("task://") and ref.removeprefix("task://").removesuffix("/result") not in allowed_task_ids:
                raise _error("INTENT_PROPOSAL_EVIDENCE_MISMATCH", "Proposal references a Task outside the analysis graph")
            if ref.startswith("script://"):
                execution_id = ref.removeprefix("script://").split("/", 1)[0]
                allowed_execution_ids = {
                    self._task_or_none(task_id).script_execution_id
                    for task_id in proposal.observation_task_ids
                    if self._task_or_none(task_id) is not None
                }
                if execution_id not in allowed_execution_ids:
                    raise _error("INTENT_PROPOSAL_EVIDENCE_MISMATCH", "Proposal references an unrelated Script execution")
        self._validate_source_graph(proposal)

    def _validate_source_graph(self, proposal: IntentValidationTaskProposal) -> None:
        for task_id in proposal.surface_task_ids:
            definition = self._definition_or_none(task_id)
            result = self._task_or_none(task_id)
            if (
                definition is None
                or result is None
                or definition.task_type != TaskType.INTENT_SURFACE_DISCOVERY
                or result.task_type != TaskType.INTENT_SURFACE_DISCOVERY
                or result.status.value != "SUCCEEDED"
                or definition.session_id != proposal.session_id
                or definition.target != proposal.target
                or f"task://{task_id}/result" not in result.evidence_refs
            ):
                raise _error("INTENT_SOURCE_EVIDENCE_INVALID", "A referenced Surface Task is invalid or outside the Proposal binding", context={"source_task_id": task_id})
        for task_id in proposal.observation_task_ids:
            definition = self._definition_or_none(task_id)
            result = self._task_or_none(task_id)
            if (
                definition is None
                or result is None
                or definition.task_type != TaskType.INTENT_RUNTIME_OBSERVATION
                or result.task_type != TaskType.INTENT_RUNTIME_OBSERVATION
                or result.status.value != "SUCCEEDED"
                or definition.session_id != proposal.session_id
                or definition.target != proposal.target
                or f"task://{task_id}/result" not in result.evidence_refs
                or not result.script_execution_id
                or (result.result.get("script_status") or result.result.get("status")) != "SCRIPT_COMPLETED"
            ):
                raise _error("INTENT_SOURCE_EVIDENCE_INVALID", "A referenced Observation Task is invalid or outside the Proposal binding", context={"source_task_id": task_id})

    def _preflight(self, proposal: IntentValidationTaskProposal) -> None:
        task = build_runtime_task(proposal)
        try:
            self.tasks.validator.validate(task)
        except RuntimeEngineError:
            raise
        except Exception as exc:
            raise _error("INTENT_PROPOSAL_PREFLIGHT_FAILED", str(exc), status=422) from exc

    def prepare(self, request: IntentOrchestrationRequest) -> IntentOrchestrationResponse:
        context = self._load_analysis(request.analysis_task_id)
        candidate = self._candidate(context, request.candidate_id)
        attached = True if candidate.delivery_verified is False else None
        decision, proposal, candidate, plan = self._decide(
            context,
            request.candidate_id,
            request.validation_plan_id,
            attached=attached,
            suggestion=request.suggestion,
        )
        existing = self._task_or_none(proposal.runtime_task_id)
        if existing is not None:
            return self._evaluate_response(decision, proposal, existing, submission_created=False)
        if decision.decision == IntentDecisionAction.ACCEPT_FOR_VALIDATION and proposal.task_type == IntentProposalTaskType.OBSERVATION:
            try:
                self._preflight(proposal)
            except RuntimeEngineError as exc:
                decision, proposal, candidate, plan = self._decide(
                    context,
                    request.candidate_id,
                    request.validation_plan_id,
                    attached=False,
                )
                proposal.failure_reason = exc.detail.error_message
        return IntentOrchestrationResponse(decision=decision, proposal=proposal)

    def submit(self, request: IntentOrchestrationRequest) -> IntentOrchestrationResponse:
        context = self._load_analysis(request.analysis_task_id)
        candidate = self._candidate(context, request.candidate_id)
        decision, proposal, candidate, plan = self._decide(
            context,
            request.candidate_id,
            request.validation_plan_id,
            attached=True if candidate.delivery_verified is False else None,
        )
        existing_definition = self._definition_or_none(proposal.runtime_task_id)
        if existing_definition is not None:
            if _semantic_task(existing_definition) != _semantic_task(build_runtime_task(proposal)):
                raise _error("TASK_ID_PAYLOAD_MISMATCH", "The existing Task ID belongs to a different Task definition")
            existing = self._task_or_none(proposal.runtime_task_id)
            return self._evaluate_response(decision, proposal, existing, submission_created=False)
        if decision.decision != IntentDecisionAction.ACCEPT_FOR_VALIDATION or proposal.status != IntentProposalStatus.READY:
            return IntentOrchestrationResponse(decision=decision, proposal=proposal)
        try:
            self._preflight(proposal)
            result, created = self.tasks.submit_task_idempotent(build_runtime_task(proposal))
        except RuntimeEngineError as exc:
            proposal.status = IntentProposalStatus.FAILED
            proposal.failure_reason = exc.detail.error_message
            decision.decision = IntentDecisionAction.BLOCKED
            decision.blocked_reasons = list(dict.fromkeys([*decision.blocked_reasons, exc.detail.error_message]))
            return IntentOrchestrationResponse(decision=decision, proposal=proposal, submission_created=False)
        proposal.status = IntentProposalStatus.SUBMITTED
        return self._evaluate_response(decision, proposal, result, submission_created=created)

    def evaluate(self, request: IntentOrchestrationRequest) -> IntentOrchestrationResponse:
        context = self._load_analysis(request.analysis_task_id)
        decision, proposal, _, _ = self._decide(
            context,
            request.candidate_id,
            request.validation_plan_id,
            attached=True,
        )
        result = self._task_or_none(proposal.runtime_task_id)
        if result is None:
            if proposal.task_type == IntentProposalTaskType.OBSERVATION and proposal.status == IntentProposalStatus.READY:
                try:
                    self._preflight(proposal)
                except RuntimeEngineError as exc:
                    proposal.status = IntentProposalStatus.BLOCKED
                    proposal.failure_reason = exc.detail.error_message
                    decision.decision = IntentDecisionAction.BLOCKED
                    decision.blocked_reasons = list(dict.fromkeys([
                        *decision.blocked_reasons,
                        exc.detail.error_message,
                    ]))
            return IntentOrchestrationResponse(decision=decision, proposal=proposal)
        return self._evaluate_response(decision, proposal, result, submission_created=False)

    def _source_results(self, proposal: IntentValidationTaskProposal) -> dict[str, TaskResult]:
        results: dict[str, TaskResult] = {}
        if proposal.task_type != IntentProposalTaskType.CANDIDATE_ANALYSIS:
            return results
        for task_id in proposal.observation_task_ids:
            definition = self._definition_or_none(task_id)
            result = self._task_or_none(task_id)
            if (
                definition is None
                or result is None
                or definition.task_type != TaskType.INTENT_RUNTIME_OBSERVATION
                or result.status.value != "SUCCEEDED"
                or definition.session_id != proposal.session_id
                or definition.target != proposal.target
                or not result.script_execution_id
                or (result.result.get("script_status") or result.result.get("status")) != "SCRIPT_COMPLETED"
            ):
                raise _error(
                    "INTENT_SOURCE_EVIDENCE_INVALID",
                    "A source Observation Task is missing or no longer has valid same-target completed Evidence",
                    context={"source_task_id": task_id},
                )
            results[task_id] = result
        return results

    def _evaluate_response(
        self,
        decision: IntentAgentDecision,
        proposal: IntentValidationTaskProposal,
        result: TaskResult,
        *,
        submission_created: bool,
    ) -> IntentOrchestrationResponse:
        try:
            source_results = self._source_results(proposal)
            evaluation = evaluate_task_result(proposal, result, source_results=source_results)
        except RuntimeEngineError as exc:
            proposal.status = IntentProposalStatus.FAILED
            proposal.failure_reason = exc.detail.error_message
            evaluation = evaluate_task_result(proposal, None)
            evaluation.limitations.append(exc.detail.error_message)
        proposal.result_evidence_refs = evaluation.evidence_refs
        proposal.result_evidence_refs_truncated = evaluation.evidence_refs_truncated
        proposal.status = evaluation.proposal_status
        if proposal.status in {IntentProposalStatus.FAILED, IntentProposalStatus.CANCELLED}:
            if evaluation.limitations:
                proposal.failure_reason = evaluation.limitations[0]
            elif result.errors:
                proposal.failure_reason = result.errors[-1].error_message
        return IntentOrchestrationResponse(
            decision=decision,
            proposal=proposal,
            evaluation=evaluation,
            task_result=result,
            submission_created=submission_created,
        )

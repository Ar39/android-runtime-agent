#!/usr/bin/env python3
"""Export Observation, Runtime Task, and Frida Script JSON Schemas."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from android_runtime.active.models import (
    ActiveApprovalRequest,
    ActiveApprovalRequestView,
    ActiveAuthorization,
    ActiveAuthorizationRequest,
    ActiveExecutionPolicy,
    ActiveExecutionResult,
    ActiveScriptArtifact,
    ActiveValidation,
    ActiveValidationPrepareRequest,
    ActiveValidationResponse,
)
from android_runtime.installed_apps import InstalledAppTarget, InstalledTargetBinding
from android_runtime.intents.candidate_models import (
    IntentCandidateAnalysisResult,
    IntentRiskAssessment,
    IntentSecurityCandidate,
    IntentValidationPlan,
)
from android_runtime.intents.decision_models import (
    IntentAgentDecision,
    IntentOrchestrationRequest,
    IntentOrchestrationResponse,
    IntentValidationEvaluation,
    IntentValidationTaskProposal,
)
from android_runtime.intents.models import DeepLinkRoute, IntentComponent, IntentDiscoveryResult, IntentObservationPayload, IntentSurfaceCorrelation
from android_runtime.models import RuntimeObservation
from android_runtime.scripts.models import FridaScriptContract
from android_runtime.tasks.models import RuntimeTask
from android_runtime.tasks.registry import get_task_registry
from android_runtime.webview.models import WebViewFinding, WebViewTestInput, WebViewTestReport


def _runtime_task_schema() -> dict:
    base = RuntimeTask.model_json_schema()
    definitions = dict(base.pop("$defs", {}))
    variants = []
    for task_type, registration in get_task_registry().items():
        parameter_schema = registration.parameter_model.model_json_schema()
        definitions.update(parameter_schema.pop("$defs", {}))
        variant = copy.deepcopy(base)
        variant["title"] = f"{task_type.value.title().replace('_', '')}RuntimeTask"
        variant["properties"]["task_type"] = {
            "const": task_type.value,
            "description": f"Discriminator for {task_type.value}",
        }
        variant["properties"]["parameters"] = parameter_schema
        variants.append(variant)
    return {
        "title": "RuntimeTask",
        "type": "object",
        "oneOf": variants,
        "$defs": definitions,
    }


def main() -> None:
    project = Path(__file__).resolve().parents[1]
    documents = {
        "runtime_observation.schema.json": RuntimeObservation.model_json_schema(),
        "installed_app_target.schema.json": InstalledAppTarget.model_json_schema(),
        "installed_target_binding.schema.json": InstalledTargetBinding.model_json_schema(),
        "runtime_task.schema.json": _runtime_task_schema(),
        "frida_script.schema.json": FridaScriptContract.model_json_schema(),
        "intent_component.schema.json": IntentComponent.model_json_schema(),
        "deep_link_route.schema.json": DeepLinkRoute.model_json_schema(),
        "intent_discovery.schema.json": IntentDiscoveryResult.model_json_schema(),
        "intent_observation.schema.json": IntentObservationPayload.model_json_schema(),
        "intent_surface_correlation.schema.json": IntentSurfaceCorrelation.model_json_schema(),
        "intent_candidate.schema.json": IntentSecurityCandidate.model_json_schema(),
        "intent_risk_assessment.schema.json": IntentRiskAssessment.model_json_schema(),
        "intent_validation_plan.schema.json": IntentValidationPlan.model_json_schema(),
        "intent_candidate_analysis.schema.json": IntentCandidateAnalysisResult.model_json_schema(),
        "intent_agent_decision.schema.json": IntentAgentDecision.model_json_schema(),
        "intent_task_proposal.schema.json": IntentValidationTaskProposal.model_json_schema(),
        "intent_validation_evaluation.schema.json": IntentValidationEvaluation.model_json_schema(),
        "intent_orchestration.schema.json": IntentOrchestrationRequest.model_json_schema(),
        "intent_orchestration_response.schema.json": IntentOrchestrationResponse.model_json_schema(),
        "webview_test_input.schema.json": WebViewTestInput.model_json_schema(),
        "webview_finding.schema.json": WebViewFinding.model_json_schema(),
        "webview_test_report.schema.json": WebViewTestReport.model_json_schema(),
        "active_validation.schema.json": ActiveValidation.model_json_schema(),
        "active_validation_prepare.schema.json": ActiveValidationPrepareRequest.model_json_schema(),
        "active_validation_approval_request.schema.json": ActiveApprovalRequest.model_json_schema(),
        "active_validation_approval_request_view.schema.json": ActiveApprovalRequestView.model_json_schema(),
        "active_validation_authorization_request.schema.json": ActiveAuthorizationRequest.model_json_schema(),
        "active_authorization.schema.json": ActiveAuthorization.model_json_schema(),
        "active_execution_policy.schema.json": ActiveExecutionPolicy.model_json_schema(),
        "active_script_artifact.schema.json": ActiveScriptArtifact.model_json_schema(),
        "active_validation_result.schema.json": ActiveExecutionResult.model_json_schema(),
        "active_validation_response.schema.json": ActiveValidationResponse.model_json_schema(),
    }
    for filename, model_schema in documents.items():
        schema = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": f"https://local.android-runtime/contracts/{filename}",
            **model_schema,
        }
        target = project / "contracts" / filename
        target.write_text(json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(target)


if __name__ == "__main__":
    main()

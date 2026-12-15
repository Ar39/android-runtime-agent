"""Thin adapter over the existing ActiveValidationEngine; no second execution path."""

from __future__ import annotations

import hashlib

from ..active.models import ActiveApprovalRequest, ActiveAuthorizationRequest, ActiveValidation, ActiveValidationPrepareRequest
from ..webview_assessment.models import WebViewPostureAssessment
from .models import ArtifactBinding, AuthorizationRequirement, ValidationTargetBinding, WebViewValidationCandidate, WebViewValidationPlan
from .registry import require_capability


def candidate_from_assessment(assessment: WebViewPostureAssessment, prepared: ActiveValidation, webview_instance_id: str) -> WebViewValidationCandidate:
    if (assessment.source != "DEVICE_LIVE" or not assessment.independent_evidence_valid
            or assessment.identity_status != "VERIFIED"):
        raise ValueError("Candidate requires a complete independently verified DEVICE_LIVE Phase 3E Assessment")
    if not prepared.intent:
        raise ValueError("Prepared Runtime Validation has no Intent Binding")
    expected = (assessment.device_id, assessment.package_name, assessment.apk_sha256)
    actual = (prepared.device_id, prepared.target_package, prepared.intent.apk_sha256)
    if expected != actual:
        raise ValueError("Assessment and current Runtime Target differ")
    instance = next(item for item in assessment.instances if item.webview_instance_id == webview_instance_id)
    navigation = [item for item in assessment.observations if item.observation_type == "NAVIGATION"
                  and item.webview_instance_id == webview_instance_id]
    material = f"{assessment.assessment_id}\0{assessment.execution_id}\0{webview_instance_id}"
    return WebViewValidationCandidate(
        candidate_id="WVC_" + hashlib.sha256(material.encode()).hexdigest()[:24],
        assessment_id=assessment.assessment_id, execution_id=assessment.execution_id,
        device_id=assessment.device_id, package_name=assessment.package_name, apk_sha256=assessment.apk_sha256,
        activity_instance_id=instance.activity_instance_id, webview_instance_id=webview_instance_id,
        navigation_context=navigation, validation_category="WEBVIEW_BRIDGE_REGISTRATION_VALIDATION",
        observed_evidence_refs=instance.evidence_refs, risk_level="INFO", confidence="HIGH",
        limitations=list(assessment.limitations), runtime_candidate_id=prepared.candidate_id,
        runtime_plan_id=prepared.validation_plan_id,
    )


def build_validation_plan(candidate: WebViewValidationCandidate, prepared: ActiveValidation) -> WebViewValidationPlan:
    require_capability(candidate.validation_category, for_execution=True)
    if (candidate.runtime_candidate_id != prepared.candidate_id
            or candidate.runtime_plan_id != prepared.validation_plan_id or not prepared.intent):
        raise ValueError("Candidate and prepared Runtime selectors differ")
    artifact = prepared.script_artifact
    target = ValidationTargetBinding(
        device_id=prepared.device_id, package_name=prepared.target_package, apk_sha256=prepared.intent.apk_sha256,
        session_id=prepared.session_id, process_identity=prepared.target.process_identity,
        dispatch_id=prepared.intent.dispatch_id,
    )
    if (candidate.device_id, candidate.package_name, candidate.apk_sha256) != (
            target.device_id, target.package_name, target.apk_sha256):
        raise ValueError("Candidate Target and Runtime Target differ")
    artifact_binding = ArtifactBinding(
        artifact_id=artifact.artifact_id, script_hash=artifact.script_hash, execution_id=artifact.execution_id)
    return WebViewValidationPlan(
        plan_id="WVP_" + hashlib.sha256(f"{candidate.candidate_id}:{artifact.script_hash}".encode()).hexdigest()[:24],
        candidate_id=candidate.candidate_id, validation_capability=candidate.validation_category,
        target_binding=target, required_authorization=AuthorizationRequirement(),
        registered_script_artifact=artifact_binding,
        expected_observations=["hooks_installed", "javascript_interface_observation", "navigation_context"],
        timeout=5,
        evidence_requirements=["RAW_FRIDA_MESSAGES", "EXACT_INTERFACE_HOOK_METHOD", "VALID_ACTIVITY_RECEIPT",
                               "WEBVIEW_ANCHOR", "STRICT_MONOTONIC_ORDER", "UNIQUE_EVIDENCE_REFERENCES"],
        success_criteria=["Registration/removal lifecycle independently verified; no exploitability claim"],
        failure_criteria=["Missing identity", "Invalid Hook", "Cross-instance Evidence", "Invalid temporal order"],
        stop_conditions=["Approval refusal/expiry", "Target or Artifact change", "Cancellation", "Timeout"],
        runtime_validation_id=prepared.validation_id, runtime_candidate_id=prepared.candidate_id,
        runtime_plan_id=prepared.validation_plan_id,
    )


class WebViewValidationExecutor:
    def __init__(self, active_engine):
        self.active = active_engine

    def prepare(self, analysis_task_id: str, runtime_candidate_id: str, runtime_plan_id: str) -> ActiveValidation:
        return self.active.prepare(ActiveValidationPrepareRequest(
            analysis_task_id=analysis_task_id, candidate_id=runtime_candidate_id,
            validation_plan_id=runtime_plan_id, validation_type="INTENT_DELIVERY_PROBE",
        )).validation

    def request_approval(self, plan: WebViewValidationPlan, expires_at):
        self._validate_current(plan)
        return self.active.request_approval(plan.runtime_validation_id, ActiveApprovalRequest(expires_at=expires_at))

    def authorize(self, plan: WebViewValidationPlan, expires_at, approval_token: str) -> ActiveValidation:
        self._validate_current(plan)
        return self.active.authorize(plan.runtime_validation_id, ActiveAuthorizationRequest(
            level="ACTIVE_VALIDATION", allowed_capabilities=["INTENT_DELIVERY_PROBE"],
            expires_at=expires_at, approval_token=approval_token,
        )).validation

    def submit(self, plan: WebViewValidationPlan):
        self._validate_current(plan)
        return self.active.submit(plan.runtime_validation_id)

    def status(self, plan: WebViewValidationPlan):
        self._validate_current(plan)
        return self.active.get_status(plan.runtime_validation_id)

    def cancel(self, plan: WebViewValidationPlan):
        self._validate_current(plan)
        return self.active.cancel(plan.runtime_validation_id)

    def _validate_current(self, plan: WebViewValidationPlan):
        record = self.active.store.get(plan.runtime_validation_id)
        if (record.candidate_id != plan.runtime_candidate_id
                or record.validation_plan_id != plan.runtime_plan_id or not record.intent):
            raise ValueError("Plan Runtime selectors are no longer valid")
        artifact = record.script_artifact
        target = plan.target_binding
        if (record.device_id != target.device_id or record.target_package != target.package_name
                or record.session_id != target.session_id or record.target.process_identity != target.process_identity
                or record.intent.apk_sha256 != target.apk_sha256 or record.intent.dispatch_id != target.dispatch_id):
            raise ValueError("Plan Target Binding changed")
        if (artifact.artifact_id != plan.registered_script_artifact.artifact_id
                or artifact.script_hash != plan.registered_script_artifact.script_hash):
            raise ValueError("Plan Script Artifact changed")

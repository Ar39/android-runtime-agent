"""Thin adapter over the existing ActiveValidationEngine; no second execution path."""

from __future__ import annotations

import hashlib

from ..active.models import ActiveApprovalRequest, ActiveAuthorizationRequest, ActiveValidation, ActiveValidationPrepareRequest
from ..webview_assessment.models import WebViewPostureAssessment
from .models import (
    ArtifactBinding, AuthorizationRequirement, RuntimeWebViewCorrelation, ValidationTargetBinding,
    WebViewValidationCandidate, WebViewValidationPlan,
)
from .registry import require_capability


def candidate_from_assessment(
    assessment: WebViewPostureAssessment,
    prepared: ActiveValidation,
    webview_instance_id: str | None = None,
    source_activity_instance_id: str | None = None,
    validation_category: str = "WEBVIEW_BRIDGE_REGISTRATION_VALIDATION",
) -> WebViewValidationCandidate:
    if (assessment.source != "DEVICE_LIVE" or not assessment.independent_evidence_valid
            or assessment.identity_status != "VERIFIED"):
        raise ValueError("Candidate requires a complete independently verified DEVICE_LIVE Phase 3E Assessment")
    if not prepared.intent:
        raise ValueError("Prepared Runtime Validation has no Intent Binding")
    expected = (assessment.device_id, assessment.package_name, assessment.apk_sha256)
    actual = (prepared.device_id, prepared.target_package, prepared.intent.apk_sha256)
    if expected != actual:
        raise ValueError("Assessment and current Runtime Target differ")
    if webview_instance_id is None:
        if len(assessment.instances) != 1:
            raise ValueError("Source Assessment requires an explicit source_webview_instance_id when multiple WebViews exist")
        instance = assessment.instances[0]
        webview_instance_id = instance.webview_instance_id
    matches = [item for item in assessment.instances if item.webview_instance_id == webview_instance_id]
    if len(matches) != 1:
        raise ValueError("Specified source WebView Instance does not exist uniquely in the Assessment")
    instance = matches[0]
    if source_activity_instance_id is not None and source_activity_instance_id != instance.activity_instance_id:
        raise ValueError("Specified source Activity Instance does not belong to the selected WebView")
    navigation = [item for item in assessment.observations if item.observation_type == "NAVIGATION"
                  and item.webview_instance_id == webview_instance_id]
    material = f"{assessment.assessment_id}\0{assessment.execution_id}\0{webview_instance_id}"
    return WebViewValidationCandidate(
        candidate_id="WVC_" + hashlib.sha256(material.encode()).hexdigest()[:24],
        assessment_id=assessment.assessment_id, execution_id=assessment.execution_id,
        device_id=assessment.device_id, package_name=assessment.package_name, apk_sha256=assessment.apk_sha256,
        activity_instance_id=instance.activity_instance_id, webview_instance_id=webview_instance_id,
        navigation_context=navigation, validation_category=validation_category,
        observed_evidence_refs=instance.evidence_refs, risk_level="INFO", confidence="HIGH",
        limitations=list(assessment.limitations), runtime_candidate_id=prepared.candidate_id,
        runtime_plan_id=prepared.validation_plan_id,
        source_webview_instance_id=webview_instance_id,
        source_activity_instance_id=instance.activity_instance_id,
    )


def build_validation_plan(candidate: WebViewValidationCandidate, prepared: ActiveValidation,
                          file_access_fixture=None) -> WebViewValidationPlan:
    require_capability(candidate.validation_category, for_execution=True)
    if (candidate.runtime_candidate_id != prepared.candidate_id
            or candidate.runtime_plan_id != prepared.validation_plan_id or not prepared.intent):
        raise ValueError("Candidate and prepared Runtime selectors differ")
    artifact = prepared.script_artifact
    file_access_fixture = file_access_fixture or prepared.file_access_fixture
    if candidate.validation_category == "WEBVIEW_FILE_ACCESS_BOUNDARY_VALIDATION":
        if file_access_fixture is None or prepared.file_access_fixture != file_access_fixture:
            raise ValueError("File Access Plan requires the exact prepared Canary Fixture")
    elif file_access_fixture is not None:
        raise ValueError("A Canary Fixture is only valid for File Access Validation")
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
        expected_observations=(["file_access_attempt", "file_access_native_observation", "file_access_callback"]
                               if file_access_fixture is not None else
                               ["hooks_installed", "javascript_interface_observation", "navigation_context"]),
        timeout=5,
        evidence_requirements=["RAW_FRIDA_MESSAGES", "EXACT_INTERFACE_HOOK_METHOD", "VALID_ACTIVITY_RECEIPT",
                               "WEBVIEW_ANCHOR", "STRICT_MONOTONIC_ORDER", "UNIQUE_EVIDENCE_REFERENCES"],
        success_criteria=["Registration/removal lifecycle independently verified; no exploitability claim"],
        failure_criteria=["Missing identity", "Invalid Hook", "Cross-instance Evidence", "Invalid temporal order"],
        stop_conditions=["Approval refusal/expiry", "Target or Artifact change", "Cancellation", "Timeout"],
        runtime_validation_id=prepared.validation_id, runtime_candidate_id=prepared.candidate_id,
        runtime_plan_id=prepared.validation_plan_id,
        activity_class=prepared.intent.component,
        navigation_context_required=False,
        file_access_fixture=file_access_fixture,
    )


def correlate_runtime_webview(candidate: WebViewValidationCandidate, plan: WebViewValidationPlan,
                              verified: dict) -> RuntimeWebViewCorrelation:
    """Resolve current instances through trusted Activity/Dispatch/Execution/Target Evidence."""
    instances = list(verified.get("instances") or [])
    if plan.file_access_fixture is not None:
        instances = [item for item in instances
                     if item.get("controlled_fixture_id") == plan.file_access_fixture.fixture_id]
    candidates = [item["webview_instance_id"] for item in instances if item.get("webview_instance_id")]
    context = verified.get("execution_context") or {}
    identity = verified.get("identity") or {}
    source_wid = candidate.source_webview_instance_id or candidate.webview_instance_id
    source_aid = candidate.source_activity_instance_id or candidate.activity_instance_id
    base = {"source_webview_instance_id": source_wid, "source_activity_instance_id": source_aid,
            "execution_id": context.get("execution_id") or identity.get("execution_id") or "UNRESOLVED",
            "dispatch_id": context.get("dispatch_id") or plan.target_binding.dispatch_id,
            "candidate_instance_ids": candidates}
    target = plan.target_binding
    execution_and_target_valid = (
        identity.get("execution_id") == context.get("execution_id")
        and identity.get("dispatch_id") == target.dispatch_id == context.get("dispatch_id")
        and identity.get("device_id") == candidate.device_id == context.get("device_id")
        and identity.get("package_name") == candidate.package_name == context.get("package_name")
        and identity.get("apk_sha256") == candidate.apk_sha256 == context.get("apk_sha256")
        and identity.get("session_id") == target.session_id == context.get("session_id")
        and context.get("process_identity") == target.process_identity
    )
    if not execution_and_target_valid:
        return RuntimeWebViewCorrelation(status="BLOCKED", reason="Current Execution/Target/Dispatch identity is inconsistent", **base)
    if not candidates:
        reason = ("No current controlled Fixture WebView with the exact Fixture identity was discovered"
                  if plan.file_access_fixture is not None else "No current Runtime WebView instance was discovered")
        return RuntimeWebViewCorrelation(status="NEED_MORE_EVIDENCE", reason=reason, **base)
    matched = []
    for instance in instances:
        wid, aid = instance.get("webview_instance_id"), instance.get("activity_instance_id")
        has_activity_ownership = any(
            item.get("activity_instance_id") == aid
            and item.get("dispatch_id") == target.dispatch_id
            and item.get("activity_class") == plan.activity_class
            and item.get("lifecycle") in {"CREATED", "NEW_INTENT", "STARTED", "RESUMED", "PAUSED", "STOPPED"}
            for item in verified.get("activity_bindings") or []
        )
        if has_activity_ownership:
            matched.append((wid, aid))
    base["matched_instance_ids"] = [wid for wid, _aid in matched]
    if not matched:
        return RuntimeWebViewCorrelation(status="BLOCKED", reason="No WebView has the required current Activity/Dispatch ownership Evidence", **base)
    if len(matched) > 1:
        return RuntimeWebViewCorrelation(status="NEED_MORE_EVIDENCE", reason="Multiple WebViews match trusted Activity/Dispatch Evidence; ambiguity remains", **base)
    wid, aid = matched[0]
    return RuntimeWebViewCorrelation(
        status="VERIFIED", current_webview_instance_id=wid, current_activity_instance_id=aid,
        reason="A unique current WebView matches trusted Activity, Dispatch, Execution, Target and ownership Evidence; source IDs are provenance only",
        **base,
    )


class WebViewValidationExecutor:
    def __init__(self, active_engine):
        self.active = active_engine

    def prepare(self, analysis_task_id: str, runtime_candidate_id: str, runtime_plan_id: str,
                file_access_fixture=None) -> ActiveValidation:
        return self.active.prepare(ActiveValidationPrepareRequest(
            analysis_task_id=analysis_task_id, candidate_id=runtime_candidate_id,
            validation_plan_id=runtime_plan_id,
            validation_type=("WEBVIEW_FILE_ACCESS_VALIDATION" if file_access_fixture is not None
                             else "INTENT_DELIVERY_PROBE"),
            file_access_fixture=file_access_fixture,
        )).validation

    def request_approval(self, plan: WebViewValidationPlan, expires_at):
        self._validate_current(plan)
        return self.active.request_approval(plan.runtime_validation_id, ActiveApprovalRequest(expires_at=expires_at))

    def authorize(self, plan: WebViewValidationPlan, expires_at, approval_token: str) -> ActiveValidation:
        self._validate_current(plan)
        return self.active.authorize(plan.runtime_validation_id, ActiveAuthorizationRequest(
            level="ACTIVE_VALIDATION",
            allowed_capabilities=["WEBVIEW_FILE_ACCESS_VALIDATION" if plan.file_access_fixture is not None
                                  else "INTENT_DELIVERY_PROBE"],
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
        if record.file_access_fixture != plan.file_access_fixture:
            raise ValueError("Plan Canary Fixture changed")

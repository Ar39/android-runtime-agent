from datetime import datetime, timedelta, timezone

import pytest

from android_runtime.webview_assessment.models import PostureObservation
from android_runtime.webview_validation import capability_registry, require_capability, verify_bridge_registration
from android_runtime.webview_validation.models import ArtifactBinding, AuthorizationRequirement, ValidationTargetBinding, WebViewValidationPlan

NOW = datetime.now(timezone.utc)
IDENTITY = {
    "task_id": "TASK_" + "a" * 32, "execution_id": "EXE_" + "b" * 32,
    "validation_id": "VAL_" + "c" * 32, "device_id": "device", "package_name": "com.insecureshop",
    "apk_sha256": "a" * 64, "session_id": "SES_" + "d" * 32, "candidate_id": "CAND_" + "e" * 24,
    "plan_id": "IVP_" + "f" * 24, "dispatch_id": "DSP_" + "1" * 32,
    "script_artifact_id": "ASA_" + "2" * 32, "script_hash": "3" * 64,
}
TARGET = ValidationTargetBinding(device_id="device", package_name="com.insecureshop", apk_sha256="a" * 64,
                                 session_id=IDENTITY["session_id"], process_identity="process", dispatch_id=IDENTITY["dispatch_id"])
PLAN = WebViewValidationPlan(
    plan_id="WVP_" + "4" * 24, candidate_id="WVC_" + "5" * 24,
    validation_capability="WEBVIEW_BRIDGE_REGISTRATION_VALIDATION", target_binding=TARGET,
    required_authorization=AuthorizationRequirement(), registered_script_artifact=ArtifactBinding(
        artifact_id=IDENTITY["script_artifact_id"], script_hash=IDENTITY["script_hash"]),
    expected_observations=["javascript_interface_observation"], timeout=5,
    evidence_requirements=["RAW"], success_criteria=["lifecycle"], failure_criteria=["invalid"],
    stop_conditions=["cancel"], runtime_validation_id=IDENTITY["validation_id"],
    runtime_candidate_id=IDENTITY["candidate_id"], runtime_plan_id=IDENTITY["plan_id"],
)


def interface(event, *, name="bridge", wid="wv-1", aid="activity-1", mono=100, ref=1):
    return PostureObservation(
        observation_type="INTERFACE", property="javascriptInterface", observed_value=name,
        collection_status="OBSERVED", source_method="addJavascriptInterface" if event == "REGISTERED" else "removeJavascriptInterface",
        webview_instance_id=wid, activity_instance_id=aid, dispatch_id=IDENTITY["dispatch_id"],
        timestamp=NOW + timedelta(milliseconds=mono), event_monotonic_ms=mono,
        evidence_ref=f"script://{IDENTITY['execution_id']}/message/{ref}", scope="TARGET_ACTIVITY",
        interface_event=event, interface_class="com.example.Bridge" if event == "REGISTERED" else None,
        interface_name=name,
    )


def verified(events, *, hooks=True):
    return {"identity": IDENTITY, "chain_complete": True, "installed_hooks": list([
        "WebView.addJavascriptInterface", "WebView.removeJavascriptInterface"] if hooks else []),
        "instances": [{"webview_instance_id": "wv-1", "activity_instance_id": "activity-1",
                       "interfaces": events, "navigations": [], "properties": []}]}


def result(events, *, hooks=True):
    return verify_bridge_registration(verified(events, hooks=hooks), assessment_id="WPA_a",
                                      candidate_id=PLAN.candidate_id, plan=PLAN, source="UNIT_TEST")


def test_fixed_capability_registry_and_unknown_or_unsupported_rejection():
    registry = capability_registry()
    assert len(registry) == 4
    assert [item.capability_id for item in registry if item.executable_this_phase] == ["WEBVIEW_BRIDGE_REGISTRATION_VALIDATION"]
    with pytest.raises(ValueError, match="Unknown"):
        require_capability("UNKNOWN")
    with pytest.raises(ValueError, match="not executable|planning only"):
        require_capability("WEBVIEW_FILE_ACCESS_BOUNDARY_VALIDATION", for_execution=True)


def test_no_bridge_event_is_not_reproduced_not_vulnerability():
    value = result([])
    assert value.status == "NOT_REPRODUCED"
    assert value.vulnerability_verified is False and value.security_outcome == "NOT_EVALUATED"


def test_registration_without_removal_needs_more_evidence():
    assert result([interface("REGISTERED")]).status == "NEED_MORE_EVIDENCE"


def test_valid_registration_and_removal_lifecycle_is_verified_boundary_only():
    value = result([interface("REGISTERED", mono=100), interface("REMOVED", mono=101, ref=2)])
    assert value.status == "VERIFIED" and value.vulnerability_verified is False
    assert value.verification_checks["registration_removal_temporal_valid"]


def test_removal_without_prior_registration_or_with_wrong_time_is_blocked():
    assert result([interface("REMOVED")]).status == "BLOCKED"
    value = result([interface("REGISTERED", mono=100), interface("REMOVED", mono=100, ref=2)])
    assert value.status == "BLOCKED" and not value.verification_checks["registration_removal_temporal_valid"]


def test_cross_webview_or_activity_removal_is_blocked():
    value = result([interface("REGISTERED"), interface("REMOVED", wid="wv-2", mono=101, ref=2)])
    assert value.status == "BLOCKED"
    value = result([interface("REGISTERED"), interface("REMOVED", aid="activity-2", mono=101, ref=2)])
    assert value.status == "BLOCKED"


def test_duplicate_evidence_reference_is_blocked():
    value = result([interface("REGISTERED"), interface("REMOVED", mono=101, ref=1)])
    assert value.status == "BLOCKED" and not value.verification_checks["evidence_refs_unique"]


def test_missing_interface_hook_is_unsupported():
    assert result([], hooks=False).status == "UNSUPPORTED"


def test_incomplete_identity_or_chain_is_blocked():
    data = verified([])
    data["identity"] = {}
    assert verify_bridge_registration(data, assessment_id="WPA_a", candidate_id=PLAN.candidate_id,
                                      plan=PLAN, source="UNIT_TEST").status == "BLOCKED"
    data = verified([])
    data["chain_complete"] = False
    assert verify_bridge_registration(data, assessment_id="WPA_a", candidate_id=PLAN.candidate_id,
                                      plan=PLAN, source="UNIT_TEST").status == "BLOCKED"


def test_llm_style_forged_flags_do_not_create_verified_result_or_vulnerability():
    data = verified([])
    data.update(verified=True, vulnerability_detected=True, security_outcome="VERIFIED")
    value = verify_bridge_registration(data, assessment_id="WPA_a", candidate_id=PLAN.candidate_id,
                                       plan=PLAN, source="UNIT_TEST")
    assert value.status == "NOT_REPRODUCED" and not value.vulnerability_verified

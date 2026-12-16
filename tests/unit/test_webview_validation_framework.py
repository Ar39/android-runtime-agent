from copy import deepcopy
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from android_runtime.webview_assessment.models import PostureObservation
from android_runtime.webview_validation import (
    candidate_from_assessment, capability_registry, correlate_runtime_webview,
    require_capability, verify_bridge_registration,
)
from android_runtime.webview_validation.models import (
    ArtifactBinding, AuthorizationRequirement, RuntimeWebViewCorrelation,
    ValidationTargetBinding, WebViewValidationPlan,
)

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
    activity_class="com.insecureshop.WebViewActivity",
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
    context = {
        "execution_id": IDENTITY["execution_id"], "task_id": IDENTITY["task_id"],
        "apk_sha256": IDENTITY["apk_sha256"],
        "script_artifact_id": IDENTITY["script_artifact_id"], "script_hash": IDENTITY["script_hash"],
        "device_id": IDENTITY["device_id"], "package_name": IDENTITY["package_name"],
        "session_id": IDENTITY["session_id"], "process_identity": TARGET.process_identity,
        "dispatch_id": IDENTITY["dispatch_id"], "authorization_level": "ACTIVE_VALIDATION",
        "approval_provenance": "TRUSTED_OPERATOR_CONSOLE", "runtime_capabilities": ["INTENT_DELIVERY_PROBE"],
        "evidence_capabilities": ["JAVA_HOOK"],
    }
    activity_binding = {"dispatch_id": IDENTITY["dispatch_id"], "activity_instance_id": "activity-1",
                        "activity_class": PLAN.activity_class, "lifecycle": "CREATED", "received_monotonic_time": 99}
    return {"identity": deepcopy(IDENTITY), "chain_complete": True, "execution_context": context,
        "checks": {"artifact_hash_valid": True, "execution_source_hash_valid": True},
        "installed_hooks": list([
        "WebView.addJavascriptInterface", "WebView.removeJavascriptInterface"] if hooks else []),
        "activity_bindings": [activity_binding],
        "instances": [{"webview_instance_id": "wv-1", "activity_instance_id": "activity-1",
                       "interfaces": events, "navigations": [], "properties": []}]}


def result(events, *, hooks=True, forged=False):
    data = verified(events, hooks=hooks)
    if forged:
        data.update(verified=True, vulnerability_detected=True, security_outcome="VERIFIED")
    correlation = RuntimeWebViewCorrelation(
        status="VERIFIED", source_webview_instance_id="source-webview",
        source_activity_instance_id="source-activity", current_webview_instance_id="wv-1",
        current_activity_instance_id="activity-1", execution_id=IDENTITY["execution_id"],
        dispatch_id=IDENTITY["dispatch_id"], reason="test correlation",
    )
    candidate = SimpleNamespace(
        candidate_id=PLAN.candidate_id, assessment_id="WPA_a", execution_id=IDENTITY["execution_id"],
        activity_instance_id="source-activity", webview_instance_id="source-webview",
        source_webview_instance_id="source-webview", source_activity_instance_id="source-activity",
        device_id=IDENTITY["device_id"], package_name=IDENTITY["package_name"], apk_sha256=IDENTITY["apk_sha256"],
        runtime_candidate_id=PLAN.runtime_candidate_id, runtime_plan_id=PLAN.runtime_plan_id,
    )
    return verify_bridge_registration(data, assessment_id="WPA_a",
                                      candidate_id=PLAN.candidate_id, plan=PLAN, source="UNIT_TEST",
                                      correlation=correlation, candidate=candidate)


def test_fixed_capability_registry_and_unknown_or_unsupported_rejection():
    registry = capability_registry()
    assert len(registry) == 4
    assert [item.capability_id for item in registry if item.executable_this_phase] == [
        "WEBVIEW_BRIDGE_REGISTRATION_VALIDATION", "WEBVIEW_FILE_ACCESS_BOUNDARY_VALIDATION"]
    with pytest.raises(ValueError, match="Unknown"):
        require_capability("UNKNOWN")
    with pytest.raises(ValueError, match="not executable|planning only"):
        require_capability("WEBVIEW_MIXED_CONTENT_VALIDATION", for_execution=True)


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
    value = result([], forged=True)
    assert value.status == "NOT_REPRODUCED" and not value.vulnerability_verified


@pytest.mark.parametrize(("field", "value"), [
    ("artifact_id", "mismatch"), ("script_hash", "f" * 64), ("execution_id", "mismatch"),
    ("package_name", "com.other.app"), ("apk_sha256", "f" * 64), ("device_id", "other-device"),
    ("candidate_id", "mismatch"), ("validation_id", "mismatch"),
])
def test_plan_artifact_target_identity_mismatch_is_blocked(field, value):
    data = verified([interface("REGISTERED"), interface("REMOVED", mono=101, ref=2)])
    if field in {"artifact_id", "script_hash"}:
        plan = PLAN.model_copy(update={"registered_script_artifact": getattr(PLAN.registered_script_artifact, field) and PLAN.registered_script_artifact.model_copy(update={field: value})})
    else:
        plan = PLAN
    data["execution_context"][field] = value
    if field not in {"artifact_id", "script_hash", "execution_id", "device_id"}:
        data["identity"][field] = value
    assert verify_bridge_registration(data, assessment_id="WPA_a", candidate_id=plan.candidate_id,
                                      plan=plan, source="UNIT_TEST").status == "BLOCKED"


def test_verified_identity_from_other_execution_and_missing_fields_fail_closed():
    data = verified([interface("REGISTERED"), interface("REMOVED", mono=101, ref=2)])
    data["identity"] = dict(IDENTITY, execution_id="EXE_" + "f" * 32)
    assert verify_bridge_registration(data, assessment_id="WPA_a", candidate_id=PLAN.candidate_id,
                                      plan=PLAN, source="UNIT_TEST").status == "BLOCKED"
    data = verified([])
    data["execution_context"].pop("script_hash")
    assert verify_bridge_registration(data, assessment_id="WPA_a", candidate_id=PLAN.candidate_id,
                                      plan=PLAN, source="UNIT_TEST").status == "BLOCKED"
    data = verified([])
    data["identity"] = dict(IDENTITY)
    data["identity"].pop("validation_id")
    assert verify_bridge_registration(data, assessment_id="WPA_a", candidate_id=PLAN.candidate_id,
                                      plan=PLAN, source="UNIT_TEST").status == "BLOCKED"


def test_plan_runtime_validation_mismatch_is_blocked():
    data = verified([interface("REGISTERED"), interface("REMOVED", mono=101, ref=2)])
    other = PLAN.model_copy(update={"runtime_validation_id": "VAL_" + "f" * 32})
    assert verify_bridge_registration(data, assessment_id="WPA_a", candidate_id=PLAN.candidate_id,
                                      plan=other, source="UNIT_TEST").status == "BLOCKED"


def correlation_candidate(**changes):
    return SimpleNamespace(
        source_webview_instance_id="source-webview", source_activity_instance_id="source-activity",
        device_id=IDENTITY["device_id"], package_name=IDENTITY["package_name"], apk_sha256=IDENTITY["apk_sha256"],
        **changes,
    )


def test_source_and_current_webview_ids_can_differ_with_valid_runtime_correlation():
    correlation = correlate_runtime_webview(correlation_candidate(), PLAN, verified([]))
    assert correlation.status == "VERIFIED"
    assert correlation.source_webview_instance_id == "source-webview"
    assert correlation.current_webview_instance_id == "wv-1"
    assert correlation.current_activity_instance_id == "activity-1"


def test_multiple_current_webviews_require_explicit_unique_correlation():
    data = verified([])
    data["instances"].append(deepcopy(data["instances"][0]))
    correlation = correlate_runtime_webview(correlation_candidate(), PLAN, data)
    assert correlation.status == "NEED_MORE_EVIDENCE"
    assert len(correlation.candidate_instance_ids) == 2
    assert "ambiguity" in correlation.reason


def test_missing_runtime_webview_or_activity_binding_cannot_correlate():
    data = verified([])
    data["instances"] = []
    assert correlate_runtime_webview(correlation_candidate(), PLAN, data).status == "NEED_MORE_EVIDENCE"
    data = verified([])
    data["activity_bindings"] = []
    assert correlate_runtime_webview(correlation_candidate(), PLAN, data).status == "BLOCKED"


def test_dispatch_activity_or_target_mismatch_cannot_correlate():
    data = verified([])
    data["execution_context"]["dispatch_id"] = "DSP_" + "f" * 32
    assert correlate_runtime_webview(correlation_candidate(), PLAN, data).status == "BLOCKED"
    data = verified([])
    data["activity_bindings"][0]["activity_class"] = "com.other.Activity"
    assert correlate_runtime_webview(correlation_candidate(), PLAN, data).status == "BLOCKED"
    data = verified([])
    data["execution_context"]["package_name"] = "com.other.app"
    assert correlate_runtime_webview(correlation_candidate(), PLAN, data).status == "BLOCKED"


def test_multiple_assessment_instances_reject_first_element_selection():
    assessment = SimpleNamespace(
        source="DEVICE_LIVE", independent_evidence_valid=True, identity_status="VERIFIED",
        device_id=IDENTITY["device_id"], package_name=IDENTITY["package_name"], apk_sha256=IDENTITY["apk_sha256"],
        assessment_id="WPA_a", execution_id=IDENTITY["execution_id"], observations=[], limitations=[],
        instances=[SimpleNamespace(webview_instance_id="one", activity_instance_id="a1", evidence_refs=["ref"]),
                   SimpleNamespace(webview_instance_id="two", activity_instance_id="a2", evidence_refs=["ref"])],
    )
    prepared = SimpleNamespace(device_id=IDENTITY["device_id"], target_package=IDENTITY["package_name"],
                               intent=SimpleNamespace(apk_sha256=IDENTITY["apk_sha256"]),
                               candidate_id=IDENTITY["candidate_id"], validation_plan_id=IDENTITY["plan_id"])
    with pytest.raises(ValueError, match="multiple WebViews"):
        candidate_from_assessment(assessment, prepared, None)


def test_two_complete_registration_removal_cycles_are_valid_and_preserved():
    value = result([
        interface("REGISTERED", mono=100, ref=1), interface("REMOVED", mono=101, ref=2),
        interface("REGISTERED", mono=102, ref=3), interface("REMOVED", mono=103, ref=4),
    ])
    assert value.status == "VERIFIED"
    assert len(value.observations) == 4
    assert value.verification_checks["registration_removal_temporal_valid"]


def test_duplicate_active_registration_and_duplicate_removal_are_blocked():
    assert result([interface("REGISTERED", mono=100, ref=1), interface("REGISTERED", mono=101, ref=2)]).status == "BLOCKED"
    assert result([
        interface("REGISTERED", mono=100, ref=1), interface("REMOVED", mono=101, ref=2),
        interface("REMOVED", mono=102, ref=3),
    ]).status == "BLOCKED"


def test_out_of_order_lifecycle_uses_trusted_monotonic_order():
    value = result([
        interface("REMOVED", mono=101, ref=1), interface("REGISTERED", mono=100, ref=2),
        interface("REMOVED", mono=103, ref=3), interface("REGISTERED", mono=102, ref=4),
    ])
    assert value.status == "VERIFIED"
    assert len(value.observations) == 4

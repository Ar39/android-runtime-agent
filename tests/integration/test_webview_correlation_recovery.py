"""Mandatory correlation and evidence-driven multi-WebView resolution tests."""

from copy import deepcopy
from types import SimpleNamespace

import pytest

from android_runtime.webview_validation import correlate_runtime_webview, verify_bridge_registration
from android_runtime.webview_validation.models import RuntimeWebViewCorrelation, WebViewValidationCandidate
from tests.unit.test_webview_validation_framework import IDENTITY, PLAN, interface, verified


def candidate(**changes):
    data = dict(
        candidate_id=PLAN.candidate_id, assessment_id="WPA_a", execution_id=IDENTITY["execution_id"],
        activity_instance_id="source-activity", webview_instance_id="source-webview",
        source_webview_instance_id="source-webview", source_activity_instance_id="source-activity",
        device_id=IDENTITY["device_id"], package_name=IDENTITY["package_name"], apk_sha256=IDENTITY["apk_sha256"],
        validation_category="WEBVIEW_BRIDGE_REGISTRATION_VALIDATION", observed_evidence_refs=["source-ref"],
        risk_level="INFO", confidence="HIGH", runtime_candidate_id=PLAN.runtime_candidate_id,
        runtime_plan_id=PLAN.runtime_plan_id,
    )
    data.update(changes)
    return WebViewValidationCandidate(**data)


def correlation(**changes):
    data = dict(
        status="VERIFIED", source_webview_instance_id="source-webview",
        source_activity_instance_id="source-activity", current_webview_instance_id="wv-1",
        current_activity_instance_id="activity-1", execution_id=IDENTITY["execution_id"],
        dispatch_id=IDENTITY["dispatch_id"], reason="test correlation",
    )
    data.update(changes)
    return RuntimeWebViewCorrelation(**data)


def verify(data, corr=None, source_candidate=None):
    return verify_bridge_registration(
        data, assessment_id="WPA_a", candidate_id=PLAN.candidate_id, plan=PLAN,
        source="INTEGRATION_TEST", correlation=corr,
        candidate=source_candidate if source_candidate is not None else candidate(),
    )


def events():
    return [interface("REGISTERED", mono=100, ref=1), interface("REMOVED", mono=101, ref=2)]


def test_single_webview_without_correlation_is_blocked():
    assert verify(verified(events())).status == "BLOCKED"


def test_single_webview_with_valid_correlation_is_verified():
    result = verify(verified(events()), correlation())
    assert result.status == "VERIFIED"
    assert result.verification_checks["runtime_webview_correlation_valid"]


@pytest.mark.parametrize("field", ["execution_id", "dispatch_id"])
def test_correlation_execution_or_dispatch_mismatch_is_blocked(field):
    value = ("EXE_" if field == "execution_id" else "DSP_") + "f" * 32
    assert verify(verified(events()), correlation(**{field: value})).status == "BLOCKED"


@pytest.mark.parametrize(("field", "value"), [
    ("current_webview_instance_id", "missing-webview"),
    ("current_activity_instance_id", "missing-activity"),
])
def test_correlation_current_instance_must_exist_in_runtime_evidence(field, value):
    assert verify(verified(events()), correlation(**{field: value})).status == "BLOCKED"


def test_correlation_source_assessment_identity_mismatch_is_blocked():
    assert verify(verified(events()), correlation(), candidate(assessment_id="WPA_other")).status == "BLOCKED"


@pytest.mark.parametrize("status", ["NEED_MORE_EVIDENCE", "BLOCKED"])
def test_non_verified_correlation_cannot_pass(status):
    assert verify(verified(events()), correlation(status=status)).status == "BLOCKED"


def test_missing_correlation_field_is_blocked():
    corr = correlation().model_copy(update={"current_webview_instance_id": None})
    assert verify(verified(events()), corr).status == "BLOCKED"


def add_instance(data, wid, aid, activity_class="com.other.Activity", dispatch=None):
    data["instances"].append({"webview_instance_id": wid, "activity_instance_id": aid,
                              "interfaces": [], "navigations": [], "properties": []})
    data["activity_bindings"].append({
        "dispatch_id": dispatch or IDENTITY["dispatch_id"], "activity_instance_id": aid,
        "activity_class": activity_class, "lifecycle": "CREATED", "received_monotonic_time": 99,
    })
    return data


def test_two_webviews_filter_to_unique_trusted_activity_and_dispatch():
    data = add_instance(verified([]), "wv-2", "activity-2")
    corr = correlate_runtime_webview(candidate(), PLAN, data)
    assert corr.status == "VERIFIED" and corr.current_webview_instance_id == "wv-1"
    assert corr.matched_instance_ids == ["wv-1"]


def test_three_webviews_only_one_matches_all_evidence():
    data = add_instance(verified([]), "wv-2", "activity-2", activity_class="com.other.Two")
    data = add_instance(data, "wv-3", "activity-3", activity_class="com.other.Three")
    corr = correlate_runtime_webview(candidate(), PLAN, data)
    assert corr.status == "VERIFIED" and corr.current_webview_instance_id == "wv-1"
    assert len(corr.candidate_instance_ids) == 3


def test_multiple_equally_valid_webviews_remain_ambiguous():
    data = add_instance(verified([]), "wv-2", "activity-2", activity_class=PLAN.activity_class)
    corr = correlate_runtime_webview(candidate(), PLAN, data)
    assert corr.status == "NEED_MORE_EVIDENCE"
    assert corr.current_webview_instance_id is None
    assert len(corr.matched_instance_ids) == 2


def test_no_matching_webview_activity_ownership_is_blocked():
    data = verified([])
    data["activity_bindings"] = []
    assert correlate_runtime_webview(candidate(), PLAN, data).status == "BLOCKED"


@pytest.mark.parametrize("field", ["dispatch_id", "execution_id", "process_identity"])
def test_multi_webview_execution_dispatch_process_mismatch_is_blocked(field):
    data = add_instance(verified([]), "wv-2", "activity-2", activity_class=PLAN.activity_class)
    if field == "process_identity":
        data["execution_context"][field] = "other-process"
    else:
        data["execution_context"][field] = ("DSP_" if field == "dispatch_id" else "EXE_") + "f" * 32
    assert correlate_runtime_webview(candidate(), PLAN, data).status == "BLOCKED"


def test_webview_activity_ownership_mismatch_is_not_used():
    data = verified([])
    data["instances"][0]["activity_instance_id"] = "different-activity"
    assert correlate_runtime_webview(candidate(), PLAN, data).status == "BLOCKED"


def assessment_fixture():
    return SimpleNamespace(
        source="DEVICE_LIVE", independent_evidence_valid=True, identity_status="VERIFIED",
        device_id=IDENTITY["device_id"], package_name=IDENTITY["package_name"], apk_sha256=IDENTITY["apk_sha256"],
        assessment_id="WPA_a", execution_id=IDENTITY["execution_id"], observations=[], limitations=[],
        instances=[SimpleNamespace(webview_instance_id="one", activity_instance_id="a1", evidence_refs=["ref1"]),
                   SimpleNamespace(webview_instance_id="two", activity_instance_id="a2", evidence_refs=["ref2"])],
    )


def prepared_fixture():
    return SimpleNamespace(device_id=IDENTITY["device_id"], target_package=IDENTITY["package_name"],
                           intent=SimpleNamespace(apk_sha256=IDENTITY["apk_sha256"]),
                           candidate_id=IDENTITY["candidate_id"], validation_plan_id=IDENTITY["plan_id"])


def test_source_assessment_multiple_webviews_support_explicit_valid_selection():
    from android_runtime.webview_validation import candidate_from_assessment
    candidate_value = candidate_from_assessment(assessment_fixture(), prepared_fixture(), "two", "a2")
    assert candidate_value.source_webview_instance_id == "two"
    assert candidate_value.source_activity_instance_id == "a2"
    assert candidate_value.observed_evidence_refs == ["ref2"]
    assert candidate_value.assessment_id == "WPA_a"


def test_source_assessment_multiple_webviews_require_selection():
    from android_runtime.webview_validation import candidate_from_assessment
    with pytest.raises(ValueError, match="multiple WebViews"):
        candidate_from_assessment(assessment_fixture(), prepared_fixture())


def test_source_assessment_selected_instance_must_exist():
    from android_runtime.webview_validation import candidate_from_assessment
    with pytest.raises(ValueError, match="does not exist"):
        candidate_from_assessment(assessment_fixture(), prepared_fixture(), "missing")


def test_source_assessment_selected_activity_must_belong_to_instance():
    from android_runtime.webview_validation import candidate_from_assessment
    with pytest.raises(ValueError, match="does not belong"):
        candidate_from_assessment(assessment_fixture(), prepared_fixture(), "two", "a1")


def test_valid_multi_webview_correlation_can_enter_bridge_verification():
    data = add_instance(verified(events()), "wv-2", "activity-2")
    corr = correlate_runtime_webview(candidate(), PLAN, data)
    result = verify(data, corr)
    assert corr.status == "VERIFIED"
    assert result.status == "VERIFIED"
    assert result.verification_checks["runtime_webview_correlation_valid"]
    assert result.verification_checks["source_assessment_identity_valid"]


def test_forged_verified_correlation_cannot_hide_two_independent_matches():
    data = add_instance(verified(events()), "wv-2", "activity-2", activity_class=PLAN.activity_class)
    forged = correlation(status="VERIFIED", current_webview_instance_id="wv-1")
    result = verify(data, forged)
    assert result.status == "NEED_MORE_EVIDENCE"
    assert result.status != "VERIFIED"
    assert not result.verification_checks["independent_unique_webview_valid"]


def test_incomplete_caller_matched_ids_cannot_reduce_independent_candidate_set():
    data = add_instance(verified(events()), "wv-2", "activity-2", activity_class=PLAN.activity_class)
    forged = correlation(matched_instance_ids=["wv-1"])
    result = verify(data, forged)
    assert result.status == "NEED_MORE_EVIDENCE"
    assert not result.verification_checks["runtime_webview_correlation_valid"]


def test_final_verifier_rejects_nonexistent_correlated_webview():
    result = verify(verified(events()), correlation(current_webview_instance_id="not-in-runtime"))
    assert result.status == "BLOCKED"
    assert result.verification_checks["independent_unique_webview_valid"]
    assert not result.verification_checks["runtime_webview_correlation_valid"]


def test_final_verifier_rejects_other_execution_correlation():
    result = verify(verified(events()), correlation(execution_id="EXE_" + "f" * 32))
    assert result.status == "BLOCKED"
    assert not result.verification_checks["runtime_webview_correlation_valid"]


def test_final_verifier_rejects_other_dispatch_correlation():
    result = verify(verified(events()), correlation(dispatch_id="DSP_" + "f" * 32))
    assert result.status == "BLOCKED"
    assert not result.verification_checks["runtime_webview_correlation_valid"]


def test_final_verifier_allows_unique_current_candidate_with_unrelated_webview():
    data = add_instance(verified(events()), "wv-other", "activity-other", activity_class="com.other.Activity")
    result = verify(data, correlation())
    assert result.status == "VERIFIED"
    assert result.verification_checks["independent_unique_webview_valid"]


def test_final_verifier_single_webview_still_requires_correlation():
    assert verify(verified(events())).status == "BLOCKED"
    assert verify(verified(events()), correlation()).status == "VERIFIED"


def test_historical_execution_webview_does_not_join_current_candidate_set():
    data = verified(events())
    # A historical/other-Dispatch Activity Binding cannot add a current candidate.
    data["instances"].append({"webview_instance_id": "historical-wv", "activity_instance_id": "historical-activity",
                              "interfaces": [], "navigations": [], "properties": []})
    data["activity_bindings"].append({"dispatch_id": "DSP_" + "f" * 32,
                                      "activity_instance_id": "historical-activity",
                                      "activity_class": PLAN.activity_class, "lifecycle": "CREATED"})
    result = verify(data, correlation())
    assert result.status == "VERIFIED"
    assert result.verification_checks["independent_unique_webview_valid"]

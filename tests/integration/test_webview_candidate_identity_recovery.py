"""Recovery Fix 4: complete Candidate identity binding at the final public Verifier."""

from android_runtime.webview_validation import verify_bridge_registration
from android_runtime.webview_validation.models import RuntimeWebViewCorrelation, WebViewValidationCandidate
from tests.unit.test_webview_validation_framework import IDENTITY, PLAN, interface, verified

import pytest


ASSESSMENT_ID = "WPA_a"
SOURCE_WEBVIEW = "source-webview"
SOURCE_ACTIVITY = "source-activity"


def valid_candidate(**changes):
    candidate = WebViewValidationCandidate(
        candidate_id=PLAN.candidate_id,
        assessment_id=ASSESSMENT_ID,
        execution_id=IDENTITY["execution_id"],
        device_id=IDENTITY["device_id"],
        package_name=IDENTITY["package_name"],
        apk_sha256=IDENTITY["apk_sha256"],
        activity_instance_id=SOURCE_ACTIVITY,
        webview_instance_id=SOURCE_WEBVIEW,
        validation_category="WEBVIEW_BRIDGE_REGISTRATION_VALIDATION",
        observed_evidence_refs=["source-assessment-ref"],
        risk_level="INFO",
        confidence="HIGH",
        runtime_candidate_id=PLAN.runtime_candidate_id,
        runtime_plan_id=PLAN.runtime_plan_id,
        source_webview_instance_id=SOURCE_WEBVIEW,
        source_activity_instance_id=SOURCE_ACTIVITY,
    )
    # model_copy deliberately permits a tampered post-validation object for negative tests.
    return candidate.model_copy(update=changes) if changes else candidate


def valid_correlation():
    return RuntimeWebViewCorrelation(
        status="VERIFIED",
        source_webview_instance_id=SOURCE_WEBVIEW,
        source_activity_instance_id=SOURCE_ACTIVITY,
        current_webview_instance_id="wv-1",
        current_activity_instance_id="activity-1",
        execution_id=IDENTITY["execution_id"],
        dispatch_id=IDENTITY["dispatch_id"],
        reason="test correlation",
    )


def verify_candidate(candidate):
    data = verified([interface("REGISTERED", mono=100, ref=1), interface("REMOVED", mono=101, ref=2)])
    return verify_bridge_registration(
        data,
        assessment_id=ASSESSMENT_ID,
        candidate_id=PLAN.candidate_id,
        plan=PLAN,
        source="INTEGRATION_TEST",
        correlation=valid_correlation(),
        candidate=candidate,
    )


def assert_candidate_rejected(result, field):
    assert result.status == "BLOCKED"
    assert result.status != "VERIFIED"
    assert not result.verification_checks["source_assessment_identity_valid"]
    assert result.vulnerability_verified is False
    assert any(field in limitation for limitation in result.limitations), result.limitations


def test_complete_candidate_identity_preserves_verified_source_runtime_split():
    candidate = valid_candidate()
    assert candidate.source_webview_instance_id != "wv-1"
    assert candidate.source_activity_instance_id != "activity-1"
    result = verify_candidate(candidate)
    assert result.status == "VERIFIED", (result.verification_checks, result.limitations)
    assert result.verification_checks["source_assessment_identity_valid"]
    assert result.verification_checks["independent_unique_webview_valid"]


FORGED_IDENTITIES = [
    ("execution_id", "EXE_" + "f" * 32),
    ("device_id", "other-device"),
    ("package_name", "com.other.application"),
    ("apk_sha256", "b" * 64),
    ("runtime_candidate_id", "CAND_" + "f" * 24),
    ("runtime_plan_id", "IVP_" + "0" * 24),
    ("assessment_id", "WPA_other"),
    ("candidate_id", "WVC_" + "f" * 24),
    ("source_webview_instance_id", "other-source-webview"),
    ("source_activity_instance_id", "other-source-activity"),
    ("webview_instance_id", "other-legacy-source-webview"),
    ("activity_instance_id", "other-legacy-source-activity"),
]


@pytest.mark.parametrize(("field", "value"), FORGED_IDENTITIES)
def test_forged_candidate_identity_is_blocked(field, value):
    assert_candidate_rejected(verify_candidate(valid_candidate(**{field: value})), field)


@pytest.mark.parametrize("field", [field for field, _value in FORGED_IDENTITIES])
def test_missing_candidate_identity_is_blocked(field):
    assert_candidate_rejected(verify_candidate(valid_candidate(**{field: None})), field)


@pytest.mark.parametrize("field", ["execution_id", "device_id", "package_name", "apk_sha256",
                                   "runtime_candidate_id", "runtime_plan_id"])
def test_non_string_candidate_identity_is_blocked(field):
    assert_candidate_rejected(verify_candidate(valid_candidate(**{field: 7})), field)


def test_missing_candidate_is_blocked_without_trusting_verified_correlation():
    result = verify_candidate(None)
    assert result.status == "BLOCKED"
    assert not result.verification_checks["source_assessment_identity_valid"]
    assert any("Candidate is missing" in limitation for limitation in result.limitations)

from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path

import jsonschema
import pytest

from android_runtime.active.models import FileAccessFixtureBinding
from android_runtime.webview_assessment.models import PostureObservation
from android_runtime.webview_validation import verify_file_access_boundary
from android_runtime.webview_validation.file_access import CANARY_SHA256
from android_runtime.webview_validation.models import RuntimeWebViewCorrelation
from tests.integration.test_webview_candidate_identity_recovery import valid_candidate
from tests.unit.test_webview_validation_framework import IDENTITY, NOW, PLAN, verified as base_verified

FIXTURE_ID = "FXF_" + "a" * 24
ROOT = f"file:///data/user/0/com.insecureshop/cache/phase3f2/{FIXTURE_ID}"


def fixture(scenario="SAME_ORIGIN"):
    return FileAccessFixtureBinding(fixture_id=FIXTURE_ID, scenario=scenario)


def plan(scenario="SAME_ORIGIN", **changes):
    values = dict(validation_capability="WEBVIEW_FILE_ACCESS_BOUNDARY_VALIDATION", file_access_fixture=fixture(scenario))
    values.update(changes)
    return PLAN.model_copy(update=values)


def correlation():
    return RuntimeWebViewCorrelation(
        status="VERIFIED", source_webview_instance_id="source-webview",
        source_activity_instance_id="source-activity", current_webview_instance_id="wv-1",
        current_activity_instance_id="activity-1", execution_id=IDENTITY["execution_id"],
        dispatch_id=IDENTITY["dispatch_id"], reason="test",
    )


def setting(name, value, status="OBSERVED"):
    methods = {
        "javaScriptEnabled": "getJavaScriptEnabled", "allowFileAccess": "getAllowFileAccess",
        "allowContentAccess": "getAllowContentAccess",
        "allowFileAccessFromFileURLs": "getAllowFileAccessFromFileURLs",
        "allowUniversalAccessFromFileURLs": "getAllowUniversalAccessFromFileURLs",
    }
    return PostureObservation(
        observation_type="SETTING", property=name, observed_value=value if status == "OBSERVED" else None,
        collection_status=status, source_method=methods[name], webview_instance_id="wv-1",
        activity_instance_id="activity-1", dispatch_id=IDENTITY["dispatch_id"], timestamp=NOW,
        event_monotonic_ms=90, evidence_ref=f"script://{IDENTITY['execution_id']}/message/setting-{name}",
        scope="TARGET_ACTIVITY",
    )


def settings(scenario):
    values = {
        "javaScriptEnabled": True,
        "allowFileAccess": scenario not in {"CONTENT_URI", "CONFIG_DISABLED_DENIED"},
        "allowContentAccess": scenario in {"CONTENT_URI", "CONFIG_ENABLED_NO_ACCESS"},
        "allowFileAccessFromFileURLs": scenario in {"SAME_ORIGIN", "CONFIG_ENABLED_NO_ACCESS"},
        "allowUniversalAccessFromFileURLs": scenario == "CONFIG_ENABLED_NO_ACCESS",
    }
    return [setting(name, value) for name, value in values.items()]


def origins(scenario):
    if scenario == "CONTENT_URI":
        return (f"content://com.insecureshop.phase3f2.fixture/{FIXTURE_ID}/canary.txt",
                "https://phase3f2.invalid", "content://com.insecureshop.phase3f2.fixture")
    directory = "source" if scenario == "SAME_ORIGIN" else "target"
    return f"{ROOT}/{directory}/canary.txt", f"{ROOT}/source", f"{ROOT}/{directory}"


def event(kind, scenario="SAME_ORIGIN", mono=100, index=5, **changes):
    resource, source_origin, target_origin = origins(scenario)
    value = dict(
        type=kind, fixture_id=FIXTURE_ID, scenario=scenario, dispatch_id=IDENTITY["dispatch_id"],
        webview_instance_id="wv-1", activity_instance_id="activity-1", activity_lifecycle_state="RESUMED",
        resource_uri=resource, source_origin=source_origin, target_origin=target_origin,
        access_type="CONTENT" if scenario == "CONTENT_URI" else "FILE",
        event_monotonic_ms=mono, message_index=index, timestamp=(NOW + timedelta(milliseconds=mono)).isoformat(),
        evidence_ref=f"script://{IDENTITY['execution_id']}/message/{index}",
    )
    if kind == "file_access_attempt":
        value["access_attempted"] = True
    elif kind == "file_access_native_observation":
        value.update(native_result="ALLOWED", native_error=None,
                     hook="android.content.ContentResolver.openInputStream" if scenario == "CONTENT_URI" else "java.io.FileInputStream",
                     method="openInputStream" if scenario == "CONTENT_URI" else "$init")
    elif kind == "file_access_callback":
        value.update(callback_status="LOADED", observed_content_hash=CANARY_SHA256)
    value.update(changes)
    return value


def evidence(scenario="SAME_ORIGIN", kinds=("attempt", "native", "callback", "complete")):
    names = {"attempt": "file_access_attempt", "native": "file_access_native_observation",
             "callback": "file_access_callback", "complete": "file_access_fixture_complete"}
    events = [event(names[kind], scenario, mono=100 + offset, index=5 + offset)
              for offset, kind in enumerate(kinds)]
    data = base_verified([])
    data["execution_context"].update(
        runtime_capabilities=["WEBVIEW_FILE_ACCESS_VALIDATION"], pid=123,
        file_access_fixture=fixture(scenario).model_dump(mode="json"),
    )
    data["file_access_errors"] = []
    data["file_access_events"] = events
    data["instances"][0]["properties"] = settings(scenario)
    source_url = "https://phase3f2.invalid" if scenario == "CONTENT_URI" else f"{ROOT}/source/page.html"
    data["instances"][0]["navigations"] = [PostureObservation(
        observation_type="NAVIGATION", property="navigationUrl", observed_value=source_url,
        collection_status="OBSERVED", source_method="loadUrl", webview_instance_id="wv-1",
        activity_instance_id="activity-1", dispatch_id=IDENTITY["dispatch_id"], timestamp=NOW,
        event_monotonic_ms=95, evidence_ref=f"script://{IDENTITY['execution_id']}/message/navigation",
        scope="TARGET_ACTIVITY",
    )]
    if scenario == "CONFIG_ENABLED_NO_ACCESS":
        data["file_access_events"] = [event("file_access_fixture_complete", scenario, resource_uri=None,
                                            source_origin=None, target_origin=None)]
    return data


def candidate():
    return valid_candidate(validation_category="WEBVIEW_FILE_ACCESS_BOUNDARY_VALIDATION")


def verify(data, scenario="SAME_ORIGIN", candidate_value=None, plan_value=None, correlation_value="DEFAULT"):
    if correlation_value == "DEFAULT":
        correlation_value = correlation()
    return verify_file_access_boundary(
        data, assessment_id="WPA_a", candidate_id=PLAN.candidate_id, plan=plan_value or plan(scenario),
        correlation=correlation_value, candidate=candidate_value or candidate(), source="UNIT_TEST",
    )


def test_same_origin_allowed_and_cross_origin_violation_are_independently_distinguished():
    allowed = verify(evidence())
    assert allowed.status == "ACCESS_ALLOWED" and not allowed.boundary_violation
    assert allowed.security_outcome == "NO_BOUNDARY_VIOLATION_OBSERVED"
    violation = verify(evidence("CROSS_ORIGIN"), "CROSS_ORIGIN")
    assert violation.status == "ACCESS_ALLOWED" and violation.boundary_violation
    assert violation.security_outcome == "BOUNDARY_VIOLATION_VERIFIED"
    assert violation.vulnerability_verified is False


def test_controlled_content_access_and_native_denial_are_verified():
    content = verify(evidence("CONTENT_URI"), "CONTENT_URI")
    assert content.status == "ACCESS_ALLOWED" and not content.boundary_violation
    denied_data = evidence("CONFIG_DISABLED_DENIED")
    denied_data["file_access_events"][1]["native_result"] = "DENIED"
    denied_data["file_access_events"][2].update(callback_status="DENIED", observed_content_hash=None)
    denied = verify(denied_data, "CONFIG_DISABLED_DENIED")
    assert denied.status == "ACCESS_DENIED" and denied.access_observed
    assert not denied.boundary_violation


def test_configuration_enabled_without_access_is_not_a_vulnerability():
    result = verify(evidence("CONFIG_ENABLED_NO_ACCESS"), "CONFIG_ENABLED_NO_ACCESS")
    assert result.status == "ACCESS_NOT_OBSERVED"
    assert not result.access_attempted and not result.boundary_violation
    assert all(value is True for value in result.configuration_posture.values())


def test_attempt_or_javascript_success_without_native_proof_is_not_allowed():
    attempted = verify(evidence(kinds=("attempt", "complete")))
    assert attempted.status == "ACCESS_ATTEMPTED" and not attempted.boundary_violation
    callback_only = verify(evidence(kinds=("attempt", "callback", "complete")))
    assert callback_only.status == "ACCESS_ATTEMPTED" and not callback_only.boundary_violation
    forged = evidence(kinds=("attempt", "callback", "complete"))
    forged.update(verified=True, vulnerability_detected=True, security_outcome="VERIFIED")
    assert verify(forged).status == "ACCESS_ATTEMPTED"


def test_unknown_current_setting_is_unsupported_and_wrong_fixture_configuration_is_blocked():
    unknown = evidence()
    unknown["instances"][0]["properties"][0] = setting("javaScriptEnabled", None, "UNAVAILABLE")
    assert verify(unknown).status == "UNSUPPORTED"
    wrong = evidence()
    wrong["instances"][0]["properties"][1] = setting("allowFileAccess", False)
    assert verify(wrong).status == "BLOCKED"


def test_source_and_runtime_webview_ids_can_differ_with_complete_evidence():
    result = verify(evidence())
    assert result.status == "ACCESS_ALLOWED"
    assert result.observations[0].runtime_webview_instance_id == "wv-1"
    assert candidate().source_webview_instance_id == "source-webview"


@pytest.mark.parametrize("field,value", [
    ("candidate_id", "WVC_" + "f" * 24), ("execution_id", "EXE_" + "f" * 32),
    ("device_id", "other"), ("package_name", "com.other"), ("apk_sha256", "b" * 64),
    ("runtime_candidate_id", "CAND_" + "f" * 24), ("runtime_plan_id", "IVP_" + "0" * 24),
])
def test_forged_candidate_identity_is_blocked(field, value):
    result = verify(evidence(), candidate_value=candidate().model_copy(update={field: value}))
    assert result.status == "BLOCKED" and not result.boundary_violation
    assert not result.verification_checks["candidate_identity_valid"]


@pytest.mark.parametrize("section,field,value", [
    ("identity", "execution_id", "EXE_" + "f" * 32),
    ("identity", "device_id", "other"), ("identity", "package_name", "com.other"),
    ("identity", "apk_sha256", "b" * 64), ("identity", "session_id", "SES_" + "f" * 32),
    ("execution_context", "process_identity", "other-process"),
    ("identity", "dispatch_id", "DSP_" + "f" * 32),
    ("identity", "plan_id", "IVP_" + "0" * 24),
    ("identity", "script_artifact_id", "ASA_" + "f" * 32),
])
def test_runtime_target_plan_and_artifact_identity_mismatch_is_blocked(section, field, value):
    data = evidence()
    data[section][field] = value
    result = verify(data)
    assert result.status == "BLOCKED" and not result.boundary_violation


@pytest.mark.parametrize("field", ["resource_uri", "source_origin", "target_origin", "webview_instance_id"])
def test_missing_resource_origin_or_runtime_instance_is_fail_closed(field):
    data = evidence()
    for item in data["file_access_events"]:
        item[field] = None
    result = verify(data)
    assert result.status in {"BLOCKED", "INSUFFICIENT_EVIDENCE"}
    assert not result.boundary_violation and result.status != "ACCESS_ALLOWED"


def test_missing_or_foreign_fixture_is_blocked():
    missing = verify(evidence(), plan_value=plan().model_copy(update={"file_access_fixture": None}))
    assert missing.status == "BLOCKED"
    foreign = evidence()
    for item in foreign["file_access_events"]:
        item["fixture_id"] = "FXF_" + "f" * 24
    assert verify(foreign).status == "BLOCKED"


def test_multiple_matching_webviews_require_independent_uniqueness():
    data = evidence()
    other = deepcopy(data["instances"][0])
    other["webview_instance_id"] = "wv-2"
    other["properties"] = []
    data["instances"].append(other)
    data["activity_bindings"].append({"dispatch_id": IDENTITY["dispatch_id"], "activity_instance_id": "activity-1",
                                      "activity_class": PLAN.activity_class, "lifecycle": "RESUMED"})
    result = verify(data)
    assert result.status == "INSUFFICIENT_EVIDENCE" and not result.boundary_violation
    assert not result.verification_checks["independent_unique_webview_valid"]


def test_historical_execution_evidence_and_duplicate_refs_are_blocked():
    historical = evidence()
    historical["file_access_events"][1]["evidence_ref"] = f"script://EXE_{'f' * 32}/message/6"
    assert verify(historical).status == "BLOCKED"
    duplicate = evidence()
    duplicate["file_access_events"][1]["evidence_ref"] = duplicate["file_access_events"][0]["evidence_ref"]
    assert verify(duplicate).status == "BLOCKED"


def test_timeout_injection_failure_and_fixture_permission_failure_are_fail_closed():
    timeout = evidence()
    timeout["chain_complete"] = False
    assert verify(timeout).status == "BLOCKED"
    injection = evidence()
    injection["checks"]["artifact_hash_valid"] = False
    assert verify(injection).status == "BLOCKED"
    permission = evidence("CONFIG_DISABLED_DENIED")
    permission["file_access_events"][1].update(native_result="DENIED", native_error="java.io.FileNotFoundException")
    permission["file_access_events"][2].update(callback_status="ERROR", observed_content_hash=None)
    result = verify(permission, "CONFIG_DISABLED_DENIED")
    assert result.status == "INSUFFICIENT_EVIDENCE" and not result.boundary_violation


def test_tampered_or_missing_canary_hash_cannot_prove_allowed_access():
    for value in ("0" * 64, None, "not-a-hash"):
        data = evidence()
        data["file_access_events"][2]["observed_content_hash"] = value
        result = verify(data)
        assert result.status != "ACCESS_ALLOWED" and not result.boundary_violation


def test_invalid_event_order_and_cross_webview_native_event_are_blocked():
    ordered = evidence()
    ordered["file_access_events"][1]["message_index"] = 4
    assert verify(ordered).status == "BLOCKED"
    cross = evidence()
    cross["file_access_events"][1]["webview_instance_id"] = "wv-other"
    assert verify(cross).status == "BLOCKED"


def test_missing_source_navigation_or_wrong_access_type_cannot_prove_origin():
    missing_navigation = evidence()
    missing_navigation["instances"][0]["navigations"] = []
    assert verify(missing_navigation).status == "BLOCKED"
    wrong_type = evidence()
    for item in wrong_type["file_access_events"]:
        item["access_type"] = "CONTENT"
    result = verify(wrong_type)
    assert result.status == "BLOCKED" and not result.boundary_violation


def test_fixture_creation_error_and_missing_active_attempt_have_no_boundary_conclusion():
    creation = evidence()
    creation["file_access_errors"] = [{"detail": "Fixture does not exist"}]
    creation["chain_complete"] = False
    assert verify(creation).status == "BLOCKED"
    missing_attempt = evidence(kinds=("complete",))
    result = verify(missing_attempt)
    assert result.status == "INSUFFICIENT_EVIDENCE" and not result.boundary_violation


def test_file_access_result_and_evidence_match_exported_schemas():
    result = verify(evidence("CONTENT_URI"), "CONTENT_URI")
    root = Path(__file__).resolve().parents[2]
    jsonschema.validate(result.model_dump(mode="json"), json.loads((root / "contracts/webview_file_access_result.schema.json").read_text()))
    jsonschema.validate(result.fixture.model_dump(mode="json"), json.loads((root / "contracts/webview_file_access_fixture.schema.json").read_text()))
    for item in result.observations:
        jsonschema.validate(item.model_dump(mode="json"), json.loads((root / "contracts/webview_file_access_evidence.schema.json").read_text()))

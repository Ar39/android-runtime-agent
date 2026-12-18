from copy import deepcopy
import base64
from datetime import timedelta
import json
from pathlib import Path

import jsonschema
import pytest

from android_runtime.active.models import FILE_ACCESS_CANARY_CONTENT, FileAccessFixtureBinding
from android_runtime.webview_assessment.models import PostureObservation
from android_runtime.webview_validation import verify_file_access_boundary
from android_runtime.webview_validation.file_access import CANARY_ID, CANARY_SHA256, request_identity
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
        "allowFileAccess": scenario != "CONFIG_DISABLED_DENIED",
        "allowContentAccess": scenario == "CONFIG_ENABLED_NO_ACCESS",
        "allowFileAccessFromFileURLs": scenario in {"SAME_ORIGIN", "RISKY_FILE_ORIGIN_ACCESS", "CONFIG_ENABLED_NO_ACCESS"},
        "allowUniversalAccessFromFileURLs": scenario == "CONFIG_ENABLED_NO_ACCESS",
    }
    return [setting(name, value) for name, value in values.items()]


def origins(scenario):
    if scenario == "CONTENT_URI":
        return (f"content://com.insecureshop.phase3f2.fixture/{FIXTURE_ID}/canary.txt",
                "https://phase3f2.invalid", "content://com.insecureshop.phase3f2.fixture")
    directory = "source" if scenario == "SAME_ORIGIN" else "target"
    source_origin = "https://phase3f2.invalid" if scenario == "FILE_ORIGIN" else f"{ROOT}/source"
    return f"{ROOT}/{directory}/canary.txt", source_origin, f"{ROOT}/{directory}"


def event(kind, scenario="SAME_ORIGIN", mono=100, index=5, **changes):
    resource, source_origin, target_origin = origins(scenario)
    current_plan = plan(scenario)
    request_id = request_identity(IDENTITY, current_plan, fixture(scenario), "wv-1")
    value = dict(
        type=kind, fixture_id=FIXTURE_ID, scenario=scenario, dispatch_id=IDENTITY["dispatch_id"],
        webview_instance_id="wv-1", activity_instance_id="activity-1", activity_lifecycle_state="RESUMED",
        resource_uri=resource, request_uri=f"{resource}?request_id={request_id}" if resource else None,
        source_origin=source_origin, target_origin=target_origin, access_type="FILE",
        request_id=request_id, canary_id=CANARY_ID,
        event_monotonic_ms=mono, message_index=index, timestamp=(NOW + timedelta(milliseconds=mono)).isoformat(),
        evidence_ref=f"script://{IDENTITY['execution_id']}/message/{index}",
    )
    if kind == "file_access_attempt":
        value["access_attempted"] = True
    elif kind == "file_access_request_observation":
        value["request_observed"] = True
    elif kind == "file_access_native_observation":
        value.update(native_result="ALLOWED", native_error=None, process_scope="APP_PROCESS_ONLY",
                     hook="java.io.FileInputStream", method="$init")
    elif kind == "file_access_renderer_observation":
        value.update(renderer_result="ALLOWED", renderer_evidence=True,
                     hook="chromium.renderer.CanaryAccess", method="openat",
                     execution_id=IDENTITY["execution_id"], process_identity="renderer-process",
                     source_process={"pid": 456, "name": "com.google.android.webview:sandboxed_process0", "arch": "arm64", "platform": "linux", "applications": ["com.insecureshop"]},
                     observation_timestamp=value["timestamp"], hook_identity="native://openat@0x1234/pid/456")
    elif kind == "file_access_renderer_bound":
        value.update(hook="chromium.renderer.CanaryAccess", execution_id=IDENTITY["execution_id"],
                     process_identity="renderer-process",
                     source_process={"pid": 456, "name": "com.google.android.webview:sandboxed_process0", "arch": "arm64", "platform": "linux", "applications": ["com.insecureshop"]},
                     observation_timestamp=value["timestamp"],
                     hook_identities={"openat": "native://openat@0x1234/pid/456"})
    elif kind == "file_access_callback":
        value.update(callback_status="LOADED",
                     observed_content_base64=base64.b64encode(FILE_ACCESS_CANARY_CONTENT.encode()).decode())
    elif kind == "file_access_cleanup":
        value.update(cleanup_status="COMPLETE", cleanup_errors=[])
    value.update(changes)
    return value


def event_of(data, kind):
    return next(item for item in data["file_access_events"] if item["type"] == kind)


def evidence(scenario="SAME_ORIGIN", kinds=("attempt", "request", "native", "renderer_bound", "renderer", "callback", "complete", "cleanup")):
    names = {"attempt": "file_access_attempt", "request": "file_access_request_observation",
             "native": "file_access_native_observation", "renderer": "file_access_renderer_observation",
             "renderer_bound": "file_access_renderer_bound",
             "callback": "file_access_callback", "complete": "file_access_fixture_complete",
             "cleanup": "file_access_cleanup"}
    events = [event(names[kind], scenario, mono=100 + offset, index=5 + offset)
              for offset, kind in enumerate(kinds)]
    data = base_verified([])
    data["execution_context"].update(
        runtime_capabilities=["WEBVIEW_FILE_ACCESS_VALIDATION"], pid=123,
        file_access_fixture=fixture(scenario).model_dump(mode="json"),
    )
    data["file_access_errors"] = []
    data["file_access_unsupported"] = []
    data["file_access_events"] = events
    data["installed_hooks"].extend(["WebView.evaluateJavascript", "WebViewClient.shouldInterceptRequest",
                                    "java.io.FileInputStream"])
    data["renderer_hooks"] = [{
        "type": "file_access_renderer_ready", "fixture_id": FIXTURE_ID, "execution_id": IDENTITY["execution_id"],
        "process_identity": "renderer-process",
        "source_process": {"pid": 456, "name": "com.google.android.webview:sandboxed_process0", "arch": "arm64", "platform": "linux", "applications": ["com.insecureshop"]},
        "hook": "chromium.renderer.CanaryAccess", "hook_identities": {"openat": "native://openat@0x1234/pid/456"},
        "observation_timestamp": NOW.isoformat(), "message_index": 4,
        "evidence_ref": f"script://{IDENTITY['execution_id']}/message/4", "timestamp": NOW.isoformat(),
    }] if "renderer" in kinds else []
    data["instances"][0]["controlled_fixture_id"] = FIXTURE_ID
    data["instances"][0]["properties"] = settings(scenario)
    source_url = "https://phase3f2.invalid" if scenario in {"CONTENT_URI", "FILE_ORIGIN"} else f"{ROOT}/source/page.html"
    data["instances"][0]["navigations"] = [PostureObservation(
        observation_type="NAVIGATION", property="navigationUrl", observed_value=source_url,
        collection_status="OBSERVED", source_method="loadUrl", webview_instance_id="wv-1",
        activity_instance_id="activity-1", dispatch_id=IDENTITY["dispatch_id"], timestamp=NOW,
        event_monotonic_ms=95, evidence_ref=f"script://{IDENTITY['execution_id']}/message/navigation",
        scope="TARGET_ACTIVITY",
    )]
    if scenario == "CONFIG_ENABLED_NO_ACCESS":
        data["file_access_events"] = [event("file_access_fixture_complete", scenario, resource_uri=None,
                                            source_origin=None, target_origin=None, request_uri=None),
                                      event("file_access_cleanup", scenario, mono=101, index=6, resource_uri=None,
                                            source_origin=None, target_origin=None, request_uri=None)]
    if scenario == "CONTENT_URI":
        data["file_access_unsupported"] = [{"support_status": "UNSUPPORTED"}]
        data["file_access_events"] = []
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


def test_synthetic_same_and_cross_origin_reconstruction_never_creates_a_real_finding():
    allowed = verify(evidence())
    assert allowed.status == "ACCESS_ALLOWED" and not allowed.boundary_violation
    assert allowed.security_outcome == "NOT_EVALUATED"
    synthetic = verify(evidence("CROSS_ORIGIN_DENIED"), "CROSS_ORIGIN_DENIED")
    assert synthetic.status == "ACCESS_ALLOWED"
    assert not synthetic.boundary_violation and synthetic.security_outcome == "NOT_EVALUATED"
    assert synthetic.vulnerability_verified is False


def test_content_is_unsupported_and_renderer_denial_is_reconstructed():
    content = verify(evidence("CONTENT_URI"), "CONTENT_URI")
    assert content.status == "UNSUPPORTED" and not content.boundary_violation
    denied_data = evidence("CONFIG_DISABLED_DENIED")
    event_of(denied_data, "file_access_native_observation")["native_result"] = "DENIED"
    event_of(denied_data, "file_access_renderer_observation")["renderer_result"] = "DENIED"
    event_of(denied_data, "file_access_callback").update(callback_status="DENIED", observed_content_base64=None)
    denied = verify(denied_data, "CONFIG_DISABLED_DENIED")
    assert denied.status == "ACCESS_DENIED" and denied.access_observed
    assert not denied.boundary_violation


def test_configuration_enabled_without_access_is_not_a_vulnerability():
    result = verify(evidence("CONFIG_ENABLED_NO_ACCESS"), "CONFIG_ENABLED_NO_ACCESS")
    assert result.status == "ACCESS_NOT_OBSERVED"
    assert not result.access_attempted and not result.boundary_violation
    assert all(value is True for value in result.configuration_posture.values())


def test_attempt_or_javascript_success_without_native_proof_is_not_allowed():
    attempted = verify(evidence(kinds=("attempt", "request", "callback", "complete", "cleanup")))
    assert attempted.status == "INSUFFICIENT_EVIDENCE" and not attempted.boundary_violation
    callback_only = verify(evidence(kinds=("attempt", "request", "callback", "complete", "cleanup")))
    assert callback_only.status == "INSUFFICIENT_EVIDENCE" and not callback_only.boundary_violation
    forged = evidence(kinds=("attempt", "request", "callback", "complete", "cleanup"))
    forged.update(verified=True, vulnerability_detected=True, security_outcome="VERIFIED")
    assert verify(forged).status == "INSUFFICIENT_EVIDENCE"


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
    event_of(permission, "file_access_native_observation").update(native_result="DENIED", native_error="java.io.FileNotFoundException")
    event_of(permission, "file_access_renderer_observation")["renderer_result"] = "DENIED"
    event_of(permission, "file_access_callback").update(callback_status="ERROR", observed_content_base64=None)
    result = verify(permission, "CONFIG_DISABLED_DENIED")
    assert result.status == "INSUFFICIENT_EVIDENCE" and not result.boundary_violation


def test_tampered_or_missing_canary_hash_cannot_prove_allowed_access():
    for value in (base64.b64encode(b"wrong controlled content").decode(), None, "not-base64"):
        data = evidence()
        event_of(data, "file_access_callback")["observed_content_base64"] = value
        result = verify(data)
        assert result.status != "ACCESS_ALLOWED" and not result.boundary_violation


def test_invalid_event_order_and_cross_webview_native_event_are_blocked():
    ordered = evidence()
    event_of(ordered, "file_access_request_observation")["message_index"] = 4
    assert verify(ordered).status == "BLOCKED"
    cross = evidence()
    event_of(cross, "file_access_native_observation")["webview_instance_id"] = "wv-other"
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
    result = verify(evidence())
    root = Path(__file__).resolve().parents[2]
    jsonschema.validate(result.model_dump(mode="json"), json.loads((root / "contracts/webview_file_access_result.schema.json").read_text()))
    jsonschema.validate(result.fixture.model_dump(mode="json"), json.loads((root / "contracts/webview_file_access_fixture.schema.json").read_text()))
    for item in result.observations:
        jsonschema.validate(item.model_dump(mode="json"), json.loads((root / "contracts/webview_file_access_evidence.schema.json").read_text()))


def test_request_id_canary_and_cross_request_callback_mismatch_are_blocked():
    for kind, field, value in (
        ("file_access_request_observation", "request_id", "RFA_" + "0" * 32),
        ("file_access_renderer_observation", "request_id", "RFA_" + "0" * 32),
        ("file_access_callback", "request_id", "RFA_" + "0" * 32),
        ("file_access_callback", "canary_id", "CAN_" + "0" * 24),
    ):
        data = evidence()
        event_of(data, kind)[field] = value
        result = verify(data)
        assert result.status == "BLOCKED" and not result.boundary_violation
        assert not result.verification_checks["request_identity_valid"]


def test_unrelated_app_file_read_is_not_attributed_to_the_webview_request():
    data = evidence()
    unrelated = event_of(data, "file_access_native_observation")
    unrelated["resource_uri"] = "file:///data/user/0/com.insecureshop/cache/other.txt"
    unrelated["request_uri"] = unrelated["resource_uri"] + "?request_id=" + unrelated["request_id"]
    result = verify(data)
    assert result.status == "BLOCKED" and not result.boundary_violation


def test_app_process_hook_and_callback_without_renderer_are_insufficient():
    data = evidence(kinds=("attempt", "request", "native", "callback", "complete", "cleanup"))
    result = verify(data)
    assert result.status == "INSUFFICIENT_EVIDENCE"
    assert result.renderer_evidence_status == "UNAVAILABLE"
    assert not result.boundary_violation


def test_renderer_hook_registration_failure_cannot_create_access_verdict():
    data = evidence()
    data["renderer_hooks"] = []
    data["installed_hooks"].append("chromium.renderer.CanaryAccess")
    result = verify(data)
    assert result.status == "BLOCKED"
    assert not result.verification_checks["renderer_evidence_valid"]
    assert not result.boundary_violation


def test_cleanup_destroy_and_canary_failures_preserve_original_synthetic_reconstruction():
    data = evidence()
    cleanup = event_of(data, "file_access_cleanup")
    cleanup.update(cleanup_status="FAILED", cleanup_errors=["WEBVIEW:destroy failed", "CANARY:delete failed"])
    result = verify(data)
    assert result.status == "ACCESS_ALLOWED"  # Synthetic reconstruction only.
    assert result.cleanup_status == "FAILED"
    assert not result.boundary_violation and result.security_outcome == "NOT_EVALUATED"
    assert any("cleanup failed" in item for item in result.limitations)


def test_timeout_cancel_and_evidence_finalization_failure_remain_fail_closed():
    for detail in ("request timed out", "user cancellation", "Evidence finalization failed"):
        data = evidence()
        data["chain_complete"] = False
        data["file_access_errors"] = [{"detail": detail}]
        result = verify(data)
        assert result.status == "BLOCKED" and not result.boundary_violation


def test_risky_file_origin_executes_request_but_synthetic_success_is_not_a_real_finding():
    allowed = verify(evidence("RISKY_FILE_ORIGIN_ACCESS"), "RISKY_FILE_ORIGIN_ACCESS")
    assert allowed.status == "ACCESS_ALLOWED" and allowed.access_attempted
    assert allowed.configuration_risk == "CONFIGURATION_RISK"
    assert not allowed.boundary_violation and allowed.security_outcome == "NOT_EVALUATED"
    denied_data = evidence("RISKY_FILE_ORIGIN_ACCESS")
    event_of(denied_data, "file_access_renderer_observation")["renderer_result"] = "DENIED"
    event_of(denied_data, "file_access_callback").update(callback_status="DENIED", observed_content_base64=None)
    denied = verify(denied_data, "RISKY_FILE_ORIGIN_ACCESS")
    assert denied.status == "ACCESS_DENIED" and denied.configuration_risk == "CONFIGURATION_RISK"
    assert not denied.boundary_violation


def test_file_origin_uses_non_file_source_and_is_distinct_from_cross_origin():
    result = verify(evidence("FILE_ORIGIN"), "FILE_ORIGIN")
    assert result.status == "ACCESS_ALLOWED"
    observation = event_of(evidence("FILE_ORIGIN"), "file_access_request_observation")
    assert observation["source_origin"] == "https://phase3f2.invalid"
    assert observation["target_origin"].startswith("file://")
    assert observation["source_origin"] != observation["target_origin"]


def test_content_provider_registration_claims_and_authority_mismatch_remain_unsupported():
    for detail in ("provider_registered=true", "authority mismatch", "provider missing"):
        data = evidence("CONTENT_URI")
        data["file_access_unsupported"][0]["detail"] = detail
        data["provider_registered"] = True
        result = verify(data, "CONTENT_URI")
        assert result.status == "UNSUPPORTED" and not result.boundary_violation
        assert result.security_outcome == "NOT_EVALUATED"

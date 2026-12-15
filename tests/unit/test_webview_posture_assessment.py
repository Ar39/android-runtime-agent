from datetime import datetime, timezone

import pytest

from android_runtime.webview_assessment.assessment import assess_execution, classify_url
from android_runtime.webview_assessment.models import PostureObservation

NOW = datetime.now(timezone.utc)
IDENTITY = {
    "task_id": "TASK_" + "a" * 32, "execution_id": "EXE_" + "0" * 32,
    "validation_id": "VAL_" + "b" * 32,
    "device_id": "device", "package_name": "com.insecureshop", "apk_sha256": "c" * 64,
    "session_id": "SES_" + "d" * 32, "candidate_id": "CAND_" + "e" * 24,
    "plan_id": "IVP_" + "f" * 24, "dispatch_id": "DSP_" + "1" * 32,
    "script_artifact_id": "ASA_" + "2" * 32, "script_hash": "3" * 64,
}
DEFAULT_VALUES = {
    "javaScriptEnabled": True, "allowFileAccess": False, "allowContentAccess": True,
    "allowFileAccessFromFileURLs": False, "allowUniversalAccessFromFileURLs": False,
    "mixedContentMode": 0, "safeBrowsingEnabled": True, "domStorageEnabled": True,
}


def observation(prop, value, *, status="OBSERVED", wid="wv-1", aid="activity-1", ref=None, kind="SETTING", **extra):
    return PostureObservation(
        observation_type=kind, property=prop, observed_value=value, collection_status=status,
        source_method=extra.pop("source_method", "getter"), webview_instance_id=wid, activity_instance_id=aid,
        dispatch_id=IDENTITY["dispatch_id"], timestamp=NOW, event_monotonic_ms=100,
        evidence_ref=ref or f"script://EXE_{'a' * 32}/message/{len(prop) + (0 if wid == 'wv-1' else 20)}",
        scope="PROCESS_GLOBAL" if kind == "DEBUGGING" else "TARGET_ACTIVITY", **extra,
    )


def settings(values=None, *, wid="wv-1", aid="activity-1"):
    values = {**DEFAULT_VALUES, **(values or {})}
    methods = {"mixedContentMode": "getMixedContentMode"}
    return [observation(name, value, wid=wid, aid=aid, source_method=methods.get(name, "getter"))
            for name, value in values.items()]


def verified(properties=None, *, debugging=None, instances=None):
    if instances is None:
        instances = [{"webview_instance_id": "wv-1", "activity_instance_id": "activity-1",
                      "properties": settings() if properties is None else properties,
                      "interfaces": [], "navigations": []}]
    return {
        "identity": IDENTITY, "instances": instances,
        "debugging": observation("webContentsDebuggingEnabled", False, kind="DEBUGGING") if debugging is None else debugging,
        "chain_complete": True, "limitations": [], "validated_at": NOW,
    }


def test_every_websettings_property_is_preserved_from_observed_values():
    result = assess_execution(verified(), source="UNIT_TEST")
    values = {item.property: item.observed_value for item in result.observations if item.observation_type == "SETTING"}
    assert values == DEFAULT_VALUES
    assert result.assessment_status == "COMPLETE"
    assert len(result.instances) == 1


@pytest.mark.parametrize("status", ["UNSUPPORTED", "UNAVAILABLE", "ERROR"])
def test_missing_unsupported_or_failed_getter_is_partial_not_safe(status):
    props = settings()
    props[4] = observation("allowUniversalAccessFromFileURLs", None, status=status)
    result = assess_execution(verified(props), source="UNIT_TEST")
    assert result.assessment_status == "PARTIAL"
    assert not any(item.rule_id == "WEBVIEW_UNIVERSAL_FILE_ACCESS_ENABLED" for item in result.findings)
    assert result.limitations


@pytest.mark.parametrize(("mode", "rule", "severity"), [
    (0, "MIXED_CONTENT_NEVER_ALLOW", "INFO"),
    (1, "MIXED_CONTENT_COMPATIBILITY_MODE", "LOW"),
    (2, "MIXED_CONTENT_ALWAYS_ALLOW", "HIGH"),
    (99, "MIXED_CONTENT_UNKNOWN", "INFO"),
])
def test_mixed_content_rules(mode, rule, severity):
    result = assess_execution(verified(settings({"mixedContentMode": mode})), source="UNIT_TEST")
    finding = next(item for item in result.findings if item.rule_id == rule)
    assert finding.severity == severity and finding.vulnerability_verified is False


def test_high_risk_configuration_is_not_a_verified_vulnerability():
    result = assess_execution(verified(settings({
        "allowUniversalAccessFromFileURLs": True, "allowFileAccessFromFileURLs": True,
        "allowFileAccess": True, "javaScriptEnabled": True, "safeBrowsingEnabled": False,
    })), source="UNIT_TEST")
    rules = {item.rule_id: item for item in result.findings}
    assert rules["WEBVIEW_UNIVERSAL_FILE_ACCESS_ENABLED"].severity == "HIGH"
    assert rules["WEBVIEW_FILE_ACCESS_FROM_FILE_URLS_ENABLED"].severity == "MEDIUM"
    assert rules["WEBVIEW_FILE_ACCESS_ENABLED"].severity == "LOW"
    assert rules["WEBVIEW_JAVASCRIPT_ENABLED"].finding_type == "CAPABILITY_STATE"
    assert "WEBVIEW_SAFE_BROWSING_DISABLED" in rules
    assert all(item.vulnerability_verified is False for item in result.findings)
    assert result.security_outcome == "NOT_EVALUATED" and result.business_outcome_verified is False


def test_debugging_is_process_global_configuration_observation():
    debugging = observation("webContentsDebuggingEnabled", True, kind="DEBUGGING", wid=None, aid=None)
    result = assess_execution(verified(debugging=debugging), source="UNIT_TEST")
    finding = next(item for item in result.findings if item.rule_id == "WEBVIEW_DEBUGGING_ENABLED")
    assert "process/global" in finding.description
    assert finding.webview_instance_id is None


def test_javascript_interface_registration_and_removal_are_inventory_only():
    registered = observation("javascriptInterface", "bridge", kind="INTERFACE", interface_event="REGISTERED",
                             interface_class="com.example.Bridge", interface_name="bridge")
    removed = observation("javascriptInterface", "oldBridge", kind="INTERFACE", interface_event="REMOVED",
                          interface_class=None, interface_name="oldBridge", ref="script://EXE_" + "a" * 32 + "/message/30")
    data = verified()
    data["instances"][0]["interfaces"] = [registered, removed]
    result = assess_execution(data, source="UNIT_TEST")
    findings = [item for item in result.findings if item.rule_id == "WEBVIEW_JAVASCRIPT_INTERFACE_REGISTERED"]
    assert len(findings) == 1 and findings[0].finding_type == "EXPOSURE_OBSERVATION"
    assert findings[0].vulnerability_verified is False
    assert {item.interface_event for item in result.observations if item.observation_type == "INTERFACE"} == {"REGISTERED", "REMOVED"}


def test_multiple_webviews_and_activities_are_assessed_separately():
    first = {"webview_instance_id": "wv-1", "activity_instance_id": "activity-1",
             "properties": settings(), "interfaces": [], "navigations": []}
    second = {"webview_instance_id": "wv-2", "activity_instance_id": "activity-2",
              "properties": settings({"allowUniversalAccessFromFileURLs": True}, wid="wv-2", aid="activity-2"),
              "interfaces": [], "navigations": []}
    result = assess_execution(verified(instances=[first, second]), source="UNIT_TEST")
    assert {(item.webview_instance_id, item.activity_instance_id) for item in result.instances} == {
        ("wv-1", "activity-1"), ("wv-2", "activity-2")}
    finding = next(item for item in result.findings if item.rule_id == "WEBVIEW_UNIVERSAL_FILE_ACCESS_ENABLED")
    assert finding.webview_instance_id == "wv-2" and finding.activity_instance_id == "activity-2"


@pytest.mark.parametrize(("url", "scheme", "https", "file", "content"), [
    ("https://example.invalid/path", "https", True, False, False),
    ("file:///sdcard/index.html", "file", False, True, False),
    ("content://provider/item", "content", False, False, True),
    ("custom:value", "custom", False, False, False),
])
def test_url_scheme_classification(url, scheme, https, file, content):
    result = classify_url(url)
    assert result["url_parse_status"] == "PARSED" and result["url_scheme"] == scheme
    assert (result["is_https"], result["is_file"], result["is_content"]) == (https, file, content)


def test_invalid_or_missing_url_does_not_create_security_finding():
    assert classify_url(None)["url_parse_status"] == "UNAVAILABLE"
    assert classify_url("http://[invalid")["url_parse_status"] == "INVALID"


def test_missing_webview_or_debugging_evidence_blocks_or_partializes():
    blocked = assess_execution(verified(instances=[]), source="UNIT_TEST")
    assert blocked.assessment_status == "BLOCKED"
    partial = assess_execution(verified(debugging=observation(
        "webContentsDebuggingEnabled", None, status="ERROR", kind="DEBUGGING")), source="UNIT_TEST")
    assert partial.assessment_status == "PARTIAL"

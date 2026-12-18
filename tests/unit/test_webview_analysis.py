from __future__ import annotations

import uuid

import pytest

from android_runtime.tasks.models import TaskObservation
from android_runtime.webview.analysis import FindingValidator
from android_runtime.webview.models import FindingSeverity, FindingValidationStatus
from tests.fakes.frida import make_session, make_target

EXECUTION_ID = f"EXE_{uuid.uuid4().hex}"


def obs(observation_type, payload=None, **target_updates):
    target = make_target(make_session()).model_copy(update=target_updates)
    return TaskObservation(
        observation_type="FRIDA_MESSAGE",
        source=f"frida://{EXECUTION_ID}",
        target=target,
        data={"message_type": "send", "payload": {"type": observation_type, **(payload or {})}},
        confidence="RUNTIME_REPORTED",
        evidence_ref=f"script://{EXECUTION_ID}/message/{uuid.uuid4().hex[:8]}",
    )


def instance(config=None, java_class="android.webkit.WebView", webview_instance_id=42, **target_updates):
    return obs(
        "webview_instance",
        {
            "instance_id": 42,
            "webview_instance_id": webview_instance_id,
            "activity_context_class": "com.example.app.MainActivity",
            "current_url": "https://example.test",
            "progress": 100,
            "configuration": config or {},
        },
        **target_updates,
    )


def test_no_webview_is_normal_negative_result():
    result = FindingValidator().analyze([])
    assert result.findings == []
    assert len(result.skipped_tests) == 1
    assert result.skipped_tests[0].status == "NOT_RUN"
    assert result.limitations


def test_unavailable_configuration_is_limitation_not_vulnerability():
    result = FindingValidator().analyze([instance({
        "javascript_enabled": {"status": "UNAVAILABLE", "error": "getter failed"},
        "allow_file_access": {"status": "UNAVAILABLE", "error": "hidden API"},
    })])
    assert all(item.severity == FindingSeverity.INFO for item in result.findings)
    assert len(result.limitations) >= 2
    assert "getter failed" in result.limitations[0]


def test_bridge_hook_failure_is_an_explicit_limitation():
    result = FindingValidator().analyze([
        instance(),
        obs("bridge_method_hook_unavailable", {
            "capability_status": "BLOCKED",
            "webview_instance_id": 42,
            "interface_name": "native",
            "method_name": "ping",
            "error": "injected overload failure",
        }),
    ])
    assert any("Bridge invocation tracking BLOCKED for native.ping" in item for item in result.limitations)


def test_unavailable_interface_enumeration_is_explicit_limitation():
    result = FindingValidator().analyze([
        obs("javascript_interfaces_unavailable", {"error": "TypeError: not a function"})
    ])
    assert result.limitations[0] == "Existing JavaScript interfaces could not be enumerated: TypeError: not a function"
    assert len(result.limitations) >= 2


def test_javascript_enabled_is_info_not_vulnerability():
    result = FindingValidator().analyze([instance({
        "javascript_enabled": {"status": "CONFIRMED", "value": True}
    })])
    finding = next(item for item in result.findings if item.category == "WEBVIEW_CONFIGURATION")
    assert finding.severity == FindingSeverity.INFO
    assert finding.validation_status == FindingValidationStatus.CONFIRMED


def test_bridge_registration_is_not_automatically_vulnerability():
    result = FindingValidator().analyze([obs(
        "javascript_interface_registered",
        {"interface_name": "safe", "java_class": "com.example.SafeBridge", "exposed_methods": [{"name": "toString", "parameter_count": 0}]},
    )])
    bridge = next(item for item in result.findings if item.category == "JAVASCRIPT_BRIDGE")
    assert bridge.severity == FindingSeverity.INFO
    assert bridge.validation_status == FindingValidationStatus.CONFIRMED
    assert all(item.severity not in {FindingSeverity.HIGH, FindingSeverity.MEDIUM} or item.category != "JAVASCRIPT_BRIDGE" for item in result.findings)


def test_sensitive_bridge_method_is_potential_without_invocation():
    result = FindingValidator().analyze([obs(
        "javascript_interface_registered",
        {"interface_name": "native", "java_class": "com.example.Bridge", "exposed_methods": [{"name": "readFile", "parameter_count": 1}]},
    )])
    finding = next(item for item in result.findings if item.title.startswith("Potentially sensitive"))
    assert finding.validation_status == FindingValidationStatus.POTENTIAL
    assert finding.severity == FindingSeverity.MEDIUM


def test_untrusted_sensitive_bridge_invocation_is_confirmed_with_evidence():
    result = FindingValidator().analyze([obs(
        "javascript_bridge_call",
        {"java_class": "com.example.Bridge", "method_name": "readFile", "url": "http://example.test", "call_observed": True, "origin_verified": True, "origin_trusted": False},
    )])
    finding = result.findings[0]
    assert finding.severity == FindingSeverity.HIGH
    assert finding.validation_status == FindingValidationStatus.CONFIRMED
    assert finding.evidence_refs and finding.observation_refs


def test_ambiguous_bridge_attribution_cannot_be_promoted_to_confirmed_high():
    result = FindingValidator().analyze([obs(
        "javascript_bridge_call",
        {
            "java_class": "com.example.Bridge",
            "interface_class": "com.example.Bridge",
            "method_name": "readFile",
            "call_observed": True,
            "attribution_status": "ambiguous",
            "interface_attribution_status": "verified",
            "candidate_webview_instance_ids": [1, 2],
            "origin_verified": True,
            "origin_trusted": False,
        },
    )])
    finding = result.findings[0]
    assert finding.severity == FindingSeverity.LOW
    assert finding.validation_status == FindingValidationStatus.INCONCLUSIVE
    assert finding.confidence.value == "LOW"
    assert finding.limitations


def test_ambiguous_interface_attribution_cannot_be_promoted_to_confirmed_high():
    result = FindingValidator().analyze([obs(
        "javascript_bridge_call",
        {
            "interface_class": "com.example.Bridge",
            "method_name": "readFile",
            "call_observed": True,
            "attribution_status": "verified",
            "interface_attribution_status": "ambiguous",
            "candidate_webview_instance_ids": [42],
            "candidate_interface_names": ["first", "second"],
            "origin_verified": True,
            "origin_trusted": False,
        },
    )])
    finding = result.findings[0]
    assert finding.validation_status == FindingValidationStatus.INCONCLUSIVE
    assert "WebView attribution=verified" in finding.root_cause
    assert "interface attribution=ambiguous" in finding.root_cause


def test_trusted_sensitive_bridge_invocation_is_only_potential():
    result = FindingValidator().analyze([obs(
        "javascript_bridge_call",
        {"java_class": "com.example.Bridge", "method_name": "readFile", "url": "https://trusted.example", "call_observed": True, "origin_verified": True, "origin_trusted": True},
    )])
    finding = result.findings[0]
    assert finding.severity == FindingSeverity.LOW
    assert finding.validation_status == FindingValidationStatus.POTENTIAL


def test_sensitive_bridge_invocation_with_unknown_origin_is_inconclusive():
    result = FindingValidator().analyze([obs(
        "javascript_bridge_call",
        {"java_class": "com.example.Bridge", "method_name": "readFile", "url": "http://example.test", "call_observed": True, "origin_verified": False, "origin_trusted": None},
    )])
    finding = result.findings[0]
    assert finding.severity == FindingSeverity.LOW
    assert finding.validation_status == FindingValidationStatus.INCONCLUSIVE
    assert finding.confidence.value == "LOW"
    assert finding.limitations


def test_dangerous_method_name_without_call_evidence_is_not_high():
    result = FindingValidator().analyze([
        obs("javascript_interface_registered", {
            "interface_name": "native",
            "java_class": "com.example.Bridge",
            "exposed_methods": [{"name": "getToken", "parameter_count": 0}],
        })
    ])
    assert all(item.validation_status != FindingValidationStatus.CONFIRMED or item.severity != FindingSeverity.HIGH for item in result.findings)
    assert any(item.validation_status == FindingValidationStatus.POTENTIAL for item in result.findings)


def test_http_load_request_and_completion_are_different_evidence_levels():
    requested = FindingValidator().analyze([obs("webview_url_load", {"url": "http://example.test"})]).findings[0]
    assert requested.validation_status == FindingValidationStatus.POTENTIAL
    completed = FindingValidator().analyze([obs(
        "webview_navigation_callback", {"callback": "onPageFinished", "url": "http://example.test"}
    )]).findings[0]
    assert completed.validation_status == FindingValidationStatus.CONFIRMED
    assert completed.severity == FindingSeverity.LOW


def test_ssl_callback_proceed_and_cancel_are_distinct():
    callback_only = FindingValidator().analyze([obs("ssl_error_callback", {"url": "https://example.test"})]).findings[0]
    assert callback_only.validation_status == FindingValidationStatus.INCONCLUSIVE
    proceed = FindingValidator().analyze([obs("ssl_handler_proceed", {"unconditional": True})]).findings[0]
    assert proceed.severity == FindingSeverity.HIGH
    assert proceed.validation_status == FindingValidationStatus.CONFIRMED
    cancel = FindingValidator().analyze([obs("ssl_handler_cancel", {})]).findings[0]
    assert cancel.severity == FindingSeverity.INFO


def test_file_access_config_and_actual_file_load_change_validation():
    config = {
        "allow_universal_access_from_file_urls": {"status": "CONFIRMED", "value": True}
    }
    potential = next(
        item for item in FindingValidator().analyze([instance(config)]).findings
        if item.category == "WEBVIEW_FILE_ACCESS"
    )
    assert potential.validation_status == FindingValidationStatus.POTENTIAL
    confirmed = next(
        item for item in FindingValidator().analyze([
            instance(config),
            obs("webview_file_url_load", {"url": "file:///android_asset/test.html", "webview_instance_id": 42}),
        ]).findings
        if item.title == "Universal access from file URLs is enabled"
    )
    assert confirmed.validation_status == FindingValidationStatus.CONFIRMED
    assert confirmed.severity == FindingSeverity.HIGH


def test_file_access_never_upgrades_across_webview_instances():
    config = {"allow_universal_access_from_file_urls": {"status": "CONFIRMED", "value": True}}
    dangerous_instance = instance(config, webview_instance_id=1)
    other_instance_load = obs("webview_file_url_load", {"url": "file:///android_asset/other.html", "webview_instance_id": 2})
    result = FindingValidator().analyze([dangerous_instance, other_instance_load])
    confirmed_risks = next(item for item in result.findings if item.title == "Universal access from file URLs is enabled")
    assert confirmed_risks.validation_status == FindingValidationStatus.POTENTIAL
    assert confirmed_risks.severity == FindingSeverity.HIGH
    assert confirmed_risks.confidence.value != "HIGH"
    assert confirmed_risks.limitations


def test_file_access_missing_instance_id_cannot_be_confirmed():
    config = {"allow_universal_access_from_file_urls": {"status": "CONFIRMED", "value": True}}
    result = FindingValidator().analyze([
        instance(config, webview_instance_id=None),
        obs("webview_file_url_load", {"url": "file:///android_asset/test.html"}),
    ])
    finding = next(item for item in result.findings if item.title == "Universal access from file URLs is enabled")
    assert finding.validation_status == FindingValidationStatus.POTENTIAL
    assert any("Missing WebView instance ID" in item for item in finding.limitations)


def test_file_load_and_config_do_not_prove_sensitive_data_disclosure():
    config = {"allow_universal_access_from_file_urls": {"status": "CONFIRMED", "value": True}}
    result = FindingValidator().analyze([
        instance(config, webview_instance_id=42),
        obs("webview_file_url_load", {"url": "file:///android_asset/test.html", "webview_instance_id": 42}),
    ])
    finding = next(item for item in result.findings if item.title == "Universal access from file URLs is enabled")
    assert finding.validation_status == FindingValidationStatus.CONFIRMED
    assert any("No actual local data access or sensitive data disclosure" in item for item in finding.limitations)


def test_suspicious_url_scheme_is_potential_not_confirmed():
    result = FindingValidator().analyze([obs("webview_url_load", {"url": "intent://example.test"})])
    finding = next(item for item in result.findings if item.category == "WEBVIEW_NAVIGATION")
    assert finding.validation_status == FindingValidationStatus.POTENTIAL
    assert finding.severity == FindingSeverity.MEDIUM


def test_multiple_instances_are_inventory_not_vulnerability():
    result = FindingValidator().analyze([
        instance(java_class="android.webkit.WebView"),
        instance(java_class="com.example.CustomWebView", process_name="com.example.app:remote"),
    ])
    assert all(item.severity == FindingSeverity.INFO for item in result.findings)
    assert result.findings[0].validation_status == FindingValidationStatus.CONFIRMED


def test_duplicate_observations_do_not_create_duplicate_findings():
    observations = [obs("webview_url_load", {"url": "http://example.test"})]
    once = FindingValidator().analyze(observations).findings
    repeated = FindingValidator().analyze(observations * 2).findings
    assert len(repeated) == len(once)
    for finding in repeated:
        assert finding.evidence_refs and finding.observation_refs


def mixed_obs(kind, **payload):
    payload.setdefault("webview_instance_id", 42)
    return obs(kind, payload)


def mixed_instance(mode):
    return instance({
        "mixed_content_mode": {"status": "CONFIRMED", "value": mode},
    })


def test_https_page_https_resource_is_not_mixed_content():
    result = FindingValidator().analyze([
        mixed_instance(0),
        mixed_obs("mixed_content_request", page_url="https://secure.test", resource_url="https://secure.test/app.js", resource_type="SCRIPT"),
    ])
    assert not any(item.category == "WEBVIEW_MIXED_CONTENT" for item in result.findings)


def test_http_page_http_resource_is_not_mixed_content():
    result = FindingValidator().analyze([
        mixed_instance(0),
        mixed_obs("mixed_content_request", page_url="http://plain.test", resource_url="http://plain.test/app.js", resource_type="SCRIPT"),
    ])
    assert not any(item.category == "WEBVIEW_MIXED_CONTENT" for item in result.findings)


@pytest.mark.parametrize("resource_type", ["SCRIPT", "CSS", "IMAGE", "IFRAME"])
def test_attempted_mixed_content_is_potential_not_confirmed(resource_type):
    result = FindingValidator().analyze([
        mixed_instance(0),
        mixed_obs("mixed_content_request", page_url="https://secure.test", resource_url="http://plain.test/a", resource_type=resource_type),
    ])
    finding = next(item for item in result.findings if item.category == "WEBVIEW_MIXED_CONTENT")
    assert finding.validation_status == FindingValidationStatus.POTENTIAL
    assert finding.observed_result == "ATTEMPTED"
    assert finding.resource_type == resource_type
    assert finding.page_url == "https://secure.test"
    assert finding.resource_url == "http://plain.test/a"


def test_blocked_mixed_content_is_not_reported_as_loaded():
    result = FindingValidator().analyze([
        mixed_instance(0),
        mixed_obs("mixed_content_request", page_url="https://secure.test", resource_url="http://plain.test/a.js", resource_type="SCRIPT"),
        mixed_obs("mixed_content_request_result", page_url="https://secure.test", resource_url="http://plain.test/a.js", resource_type="SCRIPT", status="BLOCKED"),
    ])
    finding = next(item for item in result.findings if item.category == "WEBVIEW_MIXED_CONTENT")
    assert finding.observed_result == "BLOCKED"
    assert finding.validation_status == FindingValidationStatus.INCONCLUSIVE


def test_loaded_active_mixed_content_is_confirmed_high():
    result = FindingValidator().analyze([
        mixed_instance(2),
        mixed_obs("mixed_content_request", page_url="https://secure.test", resource_url="http://plain.test/a.js", resource_type="SCRIPT"),
        mixed_obs("mixed_content_request_result", page_url="https://secure.test", resource_url="http://plain.test/a.js", resource_type="SCRIPT", status="LOADED"),
    ])
    finding = next(item for item in result.findings if item.category == "WEBVIEW_MIXED_CONTENT")
    assert finding.severity == FindingSeverity.HIGH
    assert finding.validation_status == FindingValidationStatus.CONFIRMED
    assert finding.webview_configuration["mixed_content_mode"]["value"] == 2


def test_multiple_webviews_and_repeated_requests_deduplicate_by_instance_and_resource():
    result = FindingValidator().analyze([
        instance({"mixed_content_mode": {"status": "CONFIRMED", "value": 0}}, webview_instance_id=1),
        instance({"mixed_content_mode": {"status": "CONFIRMED", "value": 2}}, webview_instance_id=2),
        mixed_obs("mixed_content_request", webview_instance_id=1, page_url="https://a.test", resource_url="http://x.test/a.js", resource_type="SCRIPT"),
        mixed_obs("mixed_content_request", webview_instance_id=1, page_url="https://a.test", resource_url="http://x.test/a.js", resource_type="SCRIPT"),
        mixed_obs("mixed_content_request", webview_instance_id=2, page_url="https://a.test", resource_url="http://x.test/a.js", resource_type="SCRIPT"),
    ])
    mixed = [item for item in result.findings if item.category == "WEBVIEW_MIXED_CONTENT"]
    assert len(mixed) == 2
    assert {item.webview_configuration["mixed_content_mode"]["value"] for item in mixed} == {0, 2}


def test_unknown_result_and_missing_renderer_remain_explicit():
    result = FindingValidator().analyze([
        mixed_instance(0),
        mixed_obs("mixed_content_request", page_url="https://secure.test", resource_url="http://plain.test/a", resource_type="UNKNOWN"),
        mixed_obs("mixed_content_request_result", page_url="https://secure.test", resource_url="http://plain.test/a", resource_type="UNKNOWN", status="UNKNOWN"),
    ])
    finding = next(item for item in result.findings if item.category == "WEBVIEW_MIXED_CONTENT")
    assert finding.validation_status == FindingValidationStatus.INCONCLUSIVE
    assert "renderer PID" in " ".join(finding.limitations)


def test_finding_deduplication_is_instance_scoped():
    result = FindingValidator().analyze([
        mixed_instance(0),
        mixed_obs("mixed_content_request", webview_instance_id=1, page_url="https://a.test", resource_url="http://x.test/a.js", resource_type="SCRIPT"),
        mixed_obs("mixed_content_request", webview_instance_id=2, page_url="https://a.test", resource_url="http://x.test/a.js", resource_type="SCRIPT"),
    ])
    mixed = [item for item in result.findings if item.category == "WEBVIEW_MIXED_CONTENT"]
    assert len(mixed) == 2
    assert {str(item.webview_instance_id) for item in mixed} == {"1", "2"}


def test_finding_deduplication_retains_same_instance_semantics():
    result = FindingValidator().analyze([
        mixed_instance(0),
        mixed_obs("mixed_content_request", webview_instance_id=1, page_url="https://a.test", resource_url="http://x.test/a.js", resource_type="SCRIPT"),
        mixed_obs("mixed_content_request", webview_instance_id=1, page_url="https://a.test", resource_url="http://x.test/a.js", resource_type="SCRIPT"),
    ])
    mixed = [item for item in result.findings if item.category == "WEBVIEW_MIXED_CONTENT"]
    assert len(mixed) == 1
    assert str(mixed[0].webview_instance_id) == "1"


def test_app_intercepted_and_generic_error_remain_attempted_or_unknown():
    result = FindingValidator().analyze([
        mixed_instance(2),
        mixed_obs("mixed_content_request", page_url="https://a.test", resource_url="http://x.test/a.js", resource_type="SCRIPT"),
        mixed_obs("mixed_content_request_result", page_url="https://a.test", resource_url="http://x.test/a.js", resource_type="SCRIPT", status="ATTEMPTED", error="APP_INTERCEPTED"),
    ])
    finding = next(item for item in result.findings if item.category == "WEBVIEW_MIXED_CONTENT")
    assert finding.observed_result == "ATTEMPTED"
    assert finding.validation_status == FindingValidationStatus.POTENTIAL

    result = FindingValidator().analyze([
        mixed_instance(0),
        mixed_obs("mixed_content_request", page_url="https://a.test", resource_url="http://x.test/a.js", resource_type="SCRIPT"),
        mixed_obs("mixed_content_request_result", page_url="https://a.test", resource_url="http://x.test/a.js", resource_type="SCRIPT", status="UNKNOWN", error="net::ERR_NAME_NOT_RESOLVED"),
    ])
    finding = next(item for item in result.findings if item.category == "WEBVIEW_MIXED_CONTENT")
    assert finding.observed_result == "UNKNOWN"
    assert finding.validation_status == FindingValidationStatus.INCONCLUSIVE

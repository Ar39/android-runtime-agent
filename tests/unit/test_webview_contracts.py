from __future__ import annotations

import json
import uuid
from pathlib import Path

import jsonschema
import pytest
from pydantic import ValidationError

from android_runtime.scripts.models import FridaScriptContract, ScriptCapability, compute_script_hash
from android_runtime.webview.models import (
    FindingConfidence,
    FindingSeverity,
    FindingValidationStatus,
    WebViewCustomScript,
    WebViewExecutionSummary,
    WebViewFinding,
    WebViewTestInput,
    WebViewTestPlan,
    WebViewTestReport,
    new_test_run_id,
)
from android_runtime.webview.script_generator import WebViewScriptGenerator
from android_runtime.webview.models import WebViewTestScope
from tests.fakes.frida import make_session, make_target

PROJECT = Path(__file__).resolve().parents[2]
INPUT_SCHEMA = json.loads((PROJECT / "contracts/webview_test_input.schema.json").read_text())
FINDING_SCHEMA = json.loads((PROJECT / "contracts/webview_finding.schema.json").read_text())
REPORT_SCHEMA = json.loads((PROJECT / "contracts/webview_test_report.schema.json").read_text())
SESSION_ID = "SES_" + "1" * 32


def input_payload(**updates):
    payload = {
        "device_serial": "emulator-5554",
        "session_id": SESSION_ID,
        "package_name": "com.example.app",
        "process_name": "com.example.app",
        "pid": 1234,
        "process_identity": "pi.v1.testidentity",
        "test_scope": ["DISCOVERY", "CONFIGURATION", "JAVASCRIPT_BRIDGE"],
        "test_constraints": {
            "observe_only": True,
            "allow_network": False,
            "allow_file_reads": False,
            "max_script_timeout": 20,
        },
        "custom_scripts": [],
        "metadata": {},
    }
    payload.update(updates)
    return payload


def finding_payload():
    return {
        "finding_id": "FND_" + "a" * 24,
        "title": "Potentially sensitive JavaScript Bridge methods exposed",
        "category": "JAVASCRIPT_BRIDGE",
        "severity": "MEDIUM",
        "confidence": "MEDIUM",
        "affected_component": "com.example.app.Bridge",
        "package_name": "com.example.app",
        "process_name": "com.example.app",
        "evidence_refs": ["script://EXE_11111111111111111111111111111111/evidence"],
        "observation_refs": ["OBS_11111111111111111111111111111111"],
        "root_cause": "Sensitive annotated method is exposed; no untrusted call observed",
        "impact": "Potential Native capability abuse if an untrusted page can invoke it",
        "validation_status": "POTENTIAL",
        "remediation": "Restrict origins and validate all arguments",
        "limitations": ["No invocation was observed"],
    }


def test_valid_webview_input_matches_json_schema():
    payload = input_payload()
    model = WebViewTestInput.model_validate(payload)
    jsonschema.Draft202012Validator(INPUT_SCHEMA).validate(payload)
    assert model.task_target().process_identity == "pi.v1.testidentity"


def test_custom_script_input_matches_json_schema():
    payload = input_payload(custom_scripts=[{
        "script_version": 1,
        "source": "Java.perform(() => { send({type: 'custom_webview'}); });",
        "purpose": "Observe one custom WebView behavior",
        "capabilities": ["JAVA_HOOK"],
        "expected_observations": ["custom_webview"],
        "metadata": {},
    }])
    WebViewTestInput.model_validate(payload)
    jsonschema.Draft202012Validator(INPUT_SCHEMA).validate(payload)


def test_missing_required_input_and_unknown_scope_are_rejected():
    payload = input_payload()
    del payload["process_identity"]
    with pytest.raises(ValidationError):
        WebViewTestInput.model_validate(payload)
    with pytest.raises(ValidationError):
        WebViewTestInput.model_validate(input_payload(test_scope=["APK_STATIC_SCAN"]))
    with pytest.raises(ValidationError):
        WebViewTestInput.model_validate(input_payload(test_scope=["DISCOVERY", "DISCOVERY"]))


def test_custom_script_capabilities_are_optional_arbitrary_audit_labels():
    model = WebViewCustomScript(
        script_version=1,
        source="send({ok: true})",
        purpose="custom script",
        capabilities=[],
    )
    assert model.capabilities == []
    custom = WebViewCustomScript(
        script_version=1,
        source="send({ok: true})",
        purpose="custom script",
        capabilities=["ARBITRARY_DEVICE_CONTROL"],
    )
    assert custom.capabilities == ["ARBITRARY_DEVICE_CONTROL"]
    payload = input_payload(custom_scripts=[{
        "script_version": 1,
        "source": "send({type: 'custom_webview'});",
        "purpose": "Observe one custom WebView behavior",
        "expected_observations": ["custom_webview"],
        "metadata": {},
    }])
    model = WebViewTestInput.model_validate(payload)
    assert model.custom_scripts[0].capabilities == []


def test_invalid_custom_script_fields_are_rejected():
    with pytest.raises(ValidationError):
        WebViewCustomScript(
            script_version=1,
            source="   ",
            purpose="blank",
            capabilities=[],
        )
    with pytest.raises(ValidationError):
        WebViewCustomScript(
            script_version=1,
            source="send({ok: true})",
            purpose="blank capability",
            capabilities=[""],
        )
    with pytest.raises(ValidationError):
        WebViewCustomScript(
            script_version=1,
            source="send({ok: true})",
            purpose="oversized capability",
            capabilities=["x" * 129],
        )
    with pytest.raises(ValidationError):
        WebViewCustomScript(
            script_version=1,
            source="send({ok: true})",
            purpose="bad timeout",
            capabilities=["JAVA_HOOK"],
            timeout=0.1,
        )


def test_finding_contract_and_required_evidence_links():
    finding = WebViewFinding.model_validate(finding_payload())
    jsonschema.Draft202012Validator(FINDING_SCHEMA).validate(finding.model_dump(mode="json"))
    payload = finding_payload()
    del payload["evidence_refs"]
    with pytest.raises(ValidationError):
        WebViewFinding.model_validate(payload)
    payload["evidence_refs"] = []
    with pytest.raises(ValidationError):
        WebViewFinding.model_validate(payload)


def test_report_contract_and_schema():
    run_id = new_test_run_id()
    plan = WebViewTestPlan(
        test_run_id=run_id,
        target=make_target(make_session()),
        planned_tests=["WEBVIEW_RUNTIME_DISCOVERY"],
    )
    report = WebViewTestReport(
        test_plan=plan,
        executed_tests=[],
        observations=[],
        observations_total=0,
        observations_retained=0,
        observations_truncated=0,
        findings=[WebViewFinding.model_validate(finding_payload())],
        evidence_refs=["script://EXE_11111111111111111111111111111111/evidence"],
        skipped_tests=[],
        limitations=[],
        execution_summary=WebViewExecutionSummary(
            total_tests=0,
            succeeded=0,
            failed=0,
            skipped=0,
            findings_count=1,
            started_at=plan.created_at,
        ),
    )
    jsonschema.Draft202012Validator(REPORT_SCHEMA).validate(report.model_dump(mode="json"))


def test_builtin_script_has_valid_syntax_hash_and_no_forbidden_patterns():
    session = make_session()
    generated = WebViewScriptGenerator().build(list(WebViewTestScope))
    source = generated.source.strip()
    contract = FridaScriptContract(
        script_id=f"SCR_{uuid.uuid4().hex}",
        script_version=1,
        task_id=f"TASK_{uuid.uuid4().hex}",
        session_id=session.session_id,
        target=make_target(session),
        source=source,
        script_hash=compute_script_hash(source),
        purpose=generated.purpose,
        capabilities=generated.capabilities,
        timeout=20,
    )
    assert contract.script_hash == compute_script_hash(source)
    assert "require(" not in generated.source
    assert "NativeFunction(" not in generated.source
    assert "loadDataWithBaseURL" in generated.source
    assert "javascript_interface_registered" in generated.source
    from android_runtime.scripts.validator import ScriptValidator
    assert ScriptValidator().validate(contract).accepted is True


def test_builtin_script_tracks_annotated_method_invocation_and_instance_identity():
    generated = WebViewScriptGenerator().build([WebViewTestScope.JAVASCRIPT_BRIDGE, WebViewTestScope.FILE_ACCESS])
    assert "observeBridge(this, object" in generated.source
    assert "observeBridge(view, object, name, \"existing_instance\")" in generated.source
    assert "javascript_bridge_call" in generated.source
    assert "origin_verified: false" in generated.source
    assert "invocation_time" in generated.source
    assert "webview_instance_id" in generated.source
    assert "bridge_call_tracking_unavailable" in generated.source
    assert "bridgeHooks" in generated.source
    assert "sameJavaObject" in generated.source
    assert "record.overload.apply(receiver, args)" in generated.source
    assert "attribution_status" in generated.source
    assert "candidate_webview_instance_ids" in generated.source
    assert "interface_attribution_status" in generated.source
    assert "return_value_available" in generated.source
    assert "unbindWebView" in generated.source


def test_controlled_fixture_uses_preexisting_bridge_without_reregistration():
    controlled = WebViewScriptGenerator().build(
        [WebViewTestScope.DISCOVERY, WebViewTestScope.JAVASCRIPT_BRIDGE],
        controlled_fixture=True,
    )
    normal = WebViewScriptGenerator().build([
        WebViewTestScope.DISCOVERY,
        WebViewTestScope.JAVASCRIPT_BRIDGE,
    ])
    assert "phase3aPing" in controlled.source
    assert "view.addJavascriptInterface(view" not in controlled.source
    assert "phase3aPing" not in normal.source
    assert "observeBridge(view, object, name, \"existing_instance\")" in controlled.source


def test_scope_controls_generated_sections():
    generated = WebViewScriptGenerator().build([WebViewTestScope.DISCOVERY])
    assert "function configurationOf" not in generated.source
    assert "discoverExistingInterfaces(view);" not in generated.source
    generated = WebViewScriptGenerator().build([WebViewTestScope.CONFIGURATION])
    assert "configurationOf" in generated.source


def test_mixed_content_scope_and_finding_contract_round_trip():
    payload = input_payload(test_scope=["DISCOVERY", "MIXED_CONTENT"])
    model = WebViewTestInput.model_validate(payload)
    jsonschema.Draft202012Validator(INPUT_SCHEMA).validate(payload)
    generated = WebViewScriptGenerator().build(model.test_scope)
    assert "MIXED_CONTENT" in {item.value for item in model.test_scope}
    assert "setMixedContentMode" in generated.source
    assert "shouldInterceptRequest" in generated.source
    assert "onReceivedError" in generated.source
    assert "mixed_content_request" in generated.expected_observations

    finding = finding_payload()
    finding.update({
        "page_url": "https://secure.test",
        "resource_url": "http://plain.test/app.js",
        "resource_type": "SCRIPT",
        "webview_configuration": {"mixed_content_mode": {"status": "CONFIRMED", "value": 2}},
        "observed_result": "ATTEMPTED",
        "renderer_pid": None,
        "uncertain_facts": ["Final load result was not confirmed"],
    })
    model_finding = WebViewFinding.model_validate(finding)
    jsonschema.Draft202012Validator(FINDING_SCHEMA).validate(finding)
    assert model_finding.resource_type == "SCRIPT"
    assert model_finding.observed_result == "ATTEMPTED"


def test_mixed_content_script_reports_only_after_async_enumeration_completes():
    source = WebViewScriptGenerator().build([WebViewTestScope.MIXED_CONTENT]).source
    choose_start = source.index('Java.choose("android.webkit.WebViewClient"')
    onComplete = source.index('onComplete: function ()', choose_start)
    report_call = source.index('reportMixedContentHooks(null)', choose_start)
    choose_end = source.index('});', onComplete)
    assert report_call > onComplete
    # The report call belongs to the Java.choose callback body, not after choose returns.
    assert report_call < choose_end
    # There is no post-choose synchronous failure branch based on false completeness.
    assert 'enumeration completion callback was not observed' not in source
    # Base hooks are installed before async enumeration starts.
    assert source.index('hookMixedContentBaseClass();') < choose_start
    # A synchronous Java.choose error is reported as unavailable; normal async wait is not failure.
    assert 'reportMixedContentHooks(error)' in source


def test_mixed_content_script_explicitly_targets_custom_webviewclient_overrides():
    generated = WebViewScriptGenerator().build([WebViewTestScope.MIXED_CONTENT])
    source = generated.source
    assert 'getDeclaredMethods()' in source
    assert 'Java.ClassFactory.get(loader).use(className)' in source
    assert 'discovered_clients' in source
    assert 'base_class_hooks_installed' in source
    assert 'subclass_override_hooks_installed' in source
    assert 'hook_failures' in source
    assert 'enumeration_completed' in source
    assert 'getDeclaredMethods()' in source

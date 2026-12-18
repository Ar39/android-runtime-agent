import json
from unittest.mock import Mock

import jsonschema
import pytest
from pydantic import ValidationError

from android_runtime.active.delivery import source
from android_runtime.active.models import ActiveValidationPrepareRequest, IntentBinding
from android_runtime.installed_apps import DEFAULT_INSECURESHOP_PACKAGE as PACKAGE
from hermes.plugin.android_runtime import tools
from hermes.plugin.android_runtime.schemas import TOOL_SCHEMAS

CAP = "INTENT_DELIVERY_PROBE"
COMPONENT = PACKAGE + ".ActualActivity"
URI = "actual://device.invalid/path"


def binding(**changes):
    data = dict(
        dispatch_id="DSP_" + "a" * 32, target_id="b" * 64, input_hash="c" * 64,
        candidate_id="CAND_" + "a" * 24, plan_id="IVP_" + "a" * 24,
        device_id="test", process_id=1, package_name=PACKAGE, component=COMPONENT,
        action="android.intent.action.VIEW",
        categories=("android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"),
        data_uri=URI, intent_type="DEEP_LINK", resolver_required=True, apk_sha256="d" * 64,
    )
    data.update(changes)
    return IntentBinding(**data)


def test_discovered_route_contract_and_implicit_source():
    value = binding()
    script = source(value, "VAL_" + "a" * 32, "TASK_" + "b" * 32, "SES_" + "c" * 32)
    assert value.data_uri == URI and value.component == COMPONENT
    assert "queryIntentActivities" in script and "setPackage" not in script
    assert "Java.cast(matches.get(index), ResolveInfo)" in script
    assert "resolveInfo.activityInfo.value" in script
    assert "Java.cast(resolveInfo.activityInfo.value, ActivityInfo)" in script
    assert "info.packageName.value" in script and "info.name.value" in script
    assert "SelfTest" not in script
    assert "loadUrl" in script and "addJavascriptInterface" in script
    assert "page load succeeded" not in script


@pytest.mark.parametrize("change", [
    {"data_uri": None}, {"resolver_required": False}, {"component": "not a component"},
    {"action": "VIEW; echo"}, {"categories": []}, {"categories": ("android.intent.category.DEFAULT", "android.intent.category.DEFAULT")},
    {"mime_type": "text/html"}, {"apk_sha256": None}, {"package_name": "invalid"},
])
def test_invalid_or_unbound_route_rejected(change):
    with pytest.raises(ValidationError):
        binding(**change)


def test_explicit_route_forbids_resolver_and_uri():
    value = binding(data_uri=None, intent_type="EXPLICIT_ACTIVITY", resolver_required=False,
                    categories=("android.intent.category.DEFAULT",))
    script = source(value, "VAL_" + "a" * 32, "TASK_" + "b" * 32, "SES_" + "c" * 32)
    assert "value.setClassName(binding.package_name, binding.component)" in script
    with pytest.raises(ValidationError):
        binding(intent_type="EXPLICIT_ACTIVITY", resolver_required=False)
    no_action = binding(action=None, data_uri=None, intent_type="EXPLICIT_ACTIVITY", resolver_required=False,
                        categories=())
    no_action_source = source(no_action, "VAL_" + "a" * 32, "TASK_" + "b" * 32, "SES_" + "c" * 32)
    assert "if (binding.action !== null) value.setAction" in no_action_source


def test_hermes_prepare_has_no_caller_intent_payload(monkeypatch):
    client = Mock()
    client.request.return_value = {"validation": {}}
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    args = {"validation_type": CAP, "analysis_task_id": "TASK_" + "a" * 32,
            "candidate_id": "CAND_" + "b" * 24, "validation_plan_id": "IVP_" + "c" * 24}
    jsonschema.validate(args, TOOL_SCHEMAS["android_prepare_active_validation"]["parameters"])
    request = ActiveValidationPrepareRequest(**args)
    assert request.execution_policy.allowed_capabilities == [CAP]
    assert request.execution_policy.max_script_size == 32768
    assert json.loads(tools.android_prepare_active_validation(args)) == {"validation": {}}
    args["requested_actions"] = [{"action": CAP, "payload": {"uri": URI}}]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(args, TOOL_SCHEMAS["android_prepare_active_validation"]["parameters"])
    with pytest.raises(ValidationError):
        ActiveValidationPrepareRequest(**args)
    assert json.loads(tools.android_prepare_active_validation(args))["error_code"] == "INVALID_TOOL_ARGUMENTS"
    assert client.request.call_count == 1


def test_hermes_raw_insecureshop_script_uses_runtime_task_api(monkeypatch):
    client = Mock()
    client.request.return_value = {"task_id": "TASK_" + "b" * 32, "script_execution_id": "EXE_" + "c" * 32}
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    args = {"session_id": "SES_" + "a" * 32, "script_version": 1, "capabilities": ["JAVA_HOOK"],
            "source": "send({type: 'dynamic_insecureshop'});", "purpose": "custom",
            "target": {"package_name": PACKAGE, "process_name": PACKAGE, "pid": 42,
                       "device_serial": "emulator-5554"}}
    result = json.loads(tools.android_execute_frida_script(args))
    assert result["script_execution_id"] == "EXE_" + "c" * 32
    assert client.request.call_args.args[:2] == ("POST", "/api/v1/tasks")
    body = client.request.call_args.args[2]
    assert body["task_type"] == "FRIDA_SCRIPT_EXECUTE"
    assert body["target"]["package_name"] == PACKAGE
    assert body["parameters"]["source"] == args["source"]


def test_webview_attribution_fields_survive_serialization_roundtrip():
    from datetime import timedelta
    from android_runtime.models import utc_now
    from android_runtime.active.models import RuntimeObservationEvidence
    now = utc_now()
    event = RuntimeObservationEvidence(
        process_identity="process-start-1", dispatch_id="DSP_" + "a" * 32,
        activity_class="com.insecureshop.WebViewActivity", activity_instance_id="activity-42",
        activity_lifecycle_state="RESUMED", context_class="android.view.ContextThemeWrapper",
        webview_instance_id="webview-7", hook_name="WebView.loadUrl", hook_status="INVOKED",
        method_invocation="loadUrl", observed_url="insecureshop://com.insecureshop",
        timestamp=now, event_timestamp=now + timedelta(milliseconds=1), event_monotonic_ms=1002,
        received_wall_time=now, received_monotonic_time=1001,
        attribution="TARGET_ACTIVITY_OBSERVED", attribution_reason="Exact receiving Activity instance",
        artifact_hash="f" * 64, evidence_ref="script://EXE_" + "b" * 32 + "/message/4",
    )
    restored = RuntimeObservationEvidence.model_validate_json(event.model_dump_json())
    assert restored.dispatch_id == event.dispatch_id
    assert restored.attribution == "TARGET_ACTIVITY_OBSERVED"
    assert restored.activity_instance_id == "activity-42"
    assert restored.webview_instance_id == "webview-7"
    assert restored.event_timestamp == event.event_timestamp
    assert restored.event_monotonic_ms == 1002
    assert restored.received_wall_time == now
    assert restored.received_monotonic_time == 1001

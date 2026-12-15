import hashlib
import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from android_runtime.installed_apps import DEFAULT_INSECURESHOP_PACKAGE as PACKAGE
from android_runtime.models import DeviceSummary
from scripts import insecureshop_live as live


@pytest.mark.parametrize("serial", [None, "missing", "offline"])
def test_unique_device_required(serial):
    devices = [DeviceSummary(serial="phone", state="device"), DeviceSummary(serial="offline", state="offline")]
    if serial is None:
        with pytest.raises(live.Blocked):
            live.select_device(devices, serial)
    elif serial == "missing":
        with pytest.raises(live.Blocked):
            live.select_device(devices, serial)
    else:
        with pytest.raises(live.Blocked):
            live.select_device(devices, serial)
    assert live.select_device(devices, "phone") == "phone"


def test_install_refuses_silent_existing_or_wrong_apk(tmp_path):
    service = Mock()
    service.adb.list_devices.return_value = [DeviceSummary(serial="phone", state="device")]
    apk = tmp_path / "local.apk"
    apk.write_bytes(b"test-apk")
    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    with pytest.raises(live.Blocked, match="approve-install"):
        live.install_local(service, "phone", PACKAGE, apk, digest, False)
    with pytest.raises(live.Blocked, match="SHA-256"):
        live.install_local(service, "phone", PACKAGE, apk, "0" * 64, True)
    service.adb.list_installed_packages.return_value = [PACKAGE]
    with pytest.raises(live.Blocked, match="already installed"):
        live.install_local(service, "phone", PACKAGE, apk, digest, True)
    service.adb.install.assert_not_called() if hasattr(service.adb, "install") else None


def test_live_rejects_simulated_adapters():
    service = Mock()
    record = Mock()
    response = Mock()
    with pytest.raises(live.Blocked, match="Simulated adapters"):
        live.live_response(service, Mock(), record, response, Mock())


def test_report_distinguishes_preflight_and_not_run():
    report = live.base_report("preflight", PACKAGE)
    assert report["source"] == "DEVICE_PREFLIGHT" and report["status"] == "BLOCKED"
    assert report["security_outcome"] == "NOT_EVALUATED" and report["tests"] == []
    assert "SIMULATED" not in json.dumps(report)


def capability_fixture(events=None, *, hooks=None):
    from datetime import timedelta
    from android_runtime.models import utc_now
    now = utc_now()
    execution = SimpleNamespace(
        execution_status="COMPLETED", evidence_chain_status="COMPLETE", task_status="SUCCEEDED",
        script_status="SCRIPT_COMPLETED", operation_may_still_be_running=False, failure_reason=None,
    )
    intent = SimpleNamespace(
        dispatch_status="SENT", received_at=now, observation_status="RECEIVED",
        runtime_events=list(events or []), hook_statuses={"WebView.loadUrl": "INSTALLED"} if hooks is None else hooks,
        dispatch_id="DSP_" + "a" * 32, dispatch_started_at=now - timedelta(milliseconds=2),
        dispatch_monotonic_ms=1000, component="com.insecureshop.WebViewActivity",
        webview_excluded_event_count=0,
    )
    return execution, intent, now


def webview_event(now, attribution):
    return SimpleNamespace(
        hook_status="INVOKED", hook_name="WebView.loadUrl", webview_instance_id="wv-1",
        dispatch_id="DSP_" + "a" * 32, event_timestamp=now,
        event_monotonic_ms=1001, attribution=attribution,
        activity_class="com.insecureshop.WebViewActivity" if attribution != "PROCESS_LEVEL_OBSERVATION" else "com.insecureshop.OtherActivity",
        activity_instance_id="activity-1" if attribution == "TARGET_ACTIVITY_OBSERVED" else None,
    )


def evaluate(events=None, *, hooks=None, binding_valid=True):
    execution, intent, _ = capability_fixture(events, hooks=hooks)
    return live.evaluate_live_capabilities(
        execution, intent, binding_valid=binding_valid,
        binding_errors=[] if binding_valid else ["Session binding differs"],
    )


def test_intent_live_passes_without_webview_invocation_but_webview_does_not_pass():
    result = evaluate()
    assert result["intent_delivery_live"]["status"] == "PASS"
    assert result["webview_runtime_observation_live"]["status"] == "FAIL"
    assert result["overall_status"] == "DEVICE_LIVE"


def test_process_level_webview_does_not_pass_target_observation_or_block_intent():
    execution, intent, now = capability_fixture()
    result = evaluate([webview_event(now, "PROCESS_LEVEL_OBSERVATION")])
    webview = result["webview_runtime_observation_live"]
    assert result["intent_delivery_live"]["status"] == "PASS"
    assert result["overall_status"] == "DEVICE_LIVE"
    assert webview["status"] == "FAIL"
    assert webview["observed_event_count"] == 1
    assert webview["process_level_event_count"] == 1
    assert webview["target_activity_event_count"] == 0


def test_target_activity_webview_passes_both_capabilities_independently():
    execution, intent, now = capability_fixture()
    result = evaluate([webview_event(now, "TARGET_ACTIVITY_OBSERVED")])
    assert result["intent_delivery_live"]["status"] == "PASS"
    assert result["webview_runtime_observation_live"]["status"] == "PASS"
    assert result["webview_runtime_observation_live"]["target_activity_event_count"] == 1
    assert result["overall_status"] == "DEVICE_LIVE"


def test_webview_hook_blocked_does_not_erase_intent_delivery_pass():
    result = evaluate(hooks={})
    assert result["intent_delivery_live"]["status"] == "PASS"
    assert result["webview_runtime_observation_live"]["status"] == "BLOCKED"
    assert result["overall_status"] == "DEVICE_LIVE"


def test_invalid_or_incomplete_evidence_cannot_pass_live_capabilities():
    result = evaluate(binding_valid=False)
    assert result["overall_status"] == "BLOCKED"
    assert result["intent_delivery_live"]["status"] == "BLOCKED"
    assert result["webview_runtime_observation_live"]["status"] == "BLOCKED"
    execution, intent, _ = capability_fixture()
    execution.evidence_chain_status = "INSUFFICIENT_EVIDENCE"
    result = live.evaluate_live_capabilities(execution, intent, binding_valid=True, binding_errors=[])
    assert result["overall_status"] != "DEVICE_LIVE"
    assert result["intent_delivery_live"]["status"] != "PASS"
    assert result["webview_runtime_observation_live"]["status"] != "PASS"


def test_v2_report_has_separate_not_run_capabilities():
    report = live.base_report("run", PACKAGE)
    assert report["schema_version"] == 2
    assert report["overall_status"] == "BLOCKED"
    assert report["intent_delivery_live"]["status"] == "NOT_RUN"
    assert report["webview_runtime_observation_live"]["status"] == "NOT_RUN"
    assert report["limitations"] == [] and report["blocked_reasons"] == []


def test_live_result_v2_json_schema_validates_reports():
    from pathlib import Path
    import jsonschema
    schema = json.loads(Path("contracts/insecureshop_live_result.schema.json").read_text())
    jsonschema.validate(live.base_report("run", PACKAGE), schema)
    tracked = json.loads(Path("artifacts/phase3d3_insecureshop_live_result.json").read_text())
    jsonschema.validate(tracked, schema)
    assert tracked["schema_version"] == 2
    assert tracked["overall_status"] != "DEVICE_LIVE"


def test_unknown_frida_is_not_success_but_can_enter_real_attach_diagnostic():
    status = {
        "client_available": True, "server_reachable": True,
        "client_version": "17.31.0", "server_version": None, "compatible": None,
    }
    with pytest.raises(live.Blocked, match="UNKNOWN"):
        live.require_frida(status)
    live.require_frida(status, allow_unknown_for_attach=True)
    assert status["compatible"] is None
    status["compatible"] = False
    with pytest.raises(live.Blocked, match="incompatible"):
        live.require_frida(status, allow_unknown_for_attach=True)

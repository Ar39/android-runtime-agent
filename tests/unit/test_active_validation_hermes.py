from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from hermes.plugin.android_runtime import tools
from hermes.plugin.android_runtime.schemas import TOOL_SCHEMAS


def webview_navigation_args():
    args = {
        "device_serial": "emulator-5554",
        "session_id": "SES_" + "a" * 32,
        "package_name": "com.example.app",
        "process_name": "com.example.app",
        "pid": 1234,
        "process_identity": "pi.v1.testidentity",
        "test_scope": ["DISCOVERY", "NAVIGATION"],
        "test_constraints": {
            "observe_only": True, "allow_network": True, "allow_file_reads": False,
        },
        "custom_scripts": [],
        "metadata": {
            "navigation_analysis_task_id": "TASK_" + "a" * 32,
            "navigation_test_url": "https://harness.example/navigation",
        },
    }
    return args


def _active_prepare_args():
    return {
        "analysis_task_id": "TASK_" + "a" * 32,
        "candidate_id": "CAND_" + "a" * 24,
        "validation_plan_id": "IVP_" + "a" * 24,
        "validation_type": "RUNTIME_PROBE",
        "execution_policy": {
            "max_execution_time": 5,
            "max_script_size": 4096,
            "max_payload_size": 1024,
            "max_actions": 1,
            "max_retries": 0,
            "allowed_capabilities": ["RUNTIME_PROBE"],
            "network_access": False,
            "file_access": False,
            "process_access": True,
            "requires_user_approval": True,
        },
        "requested_actions": [{"action": "RUNTIME_PROBE", "payload": {"case": "basic"}}],
    }


def _authorization_args():
    return {
        "validation_id": "VAL_" + "a" * 32,
        "level": "ACTIVE_VALIDATION",
        "allowed_capabilities": ["RUNTIME_PROBE"],
        "expires_at": "2026-12-10T12:00:00+00:00",
        "approval_token": "A" * 43,
    }


def test_active_validation_hermes_tools_forward_only_governed_fields(monkeypatch):
    client = Mock()
    client.request.return_value = {"validation": {"status": "PENDING_AUTHORIZATION"}}
    monkeypatch.setattr("hermes.plugin.android_runtime.tools._get_client", lambda: client)
    result = json.loads(tools.android_prepare_active_validation(_active_prepare_args()))
    assert result["validation"]["status"] == "PENDING_AUTHORIZATION"
    method, path, body = client.request.call_args.args
    assert (method, path) == ("POST", "/api/v1/active-validations/prepare")
    assert body["validation_type"] == "RUNTIME_PROBE"
    assert "target" not in body and "source" not in body and "script_hash" not in body

    validation_id = "VAL_" + "a" * 32
    approval_args = {"validation_id": validation_id, "expires_at": "2026-12-10T12:00:00+00:00"}
    json.loads(tools.android_request_active_validation_approval(approval_args))
    assert client.request.call_args.args[1] == f"/api/v1/active-validations/{validation_id}/approval-request"
    assert client.request.call_args.args[2] == {"expires_at": "2026-12-10T12:00:00+00:00"}

    json.loads(tools.android_authorize_active_validation(_authorization_args()))
    assert client.request.call_args.args[1] == f"/api/v1/active-validations/{validation_id}/authorize"
    assert client.request.call_args.args[2] == {
        "level": "ACTIVE_VALIDATION",
        "allowed_capabilities": ["RUNTIME_PROBE"],
        "expires_at": "2026-12-10T12:00:00+00:00",
        "approval_token": "A" * 43,
    }
    json.loads(tools.android_submit_active_validation({"validation_id": validation_id}))
    json.loads(tools.android_get_active_validation_status({"validation_id": validation_id}))
    json.loads(tools.android_cancel_active_validation({"validation_id": validation_id}))
    paths = [call.args[1] for call in client.request.call_args_list]
    assert f"/api/v1/active-validations/{validation_id}/submit" in paths
    assert f"/api/v1/active-validations/{validation_id}/cancel" in paths
    assert f"/api/v1/active-validations/{validation_id}" in paths


@pytest.mark.parametrize("mutation", [
    lambda args: args.update({"target": {"package_name": "com.other.app"}}),
    lambda args: args.update({"source": "send({type: 'raw'})"}),
    lambda args: args.pop("validation_type"),
    lambda args: args["execution_policy"].update({"allowed_capabilities": ["UNKNOWN_CAPABILITY"]}),
    lambda args: args["execution_policy"].update({"max_execution_time": 0.1}),
    lambda args: args["requested_actions"][0].update({"action": "INTENT_DISPATCH"}),
])
def test_active_validation_prepare_rejects_unsafe_or_unknown_inputs(mutation, monkeypatch):
    client = Mock()
    monkeypatch.setattr("hermes.plugin.android_runtime.tools._get_client", lambda: client)
    args = _active_prepare_args()
    mutation(args)
    result = json.loads(tools.android_prepare_active_validation(args))
    assert result["error_code"] == "INVALID_TOOL_ARGUMENTS"
    client.request.assert_not_called()


@pytest.mark.parametrize("mutation", [
    lambda args: args.pop("approval_token"),
    lambda args: args.update({"approval_token": "self-generated"}),
    lambda args: args.update({"confirmation": "EXPLICIT_HUMAN_APPROVAL"}),
    lambda args: args.update({"approval_reference": "self-declared-reference"}),
    lambda args: args.update({"expires_at": "2026-12-10T12:00:00"}),
    lambda args: args.update({"expires_at": "20261211T120000+00:00"}),
    lambda args: args.update({"expires_at": "2026-W50-5T12:00:00+00:00"}),
    lambda args: args.update({"allowed_capabilities": ["MEMORY_INSPECTION"]}),
])
def test_active_validation_authorization_requires_explicit_bounded_approval(mutation, monkeypatch):
    client = Mock()
    monkeypatch.setattr("hermes.plugin.android_runtime.tools._get_client", lambda: client)
    args = _authorization_args()
    mutation(args)
    result = json.loads(tools.android_authorize_active_validation(args))
    assert result["error_code"] == "INVALID_TOOL_ARGUMENTS"
    client.request.assert_not_called()


def test_active_validation_approval_request_cannot_mint_or_override_credentials(monkeypatch):
    client = Mock()
    monkeypatch.setattr("hermes.plugin.android_runtime.tools._get_client", lambda: client)
    for field, value in (
        ("approval_token", "A" * 43),
        ("confirmation", "EXPLICIT_HUMAN_APPROVAL"),
        ("approval_reference", "self-declared"),
        ("operator_approved", True),
        ("target", {"package_name": "com.other.app"}),
    ):
        result = json.loads(tools.android_request_active_validation_approval({
            "validation_id": "VAL_" + "a" * 32,
            "expires_at": "2026-12-10T12:00:00+00:00",
            field: value,
        }))
        assert result["error_code"] == "INVALID_TOOL_ARGUMENTS"
    client.request.assert_not_called()


@pytest.mark.parametrize("value", ["20261211T120000+00:00", "2026-W50-5T12:00:00+00:00"])
def test_active_approval_request_rejects_non_extended_datetime(value, monkeypatch):
    client = Mock()
    monkeypatch.setattr("hermes.plugin.android_runtime.tools._get_client", lambda: client)
    result = json.loads(tools.android_request_active_validation_approval({
        "validation_id": "VAL_" + "a" * 32,
        "expires_at": value,
    }))
    assert result["error_code"] == "INVALID_TOOL_ARGUMENTS"
    client.request.assert_not_called()


def test_active_validation_status_rejects_target_override(monkeypatch):
    client = Mock()
    monkeypatch.setattr("hermes.plugin.android_runtime.tools._get_client", lambda: client)
    result = json.loads(tools.android_get_active_validation_status({
        "validation_id": "VAL_" + "a" * 32,
        "package_name": "com.other.app",
    }))
    assert result["error_code"] == "INVALID_TOOL_ARGUMENTS"
    client.request.assert_not_called()


def test_active_validation_tool_schemas_are_strict_and_registered():
    names = {
        "android_prepare_active_validation",
        "android_request_active_validation_approval",
        "android_authorize_active_validation",
        "android_submit_active_validation",
        "android_get_active_validation_status",
        "android_cancel_active_validation",
    }
    assert names <= set(TOOL_SCHEMAS)
    prepare = TOOL_SCHEMAS["android_prepare_active_validation"]["parameters"]
    assert prepare["additionalProperties"] is False
    assert "validation_type" in prepare["required"]
    assert "target" not in prepare["properties"] and "source" not in prepare["properties"]
    authorization = TOOL_SCHEMAS["android_authorize_active_validation"]["parameters"]
    assert authorization["additionalProperties"] is False
    assert "confirmation" not in authorization["properties"]
    assert "approval_reference" not in authorization["properties"]
    assert authorization["properties"]["approval_token"]["minLength"] == 43
    assert "approval_token" in authorization["required"]
    assert "allowed_capabilities" in authorization["required"]


def test_active_validation_skill_documents_explicit_human_workflow():
    project = Path(__file__).resolve().parents[2]
    for relative in (
        "hermes/skills/android-runtime-testing/SKILL.md",
        "hermes/plugin/android_runtime/skills/android-runtime-testing/SKILL.md",
    ):
        text = (project / relative).read_text(encoding="utf-8")
        assert "android_prepare_active_validation" in text
        assert "android_request_active_validation_approval" in text
        assert "android_authorize_active_validation" in text
        assert "controlling-TTY console" in text
        assert "EXPLICIT_HUMAN_APPROVAL" in text
        assert "RUNTIME_PROBE" in text
        assert "non-executable" in text
        assert "business_outcome_verified" in text


def test_webview_validation_tools_are_only_existing_active_api_wrappers(monkeypatch):
    client = Mock()
    client.request.return_value = {"validation": {}}
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    args = _active_prepare_args()
    args["validation_type"] = "INTENT_DELIVERY_PROBE"
    args["execution_policy"]["allowed_capabilities"] = ["INTENT_DELIVERY_PROBE"]
    args["execution_policy"]["max_script_size"] = 32768
    args["requested_actions"] = [{"action": "INTENT_DELIVERY_PROBE", "payload": {}}]
    json.loads(tools.android_prepare_webview_validation(args))
    assert client.request.call_args.args[:2] == ("POST", "/api/v1/active-validations/prepare")
    validation_id = "VAL_" + "a" * 32
    for handler in (tools.android_submit_webview_validation,
                    tools.android_get_webview_validation_status,
                    tools.android_cancel_webview_validation):
        json.loads(handler({"validation_id": validation_id}))
    paths = [call.args[1] for call in client.request.call_args_list]
    assert f"/api/v1/active-validations/{validation_id}/submit" in paths
    assert f"/api/v1/active-validations/{validation_id}/cancel" in paths
    assert f"/api/v1/active-validations/{validation_id}" in paths


def test_hermes_navigation_capability_and_preparation_use_governed_tool_chain(monkeypatch):
    client = Mock()
    client.request.return_value = {"validation": {"status": "PENDING_AUTHORIZATION"}}
    monkeypatch.setattr(tools, "_get_client", lambda: client)

    prepare = webview_navigation_args()
    result = json.loads(tools.android_prepare_webview_navigation_validation(prepare))
    assert result["validation"]["status"] == "PENDING_AUTHORIZATION"
    method, path, body = client.request.call_args.args
    assert (method, path) == ("POST", "/api/v1/webview/navigation/active-validation/prepare")
    assert body["metadata"]["navigation_test_url"] == prepare["metadata"]["navigation_test_url"]

    authorization = _authorization_args()
    authorization["allowed_capabilities"] = ["WEBVIEW_NAVIGATION_VALIDATION"]
    json.loads(tools.android_authorize_active_validation(authorization))
    assert client.request.call_args.args[2]["allowed_capabilities"] == ["WEBVIEW_NAVIGATION_VALIDATION"]

    validation_id = "VAL_" + "a" * 32
    json.loads(tools.android_submit_active_validation({"validation_id": validation_id}))
    assert client.request.call_args.args[:2] == (
        "POST", f"/api/v1/active-validations/{validation_id}/submit"
    )

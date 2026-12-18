from __future__ import annotations

import io
import json
from pathlib import Path
from unittest.mock import Mock
from urllib.error import HTTPError, URLError

import pytest

from hermes.plugin.android_runtime import register
from hermes.plugin.android_runtime import tools
from hermes.plugin.android_runtime.schemas import TOOL_SCHEMAS
from hermes.plugin.android_runtime.tools import RuntimeAPIClient, ToolFailure

SESSION_ID = "SES_" + "a" * 32
ATTACHMENT_SESSION = {
    "session_id": SESSION_ID,
    "device_serial": "emulator-5554",
    "package_name": "com.example.app",
    "process_name": "com.example.app",
    "pid": 1234,
    "status": "FRIDA_READY",
}


def parse(result: str) -> dict:
    value = json.loads(result)
    assert isinstance(value, dict)
    return value


def test_plugin_registers_exact_fixed_purpose_tools_and_skill():
    context = Mock()
    register(context)
    assert context.register_tool.call_count == 30
    names = {call.kwargs["name"] for call in context.register_tool.call_args_list}
    assert names == set(TOOL_SCHEMAS)
    assert not any("shell" in name or "raw_frida" in name for name in names)
    assert "android_execute_frida_script" in names
    assert "android_webview_security_test" in names
    assert context.register_skill.call_count == 2
    skill_names = {call.args[0] for call in context.register_skill.call_args_list}
    assert skill_names == {"android-runtime-testing", "android-webview-security-testing"}
    for call in context.register_skill.call_args_list:
        assert call.args[1].is_file()


def test_plugin_standalone_and_bundled_skills_are_identical():
    project = Path(__file__).resolve().parents[2]
    standalone = project / "hermes/skills/android-runtime-testing/SKILL.md"
    bundled = project / "hermes/plugin/android_runtime/skills/android-runtime-testing/SKILL.md"
    assert standalone.read_bytes() == bundled.read_bytes()


@pytest.mark.parametrize(
    ("handler", "args"),
    [
        (tools.android_runtime_status, {"unexpected": 1}),
        (tools.android_list_devices, {"device_serial": "implicit"}),
        (tools.android_get_device_info, {}),
        (tools.android_get_device_info, {"device_serial": "bad serial"}),
        (tools.android_list_running_apps, {"device_serial": "bad;serial"}),
        (tools.android_get_session_status, {"session_id": "SESSION_0001"}),
        (tools.android_runtime_recon, {"session_id": 123}),
        (tools.android_detach_session, {}),
        (tools.android_attach_session, {"device_serial": "serial", "package_name": "invalid", "pid": 1234}),
        (tools.android_attach_session, {"device_serial": "serial", "package_name": "com.example.app", "pid": True}),
    ],
)
def test_plugin_tool_argument_validation(handler, args, monkeypatch):
    client = Mock()
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    result = parse(handler(args))
    assert result["error_code"] == "INVALID_TOOL_ARGUMENTS"
    assert result["retryable"] is False
    assert "context" in result
    client.request.assert_not_called()


def test_plugin_attach_creates_then_attaches_explicit_pid(monkeypatch):
    client = Mock()
    client.request.side_effect = [ATTACHMENT_SESSION, {**ATTACHMENT_SESSION, "status": "ATTACHED"}]
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    result = parse(tools.android_attach_session({
        "device_serial": "emulator-5554", "package_name": "com.example.app", "pid": 1234
    }))
    assert result["created"] is True
    assert result["session"]["status"] == "ATTACHED"
    assert client.request.call_args_list[0].args == (
        "POST", "/api/v1/sessions", {"device_serial": "emulator-5554", "package_name": "com.example.app", "pid": 1234}
    )
    assert client.request.call_args_list[1].args == ("POST", f"/api/v1/sessions/{SESSION_ID}/attach", {})


def test_plugin_attach_existing_session_needs_only_session_id(monkeypatch):
    client = Mock()
    client.request.return_value = {**ATTACHMENT_SESSION, "status": "ATTACHED"}
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    result = parse(tools.android_attach_session({"session_id": SESSION_ID}))
    assert result["created"] is False
    client.request.assert_called_once()


def test_plugin_rejects_mixed_new_and_existing_session_arguments(monkeypatch):
    client = Mock()
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    result = parse(tools.android_attach_session({
        "session_id": SESSION_ID, "device_serial": "serial", "package_name": "com.example.app", "pid": 1
    }))
    assert result["error_code"] == "INVALID_TOOL_ARGUMENTS"
    client.request.assert_not_called()


def test_plugin_attach_error_preserves_created_session_id(monkeypatch):
    client = Mock()
    client.request.side_effect = [
        ATTACHMENT_SESSION,
        ToolFailure("FRIDA_SERVER_UNAVAILABLE", "offline", retryable=True, context={}),
    ]
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    result = parse(tools.android_attach_session({
        "device_serial": "emulator-5554", "package_name": "com.example.app", "pid": 1234
    }))
    assert result["error_code"] == "FRIDA_SERVER_UNAVAILABLE"
    assert result["context"]["session_id"] == SESSION_ID
    assert result["retryable"] is True


def test_plugin_webview_skills_are_identical():
    project = Path(__file__).resolve().parents[2]
    standalone = project / "hermes/skills/android-webview-security-testing/SKILL.md"
    bundled = project / "hermes/plugin/android_runtime/skills/android-webview-security-testing/SKILL.md"
    assert standalone.read_bytes() == bundled.read_bytes()


def webview_args():
    return {
        "device_serial": "emulator-5554",
        "session_id": SESSION_ID,
        "package_name": "com.example.app",
        "process_name": "com.example.app",
        "pid": 1234,
        "process_identity": "pi.v1.testidentity",
        "test_scope": ["DISCOVERY"],
        "test_constraints": {"observe_only": True, "allow_network": False},
        "custom_scripts": [],
        "metadata": {},
    }


def test_plugin_webview_task_uses_governed_api_without_client_hash(monkeypatch):
    client = Mock()
    client.request.return_value = {"test_plan": {"test_run_id": "WVR_" + "a" * 32}, "findings": []}
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    args = webview_args()
    args.update({
        "test_scope": ["DISCOVERY", "JAVASCRIPT_BRIDGE"],
        "test_constraints": {"observe_only": True, "allow_network": False, "allow_file_reads": False},
        "custom_scripts": [{
            "script_version": 1,
            "source": "Java.perform(() => { send({type: 'custom_webview'}); });",
            "purpose": "Observe custom WebView behavior",
            "capabilities": ["JAVA_HOOK"],
            "expected_observations": ["custom_webview"],
            "metadata": {},
        }],
    })
    result = parse(tools.android_webview_security_test(args))
    assert result["test_plan"]["test_run_id"] == "WVR_" + "a" * 32
    body = client.request.call_args.args[2]
    assert body["test_scope"] == ["DISCOVERY", "JAVASCRIPT_BRIDGE"]
    assert body["custom_scripts"][0]["source"].startswith("Java.perform")
    assert "script_hash" not in body["custom_scripts"][0]


@pytest.mark.parametrize("mutation", [
    lambda args: args.update({"test_scope": ["STATIC_SCAN"]}),
    lambda args: args.update({"process_identity": ""}),
    lambda args: args["custom_scripts"][0].update({"capabilities": ["ARBITRARY_DEVICE_CONTROL"]}),
])
def test_plugin_webview_input_validation(mutation, monkeypatch):
    client = Mock()
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    args = webview_args()
    args.update({
        "custom_scripts": [{
            "script_version": 1,
            "source": "send({ok: true})",
            "purpose": "test",
            "capabilities": ["JAVA_HOOK"],
        }],
    })
    mutation(args)
    result = parse(tools.android_webview_security_test(args))
    assert result["error_code"] == "INVALID_TOOL_ARGUMENTS"
    client.request.assert_not_called()


def task_args():
    return {
        "task_type": "DEVICE_INFO",
        "session_id": SESSION_ID,
        "target": {
            "device_serial": "emulator-5554",
            "package_name": "com.example.app",
            "process_name": "com.example.app",
            "pid": 1234,
            "process_identity": "pi.v1.testidentity",
        },
        "parameters": {},
        "timeout": 10,
        "metadata": {},
    }


def test_plugin_submit_runtime_task_builds_governed_request(monkeypatch):
    client = Mock()
    client.request.return_value = {"task_id": "TASK_" + "a" * 32, "status": "PENDING"}
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    result = parse(tools.android_submit_runtime_task(task_args()))
    assert result["status"] == "PENDING"
    body = client.request.call_args.args[2]
    assert body["task_type"] == "DEVICE_INFO"
    assert body["target"]["process_identity"] == "pi.v1.testidentity"
    assert "script_hash" not in body


def test_plugin_submit_intent_surface_discovery_task(monkeypatch):
    client = Mock()
    client.request.return_value = {"task_id": "TASK_" + "c" * 32, "status": "PENDING"}
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    args = task_args()
    args["task_type"] = "INTENT_SURFACE_DISCOVERY"
    args["parameters"] = {"include_deep_links": True, "max_components": 64, "max_routes": 32}
    result = parse(tools.android_submit_runtime_task(args))
    assert result["status"] == "PENDING"
    body = client.request.call_args.args[2]
    assert body["task_type"] == "INTENT_SURFACE_DISCOVERY"
    assert body["parameters"]["max_components"] == 64
    assert body["parameters"]["max_routes"] == 32
    assert body["target"]["process_identity"] == "pi.v1.testidentity"
    assert "script_hash" not in body


def test_plugin_submit_intent_runtime_observation_task(monkeypatch):
    client = Mock()
    client.request.return_value = {"task_id": "TASK_" + "d" * 32, "status": "PENDING", "script_execution_id": "EXE_" + "e" * 32}
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    args = task_args()
    args["task_type"] = "INTENT_RUNTIME_OBSERVATION"
    args["parameters"] = {"observation_window_seconds": 2, "capture_values": False, "max_extras": 4}
    result = parse(tools.android_submit_runtime_task(args))
    assert result["script_execution_id"] == "EXE_" + "e" * 32
    body = client.request.call_args.args[2]
    assert body["task_type"] == "INTENT_RUNTIME_OBSERVATION"
    assert body["parameters"]["observation_window_seconds"] == 2
    assert body["parameters"]["capture_values"] is False
    assert body["parameters"]["max_extras"] == 4


def test_plugin_submit_intent_candidate_analysis_task(monkeypatch):
    client = Mock()
    client.request.return_value = {"task_id": "TASK_" + "f" * 32, "status": "PENDING"}
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    args = task_args()
    args["task_type"] = "INTENT_CANDIDATE_ANALYSIS"
    args["parameters"] = {
        "surface_task_ids": ["TASK_" + "b" * 32],
        "observation_task_ids": ["TASK_" + "c" * 32],
        "max_candidates": 16,
    }
    result = parse(tools.android_submit_runtime_task(args))
    assert result["status"] == "PENDING"
    body = client.request.call_args.args[2]
    assert body["task_type"] == "INTENT_CANDIDATE_ANALYSIS"
    assert body["parameters"]["max_candidates"] == 16
    assert "script_hash" not in body


def test_plugin_orchestrate_intent_validation_forwards_selectors_only(monkeypatch):
    client = Mock()
    client.request.return_value = {"decision": {"decision": "BLOCKED"}}
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    args = {
        "operation": "PREPARE",
        "analysis_task_id": "TASK_" + "a" * 32,
        "candidate_id": "CAND_" + "b" * 24,
        "validation_plan_id": "IVP_" + "c" * 24,
        "suggestion": {"decision": "BLOCKED", "reasoning": ["Evidence is incomplete"]},
    }
    result = parse(tools.android_orchestrate_intent_validation(args))
    assert result["decision"]["decision"] == "BLOCKED"
    method, path, body = client.request.call_args.args
    assert method == "POST"
    assert path == "/api/v1/intents/validation/orchestration"
    assert body["operation"] == "PREPARE"
    assert body["candidate_id"] == args["candidate_id"]
    assert body["suggestion"]["decision"] == "BLOCKED"
    assert "target" not in body
    assert "parameters" not in body
    assert "required_evidence_refs" not in body


def test_plugin_orchestrate_intent_validation_rejects_invalid_operation_and_override(monkeypatch):
    client = Mock()
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    base = {"operation": "SUBMIT", "analysis_task_id": "TASK_" + "a" * 32, "candidate_id": "CAND_" + "b" * 24}
    result = parse(tools.android_orchestrate_intent_validation(base))
    assert result["error_code"] == "INVALID_TOOL_ARGUMENTS"
    result = parse(tools.android_orchestrate_intent_validation({**base, "operation": "EXECUTE"}))
    assert result["error_code"] == "INVALID_TOOL_ARGUMENTS"
    result = parse(tools.android_orchestrate_intent_validation({**base, "operation": "PREPARE", "target": {"pid": 1}}))
    assert result["error_code"] == "INVALID_TOOL_ARGUMENTS"
    result = parse(tools.android_orchestrate_intent_validation({**base, "operation": "PREPARE", "suggestion": {"decision": "CONFIRMED", "reasoning": []}}))
    assert result["error_code"] == "INVALID_TOOL_ARGUMENTS"
    client.request.assert_not_called()


def test_orchestration_tool_schema_and_skills_describe_python_governed_flow():
    schema = TOOL_SCHEMAS["android_orchestrate_intent_validation"]["parameters"]
    assert schema["properties"]["operation"]["enum"] == ["PREPARE", "SUBMIT", "EVALUATE"]
    assert "target" not in schema["properties"]
    project = Path(__file__).resolve().parents[2]
    for relative in (
        "hermes/skills/android-runtime-testing/SKILL.md",
        "hermes/plugin/android_runtime/skills/android-runtime-testing/SKILL.md",
    ):
        text = (project / relative).read_text()
        assert "android_orchestrate_intent_validation" in text
        assert "PREPARE" in text and "SUBMIT" in text and "EVALUATE" in text
        assert "deterministic Proposal and Runtime Task IDs" in text
        assert "business success" in text


def test_plugin_rejects_unknown_runtime_task_type(monkeypatch):
    client = Mock()
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    args = task_args()
    args["task_type"] = "UNKNOWN_TASK_TYPE"
    result = parse(tools.android_submit_runtime_task(args))
    assert result["error_code"] == "INVALID_TOOL_ARGUMENTS"
    client.request.assert_not_called()


def test_intent_task_schema_and_skill_describe_discovery_workflow():
    schema = TOOL_SCHEMAS["android_submit_runtime_task"]["parameters"]
    assert "INTENT_SURFACE_DISCOVERY" in schema["properties"]["task_type"]["enum"]
    assert "INTENT_RUNTIME_OBSERVATION" in schema["properties"]["task_type"]["enum"]
    assert "INTENT_CANDIDATE_ANALYSIS" in schema["properties"]["task_type"]["enum"]
    project = Path(__file__).resolve().parents[2]
    for relative in (
        "hermes/skills/android-runtime-testing/SKILL.md",
        "hermes/plugin/android_runtime/skills/android-runtime-testing/SKILL.md",
    ):
        text = (project / relative).read_text()
        assert "INTENT_SURFACE_DISCOVERY" in text
        assert "INTENT_RUNTIME_OBSERVATION" in text
        assert "INTENT_CANDIDATE_ANALYSIS" in text
        assert "non-executable" in text
        assert "android_get_task_observations" in text
        assert "runtime_unverified" in text
        assert "declaration evidence" in text


def test_plugin_dynamic_script_uses_task_api_without_client_hash(monkeypatch):
    client = Mock()
    client.request.return_value = {"task_id": "TASK_" + "a" * 32, "script_execution_id": "EXE_" + "b" * 32}
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    args = task_args()
    del args["task_type"]
    del args["parameters"]
    args.update({
        "source": "Java.perform(() => { send({ok: true}); });",
        "purpose": "Observe authorized Java call",
        "capabilities": ["JAVA_HOOK"],
        "script_version": 1,
    })
    result = parse(tools.android_execute_frida_script(args))
    assert result["script_execution_id"] == "EXE_" + "b" * 32
    assert client.request.call_args.args[:2] == ("POST", "/api/v1/tasks")
    body = client.request.call_args.args[2]
    assert body["task_type"] == "FRIDA_SCRIPT_EXECUTE"
    assert body["parameters"]["source"] == args["source"]
    assert "script_hash" not in body["parameters"]


def test_plugin_dynamic_script_can_be_modified_without_registration(monkeypatch):
    client = Mock()
    client.request.side_effect = [
        {"task_id": "TASK_" + "a" * 32, "script_execution_id": "EXE_" + "b" * 32},
        {"task_id": "TASK_" + "c" * 32, "script_execution_id": "EXE_" + "d" * 32},
    ]
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    base = task_args()
    del base["task_type"]
    del base["parameters"]
    base.update({
        "script_id": "SCR_" + "e" * 32,
        "source": "send({revision: 1});",
        "purpose": "Observe authorized Java call",
        "capabilities": ["JAVA_HOOK"],
        "script_version": 1,
    })
    assert parse(tools.android_execute_frida_script(base))["script_execution_id"] == "EXE_" + "b" * 32
    modified = {**base, "source": "send({revision: 2});", "script_version": 2}
    assert parse(tools.android_execute_frida_script(modified))["script_execution_id"] == "EXE_" + "d" * 32
    bodies = [call.args[2] for call in client.request.call_args_list]
    assert bodies[0]["parameters"]["script_id"] == bodies[1]["parameters"]["script_id"]
    assert [body["parameters"]["source"] for body in bodies] == [base["source"], modified["source"]]
    assert [body["parameters"]["script_version"] for body in bodies] == [1, 2]
    assert all("script_hash" not in body["parameters"] for body in bodies)


@pytest.mark.parametrize("mutation", [
    lambda args: args.update({"capabilities": ["ARBITRARY_DEVICE_CONTROL"]}),
    lambda args: args.update({"source": "   "}),
    lambda args: args["target"].update({"pid": 0}),
    lambda args: args.update({"script_hash": "0" * 64}),
])
def test_plugin_dynamic_script_rejects_invalid_or_untrusted_input(mutation, monkeypatch):
    client = Mock()
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    args = task_args()
    del args["task_type"]
    del args["parameters"]
    args.update({
        "source": "Java.perform(() => { send({ok: true}); });",
        "purpose": "Observe authorized Java call",
        "capabilities": ["JAVA_HOOK"],
        "script_version": 1,
    })
    mutation(args)
    result = parse(tools.android_execute_frida_script(args))
    assert result["error_code"] == "INVALID_TOOL_ARGUMENTS"
    client.request.assert_not_called()


def test_plugin_task_and_execution_identifiers_are_validated(monkeypatch):
    client = Mock()
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    for handler, key in [
        (tools.android_get_runtime_task, "task_id"),
        (tools.android_cancel_runtime_task, "task_id"),
        (tools.android_get_script_execution, "execution_id"),
        (tools.android_stop_script_execution, "execution_id"),
        (tools.android_get_script_evidence, "execution_id"),
    ]:
        result = parse(handler({key: "invalid"}))
        assert result["error_code"] == "INVALID_TOOL_ARGUMENTS"
    client.request.assert_not_called()


@pytest.mark.parametrize("url", [
    "http://0.0.0.0:8765", "http://example.com", "https://127.0.0.1:8765",
    "http://user:pass@127.0.0.1:8765", "http://127.0.0.1:8765/other",
])
def test_plugin_client_rejects_non_loopback_or_unsafe_urls(url):
    with pytest.raises(ToolFailure) as caught:
        RuntimeAPIClient(base_url=url)
    assert caught.value.error_code == "INVALID_PLUGIN_CONFIGURATION"


def test_plugin_client_formats_ipv6_loopback_correctly():
    client = RuntimeAPIClient(base_url="http://[::1]:8765")
    assert client.base_url == "http://[::1]:8765"


class Response:
    def __init__(self, body: bytes, content_type="application/json"):
        self.headers = {"Content-Type": content_type}
        self.body = io.BytesIO(body)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def read(self, size=-1):
        return self.body.read(size)


class Opener:
    def __init__(self, result=None, error=None):
        self.result = result
        self.error = error

    def open(self, request, timeout):
        if self.error:
            raise self.error
        return self.result


def test_plugin_client_does_not_return_html_as_normal_result():
    client = RuntimeAPIClient(opener=Opener(Response(b"<html>proxy error</html>", "text/html")))
    with pytest.raises(ToolFailure) as caught:
        client.request("GET", "/health")
    assert caught.value.error_code == "INVALID_RUNTIME_RESPONSE"
    assert "<html>" not in caught.value.error_message


def test_plugin_client_preserves_structured_http_error_without_traceback():
    payload = json.dumps({
        "error_code": "SESSION_NOT_FOUND", "error_message": "missing", "retryable": False, "context": {}
    }).encode()
    error = HTTPError("http://127.0.0.1:8765", 404, "not found", {"Content-Type": "application/json"}, io.BytesIO(payload))
    client = RuntimeAPIClient(opener=Opener(error=error))
    with pytest.raises(ToolFailure) as caught:
        client.request("GET", "/api/v1/sessions/x")
    assert caught.value.error_code == "SESSION_NOT_FOUND"
    assert "Traceback" not in caught.value.error_message


def test_plugin_client_network_error_is_retryable_and_redacted():
    client = RuntimeAPIClient(opener=Opener(error=URLError("token=secret connection refused")))
    with pytest.raises(ToolFailure) as caught:
        client.request("GET", "/health")
    assert caught.value.error_code == "RUNTIME_UNREACHABLE"
    assert caught.value.retryable is True
    assert "secret" not in caught.value.error_message


def test_plugin_unexpected_exception_is_structured_json(monkeypatch):
    monkeypatch.setattr(tools, "_get_client", lambda: (_ for _ in ()).throw(ValueError("sensitive detail")))
    result = parse(tools.android_runtime_status({}))
    assert result["error_code"] == "PLUGIN_INTERNAL_ERROR"
    assert "sensitive detail" not in result["error_message"]
    assert "Traceback" not in result["error_message"]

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
    assert context.register_tool.call_count == 16
    names = {call.kwargs["name"] for call in context.register_tool.call_args_list}
    assert names == set(TOOL_SCHEMAS)
    assert not any("shell" in name or "raw_frida" in name for name in names)
    assert "android_execute_frida_script" in names
    context.register_skill.assert_called_once()
    assert context.register_skill.call_args.args[0] == "android-runtime-testing"
    assert context.register_skill.call_args.args[1].is_file()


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

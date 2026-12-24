from __future__ import annotations

import io
import json
import re
import stat
import time
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from android_runtime.active.operator import TrustedOperatorConsole
from android_runtime.active.store import ActiveValidationStore

import pytest

from android_runtime.models import FridaScriptRuntimeStatus
from tests.integration.test_runtime_api import (  # noqa: F401 - imported pytest fixtures
    ATTACHMENT_ID,
    client,
    configure_intent_observation_script_mock,
    make_candidate_plan_ready,
    orchestration_selectors,
    runtime,
    submit_observation_for_candidate,
    submit_surface_for_candidate,
    submit_task,
    wait_for_task,
)
from tests.integration.test_runtime_api import configure_webview_script_mock


def navigation_discovery_input(client, runtime):
    service, session, _analysis, _ = analysis_binding(client, runtime)
    configure_webview_script_mock(service.devices.frida)
    test_input = {
        "device_serial": session["device_serial"],
        "session_id": session["session_id"],
        "package_name": session["package_name"],
        "process_name": session["process_name"],
        "pid": session["pid"],
        "process_identity": session["process_identity"],
        "test_scope": ["DISCOVERY", "NAVIGATION"],
        "test_constraints": {
            "observe_only": True, "allow_network": True,
            "allow_file_reads": False, "max_script_timeout": 12,
        },
        "custom_scripts": [],
        "metadata": {},
    }
    discovery_response = client.post("/api/v1/webview/tests", json=test_input)
    assert discovery_response.status_code == 200, discovery_response.text
    discovery_task_id = discovery_response.json()["executed_tests"][0]["task_id"]
    test_input["metadata"] = {
        "navigation_analysis_task_id": discovery_task_id,
        "navigation_test_url": "https://harness.example/navigation",
    }
    return service, test_input


def assert_navigation_preparation_mismatch_has_no_side_effects(
    client, service, test_input, expected_code, expected_message,
):
    store = service.active_validation.store
    records_before = set(store._records)
    files_before = set(store.state_dir.glob("VAL_*.json"))
    with (
        patch("android_runtime.active.engine.WebViewNavigationPlanner.plan") as planning,
        patch("android_runtime.active.engine.ActiveScriptArtifact") as artifact,
    ):
        response = client.post("/api/v1/webview/navigation/active-validation/prepare", json=test_input)
    assert response.status_code == 409, response.text
    assert response.json()["error_code"] == expected_code
    assert expected_message in response.json()["error_message"]
    assert "Navigation Validation Preparation was rejected" in response.json()["error_message"]
    planning.assert_not_called()
    artifact.assert_not_called()
    assert set(store._records) == records_before
    assert set(store.state_dir.glob("VAL_*.json")) == files_before


def test_navigation_preparation_rejects_cross_session_discovery_task(client, runtime):
    service, test_input = navigation_discovery_input(client, runtime)
    test_input["session_id"] = "SES_" + "b" * 32
    assert_navigation_preparation_mismatch_has_no_side_effects(
        client, service, test_input,
        "ACTIVE_NAVIGATION_ANALYSIS_SESSION_MISMATCH",
        "Discovery Task Session does not match the WebViewTestInput Session",
    )


@pytest.mark.parametrize("field,value", [
    ("device_serial", "emulator-5555"),
    ("package_name", "com.other.app"),
    ("process_name", "com.example.app:other"),
    ("pid", 4321),
    ("process_identity", "pi.v1.otheridentity"),
])
def test_navigation_preparation_rejects_mismatched_discovery_target(client, runtime, field, value):
    service, test_input = navigation_discovery_input(client, runtime)
    test_input[field] = value
    assert_navigation_preparation_mismatch_has_no_side_effects(
        client, service, test_input,
        "ACTIVE_NAVIGATION_ANALYSIS_TARGET_MISMATCH",
        "Discovery Task Target does not match the WebViewTestInput TaskTarget",
    )


def configure_active_probe_mock(frida, *, complete=True, fail_after_probe=False, omit_probe=False):
    executions = {}

    def create(attachment_id, execution_id, source, message_handler):
        match = re.search(r"send\((\{\"type\":\"active_validation_probe\".*?\})\);", source)
        assert match, "the governed probe payload was not found in composed source"
        probe = json.loads(match.group(1))
        executions[execution_id] = {
            "attachment_id": attachment_id,
            "handler": message_handler,
            "probe": probe,
            "loaded": False,
            "destroyed": False,
        }
        return FridaScriptRuntimeStatus(
            execution_id=execution_id, attachment_id=attachment_id, loaded=False, destroyed=False
        )

    def load(execution_id):
        state = executions[execution_id]
        state["loaded"] = True
        if not omit_probe:
            state["handler"]({"type": "send", "payload": state["probe"]})
        if fail_after_probe:
            state["handler"]({"type": "error", "description": "injected active probe failure"})
        elif complete:
            state["handler"]({
                "type": "send",
                "payload": {"type": "runtime_task_complete", "validation_id": state["probe"]["validation_id"]},
            })
        return FridaScriptRuntimeStatus(
            execution_id=execution_id,
            attachment_id=state["attachment_id"],
            loaded=True,
            destroyed=False,
        )

    def unload(execution_id):
        state = executions[execution_id]
        state["loaded"] = False
        state["destroyed"] = True
        return FridaScriptRuntimeStatus(
            execution_id=execution_id,
            attachment_id=state["attachment_id"],
            loaded=False,
            destroyed=True,
        )

    def status(execution_id):
        state = executions[execution_id]
        return FridaScriptRuntimeStatus(
            execution_id=execution_id,
            attachment_id=state["attachment_id"],
            loaded=state["loaded"],
            destroyed=state["destroyed"],
        )

    frida.create_script.side_effect = create
    frida.load_script.side_effect = load
    frida.unload_script.side_effect = unload
    frida.get_script_runtime_status.side_effect = status
    return executions


def analysis_binding(client, runtime, *, complete=True, fail_after_probe=False, omit_probe=False):
    service, _, _, frida = runtime
    configure_intent_observation_script_mock(frida)
    created = client.post("/api/v1/sessions", json={
        "device_serial": "emulator-5554", "package_name": "com.example.app", "pid": 1234,
    })
    session = created.json()
    discovery = submit_surface_for_candidate(client, session)
    make_candidate_plan_ready(service, discovery["task_id"])
    client.post(f"/api/v1/sessions/{session['session_id']}/attach")
    observation, _ = submit_observation_for_candidate(client, session, discovery["task_id"])
    analysis_response = submit_task(client, session, "INTENT_CANDIDATE_ANALYSIS", {
        "surface_task_ids": [discovery["task_id"]],
        "observation_task_ids": [observation["task_id"]],
    })
    analysis = wait_for_task(client, analysis_response.json()["task_id"])
    assert analysis["status"] == "SUCCEEDED"
    executions = configure_active_probe_mock(
        frida,
        complete=complete,
        fail_after_probe=fail_after_probe,
        omit_probe=omit_probe,
    )
    return service, session, analysis, executions


def prepare_validation(client, analysis, *, policy=None, actions=None):
    body = orchestration_selectors(analysis)
    body["validation_type"] = "RUNTIME_PROBE"
    if policy is not None:
        body["execution_policy"] = policy
    if actions is not None:
        body["requested_actions"] = actions
    response = client.post("/api/v1/active-validations/prepare", json=body)
    assert response.status_code == 201, response.text
    return response.json()


class _TTYBuffer(io.StringIO):
    def isatty(self):
        return True


def issue_operator_token(client, validation_id, expiry, *, clock=None):
    """Exercise the real request and Operator console path with a controlled test TTY."""
    service = client.app.state.service
    reader = _TTYBuffer()
    writer = _TTYBuffer()
    console = TrustedOperatorConsole(service.active_validation.store, reader, writer, clock=clock)
    console.attach()
    try:
        response = client.post(
            f"/api/v1/active-validations/{validation_id}/approval-request",
            json={"expires_at": expiry.isoformat()},
        )
        if response.status_code != 200:
            return response, None
        request_id = response.json()["approval_request_id"]
        assert "approval_token" not in response.text
        assert "token_digest" not in response.text
        reader.write(f"APPROVE {request_id}\n")
        reader.seek(0)
        console.approve(request_id)
        match = re.search(r"APPROVAL_TOKEN=([A-Za-z0-9_-]{43})", writer.getvalue())
        assert match is not None
        return response, match.group(1)
    finally:
        console.close()


def authorize_validation(client, validation_id, *, seconds=10, level="ACTIVE_VALIDATION", capabilities=None, expiry=None):
    expiry = expiry or (datetime.now(timezone.utc) + timedelta(seconds=seconds))
    _request, token = issue_operator_token(client, validation_id, expiry)
    if token is None:
        return _request
    return client.post(f"/api/v1/active-validations/{validation_id}/authorize", json={
        "level": level,
        "allowed_capabilities": capabilities or ["RUNTIME_PROBE"],
        "expires_at": expiry.isoformat(),
        "approval_token": token,
    })


def wait_validation(client, validation_id, *, timeout=5):
    terminal = {"COMPLETED", "FAILED", "CANCELLED", "EXPIRED", "REJECTED"}
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = client.get(f"/api/v1/active-validations/{validation_id}")
        assert response.status_code == 200, response.text
        payload = response.json()
        if payload["validation"]["status"] in terminal:
            return payload
        time.sleep(0.02)
    raise AssertionError(f"Active Validation did not finish: {payload}")


def submit_validation(client, validation_id):
    return client.post(f"/api/v1/active-validations/{validation_id}/submit")


def test_active_validation_requires_authorization_and_executes_one_bound_probe(client, runtime):
    service, _, analysis, executions = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation = prepared["validation"]
    assert validation["status"] == "PENDING_AUTHORIZATION"
    assert validation["script_artifact"]["status"] == "REGISTERED"
    validation_id = validation["validation_id"]

    denied = submit_validation(client, validation_id)
    assert denied.status_code == 403
    assert denied.json()["error_code"] == "ACTIVE_AUTHORIZATION_REQUIRED"
    assert not executions

    authorized = authorize_validation(client, validation_id)
    assert authorized.status_code == 200, authorized.text
    assert authorized.json()["validation"]["status"] == "AUTHORIZED"
    submitted = submit_validation(client, validation_id)
    assert submitted.status_code == 202, submitted.text
    completed = wait_validation(client, validation_id)
    assert completed["validation"]["status"] == "COMPLETED"
    assert completed["execution"]["evidence_chain_status"] == "COMPLETE"
    assert completed["execution"]["security_outcome"] == "NOT_EVALUATED"
    assert completed["execution"]["business_outcome_verified"] is False
    execution_id = completed["execution"]["execution_id"]
    assert execution_id and completed["runtime_result"]["script_execution_id"] == execution_id
    assert completed["execution"]["script_hash"] == validation["script_artifact"]["script_hash"]
    assert len(executions) == 1
    assert completed["execution"]["observation_refs"]

    repeated = submit_validation(client, validation_id)
    assert repeated.status_code == 202, repeated.text
    assert repeated.json()["execution"]["execution_id"] == execution_id
    assert len(executions) == 1
    assert service.tasks.get_task(completed["execution"]["task_id"]).script_execution_id == execution_id

    second = prepare_validation(client, analysis)
    second_id = second["validation"]["validation_id"]
    assert authorize_validation(client, second_id).status_code == 200
    assert submit_validation(client, second_id).status_code == 202
    second_completed = wait_validation(client, second_id)
    assert second_completed["validation"]["status"] == "COMPLETED"
    assert second_completed["execution"]["execution_id"] != execution_id
    assert len(executions) == 2

    state_path = service.active_validation.store.state_dir / f"{validation_id}.json"
    assert stat.S_IMODE(state_path.stat().st_mode) == 0o600
    restored = ActiveValidationStore(state_path.parent).get(validation_id)
    assert restored.execution_id == execution_id
    assert restored.status.value == "COMPLETED"
    assert restored.script_artifact.script_hash == validation["script_artifact"]["script_hash"]


def test_active_validation_rejects_expired_and_destructive_authorization(client, runtime):
    _, _, analysis, executions = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    expired = authorize_validation(client, validation_id, seconds=-1)
    assert expired.status_code == 403
    assert expired.json()["error_code"] == "ACTIVE_AUTHORIZATION_EXPIRED"
    assert client.get(f"/api/v1/active-validations/{validation_id}").json()["validation"]["status"] == "PENDING_AUTHORIZATION"
    assert submit_validation(client, validation_id).status_code == 403
    assert not executions

    destructive = authorize_validation(client, validation_id, level="DESTRUCTIVE_ACTION")
    assert destructive.status_code == 403
    assert destructive.json()["error_code"] == "ACTIVE_DESTRUCTIVE_FORBIDDEN"
    assert client.get(f"/api/v1/active-validations/{validation_id}").json()["validation"]["status"] == "PENDING_AUTHORIZATION"


def test_active_validation_destructive_action_is_rejected_before_execution(client, runtime):
    _, _, analysis, executions = analysis_binding(client, runtime)
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    response = authorize_validation(client, validation_id, level="DESTRUCTIVE_ACTION")
    assert response.status_code == 403
    assert response.json()["error_code"] == "ACTIVE_DESTRUCTIVE_FORBIDDEN"
    status = client.get(f"/api/v1/active-validations/{validation_id}").json()
    assert status["validation"]["status"] == "PENDING_AUTHORIZATION"
    assert submit_validation(client, validation_id).status_code == 403
    assert not executions


def configure_navigation_validation_script_mock(
    frida,
    *,
    validation_url: str,
    evidence_mode: str = "complete",
    instance_id: int | str = 42,
):
    executions = {}

    def create(attachment_id, execution_id, source, message_handler):
        assert "webview_navigation_test_result" in source
        executions[execution_id] = {"handler": message_handler, "loaded": False, "destroyed": False}
        return FridaScriptRuntimeStatus(
            execution_id=execution_id, attachment_id=attachment_id, loaded=False, destroyed=False
        )

    def send(state, payload):
        state["handler"]({"type": "send", "payload": payload})

    def load(execution_id):
        state = executions[execution_id]
        state["loaded"] = True
        send(state, {
            "type": "webview_navigation_hook_installation",
            "base_class_hooks_installed": 6,
            "hook_failures": [],
            "enumeration_completed": True,
        })

        if evidence_mode in {"hook_only", "hook_and_complete", "started_only", "instance_missing", "instance_mismatch"}:
            send(state, {
                "type": "webview_navigation_test_result",
                "method": "loadUrl",
                "status": "METHOD_ATTEMPTED",
                "navigation_id": "NAV_1",
                "webview_instance_id": instance_id,
                "url": validation_url,
                "error": None,
            })
        if evidence_mode in {"hook_only", "hook_and_complete"}:
            send(state, {"type": "runtime_task_complete"})
            return FridaScriptRuntimeStatus(
                execution_id=execution_id, attachment_id=ATTACHMENT_ID, loaded=True, destroyed=False
            )

        if evidence_mode in {"complete", "instance_mismatch", "all_failed"}:
            send(state, {
                "type": "webview_navigation_test_result",
                "method": "loadUrl",
                "status": "METHOD_ATTEMPTED",
                "navigation_id": "NAV_1",
                "webview_instance_id": instance_id,
                "url": validation_url,
                "error": None,
            })
            send(state, {
                "type": "webview_url_load",
                "navigation_id": "NAV_1",
                "webview_instance_id": instance_id,
                "url": validation_url,
                "method": "loadUrl",
                "hook_phase": "HOOK_ENTRY",
            })
            send(state, {
                "type": "webview_url_load",
                "navigation_id": "NAV_1",
                "webview_instance_id": instance_id,
                "url": validation_url,
                "method": "loadUrl",
                "hook_phase": "HOOK_RETURN",
                "load_return_status": "RETURNED",
            })
            send(state, {
                "type": "webview_navigation_test_result",
                "method": "loadUrl",
                "status": "METHOD_RETURNED" if evidence_mode != "all_failed" else "METHOD_FAILED",
                "navigation_id": "NAV_1",
                "webview_instance_id": instance_id,
                "url": validation_url,
                "error": None if evidence_mode != "all_failed" else "injected failure",
            })

        if evidence_mode == "complete":
            send(state, {
                "type": "webview_navigation_test_instance_result",
                "webview_instance_id": instance_id,
                "instance_found": True,
                "url": validation_url,
            })
        elif evidence_mode == "instance_missing":
            send(state, {
                "type": "webview_navigation_test_instance_result",
                "webview_instance_id": None,
                "instance_found": False,
                "url": validation_url,
            })
        elif evidence_mode == "instance_mismatch":
            send(state, {
                "type": "webview_navigation_test_instance_result",
                "webview_instance_id": 999,
                "instance_found": True,
                "url": validation_url,
            })
        elif evidence_mode == "all_failed":
            send(state, {
                "type": "webview_navigation_test_instance_result",
                "webview_instance_id": instance_id,
                "instance_found": True,
                "url": validation_url,
            })

        send(state, {"type": "runtime_task_complete"})
        return FridaScriptRuntimeStatus(
            execution_id=execution_id, attachment_id=ATTACHMENT_ID, loaded=True, destroyed=False
        )

    def unload(execution_id):
        state = executions[execution_id]
        state["loaded"] = False
        state["destroyed"] = True
        return FridaScriptRuntimeStatus(
            execution_id=execution_id, attachment_id=ATTACHMENT_ID, loaded=False, destroyed=True
        )

    def status(execution_id):
        state = executions[execution_id]
        return FridaScriptRuntimeStatus(
            execution_id=execution_id,
            attachment_id=ATTACHMENT_ID,
            loaded=state["loaded"],
            destroyed=state["destroyed"],
        )

    frida.create_script.side_effect = create
    frida.load_script.side_effect = load
    frida.unload_script.side_effect = unload
    frida.get_script_runtime_status.side_effect = status
    return executions



def configure_navigation_runner_script_mock(frida, *, validation_url: str):
    discovery_create = frida.create_script.side_effect
    discovery_load = frida.load_script.side_effect
    discovery_unload = frida.unload_script.side_effect
    discovery_status = frida.get_script_runtime_status.side_effect
    validation_executions = configure_navigation_validation_script_mock(
        frida, validation_url=validation_url,
    )
    validation_create = frida.create_script.side_effect
    validation_load = frida.load_script.side_effect
    validation_unload = frida.unload_script.side_effect
    validation_status = frida.get_script_runtime_status.side_effect

    def create(attachment_id, execution_id, source, message_handler):
        if "var navigationTest = " in source:
            return validation_create(attachment_id, execution_id, source, message_handler)
        return discovery_create(attachment_id, execution_id, source, message_handler)

    def load(execution_id):
        if execution_id in validation_executions:
            return validation_load(execution_id)
        return discovery_load(execution_id)

    def unload(execution_id):
        if execution_id in validation_executions:
            return validation_unload(execution_id)
        return discovery_unload(execution_id)

    def status(execution_id):
        if execution_id in validation_executions:
            return validation_status(execution_id)
        return discovery_status(execution_id)

    frida.create_script.side_effect = create
    frida.load_script.side_effect = load
    frida.unload_script.side_effect = unload
    frida.get_script_runtime_status.side_effect = status
    return validation_executions


def test_webview_navigation_validation_requires_operator_authorization(client, runtime):
    service, session, analysis, _ = analysis_binding(client, runtime)
    executions = configure_webview_script_mock(service.devices.frida)
    # Run the real passive WebView Discovery Task through the public API.
    webview_input = {
        "device_serial": session["device_serial"],
        "session_id": session["session_id"],
        "package_name": session["package_name"],
        "process_name": session["process_name"],
        "pid": session["pid"],
        "process_identity": session["process_identity"],
        "test_scope": ["DISCOVERY", "NAVIGATION"],
        "test_constraints": {
            "observe_only": True, "allow_network": True,
            "allow_file_reads": False, "max_script_timeout": 12,
        },
        "custom_scripts": [],
        "metadata": {},
    }
    discovery_response = client.post("/api/v1/webview/tests", json=webview_input)
    assert discovery_response.status_code == 200, discovery_response.text
    discovery = discovery_response.json()
    discovery_task = discovery["executed_tests"][0]
    webview_instance = next(
        item["data"]["payload"] for item in discovery["observations"]
        if item["data"].get("payload", {}).get("type") == "webview_instance"
    )
    webview_instance_id = webview_instance.get("webview_instance_id", webview_instance["instance_id"])

    navigation_input = {
        **webview_input,
        "metadata": {
            "navigation_analysis_task_id": discovery_task["task_id"],
            "navigation_test_url": "https://harness.example/navigation",
        },
    }
    configure_navigation_validation_script_mock(service.devices.frida, validation_url="https://harness.example/navigation")
    response = client.post("/api/v1/webview/navigation/active-validation/prepare", json=navigation_input)
    assert response.status_code == 201, response.text
    prepared = response.json()
    assert prepared["validation"]["script_artifact"]["metadata"]["webview_instance_id"] == str(webview_instance_id)
    validation_id = prepared["validation"]["validation_id"]

    denied = submit_validation(client, validation_id)
    assert denied.status_code == 403
    assert denied.json()["error_code"] == "ACTIVE_AUTHORIZATION_REQUIRED"

    expiry = datetime.now(timezone.utc) + timedelta(seconds=30)
    _request, token = issue_operator_token(client, validation_id, expiry)
    assert token is not None
    authorized = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json={
        "level": "ACTIVE_VALIDATION",
        "allowed_capabilities": ["WEBVIEW_NAVIGATION_VALIDATION"],
        "expires_at": expiry.isoformat(),
        "approval_token": token,
    })
    assert authorized.status_code == 200, authorized.text
    submitted = submit_validation(client, validation_id)
    assert submitted.status_code == 202, submitted.text
    completed = wait_validation(client, validation_id)
    assert completed["validation"]["status"] in {"COMPLETED", "FAILED"}
    assert completed["validation"]["validation_type"] == "WEBVIEW_NAVIGATION_VALIDATION"
    assert completed["validation"]["script_artifact"]["metadata"]["active_navigation"] is True
    assert completed["validation"]["script_artifact"]["metadata"]["navigation_test_url"] == "https://harness.example/navigation"
    assert completed["validation"]["analysis_task_id"] == discovery_task["task_id"]
    assert completed["execution"]["evidence_chain_status"] == "COMPLETE"
    assert completed["runtime_result"]["observations"]
    assert all(
        item["data"].get("payload", item["data"]).get("type") != "active_validation_probe"
        for item in completed["runtime_result"]["observations"]
    )
    assert any(
        item["data"].get("payload", item["data"]).get("type") in {
            "webview_navigation_test_started", "webview_url_load",
            "webview_navigation_callback", "webview_external_navigation",
            "webview_navigation_hook_installation",
        }
        for item in completed["runtime_result"]["observations"]
    )
    assert "navigationHarnessInput = true" in completed["validation"]["script_artifact"]["source"]
    assert "untrusted_input: false" in completed["validation"]["script_artifact"]["source"]


def test_navigation_validation_authorized_runner_executes_matching_url(client, runtime):
    service, test_input = navigation_discovery_input(client, runtime)
    prepared = client.post("/api/v1/webview/navigation/active-validation/prepare", json=test_input)
    assert prepared.status_code == 201, prepared.text
    validation = prepared.json()["validation"]
    validation_id = validation["validation_id"]
    assert validation["script_artifact"]["metadata"]["navigation_test_url"] == "https://harness.example/navigation"

    expiry = datetime.now(timezone.utc) + timedelta(seconds=30)
    _request, token = issue_operator_token(client, validation_id, expiry)
    assert token is not None
    authorized = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json={
        "level": "ACTIVE_VALIDATION",
        "allowed_capabilities": ["WEBVIEW_NAVIGATION_VALIDATION"],
        "expires_at": expiry.isoformat(),
        "approval_token": token,
    })
    assert authorized.status_code == 200, authorized.text

    executions = configure_navigation_runner_script_mock(
        service.devices.frida, validation_url="https://harness.example/navigation",
    )
    runner_input = {
        **test_input,
        "metadata": {**test_input["metadata"], "active_validation_id": validation_id},
    }
    response = client.post("/api/v1/webview/tests", json=runner_input)
    assert response.status_code == 200, response.text
    report = response.json()
    active_test = next(
        item for item in report["executed_tests"]
        if item["test_name"] == "WEBVIEW_NAVIGATION_ACTIVE_TEST"
    )
    assert active_test["task_status"] == "SUCCEEDED"
    assert len(executions) == 1
    completed = wait_validation(client, validation_id)
    assert completed["validation"]["status"] == "COMPLETED"
    assert completed["execution"]["evidence_chain_status"] == "COMPLETE"
    assert completed["execution"]["execution_id"] == active_test["execution_id"]
    assert any(
        item["data"].get("payload", {}).get("type") == "webview_url_load"
        for item in report["observations"]
    )


@pytest.mark.parametrize("evidence_mode,expected_limitation", [
    ("hook_only", "No Navigation API Invocation Observation was produced"),
    ("hook_and_complete", "No Navigation API Invocation Observation was produced"),
    ("started_only", "No Navigation API Invocation Observation was produced"),
    ("instance_missing", "The selected WebView Instance was not confirmed"),
    ("instance_mismatch", "The selected WebView Instance was not confirmed"),
    ("all_failed", "Navigation API loadUrl failed: injected failure"),
])
def test_navigation_validation_rejects_incomplete_invocation_evidence(
    client, runtime, evidence_mode, expected_limitation
):
    service, session, _analysis, _ = analysis_binding(client, runtime)
    configure_webview_script_mock(service.devices.frida)
    webview_input = {
        "device_serial": session["device_serial"],
        "session_id": session["session_id"],
        "package_name": session["package_name"],
        "process_name": session["process_name"],
        "pid": session["pid"],
        "process_identity": session["process_identity"],
        "test_scope": ["DISCOVERY", "NAVIGATION"],
        "test_constraints": {
            "observe_only": True, "allow_network": True,
            "allow_file_reads": False, "max_script_timeout": 12,
        },
        "custom_scripts": [],
        "metadata": {},
    }
    discovery = client.post("/api/v1/webview/tests", json=webview_input).json()
    discovery_task = discovery["executed_tests"][0]
    instance_payload = next(
        item["data"]["payload"] for item in discovery["observations"]
        if item["data"].get("payload", {}).get("type") == "webview_instance"
    )
    selected_instance = instance_payload.get("webview_instance_id", instance_payload.get("instance_id"))
    navigation_input = {
        **webview_input,
        "metadata": {
            "navigation_analysis_task_id": discovery_task["task_id"],
            "navigation_webview_instance_id": selected_instance,
            "navigation_test_url": "https://harness.example/navigation",
        },
    }
    configure_navigation_validation_script_mock(
        service.devices.frida,
        validation_url="https://harness.example/navigation",
        evidence_mode=evidence_mode,
        instance_id=selected_instance,
    )
    prepared = client.post("/api/v1/webview/navigation/active-validation/prepare", json=navigation_input)
    assert prepared.status_code == 201, prepared.text
    validation_id = prepared.json()["validation"]["validation_id"]
    expiry = datetime.now(timezone.utc) + timedelta(seconds=30)
    _request, token = issue_operator_token(client, validation_id, expiry)
    assert token is not None
    authorized = client.post(f"/api/v1/active-validations/{validation_id}/authorize", json={
        "level": "ACTIVE_VALIDATION",
        "allowed_capabilities": ["WEBVIEW_NAVIGATION_VALIDATION"],
        "expires_at": expiry.isoformat(),
        "approval_token": token,
    })
    assert authorized.status_code == 200, authorized.text
    submitted = submit_validation(client, validation_id)
    assert submitted.status_code == 202, submitted.text
    completed = wait_validation(client, validation_id)
    assert completed["validation"]["status"] == "FAILED"
    assert completed["execution"]["evidence_chain_status"] != "COMPLETE"
    assert any(expected_limitation in item for item in completed["execution"]["limitations"])

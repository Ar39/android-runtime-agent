from __future__ import annotations

import io
import json
import re
import stat
import time
from datetime import datetime, timedelta, timezone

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


def test_webview_navigation_validation_requires_operator_authorization(client, runtime):
    service, session, analysis, executions = analysis_binding(client, runtime)
    selectors = orchestration_selectors(analysis)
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
        "metadata": {
            "navigation_analysis_task_id": analysis["task_id"],
            "navigation_candidate_id": selectors["candidate_id"],
            "navigation_validation_plan_id": selectors["validation_plan_id"],
            "navigation_test_url": "https://harness.example/navigation",
        },
    }
    # The persisted Intent analysis has no natural WebView instance in this
    # fixture. Inject a WebView Observation into its persisted Task result to
    # represent the preceding runtime discovery output; authorization remains
    # fully exercised through the real Active Validation engine and TTY.
    task_result = service.tasks.get_task(analysis["task_id"])
    webview_observation = {
        "observation_type": "FRIDA_MESSAGE",
        "source": f"frida://{task_result.script_execution_id}",
        "target": task_result.observations[0].target.model_dump(mode="json"),
        "data": {
            "message_type": "send",
            "payload": {
                "type": "webview_instance",
                "webview_instance_id": 42,
                "java_class": "android.webkit.WebView",
                "current_url": "https://current.example",
            },
        },
        "confidence": "RUNTIME_REPORTED",
        "evidence_ref": f"script://{task_result.script_execution_id}/message/1",
    }
    task_result.observations.append(task_result.observations[0].__class__(**webview_observation))
    service.tasks._apply_outcome(
        analysis["task_id"], "SUCCEEDED",
        type("Outcome", (), {
            "result": task_result.result,
            "observations": task_result.observations,
            "evidence_refs": task_result.evidence_refs,
            "error": None,
            "operation_may_still_be_running": False,
        })(),
    )
    response = client.post("/api/v1/webview/navigation/active-validation/prepare", json=test_input)
    assert response.status_code == 201, response.text
    validation_id = response.json()["validation"]["validation_id"]

    denied = submit_validation(client, validation_id)
    assert denied.status_code == 403
    assert denied.json()["error_code"] == "ACTIVE_AUTHORIZATION_REQUIRED"
    assert not executions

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
    assert "navigationHarnessInput = true" in completed["validation"]["script_artifact"]["source"]
    assert "untrusted_input: false" in completed["validation"]["script_artifact"]["source"]

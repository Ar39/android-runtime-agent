from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from android_runtime.intents.models import IntentObservationTaskParameters
from android_runtime.intents.script_generator import IntentScriptGenerator

PROJECT = Path(__file__).resolve().parents[2]
HARNESS = PROJECT / "tests/unit/intent_observation_harness.cjs"
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js is required for generated Intent JavaScript behavior tests")


def run_scenario(scenario: str) -> dict:
    parameters = IntentObservationTaskParameters(
        observation_window_seconds=0.2,
        include_intent_access=scenario == "existing",
        include_creation=scenario == "creation",
        capture_values=scenario not in {"redaction"},
        max_extras=1 if scenario == "count_limit" else 16,
        max_value_chars=3 if scenario == "limits" else 256,
        max_nesting_depth=0 if scenario == "limits" else 2,
        include_current_state=scenario not in {"services", "broadcast_only"},
        include_activity=scenario != "broadcast_only",
        include_service=scenario != "broadcast_only",
        include_broadcast=True,
    )
    source = IntentScriptGenerator().build(
        parameters,
        task_id="TASK_" + "a" * 32,
        session_id="SES_" + "b" * 32,
        package_name="com.example.app",
    ).source
    completed = subprocess.run(
        [NODE, str(HARNESS), scenario],
        input=source,
        text=True,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout
    return json.loads(completed.stdout)


def calls(result: dict) -> list[dict]:
    return [event for event in result["events"] if event.get("type") == "intent_observation"]


def method_calls(result: dict, method: str) -> int:
    return sum(call["method"] == method for call in result["originalCalls"])


def test_existing_intent_events_have_distinct_stages_and_original_behavior():
    result = run_scenario("existing")
    events = calls(result)
    stages = {event["delivery_stage"] for event in events}
    assert stages == {"CURRENT_STATE", "RECEIVED", "PROCESSING", "SENT", "ACCESSED"}
    new_intent = next(event for event in events if event["event_type"] == "ACTIVITY_NEW_INTENT_RECEIVED")
    assert new_intent["target_component"] == "com.example.app.TestActivity"
    assert new_intent["source_component"] is None
    assert new_intent["caller_identity"]["package_name"] == "com.example.caller"
    assert new_intent["caller_identity"]["verified"] is False
    assert new_intent["extras"]["items"][0]["value"] == "safe"
    assert new_intent["observation_source"] == "frida_java_hook"
    assert new_intent["hook_name"].endswith("onNewIntent")
    current = next(event for event in events if event["delivery_stage"] == "CURRENT_STATE")
    assert current["observation_source"] == "activity_mIntent_field"
    sent = next(event for event in events if event["event_type"] == "ACTIVITY_INTENT_SENT")
    assert sent["source_component"] == "com.example.app.TestActivity"
    assert method_calls(result, "getIntent") == 1
    assert method_calls(result, "onNewIntent") == 1
    assert method_calls(result, "onCreate") == 1
    assert method_calls(result, "startActivity") == 1
    assert method_calls(result, "startActivityForResult") == 1


def test_redaction_marks_filtered_extras_and_uri_without_losing_event():
    result = run_scenario("redaction")
    event = calls(result)[-1]
    assert event["data_uri"]["redacted"] is True
    assert "token" not in event["data_uri"]["uri"]
    assert "user" not in event["data_uri"]["uri"]
    assert event["extras"]["filtered"] is True
    assert event["extras"]["status"] == "PARTIAL"
    assert all(item["value_available"] is False for item in event["extras"]["items"])
    assert all(item["filtered"] is True for item in event["extras"]["items"])


def test_extras_limits_preserve_types_without_custom_business_logic():
    result = run_scenario("limits")
    event = calls(result)[-1]
    extras = event["extras"]
    assert extras["status"] == "PARTIAL"
    assert extras["truncated"] is True
    assert extras["filtered"] is True
    first, nested, custom, array = (extras["items"][index] for index in (0, 2, 3, 1))
    assert first["value"] == "abc"
    assert first["truncated"] is True
    assert nested["truncated"] is True
    assert nested["value"]["items"][0]["reason"] == "nesting_depth_limit"
    assert custom["value_available"] is False
    assert custom["filtered"] is True
    assert custom["reason"] == "unsupported_object_not_expanded"
    assert array["value_type"] == "[I"
    assert not [event for event in result["events"] if event["type"] == "harness_exception"]


def test_service_and_broadcast_events_are_not_claimed_processed():
    result = run_scenario("services")
    event_types = {event["event_type"] for event in calls(result)}
    assert event_types == {
        "CONTEXT_INTENT_SENT",
        "SERVICE_START_REQUESTED",
        "SERVICE_BIND_REQUESTED",
        "BROADCAST_SENT",
        "SERVICE_INTENT_RECEIVED",
        "SERVICE_BIND_RECEIVED",
        "BROADCAST_RECEIVED",
    }
    for event in calls(result):
        if event["event_type"] in {"SERVICE_START_REQUESTED", "SERVICE_BIND_REQUESTED", "BROADCAST_SENT", "CONTEXT_INTENT_SENT"}:
            assert event["delivery_stage"] == "SENT"


def test_broadcast_scope_does_not_enable_activity_or_service_hooks():
    result = run_scenario("broadcast_only")
    assert {event["event_type"] for event in calls(result)} == {
        "BROADCAST_SENT",
        "BROADCAST_RECEIVED",
    }
    assert method_calls(result, "startService") == 1
    assert method_calls(result, "sendBroadcast") == 1


def test_creation_is_distinct_from_send():
    result = run_scenario("creation")
    created = [event for event in calls(result) if event["event_type"] == "INTENT_CREATED"]
    assert len(created) == 1
    assert created[0]["delivery_stage"] == "CREATED"
    assert created[0]["runtime_behavior"] == "CONSTRUCTED"
    assert created[0]["source_component"] is None
    assert method_calls(result, "Intent.$init") == 1


def test_hook_failure_is_explicit_and_does_not_create_fake_observation():
    result = run_scenario("failure")
    ready = next(event for event in result["events"] if event["type"] == "intent_monitor_ready")
    assert ready["ready"] is False
    assert ready["errors"]
    assert not [event for event in calls(result) if event["event_type"] == "ACTIVITY_NEW_INTENT_RECEIVED"]


def test_extras_count_limit_is_explicit():
    result = run_scenario("count_limit")
    extras = calls(result)[-1]["extras"]
    assert extras["total_count"] == 2
    assert len(extras["items"]) == 1
    assert extras["truncated"] is True
    assert extras["status"] == "PARTIAL"

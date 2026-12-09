from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from android_runtime.webview.models import WebViewTestScope
from android_runtime.webview.script_generator import WebViewScriptGenerator

PROJECT = Path(__file__).resolve().parents[2]
HARNESS = PROJECT / "tests/unit/webview_bridge_harness.cjs"
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js is required for generated JavaScript behavior tests")


def run_scenario(scenario: str) -> dict:
    source = WebViewScriptGenerator().build([
        WebViewTestScope.DISCOVERY,
        WebViewTestScope.JAVASCRIPT_BRIDGE,
    ]).source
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
    return [event for event in result["events"] if event.get("type") == "javascript_bridge_call"]


def test_existing_bridge_is_hooked_with_instance_and_original_behavior():
    result = run_scenario("existing")
    bridge_calls = calls(result)
    assert len(bridge_calls) == 2
    assert bridge_calls[0]["webview_instance_id"] == 101
    assert bridge_calls[0]["interface_name"] == "native"
    assert bridge_calls[0]["interface_class"] == "com.example.ExistingBridge"
    assert bridge_calls[0]["method_name"] == "ping"
    assert bridge_calls[0]["origin_verified"] is False
    assert bridge_calls[0]["origin_trusted"] is None
    assert bridge_calls[0]["current_page_url"]["value"] == "https://example.test/page"
    assert result["invocationResults"] == ["ping:hello,7"]
    assert result["invocationErrors"] == ["Error: original bridge exception"]
    assert result["originalCalls"][0]["args"] == ["hello", 7]
    assert sum(handle.startswith("com.example.ExistingBridge.") for handle in result["hookInstalls"]) == 2


def test_new_bridge_after_script_start_is_hooked():
    result = run_scenario("new")
    bridge_calls = calls(result)
    assert len(bridge_calls) == 1
    assert bridge_calls[0]["webview_instance_id"] == 102
    assert bridge_calls[0]["method_name"] == "ping"
    assert bridge_calls[0]["interface_name"] == "native"
    assert result["invocationResults"] == ["ping:new"]


def test_duplicate_discovery_and_reregistration_do_not_duplicate_hooks_or_calls():
    result = run_scenario("duplicate")
    bridge_calls = calls(result)
    assert len(bridge_calls) == 1
    assert bridge_calls[0]["webview_instance_id"] == 103
    assert result["invocationResults"] == ["ping:once"]
    assert result["hookInstalls"].count("com.example.DuplicateBridge.ping/1") == 1
    ready = [event for event in result["events"] if event.get("type") == "bridge_call_tracking_ready"]
    assert len(ready) == 1


def test_same_interface_name_on_multiple_webviews_preserves_receiver_instance():
    result = run_scenario("multiple")
    bridge_calls = calls(result)
    assert len(bridge_calls) == 2
    assert [item["webview_instance_id"] for item in bridge_calls] == [104, 105]
    assert [item["current_page_url"]["value"] for item in bridge_calls] == [
        "https://one.example.test",
        "https://two.example.test",
    ]
    assert result["invocationResults"] == ["ping:first", "ping:second"]
    assert result["hookInstalls"].count("com.example.SharedBridge.ping/1") == 1


def test_hook_failure_is_blocked_and_does_not_mark_method_ready():
    result = run_scenario("failure")
    assert calls(result) == []
    failures = [
        event for event in result["events"]
        if event.get("type") == "bridge_method_hook_unavailable"
    ]
    assert len(failures) == 1
    assert failures[0]["capability_status"] == "BLOCKED"
    assert failures[0]["method_name"] == "blocked"
    assert failures[0]["webview_instance_id"] == 106
    assert not [event for event in result["events"] if event.get("type") == "bridge_call_tracking_ready"]
    assert result["invocationResults"] == ["original-result"]

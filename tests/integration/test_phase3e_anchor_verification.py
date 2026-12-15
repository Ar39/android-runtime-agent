"""WebView Anchor tamper tests over copies of original DEVICE_LIVE Evidence."""

from copy import deepcopy
import json
from pathlib import Path
import shutil

import pytest

from android_runtime.webview_assessment import verify_posture_execution
from scripts.phase3e_report import _paths

ROOT = Path(__file__).resolve().parents[2]


def make_case(tmp_path, name="explicit"):
    raw, paths = _paths(ROOT / f"artifacts/phase3e_{name}_result.json", ROOT / "artifacts/phase3e-runtime")
    copied = []
    for path in paths:
        relative = path.relative_to(ROOT)
        destination = tmp_path / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, destination)
        copied.append(destination)
    return {"paths": copied, "evidence": copied[2], "task": copied[1]}


def document(case):
    return json.loads(case["evidence"].read_text())


def save(case, data):
    case["evidence"].write_text(json.dumps(data))
    task = json.loads(case["task"].read_text())
    by_ref = {item["evidence_ref"]: item for item in task["result"]["observations"]}
    for message in data["frida_messages"]:
        if message["evidence_ref"] in by_ref:
            by_ref[message["evidence_ref"]]["data"]["payload"] = deepcopy(message["payload"])
    case["task"].write_text(json.dumps(task))


def invocation(data):
    return next(item for item in data["frida_messages"] if item["payload"].get("type") == "webview_invocation")


def settings(data):
    return next(item for item in data["frida_messages"] if item["payload"].get("type") == "webview_settings_observation")


def verified_settings(verified):
    return [item for instance in verified["instances"] for item in instance["properties"]]


def test_original_device_anchors_revalidate_successfully(tmp_path):
    for name in ("explicit", "implicit"):
        case = make_case(tmp_path / name, name)
        verified = verify_posture_execution(*case["paths"])
        assert verified["chain_complete"] and verified_settings(verified)


@pytest.mark.parametrize(("hook", "method"), [("WebView.unknown", "$init"), ("WebView.$init", "loadUrl")])
def test_unknown_or_mismatched_hook_cannot_anchor_settings(tmp_path, hook, method):
    case = make_case(tmp_path)
    data = document(case)
    invocation(data)["payload"].update(hook=hook, method=method)
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"] and not verified_settings(verified)


def test_uninstalled_hook_cannot_anchor_settings(tmp_path):
    case = make_case(tmp_path)
    data = document(case)
    data["frida_messages"][0]["payload"]["installed"].remove("WebView.$init")
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"] and not verified_settings(verified)


@pytest.mark.parametrize("relation", ["before", "equal"])
def test_settings_must_be_strictly_later_than_matching_invocation(tmp_path, relation):
    case = make_case(tmp_path)
    data = document(case)
    anchor_mono = invocation(data)["payload"]["event_monotonic_ms"]
    settings(data)["payload"]["event_monotonic_ms"] = anchor_mono - 1 if relation == "before" else anchor_mono
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"] and not verified_settings(verified)


def test_other_webview_timing_cannot_complete_target_anchor(tmp_path):
    case = make_case(tmp_path)
    data = document(case)
    messages = data["frida_messages"]
    first_index = next(i for i, item in enumerate(messages) if item["payload"].get("type") == "webview_invocation")
    later = deepcopy(messages[first_index + 3]["payload"])
    target = deepcopy(messages[first_index]["payload"])
    settings_mono = settings(data)["payload"]["event_monotonic_ms"]
    later["webview_instance_id"] = later["webview_instance"] = "other-webview"
    later["event_monotonic_ms"] = settings_mono - 1
    messages[first_index]["payload"] = later
    # The target Anchor now appears only after Settings and cannot backfill it.
    messages[first_index + 3]["payload"] = target
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"] and not verified_settings(verified)


@pytest.mark.parametrize("field,value", [
    ("activity_instance_id", "other-activity"), ("dispatch_id", "DSP_" + "f" * 32),
])
def test_cross_activity_or_dispatch_settings_cannot_use_anchor(tmp_path, field, value):
    case = make_case(tmp_path)
    data = document(case)
    settings(data)["payload"][field] = value
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"] and not verified_settings(verified)


def test_missing_invocation_monotonic_cannot_anchor(tmp_path):
    case = make_case(tmp_path)
    data = document(case)
    invocation(data)["payload"].pop("event_monotonic_ms")
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"] and not verified_settings(verified)


@pytest.mark.parametrize("mono", [-1, 0, float("nan"), float("inf"), "100"])
def test_illegal_or_backward_monotonic_anchor_fails_closed(tmp_path, mono):
    case = make_case(tmp_path)
    data = document(case)
    invocation(data)["payload"]["event_monotonic_ms"] = mono
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"] and not verified_settings(verified)


def test_cross_execution_invocation_cannot_anchor_settings(tmp_path):
    case = make_case(tmp_path)
    data = document(case)
    data["execution_id"] = "EXE_" + "f" * 32
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"] and not verified_settings(verified)
    assert not verified["checks"]["execution_identity_valid"]


def test_foreign_script_artifact_invocation_cannot_anchor_settings(tmp_path):
    case = make_case(tmp_path)
    data = document(case)
    data["script_id"] = "SCR_" + "f" * 32
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"] and not verified_settings(verified)
    assert not verified["checks"]["script_identity_valid"]


def test_destroyed_activity_invocation_cannot_anchor_settings(tmp_path):
    case = make_case(tmp_path)
    data = document(case)
    invocation(data)["payload"]["activity_lifecycle_state"] = "DESTROYED"
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"] and not verified_settings(verified)


@pytest.mark.parametrize("mode", ["duplicate", "missing"])
def test_manifest_observation_refs_must_be_unique_and_complete(tmp_path, mode):
    case = make_case(tmp_path)
    data = document(case)
    if mode == "duplicate":
        data["observation_refs"][1] = data["observation_refs"][0]
    else:
        data["observation_refs"].remove(settings(data)["evidence_ref"])
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"]
    assert not verified["checks"]["message_evidence_refs_valid"]


def activity_receipt(data):
    return next(item for item in data["frida_messages"] if item["payload"].get("type") == "activity_received")


def test_destroyed_receipt_cannot_support_normal_invocation(tmp_path):
    case = make_case(tmp_path)
    data = document(case)
    activity_receipt(data)["payload"]["activity_lifecycle_state"] = "DESTROYED"
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"] and not verified_settings(verified)


def test_receipt_missing_lifecycle_is_not_assumed_active(tmp_path):
    case = make_case(tmp_path)
    data = document(case)
    activity_receipt(data)["payload"].pop("activity_lifecycle_state")
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"] and not verified_settings(verified)


@pytest.mark.parametrize("timestamp", ["monotonic", "wall"])
def test_receipt_missing_or_invalid_timestamp_fails_closed(tmp_path, timestamp):
    case = make_case(tmp_path)
    data = document(case)
    receipt = activity_receipt(data)
    if timestamp == "monotonic":
        receipt["payload"].pop("event_monotonic_ms")
    else:
        receipt["timestamp"] = None
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"] and not verified_settings(verified)


@pytest.mark.parametrize("relation", ["before", "equal"])
def test_invocation_must_be_strictly_after_receipt(tmp_path, relation):
    case = make_case(tmp_path)
    data = document(case)
    receipt_mono = activity_receipt(data)["payload"]["event_monotonic_ms"]
    invocation(data)["payload"]["event_monotonic_ms"] = receipt_mono - 1 if relation == "before" else receipt_mono
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"] and not verified_settings(verified)


def test_destroyed_activity_cannot_be_reactivated_by_later_normal_event(tmp_path):
    case = make_case(tmp_path)
    data = document(case)
    events = [item for item in data["frida_messages"] if item["payload"].get("type") == "webview_invocation"]
    events[0]["payload"]["activity_lifecycle_state"] = "DESTROYED"
    events[1]["payload"]["activity_lifecycle_state"] = "RESUMED"
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"] and not verified_settings(verified)


def test_new_activity_instance_cannot_inherit_old_receipt(tmp_path):
    case = make_case(tmp_path)
    data = document(case)
    invocation(data)["payload"]["activity_instance_id"] = "new-activity-without-receipt"
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"] and not verified_settings(verified)


def test_same_activity_id_in_different_dispatch_cannot_use_receipt(tmp_path):
    case = make_case(tmp_path)
    data = document(case)
    invocation(data)["payload"]["dispatch_id"] = "DSP_" + "f" * 32
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"] and not verified_settings(verified)


def test_conflicting_destroyed_and_resumed_states_fail_closed(tmp_path):
    case = make_case(tmp_path)
    data = document(case)
    events = [item for item in data["frida_messages"] if item["payload"].get("type") == "webview_invocation"]
    events[1]["payload"]["activity_lifecycle_state"] = "DESTROYED"
    events[2]["payload"]["activity_lifecycle_state"] = "RESUMED"
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"]


def test_activity_lifecycle_order_cannot_move_backwards(tmp_path):
    case = make_case(tmp_path)
    data = document(case)
    messages = data["frida_messages"]
    receipt = deepcopy(activity_receipt(data)["payload"])
    original_mono = receipt["event_monotonic_ms"]
    receipt["event_monotonic_ms"] = original_mono - 1
    second_invocation = next(item for item in messages if item["payload"].get("type") == "webview_invocation" and item["payload"]["event_monotonic_ms"] > original_mono)
    second_invocation["payload"] = receipt
    save(case, data)
    verified = verify_posture_execution(*case["paths"])
    assert not verified["chain_complete"]

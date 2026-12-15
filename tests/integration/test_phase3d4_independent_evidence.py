"""Tamper tests over copies of recorded Frida Evidence; no device execution."""

from copy import deepcopy
import json
from pathlib import Path
import shutil

import pytest

from scripts.phase3d4_report import verify_execution

ROOT = Path(__file__).resolve().parents[2]


def make_case(tmp_path, name="explicit"):
    raw = json.loads((ROOT / f"artifacts/phase3d4_{name}_result.json").read_text())
    test = raw["tests"][0]
    validation_id, task_id, execution_id = test["validation_id"], test["task_id"], test["execution_id"]
    state = tmp_path / "state"
    tasks = state / "tasks"
    (tasks / "active-validations").mkdir(parents=True)
    files = {
        ROOT / f"artifacts/phase3d4-runtime/tasks/active-validations/{validation_id}.json": tasks / "active-validations" / f"{validation_id}.json",
        ROOT / f"artifacts/phase3d4-runtime/tasks/{task_id}.json": tasks / f"{task_id}.json",
        ROOT / f"artifacts/phase3d4-runtime/tasks/{execution_id}.evidence.json": tasks / f"{execution_id}.evidence.json",
        ROOT / f"artifacts/phase3d4-runtime/tasks/{execution_id}.js": tasks / f"{execution_id}.js",
        ROOT / f"artifacts/phase3d4-runtime/tasks/{execution_id}.execution.js": tasks / f"{execution_id}.execution.js",
    }
    for source, destination in files.items():
        shutil.copyfile(source, destination)
    raw_path = tmp_path / "raw.json"
    raw_path.write_text(json.dumps(raw))
    return {
        "root": tmp_path, "state": state, "raw_path": raw_path, "raw": raw,
        "validation_id": validation_id, "task_id": task_id, "execution_id": execution_id,
        "evidence_path": tasks / f"{execution_id}.evidence.json",
        "task_path": tasks / f"{task_id}.json",
    }


def evidence_document(case):
    return json.loads(case["evidence_path"].read_text())


def save_evidence(case, document):
    case["evidence_path"].write_text(json.dumps(document))


def webviews(document):
    return [item for item in document["frida_messages"] if item["payload"].get("type") == "webview_invocation"]


def sync_task_payloads(case):
    evidence = evidence_document(case)
    task = json.loads(case["task_path"].read_text())
    by_ref = {item["evidence_ref"]: item for item in task["result"]["observations"]}
    for message in evidence["frida_messages"]:
        observation = by_ref.get(message["evidence_ref"])
        if observation:
            observation["data"]["payload"] = deepcopy(message["payload"])
    case["task_path"].write_text(json.dumps(task))


def verify(case):
    # Every negative case retains a raw report claiming WebView PASS.
    assert case["raw"]["tests"][0]["webview_runtime_observation_live"]["status"] == "PASS"
    return verify_execution(case["raw_path"], case["state"], case["root"])


def test_original_explicit_and_implicit_raw_evidence_independently_pass(tmp_path):
    explicit = make_case(tmp_path / "explicit", "explicit")
    implicit = make_case(tmp_path / "implicit", "implicit")
    first = verify(explicit)
    second = verify(implicit)
    assert first["chain_complete"] and first["webview_target_event_count_verified"] == 4
    assert second["chain_complete"] and second["webview_target_event_count_verified"] == 5
    assert second["webview_invocation_count_verified"] == 6
    assert second["webview_legacy_excluded_event_count"] == 1
    assert first["raw_hook_evidence_valid"] and second["raw_hook_evidence_valid"]


def test_raw_pass_without_webview_invocations_fails_closed(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    document["frida_messages"] = [item for item in document["frida_messages"] if item["payload"].get("type") != "webview_invocation"]
    save_evidence(case, document)
    result = verify(case)
    assert not result["chain_complete"] and not result["raw_webview_evidence_valid"]
    assert result["webview_target_event_count_verified"] == 0


def test_webview_activity_instance_mismatch_fails_closed(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    webviews(document)[0]["payload"]["activity_instance_id"] = "different-activity"
    save_evidence(case, document)
    sync_task_payloads(case)
    result = verify(case)
    assert not result["chain_complete"] and not result["webview_target_instance_binding_valid"]
    assert result["webview_target_event_count_verified"] == 3


def test_webview_monotonic_before_activity_received_fails_closed(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    webviews(document)[0]["payload"]["event_monotonic_ms"] = 1
    save_evidence(case, document)
    sync_task_payloads(case)
    result = verify(case)
    assert not result["chain_complete"] and not result["webview_temporal_attribution_valid"]
    assert result["webview_target_event_count_verified"] == 3


def test_webview_and_activity_from_different_dispatch_fails_closed(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    webviews(document)[0]["payload"]["dispatch_id"] = "DSP_" + "f" * 32
    save_evidence(case, document)
    sync_task_payloads(case)
    result = verify(case)
    assert not result["chain_complete"] and not result["raw_webview_evidence_valid"]
    assert result["webview_target_event_count_verified"] == 3


@pytest.mark.parametrize("level,field", [
    ("PROCESS_LEVEL_OBSERVATION", "attribution"),
    ("AMBIGUOUS_ATTRIBUTION", "attribution_hint"),
])
def test_non_target_attribution_never_counts_as_target(tmp_path, level, field):
    case = make_case(tmp_path)
    document = evidence_document(case)
    for message in webviews(document):
        message["payload"][field] = level
    save_evidence(case, document)
    sync_task_payloads(case)
    result = verify(case)
    assert not result["chain_complete"] and not result["raw_webview_evidence_valid"]
    assert result["webview_target_event_count_verified"] == 0


def test_missing_event_monotonic_fails_closed(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    webviews(document)[0]["payload"].pop("event_monotonic_ms")
    save_evidence(case, document)
    sync_task_payloads(case)
    result = verify(case)
    assert not result["chain_complete"] and not result["webview_temporal_attribution_valid"]
    assert result["webview_target_event_count_verified"] == 3


def test_missing_webview_instance_id_fails_closed(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    payload = webviews(document)[0]["payload"]
    payload.pop("webview_instance_id")
    payload.pop("webview_instance")
    save_evidence(case, document)
    sync_task_payloads(case)
    result = verify(case)
    assert not result["chain_complete"] and not result["raw_webview_evidence_valid"]
    assert result["webview_target_event_count_verified"] == 3


def test_missing_required_raw_hook_fails_closed(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    installed = document["frida_messages"][0]["payload"]["installed"]
    installed.remove("WebView.loadUrl")
    save_evidence(case, document)
    sync_task_payloads(case)
    result = verify(case)
    assert not result["chain_complete"] and not result["raw_hook_evidence_valid"]
    assert not result["webview_hook_evidence_valid"]


def test_raw_report_count_cannot_override_verified_frida_count(tmp_path):
    case = make_case(tmp_path)
    case["raw"]["tests"][0]["webview_runtime_observation_live"]["target_activity_event_count"] = 999
    case["raw_path"].write_text(json.dumps(case["raw"]))
    result = verify(case)
    assert result["webview_target_event_count_verified"] == 4
    assert not result["chain_complete"] and not result["checks"]["raw_report_webview_count_consistent"]


def test_late_activity_received_cannot_retroactively_promote_webview(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    activity_index = next(i for i, item in enumerate(document["frida_messages"]) if item["payload"].get("type") == "activity_received")
    first_webview_index = next(i for i, item in enumerate(document["frida_messages"]) if item["payload"].get("type") == "webview_invocation")
    document["frida_messages"][activity_index]["payload"], document["frida_messages"][first_webview_index]["payload"] = (
        document["frida_messages"][first_webview_index]["payload"], document["frida_messages"][activity_index]["payload"])
    save_evidence(case, document)
    sync_task_payloads(case)
    result = verify(case)
    assert not result["chain_complete"] and not result["webview_temporal_attribution_valid"]
    assert result["webview_target_event_count_verified"] == 3

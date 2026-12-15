from copy import deepcopy

import pytest

from scripts.phase3e_report import aggregate_device_live_executions, assessment_device_live_eligible

IDENTITY = {
    "execution_id": "EXE_" + "a" * 32, "task_id": "TASK_" + "b" * 32,
    "validation_id": "VAL_" + "c" * 32, "dispatch_id": "DSP_" + "d" * 32,
    "candidate_id": "CAND_" + "e" * 24, "plan_id": "IVP_" + "f" * 24,
    "device_id": "device", "package_name": "com.insecureshop", "apk_sha256": "1" * 64,
}
RAW = {
    "source": "DEVICE_LIVE", "overall_status": "DEVICE_LIVE",
    "target": {"device_serial": "device", "package_name": "com.insecureshop", "apk_sha256": "1" * 64},
    "tests": [{"evidence_chain_status": "COMPLETE", "dispatch_status": "SENT",
               "execution_id": IDENTITY["execution_id"], "task_id": IDENTITY["task_id"],
               "validation_id": IDENTITY["validation_id"], "dispatch_id": IDENTITY["dispatch_id"],
               "candidate_id": IDENTITY["candidate_id"], "plan_id": IDENTITY["plan_id"],
               "intent_delivery_live": {"status": "PASS", "activity_received": True}}],
}
CHECKS = {name: True for name in (
    "task_result_succeeded", "script_completed", "raw_dispatch_evidence_valid", "raw_activity_received_valid")}
VERIFIED = {"chain_complete": True, "identity": IDENTITY, "checks": CHECKS}


def entry(assessment="WPA_a", execution="EXE_a", eligible=True):
    return {"assessment_id": assessment, "execution_id": execution, "device_live_eligible": eligible}


@pytest.mark.parametrize(("source", "overall"), [
    ("DEVICE_LIVE", "BLOCKED"), ("DEVICE_LIVE", "PARTIAL"), ("SIMULATED", "DEVICE_LIVE"),
    (None, "DEVICE_LIVE"), ("DEVICE_LIVE", None),
])
def test_invalid_source_or_overall_status_never_becomes_device_live(source, overall):
    raw = deepcopy(RAW)
    raw["source"], raw["overall_status"] = source, overall
    assert assessment_device_live_eligible(raw, VERIFIED) is False


def test_single_verification_failure_or_incomplete_result_blocks_device_live():
    assert assessment_device_live_eligible(RAW, {"chain_complete": False}) is False
    assert assessment_device_live_eligible(RAW, {}) is False
    assert assessment_device_live_eligible(RAW, None) is False


def test_incomplete_intent_delivery_cannot_be_promoted_by_webview_observations():
    raw = deepcopy(RAW)
    raw["tests"][0]["intent_delivery_live"]["status"] = "FAIL"
    assert assessment_device_live_eligible(raw, VERIFIED) is False
    raw = deepcopy(RAW)
    raw["tests"][0].pop("intent_delivery_live")
    assert assessment_device_live_eligible(raw, VERIFIED) is False


@pytest.mark.parametrize("field", ["execution_id", "task_id", "validation_id", "dispatch_id", "candidate_id", "plan_id"])
def test_raw_report_and_manifest_identity_mismatch_fails_closed(field):
    raw = deepcopy(RAW)
    raw["tests"][0][field] = "mismatched-identity"
    assert assessment_device_live_eligible(raw, VERIFIED) is False


def test_raw_target_and_independent_manifest_must_match():
    raw = deepcopy(RAW)
    raw["target"]["apk_sha256"] = "f" * 64
    assert assessment_device_live_eligible(raw, VERIFIED) is False


@pytest.mark.parametrize("check", list(CHECKS))
def test_missing_required_raw_event_or_completion_state_fails_closed(check):
    verified = deepcopy(VERIFIED)
    verified["checks"][check] = False
    assert assessment_device_live_eligible(RAW, verified) is False


def test_verification_exception_and_illegal_shapes_fail_closed():
    class Broken(dict):
        def get(self, *args):
            raise RuntimeError("verification failed")
    assert assessment_device_live_eligible(RAW, Broken()) is False
    assert assessment_device_live_eligible({"tests": "invalid"}, VERIFIED) is False


def test_top_level_only_aggregates_unique_verified_execution_decisions():
    assert aggregate_device_live_executions([entry("WPA_a", "EXE_a"), entry("WPA_b", "EXE_b")]) is True
    assert aggregate_device_live_executions([entry("WPA_a", "EXE_a"), entry("WPA_b", "EXE_b", False)]) is False
    assert aggregate_device_live_executions([]) is False
    assert aggregate_device_live_executions([entry("WPA_a", "EXE_a"), entry("WPA_a", "EXE_b")]) is False
    assert aggregate_device_live_executions([entry("WPA_a", "EXE_a"), entry("WPA_b", "EXE_a")]) is False
    assert aggregate_device_live_executions([{"device_live_eligible": True}]) is False

from copy import deepcopy

import pytest

from scripts.phase3e_report import aggregate_device_live_executions, assessment_device_live_eligible

RAW = {
    "source": "DEVICE_LIVE", "overall_status": "DEVICE_LIVE",
    "tests": [{"evidence_chain_status": "COMPLETE", "dispatch_status": "SENT",
               "intent_delivery_live": {"status": "PASS", "activity_received": True}}],
}


@pytest.mark.parametrize(("source", "overall"), [
    ("DEVICE_LIVE", "BLOCKED"), ("DEVICE_LIVE", "PARTIAL"), ("SIMULATED", "DEVICE_LIVE"),
])
def test_invalid_source_or_overall_status_never_becomes_device_live(source, overall):
    raw = deepcopy(RAW)
    raw["source"], raw["overall_status"] = source, overall
    assert assessment_device_live_eligible(raw, {"chain_complete": True}) is False


def test_single_verification_failure_blocks_device_live_even_with_complete_raw_report():
    assert assessment_device_live_eligible(RAW, {"chain_complete": False}) is False


def test_incomplete_intent_delivery_cannot_be_promoted_by_webview_observations():
    raw = deepcopy(RAW)
    raw["tests"][0]["intent_delivery_live"]["status"] = "FAIL"
    assert assessment_device_live_eligible(raw, {"chain_complete": True}) is False
    raw = deepcopy(RAW)
    raw["tests"][0]["intent_delivery_live"]["activity_received"] = False
    assert assessment_device_live_eligible(raw, {"chain_complete": True}) is False


def test_top_level_only_aggregates_verified_single_execution_decisions():
    assert aggregate_device_live_executions([{"device_live_eligible": True}, {"device_live_eligible": True}]) is True
    assert aggregate_device_live_executions([{"device_live_eligible": True}, {"device_live_eligible": False}]) is False
    assert aggregate_device_live_executions([]) is False

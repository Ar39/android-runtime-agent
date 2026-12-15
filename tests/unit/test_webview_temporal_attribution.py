from datetime import timedelta

import pytest

from android_runtime.active.delivery import _webview_attribution
from android_runtime.active.models import ActivityDispatchReceipt
from android_runtime.models import utc_now

DISPATCH_A = "DSP_" + "a" * 32
DISPATCH_B = "DSP_" + "b" * 32
COMPONENT = "com.insecureshop.WebViewActivity"


def receipt(instance="activity-A", dispatch_id=DISPATCH_A, monotonic=1001):
    return ActivityDispatchReceipt(
        dispatch_id=dispatch_id,
        activity_class=COMPONENT,
        activity_instance_id=instance,
        received_wall_time=utc_now(),
        received_monotonic_time=monotonic,
    )


def payload(monotonic=1002, dispatch_id=DISPATCH_A, instance="activity-A"):
    return {
        "dispatch_id": dispatch_id,
        "activity_class": COMPONENT,
        "activity_instance_id": instance,
        "activity_lifecycle_state": "RESUMED",
        "webview_instance": "wv-1",
        "event_monotonic_ms": monotonic,
        "attribution_hint": "UNSPECIFIED",
    }


def test_future_activity_receipt_cannot_retroactively_upgrade_webview():
    future_receipt = receipt()
    receipts_at_event_time = {}
    attribution, reason, used = _webview_attribution(
        payload(), receipts_at_event_time, COMPONENT,
        event_wall_time=future_receipt.received_wall_time - timedelta(milliseconds=1),
    )
    # A later Receipt appears only in the original map, not in the frozen snapshot.
    receipts_at_event_time[(DISPATCH_A, "activity-A")] = future_receipt
    assert attribution == "PROCESS_LEVEL_OBSERVATION"
    assert "before Activity RECEIVED" in reason
    assert used is None


def test_activity_receipt_before_webview_allows_target_observation():
    boundary = receipt()
    attribution, reason, used = _webview_attribution(
        payload(monotonic=1002), {(DISPATCH_A, "activity-A"): boundary}, COMPONENT,
        event_wall_time=boundary.received_wall_time + timedelta(milliseconds=1),
    )
    assert attribution == "TARGET_ACTIVITY_OBSERVED"
    assert "strictly later" in reason
    assert used == boundary


def test_activity_receipt_from_another_dispatch_is_isolated():
    boundary = receipt(dispatch_id=DISPATCH_A)
    attribution, reason, used = _webview_attribution(
        payload(dispatch_id=DISPATCH_B), {(DISPATCH_A, "activity-A"): boundary}, COMPONENT,
        event_wall_time=boundary.received_wall_time + timedelta(milliseconds=1),
    )
    assert attribution == "PROCESS_LEVEL_OBSERVATION"
    assert "different Dispatch" in reason
    assert used is None


def test_missing_monotonic_timestamp_has_explicit_downgrade_reason():
    boundary = receipt()
    attribution, reason, used = _webview_attribution(
        payload(monotonic=None), {(DISPATCH_A, "activity-A"): boundary}, COMPONENT,
        event_wall_time=boundary.received_wall_time + timedelta(milliseconds=1),
    )
    assert attribution == "UNATTRIBUTED"
    assert "monotonic" in reason
    assert used is None


@pytest.mark.parametrize("monotonic", [1001, 1000, None, "1002", -1])
def test_equal_backward_missing_or_invalid_timestamps_never_target(monotonic):
    boundary = receipt(monotonic=1001)
    attribution, reason, _ = _webview_attribution(
        payload(monotonic=monotonic), {(DISPATCH_A, "activity-A"): boundary}, COMPONENT,
        event_wall_time=boundary.received_wall_time + timedelta(milliseconds=1),
    )
    assert attribution != "TARGET_ACTIVITY_OBSERVED"
    assert attribution in {"PROCESS_LEVEL_OBSERVATION", "UNATTRIBUTED"}
    assert reason


def test_activity_receipt_boundary_serialization_roundtrip():
    boundary = receipt(instance="activity-Z", dispatch_id=DISPATCH_B, monotonic=2002)
    restored = ActivityDispatchReceipt.model_validate_json(boundary.model_dump_json())
    assert restored.dispatch_id == DISPATCH_B
    assert restored.activity_instance_id == "activity-Z"
    assert restored.received_wall_time == boundary.received_wall_time
    assert restored.received_monotonic_time == 2002

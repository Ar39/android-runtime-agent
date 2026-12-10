from __future__ import annotations

import json
import uuid
from pathlib import Path

import jsonschema
import pytest
from pydantic import ValidationError

from android_runtime.intents.analysis import analyze_intent_observations
from android_runtime.intents.correlation import correlate_observation
from android_runtime.intents.models import (
    IntentComponentType,
    IntentCorrelationStatus,
    IntentDeliveryStage,
    IntentDiscoveryResult,
    IntentObservationPayload,
    IntentObservationTaskParameters,
    IntentSurfaceCorrelation,
    RouteVerificationStatus,
    component_identifier,
)
from android_runtime.tasks.models import TaskObservation
from tests.fakes.frida import make_session, make_target
from tests.unit.test_intent_models import component, route

PROJECT = Path(__file__).resolve().parents[2]
OBSERVATION_SCHEMA = json.loads((PROJECT / "contracts/intent_observation.schema.json").read_text())
CORRELATION_SCHEMA = json.loads((PROJECT / "contracts/intent_surface_correlation.schema.json").read_text())
TASK_ID = f"TASK_{uuid.uuid4().hex}"
SESSION_ID = f"SES_{uuid.uuid4().hex}"


def surface(*, with_route: bool = True) -> IntentDiscoveryResult:
    route_value = route()
    component_value = component(
        component_name=route_value.component_name,
        component_id=component_identifier(route_value.package_name, route_value.component_name, IntentComponentType.ACTIVITY),
    )
    return IntentDiscoveryResult(
        package_name="com.example.app",
        components=[component_value],
        deep_links=[route_value] if with_route else [],
        discovered_component_count=1,
        discovered_route_count=1 if with_route else 0,
        components_truncated=0,
        routes_truncated=0,
        limitations=[],
        source_dump_sha256="a" * 64,
    )


def surface_with_categories(kind: str, categories: list[str]) -> IntentDiscoveryResult:
    if kind == "route":
        value = surface()
        value.deep_links = [route(categories=categories)]
        return value
    value = surface(with_route=False)
    value.components[0].intent_filters[0].categories = categories
    return value


def payload(**updates):
    values = {
        "type": "intent_observation",
        "event_type": "ACTIVITY_NEW_INTENT_RECEIVED",
        "delivery_stage": "RECEIVED",
        "task_id": TASK_ID,
        "session_id": SESSION_ID,
        "package_name": "com.example.app",
        "source_component": None,
        "target_component": "com.example.app.DeepActivity",
        "intent_target_package": "com.example.app",
        "action": "android.intent.action.VIEW",
        "data_uri": {
            "uri": "https://example.test/open?id=7",
            "scheme": "https",
            "host": "example.test",
            "port": 443,
            "path": "/open",
            "redacted": False,
            "truncated": False,
            "reason": None,
        },
        "categories": ["android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"],
        "mime_type": "text/html",
        "extras": {"status": "COMPLETE", "total_count": 0, "items": [], "truncated": False, "filtered": False, "reason": None},
        "flags": 0,
        "observation_source": "frida_java_hook",
        "hook_name": "Activity.onNewIntent",
        "caller_identity": None,
        "runtime_behavior": "CALLBACK_RETURNED",
        "callback_completed": True,
        "exception": None,
        "timestamp": "2026-01-01T00:00:00Z",
        "confidence": "MEDIUM",
        "limitations": [],
        "evidence_refs": [],
    }
    values.update(updates)
    return values


def test_observation_payload_matches_exported_schema():
    event = IntentObservationPayload.model_validate(payload())
    jsonschema.Draft202012Validator(OBSERVATION_SCHEMA).validate(event.model_dump(mode="json"))
    assert event.delivery_stage == IntentDeliveryStage.RECEIVED
    assert event.extras.status == "COMPLETE"


def test_observation_payload_rejects_unknown_fields_and_bad_scope_parameters():
    with pytest.raises(ValidationError):
        IntentObservationPayload.model_validate(payload(extra_field=True))
    with pytest.raises(ValidationError):
        IntentObservationTaskParameters(
            include_current_state=False,
            include_activity=False,
            include_service=False,
            include_broadcast=False,
            include_creation=False,
            include_intent_access=False,
        )
    with pytest.raises(ValidationError):
        IntentObservationTaskParameters(surface_task_id="not-a-task")


@pytest.mark.parametrize("kind", ["route", "component"])
@pytest.mark.parametrize(
    ("filter_categories", "observed_categories", "expected"),
    [
        (
            ["android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"],
            ["android.intent.category.BROWSABLE"],
            IntentCorrelationStatus.MATCHED,
        ),
        (
            ["android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"],
            ["android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"],
            IntentCorrelationStatus.MATCHED,
        ),
        (
            ["android.intent.category.DEFAULT"],
            ["android.intent.category.BROWSABLE"],
            IntentCorrelationStatus.UNMATCHED,
        ),
        (["android.intent.category.DEFAULT"], None, IntentCorrelationStatus.PARTIAL_MATCH),
        ([], [], IntentCorrelationStatus.MATCHED),
        ([], ["android.intent.category.DEFAULT"], IntentCorrelationStatus.UNMATCHED),
    ],
)
def test_categories_use_android_incoming_subset_semantics(
    kind, filter_categories, observed_categories, expected
):
    result = correlate_observation(
        surface_with_categories(kind, filter_categories),
        IntentObservationPayload.model_validate(payload(categories=observed_categories)),
        observation_id="OBS_" + "a" * 32,
        evidence_refs=["script://EXE_test/categories"],
    )
    assert result.status == expected
    if expected == IntentCorrelationStatus.MATCHED:
        assert result.delivery_verified is True
    else:
        assert result.delivery_verified is False


def test_full_route_match_has_verified_delivery_not_business_verification():
    result = correlate_observation(
        surface(),
        IntentObservationPayload.model_validate(payload()),
        observation_id="OBS_" + "a" * 32,
        evidence_refs=["script://EXE_test/message/1"],
    )
    assert result.status == IntentCorrelationStatus.MATCHED
    assert result.verification_status == RouteVerificationStatus.RUNTIME_VERIFIED
    assert result.delivery_verified is True
    assert result.business_outcome_verified is False
    assert result.component_id == surface().components[0].component_id
    assert result.route_id == surface().deep_links[0].route_id
    assert result.candidate_component_ids == [surface().components[0].component_id]
    assert result.candidate_route_ids == [surface().deep_links[0].route_id]
    assert result.evidence_refs == ["script://EXE_test/message/1"]
    jsonschema.Draft202012Validator(CORRELATION_SCHEMA).validate(result.model_dump(mode="json"))


def test_partial_and_unmatched_routes_do_not_overclaim():
    partial = correlate_observation(
        surface(),
        IntentObservationPayload.model_validate(payload(data_uri=None)),
        observation_id="OBS_" + "b" * 32,
        evidence_refs=["script://EXE_test/message/2"],
    )
    assert partial.status == IntentCorrelationStatus.PARTIAL_MATCH
    assert partial.delivery_verified is False
    assert partial.verification_status == RouteVerificationStatus.RUNTIME_UNVERIFIED
    unmatched = correlate_observation(
        surface(),
        IntentObservationPayload.model_validate(payload(data_uri={
            "uri": "http://example.test/open", "scheme": "http", "host": "example.test", "port": 80, "path": "/open",
            "redacted": False, "truncated": False, "reason": None,
        })),
        observation_id="OBS_" + "c" * 32,
        evidence_refs=["script://EXE_test/message/3"],
    )
    assert unmatched.status == IntentCorrelationStatus.UNMATCHED


def test_missing_target_and_missing_surface_are_insufficient_evidence():
    missing_target = correlate_observation(
        surface(),
        IntentObservationPayload.model_validate(payload(target_component=None)),
        observation_id="OBS_" + "d" * 32,
        evidence_refs=["script://EXE_test/message/4"],
    )
    assert missing_target.status == IntentCorrelationStatus.INSUFFICIENT_EVIDENCE
    missing_surface = correlate_observation(
        None,
        IntentObservationPayload.model_validate(payload()),
        observation_id="OBS_" + "e" * 32,
        evidence_refs=["script://EXE_test/message/5"],
    )
    assert missing_surface.status == IntentCorrelationStatus.INSUFFICIENT_EVIDENCE


@pytest.mark.parametrize("kind", ["route", "component"])
def test_mismatched_destination_package_cannot_use_identical_class_name(kind):
    evidence = ["script://EXE_test/package-mismatch"]
    result = correlate_observation(
        surface_with_categories(kind, ["android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"]),
        IntentObservationPayload.model_validate(payload(intent_target_package="com.other.app")),
        observation_id="OBS_" + "b" * 32,
        evidence_refs=evidence,
    )
    assert result.status == IntentCorrelationStatus.UNMATCHED
    assert result.component_id is None
    assert result.route_id is None
    assert result.candidate_component_ids == []
    assert result.candidate_route_ids == []
    assert result.evidence_refs == evidence
    assert result.delivery_verified is False


@pytest.mark.parametrize("kind", ["route", "component"])
def test_missing_destination_package_is_insufficient_not_a_unique_match(kind):
    evidence = ["script://EXE_test/package-missing"]
    result = correlate_observation(
        surface_with_categories(kind, ["android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"]),
        IntentObservationPayload.model_validate(payload(intent_target_package=None)),
        observation_id="OBS_" + "c" * 32,
        evidence_refs=evidence,
    )
    assert result.status == IntentCorrelationStatus.INSUFFICIENT_EVIDENCE
    assert result.component_id is None
    assert result.route_id is None
    assert result.candidate_component_ids == []
    assert result.candidate_route_ids == []
    assert result.evidence_refs == evidence
    assert result.delivery_verified is False


def test_known_package_with_unmatched_component_preserves_empty_candidates():
    evidence = ["script://EXE_test/component-missing"]
    result = correlate_observation(
        surface(),
        IntentObservationPayload.model_validate(payload(target_component="com.example.app.OtherActivity")),
        observation_id="OBS_" + "d" * 32,
        evidence_refs=evidence,
    )
    assert result.status == IntentCorrelationStatus.UNMATCHED
    assert result.component_id is None
    assert result.route_id is None
    assert result.candidate_component_ids == []
    assert result.candidate_route_ids == []
    assert result.evidence_refs == evidence


def test_multiple_matching_routes_remain_partial_without_arbitrary_selection():
    first = route()
    second = route(auto_verify=False)
    surface_value = surface()
    surface_value.deep_links.append(second)
    result = correlate_observation(
        surface_value,
        IntentObservationPayload.model_validate(payload()),
        observation_id="OBS_" + "f" * 32,
        evidence_refs=["script://EXE_test/message/6"],
    )
    assert result.status == IntentCorrelationStatus.PARTIAL_MATCH
    assert result.route_id is None
    assert len(result.candidate_route_ids) == 2


def test_multiple_partial_routes_do_not_choose_a_route_arbitrarily():
    surface_value = surface()
    surface_value.deep_links.append(route(auto_verify=False))
    result = correlate_observation(
        surface_value,
        IntentObservationPayload.model_validate(payload(data_uri=None)),
        observation_id="OBS_" + "8" * 32,
        evidence_refs=["script://EXE_test/message/8"],
    )
    assert result.status == IntentCorrelationStatus.PARTIAL_MATCH
    assert result.route_id is None
    assert len(result.candidate_route_ids) == 2
    assert result.delivery_verified is False


def test_component_filter_checks_host_path_and_mime_before_matching():
    component_surface = surface(with_route=False)
    matched = correlate_observation(
        component_surface,
        IntentObservationPayload.model_validate(payload(categories=["android.intent.category.DEFAULT"])),
        observation_id="OBS_" + "9" * 32,
        evidence_refs=["script://EXE_test/message/9"],
    )
    assert matched.status == IntentCorrelationStatus.MATCHED
    wrong_host = payload(categories=["android.intent.category.DEFAULT"])
    wrong_host["data_uri"] = dict(wrong_host["data_uri"], host="other.test")
    unmatched = correlate_observation(
        component_surface,
        IntentObservationPayload.model_validate(wrong_host),
        observation_id="OBS_" + "0" * 32,
        evidence_refs=["script://EXE_test/message/10"],
    )
    assert unmatched.status == IntentCorrelationStatus.UNMATCHED


def test_current_state_match_does_not_verify_delivery():
    result = correlate_observation(
        surface(),
        IntentObservationPayload.model_validate(payload(delivery_stage="CURRENT_STATE", event_type="ACTIVITY_CURRENT_INTENT")),
        observation_id="OBS_" + "1" * 32,
        evidence_refs=["script://EXE_test/message/7"],
    )
    assert result.status == IntentCorrelationStatus.MATCHED
    assert result.delivery_verified is False
    assert result.verification_status == RouteVerificationStatus.RUNTIME_UNVERIFIED


def test_analysis_links_observation_task_and_script_evidence():
    session = make_session()
    event = payload()
    observation = TaskObservation(
        observation_id="OBS_" + "2" * 32,
        observation_type="FRIDA_MESSAGE",
        source="frida://EXE_test",
        target=make_target(session),
        data={"payload": event},
        confidence="RUNTIME_REPORTED",
        evidence_ref="script://EXE_test/message/1",
    )
    result = analyze_intent_observations([observation], surface(), task_id=TASK_ID)
    assert result["observation_count"] == 1
    correlation = result["correlations"][0]
    assert correlation["observation_id"] == observation.observation_id
    assert "script://EXE_test/message/1" in correlation["evidence_refs"]
    assert f"task://{TASK_ID}/result" in correlation["evidence_refs"]

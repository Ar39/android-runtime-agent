from __future__ import annotations

import json
import uuid
from pathlib import Path

import jsonschema
import pytest
from pydantic import ValidationError

from android_runtime.intents.candidate_analysis import (
    CandidateAnalysisError,
    ObservationInput,
    SurfaceInput,
    analyze_intent_candidates,
    validate_validation_plan,
)
from android_runtime.intents.candidate_models import (
    CandidateCorrelationStatus,
    IntentAnalysisStatus,
    IntentCandidateAnalysisResult,
    IntentCandidateNarrative,
    IntentRiskLevel,
    IntentSecurityCandidate,
    IntentValidationPlan,
    IntentValidationPlanStatus,
)
from android_runtime.intents.correlation import correlate_observation
from android_runtime.intents.models import (
    IntentDeliveryStage,
    IntentDiscoveryResult,
    IntentFilter,
    IntentObservationPayload,
)
from android_runtime.tasks.models import TaskObservation
from android_runtime.webview.models import FindingConfidence
from tests.fakes.frida import make_session, make_target
from tests.unit.test_intent_models import route
from tests.unit.test_intent_observation_models import payload, surface, surface_with_categories

PROJECT = Path(__file__).resolve().parents[2]
ANALYSIS_TASK = "TASK_" + "a" * 32
SURFACE_TASK = "TASK_" + "b" * 32
OTHER_SURFACE_TASK = "TASK_" + "c" * 32
OBSERVATION_TASK = "TASK_" + "d" * 32
SESSION_ID = "SES_" + "e" * 32
DEFAULT = "android.intent.category.DEFAULT"
BROWSABLE = "android.intent.category.BROWSABLE"


def target():
    return make_target(make_session(session_id=SESSION_ID))


def make_surface(**updates) -> IntentDiscoveryResult:
    value = surface()
    component = value.components[0]
    for key, item in updates.items():
        setattr(component, key, item)
    return value


def surface_with_route_count(count: int) -> IntentDiscoveryResult:
    value = surface()
    value.deep_links = [route(host=f"host{index}.example.test") for index in range(count)]
    value.discovered_route_count = count
    return value


def surface_with_dimensions(dimensions: dict[str, list[str]]) -> IntentDiscoveryResult:
    value = make_surface(exported=True, required_permission="com.example.permission.OPEN")
    value.deep_links = []
    value.discovered_route_count = 0
    base = {
        "schemes": ["https"],
        "hosts": ["example.test"],
        "paths": ["/open"],
        "actions": ["android.intent.action.VIEW"],
        "categories": [DEFAULT, BROWSABLE],
    }
    base.update(dimensions)
    limits = {"schemes": 16, "hosts": 32, "paths": 32, "actions": 32, "categories": 32}
    counts = [max(1, (len(values) + limits[field] - 1) // limits[field]) for field, values in base.items()]
    filters = []
    for index in range(max(counts)):
        filters.append(IntentFilter(**{
            field: values[index * limits[field]:(index + 1) * limits[field]]
            for field, values in base.items()
        }))
    value.components[0].intent_filters = filters
    return value


def dimension_values(field: str, count: int) -> list[str]:
    if field == "schemes":
        return ["https"] + [f"s{index}" for index in range(count - 1)]
    if field == "hosts":
        return ["example.test"] + [f"host{index}.example.test" for index in range(count - 1)]
    if field == "paths":
        return ["/open"] + [f"/path/{index}" for index in range(count - 1)]
    if field == "actions":
        return ["android.intent.action.VIEW"] + [f"com.example.action.{index}" for index in range(count - 1)]
    return [DEFAULT, BROWSABLE] + [f"com.example.category.{index}" for index in range(count - 2)]


def make_observation(**updates) -> TaskObservation:
    updates.setdefault("task_id", OBSERVATION_TASK)
    updates.setdefault("session_id", SESSION_ID)
    value = payload(**updates)
    return TaskObservation(
        observation_type="FRIDA_MESSAGE",
        source="frida://EXE_candidate",
        target=target(),
        data={"payload": value},
        evidence_ref=f"script://EXE_candidate/message/{uuid.uuid4().hex[:8]}",
    )


def observation_source(
    observation_values,
    surface_value=None,
    *,
    surface_task_id=SURFACE_TASK,
    evidence_refs=("script://EXE_candidate/evidence",),
) -> ObservationInput:
    values = tuple(observation_values)
    correlations = ()
    if surface_value is not None:
        try:
            correlations = tuple(
                correlate_observation(
                    surface_value,
                    IntentObservationPayload.model_validate(item.data["payload"]),
                    observation_id=item.observation_id,
                    evidence_refs=[item.evidence_ref or f"task://{OBSERVATION_TASK}/result"],
                )
                for item in values
            )
        except ValidationError:
            # Let the production analyzer apply its own fail-closed handling.
            correlations = ()
    return ObservationInput(
        task_id=OBSERVATION_TASK,
        observations=values,
        correlations=correlations,
        evidence_refs=evidence_refs,
        surface_task_id=surface_task_id if surface_value is not None else None,
        message_count=len(values),
    )


def analyze(
    *,
    surface_value=None,
    observation_values=(),
    surfaces=None,
    narrative=None,
    max_candidates=64,
) -> IntentCandidateAnalysisResult:
    surface_inputs = surfaces
    if surface_inputs is None:
        surface_inputs = [SurfaceInput(SURFACE_TASK, surface_value)] if surface_value is not None else []
    observation_inputs = [observation_source(observation_values, surface_value)] if observation_values else []
    return analyze_intent_candidates(
        analysis_task_id=ANALYSIS_TASK,
        session_id=SESSION_ID,
        target=target(),
        surfaces=surface_inputs,
        observations=observation_inputs,
        narrative=narrative,
        max_candidates=max_candidates,
    )


def test_surface_only_candidate_and_plan_preserve_declaration_provenance():
    result = analyze(surface_value=make_surface())
    candidate = result.candidates[0]
    assert candidate.package_name == "com.example.app"
    assert candidate.intent_surface_id == SURFACE_TASK
    assert candidate.observation_ids == []
    assert candidate.correlation_status == CandidateCorrelationStatus.PARTIAL_MATCH
    assert candidate.analysis_status == IntentAnalysisStatus.NEEDS_REVIEW
    assert result.validation_plans[0].status == IntentValidationPlanStatus.NEEDS_REVIEW
    assert f"task://{SURFACE_TASK}/result" in candidate.evidence_refs
    assert f"task://{ANALYSIS_TASK}/result" in result.evidence_refs


def test_observation_only_candidate_does_not_invent_surface_attribution():
    result = analyze(observation_values=[make_observation()])
    candidate = result.candidates[0]
    assert candidate.intent_surface_id is None
    assert candidate.component_id is None
    assert candidate.correlation_status == CandidateCorrelationStatus.INSUFFICIENT_EVIDENCE
    assert candidate.analysis_status == IntentAnalysisStatus.BLOCKED
    assert result.validation_plans[0].status == IntentValidationPlanStatus.BLOCKED
    assert f"task://{OBSERVATION_TASK}/result" in candidate.evidence_refs


def test_surface_and_observation_create_one_candidate_with_multiple_observations():
    first = make_observation()
    second = make_observation()
    result = analyze(surface_value=make_surface(), observation_values=[first, second])
    assert len(result.candidates) == 1
    candidate = result.candidates[0]
    assert candidate.correlation_status == CandidateCorrelationStatus.MATCHED
    assert candidate.analysis_status == IntentAnalysisStatus.ANALYZED
    assert set(candidate.observation_ids) == {first.observation_id, second.observation_id}
    assert candidate.delivery_verified is True
    assert candidate.business_outcome_verified is False
    assert "Runtime observation is not supplied" not in candidate.missing_evidence
    assert result.source_observation_count == 2
    assert result.analyzed_observation_count == 2
    assert len(result.validation_plans) == 1


def test_package_mismatch_with_same_class_is_not_an_internal_candidate():
    result = analyze(surface_value=make_surface(), observation_values=[make_observation(intent_target_package="com.other.app")])
    observed = next(item for item in result.candidates if item.observation_ids)
    assert observed.correlation_status == CandidateCorrelationStatus.UNMATCHED
    assert observed.component_id is None
    assert observed.intent_surface_id is None
    assert observed.package_name == "com.other.app"
    assert observed.delivery_verified is False


def test_missing_package_does_not_use_class_name_for_unique_attribution():
    result = analyze(surface_value=make_surface(), observation_values=[make_observation(intent_target_package=None)])
    observed = next(item for item in result.candidates if item.observation_ids)
    assert observed.correlation_status == CandidateCorrelationStatus.INSUFFICIENT_EVIDENCE
    assert observed.component_name is None
    assert observed.package_name is None
    assert observed.component_id is None
    assert observed.analysis_status == IntentAnalysisStatus.BLOCKED


def test_component_mismatch_is_unmatched_without_component_id():
    result = analyze(surface_value=make_surface(), observation_values=[make_observation(target_component="com.example.app.OtherActivity")])
    observed = next(item for item in result.candidates if item.observation_ids)
    assert observed.correlation_status == CandidateCorrelationStatus.UNMATCHED
    assert observed.component_name == "com.example.app.OtherActivity"
    assert observed.component_id is None
    assert observed.intent_surface_id is None


def test_multiple_surfaces_are_ambiguous_not_first_surface_wins():
    second = SurfaceInput(OTHER_SURFACE_TASK, make_surface())
    result = analyze(
        surface_value=make_surface(),
        observation_values=[make_observation()],
        surfaces=[SurfaceInput(SURFACE_TASK, make_surface()), second],
    )
    ambiguous = next(item for item in result.candidates if item.correlation_status == CandidateCorrelationStatus.AMBIGUOUS)
    assert ambiguous.intent_surface_id is None
    assert set(ambiguous.surface_task_ids) == {SURFACE_TASK, OTHER_SURFACE_TASK}
    assert ambiguous.delivery_verified is False
    assert ambiguous.analysis_status == IntentAnalysisStatus.BLOCKED
    assert ambiguous.observation_ids


def test_same_class_with_multiple_component_types_is_ambiguous():
    from android_runtime.intents.models import IntentComponentType, component_identifier
    from tests.unit.test_intent_models import component

    value = make_surface()
    original = value.components[0]
    other = component(
        component_name=original.component_name,
        component_id=component_identifier(original.package_name, original.component_name, IntentComponentType.SERVICE),
        component_type=IntentComponentType.SERVICE,
    )
    value.components.append(other)
    result = analyze(surface_value=value, observation_values=[make_observation()])
    assert any(item.correlation_status == CandidateCorrelationStatus.AMBIGUOUS for item in result.candidates)


@pytest.mark.parametrize(
    ("filter_categories", "observed_categories", "expected"),
    [
        ([DEFAULT, BROWSABLE], [BROWSABLE], CandidateCorrelationStatus.MATCHED),
        ([DEFAULT, BROWSABLE], [DEFAULT, BROWSABLE], CandidateCorrelationStatus.MATCHED),
        ([DEFAULT], [BROWSABLE], CandidateCorrelationStatus.UNMATCHED),
        ([DEFAULT], None, CandidateCorrelationStatus.PARTIAL_MATCH),
        ([], [], CandidateCorrelationStatus.MATCHED),
        ([], [DEFAULT], CandidateCorrelationStatus.UNMATCHED),
    ],
)
def test_candidate_uses_existing_category_semantics(filter_categories, observed_categories, expected):
    value = surface_with_categories("route", filter_categories)
    result = analyze(surface_value=value, observation_values=[make_observation(categories=observed_categories)])
    observed = next(item for item in result.candidates if item.observation_ids)
    assert observed.correlation_status == expected


@pytest.mark.parametrize(
    ("updates", "expected"),
    [
        ({"data_uri": {"uri": "http://example.test/open", "scheme": "http", "host": "example.test", "port": 80, "path": "/open", "redacted": False, "truncated": False, "reason": None}}, CandidateCorrelationStatus.UNMATCHED),
        ({"data_uri": {"uri": "https://other.test/open", "scheme": "https", "host": "other.test", "port": 443, "path": "/open", "redacted": False, "truncated": False, "reason": None}}, CandidateCorrelationStatus.UNMATCHED),
        ({"data_uri": {"uri": "https://example.test/other", "scheme": "https", "host": "example.test", "port": 443, "path": "/other", "redacted": False, "truncated": False, "reason": None}}, CandidateCorrelationStatus.UNMATCHED),
    ],
)
def test_candidate_preserves_scheme_host_path_mismatch(updates, expected):
    result = analyze(surface_value=make_surface(), observation_values=[make_observation(**updates)])
    observed = next(item for item in result.candidates if item.observation_ids)
    assert observed.correlation_status == expected


def test_incomplete_observation_is_partial_and_does_not_verify_delivery():
    result = analyze(surface_value=make_surface(), observation_values=[make_observation(data_uri=None, categories=None)])
    candidate = next(item for item in result.candidates if item.observation_ids)
    assert candidate.correlation_status == CandidateCorrelationStatus.PARTIAL_MATCH
    assert candidate.analysis_status == IntentAnalysisStatus.NEEDS_REVIEW
    assert candidate.delivery_verified is False
    assert candidate.categories is None
    observed_plan = next(plan for plan in result.validation_plans if plan.candidate_id == candidate.candidate_id)
    assert observed_plan.status == IntentValidationPlanStatus.NEEDS_REVIEW
    observed_input = next(item for item in observed_plan.test_inputs if item.source == "OBSERVATION")
    assert observed_input.parameter_names_status == "UNAVAILABLE"


def test_full_and_partial_evidence_remain_separate_candidates():
    result = analyze(
        surface_value=make_surface(),
        observation_values=[make_observation(), make_observation(data_uri=None, categories=None)],
    )
    matched = next(item for item in result.candidates if item.correlation_status == CandidateCorrelationStatus.MATCHED)
    partial = next(item for item in result.candidates if item.correlation_status == CandidateCorrelationStatus.PARTIAL_MATCH and item.observation_ids)
    assert len(matched.observation_ids) == 1
    assert matched.delivery_verified is True
    assert len(partial.observation_ids) == 1
    assert partial.component_id is None
    assert partial.intent_surface_id is None
    assert partial.delivery_verified is False
    assert partial.analysis_status == IntentAnalysisStatus.NEEDS_REVIEW


def test_missing_message_evidence_blocks_candidate_and_plan():
    observation = make_observation()
    observation.evidence_ref = None
    result = analyze(surface_value=make_surface(), observation_values=[observation])
    candidate = next(item for item in result.candidates if item.observation_ids)
    assert candidate.analysis_status == IntentAnalysisStatus.BLOCKED
    assert candidate.delivery_verified is False
    assert any("message Evidence" in item for item in candidate.missing_evidence)
    assert result.validation_plans[0].status == IntentValidationPlanStatus.BLOCKED


def test_surface_owner_mismatch_and_duplicate_observations_fail_closed():
    invalid_surface = make_surface()
    invalid_surface.components[0].package_name = "com.other.app"
    with pytest.raises(CandidateAnalysisError):
        analyze(surface_value=invalid_surface)
    observation = make_observation()
    with pytest.raises(CandidateAnalysisError):
        analyze(surface_value=make_surface(), observation_values=[observation, observation])


def test_script_reported_evidence_refs_do_not_replace_server_provenance():
    observation = make_observation()
    observation.data["payload"]["evidence_refs"] = ["script://EXE_fabricated/message/99"]
    result = analyze(surface_value=make_surface(), observation_values=[observation])
    candidate = next(item for item in result.candidates if item.observation_ids)
    assert "script://EXE_fabricated/message/99" not in candidate.evidence_refs
    assert observation.evidence_ref in candidate.evidence_refs
    assert any("ignored" in item for item in result.limitations)


def test_malformed_observation_fails_closed():
    observation = make_observation()
    observation.data["payload"]["action"] = {"not": "a string"}
    with pytest.raises(CandidateAnalysisError):
        analyze(surface_value=make_surface(), observation_values=[observation])


def test_exported_and_permission_risks_are_not_vulnerability_verdicts():
    value = make_surface(exported=True, required_permission=None, permission_protection_level=None)
    result = analyze(surface_value=value, observation_values=[make_observation()])
    candidate = next(item for item in result.candidates if item.observation_ids)
    codes = {reason.code for reason in candidate.risk_reasons}
    assert "EXPORTED_COMPONENT" in codes
    assert "PERMISSION_UNKNOWN" in codes
    assert candidate.risk_level == IntentRiskLevel.MEDIUM
    assert candidate.risk_level != IntentRiskLevel.HIGH
    assert candidate.business_outcome_verified is False

    protected = analyze(surface_value=make_surface(exported=True, required_permission="com.example.permission.OPEN"))
    protected_codes = {reason.code for reason in protected.candidates[0].risk_reasons}
    assert "PERMISSION_DECLARED" in protected_codes
    assert "PERMISSION_UNKNOWN" not in protected_codes


def test_deep_link_and_custom_scheme_are_review_facts_not_high_risk():
    custom = surface_with_categories("route", [DEFAULT, BROWSABLE])
    custom.deep_links[0] = custom.deep_links[0].model_copy(update={"scheme": "custom"})
    result = analyze(surface_value=custom)
    candidate = result.candidates[0]
    codes = {reason.code for reason in candidate.risk_reasons}
    assert "DEEP_LINK_SURFACE" in codes
    assert "BROWSABLE_DEEP_LINK" in codes
    assert "CUSTOM_SCHEME" in codes
    assert candidate.risk_level != IntentRiskLevel.HIGH


def test_unknown_fields_are_not_inferred():
    candidate = analyze(surface_value=make_surface(exported=None, required_permission=None)).candidates[0]
    assert candidate.exported_status is None
    assert candidate.permission_requirement is None
    assert any(reason.code == "EXPORTED_UNKNOWN" for reason in candidate.risk_reasons)
    assert not any("unprotected" in reason.message.lower() for reason in candidate.risk_reasons)


def test_sent_and_current_state_never_verify_delivery():
    sent = analyze(surface_value=make_surface(), observation_values=[make_observation(delivery_stage="SENT", event_type="ACTIVITY_INTENT_SENT")])
    current = analyze(surface_value=make_surface(), observation_values=[make_observation(delivery_stage="CURRENT_STATE", event_type="ACTIVITY_CURRENT_INTENT")])
    for result in (sent, current):
        candidate = next(item for item in result.candidates if item.observation_ids)
        assert candidate.delivery_verified is False
        assert candidate.business_outcome_verified is False
        assert candidate.risk_level != IntentRiskLevel.HIGH


def test_plan_missing_preconditions_is_blocked_or_needs_review():
    result = analyze(observation_values=[make_observation(intent_target_package=None)])
    plan = result.validation_plans[0]
    assert plan.status == IntentValidationPlanStatus.BLOCKED
    assert plan.blocked_reasons
    assert plan.safety_constraints
    assert plan.evidence_to_collect


def test_plan_rejects_active_narrative_and_manual_active_steps():
    with pytest.raises(CandidateAnalysisError):
        analyze(surface_value=make_surface(), narrative={"suggested_steps": ["am start -n com.example.app/.Main"]})
    with pytest.raises(CandidateAnalysisError):
        analyze(surface_value=make_surface(), narrative={"objective": "am start -n com.example.app/.Main"})
    plan = analyze(surface_value=make_surface()).validation_plans[0]
    unsafe = plan.model_copy(update={"validation_steps": ["startActivity()"]})
    with pytest.raises(CandidateAnalysisError):
        validate_validation_plan(unsafe)
    destructive = plan.model_copy(update={"llm_suggestions": ["delete the account"]})
    with pytest.raises(CandidateAnalysisError):
        validate_validation_plan(destructive)


def test_llm_schema_rejects_fact_or_unknown_to_confirmed_promotion():
    with pytest.raises(ValidationError):
        IntentCandidateNarrative.model_validate({"confidence": "CONFIRMED"})
    with pytest.raises(ValidationError):
        IntentCandidateNarrative.model_validate({"analysis_status": "CONFIRMED"})
    with pytest.raises(ValidationError):
        analyze(surface_value=make_surface(), narrative={"risk_level": "HIGH"})


def test_narrative_is_non_authoritative_and_deterministic_ids_are_stable():
    first = analyze(surface_value=make_surface(), narrative={"summary": "Review only", "suggested_steps": ["Review the existing evidence"]})
    second = analyze(surface_value=make_surface(), narrative={"summary": "Review only", "suggested_steps": ["Review the existing evidence"]})
    assert first.candidates[0].candidate_id == second.candidates[0].candidate_id
    assert first.validation_plans[0].plan_id == second.validation_plans[0].plan_id
    assert first.narrative_notes == ["Review only"]
    assert first.validation_plans[0].llm_suggestions == ["Review the existing evidence"]
    assert first.candidates[0].analysis_status == second.candidates[0].analysis_status


def test_candidate_limit_is_explicit_and_plan_references_remain_valid():
    result = analyze(
        surface_value=make_surface(),
        observation_values=[make_observation()],
        surfaces=[SurfaceInput(SURFACE_TASK, make_surface()), SurfaceInput(OTHER_SURFACE_TASK, make_surface())],
        max_candidates=1,
    )
    assert len(result.candidates) == 1
    assert result.candidates_truncated > 0
    assert any("max_candidates" in item for item in result.limitations)
    assert all(plan.candidate_id in {item.candidate_id for item in result.candidates} for plan in result.validation_plans)
    assert result.evidence_refs


def test_stored_correlation_disagreement_is_a_limitation_not_a_fact_override():
    observation = make_observation()
    source = observation_source([observation], make_surface())
    wrong = source.correlations[0].model_copy(update={"route_id": None})
    source = ObservationInput(
        task_id=source.task_id,
        observations=source.observations,
        correlations=(wrong,),
        evidence_refs=source.evidence_refs,
        surface_task_id=SURFACE_TASK,
    )
    result = analyze_intent_candidates(
        analysis_task_id=ANALYSIS_TASK,
        session_id=SESSION_ID,
        target=target(),
        surfaces=[SurfaceInput(SURFACE_TASK, make_surface())],
        observations=[source],
    )
    assert any("differed" in item for item in result.limitations)
    assert result.candidates[0].correlation_status == CandidateCorrelationStatus.MATCHED


def test_exported_candidate_and_plan_match_exported_schemas():
    result = analyze(surface_value=make_surface(), observation_values=[make_observation()])
    candidate_schema = json.loads((PROJECT / "contracts/intent_candidate.schema.json").read_text())
    risk_schema = json.loads((PROJECT / "contracts/intent_risk_assessment.schema.json").read_text())
    plan_schema = json.loads((PROJECT / "contracts/intent_validation_plan.schema.json").read_text())
    result_schema = json.loads((PROJECT / "contracts/intent_candidate_analysis.schema.json").read_text())
    jsonschema.Draft202012Validator(candidate_schema).validate(result.candidates[0].model_dump(mode="json"))
    jsonschema.Draft202012Validator(risk_schema).validate(result.candidates[0].model_dump(mode="json", include={"risk_level", "risk_reasons", "confidence", "evidence_refs", "missing_evidence"}))
    jsonschema.Draft202012Validator(plan_schema).validate(result.validation_plans[0].model_dump(mode="json"))
    jsonschema.Draft202012Validator(result_schema).validate(result.model_dump(mode="json"))


def test_candidate_schema_exports_match_pydantic_models():
    models = {
        "intent_candidate.schema.json": IntentSecurityCandidate,
        "intent_risk_assessment.schema.json": __import__(
            "android_runtime.intents.candidate_models", fromlist=["IntentRiskAssessment"]
        ).IntentRiskAssessment,
        "intent_validation_plan.schema.json": IntentValidationPlan,
        "intent_candidate_analysis.schema.json": IntentCandidateAnalysisResult,
    }
    for filename, model in models.items():
        exported = json.loads((PROJECT / "contracts" / filename).read_text())
        assert {key: value for key, value in exported.items() if key not in {"$schema", "$id"}} == model.model_json_schema()


def test_delivery_verification_cross_field_rule_is_enforced():
    candidate = analyze(surface_value=make_surface(), observation_values=[make_observation()]).candidates[0]
    invalid = candidate.model_dump()
    invalid["correlation_status"] = "partial_match"
    with pytest.raises(ValidationError):
        IntentSecurityCandidate.model_validate(invalid)


def test_models_reject_unknown_fields_and_invalid_cross_references():
    candidate = analyze(surface_value=make_surface()).candidates[0]
    with pytest.raises(ValidationError):
        IntentSecurityCandidate.model_validate({**candidate.model_dump(), "unexpected": True})
    plan = analyze(surface_value=make_surface()).validation_plans[0]
    with pytest.raises(ValidationError):
        IntentValidationPlan.model_validate({**plan.model_dump(), "status": "READY"})


def many_observations(count: int, **updates):
    return [make_observation(**updates) for _ in range(count)]


def surface_with_route_count(count: int):
    value = make_surface()
    value.deep_links = [route(path_prefix=f"/open/{index}") for index in range(count)]
    return value


def matched_candidate_with_observations(count: int):
    observations = many_observations(count)
    result = analyze(surface_value=make_surface(), observation_values=observations)
    candidate = next(item for item in result.candidates if item.observation_ids)
    return result, candidate, observations


@pytest.mark.parametrize("count", [32, 33])
def test_observation_reference_capacity_at_32_and_33(count):
    result, candidate, observations = matched_candidate_with_observations(count)
    assert len(candidate.observation_ids) == count
    assert candidate.observation_ids_truncated == 0
    assert candidate.evidence_refs_truncated == 0
    assert candidate.observation_evidence_refs_truncated == 0
    assert candidate.observed_source.evidence_refs_truncated == count + 2 - 32
    assert candidate.observed_destination.evidence_refs_truncated == count + 2 - 32
    assert all(
        reason.supporting_evidence_refs_truncated == count + 3 - 32
        for reason in candidate.risk_reasons
    )
    assert candidate.observation_task_ids == [OBSERVATION_TASK]
    assert result.evidence_refs_truncated == 0
    assert result.validation_plans[0].evidence_refs_truncated == 0
    assert len(observations) == count
    assert result.analysis_status == IntentAnalysisStatus.ANALYZED


def test_observation_capacity_over_64_preserves_recovery_and_succeeds():
    result, candidate, observations = matched_candidate_with_observations(80)
    assert len(candidate.observation_ids) == 64
    assert candidate.observation_ids_truncated == 16
    assert candidate.evidence_refs_truncated == 80 + 3 - 64
    assert candidate.observation_evidence_refs_truncated == 80 + 2 - 64
    assert candidate.observed_source.evidence_refs_truncated == 80 + 2 - 32
    assert candidate.observed_destination.evidence_refs_truncated == 80 + 2 - 32
    assert all(reason.supporting_evidence_refs_truncated == 80 + 3 - 32 for reason in candidate.risk_reasons)
    assert result.evidence_refs_truncated == 80 + 4 - 64
    assert result.validation_plans[0].evidence_refs_truncated == 80 + 4 - 64
    assert candidate.observation_task_ids == [OBSERVATION_TASK]
    assert f"task://{OBSERVATION_TASK}/result" in candidate.evidence_refs
    assert result.analysis_status == IntentAnalysisStatus.ANALYZED
    assert result.source_observation_count == 80
    assert result.analyzed_observation_count == 80
    original_ids = {item.observation_id for item in observations}
    assert original_ids - set(candidate.observation_ids)
    assert all(item.evidence_ref for item in observations)
    assert any("observation_ids" in item for item in result.limitations)
    assert any("evidence_refs" in item for item in result.limitations)


def test_observation_batch_near_task_observation_limit_is_bounded():
    result, candidate, observations = matched_candidate_with_observations(128)
    assert len(candidate.observation_ids) == 64
    assert candidate.observation_ids_truncated == 64
    assert len(candidate.evidence_refs) == 64
    assert candidate.evidence_refs_truncated == 128 + 3 - 64
    assert candidate.observation_evidence_refs_truncated == 128 + 2 - 64
    assert candidate.observed_source.evidence_refs_truncated == 128 + 2 - 32
    assert candidate.observed_destination.evidence_refs_truncated == 128 + 2 - 32
    assert all(reason.supporting_evidence_refs_truncated == 128 + 3 - 32 for reason in candidate.risk_reasons)
    assert result.evidence_refs_truncated == 128 + 4 - 64
    assert result.validation_plans[0].evidence_refs_truncated == 128 + 4 - 64
    assert result.validation_plans[0].test_inputs_truncated == 128 + 1 - 16
    assert result.analysis_status == IntentAnalysisStatus.ANALYZED
    assert result.source_observation_count == len(observations) == 128
    assert result.analyzed_observation_count == 128


def partial_surface(*, task_id=OTHER_SURFACE_TASK):
    value = make_surface()
    value.deep_links = [route(path_prefix=None, path_pattern="/open/.*")]
    return SurfaceInput(task_id, value)


def test_matched_plus_partial_surface_is_ambiguous_not_unique():
    matched = SurfaceInput(SURFACE_TASK, make_surface())
    result = analyze(
        surface_value=make_surface(),
        observation_values=[make_observation()],
        surfaces=[matched, partial_surface()],
    )
    candidate = next(item for item in result.candidates if item.observation_ids)
    assert candidate.correlation_status == CandidateCorrelationStatus.AMBIGUOUS
    assert candidate.intent_surface_id is None
    assert candidate.delivery_verified is False
    assert set(candidate.surface_task_ids) == {SURFACE_TASK, OTHER_SURFACE_TASK}
    assert any("PatternMatcher" in reason for reason in candidate.mismatch_reasons)


def test_matched_plus_unmatched_surface_allows_unique_match():
    other = make_surface()
    other.deep_links = [route(scheme="http")]
    result = analyze(
        surface_value=make_surface(),
        observation_values=[make_observation()],
        surfaces=[SurfaceInput(SURFACE_TASK, make_surface()), SurfaceInput(OTHER_SURFACE_TASK, other)],
    )
    candidate = next(item for item in result.candidates if item.observation_ids)
    assert candidate.correlation_status == CandidateCorrelationStatus.MATCHED
    assert candidate.intent_surface_id == SURFACE_TASK
    assert candidate.delivery_verified is True


def test_multiple_matched_surfaces_are_ambiguous():
    result = analyze(
        surface_value=make_surface(),
        observation_values=[make_observation()],
        surfaces=[SurfaceInput(SURFACE_TASK, make_surface()), SurfaceInput(OTHER_SURFACE_TASK, make_surface())],
    )
    candidate = next(item for item in result.candidates if item.correlation_status == CandidateCorrelationStatus.AMBIGUOUS)
    assert candidate.intent_surface_id is None
    assert candidate.delivery_verified is False


def test_multiple_partial_surfaces_are_ambiguous():
    result = analyze(
        surface_value=make_surface(),
        observation_values=[make_observation()],
        surfaces=[partial_surface(task_id=SURFACE_TASK), partial_surface()],
    )
    candidate = next(item for item in result.candidates if item.correlation_status == CandidateCorrelationStatus.AMBIGUOUS)
    assert candidate.intent_surface_id is None
    assert candidate.delivery_verified is False


def test_plan_inputs_exactly_16_have_no_truncation():
    result = analyze(surface_value=surface_with_route_count(16))
    plan = result.validation_plans[0]
    assert len(plan.test_inputs) == 16
    assert plan.test_inputs_truncated == 0
    assert plan.test_inputs_unavailable_reasons == []


def test_plan_inputs_17_record_one_omission():
    result = analyze(surface_value=surface_with_route_count(17))
    plan = result.validation_plans[0]
    assert len(plan.test_inputs) == 16
    assert plan.test_inputs_truncated == 1
    assert plan.status != IntentValidationPlanStatus.READY
    assert any("capacity" in reason for reason in plan.blocked_reasons)
    assert any("test_inputs" in item for item in result.limitations)


def test_plan_inputs_more_than_16_routes_preserve_first_routes_deterministically():
    first = analyze(surface_value=surface_with_route_count(20))
    second = analyze(surface_value=surface_with_route_count(20))
    plan = first.validation_plans[0]
    assert len(plan.test_inputs) == 16
    assert plan.test_inputs_truncated == 4
    assert all(item.source == "SURFACE" for item in plan.test_inputs)
    assert [item.route_id for item in plan.test_inputs] == [item.route_id for item in second.validation_plans[0].test_inputs]
    assert plan.plan_id == second.validation_plans[0].plan_id


def test_plan_inputs_mixed_routes_precede_observations_and_keep_candidate_links():
    observations = many_observations(16)
    result = analyze(surface_value=make_surface(), observation_values=observations)
    plan = result.validation_plans[0]
    assert len(plan.test_inputs) == 16
    assert plan.test_inputs_truncated == 1
    assert plan.test_inputs[0].source == "SURFACE"
    assert sum(item.source == "OBSERVATION" for item in plan.test_inputs) == 15
    assert plan.test_inputs[-1].observation_id == observations[14].observation_id
    assert plan.candidate_id in {item.candidate_id for item in result.candidates}


def test_plan_input_availability_distinguishes_no_inputs_incomplete_and_capacity():
    no_routes = make_surface()
    no_routes.deep_links = []
    no_routes.components[0].intent_filters = []
    no_inputs_plan = analyze(surface_value=no_routes).validation_plans[0]
    assert no_inputs_plan.test_inputs == []
    assert any("No Surface Route or Observation inputs" in reason for reason in no_inputs_plan.test_inputs_unavailable_reasons)

    incomplete = analyze(surface_value=make_surface(), observation_values=[make_observation(data_uri=None)])
    incomplete_plan = next(
        plan for plan in incomplete.validation_plans
        if any(item.source == "OBSERVATION" for item in plan.test_inputs)
    )
    assert incomplete_plan.test_inputs_truncated == 0
    assert incomplete_plan.test_inputs_unavailable_reasons

    capacity_plan = analyze(surface_value=surface_with_route_count(17)).validation_plans[0]
    assert capacity_plan.test_inputs_truncated == 1
    assert capacity_plan.test_inputs_unavailable_reasons == []


def test_ready_plan_cannot_hide_truncated_inputs():
    result = analyze(
        surface_value=make_surface(exported=True, required_permission="com.example.permission.OPEN"),
        observation_values=[make_observation()],
    )
    plan = result.validation_plans[0]
    assert plan.status == IntentValidationPlanStatus.READY
    with pytest.raises(ValidationError):
        IntentValidationPlan.model_validate({**plan.model_dump(), "test_inputs_truncated": 1})


@pytest.mark.parametrize(("field", "limit"), [
    ("schemes", 16),
    ("hosts", 32),
    ("paths", 32),
    ("actions", 32),
    ("categories", 32),
])
@pytest.mark.parametrize("over_limit", [False, True])
def test_surface_dimension_boundaries_are_bounded_and_reviewed(field, limit, over_limit):
    values = dimension_values(field, limit + int(over_limit))
    surface_value = surface_with_dimensions({field: values})
    observation = make_observation()
    result = analyze(surface_value=surface_value, observation_values=[observation])
    repeated = analyze(surface_value=surface_value, observation_values=[observation])
    candidate = next(item for item in result.candidates if item.observation_ids)
    retained = getattr(candidate, field)
    omitted = getattr(candidate, f"{field}_truncated")
    assert len(retained) <= limit
    assert len(set(retained)) == len(retained)
    assert omitted == int(over_limit)
    assert result.analysis_status == IntentAnalysisStatus.ANALYZED
    assert getattr(repeated.candidates[0], field) == retained
    assert getattr(repeated.candidates[0], f"{field}_truncated") == omitted
    if over_limit:
        assert any(field in item for item in result.limitations)
        plan = next(item for item in result.validation_plans if item.candidate_id == candidate.candidate_id)
        assert plan.status != IntentValidationPlanStatus.READY
        assert any(field in reason for reason in plan.test_inputs_unavailable_reasons)
    else:
        plan = next(item for item in result.validation_plans if item.candidate_id == candidate.candidate_id)
        assert plan.status == IntentValidationPlanStatus.READY


def test_multiple_surface_dimensions_truncate_with_exact_unique_counts():
    dimensions = {
        field: dimension_values(field, limit + 1) + dimension_values(field, limit + 1)[:2]
        for field, limit in (("schemes", 16), ("hosts", 32), ("paths", 32), ("actions", 32), ("categories", 32))
    }
    surface_value = surface_with_dimensions(dimensions)
    observation = make_observation()
    result = analyze(surface_value=surface_value, observation_values=[observation])
    repeated = analyze(surface_value=surface_value, observation_values=[observation])
    candidate = next(item for item in result.candidates if item.observation_ids)
    for field, limit in (("schemes", 16), ("hosts", 32), ("paths", 32), ("actions", 32), ("categories", 32)):
        assert len(getattr(candidate, field)) <= limit
        assert getattr(candidate, f"{field}_truncated") == 1
        assert any(field in item for item in result.limitations)
        assert getattr(repeated.candidates[0], f"{field}_truncated") == 1
    plan = next(item for item in result.validation_plans if item.candidate_id == candidate.candidate_id)
    assert plan.status != IntentValidationPlanStatus.READY
    assert len(set(candidate.schemes)) == len(candidate.schemes)

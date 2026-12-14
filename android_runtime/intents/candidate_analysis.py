"""Deterministic, offline Intent Candidate and Validation Plan analysis."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from ..tasks.models import TaskObservation, TaskTarget
from .candidate_models import (
    CandidateCorrelationStatus,
    IntentAnalysisStatus,
    IntentCandidateAnalysisResult,
    IntentCandidateNarrative,
    IntentObservedEndpoint,
    IntentRiskLevel,
    IntentRiskReason,
    IntentSecurityCandidate,
    IntentValidationInput,
    IntentValidationPlan,
    IntentValidationPlanStatus,
)
from .correlation import correlate_observation
from .installed import SCOPE, installed_intent_kind
from ..installed_apps import DEFAULT_INSECURESHOP_PACKAGE
from .models import (
    DeepLinkRoute,
    IntentComponent,
    IntentComponentType,
    IntentCorrelationStatus,
    IntentDeliveryStage,
    IntentDiscoveryResult,
    IntentObservationPayload,
    IntentSurfaceCorrelation,
    IntentUriSnapshot,
)
from ..webview.models import FindingConfidence

_TASK_ID = re.compile(r"^TASK_[a-f0-9]{32}$")
_ACTIVE_COMMAND = re.compile(
    r"\bam\s+(?:start|broadcast|start-service|startservice)\b|"
    r"\b(?:startactivity|startservice|sendbroadcast)\b|"
    r"\b(?:pay|payment|delete|publish|transfer)\b"
    r"(?:\s+(?:the|a|an|all|any|now|money|funds|account|data|item|records|app|post|message)){1,5}",
    re.IGNORECASE,
)
_DELIVERY_STAGES = {IntentDeliveryStage.RECEIVED, IntentDeliveryStage.PROCESSING}


class CandidateAnalysisError(ValueError):
    """An upstream input or proposed narrative is not safe to analyze."""


@dataclass(frozen=True)
class SurfaceInput:
    task_id: str
    result: IntentDiscoveryResult
    evidence_refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class ObservationInput:
    task_id: str
    observations: tuple[TaskObservation, ...]
    correlations: tuple[IntentSurfaceCorrelation, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    surface_task_id: str | None = None
    message_count: int | None = None
    dropped_message_count: int = 0


@dataclass(frozen=True)
class _ObservationRecord:
    source: ObservationInput
    observation: TaskObservation
    payload: IntentObservationPayload
    evidence_refs: tuple[str, ...]


@dataclass(frozen=True)
class _Evaluation:
    surface: SurfaceInput
    correlation: IntentSurfaceCorrelation
    status: CandidateCorrelationStatus
    reason: str


@dataclass
class _CandidateWork:
    data: dict[str, Any]
    surface: SurfaceInput | None = None
    component: IntentComponent | None = None
    routes: list[DeepLinkRoute] = field(default_factory=list)
    observations: list[_ObservationRecord] = field(default_factory=list)
    statuses: list[CandidateCorrelationStatus] = field(default_factory=list)
    match_reasons: list[str] = field(default_factory=list)
    mismatch_reasons: list[str] = field(default_factory=list)
    missing_evidence: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    full_evidence_refs: list[str] = field(default_factory=list)
    delivery_verified: bool = False


def _unique(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(value for value in values if value))


def _refs(*groups: Iterable[str]) -> list[str]:
    return _unique(value for group in groups for value in group)


def _bounded(values: Iterable[str], limit: int, *, references: bool = False) -> tuple[list[str], int]:
    items = _unique(values)
    if references:
        # Keep canonical Task refs first, then whole-execution Evidence, then
        # source/message refs. Sorting is stable within each class.
        def priority(value: str) -> int:
            if value.startswith("task://"):
                return 0
            if value.startswith("script://") and value.endswith("/evidence"):
                return 1
            if value.startswith("script://") and "/message/" not in value:
                return 2
            if value.startswith("script://"):
                return 3
            return 4
        items = sorted(items, key=priority)
    return items[:limit], max(0, len(items) - limit)


def _record_capacity_limit(work: _CandidateWork, field_name: str, omitted: int) -> None:
    if omitted:
        work.limitations.append(
            f"Candidate {work.data['candidate_id']} field {field_name} omitted {omitted} entries due to output capacity"
        )


def _truncate_candidate_field(
    work: _CandidateWork,
    field_name: str,
    count_field: str,
    limit: int,
    *,
    references: bool = False,
) -> None:
    values = work.data[field_name]
    if values is None:
        work.data[count_field] = 0
        return
    kept, omitted = _bounded(values, limit, references=references)
    work.data[field_name] = kept
    work.data[count_field] = omitted
    _record_capacity_limit(work, field_name, omitted)


def _task_ref(task_id: str) -> str:
    return f"task://{task_id}/result"


def _id(prefix: str, material: str) -> str:
    return f"{prefix}_{hashlib.sha256(material.encode('utf-8')).hexdigest()[:24]}"


def _validate_task_id(task_id: str) -> None:
    if not _TASK_ID.fullmatch(task_id):
        raise CandidateAnalysisError(f"Invalid referenced Task ID: {task_id!r}")


def _surface_refs(surface: SurfaceInput) -> list[str]:
    return _refs([_task_ref(surface.task_id)], surface.evidence_refs)


def _surface_routes(surface: SurfaceInput, component_id: str) -> list[DeepLinkRoute]:
    return [route for route in surface.result.deep_links if route.component_id == component_id]


def _new_surface_work(surface: SurfaceInput, component: IntentComponent) -> _CandidateWork:
    routes = _surface_routes(surface, component.component_id)
    actions: list[str] = []
    categories: list[str] = []
    schemes: list[str] = []
    hosts: list[str] = []
    paths: list[str] = []
    for intent_filter in component.intent_filters:
        actions.extend(intent_filter.actions)
        categories.extend(intent_filter.categories)
        schemes.extend(intent_filter.schemes)
        hosts.extend(intent_filter.hosts)
        paths.extend(intent_filter.paths)
        paths.extend(intent_filter.path_prefixes)
        paths.extend(intent_filter.path_patterns)
    for route in routes:
        if route.intent_action:
            actions.append(route.intent_action)
        categories.extend(route.categories)
        schemes.append(route.scheme)
        if route.host:
            hosts.append(route.host)
        paths.extend(value for value in (route.path, route.path_prefix, route.path_pattern) if value)
    refs = _surface_refs(surface)
    data: dict[str, Any] = {
        "candidate_id": _id("CAND", f"{surface.task_id}\0{component.component_id}"),
        "package_name": component.package_name,
        "component_name": component.component_name,
        "component_type": component.component_type,
        "intent_surface_id": surface.task_id,
        "surface_task_ids": [surface.task_id],
        "observation_task_ids": [],
        "observation_ids": [],
        "component_id": component.component_id,
        "route_ids": [route.route_id for route in routes],
        "schemes": _unique(schemes),
        "hosts": _unique(hosts),
        "paths": _unique(paths),
        "actions": _unique(actions),
        "categories": _unique(categories),
        "exported_status": component.exported,
        "permission_requirement": component.required_permission,
        "permission_protection_level": component.permission_protection_level,
        "observed_source": None,
        "observed_destination": None,
        "surface_evidence_refs": refs,
        "observation_evidence_refs": [],
        "evidence_refs": refs,
        "correlation_status": CandidateCorrelationStatus.PARTIAL_MATCH,
        "match_reasons": ["Declared Surface component is available for offline analysis"],
        "mismatch_reasons": [],
        "analysis_status": IntentAnalysisStatus.NEEDS_REVIEW,
        "delivery_verified": False,
        "business_outcome_verified": False,
    }
    return _CandidateWork(
        data=data,
        surface=surface,
        component=component,
        routes=routes,
        match_reasons=list(data["match_reasons"]),
        missing_evidence=["Runtime observation is not supplied"],
    )


def _event_component_type(payload: IntentObservationPayload) -> IntentComponentType | None:
    if payload.delivery_stage not in _DELIVERY_STAGES | {IntentDeliveryStage.CURRENT_STATE}:
        return None
    name = payload.event_type.value
    if name.startswith("ACTIVITY_"):
        return IntentComponentType.ACTIVITY
    if name.startswith("SERVICE_"):
        return IntentComponentType.SERVICE
    if name.startswith("BROADCAST_"):
        return IntentComponentType.BROADCAST_RECEIVER
    return None


def _endpoint(payload: IntentObservationPayload, refs: Sequence[str], *, source: bool) -> IntentObservedEndpoint:
    if source:
        component = payload.source_component
        package = payload.caller_identity.package_name if payload.caller_identity else None
        if component is None and package is None:
            return IntentObservedEndpoint(status="UNAVAILABLE", evidence_refs=list(refs))
        return IntentObservedEndpoint(
            package_name=package,
            component_name=component,
            status="UNVERIFIED",
            evidence_refs=list(refs),
        )
    package = payload.intent_target_package
    component = payload.target_component
    if package is None and component is None:
        return IntentObservedEndpoint(status="UNAVAILABLE", evidence_refs=list(refs))
    return IntentObservedEndpoint(
        package_name=package,
        component_name=component,
        status="UNVERIFIED",
        evidence_refs=list(refs),
    )


def _new_observation_work(
    record: _ObservationRecord,
    evaluations: list[_Evaluation],
    status: CandidateCorrelationStatus,
    target: TaskTarget,
) -> _CandidateWork:
    payload = record.payload
    surface_ids = [evaluation.surface.task_id for evaluation in evaluations]
    destination_known = payload.intent_target_package is not None
    component_name = payload.target_component if destination_known else None
    package_name = payload.intent_target_package
    surface_refs = _refs(*(_surface_refs(evaluation.surface) for evaluation in evaluations))
    all_refs = _refs(record.evidence_refs, surface_refs)
    match_reasons = [evaluation.reason for evaluation in evaluations if evaluation.status == CandidateCorrelationStatus.MATCHED]
    mismatch_reasons = [evaluation.reason for evaluation in evaluations if evaluation.status != CandidateCorrelationStatus.MATCHED]
    if not evaluations:
        mismatch_reasons.append("No Surface result was supplied for correlation")
    missing: list[str] = []
    if not destination_known:
        missing.append("Intent destination package is unavailable")
    if payload.target_component is None:
        missing.append("Observed destination component is unavailable")
    if record.observation.evidence_ref is None:
        missing.append("The source Observation has no message Evidence reference")
    if status == CandidateCorrelationStatus.AMBIGUOUS:
        missing.append("Multiple Surface or component matches prevent unique attribution")
    analysis_status = (
        IntentAnalysisStatus.BLOCKED
        if status in {
            CandidateCorrelationStatus.AMBIGUOUS,
            CandidateCorrelationStatus.UNMATCHED,
            CandidateCorrelationStatus.INSUFFICIENT_EVIDENCE,
        }
        else IntentAnalysisStatus.NEEDS_REVIEW
    )
    data: dict[str, Any] = {
        "candidate_id": _id(
            "CAND",
            f"observation\0{record.source.task_id}\0{record.observation.observation_id}\0{status.value}",
        ),
        "package_name": package_name,
        "component_name": component_name,
        "component_type": _event_component_type(payload),
        "intent_surface_id": surface_ids[0] if len(surface_ids) == 1 and status == CandidateCorrelationStatus.MATCHED else None,
        "surface_task_ids": _unique(surface_ids),
        "observation_task_ids": [record.source.task_id],
        "observation_ids": [record.observation.observation_id],
        "component_id": None,
        "route_ids": [],
        "schemes": [payload.data_uri.scheme] if payload.data_uri and payload.data_uri.scheme else None,
        "hosts": [payload.data_uri.host] if payload.data_uri and payload.data_uri.host else None,
        "paths": [payload.data_uri.path] if payload.data_uri and payload.data_uri.path else None,
        "actions": [payload.action] if payload.action is not None else None,
        "categories": list(payload.categories) if payload.categories is not None else None,
        "exported_status": None,
        "permission_requirement": None,
        "permission_protection_level": None,
        "observed_source": _endpoint(payload, record.evidence_refs, source=True),
        "observed_destination": _endpoint(payload, record.evidence_refs, source=False),
        "surface_evidence_refs": surface_refs,
        "observation_evidence_refs": list(record.evidence_refs),
        "evidence_refs": all_refs,
        "correlation_status": status,
        "match_reasons": _unique(match_reasons),
        "mismatch_reasons": _unique(mismatch_reasons),
        "analysis_status": analysis_status,
        "delivery_verified": False,
        "business_outcome_verified": False,
    }
    return _CandidateWork(
        data=data,
        observations=[record],
        statuses=[status],
        match_reasons=list(data["match_reasons"]),
        mismatch_reasons=list(data["mismatch_reasons"]),
        missing_evidence=missing,
    )


def _attach(work: _CandidateWork, record: _ObservationRecord, evaluation: _Evaluation) -> None:
    work.missing_evidence = [
        item for item in work.missing_evidence if item != "Runtime observation is not supplied"
    ]
    work.observations.append(record)
    work.statuses.append(evaluation.status)
    work.data["observation_ids"].append(record.observation.observation_id)
    work.data["observation_task_ids"] = _unique([
        *work.data["observation_task_ids"], record.source.task_id
    ])
    work.data["observation_evidence_refs"] = _refs(
        work.data["observation_evidence_refs"], record.evidence_refs
    )
    work.data["surface_evidence_refs"] = _refs(
        work.data["surface_evidence_refs"], _surface_refs(evaluation.surface)
    )
    work.data["evidence_refs"] = _refs(
        work.data["evidence_refs"], record.evidence_refs, _surface_refs(evaluation.surface)
    )
    if evaluation.status == CandidateCorrelationStatus.MATCHED:
        work.match_reasons.append(evaluation.reason)
        work.delivery_verified = work.delivery_verified or evaluation.correlation.delivery_verified
    else:
        work.mismatch_reasons.append(evaluation.reason)
    if record.observation.evidence_ref is None:
        work.missing_evidence.append("The source Observation has no message Evidence reference")


def _existing_correlation(
    source: ObservationInput,
    observation_id: str,
    surface_id: str,
    surface_count: int,
) -> IntentSurfaceCorrelation | None:
    if source.surface_task_id is not None and source.surface_task_id != surface_id:
        return None
    if source.surface_task_id is None and surface_count != 1:
        return None
    return next((item for item in source.correlations if item.observation_id == observation_id), None)


def _same_semantics(left: IntentSurfaceCorrelation, right: IntentSurfaceCorrelation) -> bool:
    fields = (
        "status",
        "component_id",
        "route_id",
        "candidate_component_ids",
        "candidate_route_ids",
        "delivery_verified",
    )
    return all(getattr(left, name) == getattr(right, name) for name in fields)


def _evaluate(
    record: _ObservationRecord,
    surface: SurfaceInput,
    surface_count: int,
    limitations: list[str],
) -> _Evaluation:
    payload = record.payload
    computed = correlate_observation(
        surface.result,
        payload,
        observation_id=record.observation.observation_id,
        evidence_refs=list(record.evidence_refs),
    )
    existing = _existing_correlation(
        record.source,
        record.observation.observation_id,
        surface.task_id,
        surface_count,
    )
    correlation = computed
    if existing is not None:
        if _same_semantics(existing, computed):
            correlation = existing
        else:
            limitations.append(
                f"Stored correlation for {record.observation.observation_id} differed from a fresh conservative calculation"
            )
    status = CandidateCorrelationStatus(correlation.status.value)
    if (
        correlation.status != IntentCorrelationStatus.UNMATCHED
        and (len(correlation.candidate_component_ids) > 1 or len(correlation.candidate_route_ids) > 1)
    ):
        status = CandidateCorrelationStatus.AMBIGUOUS
    if payload.intent_target_package == surface.result.package_name and payload.target_component:
        same_name = [
            item for item in surface.result.components
            if item.package_name == payload.intent_target_package
            and item.component_name == payload.target_component
        ]
        if len(same_name) > 1 and status != CandidateCorrelationStatus.UNMATCHED:
            status = CandidateCorrelationStatus.AMBIGUOUS
            correlation = correlation.model_copy(update={
                "candidate_component_ids": [item.component_id for item in same_name],
                "component_id": None,
                "route_id": None,
                "delivery_verified": False,
            })
    return _Evaluation(surface=surface, correlation=correlation, status=status, reason=correlation.reason)


def _work_for_evaluation(
    works: dict[tuple[str, str], _CandidateWork], evaluation: _Evaluation
) -> _CandidateWork | None:
    component_id = evaluation.correlation.component_id
    if component_id is None:
        return None
    return works.get((evaluation.surface.task_id, component_id))


def _set_endpoints(work: _CandidateWork) -> None:
    if not work.observations:
        return
    first = work.observations[0]
    source = _endpoint(first.payload, first.evidence_refs, source=True)
    destination = _endpoint(first.payload, first.evidence_refs, source=False)
    for record in work.observations[1:]:
        other_source = _endpoint(record.payload, record.evidence_refs, source=True)
        other_destination = _endpoint(record.payload, record.evidence_refs, source=False)
        if (source.package_name, source.component_name) != (other_source.package_name, other_source.component_name):
            source.package_name = None
            source.component_name = None
            source.status = "UNVERIFIED"
            work.mismatch_reasons.append("Observed source endpoints are not consistent across linked Observations")
        if (destination.package_name, destination.component_name) != (
            other_destination.package_name,
            other_destination.component_name,
        ):
            destination.package_name = None
            destination.component_name = None
            destination.status = "UNVERIFIED"
            work.mismatch_reasons.append("Observed destination endpoints are not consistent across linked Observations")
        source = source.model_copy(update={
            "evidence_refs": _refs(source.evidence_refs, record.evidence_refs)
        })
        destination = destination.model_copy(update={
            "evidence_refs": _refs(destination.evidence_refs, record.evidence_refs)
        })
    for name, endpoint in (("observed_source", source), ("observed_destination", destination)):
        kept, omitted = _bounded(endpoint.evidence_refs, 32, references=True)
        endpoint.evidence_refs = kept
        endpoint.evidence_refs_truncated = omitted
        _record_capacity_limit(work, f"{name}.evidence_refs", omitted)
    work.data["observed_source"] = source
    work.data["observed_destination"] = destination


def _risk(work: _CandidateWork, status: IntentAnalysisStatus) -> tuple[IntentRiskLevel, list[IntentRiskReason], list[str]]:
    data = work.data
    reasons: list[IntentRiskReason] = []
    missing = _unique(work.missing_evidence)
    level = IntentRiskLevel.INFO
    rank = {IntentRiskLevel.INFO: 0, IntentRiskLevel.LOW: 1, IntentRiskLevel.MEDIUM: 2, IntentRiskLevel.HIGH: 3}

    def add(code: str, message: str, risk: IntentRiskLevel = IntentRiskLevel.INFO, absent: Iterable[str] = ()) -> None:
        nonlocal level, missing
        if rank[risk] > rank[level]:
            level = risk
        missing = _unique([*missing, *absent])
        supporting, supporting_omitted = _bounded(
            work.full_evidence_refs or data["evidence_refs"], 32, references=True
        )
        _record_capacity_limit(work, "risk_reasons.supporting_evidence_refs", supporting_omitted)
        reasons.append(IntentRiskReason(
            code=code,
            message=message,
            supporting_evidence_refs=supporting,
            supporting_evidence_refs_truncated=supporting_omitted,
            missing_evidence=list(absent),
        ))

    exported = data["exported_status"]
    permission = data["permission_requirement"]
    if exported is True:
        add("EXPORTED_COMPONENT", "The component is declared exported; this is attack-surface evidence, not a vulnerability")
        if permission is None:
            add(
                "PERMISSION_UNKNOWN",
                "The exported component has no component-level permission fact in the supplied evidence; protection is unknown",
                IntentRiskLevel.LOW,
                ["Permission requirement and effective caller enforcement are unavailable"],
            )
        else:
            add("PERMISSION_DECLARED", "A component-level permission is declared; runtime enforcement is not inferred")
    elif exported is None:
        add(
            "EXPORTED_UNKNOWN",
            "The exported state is unknown and was not inferred from resolver rows or component names",
            IntentRiskLevel.LOW,
            ["Exported declaration is unavailable"],
        )
    else:
        add("NOT_EXPORTED", "The declaration says exported=false; no external reachability is inferred")

    if data["route_ids"]:
        add("DEEP_LINK_SURFACE", "One or more declared Deep Link Routes are present", IntentRiskLevel.LOW)
    categories = data["categories"]
    if categories is not None and "android.intent.category.BROWSABLE" in categories:
        add("BROWSABLE_DEEP_LINK", "A BROWSABLE category increases the need for input and caller validation", IntentRiskLevel.LOW)
    elif categories is None and work.observations:
        missing = _unique([*missing, "Observed Intent categories are unavailable"])
    schemes = data["schemes"]
    custom = [scheme for scheme in (schemes or []) if scheme not in {"http", "https"}]
    if schemes is None and work.observations:
        missing = _unique([*missing, "Observed URI scheme is unavailable"])
    if custom:
        add("CUSTOM_SCHEME", "A custom URI scheme is declared; this alone is not a vulnerability", IntentRiskLevel.LOW)
    if not work.observations:
        add("RUNTIME_EVIDENCE_MISSING", "No linked runtime Observation is available; absence is not a safety verdict", IntentRiskLevel.INFO, ["Runtime observation evidence is unavailable"])
    else:
        stages = {record.payload.delivery_stage for record in work.observations}
        if work.delivery_verified:
            add("RUNTIME_DELIVERY_OBSERVED", "A unique matched RECEIVED/PROCESSING event is present; caller and impact still require evidence", IntentRiskLevel.MEDIUM if exported is True and permission is None else IntentRiskLevel.LOW)
        elif IntentDeliveryStage.SENT in stages:
            add("OUTGOING_INTENT_OBSERVED", "Only an outgoing SENT event was observed; this does not verify delivery or external reachability")
        elif IntentDeliveryStage.CURRENT_STATE in stages:
            add("CURRENT_STATE_ONLY", "A current-state snapshot is not proof of a new Intent delivery")
        if status != IntentAnalysisStatus.ANALYZED:
            add("CORRELATION_INCOMPLETE", "Runtime and Surface evidence do not provide one unambiguous correlation", IntentRiskLevel.LOW)
    if work.mismatch_reasons:
        add("SURFACE_RUNTIME_MISMATCH", "One or more Surface comparisons were partial or unmatched; review the recorded reasons", IntentRiskLevel.LOW)
    if not reasons:
        add("SURFACE_FACT", "The candidate contains declaration or observation facts without a security verdict")
    return level, reasons, missing


def _finalize(work: _CandidateWork) -> IntentSecurityCandidate:
    _set_endpoints(work)
    statuses = work.statuses
    if not statuses:
        correlation_status = CandidateCorrelationStatus.PARTIAL_MATCH
    elif CandidateCorrelationStatus.AMBIGUOUS in statuses:
        correlation_status = CandidateCorrelationStatus.AMBIGUOUS
    elif all(status == CandidateCorrelationStatus.MATCHED for status in statuses):
        correlation_status = CandidateCorrelationStatus.MATCHED
    elif all(status == CandidateCorrelationStatus.UNMATCHED for status in statuses):
        correlation_status = CandidateCorrelationStatus.UNMATCHED
    elif all(status == CandidateCorrelationStatus.INSUFFICIENT_EVIDENCE for status in statuses):
        correlation_status = CandidateCorrelationStatus.INSUFFICIENT_EVIDENCE
    else:
        correlation_status = CandidateCorrelationStatus.PARTIAL_MATCH
    if correlation_status == CandidateCorrelationStatus.AMBIGUOUS:
        work.data["intent_surface_id"] = None
    if not work.data["evidence_refs"]:
        analysis_status = IntentAnalysisStatus.BLOCKED
    elif work.missing_evidence and any("message Evidence" in item for item in work.missing_evidence):
        analysis_status = IntentAnalysisStatus.BLOCKED
    elif correlation_status in {
        CandidateCorrelationStatus.AMBIGUOUS,
        CandidateCorrelationStatus.UNMATCHED,
        CandidateCorrelationStatus.INSUFFICIENT_EVIDENCE,
    }:
        analysis_status = IntentAnalysisStatus.BLOCKED
    elif correlation_status == CandidateCorrelationStatus.MATCHED:
        analysis_status = IntentAnalysisStatus.ANALYZED
    else:
        analysis_status = IntentAnalysisStatus.NEEDS_REVIEW
    if correlation_status != CandidateCorrelationStatus.MATCHED or analysis_status == IntentAnalysisStatus.BLOCKED:
        work.delivery_verified = False
    work.full_evidence_refs = _refs(work.data["evidence_refs"])
    risk_level, reasons, missing = _risk(work, analysis_status)
    if analysis_status == IntentAnalysisStatus.BLOCKED or correlation_status == CandidateCorrelationStatus.INSUFFICIENT_EVIDENCE:
        confidence = FindingConfidence.UNKNOWN
    elif correlation_status == CandidateCorrelationStatus.MATCHED and work.observations:
        confidence = FindingConfidence.MEDIUM
    else:
        confidence = FindingConfidence.LOW
    work.data.update({
        "correlation_status": correlation_status,
        "analysis_status": analysis_status,
        "risk_level": risk_level,
        "risk_reasons": reasons,
        "confidence": confidence,
        "missing_evidence": _unique(missing),
        "match_reasons": _unique(work.match_reasons),
        "mismatch_reasons": _unique(work.mismatch_reasons),
        "delivery_verified": work.delivery_verified,
        "business_outcome_verified": False,
    })
    _truncate_candidate_field(work, "observation_ids", "observation_ids_truncated", 64)
    _truncate_candidate_field(work, "route_ids", "route_ids_truncated", 64)
    _truncate_candidate_field(work, "surface_evidence_refs", "surface_evidence_refs_truncated", 32, references=True)
    _truncate_candidate_field(work, "observation_evidence_refs", "observation_evidence_refs_truncated", 64, references=True)
    _truncate_candidate_field(work, "evidence_refs", "evidence_refs_truncated", 64, references=True)
    _truncate_candidate_field(work, "schemes", "schemes_truncated", 16)
    _truncate_candidate_field(work, "hosts", "hosts_truncated", 32)
    _truncate_candidate_field(work, "paths", "paths_truncated", 32)
    _truncate_candidate_field(work, "actions", "actions_truncated", 32)
    _truncate_candidate_field(work, "categories", "categories_truncated", 32)
    _truncate_candidate_field(work, "match_reasons", "match_reasons_truncated", 32)
    _truncate_candidate_field(work, "mismatch_reasons", "mismatch_reasons_truncated", 32)
    _truncate_candidate_field(work, "missing_evidence", "missing_evidence_truncated", 32)
    return IntentSecurityCandidate.model_validate(work.data)


def _route_input(route: DeepLinkRoute) -> IntentValidationInput:
    try:
        port = int(route.port) if route.port is not None else None
    except ValueError:
        port = None
    return IntentValidationInput(
        source="SURFACE",
        route_id=route.route_id,
        action=route.intent_action,
        categories=list(route.categories),
        data_uri=IntentUriSnapshot(
            uri=None,
            scheme=route.scheme,
            host=route.host,
            port=port,
            path=route.path,
            redacted=False,
            truncated=False,
            reason="Declared URI fields only; query and fragment are not inferred",
        ),
        path_prefix=route.path_prefix,
        path_pattern=route.path_pattern,
        parameter_names=list(route.parameter_names),
        parameter_names_status="DECLARED" if route.parameter_names else "NOT_DECLARED",
    )


def _observation_input(record: _ObservationRecord) -> IntentValidationInput:
    payload = record.payload
    return IntentValidationInput(
        source="OBSERVATION",
        observation_id=record.observation.observation_id,
        action=payload.action,
        categories=list(payload.categories) if payload.categories is not None else None,
        data_uri=payload.data_uri,
        parameter_names=[],
        parameter_names_status="UNAVAILABLE",
        extras=payload.extras,
    )


def _validate_text_policy(values: Iterable[str]) -> None:
    for value in values:
        match = _ACTIVE_COMMAND.search(value)
        if match:
            raise CandidateAnalysisError(
                f"Validation narrative contains an active or destructive operation: {match.group(0)!r}"
            )


def validate_validation_plan(plan: IntentValidationPlan) -> IntentValidationPlan:
    """Reject executable or destructive steps even when a plan is manually constructed."""
    _validate_text_policy([*plan.validation_steps, *plan.llm_suggestions])
    return plan


def _plan(
    candidate: IntentSecurityCandidate,
    work: _CandidateWork,
    *,
    analysis_task_id: str,
    session_id: str,
    narrative: IntentCandidateNarrative | None,
) -> IntentValidationPlan:
    blocked: list[str] = []
    review: list[str] = []
    if candidate.analysis_status == IntentAnalysisStatus.BLOCKED:
        blocked.append("Candidate analysis is blocked by missing or inconsistent evidence")
    if candidate.component_name is None:
        blocked.append("The destination component is unknown")
    if candidate.correlation_status in {
        CandidateCorrelationStatus.AMBIGUOUS,
        CandidateCorrelationStatus.UNMATCHED,
        CandidateCorrelationStatus.INSUFFICIENT_EVIDENCE,
    }:
        blocked.append("A unique package/component correlation is unavailable")
    if not candidate.evidence_refs:
        blocked.append("No resolvable source Evidence references are available")
    all_inputs = [_route_input(route) for route in work.routes]
    all_inputs.extend(_observation_input(record) for record in work.observations)
    installed = installed_intent_kind(candidate, all_inputs) if (
        candidate.package_name == DEFAULT_INSECURESHOP_PACKAGE
        and        all(not route.mime_types and route.port is None for route in work.routes)
        and all(record.payload.mime_type is None and not record.payload.exception for record in work.observations)
    ) else None
    if not installed and candidate.exported_status is None:
        review.append("Exported state requires declaration evidence before access-control validation")
    if not installed and candidate.permission_requirement is None:
        review.append("Permission requirement and effective enforcement remain unknown")
    if not installed and not candidate.observation_ids:
        review.append("No linked runtime Observation is available")
    surface_truncated_fields = [
        field for field in ("schemes", "hosts", "paths", "actions", "categories")
        if getattr(candidate, f"{field}_truncated", 0)
    ]
    if surface_truncated_fields:
        review.append(
            "Surface dimensions were truncated and require review: "
            + ", ".join(surface_truncated_fields)
        )
    inputs = all_inputs[:16]
    inputs_omitted = len(all_inputs) - len(inputs)
    input_unavailable: list[str] = []
    if surface_truncated_fields:
        input_unavailable.append(
            "Surface dimensions were truncated: " + ", ".join(surface_truncated_fields)
        )
    if not all_inputs and not installed:
        input_unavailable.append("No Surface Route or Observation inputs are available")
    else:
        if any(route.path_pattern for route in work.routes):
            input_unavailable.append("Some Surface Route pathPattern semantics require separate runtime evidence")
        if not installed and any(not route.parameter_names for route in work.routes):
            input_unavailable.append("Some Surface Route parameter names are not declared")
        if any(
            record.payload.action is None
            or record.payload.data_uri is None
            or record.payload.categories is None
            or record.payload.extras.status == "UNAVAILABLE"
            for record in work.observations
        ):
            input_unavailable.append("Some Observation input fields are unavailable in source evidence")
    if inputs_omitted:
        review.append(f"{inputs_omitted} test inputs were omitted because the 16-input capacity was reached")
        _record_capacity_limit(work, "test_inputs", inputs_omitted)
    review.extend(input_unavailable)
    if narrative and narrative.objective:
        objective = narrative.objective
    elif work.routes:
        objective = f"Review Deep Link input validation for {candidate.component_name or 'the observed component'}"
    else:
        objective = f"Review access control for {candidate.component_name or 'the observed Intent destination'}"
    steps = [
        "Review the persisted Surface and Observation Evidence against the exact package, component and process identity.",
        "Collect independent caller, destination-package, permission and delivery evidence before drawing an access-control conclusion.",
        "Keep CREATED, SENT, CURRENT_STATE and RECEIVED/PROCESSING separate; do not infer business success from an Observation.",
    ]
    if work.routes:
        steps.insert(1, "Review declared scheme, host, path variants and parameter evidence using only separately authorized, non-destructive validation.")
    suggestions = list(narrative.suggested_steps) if narrative else []
    _validate_text_policy([objective, *steps, *suggestions])
    status = (
        IntentValidationPlanStatus.BLOCKED if blocked
        else IntentValidationPlanStatus.NEEDS_REVIEW if review
        else IntentValidationPlanStatus.READY
    )
    preconditions = [
        f"Use persisted Session {session_id} and the exact TaskTarget; this offline plan does not require a live attach.",
        "A separate human authorization decision is required before any future active validation.",
        "This plan itself authorizes no Intent dispatch or component launch.",
    ]
    plan_evidence_refs, plan_evidence_omitted = _bounded(
        _refs(work.full_evidence_refs or candidate.evidence_refs, [_task_ref(analysis_task_id)]),
        64,
        references=True,
    )
    _record_capacity_limit(work, "validation_plan.evidence_refs", plan_evidence_omitted)
    plan = IntentValidationPlan(
        plan_id=_id("IVP", f"{candidate.candidate_id}\0{objective}"),
        candidate_id=candidate.candidate_id,
        objective=objective,
        preconditions=preconditions,
        test_inputs=inputs,
        test_inputs_truncated=inputs_omitted,
        test_inputs_unavailable_reasons=_unique(input_unavailable),
        validation_steps=steps,
        expected_secure_behavior="Unauthorized access is rejected, unsafe inputs have no sensitive effect, and observations are not treated as business outcomes.",
        potential_security_impact="Potential unauthorized access or unsafe input handling remains unconfirmed until independent impact evidence is collected.",
        required_permissions=[candidate.permission_requirement] if candidate.permission_requirement else [],
        evidence_to_collect=[
            "Independent caller identity and permission-enforcement evidence",
            "Destination package/component and actual RECEIVED/PROCESSING evidence where available",
            "Input-validation behavior and separately authorized security-impact evidence",
        ],
        safety_constraints=[
            "PLAN_ONLY_NO_EXECUTION",
            *([SCOPE, "REQUIRES_SEPARATE_OPERATOR_APPROVAL"] if installed else ["NO_ACTIVE_INTENT_DISPATCH", "NO_COMPONENT_START"]),
            "NO_DESTRUCTIVE_BUSINESS_ACTION",
            "NO_SENSITIVE_FILE_ACCESS",
            "NO_UNKNOWN_FIELD_INFERENCE",
        ],
        priority=candidate.risk_level,
        confidence=candidate.confidence,
        blocked_reasons=_unique([*blocked, *review]) if status != IntentValidationPlanStatus.READY else [],
        status=status,
        evidence_refs=plan_evidence_refs,
        evidence_refs_truncated=plan_evidence_omitted,
        llm_suggestions=suggestions,
    )
    return validate_validation_plan(plan)


def _overall_status(candidates: Sequence[IntentSecurityCandidate]) -> IntentAnalysisStatus:
    if not candidates:
        return IntentAnalysisStatus.BLOCKED
    statuses = {candidate.analysis_status for candidate in candidates}
    if statuses == {IntentAnalysisStatus.ANALYZED}:
        return IntentAnalysisStatus.ANALYZED
    if statuses == {IntentAnalysisStatus.BLOCKED}:
        return IntentAnalysisStatus.BLOCKED
    if IntentAnalysisStatus.BLOCKED in statuses:
        return IntentAnalysisStatus.PARTIAL
    return IntentAnalysisStatus.NEEDS_REVIEW


def analyze_intent_candidates(
    *,
    analysis_task_id: str,
    session_id: str,
    target: TaskTarget,
    surfaces: Sequence[SurfaceInput] = (),
    observations: Sequence[ObservationInput] = (),
    narrative: IntentCandidateNarrative | Mapping[str, Any] | None = None,
    max_candidates: int = 64,
) -> IntentCandidateAnalysisResult:
    """Build bounded Candidates and non-executable plans from validated evidence."""
    _validate_task_id(analysis_task_id)
    if not surfaces and not observations:
        raise CandidateAnalysisError("At least one Surface or Observation input is required")
    if not 1 <= max_candidates <= 128:
        raise CandidateAnalysisError("max_candidates must be between 1 and 128")
    if narrative is not None and not isinstance(narrative, IntentCandidateNarrative):
        narrative = IntentCandidateNarrative.model_validate(narrative)
    if narrative:
        _validate_text_policy(narrative.suggested_steps)
    surface_ids = [surface.task_id for surface in surfaces]
    if len(set(surface_ids)) != len(surface_ids):
        raise CandidateAnalysisError("Surface Task IDs must be unique")
    observation_ids = [source.task_id for source in observations]
    if len(set(observation_ids)) != len(observation_ids):
        raise CandidateAnalysisError("Observation Task IDs must be unique")
    for surface in surfaces:
        _validate_task_id(surface.task_id)
        if surface.result.package_name != target.package_name:
            raise CandidateAnalysisError("Surface package differs from the analysis Task target")
        component_ids = [item.component_id for item in surface.result.components]
        route_ids = [item.route_id for item in surface.result.deep_links]
        if len(component_ids) != len(set(component_ids)) or len(route_ids) != len(set(route_ids)):
            raise CandidateAnalysisError("Surface contains duplicate component or Route identities")
        if any(item.package_name != surface.result.package_name for item in surface.result.components):
            raise CandidateAnalysisError("Surface component owner package differs from the Surface package")
        if any(item.package_name != surface.result.package_name for item in surface.result.deep_links):
            raise CandidateAnalysisError("Surface Route owner package differs from the Surface package")
    for source in observations:
        _validate_task_id(source.task_id)
        if source.surface_task_id and surface_ids and source.surface_task_id not in surface_ids:
            raise CandidateAnalysisError("Observation Task references a Surface outside the supplied input set")

    works: list[_CandidateWork] = []
    work_by_component: dict[tuple[str, str], _CandidateWork] = {}
    limitations: list[str] = []
    all_evidence: list[str] = [_task_ref(analysis_task_id)]
    for surface in surfaces:
        all_evidence = _refs(all_evidence, _surface_refs(surface))
        if surface.result.components_truncated:
            limitations.append(f"Surface {surface.task_id} truncated {surface.result.components_truncated} components")
        if surface.result.routes_truncated:
            limitations.append(f"Surface {surface.task_id} truncated {surface.result.routes_truncated} routes")
        limitations.extend(surface.result.limitations)
        for component in surface.result.components:
            work = _new_surface_work(surface, component)
            works.append(work)
            work_by_component[(surface.task_id, component.component_id)] = work

    records: list[_ObservationRecord] = []
    seen_observation_ids: set[str] = set()
    source_observation_count = 0
    for source in observations:
        all_evidence = _refs(all_evidence, [_task_ref(source.task_id)], source.evidence_refs)
        if source.message_count is not None and source.message_count > len(source.observations):
            limitations.append(f"Observation Task {source.task_id} has more Script messages than inline Task Observations")
        if source.dropped_message_count:
            limitations.append(f"Observation Task {source.task_id} dropped {source.dropped_message_count} Script messages")
        known_observation_ids = {item.observation_id for item in source.observations}
        if any(item.observation_id not in known_observation_ids for item in source.correlations):
            raise CandidateAnalysisError("A stored correlation references an unavailable Observation")
        for observation in source.observations:
            payload_value = observation.data.get("payload", observation.data)
            if not isinstance(payload_value, dict) or payload_value.get("type") != "intent_observation":
                continue
            source_observation_count += 1
            if observation.observation_id in seen_observation_ids:
                raise CandidateAnalysisError("Duplicate Observation identities are not allowed")
            seen_observation_ids.add(observation.observation_id)
            try:
                payload = IntentObservationPayload.model_validate(payload_value)
            except Exception as exc:
                raise CandidateAnalysisError("An Intent Observation payload failed strict validation") from exc
            if observation.target != target or payload.task_id != source.task_id or payload.session_id != session_id or payload.package_name != target.package_name:
                raise CandidateAnalysisError("Observation identity differs from the analysis Task binding")
            if payload.evidence_refs:
                limitations.append("Script-provided Evidence refs were ignored in favor of server-owned Task and Observation references")
            refs = _refs(
                [_task_ref(source.task_id)],
                source.evidence_refs,
                [observation.evidence_ref] if observation.evidence_ref else [],
            )
            records.append(_ObservationRecord(source, observation, payload, tuple(refs)))

    for record in records:
        evaluations = [_evaluate(record, surface, len(surfaces), limitations) for surface in surfaces]
        full = [item for item in evaluations if item.status == CandidateCorrelationStatus.MATCHED]
        partial = [item for item in evaluations if item.status == CandidateCorrelationStatus.PARTIAL_MATCH]
        possible_alternatives = any(
            item.status in {
                CandidateCorrelationStatus.PARTIAL_MATCH,
                CandidateCorrelationStatus.INSUFFICIENT_EVIDENCE,
                CandidateCorrelationStatus.AMBIGUOUS,
            }
            for item in evaluations
        )
        if len(full) == 1 and not possible_alternatives:
            work = _work_for_evaluation(work_by_component, full[0])
            if work is not None:
                _attach(work, record, full[0])
                continue
        # Only unique full matches attach to a Surface Candidate. Partial
        # evidence remains an independent, non-uniquely-attributed candidate.
        if any(item.status == CandidateCorrelationStatus.AMBIGUOUS for item in evaluations):
            status = CandidateCorrelationStatus.AMBIGUOUS
        elif len(full) > 1 or len(partial) > 1 or (full and possible_alternatives):
            status = CandidateCorrelationStatus.AMBIGUOUS
        elif evaluations and all(item.status == CandidateCorrelationStatus.UNMATCHED for item in evaluations):
            status = CandidateCorrelationStatus.UNMATCHED
        elif not evaluations or all(item.status == CandidateCorrelationStatus.INSUFFICIENT_EVIDENCE for item in evaluations):
            status = CandidateCorrelationStatus.INSUFFICIENT_EVIDENCE
        else:
            status = CandidateCorrelationStatus.PARTIAL_MATCH
        works.append(_new_observation_work(record, evaluations, status, target))

    finalized = [_finalize(work) for work in works]
    finalized.sort(key=lambda item: item.candidate_id)
    retained = finalized[:max_candidates]
    truncated = len(finalized) - len(retained)
    if truncated:
        limitations.append(f"Candidate output was truncated by max_candidates={max_candidates}")
    plans: list[IntentValidationPlan] = []
    for work in works:
        candidate = next((item for item in retained if item.candidate_id == work.data["candidate_id"]), None)
        if candidate is not None:
            plans.append(_plan(candidate, work, analysis_task_id=analysis_task_id, session_id=session_id, narrative=narrative))
    plans.sort(key=lambda item: item.plan_id)
    notes: list[str] = []
    if narrative:
        notes.extend(value for value in (narrative.summary, narrative.risk_explanation) if value)
    retained_ids = {candidate.candidate_id for candidate in retained}
    for work in works:
        if work.data["candidate_id"] in retained_ids:
            limitations.extend(work.limitations)
    all_evidence = _refs(all_evidence, *(work.full_evidence_refs for work in works))
    bounded_evidence, evidence_omitted = _bounded(all_evidence, 64, references=True)
    bounded_limitations, limitations_omitted = _bounded(limitations, 64)
    return IntentCandidateAnalysisResult(
        analysis_task_id=analysis_task_id,
        session_id=session_id,
        target=target,
        package_name=target.package_name,
        candidates=retained,
        validation_plans=plans,
        analysis_status=_overall_status(retained),
        limitations=bounded_limitations,
        limitations_truncated=limitations_omitted,
        surface_task_ids=surface_ids,
        observation_task_ids=observation_ids,
        evidence_refs=bounded_evidence,
        evidence_refs_truncated=evidence_omitted,
        source_observation_count=source_observation_count,
        analyzed_observation_count=len(records),
        candidates_truncated=truncated,
        plans_truncated=0,
        narrative_notes=notes,
    )

"""Conservative correlation between runtime Intent events and discovered Surface."""

from __future__ import annotations

from ..webview.models import FindingConfidence
from .models import (
    DeepLinkRoute,
    IntentCorrelationStatus,
    IntentDeliveryStage,
    IntentDiscoveryResult,
    IntentFilter,
    IntentObservationPayload,
    IntentSurfaceCorrelation,
    RouteVerificationStatus,
)


def _result(
    status: IntentCorrelationStatus,
    observation: IntentObservationPayload,
    observation_id: str | None,
    evidence_refs: list[str],
    reason: str,
    *,
    component_id: str | None = None,
    route_id: str | None = None,
    candidate_route_ids: list[str] | None = None,
    candidate_component_ids: list[str] | None = None,
    limitations: list[str] | None = None,
) -> IntentSurfaceCorrelation:
    delivery_verified = status == IntentCorrelationStatus.MATCHED and observation.delivery_stage in {
        IntentDeliveryStage.RECEIVED,
        IntentDeliveryStage.PROCESSING,
    }
    confidence = {
        IntentCorrelationStatus.MATCHED: FindingConfidence.MEDIUM,
        IntentCorrelationStatus.PARTIAL_MATCH: FindingConfidence.LOW,
        IntentCorrelationStatus.UNMATCHED: FindingConfidence.LOW,
        IntentCorrelationStatus.INSUFFICIENT_EVIDENCE: FindingConfidence.UNKNOWN,
    }[status]
    return IntentSurfaceCorrelation(
        status=status,
        observation_id=observation_id,
        route_id=route_id,
        component_id=component_id,
        candidate_route_ids=candidate_route_ids or ([] if route_id is None else [route_id]),
        candidate_component_ids=candidate_component_ids or ([] if component_id is None else [component_id]),
        confidence=confidence,
        verification_status=RouteVerificationStatus.RUNTIME_VERIFIED if delivery_verified else RouteVerificationStatus.RUNTIME_UNVERIFIED,
        delivery_verified=delivery_verified,
        business_outcome_verified=False,
        reason=reason,
        limitations=limitations or [],
        evidence_refs=evidence_refs,
    )


def _route_match(route: DeepLinkRoute, observation: IntentObservationPayload) -> tuple[IntentCorrelationStatus, str, list[str]]:
    partial_reasons: list[str] = []
    if observation.action is None:
        partial_reasons.append("Intent action is unavailable")
    elif route.intent_action is not None and observation.action != route.intent_action:
        return IntentCorrelationStatus.UNMATCHED, "Intent action differs from the discovered Route", []
    uri = observation.data_uri
    if uri is None:
        if route.scheme or route.host or route.path or route.path_prefix or route.path_pattern:
            partial_reasons.append("Intent data URI is unavailable")
    else:
        if route.scheme:
            if uri.scheme is None:
                partial_reasons.append("URI scheme is unavailable")
            elif uri.scheme != route.scheme:
                return IntentCorrelationStatus.UNMATCHED, "URI scheme differs from the discovered Route", []
        if route.host:
            if uri.host is None:
                partial_reasons.append("URI host is unavailable")
            elif uri.host != route.host:
                return IntentCorrelationStatus.UNMATCHED, "URI host differs from the discovered Route", []
        if route.port:
            if uri.port is None:
                partial_reasons.append("URI port is unavailable")
            else:
                try:
                    port_matches = uri.port == int(route.port)
                except (TypeError, ValueError):
                    port_matches = False
                if not port_matches:
                    return IntentCorrelationStatus.UNMATCHED, "URI port differs from the discovered Route", []
        if route.path:
            if uri.path is None:
                partial_reasons.append("URI path is unavailable")
            elif uri.path != route.path:
                return IntentCorrelationStatus.UNMATCHED, "URI path differs from the discovered Route", []
        if route.path_prefix:
            if uri.path is None:
                partial_reasons.append("URI path is unavailable")
            elif not uri.path.startswith(route.path_prefix):
                return IntentCorrelationStatus.UNMATCHED, "URI path prefix differs from the discovered Route", []
        if route.path_pattern:
            partial_reasons.append("Android PatternMatcher semantics require a separate runtime verification")
    if observation.categories is None:
        if route.categories:
            partial_reasons.append("Intent categories are unavailable")
    elif not set(observation.categories).issubset(set(route.categories)):
        return IntentCorrelationStatus.UNMATCHED, "The runtime Intent contains a category not declared by the Route", []
    if route.mime_types:
        if observation.mime_type is None:
            partial_reasons.append("Intent MIME type is unavailable")
        elif observation.mime_type not in route.mime_types:
            return IntentCorrelationStatus.UNMATCHED, "MIME type differs from the discovered Route", []
    if partial_reasons:
        return IntentCorrelationStatus.PARTIAL_MATCH, "; ".join(partial_reasons), partial_reasons
    return IntentCorrelationStatus.MATCHED, "Component, action, URI and category evidence match the discovered Route", []


def _filter_match(intent_filter: IntentFilter, observation: IntentObservationPayload) -> tuple[IntentCorrelationStatus, str, list[str]]:
    """Match every declared filter dimension without treating null as equality."""
    partial_reasons: list[str] = []
    if observation.action is None:
        partial_reasons.append("Intent action is unavailable")
    elif intent_filter.actions and observation.action not in intent_filter.actions:
        return IntentCorrelationStatus.UNMATCHED, "Intent action differs from the discovered component filter", []
    if observation.categories is None:
        if intent_filter.categories:
            partial_reasons.append("Intent categories are unavailable")
    elif not set(observation.categories).issubset(set(intent_filter.categories)):
        return IntentCorrelationStatus.UNMATCHED, "The runtime Intent contains a category not declared by the component filter", []

    uri = observation.data_uri
    uri_fields = (
        intent_filter.schemes,
        intent_filter.hosts,
        intent_filter.ports,
        intent_filter.paths,
        intent_filter.path_prefixes,
        intent_filter.path_patterns,
    )
    if any(uri_fields) and uri is None:
        partial_reasons.append("Intent data URI is unavailable")
    elif uri is not None:
        field_rules = (
            (intent_filter.schemes, uri.scheme, "URI scheme"),
            (intent_filter.hosts, uri.host, "URI host"),
            (intent_filter.ports, None if uri.port is None else str(uri.port), "URI port"),
        )
        for expected, actual, label in field_rules:
            if expected:
                if actual is None:
                    partial_reasons.append(f"{label} is unavailable")
                elif actual not in expected:
                    return IntentCorrelationStatus.UNMATCHED, f"{label} differs from the discovered component filter", []
        if intent_filter.paths:
            if uri.path is None:
                partial_reasons.append("URI path is unavailable")
            elif uri.path not in intent_filter.paths:
                return IntentCorrelationStatus.UNMATCHED, "URI path differs from the discovered component filter", []
        if intent_filter.path_prefixes:
            if uri.path is None:
                partial_reasons.append("URI path is unavailable")
            elif not any(uri.path.startswith(prefix) for prefix in intent_filter.path_prefixes):
                return IntentCorrelationStatus.UNMATCHED, "URI path prefix differs from the discovered component filter", []
        if intent_filter.path_patterns:
            partial_reasons.append("Android PatternMatcher semantics require a separate runtime verification")
    if intent_filter.mime_types:
        if observation.mime_type is None:
            partial_reasons.append("Intent MIME type is unavailable")
        elif observation.mime_type not in intent_filter.mime_types:
            return IntentCorrelationStatus.UNMATCHED, "MIME type differs from the discovered component filter", []
    if partial_reasons:
        return IntentCorrelationStatus.PARTIAL_MATCH, "; ".join(partial_reasons), partial_reasons
    return IntentCorrelationStatus.MATCHED, "The runtime Intent matches every discovered component filter dimension", []


def correlate_observation(
    surface: IntentDiscoveryResult | None,
    observation: IntentObservationPayload,
    *,
    observation_id: str | None,
    evidence_refs: list[str],
) -> IntentSurfaceCorrelation:
    limitations = ["Surface correlation does not establish a vulnerability"]
    if observation.delivery_stage == IntentDeliveryStage.CURRENT_STATE:
        limitations.append("A current-state snapshot does not prove a new Intent delivery")
    if surface is None:
        return _result(
            IntentCorrelationStatus.INSUFFICIENT_EVIDENCE,
            observation,
            observation_id,
            evidence_refs,
            "No Phase 3B-1 Surface result was supplied for correlation",
            limitations=limitations,
        )
    target_package = observation.intent_target_package
    if target_package is None:
        return _result(
            IntentCorrelationStatus.INSUFFICIENT_EVIDENCE,
            observation,
            observation_id,
            evidence_refs,
            "The Intent destination package is unknown; a class name alone cannot establish a package-scoped Surface match",
            limitations=limitations + ["Intent destination package evidence is unavailable"],
        )
    if target_package != surface.package_name:
        return _result(
            IntentCorrelationStatus.UNMATCHED,
            observation,
            observation_id,
            evidence_refs,
            "The Intent destination package differs from the discovered Surface package",
            candidate_component_ids=[],
            candidate_route_ids=[],
            limitations=limitations + ["No component or Route from another package was correlated"],
        )
    target = observation.target_component
    if target is None:
        return _result(
            IntentCorrelationStatus.INSUFFICIENT_EVIDENCE,
            observation,
            observation_id,
            evidence_refs,
            "The runtime target component is unknown; no unique Surface attribution is possible",
            limitations=limitations,
        )
    components = [
        item for item in surface.components
        if item.package_name == target_package and item.component_name == target
    ]
    if not components:
        return _result(
            IntentCorrelationStatus.UNMATCHED,
            observation,
            observation_id,
            evidence_refs,
            "The runtime target component is absent from the discovered Surface",
            candidate_component_ids=[],
            limitations=limitations,
        )
    component = components[0]
    routes = [item for item in surface.deep_links if item.component_id == component.component_id]
    if routes:
        evaluations = [(_route_match(route, observation), route) for route in routes]
        matched = [route for (status, _, _), route in evaluations if status == IntentCorrelationStatus.MATCHED]
        partial = [(reason, route, notes) for (status, reason, notes), route in evaluations if status == IntentCorrelationStatus.PARTIAL_MATCH]
        unmatched_reasons = [reason for (status, reason, _), _ in evaluations if status == IntentCorrelationStatus.UNMATCHED]
        if len(matched) == 1:
            return _result(
                IntentCorrelationStatus.MATCHED,
                observation,
                observation_id,
                evidence_refs,
                "The runtime Intent matches one discovered Deep Link Route",
                component_id=component.component_id,
                route_id=matched[0].route_id,
                candidate_component_ids=[component.component_id],
                limitations=limitations,
            )
        if len(matched) > 1:
            return _result(
                IntentCorrelationStatus.PARTIAL_MATCH,
                observation,
                observation_id,
                evidence_refs,
                "More than one discovered Route matches; a unique route is not selected arbitrarily",
                component_id=component.component_id,
                candidate_route_ids=[route.route_id for route in matched],
                candidate_component_ids=[component.component_id],
                limitations=limitations + ["Multiple route candidates prevent a unique Deep Link attribution"],
            )
        if partial:
            candidate_routes = [route for _, route, _ in partial]
            notes = list(dict.fromkeys(note for _, _, items in partial for note in items))
            unique = len(partial) == 1
            return _result(
                IntentCorrelationStatus.PARTIAL_MATCH,
                observation,
                observation_id,
                evidence_refs,
                partial[0][0] if unique else "More than one discovered Route has incomplete matching evidence",
                component_id=component.component_id,
                route_id=candidate_routes[0].route_id if unique else None,
                candidate_route_ids=[route.route_id for route in candidate_routes],
                candidate_component_ids=[component.component_id],
                limitations=limitations + notes + (
                    [] if unique else ["Multiple route candidates prevent a unique Deep Link attribution"]
                ),
            )
        return _result(
            IntentCorrelationStatus.UNMATCHED,
            observation,
            observation_id,
            evidence_refs,
            unmatched_reasons[0] if unmatched_reasons else "The runtime Intent does not match the discovered Deep Link Routes",
            component_id=component.component_id,
            candidate_route_ids=[route.route_id for _, route in evaluations],
            candidate_component_ids=[component.component_id],
            limitations=limitations,
        )

    # Component-level correlation is separate from Deep Link Route matching.
    filters = [item for item in components[0].intent_filters]
    if not filters:
        return _result(
            IntentCorrelationStatus.PARTIAL_MATCH,
            observation,
            observation_id,
            evidence_refs,
            "The target component is declared but has no discovered Intent Filter",
            component_id=component.component_id,
            candidate_component_ids=[component.component_id],
            limitations=limitations,
        )
    partial_filters: list[tuple[str, list[str]]] = []
    unmatched_reasons: list[str] = []
    for intent_filter in filters:
        status, reason, notes = _filter_match(intent_filter, observation)
        if status == IntentCorrelationStatus.MATCHED:
            return _result(
                IntentCorrelationStatus.MATCHED,
                observation,
                observation_id,
                evidence_refs,
                "The runtime Intent matches a discovered component filter; no Deep Link Route was declared",
                component_id=component.component_id,
                candidate_component_ids=[component.component_id],
                limitations=limitations,
            )
        if status == IntentCorrelationStatus.PARTIAL_MATCH:
            partial_filters.append((reason, notes))
        else:
            unmatched_reasons.append(reason)
    if partial_filters:
        reasons = list(dict.fromkeys(reason for reason, _ in partial_filters))
        notes = list(dict.fromkeys(note for _, items in partial_filters for note in items))
        return _result(
            IntentCorrelationStatus.PARTIAL_MATCH,
            observation,
            observation_id,
            evidence_refs,
            "; ".join(reasons),
            component_id=component.component_id,
            candidate_component_ids=[component.component_id],
            limitations=limitations + notes,
        )
    return _result(
        IntentCorrelationStatus.UNMATCHED,
        observation,
        observation_id,
        evidence_refs,
        unmatched_reasons[0] if unmatched_reasons else "No discovered component filter matches the runtime Intent action, categories or URI",
        component_id=component.component_id,
        candidate_component_ids=[component.component_id],
        limitations=limitations,
    )

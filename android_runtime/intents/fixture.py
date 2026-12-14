"""Closed registry for the in-process, non-exported test activities."""

from .candidate_models import IntentSecurityCandidate, IntentValidationInput
from .models import IntentComponentType, component_identifier

PACKAGE = "org.example.runtimefixture"
EXPLICIT = PACKAGE + ".EchoActivity"
LINK = PACKAGE + ".LinkActivity"
ACTION = "android.intent.action.VIEW"
CATEGORY = "android.intent.category.DEFAULT"
URI = "fixture://local.invalid/echo"
SCOPE = "SAME_PROCESS_FIXTURE_ONLY"


def fixture_kind(candidate: IntentSecurityCandidate, inputs: list[IntentValidationInput]) -> str | None:
    component = candidate.component_name
    if not (
        candidate.package_name == PACKAGE and component in (EXPLICIT, LINK)
        and candidate.component_type == IntentComponentType.ACTIVITY
        and candidate.component_id == component_identifier(PACKAGE, component, IntentComponentType.ACTIVITY)
        and candidate.correlation_status.value == "matched" and candidate.delivery_verified
        and candidate.analysis_status.value == "ANALYZED" and candidate.actions == [ACTION]
        and candidate.exported_status is not True and not candidate.permission_requirement
        and candidate.categories == [CATEGORY] and candidate.intent_surface_id
        and candidate.surface_task_ids == [candidate.intent_surface_id]
        and len(candidate.observation_task_ids) == 1 and candidate.observation_ids
        and candidate.surface_evidence_refs and candidate.observation_evidence_refs
        and not any(value for key, value in candidate.model_dump().items() if key.endswith("_truncated"))
    ):
        return None
    linked = component == LINK
    if linked:
        if (candidate.schemes, candidate.hosts, candidate.paths) != (["fixture"], ["local.invalid"], ["/echo"]):
            return None
        if len(candidate.route_ids) != 1:
            return None
    elif candidate.route_ids or candidate.schemes or candidate.hosts or candidate.paths:
        return None
    if [item.route_id for item in inputs if item.source == "SURFACE"] != candidate.route_ids:
        return None
    if [item.observation_id for item in inputs if item.source == "OBSERVATION"] != candidate.observation_ids:
        return None
    for item in inputs:
        data = item.data_uri
        if (item.action != ACTION or item.categories != [CATEGORY] or item.parameter_names
                or item.path_prefix or item.path_pattern or not data or data.redacted or data.truncated or data.port):
            return None
        if (data.scheme, data.host, data.path) != (("fixture", "local.invalid", "/echo") if linked else (None, None, None)):
            return None
        if data.uri != (URI if linked and item.source == "OBSERVATION" else None):
            return None
        if item.source == "OBSERVATION" and (
            not item.extras or item.extras.status != "COMPLETE" or item.extras.items or item.extras.total_count != 0
        ):
            return None
    return "DEEP_LINK" if linked else "EXPLICIT_ACTIVITY"

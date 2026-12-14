"""Discovered InsecureShop routes eligible for governed observation-only delivery."""

from __future__ import annotations

from dataclasses import dataclass
import re
from urllib.parse import quote

from .candidate_models import IntentSecurityCandidate, IntentValidationInput
from .models import IntentComponentType, component_identifier

SCOPE = "INSTALLED_APP_OBSERVATION_ONLY"
_ACTION_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,254}$")
_HOST_RE = re.compile(r"^[^\s/?#@]{1,255}$")


@dataclass(frozen=True)
class InstalledIntentRoute:
    kind: str
    action: str | None
    categories: tuple[str, ...]
    data_uri: str | None


def declared_data_uri(value: IntentValidationInput) -> str | None:
    data = value.data_uri
    if (data is None or data.uri is not None or data.redacted or data.truncated or data.port is not None
            or not data.scheme or not re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]{0,127}", data.scheme)
            or value.path_prefix or value.path_pattern or value.parameter_names):
        return None
    scheme = data.scheme.lower()
    host = data.host
    path = data.path
    if host is not None and not _HOST_RE.fullmatch(host):
        return None
    if path is not None and (not path.startswith("/") or any(char in path for char in "?#\x00\r\n")):
        return None
    if host:
        return f"{scheme}://{host}{quote(path, safe='/') if path else ''}"
    if path:
        return f"{scheme}:{quote(path, safe='/')}"
    return f"{scheme}:"


def installed_intent_kind(
    candidate: IntentSecurityCandidate,
    inputs: list[IntentValidationInput],
) -> InstalledIntentRoute | None:
    """Derive a route only from complete persisted Candidate/Plan evidence.

    No package-specific Activity, scheme, host or path is registered here.
    """
    component = candidate.component_name
    if not (
        candidate.package_name and component
        and candidate.component_type == IntentComponentType.ACTIVITY
        and candidate.component_id == component_identifier(candidate.package_name, component, IntentComponentType.ACTIVITY)
        and candidate.correlation_status.value in {"partial_match", "matched"}
        and candidate.analysis_status.value in {"NEEDS_REVIEW", "ANALYZED"}
        and candidate.intent_surface_id and candidate.surface_task_ids == [candidate.intent_surface_id]
        and candidate.surface_evidence_refs and candidate.evidence_refs
        and not any(value for key, value in candidate.model_dump().items() if key.endswith("_truncated"))
    ):
        return None
    surface = [item for item in inputs if item.source == "SURFACE"]
    observations = [item for item in inputs if item.source == "OBSERVATION"]
    if candidate.route_ids:
        if (len(candidate.route_ids) != 1 or len(surface) != 1 or observations
                or surface[0].route_id != candidate.route_ids[0]
                or surface[0].action not in candidate.actions
                or surface[0].categories is None
                or not _ACTION_RE.fullmatch(surface[0].action or "")):
            return None
        categories = surface[0].categories
        if (not categories or len(set(categories)) != len(categories)
                or any(not _ACTION_RE.fullmatch(item) for item in categories)
                or "android.intent.category.DEFAULT" not in categories):
            return None
        uri = declared_data_uri(surface[0])
        if uri is None:
            return None
        return InstalledIntentRoute("DEEP_LINK", surface[0].action, tuple(categories), uri)
    if observations or surface:
        # Observation-only explicit Candidates remain usable when their values
        # are complete and consistent, but no observed URI is promoted to a
        # declared Deep Link.
        for item in observations:
            if item.data_uri is None or item.data_uri.uri is not None:
                return None
    actions = candidate.actions or []
    if len(actions) > 1:
        # Explicit delivery does not select a filter; no action is safer than
        # choosing one of several unrelated declared filters arbitrarily.
        actions = []
    if actions and not _ACTION_RE.fullmatch(actions[0]):
        return None
    categories = (candidate.categories or []) if actions else []
    if len(set(categories)) != len(categories) or any(not _ACTION_RE.fullmatch(item) for item in categories):
        return None
    return InstalledIntentRoute("EXPLICIT_ACTIVITY", actions[0] if actions else None, tuple(categories), None)

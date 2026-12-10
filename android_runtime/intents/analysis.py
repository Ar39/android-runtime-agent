"""Normalize and correlate passive Intent Observations without executing work."""

from __future__ import annotations

from pydantic import ValidationError

from ..tasks.models import TaskObservation
from .correlation import correlate_observation
from .models import IntentDiscoveryResult, IntentObservationPayload


def analyze_intent_observations(
    observations: list[TaskObservation],
    surface: IntentDiscoveryResult | None,
    *,
    task_id: str,
) -> dict:
    correlations = []
    limitations: list[str] = []
    event_count = 0
    for observation in observations:
        payload = observation.data.get("payload", observation.data)
        if not isinstance(payload, dict):
            continue
        message_type = payload.get("type")
        if message_type == "intent_observation":
            event_count += 1
            try:
                event = IntentObservationPayload.model_validate(payload)
            except ValidationError as exc:
                limitations.append(f"An Intent Observation payload was invalid and was not correlated: {type(exc).__name__}")
                continue
            evidence_refs = list(dict.fromkeys([
                *event.evidence_refs,
                *([observation.evidence_ref] if observation.evidence_ref else []),
                f"task://{task_id}/result",
            ]))
            correlations.append(correlate_observation(
                surface,
                event,
                observation_id=observation.observation_id,
                evidence_refs=evidence_refs,
            ))
        elif message_type == "intent_monitor_ready":
            if payload.get("ready") is not True:
                limitations.append("One or more requested Intent Hooks were unavailable; observation coverage is partial")
            for error in payload.get("errors") or []:
                if isinstance(error, dict):
                    limitations.append(f"Hook {error.get('hook', 'unknown')} unavailable: {error.get('error', 'unknown error')}")
        elif message_type == "intent_observation_limitation":
            reason = payload.get("reason") or payload.get("error") or "Instrumentation limitation"
            limitations.append(str(reason))
    return {
        "observation_count": event_count,
        "correlations": [item.model_dump(mode="json") for item in correlations],
        "limitations": list(dict.fromkeys(limitations)),
    }

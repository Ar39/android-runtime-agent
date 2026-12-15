"""Independent Bridge registration/removal lifecycle verification from raw Evidence."""

from __future__ import annotations

from ..webview_assessment.models import verified_identity_errors
from .models import WebViewValidationPlan, WebViewValidationResult

INTERFACE_HOOKS = {"WebView.addJavascriptInterface", "WebView.removeJavascriptInterface"}


def verify_bridge_registration(verified: dict, *, assessment_id: str, candidate_id: str,
                               plan: WebViewValidationPlan, source="SIMULATED") -> WebViewValidationResult:
    observations = []
    limitations = []
    checks = {
        "independent_identity_valid": not verified_identity_errors(verified.get("identity")),
        "raw_evidence_chain_complete": verified.get("chain_complete") is True,
        "evidence_refs_unique": True,
        "interface_hooks_installed": INTERFACE_HOOKS <= set(verified.get("installed_hooks") or []),
        "registration_removal_binding_valid": True,
        "registration_removal_temporal_valid": True,
        "no_cross_webview_activity_or_dispatch": True,
    }
    refs = []
    registrations = {}
    valid_pairs = 0
    for instance in verified.get("instances") or []:
        wid, aid = instance["webview_instance_id"], instance["activity_instance_id"]
        navigations = list(instance.get("navigations") or [])
        for event in instance.get("interfaces") or []:
            observations.append(event)
            refs.append(event.evidence_ref)
            if (event.webview_instance_id != wid or event.activity_instance_id != aid
                    or event.dispatch_id != plan.target_binding.dispatch_id):
                checks["no_cross_webview_activity_or_dispatch"] = False
                checks["registration_removal_binding_valid"] = False
                limitations.append("Interface event identity differs from its WebView/Activity/Dispatch")
                continue
            name = event.interface_name
            key = (wid, aid, event.dispatch_id, name)
            if event.interface_event == "REGISTERED":
                if key in registrations:
                    checks["registration_removal_binding_valid"] = False
                    limitations.append(f"Duplicate active registration for {name}")
                    continue
                registrations[key] = event
                # Navigation Context must predate registration and share instance.
                context = [item for item in navigations if item.event_monotonic_ms < event.event_monotonic_ms]
                if context:
                    observations.append(context[-1])
                    refs.append(context[-1].evidence_ref)
            elif event.interface_event == "REMOVED":
                registered = registrations.get(key)
                if registered is None:
                    checks["registration_removal_binding_valid"] = False
                    limitations.append(f"Removal {name} has no prior registration in the same WebView/Activity/Dispatch")
                    continue
                if (event.event_monotonic_ms <= registered.event_monotonic_ms
                        or event.timestamp < registered.timestamp):
                    checks["registration_removal_temporal_valid"] = False
                    limitations.append(f"Removal {name} is not strictly after registration")
                    continue
                valid_pairs += 1
    if len(refs) != len(set(refs)):
        checks["evidence_refs_unique"] = False
        limitations.append("Duplicate Interface/Navigation Evidence Reference")
    if not checks["independent_identity_valid"] or not checks["raw_evidence_chain_complete"]:
        status = "BLOCKED"
    elif not checks["interface_hooks_installed"]:
        status = "UNSUPPORTED"
        limitations.append("Required add/removeJavascriptInterface Hook is not installed")
    elif not checks["registration_removal_binding_valid"] or not checks["registration_removal_temporal_valid"] or not checks["evidence_refs_unique"]:
        status = "BLOCKED"
    elif valid_pairs:
        status = "VERIFIED"
    elif registrations:
        status = "NEED_MORE_EVIDENCE"
        limitations.append("Registration was observed without a verified removal; lifecycle is incomplete")
    else:
        status = "NOT_REPRODUCED"
        limitations.append("No Bridge registration/removal event was observed in the governed observation window")
    limitations.append("Only Bridge registration boundary is assessed; no Bridge invocation, JavaScript execution or exploitability was tested")
    artifact = plan.registered_script_artifact.model_copy(update={
        "execution_id": verified.get("identity", {}).get("execution_id")})
    return WebViewValidationResult(
        assessment_id=assessment_id, candidate_id=candidate_id, plan_id=plan.plan_id,
        validation_capability=plan.validation_capability, status=status, target=plan.target_binding,
        script_artifact=artifact, observations=observations, evidence_refs=list(dict.fromkeys(refs)),
        verification_checks=checks, limitations=list(dict.fromkeys(limitations)), source=source,
    )

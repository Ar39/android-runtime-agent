"""Independent Bridge registration/removal lifecycle verification from raw Evidence."""

from __future__ import annotations

from ..webview_assessment.models import verified_identity_errors
from .models import ArtifactBinding, WebViewValidationCandidate, WebViewValidationPlan, WebViewValidationResult

INTERFACE_HOOKS = {"WebView.addJavascriptInterface", "WebView.removeJavascriptInterface"}


def _candidate_identity_errors(candidate, *, assessment_id, candidate_id, plan, identity, context, correlation):
    """Validate the complete Candidate chain without confusing source and runtime identities."""
    if candidate is None:
        return ["Candidate identity binding failed: Candidate is missing"]

    def field(name):
        return getattr(candidate, name, None)

    target = plan.target_binding
    bindings = (
        ("candidate_id", (candidate_id, plan.candidate_id, field("candidate_id"))),
        ("assessment_id", (assessment_id, field("assessment_id"))),
        ("execution_id", (field("execution_id"), identity.get("execution_id"),
                          context.get("execution_id"), correlation.execution_id)),
        ("device_id", (field("device_id"), target.device_id,
                       identity.get("device_id"), context.get("device_id"))),
        ("package_name", (field("package_name"), target.package_name,
                          identity.get("package_name"), context.get("package_name"))),
        ("apk_sha256", (field("apk_sha256"), target.apk_sha256,
                        identity.get("apk_sha256"), context.get("apk_sha256"))),
        # Runtime selectors are distinct from the Assessment Candidate/Plan identifiers.
        ("runtime_candidate_id", (field("runtime_candidate_id"), plan.runtime_candidate_id,
                                  identity.get("candidate_id"))),
        ("runtime_plan_id", (field("runtime_plan_id"), plan.runtime_plan_id, identity.get("plan_id"))),
        # These legacy Candidate instance fields are source Assessment provenance.
        ("source_webview_instance_id", (field("source_webview_instance_id"), field("webview_instance_id"),
                                        correlation.source_webview_instance_id)),
        ("source_activity_instance_id", (field("source_activity_instance_id"), field("activity_instance_id"),
                                         correlation.source_activity_instance_id)),
    )
    errors = []
    for name, values in bindings:
        if any(not isinstance(value, str) or not value for value in values):
            errors.append(f"Candidate identity binding failed: {name} is missing or is not a non-empty string")
        elif len(set(values)) != 1:
            errors.append(f"Candidate identity binding failed: {name} does not match its Plan/Runtime/Correlation binding")
    return errors


def _independently_matching_webviews(verified: dict, plan: WebViewValidationPlan):
    """Compute candidates solely from the complete current Runtime Evidence."""
    target = plan.target_binding
    identity = verified.get("identity") or {}
    context = verified.get("execution_context") or {}
    if (identity.get("execution_id") != context.get("execution_id")
            or identity.get("dispatch_id") != target.dispatch_id
            or context.get("dispatch_id") != target.dispatch_id
            or context.get("process_identity") != target.process_identity):
        return []
    matched = []
    instances = verified.get("instances") or []
    if plan.file_access_fixture is not None:
        instances = [item for item in instances
                     if item.get("controlled_fixture_id") == plan.file_access_fixture.fixture_id]
    for instance in instances:
        wid = instance.get("webview_instance_id")
        aid = instance.get("activity_instance_id")
        if not isinstance(wid, str) or not wid or not isinstance(aid, str) or not aid:
            continue
        has_current_activity_ownership = any(
            binding.get("activity_instance_id") == aid
            and binding.get("dispatch_id") == target.dispatch_id
            and binding.get("activity_class") == plan.activity_class
            and binding.get("lifecycle") in {"CREATED", "NEW_INTENT", "STARTED", "RESUMED", "PAUSED", "STOPPED"}
            for binding in verified.get("activity_bindings") or []
        )
        if has_current_activity_ownership:
            matched.append((wid, aid))
    return matched


def verify_bridge_registration(verified: dict, *, assessment_id: str, candidate_id: str,
                               plan: WebViewValidationPlan, source="SIMULATED", correlation=None,
                               candidate: WebViewValidationCandidate | None = None) -> WebViewValidationResult:
    observations = []
    limitations = []
    identity = verified.get("identity") or {}
    context = verified.get("execution_context") or {}
    plan_identity_valid = bool(
        plan.candidate_id == candidate_id
        and plan.runtime_validation_id == identity.get("validation_id")
        and plan.runtime_candidate_id == identity.get("candidate_id")
        and plan.runtime_plan_id == identity.get("plan_id")
    )
    target = plan.target_binding
    target_context_valid = all((
        target.device_id == identity.get("device_id") == context.get("device_id"),
        target.package_name == identity.get("package_name") == context.get("package_name"),
        target.apk_sha256 == identity.get("apk_sha256") == context.get("apk_sha256"),
        target.session_id == identity.get("session_id") == context.get("session_id"),
        target.process_identity == context.get("process_identity"),
        target.dispatch_id == identity.get("dispatch_id") == context.get("dispatch_id"),
    ))
    artifact = plan.registered_script_artifact
    artifact_context_valid = bool(
        artifact.artifact_id == identity.get("script_artifact_id") == context.get("script_artifact_id")
        and artifact.script_hash == identity.get("script_hash") == context.get("script_hash")
        and context.get("execution_id") == identity.get("execution_id")
        and context.get("task_id") == identity.get("task_id")
        and (artifact.execution_id is None or artifact.execution_id == context.get("execution_id"))
        and verified.get("checks", {}).get("artifact_hash_valid") is True
        and verified.get("checks", {}).get("execution_source_hash_valid") is True
    )
    authorization_valid = bool(
        context.get("authorization_level") == "ACTIVE_VALIDATION"
        and context.get("approval_provenance") == "TRUSTED_OPERATOR_CONSOLE"
        and "INTENT_DELIVERY_PROBE" in (context.get("runtime_capabilities") or [])
        and "JAVA_HOOK" in (context.get("evidence_capabilities") or [])
    )
    checks = {
        "independent_identity_valid": not verified_identity_errors(identity),
        "plan_identity_binding_valid": plan_identity_valid,
        "target_context_binding_valid": target_context_valid,
        "artifact_execution_binding_valid": artifact_context_valid,
        "authorization_scope_valid": authorization_valid,
        "runtime_webview_correlation_valid": False,
        "independent_unique_webview_valid": False,
        "source_assessment_identity_valid": False,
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
    instances = list(verified.get("instances") or [])
    independent_matches = _independently_matching_webviews(verified, plan)
    independent_match_ids = [wid for wid, _aid in independent_matches]
    checks["independent_unique_webview_valid"] = len(independent_matches) == 1
    if len(independent_matches) > 1:
        limitations.append(f"Independent Runtime Evidence has {len(independent_matches)} matching WebViews; uniqueness is not proven")
    if correlation is not None:
        required_ids = (
            correlation.source_webview_instance_id, correlation.source_activity_instance_id,
            correlation.current_webview_instance_id, correlation.current_activity_instance_id,
            correlation.execution_id, correlation.dispatch_id,
        )
        ids_valid = all(isinstance(value, str) and value for value in required_ids)
        checks["runtime_webview_correlation_valid"] = bool(
            correlation.status == "VERIFIED" and ids_valid
            and correlation.execution_id == identity.get("execution_id") == context.get("execution_id")
            and correlation.dispatch_id == identity.get("dispatch_id") == plan.target_binding.dispatch_id
            and len(independent_matches) == 1
            and (correlation.current_webview_instance_id, correlation.current_activity_instance_id) == independent_matches[0]
        )
        candidate_errors = _candidate_identity_errors(
            candidate, assessment_id=assessment_id, candidate_id=candidate_id, plan=plan,
            identity=identity, context=context, correlation=correlation,
        )
        checks["source_assessment_identity_valid"] = not candidate_errors
        limitations.extend(candidate_errors)
        instances = [item for item in instances
                     if item.get("webview_instance_id") == correlation.current_webview_instance_id
                     and item.get("activity_instance_id") == correlation.current_activity_instance_id]
        current_activity_valid = any(
            item.get("activity_instance_id") == correlation.current_activity_instance_id
            and item.get("dispatch_id") == correlation.dispatch_id
            and item.get("activity_class") == plan.activity_class
            and item.get("lifecycle") in {"CREATED", "NEW_INTENT", "STARTED", "RESUMED", "PAUSED", "STOPPED"}
            for item in verified.get("activity_bindings") or []
        )
        checks["runtime_webview_correlation_valid"] = bool(
            checks["runtime_webview_correlation_valid"] and len(instances) == 1 and current_activity_valid)
    else:
        limitations.append("A validated Runtime WebView Correlation is mandatory for Bridge Evidence")
    for instance in instances:
        wid, aid = instance["webview_instance_id"], instance["activity_instance_id"]
        navigations = list(instance.get("navigations") or [])
        events = sorted(instance.get("interfaces") or [],
                        key=lambda item: (item.event_monotonic_ms, item.timestamp))
        for event in events:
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
                navigation_context = [item for item in navigations if item.event_monotonic_ms < event.event_monotonic_ms]
                if navigation_context:
                    observations.append(navigation_context[-1])
                    refs.append(navigation_context[-1].evidence_ref)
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
                registrations.pop(key, None)
                valid_pairs += 1
    if len(refs) != len(set(refs)):
        checks["evidence_refs_unique"] = False
        limitations.append("Duplicate Interface/Navigation Evidence Reference")
    if (not checks["independent_identity_valid"] or not checks["raw_evidence_chain_complete"]
            or not checks["plan_identity_binding_valid"] or not checks["target_context_binding_valid"]
            or not checks["artifact_execution_binding_valid"] or not checks["authorization_scope_valid"]
            or not checks["source_assessment_identity_valid"]):
        status = "BLOCKED"
    elif correlation is None:
        status = "BLOCKED"
    elif len(independent_matches) > 1:
        status = "NEED_MORE_EVIDENCE"
    elif not checks["runtime_webview_correlation_valid"]:
        status = "BLOCKED"
    elif not checks["interface_hooks_installed"]:
        status = "UNSUPPORTED"
        limitations.append("Required add/removeJavascriptInterface Hook is not installed")
    elif not all(checks.values()):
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
    # Report the actual execution Artifact only after independent comparison;
    # never copy an Execution ID onto a Plan Artifact to manufacture a match.
    artifact = ArtifactBinding(
        artifact_id=context.get("script_artifact_id") or artifact.artifact_id,
        script_hash=context.get("script_hash") or artifact.script_hash,
        execution_id=context.get("execution_id"),
    )
    return WebViewValidationResult(
        assessment_id=assessment_id, candidate_id=candidate_id, plan_id=plan.plan_id,
        validation_capability=plan.validation_capability, status=status, target=plan.target_binding,
        script_artifact=artifact, observations=observations, evidence_refs=list(dict.fromkeys(refs)),
        verification_checks=checks, limitations=list(dict.fromkeys(limitations)), source=source,
    )

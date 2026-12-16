"""Independent Canary-only WebView File Access Boundary verification."""

from __future__ import annotations

from datetime import datetime
import hashlib
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit

from ..active.models import (
    FILE_ACCESS_CANARY_CONTENT, FILE_ACCESS_CONTENT_AUTHORITY, FileAccessScenario,
)
from ..webview_assessment.models import verified_identity_errors
from .bridge import _candidate_identity_errors, _independently_matching_webviews
from .models import (
    ArtifactBinding, FileAccessBoundaryResult, FileAccessEvidence, RuntimeWebViewCorrelation,
    WebViewValidationCandidate, WebViewValidationPlan,
)

CANARY_SHA256 = hashlib.sha256(FILE_ACCESS_CANARY_CONTENT.encode()).hexdigest()
REQUIRED_SETTINGS = (
    "javaScriptEnabled", "allowFileAccess", "allowContentAccess",
    "allowFileAccessFromFileURLs", "allowUniversalAccessFromFileURLs",
)


def _policy(fixture):
    scenario = fixture.scenario
    expected = {
        FileAccessScenario.SAME_ORIGIN: "ACCESS_ALLOWED",
        FileAccessScenario.CONTENT_URI: "ACCESS_ALLOWED",
        FileAccessScenario.CONFIG_ENABLED_NO_ACCESS: "NO_ACCESS_EXPECTED",
    }.get(scenario, "ACCESS_DENIED")
    settings = {
        "javaScriptEnabled": True,
        "allowFileAccess": scenario not in {FileAccessScenario.CONTENT_URI, FileAccessScenario.CONFIG_DISABLED_DENIED},
        "allowContentAccess": scenario in {FileAccessScenario.CONTENT_URI, FileAccessScenario.CONFIG_ENABLED_NO_ACCESS},
        "allowFileAccessFromFileURLs": scenario in {FileAccessScenario.SAME_ORIGIN, FileAccessScenario.CONFIG_ENABLED_NO_ACCESS},
        "allowUniversalAccessFromFileURLs": scenario == FileAccessScenario.CONFIG_ENABLED_NO_ACCESS,
    }
    return expected, settings


def _expected_resource(fixture):
    if fixture.scenario == FileAccessScenario.CONFIG_ENABLED_NO_ACCESS:
        return None, None, None
    if fixture.scenario == FileAccessScenario.CONTENT_URI:
        resource = f"content://{FILE_ACCESS_CONTENT_AUTHORITY}/{fixture.fixture_id}/canary.txt"
        return resource, "https://phase3f2.invalid", f"content://{FILE_ACCESS_CONTENT_AUTHORITY}"
    return None, None, None


def _file_origins(fixture, resource_uri, package_name):
    if not isinstance(resource_uri, str):
        return None
    parsed = urlsplit(resource_uri)
    path = unquote(parsed.path)
    if parsed.scheme != "file" or parsed.netloc or parsed.query or parsed.fragment or path != parsed.path:
        return None
    marker = f"/cache/phase3f2/{fixture.fixture_id}/"
    package_roots = (f"/data/user/0/{package_name}", f"/data/data/{package_name}")
    if not any(path.startswith(root + marker) for root in package_roots):
        return None
    if marker not in path or ".." in PurePosixPath(path).parts:
        return None
    root, relative = path.split(marker, 1)
    directory = "source" if fixture.scenario == FileAccessScenario.SAME_ORIGIN else "target"
    if relative != f"{directory}/canary.txt":
        return None
    base = f"file://{root}{marker.rstrip('/')}"
    source = f"{base}/source"
    target = f"{base}/{directory}"
    return source, target


def _configuration(instance):
    values = {name: None for name in REQUIRED_SETTINGS}
    complete = bool(instance)
    if not instance:
        return values, False
    for name in REQUIRED_SETTINGS:
        matches = [item for item in instance.get("properties") or [] if item.property == name]
        if len(matches) != 1 or matches[0].collection_status != "OBSERVED" or type(matches[0].observed_value) is not bool:
            complete = False
        else:
            values[name] = matches[0].observed_value
    return values, complete


def verify_file_access_boundary(
    verified: dict, *, assessment_id: str, candidate_id: str, plan: WebViewValidationPlan,
    correlation: RuntimeWebViewCorrelation | None, candidate: WebViewValidationCandidate | None,
    source="SIMULATED",
) -> FileAccessBoundaryResult:
    identity = verified.get("identity") or {}
    context = verified.get("execution_context") or {}
    target = plan.target_binding
    fixture = plan.file_access_fixture
    expected_access, expected_settings = _policy(fixture) if fixture is not None else ("NO_ACCESS_EXPECTED", {})
    artifact = plan.registered_script_artifact
    matches = _independently_matching_webviews(verified, plan)
    selected = matches[0] if len(matches) == 1 else None
    correlation_valid = bool(
        correlation is not None and correlation.status == "VERIFIED" and selected is not None
        and correlation.execution_id == identity.get("execution_id") == context.get("execution_id")
        and correlation.dispatch_id == identity.get("dispatch_id") == target.dispatch_id
        and (correlation.current_webview_instance_id, correlation.current_activity_instance_id) == selected
    )
    candidate_errors = (
        _candidate_identity_errors(candidate, assessment_id=assessment_id, candidate_id=candidate_id,
                                   plan=plan, identity=identity, context=context, correlation=correlation)
        if correlation is not None else ["Candidate identity binding failed: Runtime Correlation is missing"]
    )
    configuration, configuration_complete = _configuration(
        next((item for item in verified.get("instances") or []
              if selected and (item.get("webview_instance_id"), item.get("activity_instance_id")) == selected), None)
    )
    checks = {
        "independent_identity_valid": not verified_identity_errors(identity),
        "candidate_identity_valid": not candidate_errors,
        "plan_identity_binding_valid": bool(
            plan.validation_capability == "WEBVIEW_FILE_ACCESS_BOUNDARY_VALIDATION"
            and plan.candidate_id == candidate_id and plan.runtime_validation_id == identity.get("validation_id")
            and plan.runtime_candidate_id == identity.get("candidate_id") and plan.runtime_plan_id == identity.get("plan_id")
        ),
        "target_context_binding_valid": all((
            target.device_id == identity.get("device_id") == context.get("device_id"),
            target.package_name == identity.get("package_name") == context.get("package_name"),
            target.apk_sha256 == identity.get("apk_sha256") == context.get("apk_sha256"),
            target.session_id == identity.get("session_id") == context.get("session_id"),
            target.process_identity == context.get("process_identity"),
            target.dispatch_id == identity.get("dispatch_id") == context.get("dispatch_id"),
            type(context.get("pid")) is int and context.get("pid") > 0,
        )),
        "artifact_execution_binding_valid": bool(
            artifact.artifact_id == identity.get("script_artifact_id") == context.get("script_artifact_id")
            and artifact.script_hash == identity.get("script_hash") == context.get("script_hash")
            and context.get("execution_id") == identity.get("execution_id")
            and context.get("task_id") == identity.get("task_id")
            and (artifact.execution_id is None or artifact.execution_id == context.get("execution_id"))
            and verified.get("checks", {}).get("artifact_hash_valid") is True
            and verified.get("checks", {}).get("execution_source_hash_valid") is True
        ),
        "authorization_scope_valid": bool(
            context.get("authorization_level") == "ACTIVE_VALIDATION"
            and context.get("approval_provenance") == "TRUSTED_OPERATOR_CONSOLE"
            and "WEBVIEW_FILE_ACCESS_VALIDATION" in (context.get("runtime_capabilities") or [])
            and "JAVA_HOOK" in (context.get("evidence_capabilities") or [])
        ),
        "runtime_webview_correlation_valid": correlation_valid,
        "independent_unique_webview_valid": len(matches) == 1,
        "fixture_binding_valid": bool(
            fixture is not None and context.get("file_access_fixture") == fixture.model_dump(mode="json")
        ),
        "current_configuration_complete": configuration_complete,
        "current_configuration_matches_fixture": bool(
            configuration_complete and configuration == expected_settings
        ),
        "raw_evidence_chain_complete": verified.get("chain_complete") is True,
        "file_event_identity_valid": True,
        "file_event_temporal_valid": True,
        "source_origin_valid": True,
        "target_origin_valid": True,
        "evidence_refs_unique": True,
        "fixture_completed": False,
    }
    limitations = list(candidate_errors)
    if len(matches) > 1:
        limitations.append("Independent Runtime Evidence contains multiple matching WebViews")
    events = list(verified.get("file_access_events") or [])
    observations = []
    refs = []
    attempts = []
    natives = []
    callbacks = []
    completes = []
    expected_resource, expected_source, expected_target = _expected_resource(fixture) if fixture else (None, None, None)
    if fixture is not None and fixture.scenario != FileAccessScenario.CONFIG_ENABLED_NO_ACCESS:
        origins = _file_origins(fixture, events[0].get("resource_uri"), target.package_name) if events else None
        if fixture.scenario == FileAccessScenario.CONTENT_URI:
            origins = (expected_source, expected_target)
        if events and origins is None:
            checks["target_origin_valid"] = False
            limitations.append("Fixture resource URI is outside the authorized Canary scope")
        elif events and fixture.scenario != FileAccessScenario.CONTENT_URI:
            expected_source, expected_target = origins
            expected_resource = events[0].get("resource_uri")

    for event in events:
        kind = event.get("type")
        if kind == "file_access_attempt":
            attempts.append(event)
        elif kind == "file_access_native_observation":
            natives.append(event)
        elif kind == "file_access_callback":
            callbacks.append(event)
        elif kind == "file_access_fixture_complete":
            completes.append(event)
        else:
            checks["file_event_identity_valid"] = False
            continue
        ref = event.get("evidence_ref")
        refs.append(ref)
        if selected is None:
            if (not isinstance(event.get("webview_instance_id"), str)
                    or not isinstance(event.get("activity_instance_id"), str)):
                checks["file_event_identity_valid"] = False
            continue
        common_valid = all((
            event.get("fixture_id") == fixture.fixture_id if fixture else False,
            event.get("scenario") == fixture.scenario.value if fixture else False,
            event.get("dispatch_id") == target.dispatch_id,
            event.get("webview_instance_id") == selected[0],
            event.get("activity_instance_id") == selected[1],
            event.get("access_type") in {"FILE", "CONTENT"},
            event.get("access_type") == ("CONTENT" if fixture and fixture.scenario == FileAccessScenario.CONTENT_URI else "FILE"),
            isinstance(identity.get("execution_id"), str),
            type(context.get("pid")) is int and context.get("pid") > 0,
            isinstance(ref, str) and ref.startswith(f"script://{identity.get('execution_id')}/message/"),
            type(event.get("event_monotonic_ms")) is int,
            kind != "file_access_attempt" or event.get("access_attempted") is True,
            kind != "file_access_native_observation" or event.get("native_result") in {"ALLOWED", "DENIED"},
            kind != "file_access_callback" or event.get("callback_status") in {"LOADED", "DENIED", "ERROR"},
            kind != "file_access_native_observation" or event.get("hook") == (
                "android.content.ContentResolver.openInputStream"
                if fixture and fixture.scenario == FileAccessScenario.CONTENT_URI else "java.io.FileInputStream"),
            kind != "file_access_native_observation" or event.get("method") == (
                "openInputStream" if fixture and fixture.scenario == FileAccessScenario.CONTENT_URI else "$init"),
        ))
        if not common_valid:
            checks["file_event_identity_valid"] = False
            limitations.append("File Access Evidence has a cross-Fixture, Execution, Dispatch or WebView identity")
            continue
        content_hash = event.get("observed_content_hash")
        if content_hash is not None and (
                not isinstance(content_hash, str) or len(content_hash) != 64
                or any(character not in "0123456789abcdef" for character in content_hash)):
            checks["file_event_identity_valid"] = False
            limitations.append("Observed Canary content hash has an invalid format")
            continue
        if kind != "file_access_fixture_complete" or fixture.scenario != FileAccessScenario.CONFIG_ENABLED_NO_ACCESS:
            resource_valid = event.get("resource_uri") == expected_resource
            source_valid = event.get("source_origin") == expected_source
            target_valid = event.get("target_origin") == expected_target
            checks["target_origin_valid"] = checks["target_origin_valid"] and resource_valid and target_valid
            checks["source_origin_valid"] = checks["source_origin_valid"] and source_valid
            if not resource_valid or not source_valid or not target_valid:
                limitations.append("File Access Evidence resource or Origin differs from the authorized Fixture")
        try:
            timestamp = datetime.fromisoformat(str(event.get("timestamp")).replace("Z", "+00:00"))
        except (ValueError, TypeError):
            checks["file_event_identity_valid"] = False
            continue
        native_result = event.get("native_result")
        callback_status = event.get("callback_status")
        access_result = {
            "file_access_attempt": "ATTEMPTED",
            "file_access_native_observation": "ALLOWED" if native_result == "ALLOWED" else "DENIED" if native_result == "DENIED" else "ERROR",
            "file_access_callback": "ATTEMPTED",
            "file_access_fixture_complete": "NOT_OBSERVED",
        }[kind]
        observations.append(FileAccessEvidence(
            evidence_id="FAE_" + hashlib.sha256(f"{ref}:{kind}".encode()).hexdigest()[:24],
            evidence_ref=ref, execution_id=identity["execution_id"], dispatch_id=target.dispatch_id,
            device_id=target.device_id, package_name=target.package_name, apk_sha256=target.apk_sha256,
            session_id=target.session_id, process_id=context["pid"], process_identity=target.process_identity,
            candidate_id=candidate_id, plan_id=plan.plan_id, runtime_candidate_id=plan.runtime_candidate_id,
            runtime_plan_id=plan.runtime_plan_id, script_artifact_id=artifact.artifact_id,
            runtime_webview_instance_id=selected[0], runtime_activity_instance_id=selected[1],
            fixture_id=fixture.fixture_id, scenario=fixture.scenario.value,
            resource_uri=event.get("resource_uri"), source_origin=event.get("source_origin"),
            target_origin=event.get("target_origin"), access_type=event.get("access_type"),
            access_attempted=kind != "file_access_fixture_complete",
            access_observed=kind == "file_access_native_observation", access_result=access_result,
            observed_content_hash=content_hash, timestamp=timestamp,
            event_monotonic_ms=event["event_monotonic_ms"],
            confidence="HIGH" if kind == "file_access_native_observation" else "MEDIUM",
            limitations=["A JavaScript callback alone does not prove resource access"] if kind == "file_access_callback" else [],
        ))

    checks["evidence_refs_unique"] = bool(len(refs) == len(set(refs)) and None not in refs)
    checks["fixture_completed"] = len(completes) == 1
    no_access = fixture is not None and fixture.scenario == FileAccessScenario.CONFIG_ENABLED_NO_ACCESS
    expected_counts = (0 if no_access else 1, 0 if no_access else 1, 0 if no_access else 1, 1)
    actual_counts = (len(attempts), len(natives), len(callbacks), len(completes))
    # Missing behavior is an evidence gap; duplicate/contradictory events are invalid Evidence.
    if any(actual > expected for actual, expected in zip(actual_counts, expected_counts)):
        checks["file_event_temporal_valid"] = False
        limitations.append("Duplicate or unexpected File Access events were observed")
    ordered = attempts + natives + callbacks + completes
    if any(type(item.get("message_index")) is not int for item in ordered):
        checks["file_event_temporal_valid"] = False
    if attempts and selected is not None:
        attempt = attempts[0]
        navigation_urls = [
            item.observed_value for item in (next((value for value in verified.get("instances") or []
                if selected and (value.get("webview_instance_id"), value.get("activity_instance_id")) == selected), {}) or {}).get("navigations") or []
            if type(item.event_monotonic_ms) is int and item.event_monotonic_ms < attempt["event_monotonic_ms"]
        ]
        source_url = (expected_source + "/page.html"
                      if expected_source is not None and fixture and fixture.scenario != FileAccessScenario.CONTENT_URI
                      else expected_source)
        checks["source_origin_valid"] = checks["source_origin_valid"] and source_url is not None and source_url in navigation_urls
        for item in natives + callbacks:
            if (item["message_index"] <= attempt["message_index"]
                    or item["event_monotonic_ms"] < attempt["event_monotonic_ms"]):
                checks["file_event_temporal_valid"] = False
        if natives and callbacks and natives[0]["message_index"] > callbacks[0]["message_index"]:
            checks["file_event_temporal_valid"] = False
        if completes and (completes[0]["message_index"] < max(item["message_index"] for item in attempts + natives + callbacks)):
            checks["file_event_temporal_valid"] = False

    security_failures = (
        "independent_identity_valid", "candidate_identity_valid", "plan_identity_binding_valid",
        "target_context_binding_valid", "artifact_execution_binding_valid", "authorization_scope_valid",
        "fixture_binding_valid", "file_event_identity_valid",
        "file_event_temporal_valid", "source_origin_valid", "target_origin_valid", "evidence_refs_unique",
    )
    if (not checks["raw_evidence_chain_complete"] or any(not checks[name] for name in security_failures)
            or configuration_complete and not checks["current_configuration_matches_fixture"]):
        status = "BLOCKED"
    elif len(matches) > 1:
        status = "INSUFFICIENT_EVIDENCE"
    elif not correlation_valid or len(matches) == 0:
        status = "BLOCKED"
    elif verified.get("file_access_errors"):
        status = "INSUFFICIENT_EVIDENCE"
        limitations.append("Controlled Fixture creation or access failed; no boundary conclusion is available")
    elif not configuration_complete:
        status = "UNSUPPORTED"
        limitations.append("Current WebView settings are UNKNOWN or UNAVAILABLE")
    elif not checks["fixture_completed"]:
        status = "INSUFFICIENT_EVIDENCE"
    elif no_access:
        status = "ACCESS_NOT_OBSERVED"
    elif not attempts:
        status = "INSUFFICIENT_EVIDENCE"
        limitations.append("The active Fixture completed without a governed Access Attempt")
    elif not natives or not callbacks:
        status = "ACCESS_ATTEMPTED"
        limitations.append("Access attempt is not proof of allowed or denied resource access")
    else:
        native, callback = natives[0], callbacks[0]
        allowed = (
            native.get("native_result") == "ALLOWED" and callback.get("callback_status") == "LOADED"
            and callback.get("observed_content_hash") == CANARY_SHA256
        )
        denied = native.get("native_result") == "DENIED" and callback.get("callback_status") == "DENIED"
        if allowed:
            status = "ACCESS_ALLOWED"
        elif denied:
            status = "ACCESS_DENIED"
            if native.get("native_error"):
                limitations.append(f"Fixture native access denial: {native['native_error']}")
        else:
            status = "INSUFFICIENT_EVIDENCE"
            limitations.append("Native and callback Evidence do not independently prove the same access result")
    violation = status == "ACCESS_ALLOWED" and expected_access == "ACCESS_DENIED"
    security_outcome = (
        "BOUNDARY_VIOLATION_VERIFIED" if violation else
        "NO_BOUNDARY_VIOLATION_OBSERVED" if status in {"ACCESS_ALLOWED", "ACCESS_DENIED", "ACCESS_NOT_OBSERVED", "NOT_REPRODUCED"}
        else "NOT_EVALUATED"
    )
    limitations.append("Controlled Canary Fixture only; no arbitrary files, sensitive data, network capture or host exploitability were tested")
    return FileAccessBoundaryResult(
        assessment_id=assessment_id, candidate_id=candidate_id, plan_id=plan.plan_id,
        validation_capability="WEBVIEW_FILE_ACCESS_BOUNDARY_VALIDATION", status=status,
        expected_access=expected_access, access_attempted=bool(attempts),
        access_observed=bool(natives),
        boundary_violation=violation, configuration_posture=configuration, target=target,
        script_artifact=ArtifactBinding(
            artifact_id=context.get("script_artifact_id") or artifact.artifact_id,
            script_hash=context.get("script_hash") or artifact.script_hash,
            execution_id=context.get("execution_id"),
        ),
        fixture=fixture, observations=observations, evidence_refs=list(dict.fromkeys(ref for ref in refs if ref)),
        verification_checks=checks, limitations=list(dict.fromkeys(limitations)), source=source,
        security_outcome=security_outcome,
    )

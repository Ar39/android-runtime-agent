"""Independent, request-correlated Canary WebView File Access verification."""

from __future__ import annotations

import base64
from datetime import datetime
import hashlib
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit

from ..active.canary import controlled_request_identity, independent_content_hash
from ..active.models import FILE_ACCESS_CANARY_CONTENT, FileAccessScenario
from ..webview_assessment.models import verified_identity_errors
from .bridge import _candidate_identity_errors, _independently_matching_webviews
from .models import (
    ArtifactBinding, FileAccessBoundaryResult, FileAccessEvidence, RuntimeWebViewCorrelation,
    WebViewValidationCandidate, WebViewValidationPlan,
)

CANARY_SHA256 = hashlib.sha256(FILE_ACCESS_CANARY_CONTENT.encode()).hexdigest()
CANARY_ID = "CAN_" + CANARY_SHA256[:24]
REQUIRED_SETTINGS = (
    "javaScriptEnabled", "allowFileAccess", "allowContentAccess",
    "allowFileAccessFromFileURLs", "allowUniversalAccessFromFileURLs",
)


def request_identity(identity, plan, fixture, webview_instance_id):
    """Recompute the Python-owned stable Request ID from trusted identities."""
    binding = {
        "validation_id": identity.get("validation_id"), "task_id": identity.get("task_id"),
        "dispatch_id": plan.target_binding.dispatch_id,
        "file_access_fixture": {"fixture_id": fixture.fixture_id, "scenario": fixture.scenario.value},
    }
    return controlled_request_identity(binding, webview_instance_id)


def _policy(fixture):
    scenario = fixture.scenario
    expected = {
        FileAccessScenario.SAME_ORIGIN: "ACCESS_ALLOWED",
        FileAccessScenario.CONFIG_ENABLED_NO_ACCESS: "NO_ACCESS_EXPECTED",
        FileAccessScenario.CONTENT_URI: "NO_ACCESS_EXPECTED",
    }.get(scenario, "ACCESS_DENIED")
    settings = {
        "javaScriptEnabled": True,
        "allowFileAccess": scenario != FileAccessScenario.CONFIG_DISABLED_DENIED,
        "allowContentAccess": scenario == FileAccessScenario.CONFIG_ENABLED_NO_ACCESS,
        "allowFileAccessFromFileURLs": scenario in {
            FileAccessScenario.SAME_ORIGIN, FileAccessScenario.RISKY_FILE_ORIGIN_ACCESS,
            FileAccessScenario.CONFIG_ENABLED_NO_ACCESS,
        },
        "allowUniversalAccessFromFileURLs": scenario == FileAccessScenario.CONFIG_ENABLED_NO_ACCESS,
    }
    return expected, settings


def _file_origins(fixture, resource_uri, package_name):
    if not isinstance(resource_uri, str):
        return None
    parsed = urlsplit(resource_uri)
    path = unquote(parsed.path)
    if parsed.scheme != "file" or parsed.netloc or parsed.query or parsed.fragment or path != parsed.path:
        return None
    marker = f"/cache/phase3f2/{fixture.fixture_id}/"
    roots = (f"/data/user/0/{package_name}", f"/data/data/{package_name}")
    if not any(path.startswith(root + marker) for root in roots) or ".." in PurePosixPath(path).parts:
        return None
    root, relative = path.split(marker, 1)
    directory = "source" if fixture.scenario == FileAccessScenario.SAME_ORIGIN else "target"
    if relative != f"{directory}/canary.txt":
        return None
    base = f"file://{root}{marker.rstrip('/')}"
    source = ("https://phase3f2.invalid" if fixture.scenario == FileAccessScenario.FILE_ORIGIN
              else f"{base}/source")
    return source, f"{base}/{directory}"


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


def _event_time(event):
    try:
        return datetime.fromisoformat(str(event.get("timestamp")).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def verify_file_access_boundary(
    verified: dict, *, assessment_id: str, candidate_id: str, plan: WebViewValidationPlan,
    correlation: RuntimeWebViewCorrelation | None, candidate: WebViewValidationCandidate | None,
    source="SIMULATED",
) -> FileAccessBoundaryResult:
    identity = verified.get("identity") or {}
    context = verified.get("execution_context") or {}
    target = plan.target_binding
    fixture = plan.file_access_fixture
    expected_access, expected_settings = _policy(fixture) if fixture else ("NO_ACCESS_EXPECTED", {})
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
    instance = next((item for item in verified.get("instances") or []
                     if selected and (item.get("webview_instance_id"), item.get("activity_instance_id")) == selected), None)
    configuration, configuration_complete = _configuration(instance)
    unsupported = bool(verified.get("file_access_unsupported"))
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
        "current_configuration_matches_fixture": configuration_complete and configuration == expected_settings,
        "raw_evidence_chain_complete": verified.get("chain_complete") is True,
        "request_identity_valid": True,
        "file_event_identity_valid": True,
        "file_event_temporal_valid": True,
        "source_origin_valid": True,
        "target_origin_valid": True,
        "evidence_refs_unique": True,
        "fixture_completed": False,
        "renderer_evidence_valid": False,
        "renderer_process_identity_valid": True,
        "renderer_request_binding_valid": True,
        "callback_content_independently_valid": True,
        "execution_evidence_current": bool(
            verified.get("checks", {}).get("execution_identity_valid", True) is True
            and context.get("execution_id") == identity.get("execution_id")
        ),
    }
    limitations = list(candidate_errors)
    if len(matches) > 1:
        limitations.append("Independent Runtime Evidence contains multiple matching WebViews")

    events = list(verified.get("file_access_events") or [])
    groups = {name: [] for name in ("attempt", "request", "native", "renderer", "renderer_bound", "callback", "complete", "cleanup")}
    kinds = {
        "file_access_attempt": "attempt", "file_access_request_observation": "request",
        "file_access_native_observation": "native", "file_access_renderer_observation": "renderer",
        "file_access_renderer_bound": "renderer_bound",
        "file_access_callback": "callback", "file_access_fixture_complete": "complete",
        "file_access_cleanup": "cleanup",
    }
    observations = []
    refs = []
    expected_request_id = request_identity(identity, plan, fixture, selected[0]) if fixture and selected else None
    expected_resource = None
    expected_source = None
    expected_target = None
    if fixture and fixture.scenario not in {FileAccessScenario.CONFIG_ENABLED_NO_ACCESS, FileAccessScenario.CONTENT_URI}:
        resource_event = next((item for item in events if item.get("resource_uri") is not None), None)
        origins = _file_origins(fixture, resource_event.get("resource_uri"), target.package_name) if resource_event else None
        if resource_event is not None and origins is not None:
            expected_resource = resource_event["resource_uri"]
            expected_source, expected_target = origins
        elif resource_event is not None:
            checks["target_origin_valid"] = False
            limitations.append("Fixture resource URI is outside the current Package's authorized Canary scope")

    for event in events:
        kind = kinds.get(event.get("type"))
        if kind is None:
            checks["file_event_identity_valid"] = False
            continue
        groups[kind].append(event)
        ref = event.get("evidence_ref")
        refs.append(ref)
        if selected is None:
            continue
        if kind == "cleanup" and event.get("webview_instance_id") is None:
            continue
        valid = all((
            fixture is not None, selected is not None,
            event.get("fixture_id") == fixture.fixture_id if fixture else False,
            event.get("scenario") == fixture.scenario.value if fixture else False,
            event.get("canary_id") == CANARY_ID,
            event.get("request_id") == expected_request_id,
            event.get("dispatch_id") == target.dispatch_id,
            selected is not None and event.get("webview_instance_id") == selected[0],
            selected is not None and event.get("activity_instance_id") == selected[1],
            event.get("access_type") == "FILE",
            isinstance(ref, str) and ref.startswith(f"script://{identity.get('execution_id')}/message/"),
            type(event.get("event_monotonic_ms")) is int,
            type(event.get("message_index")) is int,
            type(context.get("pid")) is int and context.get("pid") > 0,
            _event_time(event) is not None,
        ))
        if not valid:
            checks["request_identity_valid"] = False
            limitations.append("Request/Fixture/Canary/Execution/WebView identity mismatch in File Access Evidence")
            continue
        if kind != "complete" and kind != "cleanup":
            resource_valid = event.get("resource_uri") == expected_resource
            source_valid = event.get("source_origin") == expected_source
            target_valid = event.get("target_origin") == expected_target
            request_uri_valid = event.get("request_uri") == f"{expected_resource}?request_id={expected_request_id}"
            checks["target_origin_valid"] = checks["target_origin_valid"] and resource_valid and target_valid
            checks["source_origin_valid"] = checks["source_origin_valid"] and source_valid
            checks["request_identity_valid"] = checks["request_identity_valid"] and request_uri_valid
        semantic_valid = (
            (kind != "attempt" or event.get("access_attempted") is True)
            and (kind != "request" or event.get("request_observed") is True)
            and (kind != "request" or "WebViewClient.shouldInterceptRequest" in (verified.get("installed_hooks") or []))
            and (kind != "native" or event.get("process_scope") == "APP_PROCESS_ONLY")
            and (kind != "native" or event.get("native_result") in {"ALLOWED", "DENIED"})
            and (kind != "native" or event.get("hook") == "java.io.FileInputStream" and event.get("method") == "$init")
            and (kind != "renderer" or event.get("renderer_evidence") is True)
            and (kind != "renderer" or event.get("renderer_result") in {"ALLOWED", "DENIED"})
            and (kind != "renderer" or event.get("hook") == "chromium.renderer.CanaryAccess"
                 and event.get("method") in {"open", "open64", "openat"})
            and (kind not in {"renderer", "renderer_bound"} or bool(verified.get("renderer_hooks")))
            and (kind != "callback" or event.get("callback_status") in {"LOADED", "DENIED", "ERROR"})
            and (kind != "callback" or "WebView.evaluateJavascript" in (verified.get("installed_hooks") or []))
        )
        content_hash = None
        content_independently_verified = False
        if kind == "callback":
            encoded = event.get("observed_content_base64")
            if event.get("callback_status") == "LOADED":
                content_hash, content_error = independent_content_hash(encoded)
                if content_error is not None or content_hash != CANARY_SHA256:
                    checks["callback_content_independently_valid"] = False
                    semantic_valid = False
                    limitations.append("Callback content failed independent Python decoding, size or trusted Canary SHA-256 verification")
                else:
                    content_independently_verified = True
            elif encoded is not None:
                checks["callback_content_independently_valid"] = False
                semantic_valid = False
        if kind in {"renderer", "renderer_bound"}:
            source_process = event.get("source_process")
            process_valid = bool(
                event.get("execution_id") == identity.get("execution_id")
                and isinstance(event.get("process_identity"), str)
                and event.get("process_identity") != target.process_identity
                and isinstance(source_process, dict)
                and type(source_process.get("pid")) is int and source_process.get("pid") > 0
                and source_process.get("pid") != context.get("pid")
                and "sandboxed_process" in str(source_process.get("name"))
                and source_process.get("applications") == [target.package_name]
                and _event_time({"timestamp": event.get("observation_timestamp")}) is not None
            )
            if not process_valid:
                checks["renderer_process_identity_valid"] = False
                semantic_valid = False
                limitations.append("Renderer Evidence is not bound to a distinct sandboxed Renderer Process")
        if not semantic_valid:
            checks["file_event_identity_valid"] = False
            limitations.append("File Access event semantics, Hook or Canary Hash are invalid")
            continue
        if kind == "renderer_bound":
            continue
        role = {"attempt": "WEBVIEW_REQUEST", "request": "WEBVIEW_REQUEST", "native": "APP_PROCESS_ONLY",
                "renderer": "RENDERER", "callback": "CALLBACK", "complete": "LIFECYCLE", "cleanup": "LIFECYCLE"}[kind]
        result = ("ALLOWED" if event.get("renderer_result") == "ALLOWED" else
                  "DENIED" if event.get("renderer_result") == "DENIED" else
                  "ALLOWED" if kind == "native" and event.get("native_result") == "ALLOWED" else
                  "DENIED" if kind == "native" and event.get("native_result") == "DENIED" else
                  "ATTEMPTED" if kind in {"attempt", "request", "callback"} else "NOT_OBSERVED")
        observations.append(FileAccessEvidence(
            evidence_id="FAE_" + hashlib.sha256(f"{ref}:{kind}".encode()).hexdigest()[:24],
            evidence_ref=ref, execution_id=identity["execution_id"], dispatch_id=target.dispatch_id,
            device_id=target.device_id, package_name=target.package_name, apk_sha256=target.apk_sha256,
            session_id=target.session_id,
            process_id=event.get("source_process", {}).get("pid") if kind == "renderer" else context["pid"],
            process_identity=event.get("process_identity") if kind == "renderer" else target.process_identity,
            candidate_id=candidate_id, plan_id=plan.plan_id, runtime_candidate_id=plan.runtime_candidate_id,
            runtime_plan_id=plan.runtime_plan_id, script_artifact_id=artifact.artifact_id,
            runtime_webview_instance_id=selected[0], runtime_activity_instance_id=selected[1],
            fixture_id=fixture.fixture_id, scenario=fixture.scenario.value, request_id=expected_request_id,
            canary_id=CANARY_ID, resource_uri=event.get("resource_uri"), request_uri=event.get("request_uri"),
            source_origin=event.get("source_origin"), target_origin=event.get("target_origin"), access_type="FILE",
            access_attempted=kind not in {"complete", "cleanup"}, access_observed=kind == "renderer",
            access_result=result, observed_content_hash=content_hash, timestamp=_event_time(event),
            source_process=event.get("source_process") if kind == "renderer" else None,
            observation_timestamp=_event_time({"timestamp": event.get("observation_timestamp")}) if kind == "renderer" else None,
            renderer_result=event.get("renderer_result") if kind == "renderer" else None,
            hook_identity=event.get("hook_identity") if kind == "renderer" else None,
            callback_content_independently_verified=content_independently_verified,
            event_monotonic_ms=event["event_monotonic_ms"], observation_scope=role,
            confidence="HIGH" if kind == "renderer" else "LOW" if kind == "native" else "MEDIUM",
            limitations=(["App-process Hook is not Renderer proof"] if kind == "native" else
                         [] if kind == "callback" and content_independently_verified else
                         ["Callback content was not independently verified"] if kind == "callback" else []),
        ))

    if selected is not None and (groups["renderer"] or groups["renderer_bound"]):
        ready = verified.get("renderer_hooks") or []
        bound = groups["renderer_bound"]
        binding_valid = len(groups["renderer"]) == 1 and len(bound) == 1
        if binding_valid:
            renderer = groups["renderer"][0]
            bound_event = bound[0]
            matching_ready = [item for item in ready if (
                item.get("execution_id") == identity.get("execution_id")
                and item.get("process_identity") == renderer.get("process_identity")
                and item.get("source_process") == renderer.get("source_process")
                and renderer.get("hook_identity") in (item.get("hook_identities") or {}).values()
            )]
            binding_valid = bool(
                len(matching_ready) == 1
                and bound_event.get("process_identity") == renderer.get("process_identity")
                and bound_event.get("source_process") == renderer.get("source_process")
                and bound_event.get("request_id") == renderer.get("request_id") == expected_request_id
                and bound_event.get("webview_instance_id") == renderer.get("webview_instance_id")
                and bound_event.get("message_index") < renderer.get("message_index")
                and matching_ready[0].get("message_index") < bound_event.get("message_index")
            )
        checks["renderer_request_binding_valid"] = binding_valid
        if not binding_valid:
            limitations.append("Renderer Hook Ready, Request binding and native Observation do not form a unique chain")

    checks["evidence_refs_unique"] = bool(len(refs) == len(set(refs)) and None not in refs)
    checks["fixture_completed"] = len(groups["complete"]) == 1 or unsupported
    checks["renderer_evidence_valid"] = bool(
        len(groups["renderer"]) == 1 and groups["renderer"][0].get("renderer_evidence") is True
        and groups["renderer"][0].get("request_id") == expected_request_id
        and checks["request_identity_valid"] and checks["file_event_identity_valid"]
        and checks["renderer_process_identity_valid"] and checks["renderer_request_binding_valid"]
    )
    no_access = fixture is not None and fixture.scenario == FileAccessScenario.CONFIG_ENABLED_NO_ACCESS
    expected_counts = {"attempt": 0 if no_access else 1, "request": 0 if no_access else 1,
                       "renderer": 0 if no_access else 1, "renderer_bound": 0 if no_access else 1,
                       "callback": 0 if no_access else 1, "complete": 0 if unsupported else 1}
    for name, maximum in expected_counts.items():
        if len(groups[name]) > maximum:
            checks["file_event_temporal_valid"] = False
            limitations.append(f"Duplicate or unexpected {name} Evidence")
    if len(groups["native"]) > 1 or len(groups["cleanup"]) > 1:
        checks["file_event_temporal_valid"] = False
    sequence = [groups[name][0] for name in ("attempt", "request", "renderer_bound", "renderer", "callback", "complete") if groups[name]]
    if any(sequence[index]["message_index"] >= sequence[index + 1]["message_index"] for index in range(len(sequence) - 1)):
        checks["file_event_temporal_valid"] = False
        limitations.append("Request/Renderer/Callback events are not in trusted original message order")
    if groups["cleanup"] and groups["complete"] and groups["cleanup"][0]["message_index"] <= groups["complete"][0]["message_index"]:
        checks["file_event_temporal_valid"] = False
        limitations.append("Fixture cleanup must follow completed Evidence finalization")
    if groups["attempt"] and selected is not None and fixture is not None:
        navigations = [
            item.observed_value for item in (instance or {}).get("navigations") or []
            if type(item.event_monotonic_ms) is int and item.event_monotonic_ms < groups["attempt"][0]["event_monotonic_ms"]
        ]
        source_url = (expected_source if fixture.scenario == FileAccessScenario.FILE_ORIGIN
                      else (expected_source or "") + "/page.html")
        checks["source_origin_valid"] = checks["source_origin_valid"] and source_url in navigations

    security_checks = (
        "independent_identity_valid", "candidate_identity_valid", "plan_identity_binding_valid",
        "target_context_binding_valid", "artifact_execution_binding_valid", "authorization_scope_valid",
        "fixture_binding_valid", "request_identity_valid", "file_event_identity_valid", "file_event_temporal_valid",
        "source_origin_valid", "target_origin_valid", "evidence_refs_unique", "execution_evidence_current",
        "renderer_process_identity_valid", "renderer_request_binding_valid", "callback_content_independently_valid",
    )
    if (not checks["raw_evidence_chain_complete"] or any(not checks[name] for name in security_checks)
            or configuration_complete and not checks["current_configuration_matches_fixture"]):
        status = "BLOCKED"
    elif len(matches) > 1:
        status = "INSUFFICIENT_EVIDENCE"
    elif not correlation_valid or len(matches) == 0:
        status = "BLOCKED"
    elif fixture is not None and fixture.scenario == FileAccessScenario.CONTENT_URI:
        status = "UNSUPPORTED"
        limitations.append("CONTENT_URI is UNSUPPORTED: no real dedicated ContentProvider Fixture is registered")
    elif verified.get("file_access_errors"):
        status = "INSUFFICIENT_EVIDENCE"
        limitations.append("Controlled Fixture creation, request or Evidence finalization failed")
    elif not configuration_complete:
        status = "UNSUPPORTED"
        limitations.append("Current WebView settings are UNKNOWN or UNAVAILABLE")
    elif not checks["fixture_completed"]:
        status = "INSUFFICIENT_EVIDENCE"
    elif no_access:
        status = "ACCESS_NOT_OBSERVED"
    elif not groups["attempt"] or not groups["request"] or not groups["callback"]:
        status = "INSUFFICIENT_EVIDENCE"
        limitations.append("Request-level Attempt, WebResourceRequest or Callback Evidence is missing")
    elif not checks["renderer_evidence_valid"]:
        status = "INSUFFICIENT_EVIDENCE"
        limitations.append("No trusted Renderer-side Evidence is bound to this Request; App-process Hooks are insufficient")
    else:
        renderer = groups["renderer"][0]
        callback = groups["callback"][0]
        allowed = (renderer.get("renderer_result") == "ALLOWED" and callback.get("callback_status") == "LOADED"
                   and any(item.observation_scope == "CALLBACK" and item.callback_content_independently_verified
                           and item.observed_content_hash == CANARY_SHA256 for item in observations))
        denied = renderer.get("renderer_result") == "DENIED" and callback.get("callback_status") == "DENIED"
        if allowed:
            status = "ACCESS_ALLOWED"
        elif denied:
            status = "ACCESS_DENIED"
        else:
            status = "INSUFFICIENT_EVIDENCE"
            limitations.append("Renderer and Callback Evidence do not prove the same Canary access result")

    cleanup_status = "NOT_REQUIRED" if fixture is None else "PENDING"
    if groups["cleanup"]:
        cleanup_status = groups["cleanup"][0].get("cleanup_status") if groups["cleanup"][0].get("cleanup_status") in {"COMPLETE", "FAILED"} else "FAILED"
        if cleanup_status != "COMPLETE":
            limitations.append("Fixture cleanup failed or was not fully confirmed; original access result is preserved")
    else:
        limitations.append("Fixture cleanup has not been independently confirmed")
    configuration_risk = (
        "CONFIGURATION_RISK" if configuration.get("allowUniversalAccessFromFileURLs") is True
        or configuration.get("allowFileAccessFromFileURLs") is True else "NONE"
    )
    # Synthetic/Mock evidence can exercise reconstruction but can never create a real Finding.
    violation = bool(status == "ACCESS_ALLOWED" and expected_access == "ACCESS_DENIED" and source == "DEVICE_LIVE")
    security_outcome = (
        "BOUNDARY_VIOLATION_VERIFIED" if violation else
        "NOT_EVALUATED" if source != "DEVICE_LIVE" else
        "NO_BOUNDARY_VIOLATION_OBSERVED" if status in {"ACCESS_ALLOWED", "ACCESS_DENIED", "ACCESS_NOT_OBSERVED"} else "NOT_EVALUATED"
    )
    limitations.extend([
        "Agent-created WebView: controlled Platform/Fixture behavior only, not an InsecureShop host WebView vulnerability",
        "No arbitrary files, sensitive data, Provider access, network capture or host exploitability were tested",
    ])
    return FileAccessBoundaryResult(
        assessment_id=assessment_id, candidate_id=candidate_id, plan_id=plan.plan_id,
        validation_capability="WEBVIEW_FILE_ACCESS_BOUNDARY_VALIDATION", status=status,
        expected_access=expected_access, access_attempted=bool(groups["attempt"]),
        access_observed=bool(groups["renderer"]), boundary_violation=violation,
        configuration_posture=configuration, configuration_risk=configuration_risk,
        renderer_evidence_status="VERIFIED" if checks["renderer_evidence_valid"] else "UNAVAILABLE",
        request_id=expected_request_id, cleanup_status=cleanup_status, platform_behavior_only=True,
        target=target, script_artifact=ArtifactBinding(
            artifact_id=context.get("script_artifact_id") or artifact.artifact_id,
            script_hash=context.get("script_hash") or artifact.script_hash, execution_id=context.get("execution_id"),
        ),
        fixture=fixture, observations=observations, evidence_refs=list(dict.fromkeys(ref for ref in refs if ref)),
        verification_checks=checks, limitations=list(dict.fromkeys(limitations)), source=source,
        security_outcome=security_outcome,
    )

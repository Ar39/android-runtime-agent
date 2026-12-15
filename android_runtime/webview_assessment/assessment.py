"""Deterministic posture rules over independently verified Getter observations."""

from __future__ import annotations

import hashlib
from urllib.parse import urlsplit

from .models import (
    PostureFinding, PostureObservation, WebViewInstanceSummary, WebViewPostureAssessment, verified_identity_errors,
)

REQUIRED_SETTINGS = (
    "javaScriptEnabled", "allowFileAccess", "allowContentAccess",
    "allowFileAccessFromFileURLs", "allowUniversalAccessFromFileURLs",
    "mixedContentMode", "safeBrowsingEnabled", "domStorageEnabled",
)


def classify_url(value: str | None) -> dict:
    if value is None:
        return {"url_parse_status": "UNAVAILABLE", "url_scheme": None, "url_host": None,
                "is_https": None, "is_file": None, "is_content": None}
    try:
        parsed = urlsplit(value)
    except ValueError:
        return {"url_parse_status": "INVALID", "url_scheme": None, "url_host": None,
                "is_https": None, "is_file": None, "is_content": None}
    scheme = parsed.scheme.lower() or None
    return {"url_parse_status": "PARSED", "url_scheme": scheme, "url_host": parsed.hostname,
            "is_https": scheme == "https", "is_file": scheme == "file", "is_content": scheme == "content"}


def _finding(rule_id: str, severity: str, title: str, observation: PostureObservation, description: str,
             remediation: str, finding_type="CONFIGURATION_RISK") -> PostureFinding:
    material = f"{rule_id}\0{observation.evidence_ref}\0{observation.webview_instance_id}"
    return PostureFinding(
        finding_id="WPF_" + hashlib.sha256(material.encode()).hexdigest()[:24],
        rule_id=rule_id, finding_type=finding_type, severity=severity, confidence="HIGH",
        title=title, description=description, evidence_refs=[observation.evidence_ref],
        reasoning="Derived directly from an independently verified Runtime observation; no exploit or business impact was tested.",
        limitations=["Configuration or registration evidence alone does not prove an exploitable vulnerability."],
        remediation=remediation, webview_instance_id=observation.webview_instance_id,
        activity_instance_id=observation.activity_instance_id,
    )


def _rules(observation: PostureObservation) -> list[PostureFinding]:
    name, value, ref = observation.property, observation.observed_value, observation.evidence_ref
    if observation.collection_status != "OBSERVED":
        return []
    if name == "allowUniversalAccessFromFileURLs" and value is True:
        return [_finding("WEBVIEW_UNIVERSAL_FILE_ACCESS_ENABLED", "HIGH", "Universal file URL access is enabled", observation,
                         "file:// pages have universal cross-Origin access capability; this is a high-risk configuration candidate, not a proven vulnerability.",
                         "Disable universal file URL access unless an independently reviewed requirement exists.")]
    if name == "allowFileAccessFromFileURLs" and value is True:
        return [_finding("WEBVIEW_FILE_ACCESS_FROM_FILE_URLS_ENABLED", "MEDIUM", "File URL access from file pages is enabled", observation,
                         "file:// pages can access other file resources; exploitability depends on page source and other settings.",
                         "Disable file access from file URLs where possible and validate page provenance.")]
    if name == "allowFileAccess" and value is True:
        return [_finding("WEBVIEW_FILE_ACCESS_ENABLED", "LOW", "WebView file access is enabled", observation,
                         "The WebView allows file access; this capability alone is not a vulnerability.",
                         "Disable file access when not required.")]
    if name == "javaScriptEnabled" and value is True:
        return [_finding("WEBVIEW_JAVASCRIPT_ENABLED", "INFO", "JavaScript is enabled", observation,
                         "JavaScript capability is enabled; risk requires independent untrusted-content or Bridge evidence.",
                         "Keep JavaScript disabled unless required.", "CAPABILITY_STATE")]
    if name == "mixedContentMode":
        modes = {0: ("MIXED_CONTENT_NEVER_ALLOW", "INFO", "Mixed content is never allowed"),
                 1: ("MIXED_CONTENT_COMPATIBILITY_MODE", "LOW", "Mixed content compatibility mode is enabled"),
                 2: ("MIXED_CONTENT_ALWAYS_ALLOW", "HIGH", "Mixed content is always allowed")}
        rule, severity, title = modes.get(value, ("MIXED_CONTENT_UNKNOWN", "INFO", "Mixed content mode is unknown"))
        return [_finding(rule, severity, title, observation,
                         f"Observed WebSettings mixedContentMode value is {value!r}; no navigation success or exploitation was inferred.",
                         "Prefer MIXED_CONTENT_NEVER_ALLOW and require HTTPS.")]
    if name == "safeBrowsingEnabled" and value is False:
        return [_finding("WEBVIEW_SAFE_BROWSING_DISABLED", "LOW", "Safe Browsing is disabled", observation,
                         "Safe Browsing is explicitly disabled; this is a posture observation, not proof of exploitation.",
                         "Enable Safe Browsing where supported and compatible with requirements.")]
    if name == "webContentsDebuggingEnabled" and value is True:
        return [_finding("WEBVIEW_DEBUGGING_ENABLED", "MEDIUM", "Web contents debugging is enabled", observation,
                         "Web contents debugging is enabled at process/global scope, not as an independent WebView instance setting.",
                         "Disable Web contents debugging in production builds.")]
    if observation.observation_type == "INTERFACE" and observation.interface_event == "REGISTERED":
        return [_finding("WEBVIEW_JAVASCRIPT_INTERFACE_REGISTERED", "INFO", "JavaScript interface registered", observation,
                         f"Interface {observation.interface_name!r} of class {observation.interface_class!r} was registered; methods, reachability and impact were not audited.",
                         "Review exposed methods and reachability in a separately authorized assessment.", "EXPOSURE_OBSERVATION")]
    return []


def assess_execution(verified: dict, *, source="SIMULATED") -> WebViewPostureAssessment:
    observations: list[PostureObservation] = []
    instances: list[WebViewInstanceSummary] = []
    findings: list[PostureFinding] = []
    limitations = list(verified.get("limitations") or [])
    raw_identity = verified.get("identity")
    identity_errors = verified_identity_errors(raw_identity)
    identity_binding_valid = verified.get("identity_binding_valid", True) is True
    identity_valid = not identity_errors and identity_binding_valid
    identity = raw_identity if identity_valid else dict(verified.get("execution_correlation") or {})
    identity_status = "VERIFIED" if identity_valid else "UNRESOLVED"
    if not identity_valid:
        limitations.extend(identity_errors or ["Verified Identity binding is inconsistent"])
        limitations.append("Independent Verified Identity is incomplete or inconsistent; Assessment identity is UNRESOLVED")
    for instance in verified.get("instances") or []:
        properties = list(instance.get("properties") or [])
        interfaces = list(instance.get("interfaces") or [])
        navigations = list(instance.get("navigations") or [])
        observations.extend(properties + interfaces + navigations)
        by_name = {item.property: item for item in properties}
        complete = all(name in by_name and by_name[name].collection_status == "OBSERVED" for name in REQUIRED_SETTINGS)
        if not complete:
            limitations.append(f"WebView {instance['webview_instance_id']} has missing or unavailable Settings Evidence")
        for item in properties:
            if item.collection_status != "OBSERVED":
                limitations.append(f"{item.property}: {item.collection_status}" + (f" — {item.error}" if item.error else ""))
        refs = [item.evidence_ref for item in properties + interfaces + navigations]
        instances.append(WebViewInstanceSummary(
            webview_instance_id=instance["webview_instance_id"], activity_instance_id=instance["activity_instance_id"],
            collection_status="COMPLETE" if complete else "PARTIAL", evidence_refs=list(dict.fromkeys(refs)),
        ))
        for item in properties + interfaces:
            findings.extend(_rules(item))
    debugging = verified.get("debugging")
    if debugging is not None:
        observations.append(debugging)
        findings.extend(_rules(debugging))
    else:
        limitations.append("Process-global Web contents debugging Evidence is unavailable")
    if debugging is not None and debugging.collection_status != "OBSERVED":
        limitations.append(f"webContentsDebuggingEnabled: {debugging.collection_status}" + (f" — {debugging.error}" if debugging.error else ""))
    if debugging is None or debugging.collection_status != "OBSERVED":
        status_complete = False
    else:
        status_complete = True
    if not identity_valid or not verified.get("chain_complete"):
        status = "BLOCKED"
    elif not instances:
        status = "BLOCKED"
        limitations.append("No target Activity WebView instance has independently verified posture Evidence")
    elif not verified.get("chain_complete") or not instances or any(item.collection_status != "COMPLETE" for item in instances) or not status_complete:
        status = "PARTIAL"
    else:
        status = "COMPLETE"
    timestamps = [item.timestamp for item in observations]
    refs = list(dict.fromkeys(item.evidence_ref for item in observations))
    assessment_material = f"{identity.get('validation_id') or 'UNRESOLVED'}:{identity.get('dispatch_id') or identity.get('execution_id') or 'UNRESOLVED'}"
    return WebViewPostureAssessment(
        assessment_id="WPA_" + hashlib.sha256(assessment_material.encode()).hexdigest()[:32],
        **identity, observed_at=max(timestamps) if timestamps else verified["validated_at"],
        assessment_status=status, identity_status=identity_status,
        instances=instances, observations=observations, findings=findings,
        limitations=list(dict.fromkeys(limitations)), evidence_refs=refs,
        independent_evidence_valid=bool(identity_valid and verified.get("chain_complete")), source=source,
    )

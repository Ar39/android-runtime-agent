"""Evidence-based WebView analysis and conservative Finding validation."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from urllib.parse import urlparse

from ..errors import sanitize_text
from ..tasks.models import TaskObservation
from .models import (
    FindingConfidence,
    FindingSeverity,
    FindingValidationStatus,
    SkippedWebViewTest,
    WebViewFinding,
)

_DANGEROUS_METHOD_MARKERS = (
    "exec", "shell", "command", "readfile", "writefile", "delete", "upload",
    "download", "install", "password", "passwd", "secret", "token", "credential",
    "cookie", "location", "imei", "deviceid", "serial", "contact", "sms",
    "clipboard", "startactivity", "openuri", "openurl", "loadlibrary",
)


@dataclass
class WebViewAnalysis:
    findings: list[WebViewFinding] = field(default_factory=list)
    skipped_tests: list[SkippedWebViewTest] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)


class FindingValidator:
    def analyze(self, observations: list[TaskObservation]) -> WebViewAnalysis:
        result = WebViewAnalysis()
        fingerprints: set[str] = set()

        def add_limitation(message: str) -> None:
            if message not in result.limitations:
                result.limitations.append(message)

        def add_finding(
            *,
            title: str,
            category: str,
            severity: FindingSeverity,
            confidence: FindingConfidence,
            status: FindingValidationStatus,
            observations_for_finding: list[TaskObservation],
            component: str,
            root_cause: str,
            impact: str,
            remediation: str,
            limitations: list[str] | None = None,
            page_url: str | None = None,
            resource_url: str | None = None,
            resource_type: str | None = None,
            webview_configuration: dict | None = None,
            observed_result: str | None = None,
            renderer_pid: int | None = None,
            webview_instance_id: str | int | None = None,
            navigation_id: str | None = None,
            navigation_status: str | None = None,
            navigation_source: str | None = None,
            untrusted_input: bool | None = None,
            external_navigation: dict | None = None,
            uncertain_facts: list[str] | None = None,
        ) -> None:
            observation_refs = list(dict.fromkeys(item.observation_id for item in observations_for_finding))
            evidence_refs = list(dict.fromkeys(
                item.evidence_ref for item in observations_for_finding if item.evidence_ref
            ))
            if not observation_refs or not evidence_refs:
                return
            fingerprint_source = f"{title}|{category}|{component}|{root_cause}|{status.value}|{webview_instance_id}"
            fingerprint = hashlib.sha256(fingerprint_source.encode("utf-8")).hexdigest()[:24]
            if fingerprint in fingerprints:
                return
            fingerprints.add(fingerprint)
            result.findings.append(WebViewFinding(
                finding_id=f"FND_{fingerprint}",
                title=title,
                category=category,
                severity=severity,
                confidence=confidence,
                affected_component=component,
                package_name=observations_for_finding[0].target.package_name,
                process_name=observations_for_finding[0].target.process_name,
                evidence_refs=evidence_refs,
                observation_refs=observation_refs,
                root_cause=root_cause,
                impact=impact,
                validation_status=status,
                remediation=remediation,
                limitations=limitations or [],
                page_url=page_url,
                resource_url=resource_url,
                resource_type=resource_type,
                webview_configuration=webview_configuration,
                observed_result=observed_result,
                renderer_pid=renderer_pid,
                webview_instance_id=webview_instance_id,
                navigation_id=navigation_id,
                navigation_status=navigation_status,
                navigation_source=navigation_source,
                untrusted_input=untrusted_input,
                external_navigation=external_navigation,
                uncertain_facts=uncertain_facts or [],
            ))

        instances = self._of_type(observations, "webview_instance")
        for observation in observations:
            payload = self._payload(observation)
            if payload.get("type") == "javascript_interfaces_unavailable":
                add_limitation(f"Existing JavaScript interfaces could not be enumerated: {sanitize_text(payload.get('error'), limit=200)}")
            elif payload.get("type") == "hook_unavailable":
                add_limitation(f"Hook {payload.get('method')} is unavailable: {sanitize_text(payload.get('error'), limit=200)}")
            elif payload.get("type") in {
                "bridge_call_tracking_unavailable",
                "bridge_method_hook_unavailable",
                "controlled_fixture_invocation_unavailable",
            }:
                capability = payload.get("capability_status", "UNAVAILABLE")
                interface = payload.get("interface_name", "unknown")
                method = payload.get("method_name")
                detail = payload.get("error") or payload.get("reason") or "No additional detail"
                target = f"{interface}.{method}" if method else interface
                add_limitation(
                    f"Bridge invocation tracking {capability} for {target}: {sanitize_text(detail, limit=200)}"
                )
        if not instances:
            result.skipped_tests.append(SkippedWebViewTest(
                test_name="WEBVIEW_RUNTIME_ANALYSIS",
                reason="No WebView instance was observed in the bound process; this does not prove the App never uses WebView",
            ))
            add_limitation("No runtime WebView instance was available for configuration or security analysis")
        else:
            add_finding(
                title="WebView runtime instances discovered",
                category="WEBVIEW_DISCOVERY",
                severity=FindingSeverity.INFO,
                confidence=FindingConfidence.MEDIUM,
                status=FindingValidationStatus.CONFIRMED,
                observations_for_finding=instances,
                component=instances[0].target.process_name,
                root_cause=f"Observed {len(instances)} WebView instance(s) in the authorized process",
                impact="Runtime inventory only; this is not a vulnerability",
                remediation="Use the observed Activity/context and process identity to scope further tests",
            )

        for observation in instances:
            payload = self._payload(observation)
            component = str(payload.get("java_class") or observation.target.process_name)
            configuration = payload.get("configuration") or {}
            for key, status_value in configuration.items():
                if isinstance(status_value, dict) and status_value.get("status") == "UNAVAILABLE":
                    add_limitation(f"{key} could not be read on {component}: {sanitize_text(status_value.get('error'), limit=200)}")

        javascript_observations = []
        for observation in instances:
            config = self._payload(observation).get("configuration") or {}
            status = config.get("javascript_enabled", {})
            if status.get("status") == "CONFIRMED":
                enabled = status.get("value") is True
                add_finding(
                    title="JavaScript is enabled" if enabled else "JavaScript is disabled",
                    category="WEBVIEW_CONFIGURATION",
                    severity=FindingSeverity.INFO,
                    confidence=FindingConfidence.MEDIUM,
                    status=FindingValidationStatus.CONFIRMED,
                    observations_for_finding=[observation],
                    component=str(self._payload(observation).get("java_class") or observation.target.process_name),
                    root_cause=f"Runtime WebView setting JavaScriptEnabled={enabled}",
                    impact="Configuration fact only; JavaScript enablement alone does not establish a vulnerability",
                    remediation="Review JavaScript necessity together with page trust and exposed Native capabilities",
                )
                if enabled:
                    javascript_observations.append(observation)

        registrations = self._of_type(observations, "javascript_interface_registered")
        for observation in registrations:
            payload = self._payload(observation)
            methods = payload.get("exposed_methods") or []
            add_finding(
                title="JavaScript interface registered",
                category="JAVASCRIPT_BRIDGE",
                severity=FindingSeverity.INFO,
                confidence=FindingConfidence.MEDIUM,
                status=FindingValidationStatus.CONFIRMED,
                observations_for_finding=[observation],
                component=str(payload.get("java_class") or observation.target.process_name),
                root_cause=f"Interface {payload.get('interface_name')!r} is registered with {len(methods)} annotated exposed method(s)",
                impact="Interface registration alone is not a vulnerability; page trust and invocation paths determine risk",
                remediation="Minimize exposed methods and verify trusted page sources and argument validation",
            )
            dangerous = [method for method in methods if self._is_dangerous_method(str(method.get("name", "")))]
            if dangerous:
                add_finding(
                    title="Potentially sensitive JavaScript Bridge methods exposed",
                    category="JAVASCRIPT_BRIDGE",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.MEDIUM,
                    status=FindingValidationStatus.POTENTIAL,
                    observations_for_finding=[observation],
                    component=str(payload.get("java_class") or observation.target.process_name),
                    root_cause="Annotated Native methods with sensitive names/capabilities are exposed: "
                    + ", ".join(str(method.get("name")) for method in dangerous),
                    impact="May allow web content to invoke sensitive Native actions if page sources or arguments are not trusted",
                    remediation="Remove unnecessary methods, enforce allowlisted origins, and validate all arguments and caller state",
                    limitations=["No untrusted page invocation was observed for these methods"],
                )

        bridge_calls = self._of_type(observations, "javascript_bridge_call")
        for observation in bridge_calls:
            payload = self._payload(observation)
            method_name = str(payload.get("method_name", ""))
            url = str(payload.get("url", ""))
            if not self._is_dangerous_method(method_name) or payload.get("call_observed") is not True:
                continue
            attribution_status = payload.get("attribution_status")
            interface_attribution_status = payload.get("interface_attribution_status")
            if attribution_status in {"ambiguous", "unverified"} or interface_attribution_status in {"ambiguous", "unverified"}:
                add_finding(
                    title="Sensitive Bridge method invoked with unverified WebView attribution",
                    category="JAVASCRIPT_BRIDGE",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.LOW,
                    status=FindingValidationStatus.INCONCLUSIVE,
                    observations_for_finding=[observation],
                    component=str(payload.get("interface_class") or payload.get("java_class") or observation.target.process_name),
                    root_cause=(
                        f"Observed call to {method_name}, but WebView attribution={attribution_status or 'UNSPECIFIED'} "
                        f"and interface attribution={interface_attribution_status or 'UNSPECIFIED'}"
                    ),
                    impact="The invocation is preserved, but no specific WebView security impact can be established from an ambiguous receiver binding",
                    remediation="Verify the originating WebView and interface independently before assessing exposed Native capabilities",
                    limitations=[str(payload.get("attribution_reason") or "WebView or interface attribution is not independently verified")],
                )
                continue
            origin_verified = payload.get("origin_verified")
            origin_trusted = payload.get("origin_trusted")
            if origin_verified is not True or origin_trusted is None:
                add_finding(
                    title="Sensitive Bridge method invoked with unverified page origin",
                    category="JAVASCRIPT_BRIDGE",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.LOW,
                    status=FindingValidationStatus.INCONCLUSIVE,
                    observations_for_finding=[observation],
                    component=str(payload.get("interface_class") or payload.get("java_class") or observation.target.process_name),
                    root_cause=f"Observed call to {method_name}, but the page origin could not be verified (origin_verified={origin_verified})",
                    impact="Actual security impact cannot be established without a trustworthy origin assessment",
                    remediation="Verify page origin and caller trust before assessing the exposed Native capability",
                    limitations=["Origin trust is unknown; a URL alone is not treated as a verified safe or unsafe origin"],
                )
            elif origin_trusted is False:
                add_finding(
                    title="Untrusted web content invoked sensitive Native Bridge method",
                    category="JAVASCRIPT_BRIDGE",
                    severity=FindingSeverity.HIGH,
                    confidence=FindingConfidence.HIGH,
                    status=FindingValidationStatus.CONFIRMED,
                    observations_for_finding=[observation],
                    component=str(payload.get("interface_class") or payload.get("java_class") or observation.target.process_name),
                    root_cause=f"Observed call to {method_name} from explicitly untrusted URL {url}",
                    impact="Web content can directly exercise sensitive Native functionality without a demonstrated trust check",
                    remediation="Remove the exposed capability or enforce strict origin/method/argument allowlists and user confirmation",
                )
            else:
                add_finding(
                    title="Sensitive Bridge method invoked from a trusted page origin",
                    category="JAVASCRIPT_BRIDGE",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.MEDIUM,
                    status=FindingValidationStatus.POTENTIAL,
                    observations_for_finding=[observation],
                    component=str(payload.get("interface_class") or payload.get("java_class") or observation.target.process_name),
                    root_cause=f"Observed call to {method_name} from origin assessed as trusted: {url}",
                    impact="The invocation is real, but no untrusted page abuse is established; remaining risk depends on method behavior and argument validation",
                    remediation="Retain strict origin allowlists and validate Native method arguments and side effects",
                    limitations=["Trusted-origin invocation is not treated as a confirmed vulnerability"],
                )

        navigation_groups = self._navigation_groups(observations)
        for group in navigation_groups:
            self._add_navigation_finding(add_finding, group)

        for observation in self._of_type(observations, "webview_url_load"):
            url = str(self._payload(observation).get("url", ""))
            scheme = urlparse(url).scheme.lower()
            if scheme == "http":
                add_finding(
                    title="Cleartext HTTP URL requested in WebView",
                    category="WEBVIEW_NAVIGATION",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.MEDIUM,
                    status=FindingValidationStatus.POTENTIAL,
                    observations_for_finding=[observation],
                    component=observation.target.process_name,
                    root_cause=f"WebView loadUrl requested cleartext URL {url}",
                    impact="Cleartext traffic may be modified or observed by a network attacker if the page actually loads",
                    remediation="Require HTTPS and inspect subsequent navigation/completion evidence",
                    limitations=["A load request alone does not prove the page completed loading"],
                )
            elif scheme in {"javascript", "data", "intent", "adb"}:
                add_finding(
                    title="Suspicious URL scheme requested in WebView",
                    category="WEBVIEW_NAVIGATION",
                    severity=FindingSeverity.MEDIUM,
                    confidence=FindingConfidence.MEDIUM,
                    status=FindingValidationStatus.POTENTIAL,
                    observations_for_finding=[observation],
                    component=observation.target.process_name,
                    root_cause=f"Observed potentially dangerous URL scheme {scheme} in {url}",
                    impact="Custom or active-content schemes may trigger unintended navigation or Native behavior",
                    remediation="Enforce an explicit HTTPS scheme and host allowlist before loading URLs",
                    limitations=["Actual navigation and caller trust were not independently confirmed"],
                )

        for observation in self._of_type(observations, "webview_navigation_callback"):
            payload = self._payload(observation)
            if payload.get("callback") != "onPageFinished":
                continue
            url = str(payload.get("url", ""))
            if urlparse(url).scheme.lower() == "http":
                add_finding(
                    title="Cleartext HTTP page finished loading in WebView",
                    category="WEBVIEW_NAVIGATION",
                    severity=FindingSeverity.LOW,
                    confidence=FindingConfidence.HIGH,
                    status=FindingValidationStatus.CONFIRMED,
                    observations_for_finding=[observation],
                    component=observation.target.process_name,
                    root_cause=f"Observed onPageFinished for cleartext URL {url}",
                    impact="The page was delivered without transport confidentiality or integrity and may be modified by a network attacker",
                    remediation="Use HTTPS-only navigation and remove or block cleartext fallback URLs",
                )

        ssl_callbacks = self._of_type(observations, "ssl_error_callback")
        if ssl_callbacks:
            add_finding(
                title="SSL error handling logic present",
                category="SSL_HANDLING",
                severity=FindingSeverity.INFO,
                confidence=FindingConfidence.LOW,
                status=FindingValidationStatus.INCONCLUSIVE,
                observations_for_finding=ssl_callbacks,
                component=ssl_callbacks[0].target.process_name,
                root_cause="onReceivedSslError was observed, but the proceed/cancel decision path was not established",
                impact="Callback existence alone does not prove certificate errors are ignored",
                remediation="Inspect actual SslErrorHandler.proceed/cancel calls and their conditional checks",
                limitations=["No unconditional SSL error acceptance was inferred from callback presence"],
            )
        for observation in self._of_type(observations, "ssl_handler_proceed"):
            payload = self._payload(observation)
            unconditional = payload.get("unconditional") is True or payload.get("conditions_checked") is False
            add_finding(
                title="SSL errors are accepted without an adequate trust check" if unconditional else "SSL error proceed path observed",
                category="SSL_HANDLING",
                severity=FindingSeverity.HIGH if unconditional else FindingSeverity.LOW,
                confidence=FindingConfidence.HIGH if unconditional else FindingConfidence.MEDIUM,
                status=FindingValidationStatus.CONFIRMED if unconditional else FindingValidationStatus.POTENTIAL,
                observations_for_finding=[observation],
                component=observation.target.process_name,
                root_cause="Observed SslErrorHandler.proceed without a documented condition check" if unconditional else "Observed SslErrorHandler.proceed; surrounding checks were unavailable",
                impact="Certificate errors may be bypassed, enabling man-in-the-middle content modification" if unconditional else "SSL errors may be accepted; exploitability depends on surrounding validation",
                remediation="Cancel on certificate errors and never call proceed based only on host, user gesture, or a hardcoded rule",
                limitations=[] if unconditional else ["The exact conditions surrounding proceed could not be recovered"],
            )
        for observation in self._of_type(observations, "ssl_handler_cancel"):
            add_finding(
                title="SSL error was cancelled",
                category="SSL_HANDLING",
                severity=FindingSeverity.INFO,
                confidence=FindingConfidence.MEDIUM,
                status=FindingValidationStatus.CONFIRMED,
                observations_for_finding=[observation],
                component=observation.target.process_name,
                root_cause="Observed SslErrorHandler.cancel for an SSL error",
                impact="Secure handling fact; this is not a vulnerability",
                remediation="Retain fail-closed certificate validation",
            )

        mixed_requests = self._of_type(observations, "mixed_content_request")
        mixed_results = self._of_type(observations, "mixed_content_request_result")
        if mixed_requests:
            instance_configurations = {}
            for observation in instances:
                payload = self._payload(observation)
                instance_id = self._instance_id(payload)
                if instance_id is not None:
                    instance_configurations[instance_id] = payload.get("configuration") or {}

            grouped: dict[tuple, dict] = {}
            for observation in mixed_requests:
                payload = self._payload(observation)
                page_url = payload.get("page_url")
                resource_url = payload.get("resource_url")
                if not (
                    isinstance(page_url, str) and page_url.lower().startswith("https://")
                    and isinstance(resource_url, str) and resource_url.lower().startswith("http://")
                ):
                    continue
                resource_type = payload.get("resource_type")
                instance_id = self._instance_id(payload)
                key = (str(page_url), str(resource_url), str(resource_type), instance_id)
                grouped.setdefault(key, {"request": observation, "result": None})

            for observation in mixed_results:
                payload = self._payload(observation)
                instance_id = self._instance_id(payload)
                key = (str(payload.get("page_url")), str(payload.get("resource_url")), str(payload.get("resource_type")), instance_id)
                if key in grouped:
                    grouped[key]["result"] = observation

            for key, group in grouped.items():
                request_payload = self._payload(group["request"])
                result_payload = self._payload(group["result"]) if group["result"] is not None else {}
                page_url = request_payload.get("page_url")
                resource_url = request_payload.get("resource_url")
                resource_type = request_payload.get("resource_type") or "UNKNOWN"
                instance_id = self._instance_id(request_payload)
                configuration = instance_configurations.get(instance_id) or {}
                mode_status = configuration.get("mixed_content_mode", {}) if isinstance(configuration, dict) else {}
                mode = mode_status.get("value") if isinstance(mode_status, dict) else None
                status = result_payload.get("status") or request_payload.get("status") or "ATTEMPTED"
                active = resource_type in {"SCRIPT", "IFRAME"}
                severity = (
                    FindingSeverity.HIGH if active else FindingSeverity.MEDIUM
                ) if status == "LOADED" else (
                    FindingSeverity.MEDIUM if active else FindingSeverity.LOW
                )
                confidence = FindingConfidence.HIGH if status == "LOADED" else FindingConfidence.MEDIUM
                validation = (
                    FindingValidationStatus.CONFIRMED if status == "LOADED"
                    else FindingValidationStatus.POTENTIAL if status in {"ATTEMPTED", "DETECTED"}
                    else FindingValidationStatus.INCONCLUSIVE
                )
                title = {
                    "LOADED": f"HTTPS page loaded HTTP {resource_type.lower()} mixed content",
                    "BLOCKED": f"HTTPS page attempted to load HTTP {resource_type.lower()} mixed content and the request was blocked",
                    "ATTEMPTED": f"HTTPS page attempted to load HTTP {resource_type.lower()} mixed content",
                    "DETECTED": f"HTTPS page referenced HTTP {resource_type.lower()} mixed content",
                }.get(status, f"HTTPS page mixed-content status for HTTP {resource_type.lower()} is unknown")
                root_cause = f"HTTPS page {page_url} referenced HTTP resource {resource_url}"
                if mode is not None:
                    root_cause += f" with WebView mixed-content mode {mode}"
                impact = (
                    "Active mixed content can be modified in transit and may execute in a secure page context"
                    if active else
                    "Passive mixed content can be modified in transit and may leak or alter displayed content"
                )
                limitations = []
                if status not in {"LOADED", "BLOCKED"}:
                    limitations.append("The final load result for the HTTP subresource was not independently confirmed")
                if mode_status.get("status") != "CONFIRMED":
                    limitations.append("The WebView mixed-content mode was unavailable or not read on this instance")
                if instance_id is None:
                    limitations.append("The WebView instance identity was unavailable")
                renderer_pid = request_payload.get("renderer_pid") or result_payload.get("renderer_pid")
                if renderer_pid is None:
                    limitations.append("The renderer PID was not available from this app-process callback")
                add_finding(
                    title=title,
                    category="WEBVIEW_MIXED_CONTENT",
                    severity=severity,
                    confidence=confidence,
                    status=validation,
                    observations_for_finding=[group["request"], group["result"]] if group["result"] is not None else [group["request"]],
                    component=str(request_payload.get("java_class") or group["request"].target.process_name),
                    root_cause=root_cause,
                    impact=impact,
                    remediation="Serve all page resources over HTTPS and set mixed-content mode to MIXED_CONTENT_NEVER_ALLOW",
                    limitations=limitations,
                    page_url=page_url,
                    resource_url=resource_url,
                    resource_type=resource_type,
                    webview_configuration=configuration,
                    observed_result=status,
                    renderer_pid=renderer_pid,
                    webview_instance_id=instance_id,
                    uncertain_facts=limitations,
                )
        else:
            add_limitation("No mixed-content request was observed; this does not prove the App never loads HTTP subresources on HTTPS pages")

        file_loads = self._of_type(observations, "webview_file_url_load")
        for observation in file_loads:
            add_finding(
                title="Local resource URL loaded in WebView",
                category="WEBVIEW_FILE_ACCESS",
                severity=FindingSeverity.LOW,
                confidence=FindingConfidence.MEDIUM,
                status=FindingValidationStatus.POTENTIAL,
                observations_for_finding=[observation],
                component=observation.target.process_name,
                root_cause=f"Observed local URL load {self._payload(observation).get('url')}",
                impact="Local resources may be exposed to untrusted web content if access settings and page trust are unsafe",
                remediation="Restrict local URL loading, disable unnecessary file access, and validate page origins",
                limitations=["No file content was read and the actual exposure was not demonstrated"],
            )
        for observation in instances:
            payload = self._payload(observation)
            config = payload.get("configuration") or {}
            for key, severity, title in (
                ("allow_universal_access_from_file_urls", FindingSeverity.HIGH, "Universal access from file URLs is enabled"),
                ("allow_file_access_from_file_urls", FindingSeverity.MEDIUM, "Cross-file-URL access is enabled"),
            ):
                status = config.get(key, {})
                if status.get("status") == "CONFIRMED" and status.get("value") is True:
                    config_instance_id = self._instance_id(payload)
                    matching_loads = [
                        item for item in file_loads
                        if config_instance_id is not None
                        and self._instance_id(self._payload(item)) == config_instance_id
                    ]
                    missing_instance_ids = config_instance_id is None or any(
                        self._instance_id(self._payload(item)) is None for item in file_loads
                    )
                    other_instance_loads = [
                        item for item in file_loads
                        if config_instance_id is None or self._instance_id(self._payload(item)) != config_instance_id
                    ]
                    association_limitations = []
                    if missing_instance_ids:
                        association_limitations.append("Missing WebView instance ID; configuration and URL load cannot be associated to the same instance")
                    if other_instance_loads:
                        association_limitations.append("A file URL load belongs to a different or unverified WebView instance; no cross-instance unsafe configuration was confirmed")
                    if not matching_loads:
                        association_limitations.append("No file URL load was confirmed on the WebView instance with this configuration")
                    association_limitations.append("No actual local data access or sensitive data disclosure was demonstrated")
                    add_finding(
                        title=title,
                        category="WEBVIEW_FILE_ACCESS",
                        severity=severity,
                        confidence=FindingConfidence.HIGH if matching_loads else FindingConfidence.MEDIUM,
                        status=FindingValidationStatus.CONFIRMED if matching_loads else FindingValidationStatus.POTENTIAL,
                        observations_for_finding=[observation, *matching_loads],
                        component=str(payload.get("java_class") or observation.target.process_name),
                        root_cause=f"Runtime setting {key}=true" + (" with a local URL load observed" if matching_loads else ""),
                        impact="Local file content may become accessible to untrusted web content when file URL loading is reachable",
                        remediation=f"Disable {key} unless strictly required and prohibit untrusted file/content URL pages",
                        limitations=association_limitations,
                    )
        return result

    @staticmethod
    def _navigation_groups(observations: list[TaskObservation]) -> list[dict]:
        attempts: dict[str, dict] = {}
        unmatched_callbacks: list[TaskObservation] = []
        unmatched_external: list[TaskObservation] = []
        navigation_types = {
            "webview_url_load", "webview_navigation_callback", "webview_external_navigation",
            "webview_navigation_test_started",
        }
        for observation in observations:
            payload = FindingValidator._payload(observation)
            if payload.get("type") not in navigation_types:
                continue
            navigation_id = payload.get("navigation_id")
            if payload.get("type") == "webview_url_load" and navigation_id:
                attempts.setdefault(str(navigation_id), {
                    "navigation_id": str(navigation_id),
                    "observations": [],
                    "url": payload.get("url"),
                    "scheme": payload.get("scheme"),
                    "method": payload.get("method"),
                    "webview_instance_id": FindingValidator._instance_id(payload),
                    "source": payload.get("source"),
                    "harness_input": payload.get("harness_input") is True,
                    "input_source": payload.get("input_source") or ("APP_ORIGIN" if payload.get("harness_input") is not True else "HARNESS_PROVIDED"),
                    "untrusted_input": payload.get("untrusted_input") is True,
                })
            if navigation_id and str(navigation_id) in attempts:
                attempts[str(navigation_id)]["observations"].append(observation)
            elif payload.get("type") in {"webview_navigation_callback", "webview_external_navigation"}:
                if payload.get("type") == "webview_navigation_callback":
                    unmatched_callbacks.append(observation)
                else:
                    unmatched_external.append(observation)

        for observation in unmatched_callbacks:
            payload = FindingValidator._payload(observation)
            instance_id = FindingValidator._instance_id(payload)
            url = payload.get("url")
            for group in attempts.values():
                if group["webview_instance_id"] == instance_id and group["url"] == url:
                    group["observations"].append(observation)
                    break
        for observation in unmatched_external:
            payload = FindingValidator._payload(observation)
            url = payload.get("url")
            for group in attempts.values():
                if url is not None and group["url"] == url:
                    group["observations"].append(observation)
                    break
        return list(attempts.values())

    @staticmethod
    def _navigation_result(group: dict) -> dict:
        app_handled = False
        allowed = False
        loaded = False
        load_failed = False
        external: dict | None = None
        for observation in group["observations"]:
            payload = FindingValidator._payload(observation)
            if payload.get("type") == "webview_navigation_callback":
                if payload.get("callback") == "shouldOverrideUrlLoading":
                    if payload.get("decision") == "ALLOWED":
                        allowed = True
                    elif payload.get("decision") == "BLOCKED":
                        app_handled = True
                if payload.get("callback") == "onPageFinished" and payload.get("load_status") == "LOADED":
                    loaded = True
                if payload.get("callback") == "onReceivedError" and payload.get("main_frame") is True:
                    load_failed = True
            elif payload.get("type") == "webview_external_navigation":
                candidate = payload.get("external_navigation")
                if isinstance(candidate, dict):
                    external = candidate
        external_status = external.get("status") if external else None
        if external_status == "EXTERNAL_OBSERVED":
            outcome = "EXTERNAL_LAUNCHED"
        elif loaded:
            outcome = "LOADED"
        elif external_status == "START_REQUEST_ACCEPTED":
            outcome = "EXTERNAL_START_ACCEPTED"
        elif load_failed:
            outcome = "LOAD_FAILED"
        elif app_handled:
            outcome = "APP_HANDLED"
        elif allowed:
            outcome = "ALLOWED"
        elif group["observations"]:
            outcome = "ATTEMPTED"
        else:
            outcome = "UNKNOWN"
        return {
            "outcome": outcome,
            "decision": "ALLOWED" if allowed else ("APP_HANDLED" if app_handled else "UNKNOWN"),
            "load_status": "LOADED" if loaded else ("LOAD_FAILED" if load_failed else "UNKNOWN"),
            "external_navigation": external,
        }

    @staticmethod
    def _add_navigation_finding(add_finding, group: dict) -> None:
        result = FindingValidator._navigation_result(group)
        outcome = result["outcome"]
        url = str(group.get("url") or "")
        scheme = str(group.get("scheme") or urlparse(url).scheme.lower() or "unknown")
        observations = group["observations"]
        harness = group.get("harness_input") is True
        app_untrusted = group.get("untrusted_input") is True
        limitations = []
        if harness and not app_untrusted:
            limitations.append("The URL was supplied by the test harness; no App-side attacker-controlled source was proven")
        if result["decision"] == "UNKNOWN":
            limitations.append("The WebViewClient decision could not be confirmed")
        if result["load_status"] == "UNKNOWN" and outcome not in {"EXTERNAL_LAUNCHED", "EXTERNAL_START_ACCEPTED"}:
            limitations.append("The page load result was not observed")
        if result["external_navigation"] is None:
            limitations.append("No external Activity launch evidence was observed")

        if outcome == "EXTERNAL_LAUNCHED" and app_untrusted:
            add_finding(
                title="Untrusted WebView navigation caused an observed external Activity launch",
                category="WEBVIEW_NAVIGATION",
                severity=FindingSeverity.HIGH,
                confidence=FindingConfidence.HIGH,
                status=FindingValidationStatus.CONFIRMED,
                observations_for_finding=observations,
                component=str(group.get("method") or "WebView navigation"),
                root_cause=f"App-originated untrusted navigation to {url} was followed by independently observed external Activity launch evidence",
                impact="Untrusted navigation can influence an external application launch",
                remediation="Validate navigation targets before delegating them outside the App",
                navigation_id=group.get("navigation_id"),
                navigation_status=outcome,
                webview_instance_id=group.get("webview_instance_id"),
                navigation_source=str(group.get("source") or "UNKNOWN"),
                untrusted_input=True,
                external_navigation=result["external_navigation"],
                uncertain_facts=[],
            )
            return

        if outcome == "LOADED" and app_untrusted and scheme not in {"http", "https", "about"}:
            add_finding(
                title=f"Untrusted WebView navigation loaded a {scheme} URL",
                category="WEBVIEW_NAVIGATION",
                severity=FindingSeverity.MEDIUM,
                confidence=FindingConfidence.HIGH,
                status=FindingValidationStatus.CONFIRMED,
                observations_for_finding=observations,
                component=str(group.get("method") or "WebView navigation"),
                root_cause=f"App-originated untrusted navigation controlled the final {scheme} target {url}",
                impact="Untrusted input controlled the actual WebView origin",
                remediation="Constrain WebView navigation to reviewed HTTPS origins",
                navigation_id=group.get("navigation_id"),
                navigation_status=outcome,
                webview_instance_id=group.get("webview_instance_id"),
                navigation_source=str(group.get("source") or "UNKNOWN"),
                untrusted_input=True,
                external_navigation=result["external_navigation"],
                uncertain_facts=[],
            )
            return

        if outcome == "APP_HANDLED":
            add_finding(
                title="WebView navigation was handled by the App",
                category="WEBVIEW_NAVIGATION",
                severity=FindingSeverity.INFO,
                confidence=FindingConfidence.MEDIUM,
                status=FindingValidationStatus.CONFIRMED,
                observations_for_finding=observations,
                component=str(group.get("method") or "WebView navigation"),
                root_cause=f"shouldOverrideUrlLoading returned true for {url}; the App took over this navigation",
                impact="This proves App handling, not a policy block or vulnerability",
                remediation="Verify the App handler before making a security conclusion",
                navigation_id=group.get("navigation_id"),
                navigation_status=outcome,
                webview_instance_id=group.get("webview_instance_id"),
                navigation_source=str(group.get("source") or "UNKNOWN"),
                untrusted_input=app_untrusted,
                external_navigation=result["external_navigation"],
                uncertain_facts=limitations,
                limitations=limitations,
            )
            return

        if outcome == "LOAD_FAILED":
            add_finding(
                title="WebView navigation load failed",
                category="WEBVIEW_NAVIGATION",
                severity=FindingSeverity.INFO,
                confidence=FindingConfidence.MEDIUM,
                status=FindingValidationStatus.CONFIRMED,
                observations_for_finding=observations,
                component=str(group.get("method") or "WebView navigation"),
                root_cause=f"A main-frame load error was observed for {url}",
                impact="This proves load failure, not a security-policy block",
                remediation="Inspect error details separately from policy handling",
                navigation_id=group.get("navigation_id"),
                navigation_status=outcome,
                webview_instance_id=group.get("webview_instance_id"),
                navigation_source=str(group.get("source") or "UNKNOWN"),
                untrusted_input=app_untrusted,
                external_navigation=result["external_navigation"],
                uncertain_facts=limitations,
                limitations=limitations,
            )
            return

        add_finding(
            title="WebView navigation result is inconclusive",
            category="WEBVIEW_NAVIGATION",
            severity=FindingSeverity.LOW,
            confidence=FindingConfidence.LOW,
            status=FindingValidationStatus.INCONCLUSIVE,
            observations_for_finding=observations,
            component=str(group.get("method") or "WebView navigation"),
            root_cause=f"Navigation to {url} was observed, but the final App-side result or attacker control was not established",
            impact="A hook hit, callback return, or accepted Activity request alone does not establish a vulnerability",
            remediation="Collect page completion, load-error, App-handler, external launch, or trusted input-source evidence before making a verdict",
            navigation_id=group.get("navigation_id"),
            navigation_status="UNKNOWN" if outcome == "ATTEMPTED" else outcome,
            webview_instance_id=group.get("webview_instance_id"),
            navigation_source=str(group.get("source") or "UNKNOWN"),
            untrusted_input=app_untrusted,
            external_navigation=result["external_navigation"],
            uncertain_facts=limitations,
            limitations=limitations,
        )

    @staticmethod
    def _payload(observation: TaskObservation) -> dict:
        payload = observation.data.get("payload", observation.data)
        return payload if isinstance(payload, dict) else {"value": payload}

    @staticmethod
    def _instance_id(payload: dict) -> str | None:
        value = payload.get("webview_instance_id", payload.get("instance_id"))
        if value is None:
            return None
        normalized = str(value).strip()
        return normalized or None

    @staticmethod
    def _of_type(observations: list[TaskObservation], observation_type: str) -> list[TaskObservation]:
        return [item for item in observations if FindingValidator._payload(item).get("type") == observation_type]

    @staticmethod
    def _is_dangerous_method(name: str) -> bool:
        normalized = name.lower().replace("_", "")
        return any(marker in normalized for marker in _DANGEROUS_METHOD_MARKERS)

    @staticmethod
    def _is_untrusted_url(url: str) -> bool:
        scheme = urlparse(url).scheme.lower()
        return scheme in {"http", "https", "file", "content", "data", "javascript"}

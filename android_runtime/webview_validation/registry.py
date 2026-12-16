"""Governed WebView Validation capabilities; Phase 3F-2 adds fixed Canary File Access."""

from .models import AuthorizationRequirement, CapabilityDescriptor

_FORBIDDEN = [
    "JAVASCRIPT_EXECUTION", "BRIDGE_METHOD_INVOCATION", "ARBITRARY_JAVA_INVOCATION",
    "ARBITRARY_FRIDA_SCRIPT", "ARBITRARY_ADB_SHELL", "FILE_OR_BUSINESS_DATA_MODIFICATION",
]


def capability_registry() -> list[CapabilityDescriptor]:
    definitions = [
        ("WEBVIEW_BRIDGE_REGISTRATION_VALIDATION", "1+",
         ["WebView.addJavascriptInterface", "WebView.removeJavascriptInterface"],
         ["javascript_interface_observation", "navigation_context"],
         ["OBSERVE_REGISTRATION", "OBSERVE_REMOVAL"], True, None),
        ("WEBVIEW_FILE_ACCESS_BOUNDARY_VALIDATION", "23+",
         ["WebView.$init", "WebView.evaluateJavascript", "WebViewClient.shouldInterceptRequest",
          "java.io.FileInputStream", "chromium.renderer.CanaryAccess"],
         ["file_access_attempt", "file_access_request_observation", "file_access_renderer_observation", "file_access_callback"],
         ["CREATE_FIXED_CANARY_FIXTURE", "OBSERVE_EXACT_FIXTURE_ACCESS"], True, None),
        ("WEBVIEW_MIXED_CONTENT_VALIDATION", "21+", [], ["mixed_content_observation"], [], False, "Registered for planning only; no mixed-content validation is implemented in Phase 3F-1"),
        ("WEBVIEW_NAVIGATION_BOUNDARY_VALIDATION", "1+", [], ["navigation_observation"], [], False, "Registered for planning only; no navigation validation is implemented in Phase 3F-1"),
    ]
    return [CapabilityDescriptor(
        capability_id=name, supported_android_versions=versions, required_hooks=hooks,
        required_observations=observations, allowed_actions=allowed, forbidden_actions=_FORBIDDEN,
        required_authorization=AuthorizationRequirement(), timeout_limit=5,
        evidence_schema="webview_validation_result.schema.json",
        verification_rules=["RAW_FRIDA_EVIDENCE_ONLY", "EXACT_HOOK_METHOD", "IDENTITY_AND_TARGET_BINDING",
                            "STRICT_MONOTONIC_ORDER", "NO_FUTURE_ATTRIBUTION", "UNIQUE_EVIDENCE_REFS"],
        executable_this_phase=executable, unsupported_reason=unsupported,
    ) for name, versions, hooks, observations, allowed, executable, unsupported in definitions]


def require_capability(capability_id: str, *, for_execution=False) -> CapabilityDescriptor:
    matches = [item for item in capability_registry() if item.capability_id == capability_id]
    if not matches:
        raise ValueError("Unknown WebView Validation Capability")
    capability = matches[0]
    if for_execution and not capability.executable_this_phase:
        raise ValueError(capability.unsupported_reason or "Capability is not executable this phase")
    return capability

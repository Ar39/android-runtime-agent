"""Governed WebView security-boundary validation framework."""

from .bridge import verify_bridge_registration
from .file_access import verify_file_access_boundary
from .registry import capability_registry, require_capability
from .workflow import WebViewValidationExecutor, candidate_from_assessment, build_validation_plan, correlate_runtime_webview

__all__ = ["verify_bridge_registration", "verify_file_access_boundary", "capability_registry", "require_capability",
           "WebViewValidationExecutor", "candidate_from_assessment", "build_validation_plan", "correlate_runtime_webview"]

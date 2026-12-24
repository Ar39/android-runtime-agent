"""Plan an active WebView navigation test from the first Runtime Observation pass."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

from ..tasks.models import TaskObservation
from .models import WebViewTestInput, WebViewTestScope
from .script_generator import GeneratedWebViewScript, WebViewScriptGenerator


@dataclass
class PlannedNavigationTest:
    test_name: str
    script: GeneratedWebViewScript
    webview_instance_id: str
    test_url: str
    reason: str
    input_source: str = "HARNESS_PROVIDED"


@dataclass
class NavigationPlan:
    planned: PlannedNavigationTest | None
    reason: str


class WebViewNavigationPlanner:
    """Consume WebView Observations and select one concrete navigation target."""

    def __init__(self, generator=None) -> None:
        self.generator = generator

    def plan(
        self,
        observations: list[TaskObservation],
        test_input: WebViewTestInput,
    ) -> NavigationPlan:
        if WebViewTestScope.NAVIGATION not in test_input.test_scope:
            return NavigationPlan(None, "Navigation scope was not requested")
        test_url = test_input.metadata.get("navigation_test_url")
        if not isinstance(test_url, str) or not test_url.strip():
            return NavigationPlan(
                None,
                "No navigation_test_url was supplied; only passive navigation Observation was planned",
            )
        reason = self._constraint_reason(test_url, test_input.test_constraints)
        if reason is not None:
            return NavigationPlan(None, reason)
        instances = [
            item for item in observations
            if item.data.get("payload", item.data).get("type") == "webview_instance"
            and (
                item.data.get("payload", item.data).get("webview_instance_id")
                or item.data.get("payload", item.data).get("instance_id")
            ) is not None
        ]
        if not instances:
            return NavigationPlan(
                None,
                "No live WebView instance was observed for an active navigation test",
            )
        def instance_id_of(item):
            payload = item.data.get("payload", item.data)
            value = payload.get("webview_instance_id", payload.get("instance_id"))
            return None if value is None else str(value)

        selected = test_input.metadata.get("navigation_webview_instance_id")
        if selected is not None:
            selected = str(selected)
            matching = [item for item in instances if instance_id_of(item) == selected]
            if not matching:
                return NavigationPlan(
                    None,
                    f"The selected WebView instance {selected} was not observed in the bound Discovery Task",
                )
            payload = matching[0].data.get("payload", matching[0].data)
            instance_id = instance_id_of(matching[0])
            reason = f"The explicitly selected WebView instance {instance_id} was used"
        else:
            candidates = instances
            selection_reason = "The only observed WebView instance was selected"
            if len(instances) > 1:
                def lifecycle_of(item):
                    payload = item.data.get("payload", item.data)
                    lifecycle = payload.get("activity_lifecycle_state")
                    if isinstance(lifecycle, dict):
                        if lifecycle.get("status") != "CONFIRMED":
                            return None
                        lifecycle = lifecycle.get("value")
                    return lifecycle if isinstance(lifecycle, str) else None

                resumed = [item for item in instances if lifecycle_of(item) == "RESUMED"]
                if len(resumed) != 1:
                    return NavigationPlan(
                        None,
                        "BLOCKED: Multiple WebView instances were observed and Activity/Lifecycle information "
                        "does not identify one RESUMED instance; navigation_webview_instance_id is required",
                    )
                candidates = resumed
                selection_reason = "The unique WebView associated with a RESUMED Activity was selected"
            selected_instance = candidates[0]
            payload = selected_instance.data.get("payload", selected_instance.data)
            instance_id = instance_id_of(selected_instance)
            reason = f"{selection_reason}: {instance_id}; no explicit instance was supplied"
        generator = self.generator or WebViewScriptGenerator()
        script = generator.build_navigation_test_script(instance_id, test_url)
        planned = PlannedNavigationTest(
            test_name="WEBVIEW_NAVIGATION_ACTIVE_TEST",
            script=script,
            webview_instance_id=instance_id,
            test_url=test_url,
            reason=reason,
        )
        return NavigationPlan(planned, planned.reason)

    @staticmethod
    def _constraint_reason(test_url: str, constraints) -> str | None:
        scheme = urlparse(test_url).scheme.lower()
        if scheme in {"http", "https"} and not constraints.allow_network:
            return "The selected navigation_test_url requires network access while allow_network is false"
        if scheme in {"file", "content"} and not constraints.allow_file_reads:
            return "The selected navigation_test_url requires file/content access while allow_file_reads is false"
        if scheme == "javascript":
            return "javascript: navigation requires an explicit Active Navigation Validation; it is not covered by allow_network or allow_file_reads"
        if scheme == "intent":
            return "intent: navigation requires an explicit Active Navigation Validation and external-launch evidence; it is not covered by allow_network or allow_file_reads"
        if scheme not in {"http", "https", "file", "content", "javascript", "intent"}:
            return f"Custom scheme {scheme or 'missing'} requires an explicit Active Navigation Validation and semantic review before execution"
        return None

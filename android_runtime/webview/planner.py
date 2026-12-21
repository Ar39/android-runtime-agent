"""Plan an active WebView navigation test from the first Runtime Observation pass."""

from __future__ import annotations

from dataclasses import dataclass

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
        if test_url.lower().startswith(("http://", "https://")) and not test_input.test_constraints.allow_network:
            return NavigationPlan(
                None,
                "The selected navigation_test_url requires network access while allow_network is false",
            )
        instances = [
            item for item in observations
            if item.data.get("payload", item.data).get("type") == "webview_instance"
            and item.data.get("payload", item.data).get("webview_instance_id") is not None
        ]
        if not instances:
            return NavigationPlan(
                None,
                "No live WebView instance was observed for an active navigation test",
            )
        payload = instances[0].data.get("payload", instances[0].data)
        instance_id = str(payload["webview_instance_id"])
        generator = self.generator or WebViewScriptGenerator()
        script = generator.build_navigation_test_script(instance_id, test_url)
        planned = PlannedNavigationTest(
            test_name="WEBVIEW_NAVIGATION_ACTIVE_TEST",
            script=script,
            webview_instance_id=instance_id,
            test_url=test_url,
            reason="The first observed WebView instance was selected to exercise all three navigation entry points",
        )
        return NavigationPlan(planned, planned.reason)

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from android_runtime.config import load_config
from android_runtime.models import SessionState
from android_runtime.service import RuntimeService
from android_runtime.tasks.models import RuntimeTask, TaskStatus, TaskTarget, TaskType
from android_runtime.webview.models import WebViewTestInput, WebViewTestScope
from tests.live.controlled_bridge_dex import CONTROLLED_BRIDGE_DEX_B64

SERIAL = os.getenv("ANDROID_RUNTIME_LIVE_SERIAL")
PACKAGE = os.getenv("ANDROID_RUNTIME_LIVE_PACKAGE", "com.google.android.apps.nexuslauncher")
PID = int(os.getenv("ANDROID_RUNTIME_LIVE_PID")) if os.getenv("ANDROID_RUNTIME_LIVE_PID") else None

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not SERIAL, reason="NOT RUN: an explicit authorized Android device is required for WebView runtime testing"),
]

FIXTURE_SOURCE = r'''
Java.perform(function () {
  Java.scheduleOnMainThread(function () {
    try {
      var ActivityThread = Java.use("android.app.ActivityThread");
      var application = ActivityThread.currentApplication();
      if (application === null) {
        throw new Error("currentApplication returned null");
      }
      var WebViewClass = Java.use("android.webkit.WebView");
      var view = WebViewClass.$new(application);
      var secondView = WebViewClass.$new(application);
      [view, secondView].forEach(function (current) {
        current.setTag("phase3aFixture");
        var settings = current.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setAllowFileAccessFromFileURLs(false);
        settings.setAllowUniversalAccessFromFileURLs(false);
      });
      var dexBytes = Java.use("android.util.Base64").decode("''' + CONTROLLED_BRIDGE_DEX_B64 + r'''", 0);
      var dexBuffer = Java.use("java.nio.ByteBuffer").wrap(dexBytes);
      var Loader = Java.use("dalvik.system.InMemoryDexClassLoader");
      var loader = Loader.$new(dexBuffer, application.getClassLoader());
      var BridgeClass = Java.ClassFactory.get(loader).use("com.example.phase3a.ControlledBridge");
      var bridge = BridgeClass.$new();
      view.addJavascriptInterface(bridge, "phase3aBridge");
      secondView.addJavascriptInterface(bridge, "phase3aBridge");
      globalThis.phase3aFixture = view;
      globalThis.phase3aFixtureSecond = secondView;
      globalThis.phase3aFixtureBridge = bridge;
      view.loadData("<html><body>phase3a controlled fixture one</body></html>", "text/html", "UTF-8");
      secondView.loadData("<html><body>phase3a controlled fixture two</body></html>", "text/html", "UTF-8");
      send({
        type: "fixture_ready",
        instance_id: Java.use("java.lang.System").identityHashCode(view),
        second_instance_id: Java.use("java.lang.System").identityHashCode(secondView),
        java_class: view.getClass().getName(),
        bridge_class: bridge.getClass().getName(),
        bridge_method: "phase3aPing"
      });
    } catch (error) {
      send({type: "error", description: String(error), stack: error.stack});
    }
  });
});
'''

CLEANUP_SOURCE = r'''
Java.perform(function () {
  Java.scheduleOnMainThread(function () {
    Java.choose("android.webkit.WebView", {
      onMatch: function (view) {
        try {
          if (String(view.getTag()) === "phase3aFixture") {
            try {
              view.removeJavascriptInterface("phase3aBridge");
              view.destroy();
            } finally {
              view.setTag(null);
            }
          }
        } catch (error) {
          send({type: "error", description: String(error)});
        }
      },
      onComplete: function () {
        send({type: "fixture_cleanup"});
      }
    });
  });
  setTimeout(function () { send({type: "runtime_task_complete"}); }, 250);
});
'''


def save_live_evidence(service, execution_id, name):
    if not execution_id:
        return
    evidence = service.tasks.get_script_evidence(execution_id)
    path = Path("artifacts/phase3f2_review_fix5_live") / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(evidence.model_dump_json(indent=2) + "\n", encoding="utf-8")


def target_from(session):
    return TaskTarget(
        device_serial=session.device_serial,
        package_name=session.package_name,
        process_name=session.process_name,
        pid=session.pid,
        process_identity=session.process_identity,
    )


def submit_script(service, session, source, purpose, capabilities=None, timeout=20):
    task = RuntimeTask(
        task_type=TaskType.FRIDA_SCRIPT_EXECUTE,
        session_id=session.session_id,
        target=target_from(session),
        parameters={
            "script_version": 1,
            "source": source,
            "purpose": purpose,
            "capabilities": capabilities or ["JAVA_HOOK", "METHOD_TRACE", "ARGUMENT_INSPECTION", "RETURN_VALUE_INSPECTION"],
            "expected_observations": ["fixture_ready", "fixture_cleanup", "webview_instance"],
            "metadata": {"controlled_fixture": True},
        },
        timeout=timeout,
    )
    return service.tasks.submit_task(task)


def wait_observation_type(service, task_id, observation_type, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = service.tasks.get_task(task_id)
        for observation in result.observations:
            if observation.data.get("payload", {}).get("type") == observation_type:
                return observation
        if result.status in {TaskStatus.FAILED, TaskStatus.TIMED_OUT, TaskStatus.STOP_UNCONFIRMED, TaskStatus.CANCELLED}:
            break
        time.sleep(0.05)
    return None


def test_live_webview_runtime_security_fixture(tmp_path):
    assert SERIAL and PACKAGE
    config = load_config()
    config.sessions.state_file = str(tmp_path / "sessions.json")
    config.tasks.state_dir = str(tmp_path / "tasks")
    config.tasks.session_poll_seconds = 0.1
    service = RuntimeService(config)
    target = service.inspector.resolve_target(SERIAL, PACKAGE, PID)
    session = service.sessions.create_session(SERIAL, PACKAGE, target.pid)
    attached = service.sessions.attach_session(session.session_id)
    assert attached.status == SessionState.ATTACHED
    fixture_task = None
    report = None
    try:
        fixture_task = submit_script(
            service,
            attached,
            FIXTURE_SOURCE,
            "Create a harmless WebView runtime fixture with no network or file content access",
        )
        ready = wait_observation_type(service, fixture_task.task_id, "fixture_ready", timeout=15)
        assert ready is not None, "Controlled WebView fixture was not created; inspect Task Observations"
        save_live_evidence(service, fixture_task.script_execution_id, "fixture_creation_evidence.json")
        stopped = service.tasks.stop_script_execution(fixture_task.script_execution_id)
        assert stopped.status.value == "SCRIPT_STOPPED"

        test_input = WebViewTestInput(
            device_serial=attached.device_serial,
            session_id=attached.session_id,
            package_name=attached.package_name,
            process_name=attached.process_name,
            pid=attached.pid,
            process_identity=attached.process_identity,
            test_scope=list(WebViewTestScope),
            test_constraints={
                "observe_only": True,
                "allow_network": False,
                "allow_file_reads": False,
                "allow_runtime_fixture": True,
                "max_script_timeout": 20,
            },
            custom_scripts=[],
            metadata={"controlled_fixture": True},
        )
        report = service.webview.run(test_input)
        report_path = Path("artifacts/phase3a_webview_report.json")
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
        live_report_path = Path("artifacts/phase3f2_review_fix5_live/webview_report.json")
        live_report_path.parent.mkdir(parents=True, exist_ok=True)
        live_report_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
        if report.executed_tests:
            save_live_evidence(
                service, report.executed_tests[0].execution_id, "webview_runtime_evidence.json",
            )

        assert report.execution_summary.succeeded == 1
        fixture_instance_id = ready.data["payload"]["instance_id"]
        second_fixture_instance_id = ready.data["payload"]["second_instance_id"]
        fixture_instance_ids = {fixture_instance_id, second_fixture_instance_id}
        assert len(fixture_instance_ids) == 2
        assert ready.data["payload"]["bridge_class"] == "com.example.phase3a.ControlledBridge"
        assert ready.data["payload"]["bridge_method"] == "phase3aPing"
        instances = [
            item for item in report.observations
            if item.data.get("payload", {}).get("type") == "webview_instance"
            and item.data.get("payload", {}).get("webview_instance_id") in fixture_instance_ids
        ]
        assert len(instances) == 2, "Both controlled WebView instances must be observed"
        for instance in instances:
            configuration = instance.data["payload"]["configuration"]
            assert configuration["javascript_enabled"]["value"] is True
            assert configuration["allow_file_access"]["value"] is False
            assert configuration["allow_content_access"]["value"] is False
            assert configuration["allow_universal_access_from_file_urls"]["value"] is False
        enumeration_failures = [
            item.data.get("payload", {})
            for item in report.observations
            if item.data.get("payload", {}).get("type") == "javascript_interfaces_unavailable"
            and item.data.get("payload", {}).get("webview_instance_id") in fixture_instance_ids
        ]
        if enumeration_failures:
            pytest.skip(
                "NOT RUN: this Android WebView does not expose getJavascriptInterfaces(); "
                "the shared controlled-Bridge regression is blocked: " + json.dumps(enumeration_failures)
            )
        registrations = [
            item for item in report.observations
            if item.data.get("payload", {}).get("type") == "javascript_interface_registered"
            and item.data.get("payload", {}).get("interface_name") == "phase3aBridge"
        ]
        assert len(registrations) == 2, "The same pre-registered Bridge must be discovered on both WebViews"
        assert {
            item.data["payload"]["webview_instance_id"] for item in registrations
        } == fixture_instance_ids
        for item in registrations:
            registration = item.data["payload"]
            assert registration["discovery_source"] == "existing_instance"
            assert any(
                method.get("name") == "phase3aPing"
                for method in registration["exposed_methods"]
            ), "The real annotation-derived fixture method was not observed"
        bridge_calls = [
            item for item in report.observations
            if item.data.get("payload", {}).get("type") == "javascript_bridge_call"
            and item.data.get("payload", {}).get("interface_name") == "phase3aBridge"
            and item.data.get("payload", {}).get("method_name") == "phase3aPing"
        ]
        if not bridge_calls:
            blocked = [
                item.data.get("payload", {})
                for item in report.observations
                if item.data.get("payload", {}).get("type") in {
                    "javascript_interfaces_unavailable",
                    "bridge_call_tracking_unavailable",
                    "bridge_method_hook_unavailable",
                    "controlled_fixture_invocation_unavailable",
                }
            ]
            if blocked:
                pytest.skip("NOT RUN: the authorized runtime could not track the shared controlled Bridge: " + json.dumps(blocked))
        assert len(bridge_calls) == 2, "Each controlled invocation must produce one ambiguous Observation, not per-WebView duplicates"
        invocation_arguments = set()
        for item in bridge_calls:
            fixture_call = item.data["payload"]
            assert fixture_call["attribution_status"] == "ambiguous"
            assert fixture_call["webview_instance_id"] is None
            assert set(fixture_call["candidate_webview_instance_ids"]) == fixture_instance_ids
            assert fixture_call["interface_attribution_status"] == "verified"
            assert fixture_call["interface_name"] == "phase3aBridge"
            assert fixture_call["interface_class"] == "com.example.phase3a.ControlledBridge"
            assert fixture_call["origin_verified"] is False
            assert fixture_call["origin_trusted"] is None
            assert fixture_call["call_observed"] is True
            assert fixture_call["original_invocation_count"] == 1
            argument = fixture_call["arguments"][0]
            invocation_arguments.add(argument)
            assert fixture_call["return_value"] == "phase3a:" + argument
        assert len(invocation_arguments) == 2
        assert len({item.data["payload"]["bridge_object_id"] for item in bridge_calls}) == 1
        assert report.evidence_refs
        assert report.executed_tests[0].execution_id
        assert report.test_plan.target.process_identity == attached.process_identity
        assert all(
            finding.validation_status != "CONFIRMED" or finding.severity in {"INFO", "LOW"}
            for finding in report.findings
        ), "Controlled fixture must not be promoted to a host vulnerability"
        assert any("Controlled runtime fixture" in item for item in report.limitations)
    finally:
        if fixture_task is not None:
            try:
                cleanup = submit_script(
                    service,
                    attached,
                    CLEANUP_SOURCE,
                    "Destroy only the controlled WebView fixture and remove its test Bridge",
                    timeout=10,
                )
                service.tasks.wait_task(cleanup.task_id, timeout=15)
                save_live_evidence(service, cleanup.script_execution_id, "fixture_cleanup_evidence.json")
            except Exception:
                pass
        detached = service.sessions.detach_session(attached.session_id)
        assert detached.status == SessionState.CLOSED
        service.shutdown()

from __future__ import annotations

import os
import time

import pytest

from android_runtime.config import load_config
from android_runtime.models import SessionState
from android_runtime.service import RuntimeService
from android_runtime.tasks.models import TaskStatus
from android_runtime.webview.models import WebViewTestInput, WebViewTestScope

SERIAL = os.getenv("ANDROID_RUNTIME_LIVE_SERIAL")
PACKAGE = os.getenv("ANDROID_RUNTIME_LIVE_PACKAGE")
PID = int(os.getenv("ANDROID_RUNTIME_LIVE_PID")) if os.getenv("ANDROID_RUNTIME_LIVE_PID") else None

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not SERIAL, reason="NOT RUN: an explicit authorized Android device is required for WebView Mixed Content testing"),
]


SOURCE = r'''
Java.perform(function () {
  Java.scheduleOnMainThread(function () {
    try {
      var ActivityThread = Java.use("android.app.ActivityThread");
      var application = ActivityThread.currentApplication();
      if (application === null) throw new Error("currentApplication returned null");
      var WebView = Java.use("android.webkit.WebView");
      var view = WebView.$new(application);
      view.setTag("phase3f3MixedContentFixture");
      Java.choose("android.app.Activity", {
        onMatch: function (activity) {
          try {
            var LayoutParams = Java.use("android.view.ViewGroup$LayoutParams");
            activity.addContentView(view, LayoutParams.$new(-1, -1));
          } catch (_) {}
        },
        onComplete: function () {}
      });
      var settings = view.getSettings();
      settings.setJavaScriptEnabled(true);
      settings.setMixedContentMode(2);
      var currentPages = {};
      var WebViewClient = Java.use("android.webkit.WebViewClient");
      var intercept = WebViewClient.shouldInterceptRequest.overload("android.webkit.WebView", "android.webkit.WebResourceRequest");
      var originalIntercept = intercept;
      intercept.implementation = function (currentView, request) {
        var url = String(request.getUrl());
        var pageUrl = null;
        try { pageUrl = String(currentView.getUrl()); } catch (_) {}
        if (pageUrl === null || pageUrl === "null" || pageUrl === undefined) {
          pageUrl = currentPages[Java.use("java.lang.System").identityHashCode(currentView)] || null;
        }
        if (pageUrl !== null && pageUrl.toLowerCase().indexOf("https://") === 0 && url.toLowerCase().indexOf("http://") === 0) {
          send({
            type: "mixed_content_request",
            webview_instance_id: Java.use("java.lang.System").identityHashCode(currentView),
            page_url: pageUrl,
            resource_url: url,
            resource_type: url.indexOf(".js") !== -1 ? "SCRIPT" : url.indexOf(".css") !== -1 ? "CSS" : "IMAGE",
            status: "ATTEMPTED",
            renderer_pid: null
          });
        }
        return originalIntercept.call(this, currentView, request);
      };
      view.setWebViewClient(WebViewClient.$new());
      currentPages[Java.use("java.lang.System").identityHashCode(view)] = "https://phase3f3.invalid";
      view.loadDataWithBaseURL(
        "https://phase3f3.invalid",
        "<html><body>phase3f3 mixed content fixture<img src='http://phase3f3.invalid/image.png'><script src='http://phase3f3.invalid/script.js'></script><link rel='stylesheet' href='http://phase3f3.invalid/style.css'></body></html>",
        "text/html",
        "UTF-8",
        null
      );
      view.evaluateJavascript("var img=new Image();img.src='http://phase3f3.invalid/image.png';fetch('http://phase3f3.invalid/script.js').catch(function(){});", null);
      send({type: "mixed_content_fixture_ready", instance_id: Java.use("java.lang.System").identityHashCode(view)});
      setTimeout(function () { send({type: "runtime_task_complete"}); }, 8000);
    } catch (error) {
      send({type: "error", description: String(error), stack: error.stack});
    }
  });
});
'''


def target_from(session):
    from android_runtime.tasks.models import TaskTarget
    return TaskTarget(
        device_serial=session.device_serial,
        package_name=session.package_name,
        process_name=session.process_name,
        pid=session.pid,
        process_identity=session.process_identity,
    )


def submit_script(service, session, source, purpose, capabilities=None, timeout=20):
    from android_runtime.tasks.models import RuntimeTask, TaskType
    task = RuntimeTask(
        task_type=TaskType.FRIDA_SCRIPT_EXECUTE,
        session_id=session.session_id,
        target=target_from(session),
        parameters={
            "script_version": 1,
            "source": source,
            "purpose": purpose,
            "capabilities": capabilities or ["JAVA_HOOK"],
            "expected_observations": ["mixed_content_fixture_ready", "mixed_content_request"],
            "metadata": {"controlled_mixed_content_fixture": True},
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


def test_live_webview_mixed_content_runtime_fixture(tmp_path):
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
    try:
        fixture_task = submit_script(
            service,
            attached,
            SOURCE,
            "Create a harmless HTTPS-base WebView Mixed Content fixture with HTTP image, script, and CSS references",
        )
        ready = wait_observation_type(service, fixture_task.task_id, "mixed_content_fixture_ready", timeout=15)
        assert ready is not None, "Controlled Mixed Content fixture was not created; inspect Task Observations"
        request = wait_observation_type(service, fixture_task.task_id, "mixed_content_request", timeout=10)
        assert request is not None, "No Mixed Content request was observed; inspect Task Observations"
        result = service.tasks.wait_task(fixture_task.task_id, timeout=25)
        assert result is not None
        assert result.status == TaskStatus.SUCCEEDED, result.model_dump(mode="json")
    finally:
        if fixture_task is not None:
            try:
                service.tasks.stop_script_execution(fixture_task.script_execution_id)
            except Exception:
                pass
        detached = service.sessions.detach_session(attached.session_id)
        assert detached.status == SessionState.CLOSED
        service.shutdown()

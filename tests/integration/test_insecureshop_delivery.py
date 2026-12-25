from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import json
import base64
import re
import time

import pytest

from android_runtime.active.canary import controlled_request_identity
from android_runtime.active.store import ActiveValidationStore
from android_runtime.installed_apps import DEFAULT_INSECURESHOP_PACKAGE as PACKAGE
from android_runtime.models import FridaScriptRuntimeStatus, ProcessInfo, utc_now
from android_runtime.scripts.models import compute_script_hash
from android_runtime.webview_validation.file_access import CANARY_ID
from tests.integration.test_active_validation_api import (
    authorize_validation, issue_operator_token, wait_validation,
)
from tests.integration.test_runtime_api import (
    ATTACHMENT_ID, PID, SERIAL, client, orchestration_selectors, runtime,
    submit_surface_for_candidate, submit_task, wait_for_task,
)

BASE = "/api/v1/active-validations"
CAP = "INTENT_DELIVERY_PROBE"
EXPLICIT = PACKAGE + ".ExplicitActivity"
LINK = PACKAGE + ".DiscoveredLinkActivity"
NOFILTER = PACKAGE + ".NoFilterActivity"
SCHEME = "actualscheme"
HOST = "actual.invalid"
PATH = "/actual-path"
URI = f"{SCHEME}://{HOST}{PATH}"
DUMP = f'''Activity Resolver Table:
  Non-Data Actions:
      android.intent.action.VIEW:
        abc {PACKAGE}/.ExplicitActivity filter 111 exported=true
          Action: "android.intent.action.VIEW"
          Category: "android.intent.category.DEFAULT"
  Schemes:
      {SCHEME}:
        def {PACKAGE}/.DiscoveredLinkActivity filter 222 exported=true
          Action: "android.intent.action.VIEW"
          Category: "android.intent.category.DEFAULT"
          Category: "android.intent.category.BROWSABLE"
          Scheme: "{SCHEME}"
          Host: "{HOST}"
          Path: "{PATH}"
Receiver Resolver Table:
Service Resolver Table:
Packages:
  Package [{PACKAGE}]:
    versionCode=42
    versionName=4.2-device
    requested permissions:
      android.permission.INTERNET: granted=true
    activities:
      {PACKAGE}/.ExplicitActivity
      {PACKAGE}/.DiscoveredLinkActivity
      {PACKAGE}/.NoFilterActivity
Compiler stats:
  [{PACKAGE}]
    base.apk - 1
'''


@pytest.fixture
def installed_case(request, client, runtime, monkeypatch):
    service, _, adb, frida = runtime
    adb.installed_apk_hash.return_value = "b" * 64
    adb.dump_package.return_value = DUMP
    adb.list_installed_packages.return_value = [PACKAGE]
    process = ProcessInfo(pid=PID, name=PACKAGE, uid=10001)
    adb.list_running_processes.return_value = [process]
    adb.list_running_processes_with_uid.return_value = [process]
    frida.enumerate_processes.return_value = [process]
    frida.attach_process.return_value.process_name = PACKAGE
    session = client.post("/api/v1/sessions", json={
        "device_serial": SERIAL, "package_name": PACKAGE, "pid": PID,
    }).json()
    surface = submit_surface_for_candidate(client, session)
    assert client.post(f"/api/v1/sessions/{session['session_id']}/attach").is_success
    job = submit_task(client, session, "INTENT_CANDIDATE_ANALYSIS", {
        "surface_task_ids": [surface["task_id"]],
    })
    analysis = wait_for_task(client, job.json()["task_id"])
    assert analysis["status"] == "SUCCEEDED", analysis.get("errors")
    component = getattr(request, "param", EXPLICIT)
    candidate = next(item for item in analysis["result"]["candidates"] if item["component_name"] == component)
    plan = next(item for item in analysis["result"]["validation_plans"] if item["candidate_id"] == candidate["candidate_id"])
    assert plan["status"] == "READY", (plan["blocked_reasons"], candidate)
    body = dict(
        analysis_task_id=analysis["result"]["analysis_task_id"],
        candidate_id=candidate["candidate_id"],
        validation_plan_id=plan["plan_id"],
        validation_type=CAP,
    )
    sent = []
    sources = []
    options = {"receive": True, "webview": True, "complete": True}
    scripts = {}

    def create(attachment, execution, source, handler, cleanup_callback=None):
        match = re.search(r"^const binding = (.+);$", source, re.MULTILINE)
        assert match
        binding = json.loads(match.group(1))
        scripts[execution] = {"binding": binding, "handler": handler, "attachment": attachment}
        sources.append(source)
        if options.get("before_load"):
            options["before_load"]()
        return FridaScriptRuntimeStatus(execution_id=execution, attachment_id=attachment, loaded=False, destroyed=False)

    def load(execution):
        state = scripts[execution]
        binding = state["binding"]
        file_fixture = binding.get("file_access_fixture")
        if options.get("fail"):
            raise RuntimeError("Injected Runtime failure")
        def emit(kind, **extra):
            payload = {"type": kind, "binding": binding, **extra}
            if options.get("foreign_binding") and kind == "activity_received":
                payload["binding"] = {**binding, "session_id": "SES_" + "0" * 32}
            state["handler"]({"type": "send", "payload": payload})
        installed_hooks = ["Activity.onCreate", "Activity.onNewIntent", "WebView.loadUrl"]
        if options.get("posture"):
            installed_hooks += ["WebView.$init", "WebView.addJavascriptInterface", "WebView.removeJavascriptInterface"]
        if file_fixture:
            installed_hooks += ["WebView.evaluateJavascript", "WebViewClient.shouldInterceptRequest",
                                "java.io.FileInputStream"]
        emit("hooks_installed", installed=installed_hooks, unavailable=[])
        if binding["intent_type"] == "DEEP_LINK":
            resolver = options.get("resolver", "RESOLVER_MATCHED")
            if resolver == "AMBIGUOUS":
                candidates = [f"{PACKAGE}/{LINK}", "com.other.browser/com.other.browser.Browser"]
                selected = None
            elif resolver == "NO_MATCH":
                candidates, selected = [], None
            elif resolver == "OTHER_TARGET":
                candidates, selected = ["com.other.browser/com.other.browser.Browser"], "com.other.browser/com.other.browser.Browser"
                resolver = "RESOLVER_MATCHED"
            else:
                candidates = [f"{PACKAGE}/{LINK}"]
                selected = candidates[0]
            emit("resolver_result", status=resolver, candidates=candidates, selected_component=selected)
        should_send = binding["intent_type"] == "EXPLICIT_ACTIVITY" or options.get("resolver", "RESOLVER_MATCHED") == "RESOLVER_MATCHED" and options.get("resolver") != "OTHER_TARGET"
        if options.get("resolver") == "OTHER_TARGET":
            should_send = False
        def webview_event(index=1, before=False, activity_override=None, monotonic_override=None):
            scenario = options.get("webview_attribution", "target")
            activity_class = component
            activity_instance = activity_override or "activity-1"
            hint = "UNSPECIFIED"
            monotonic = 999 if before else 1001 + index
            if monotonic_override is not None:
                monotonic = monotonic_override
            if scenario == "other_activity":
                activity_class, activity_instance = PACKAGE + ".OtherActivity", "activity-other"
            elif scenario == "no_instance":
                activity_instance = None
            elif scenario == "conflict":
                activity_instance, hint = "activity-conflict", "AMBIGUOUS_ATTRIBUTION"
            elif scenario == "missing_time":
                monotonic = None
            observed_url = options.get("webview_url") or (
                f"file:///data/user/0/{PACKAGE}/cache/phase3f2/{file_fixture['fixture_id']}/source/page.html"
                if file_fixture and file_fixture["scenario"] not in {"CONTENT_URI", "FILE_ORIGIN"} else
                "https://phase3f2.invalid" if file_fixture else binding["data_uri"] or "about:blank"
            )
            if options.get("webview_monotonic") is not None:
                monotonic = options["webview_monotonic"]
            emit("webview_invocation", dispatch_id=None if before else binding["dispatch_id"],
                 webview_instance=f"wv-{index}", webview_instance_id=f"wv-{index}",
                 controlled_fixture_id=file_fixture["fixture_id"] if index == 1 and file_fixture is not None else None,
                 context_class=component, activity_class=activity_class,
                 activity_instance_id=activity_instance, activity_lifecycle_state="RESUMED",
                 attribution_hint=hint, event_monotonic_ms=monotonic,
                 hook="WebView.loadUrl", method="loadUrl",
                 observed_url=observed_url,
                 call_stack="com.example.WebViewActivity.onCreate <- android.app.Activity.performCreate")
            if options.get("navigation_callbacks") and not before:
                common = dict(
                    dispatch_id=binding["dispatch_id"], webview_instance=f"wv-{index}", webview_instance_id=f"wv-{index}",
                    context_class=component, activity_class=activity_class, activity_instance_id=activity_instance,
                    activity_lifecycle_state="RESUMED", attribution_hint=hint,
                )
                emit("webview_invocation", **common, event_monotonic_ms=monotonic + 1,
                     hook="WebViewClient.onPageStarted", method="onPageStarted", observed_url=observed_url)
                emit("webview_invocation", **common, event_monotonic_ms=monotonic + 2,
                     hook="WebViewClient.onPageFinished", method="onPageFinished", observed_url=observed_url,
                     current_url=options.get("current_url", observed_url))
        if options.get("webview_before_dispatch"):
            webview_event(before=True)
        if should_send:
            emit("dispatch_started", dispatch_id=binding["dispatch_id"], dispatch_monotonic_ms=1000)
            emit("intent_sent", dispatch_id=binding["dispatch_id"])
            sent.append(binding)
            if options.get("webview_before_receive") and options["webview"]:
                webview_event()
            if options["receive"]:
                instances = options.get("activity_instances", ["activity-1"])
                for receive_index, instance in enumerate(instances):
                    extras_by_instance = options.get("intent_extras_sequence", [])
                    extra_values = (
                        extras_by_instance[receive_index] if receive_index < len(extras_by_instance)
                        else options.get("intent_extras", {})
                    )
                    extras = {
                        "status": "COMPLETE", "total_count": len(extra_values), "truncated": False,
                        "filtered": False, "reason": None,
                        "items": [
                            {"name": name, "value_type": "java.lang.String", "value": value,
                             "value_available": True, "filtered": False, "truncated": False, "reason": None}
                            for name, value in extra_values.items()
                        ],
                    }
                    emit("activity_received", dispatch_id=binding["dispatch_id"], component=component,
                         activity_instance_id=instance, activity_lifecycle_state="RESUMED",
                         event_monotonic_ms=1001 + receive_index, action=binding["action"], data_uri=binding["data_uri"],
                         hook="Activity.onCreate", pid=PID, extras=extras)
            if options.get("posture") and options["webview"] and not options.get("webview_before_receive"):
                webview_event()
                property_values = {
                    "javaScriptEnabled": True, "allowFileAccess": True, "allowContentAccess": True,
                    "allowFileAccessFromFileURLs": True, "allowUniversalAccessFromFileURLs": True,
                    "mixedContentMode": 2, "safeBrowsingEnabled": False, "domStorageEnabled": True,
                }
                if file_fixture:
                    scenario = file_fixture["scenario"]
                    property_values.update(
                        javaScriptEnabled=True,
                        allowFileAccess=scenario != "CONFIG_DISABLED_DENIED",
                        allowContentAccess=scenario == "CONFIG_ENABLED_NO_ACCESS",
                        allowFileAccessFromFileURLs=scenario in {"SAME_ORIGIN", "RISKY_FILE_ORIGIN_ACCESS", "CONFIG_ENABLED_NO_ACCESS"},
                        allowUniversalAccessFromFileURLs=scenario == "CONFIG_ENABLED_NO_ACCESS",
                    )
                methods = {
                    "javaScriptEnabled": "getJavaScriptEnabled", "allowFileAccess": "getAllowFileAccess",
                    "allowContentAccess": "getAllowContentAccess",
                    "allowFileAccessFromFileURLs": "getAllowFileAccessFromFileURLs",
                    "allowUniversalAccessFromFileURLs": "getAllowUniversalAccessFromFileURLs",
                    "mixedContentMode": "getMixedContentMode", "safeBrowsingEnabled": "getSafeBrowsingEnabled",
                    "domStorageEnabled": "getDomStorageEnabled",
                }
                common = dict(dispatch_id=binding["dispatch_id"], webview_instance_id="wv-1",
                              activity_class=component, activity_instance_id="activity-1",
                              activity_lifecycle_state="RESUMED")
                emit("webview_settings_observation", **common, attribution_hint="UNSPECIFIED", event_monotonic_ms=1101,
                     properties=[{"property": name, "observed_value": value, "collection_status": "OBSERVED",
                                  "source_method": methods[name], "error": None} for name, value in property_values.items()])
                emit("webview_debugging_observation", dispatch_id=binding["dispatch_id"], scope="PROCESS_GLOBAL",
                     webview_instance_id=None, activity_instance_id=None, event_monotonic_ms=1102,
                     property={"property": "webContentsDebuggingEnabled", "observed_value": None,
                               "collection_status": "UNSUPPORTED", "source_method": "WebView.isWebContentsDebuggingEnabled",
                               "error": "No public read-only Getter"})
                emit("javascript_interface_observation", **common, event="REGISTERED", interface_class="com.example.Bridge",
                     interface_name="bridge", hook="WebView.addJavascriptInterface", method="addJavascriptInterface", event_monotonic_ms=1103)
                emit("javascript_interface_observation", **common, event="REMOVED", interface_class=None,
                     interface_name="bridge", hook="WebView.removeJavascriptInterface", method="removeJavascriptInterface", event_monotonic_ms=1104)
                if file_fixture:
                    scenario = file_fixture["scenario"]
                    fixture_id = file_fixture["fixture_id"]
                    if scenario == "CONTENT_URI":
                        resource = f"content://com.insecureshop.phase3f2.fixture/{fixture_id}/canary.txt"
                        source_origin, target_origin = "https://phase3f2.invalid", "content://com.insecureshop.phase3f2.fixture"
                        access_type, native_hook, native_method = "CONTENT", "android.content.ContentResolver.openInputStream", "openInputStream"
                    else:
                        root = f"file:///data/user/0/{PACKAGE}/cache/phase3f2/{fixture_id}"
                        directory = "source" if scenario == "SAME_ORIGIN" else "target"
                        resource = f"{root}/{directory}/canary.txt"
                        source_origin = "https://phase3f2.invalid" if scenario == "FILE_ORIGIN" else f"{root}/source"
                        target_origin = f"{root}/{directory}"
                        access_type, native_hook, native_method = "FILE", "java.io.FileInputStream", "$init"
                    file_common = dict((key, value) for key, value in common.items() if key != "activity_class")
                    request_binding = {
                        "validation_id": binding["validation_id"], "task_id": binding["task_id"],
                        "dispatch_id": binding["dispatch_id"],
                        "file_access_fixture": {"fixture_id": fixture_id, "scenario": scenario},
                    }
                    request_id = controlled_request_identity(request_binding, "wv-1")
                    file_common.update(fixture_id=fixture_id, scenario=scenario, resource_uri=resource,
                                       request_id=request_id, canary_id=CANARY_ID,
                                       request_uri=f"{resource}?request_id={request_id}",
                                       source_origin=source_origin, target_origin=target_origin, access_type="FILE")
                    if scenario == "CONTENT_URI":
                        emit("file_access_unsupported", fixture_id=fixture_id, scenario=scenario,
                             support_status="UNSUPPORTED", detail="No real dedicated ContentProvider Fixture is registered",
                             event_monotonic_ms=1105)
                        emit("file_access_cleanup", fixture_id=fixture_id, cleanup_status="COMPLETE", cleanup_errors=[],
                             event_monotonic_ms=1106)
                    elif scenario == "CONFIG_ENABLED_NO_ACCESS":
                        file_common.update(resource_uri=None, request_uri=None, source_origin=None, target_origin=None)
                        emit("file_access_fixture_complete", **file_common, event_monotonic_ms=1105)
                        emit("file_access_cleanup", **file_common, cleanup_status="COMPLETE", cleanup_errors=[], event_monotonic_ms=1106)
                    else:
                        emit("file_access_attempt", **file_common, access_attempted=True, event_monotonic_ms=1105)
                        emit("file_access_request_observation", **file_common, request_observed=True, event_monotonic_ms=1106)
                        behavior = options.get("file_access_behavior", "ALLOWED")
                        if behavior != "ATTEMPT_ONLY":
                            emit("file_access_native_observation", **file_common,
                                 native_result="DENIED" if behavior == "DENIED" else "ALLOWED",
                                 native_error="java.io.FileNotFoundException" if behavior == "DENIED" else None,
                                 process_scope="APP_PROCESS_ONLY", hook="java.io.FileInputStream", method="$init",
                                 event_monotonic_ms=1107)
                        if behavior != "ATTEMPT_ONLY":
                            emit("file_access_callback", **file_common,
                                 callback_status="DENIED" if behavior == "DENIED" else "LOADED",
                                 observed_content_base64=None if behavior == "DENIED" else base64.b64encode(b"phase3f2 harmless canary v1\n").decode(),
                                 event_monotonic_ms=1108)
                        emit("file_access_fixture_complete", **file_common, event_monotonic_ms=1109)
                        emit("file_access_cleanup", **file_common, cleanup_status="COMPLETE", cleanup_errors=[], event_monotonic_ms=1110)
            if options["webview"] and not options.get("webview_before_receive") and not options.get("posture"):
                if options.get("activity_instances"):
                    for event_index, instance in enumerate(options["activity_instances"], 1):
                        webview_event(index=event_index, activity_override=instance, monotonic_override=1100 + event_index)
                else:
                    webview_event()
                    if options.get("multiple_webviews"):
                        webview_event(index=2)
        if options["complete"]:
            emit("runtime_task_complete", sent=bool(sent))
        return FridaScriptRuntimeStatus(execution_id=execution, attachment_id=state["attachment"], loaded=True, destroyed=False)

    frida.create_script.side_effect = create
    frida.load_script.side_effect = load
    frida.unload_script.side_effect = lambda execution: FridaScriptRuntimeStatus(
        execution_id=execution, attachment_id=ATTACHMENT_ID, loaded=False, destroyed=True)
    frida.get_script_runtime_status.side_effect = lambda execution: FridaScriptRuntimeStatus(
        execution_id=execution, attachment_id=ATTACHMENT_ID, loaded=True, destroyed=False)
    return body, sent, options, session, sources


def prepare(client, body, authorized=True):
    response = client.post(BASE + "/prepare", json=body)
    assert response.status_code == 201, response.text
    result = response.json()
    assert result["execution"]["intent"]["dispatch_status"] == "PREPARED"
    validation = result["validation"]["validation_id"]
    if authorized:
        response = authorize_validation(client, validation, capabilities=[CAP], seconds=60)
        assert response.is_success, response.text
        assert response.json()["execution"]["intent"]["dispatch_status"] == "AUTHORIZED"
    return validation


def submit(client, validation):
    return client.post(f"{BASE}/{validation}/submit")


def assert_no_delivery(client, validation, sent, status):
    state = client.get(f"{BASE}/{validation}").json()["execution"]
    assert not sent and not state["observation_refs"] and not state["intent"]["events"]
    assert not state["intent"]["dispatched_at"] and state["intent"]["dispatch_status"] == status


@pytest.mark.parametrize("installed_case", [EXPLICIT, LINK], indirect=True)
def test_discovered_delivery_activity_and_webview(client, installed_case):
    body, sent, _, session, sources = installed_case
    validation = prepare(client, body)
    assert submit(client, validation).is_success
    result = wait_validation(client, validation)
    execution = result["execution"]
    report = execution["intent"]
    assert execution["execution_status"] == "COMPLETED", (execution, result["runtime_result"]["errors"])
    assert execution["evidence_chain_status"] == "COMPLETE"
    assert execution["security_outcome"] == "NOT_EVALUATED" and not execution["business_outcome_verified"]
    assert report["dispatch_status"] == "SENT" and report["observation_status"] == "RECEIVED"
    assert report["received_at"] and not report["handled_at"]
    assert report["package_name"] == PACKAGE and report["apk_sha256"] == "b" * 64
    assert report["candidate_id"] == body["candidate_id"] and report["plan_id"] == body["validation_plan_id"]
    assert report["hook_statuses"]["WebView.loadUrl"] == "INSTALLED"
    methods = {item["method_invocation"] for item in report["runtime_events"]}
    assert "loadUrl" in methods and "Activity.onCreate" in methods
    assert all(item["artifact_hash"] == execution["script_hash"] for item in report["runtime_events"])
    assert len(sent) == 1 and sent[0]["session_id"] == session["session_id"]
    if body["candidate_id"] and report["intent_type"] == "DEEP_LINK":
        assert report["data_uri"] == URI and report["resolver_status"] == "RESOLVER_MATCHED"
        assert report["resolved_component"] == LINK
        assert "setPackage" not in sources[0]
    else:
        assert report["resolver_status"] == "NOT_REQUIRED"
    assert submit(client, validation).json()["execution"]["execution_id"] == execution["execution_id"]
    assert len(sent) == 1


@pytest.mark.parametrize("installed_case", [LINK], indirect=True)
def test_sent_is_not_received_and_hook_install_is_not_invocation(client, installed_case):
    body, sent, options, _, _ = installed_case
    options.update(receive=False, webview=False)
    validation = prepare(client, body)
    submit(client, validation)
    execution = wait_validation(client, validation)["execution"]
    assert execution["execution_status"] == "COMPLETED"
    assert execution["intent"]["dispatch_status"] == "SENT"
    assert execution["intent"]["observation_status"] == "INSUFFICIENT_EVIDENCE"
    assert not execution["intent"]["received_at"] and not execution["intent"]["runtime_events"]
    assert execution["intent"]["hook_statuses"]["WebView.loadUrl"] == "INSTALLED"
    assert execution["evidence_chain_status"] == "INSUFFICIENT_EVIDENCE"
    assert len(sent) == 1


@pytest.mark.parametrize("resolver", ["AMBIGUOUS", "NO_MATCH", "OTHER_TARGET"])
@pytest.mark.parametrize("installed_case", [LINK], indirect=True)
def test_implicit_resolver_never_falls_back_to_explicit(client, installed_case, resolver):
    body, sent, options, _, _ = installed_case
    options["resolver"] = resolver
    validation = prepare(client, body)
    submit(client, validation)
    execution = wait_validation(client, validation)["execution"]
    report = execution["intent"]
    assert execution["execution_status"] == "COMPLETED", execution
    assert report["dispatch_status"] == "BLOCKED" and not report["dispatched_at"]
    assert report["observation_status"] == "INSUFFICIENT_EVIDENCE"
    assert report["resolver_status"] == ("RESOLVER_MATCHED" if resolver == "OTHER_TARGET" else resolver)
    assert not sent


def test_unapproved_delivery_and_ttl_limit(client, installed_case):
    body, sent, _, _, _ = installed_case
    validation = prepare(client, body, authorized=False)
    assert submit(client, validation).status_code == 403
    assert_no_delivery(client, validation, sent, "PREPARED")
    response, token = issue_operator_token(client, validation, utc_now() + timedelta(seconds=610))
    assert token is None and response.json()["error_code"] == "ACTIVE_AUTHORIZATION_TTL_EXCEEDED"
    response, token = issue_operator_token(client, validation, utc_now() - timedelta(seconds=1))
    assert token is None and response.json()["error_code"] == "ACTIVE_AUTHORIZATION_EXPIRED"
    assert_no_delivery(client, validation, sent, "PREPARED")


def test_token_replay_cannot_dispatch(client, installed_case):
    body, sent, _, _, _ = installed_case
    validation = prepare(client, body, authorized=False)
    expiry = utc_now() + timedelta(seconds=60)
    _, token = issue_operator_token(client, validation, expiry)
    request = {"level": "ACTIVE_VALIDATION", "allowed_capabilities": [CAP],
               "expires_at": expiry.isoformat(), "approval_token": token}
    assert client.post(f"{BASE}/{validation}/authorize", json=request).is_success
    replay = client.post(f"{BASE}/{validation}/authorize", json=request)
    assert replay.status_code == 409
    submit(client, validation)
    wait_validation(client, validation)
    assert len(sent) == 1


@pytest.mark.parametrize("change", ["apk", "device", "session", "candidate", "plan"])
def test_binding_change_invalidates_approval(client, installed_case, runtime, monkeypatch, change):
    body, sent, _, session, _ = installed_case
    validation = prepare(client, body, authorized=False)
    service = runtime[0]
    record = service.active_validation.store.get(validation)
    if change == "apk":
        runtime[2].installed_apk_hash.return_value = "c" * 64
    else:
        context, candidate, plan = service.intent_orchestrator.load_candidate_plan(
            body["analysis_task_id"], body["candidate_id"], body["validation_plan_id"])
        if change == "device":
            record.target.device_serial = "other-device"
            service.active_validation.store.save(record)
        elif change == "session":
            record.session_id = "SES_" + "0" * 32
            service.active_validation.store.save(record)
        elif change == "candidate":
            candidate.component_name = PACKAGE + ".MissingActivity"
            monkeypatch.setattr(service.intent_orchestrator, "load_candidate_plan", lambda *_: (context, candidate, plan))
        else:
            plan.test_inputs = []
            if record.intent.intent_type == "EXPLICIT_ACTIVITY":
                plan.safety_constraints = ["NO_ACTIVE_INTENT_DISPATCH"]
            monkeypatch.setattr(service.intent_orchestrator, "load_candidate_plan", lambda *_: (context, candidate, plan))
    response, token = issue_operator_token(client, validation, utc_now() + timedelta(seconds=45))
    assert token is None and response.status_code in {403, 409}
    assert not sent


def test_worker_reauthorization_rechecks_apk(client, installed_case, runtime):
    body, sent, options, _, _ = installed_case
    options["before_load"] = lambda: setattr(runtime[2].installed_apk_hash, "return_value", "c" * 64)
    validation = prepare(client, body)
    submit(client, validation)
    result = wait_validation(client, validation)
    assert result["execution"]["execution_status"] == "FAILED"
    assert result["execution"]["failure_reason"].startswith("ACTIVE_INTENT_BINDING_MISMATCH"), result
    assert not sent


def test_direct_task_still_requires_active_validation_but_dynamic_script_executes(client, installed_case, runtime):
    body, sent, _, session, _ = installed_case
    validation = prepare(client, body)
    task = runtime[0].active_validation._build_task(runtime[0].active_validation.store.get(validation))
    direct = client.post("/api/v1/tasks", json=task.model_dump(mode="json"))
    assert direct.status_code == 403 and direct.json()["error_code"] == "ACTIVE_SUBMIT_REQUIRED"
    raw = submit_task(client, session, "FRIDA_SCRIPT_EXECUTE", {
        "source": "send({type: 'dynamic_insecureshop'});",
        "purpose": "Execute an unregistered caller-supplied InsecureShop Script",
        "script_version": 1,
        "capabilities": [],
        "expected_observations": ["dynamic_insecureshop"],
    }, timeout=10)
    assert raw.status_code == 202
    # Caller-supplied source has no validation binding, so override only this
    # submission's mocked Frida lifecycle while retaining the real Executor path.
    service, _, _, frida = runtime
    original_create = frida.create_script.side_effect
    original_load = frida.load_script.side_effect
    dynamic_handlers = {}

    def create(attachment, execution, source, handler, cleanup_callback=None):
        if "dynamic_insecureshop" not in source:
            return original_create(attachment, execution, source, handler, cleanup_callback)
        dynamic_handlers[execution] = handler
        return FridaScriptRuntimeStatus(execution_id=execution, attachment_id=attachment, loaded=False, destroyed=False)

    def load(execution):
        handler = dynamic_handlers.get(execution)
        if handler is not None:
            handler({"type": "send", "payload": {
                "type": "dynamic_insecureshop", "value": 42, "caller_supplied": True,
            }})
            return FridaScriptRuntimeStatus(
                execution_id=execution, attachment_id=ATTACHMENT_ID, loaded=True, destroyed=False
            )
        return original_load(execution)

    def status(execution):
        return FridaScriptRuntimeStatus(
            execution_id=execution, attachment_id=ATTACHMENT_ID, loaded=True, destroyed=False
        ) if execution in dynamic_handlers else original_status(execution)

    original_status = frida.get_script_runtime_status.side_effect
    original_unload = frida.unload_script.side_effect

    def unload(execution):
        if execution in dynamic_handlers:
            return FridaScriptRuntimeStatus(
                execution_id=execution, attachment_id=ATTACHMENT_ID, loaded=False, destroyed=True
            )
        return original_unload(execution)

    frida.create_script.side_effect = create
    frida.load_script.side_effect = load
    frida.get_script_runtime_status.side_effect = status
    frida.unload_script.side_effect = unload
    raw_task = raw.json()
    deadline = time.monotonic() + 5
    observations = {"count": 0, "observations": []}
    while time.monotonic() < deadline:
        observations = client.get(f"/api/v1/tasks/{raw_task['task_id']}/observations").json()
        if observations["count"]:
            break
        time.sleep(0.02)
    stopped = client.post(f"/api/v1/script-executions/{raw_task['script_execution_id']}/stop")
    assert stopped.status_code == 200 and stopped.json()["status"] == "SCRIPT_STOPPED"
    result = wait_for_task(client, raw_task["task_id"])
    assert result["status"] == "CANCELLED", result
    assert result["result"]["script_status"] == "SCRIPT_STOPPED"
    observations = client.get(f"/api/v1/tasks/{raw_task['task_id']}/observations").json()
    assert observations["count"] == 1
    assert observations["observations"][0]["data"]["payload"]["type"] == "dynamic_insecureshop"
    assert observations["observations"][0]["data"]["payload"]["value"] == 42
    evidence = client.get(f"/api/v1/script-executions/{raw_task['script_execution_id']}/evidence").json()
    assert evidence["frida_messages"][0]["payload"]["caller_supplied"] is True
    frida.create_script.side_effect = original_create
    frida.load_script.side_effect = original_load
    frida.get_script_runtime_status.side_effect = original_status
    frida.unload_script.side_effect = original_unload
    assert_no_delivery(client, validation, sent, "AUTHORIZED")


def test_foreign_evidence_does_not_upgrade_sent(client, installed_case):
    body, sent, options, _, _ = installed_case
    options["foreign_binding"] = True
    validation = prepare(client, body)
    submit(client, validation)
    execution = wait_validation(client, validation)["execution"]
    assert execution["execution_status"] == "FAILED"
    assert execution["intent"]["dispatch_status"] == "SENT"
    assert execution["intent"]["observation_status"] == "INSUFFICIENT_EVIDENCE"
    assert not execution["intent"]["received_at"]
    assert len(sent) == 1


def test_artifact_replacement_before_approval(client, installed_case, runtime):
    body, sent, _, _, _ = installed_case
    validation = prepare(client, body, authorized=False)
    store = runtime[0].active_validation.store
    record = store.get(validation)
    replacement = "send({});"
    record.script_artifact = record.script_artifact.model_copy(update={
        "source": replacement, "script_hash": compute_script_hash(replacement)})
    store.save(record)
    response, token = issue_operator_token(client, validation, utc_now() + timedelta(seconds=45))
    assert not token and response.json()["error_code"] == "ACTIVE_SCRIPT_BINDING_MISMATCH"
    assert_no_delivery(client, validation, sent, "PREPARED")


def test_concurrent_submission_is_idempotent(client, installed_case):
    body, sent, _, _, _ = installed_case
    validation = prepare(client, body)
    with ThreadPoolExecutor(max_workers=3) as pool:
        responses = list(pool.map(lambda _: submit(client, validation), range(3)))
    assert len({item.json()["execution"]["execution_id"] for item in responses}) == 1
    assert wait_validation(client, validation)["execution"]["intent"]["dispatch_status"] == "SENT"
    assert len(sent) == 1


def test_cancel_queued(client, installed_case, runtime):
    body, sent, _, session, _ = installed_case
    validation = prepare(client, body)
    with runtime[0].tasks._session_operation(session["session_id"]):
        assert submit(client, validation).is_success
        result = client.post(f"{BASE}/{validation}/cancel").json()
        assert result["execution"]["failure_reason"]
    assert_no_delivery(client, validation, sent, "CANCELLED")


def test_detached_at_prepare(client, installed_case, runtime):
    body, sent, _, session, _ = installed_case
    runtime[0].sessions.detach_session(session["session_id"])
    response = client.post(BASE + "/prepare", json=body)
    assert response.status_code == 409 and response.json()["error_code"] == "SESSION_NOT_ATTACHED"
    assert not sent and not runtime[0].active_validation.store._records


def test_persisted_report_is_simulated_not_device_live(client, installed_case, runtime):
    body, sent, _, _, _ = installed_case
    validation = prepare(client, body)
    submit(client, validation)
    response = wait_validation(client, validation)
    restored = ActiveValidationStore(runtime[0].active_validation.store.state_dir).get(validation)
    assert restored.intent.apk_sha256 == "b" * 64
    assert response["execution"]["intent"]["observation_status"] == "RECEIVED"
    assert "DEVICE_LIVE" not in json.dumps(response)
    assert len(sent) == 1


def test_timeout_preserves_partial_evidence_without_completion_claim(client, installed_case):
    body, sent, options, _, _ = installed_case
    body["execution_policy"] = {"max_execution_time": 0.2, "max_script_size": 32768}
    options["complete"] = False
    validation = prepare(client, body)
    submit(client, validation)
    result = wait_validation(client, validation)
    assert result["execution"]["execution_status"] == "FAILED"
    assert result["execution"]["task_status"] == "TIMED_OUT"
    assert result["execution"]["intent"]["dispatch_status"] == "SENT"
    assert result["execution"]["intent"]["observation_status"] == "RECEIVED"
    assert result["execution"]["evidence_chain_status"] == "NEEDS_REVIEW"
    assert len(sent) == 1


def test_approval_expires_before_submit(client, installed_case):
    import time
    body, sent, _, _, _ = installed_case
    validation = prepare(client, body, authorized=False)
    response = authorize_validation(client, validation, capabilities=[CAP], seconds=0.2)
    assert response.is_success, response.text
    time.sleep(0.3)
    expired = submit(client, validation)
    assert expired.status_code == 403 and expired.json()["error_code"] == "ACTIVE_AUTHORIZATION_EXPIRED"
    assert not sent



@pytest.mark.parametrize("installed_case", [NOFILTER], indirect=True)
def test_no_filter_activity_uses_null_action_not_historical_assumption(client, installed_case):
    body, sent, _, _, sources = installed_case
    validation = prepare(client, body)
    submit(client, validation)
    execution = wait_validation(client, validation)["execution"]
    assert execution["execution_status"] == "COMPLETED"
    assert execution["intent"]["action"] is None
    assert execution["intent"]["data_uri"] is None
    assert execution["intent"]["observation_status"] == "RECEIVED"
    assert "if (binding.action !== null) value.setAction" in sources[0]
    assert len(sent) == 1


@pytest.mark.parametrize("installed_case", [NOFILTER], indirect=True)
def test_activity_removed_from_fresh_manifest_cannot_execute(client, installed_case, runtime):
    body, sent, _, _, _ = installed_case
    validation = prepare(client, body)
    runtime[2].dump_package.return_value = DUMP.replace(f"      {PACKAGE}/.NoFilterActivity\n", "")
    response = submit(client, validation)
    assert response.status_code == 403 and response.json()["error_code"] == "ACTIVE_INTENT_BINDING_MISMATCH"
    assert not sent


@pytest.mark.parametrize("change", ["apk", "device", "session", "candidate", "plan"])
def test_issued_approval_is_invalid_after_context_change(client, installed_case, runtime, monkeypatch, change):
    body, sent, _, session, _ = installed_case
    validation = prepare(client, body)
    service = runtime[0]
    if change == "session":
        record = service.active_validation.store.get(validation)
        record.session_id = "SES_" + "0" * 32
        service.active_validation.store.save(record)
        response = submit(client, validation)
        assert response.status_code in {403, 409}, response.text
    else:
        if change == "apk":
            runtime[2].installed_apk_hash.return_value = "c" * 64
        elif change == "device":
            service.sessions._sessions[session["session_id"]].device_serial = "other-device"
        else:
            context, candidate, plan = service.intent_orchestrator.load_candidate_plan(
                body["analysis_task_id"], body["candidate_id"], body["validation_plan_id"])
            if change == "candidate":
                candidate.component_name = PACKAGE + ".MissingActivity"
            else:
                plan.safety_constraints = ["NO_ACTIVE_INTENT_DISPATCH"]
            monkeypatch.setattr(service.intent_orchestrator, "load_candidate_plan", lambda *_: (context, candidate, plan))
        response = submit(client, validation)
        assert response.status_code in {403, 409}, response.text
    state = client.get(f"{BASE}/{validation}").json()["execution"]
    assert not sent and not state["intent"]["dispatched_at"] and not state["intent"]["events"]


@pytest.mark.parametrize(("scenario", "expected"), [
    ("other_activity", "PROCESS_LEVEL_OBSERVATION"),
    ("no_instance", "PROCESS_LEVEL_OBSERVATION"),
    ("conflict", "AMBIGUOUS_ATTRIBUTION"),
    ("missing_time", "UNATTRIBUTED"),
])
def test_webview_attribution_never_uses_process_or_url_as_target_proof(client, installed_case, scenario, expected):
    body, sent, options, _, _ = installed_case
    options["webview_attribution"] = scenario
    validation = prepare(client, body)
    submit(client, validation)
    report = wait_validation(client, validation)["execution"]["intent"]
    events = [item for item in report["runtime_events"] if item["webview_instance_id"]]
    assert len(events) == 1 and events[0]["attribution"] == expected
    assert events[0]["dispatch_id"] == report["dispatch_id"]
    assert events[0]["event_timestamp"] and events[0]["attribution_reason"]
    assert events[0]["activity"] is None
    assert report["observation_status"] == "RECEIVED" and len(sent) == 1


def test_target_activity_webview_has_dispatch_and_instance_attribution(client, installed_case):
    body, _, _, _, _ = installed_case
    validation = prepare(client, body)
    submit(client, validation)
    report = wait_validation(client, validation)["execution"]["intent"]
    event = next(item for item in report["runtime_events"] if item["webview_instance_id"])
    assert event["attribution"] == "TARGET_ACTIVITY_OBSERVED"
    assert event["activity_class"] == report["component"]
    assert event["activity_instance_id"] == "activity-1"
    assert event["activity"] == report["component"]
    assert event["event_monotonic_ms"] >= report["dispatch_monotonic_ms"]
    assert event["event_timestamp"] >= report["dispatch_started_at"]
    assert event["dispatch_id"] == report["dispatch_id"]


def test_pre_dispatch_webview_event_is_excluded_from_current_dispatch(client, installed_case):
    body, _, options, _, _ = installed_case
    options.update(webview=False, webview_before_dispatch=True)
    validation = prepare(client, body)
    submit(client, validation)
    report = wait_validation(client, validation)["execution"]["intent"]
    assert not [item for item in report["runtime_events"] if item["webview_instance_id"]]
    assert report["webview_excluded_event_count"] == 1
    assert report["observation_status"] == "RECEIVED"


def test_multiple_webviews_with_same_url_and_no_activity_instance_are_not_target_evidence(client, installed_case):
    body, _, options, _, _ = installed_case
    options.update(multiple_webviews=True, webview_attribution="no_instance")
    validation = prepare(client, body)
    submit(client, validation)
    report = wait_validation(client, validation)["execution"]["intent"]
    events = [item for item in report["runtime_events"] if item["webview_instance_id"]]
    assert len(events) == 2
    assert len({item["webview_instance_id"] for item in events}) == 2
    assert {item["observed_url"] for item in events} == {report["data_uri"] or "about:blank"}
    assert {item["attribution"] for item in events} == {"PROCESS_LEVEL_OBSERVATION"}


def reject_split_layout(*args):
    from android_runtime.errors import RuntimeEngineError
    raise RuntimeEngineError(
        "UNSUPPORTED_TARGET_PACKAGE_LAYOUT", "Multiple installed APK paths are BLOCKED",
        context={"status": "BLOCKED", "apk_path_count": 2}, http_status=409,
    )


def test_multiple_apk_paths_block_prepare(client, installed_case, runtime):
    body, sent, _, _, _ = installed_case
    runtime[2].installed_apk_hash.side_effect = reject_split_layout
    response = client.post(BASE + "/prepare", json=body)
    assert response.status_code == 409
    assert response.json()["error_code"] == "UNSUPPORTED_TARGET_PACKAGE_LAYOUT"
    assert not sent and not runtime[0].active_validation.store._records


def test_multiple_apk_paths_block_submit_after_single_apk_prepare(client, installed_case, runtime):
    body, sent, _, _, _ = installed_case
    validation = prepare(client, body)
    runtime[2].installed_apk_hash.side_effect = reject_split_layout
    response = submit(client, validation)
    assert response.status_code == 409
    assert response.json()["error_code"] == "UNSUPPORTED_TARGET_PACKAGE_LAYOUT"
    assert not sent


def test_multiple_apk_paths_block_worker_reauthorization(client, installed_case, runtime):
    body, sent, options, _, _ = installed_case
    options["before_load"] = lambda: setattr(runtime[2].installed_apk_hash, "side_effect", reject_split_layout)
    validation = prepare(client, body)
    submit(client, validation)
    result = wait_validation(client, validation)
    assert result["execution"]["execution_status"] == "FAILED"
    assert "UNSUPPORTED_TARGET_PACKAGE_LAYOUT" in result["execution"]["failure_reason"]
    assert not sent


def test_single_to_multiple_apk_transition_fails_closed_at_worker(client, installed_case, runtime):
    body, sent, options, _, _ = installed_case
    validation = prepare(client, body)
    options["before_load"] = lambda: setattr(runtime[2].installed_apk_hash, "side_effect", reject_split_layout)
    submit(client, validation)
    result = wait_validation(client, validation)
    assert result["execution"]["execution_status"] == "FAILED"
    assert "UNSUPPORTED_TARGET_PACKAGE_LAYOUT" in result["execution"]["failure_reason"]
    assert not sent


def test_webview_before_activity_received_is_never_retroactively_promoted(client, installed_case):
    body, _, options, _, _ = installed_case
    options["webview_before_receive"] = True
    validation = prepare(client, body)
    submit(client, validation)
    report = wait_validation(client, validation)["execution"]["intent"]
    event = next(item for item in report["runtime_events"] if item["webview_instance_id"])
    assert report["observation_status"] == "RECEIVED"
    assert event["activity_class"] == report["component"]
    assert event["activity_instance_id"] == "activity-1"
    assert event["attribution"] != "TARGET_ACTIVITY_OBSERVED"
    assert event["attribution"] == "PROCESS_LEVEL_OBSERVATION"
    assert "before Activity RECEIVED" in event["attribution_reason"]


def test_activity_received_before_webview_uses_the_recorded_temporal_boundary(client, installed_case):
    body, _, _, _, _ = installed_case
    validation = prepare(client, body)
    submit(client, validation)
    report = wait_validation(client, validation)["execution"]["intent"]
    event = next(item for item in report["runtime_events"] if item["webview_instance_id"])
    receipt = next(item for item in report["activity_receipts"] if item["activity_instance_id"] == "activity-1")
    assert event["attribution"] == "TARGET_ACTIVITY_OBSERVED"
    assert event["dispatch_id"] == receipt["dispatch_id"] == report["dispatch_id"]
    assert event["received_wall_time"] == receipt["received_wall_time"]
    assert event["received_monotonic_time"] == receipt["received_monotonic_time"]
    assert event["event_monotonic_ms"] > receipt["received_monotonic_time"]


def test_multiple_activity_instances_use_independent_received_boundaries(client, installed_case):
    body, _, options, _, _ = installed_case
    options["activity_instances"] = ["activity-A", "activity-B"]
    validation = prepare(client, body)
    submit(client, validation)
    report = wait_validation(client, validation)["execution"]["intent"]
    events = [item for item in report["runtime_events"] if item["webview_instance_id"]]
    assert len(events) == 2
    assert {item["attribution"] for item in events} == {"TARGET_ACTIVITY_OBSERVED"}
    by_instance = {item["activity_instance_id"]: item for item in events}
    assert by_instance["activity-A"]["webview_instance_id"] == "wv-1"
    assert by_instance["activity-B"]["webview_instance_id"] == "wv-2"
    for instance, event in by_instance.items():
        receipt = next(item for item in report["activity_receipts"] if item["activity_instance_id"] == instance)
        assert event["dispatch_id"] == receipt["dispatch_id"]
        assert event["received_monotonic_time"] == receipt["received_monotonic_time"]
        assert event["event_monotonic_ms"] > receipt["received_monotonic_time"]


def external_navigation_findings(report):
    return [
        item for item in report["findings"]
        if item["title"] == "External Intent Controls WebView Navigation"
    ]


@pytest.mark.parametrize("installed_case", [LINK], indirect=True)
def test_external_deeplink_webview_navigation_generates_confirmed_finding(client, installed_case):
    body, _, options, _, _ = installed_case
    options["navigation_callbacks"] = True
    validation = prepare(client, body)
    submit(client, validation)
    result = wait_validation(client, validation)
    report = result["execution"]["intent"]
    finding = next(item for item in external_navigation_findings(report) if item["validation_status"] == "CONFIRMED")
    assert finding["finding_id"].startswith("FND_")
    assert finding["navigation_source"] == "EXTERNAL_INTENT"
    assert finding["untrusted_input"] is True
    assert finding["navigation_status"] == "LOADED"
    assert finding["severity"] == "LOW"
    assert finding["data_flow"]["input_url"] == URI
    assert finding["data_flow"]["final_url"] == URI
    assert finding["data_flow"]["correlation_status"] == "EXTERNAL_INPUT_LOAD_CONFIRMED"
    assert finding["data_flow"]["input_activity_instance_id"] == "activity-1"
    assert finding["data_flow"]["call_stack"]
    raw_refs = {item["evidence_ref"] for item in result["runtime_result"]["observations"]}
    assert set(finding["evidence_refs"]) <= raw_refs
    assert len(finding["evidence_refs"]) == 4


@pytest.mark.parametrize("installed_case", [EXPLICIT], indirect=True)
@pytest.mark.parametrize("url,expected_severity", [
    ("https://external.example/path", "LOW"),
    ("javascript:externalNavigation", "MEDIUM"),
])
def test_external_intent_extra_url_generates_confirmed_finding(client, installed_case, url, expected_severity):
    body, _, options, _, _ = installed_case
    options["intent_extras"] = {"destination": url}
    options["webview_url"] = url
    options["navigation_callbacks"] = True
    validation = prepare(client, body)
    submit(client, validation)
    report = wait_validation(client, validation)["execution"]["intent"]
    finding = next(item for item in external_navigation_findings(report) if item["validation_status"] == "CONFIRMED")
    assert finding["data_flow"]["input_url"] == url
    assert finding["data_flow"]["input_url_source"] == "EXTRA:destination"
    assert finding["data_flow"]["final_url"] == url
    assert finding["severity"] == expected_severity
    assert finding["validation_status"] == "CONFIRMED"
    assert finding["evidence_refs"]


@pytest.mark.parametrize("installed_case", [LINK], indirect=True)
def test_app_internal_url_is_not_marked_as_external_intent(client, installed_case):
    body, _, options, _, _ = installed_case
    options["webview_url"] = "https://internal.example/path"
    options["navigation_callbacks"] = True
    validation = prepare(client, body)
    submit(client, validation)
    report = wait_validation(client, validation)["execution"]["intent"]
    assert external_navigation_findings(report) == []


@pytest.mark.parametrize("installed_case", [LINK], indirect=True)
def test_same_url_on_another_activity_is_not_confirmed(client, installed_case):
    body, _, options, _, _ = installed_case
    options["webview_attribution"] = "other_activity"
    options["navigation_callbacks"] = True
    validation = prepare(client, body)
    submit(client, validation)
    report = wait_validation(client, validation)["execution"]["intent"]
    findings = external_navigation_findings(report)
    assert findings
    assert all(item["validation_status"] == "INCONCLUSIVE" for item in findings)
    assert all(item["navigation_source"] == "UNKNOWN" for item in findings)


@pytest.mark.parametrize("installed_case", [EXPLICIT], indirect=True)
def test_same_activity_latest_intent_prevents_stale_url_association(client, installed_case):
    body, _, options, _, _ = installed_case
    old_url = "https://external.example/old"
    new_url = "https://external.example/new"
    options["activity_instances"] = ["activity-1", "activity-1"]
    options["intent_extras_sequence"] = [{"destination": old_url}, {"destination": new_url}]
    options["webview_url"] = old_url
    options["webview_monotonic"] = 1010
    options["navigation_callbacks"] = True
    validation = prepare(client, body)
    submit(client, validation)
    report = wait_validation(client, validation)["execution"]["intent"]
    findings = external_navigation_findings(report)
    assert findings
    assert all(item["validation_status"] == "INCONCLUSIVE" for item in findings)
    assert all(item["data_flow"]["correlation_status"] == "UNRELIABLE_ACTIVITY_OR_TEMPORAL_ASSOCIATION" for item in findings)


@pytest.mark.parametrize("installed_case", [LINK], indirect=True)
def test_missing_intent_receipt_does_not_fabricate_external_source(client, installed_case):
    body, _, options, _, _ = installed_case
    options["receive"] = False
    options["navigation_callbacks"] = True
    validation = prepare(client, body)
    submit(client, validation)
    report = wait_validation(client, validation)["execution"]["intent"]
    assert external_navigation_findings(report) == []


@pytest.mark.parametrize("installed_case", [LINK], indirect=True)
def test_external_input_without_final_page_load_is_only_potential(client, installed_case):
    body, _, _, _, _ = installed_case
    validation = prepare(client, body)
    submit(client, validation)
    report = wait_validation(client, validation)["execution"]["intent"]
    findings = external_navigation_findings(report)
    assert findings
    assert all(item["validation_status"] == "POTENTIAL" for item in findings)
    assert all(item["navigation_status"] == "ATTEMPTED" for item in findings)
    assert all(item["data_flow"]["final_url"] is None for item in findings)


@pytest.mark.parametrize("installed_case", [LINK], indirect=True)
def test_mismatched_final_current_url_is_not_confirmed(client, installed_case):
    body, _, options, _, _ = installed_case
    options["navigation_callbacks"] = True
    options["current_url"] = "https://different.example/final"
    validation = prepare(client, body)
    submit(client, validation)
    report = wait_validation(client, validation)["execution"]["intent"]
    findings = external_navigation_findings(report)
    assert findings
    assert all(item["validation_status"] == "POTENTIAL" for item in findings)


@pytest.mark.parametrize("installed_case", [EXPLICIT], indirect=True)
def test_potential_external_navigation_severity_uses_scheme_impact(client, installed_case):
    body, _, options, _, _ = installed_case
    url = "javascript:externalNavigation"
    options["intent_extras"] = {"destination": url}
    options["webview_url"] = url
    validation = prepare(client, body)
    submit(client, validation)
    report = wait_validation(client, validation)["execution"]["intent"]
    finding = next(item for item in external_navigation_findings(report) if item["validation_status"] == "POTENTIAL")
    assert finding["severity"] == "MEDIUM"
    assert finding["evidence_refs"]


@pytest.mark.parametrize("installed_case", [EXPLICIT], indirect=True)
def test_inconclusive_external_navigation_severity_uses_scheme_impact(client, installed_case):
    body, _, options, _, _ = installed_case
    url = "javascript:externalNavigation"
    options["intent_extras"] = {"destination": url}
    options["webview_url"] = url
    options["webview_attribution"] = "other_activity"
    options["navigation_callbacks"] = True
    validation = prepare(client, body)
    submit(client, validation)
    report = wait_validation(client, validation)["execution"]["intent"]
    finding = next(item for item in external_navigation_findings(report) if item["validation_status"] == "INCONCLUSIVE")
    assert finding["severity"] == "MEDIUM"
    assert finding["navigation_source"] == "UNKNOWN"
    assert finding["evidence_refs"]


def test_approved_observation_string_extras_are_bound_and_dispatched(client, installed_case, runtime):
    from android_runtime.active import delivery as active_delivery
    from android_runtime.intents.candidate_models import IntentValidationInput

    service = runtime[0]
    body, _, _, _, _ = installed_case
    context, candidate, plan = service.active_validation.intents.load_candidate_plan(
        body["analysis_task_id"], body["candidate_id"], body["validation_plan_id"],
    )
    url = "https://external.example/from-observation"
    observed_input = IntentValidationInput(
        source="OBSERVATION",
        observation_id="OBS_" + "a" * 32,
        action=None,
        categories=[],
        data_uri={"uri": None, "scheme": None, "host": None, "path": None},
        extras={
            "status": "COMPLETE", "total_count": 1,
            "items": [{
                "name": "destination", "value_type": "java.lang.String", "value": url,
                "value_available": True, "filtered": False, "truncated": False, "reason": None,
            }],
            "truncated": False, "filtered": False, "reason": None,
        },
    )
    plan = plan.model_copy(update={"test_inputs": [observed_input]})
    intent = active_delivery.binding(
        context.definition.target, candidate, plan, "DSP_" + "d" * 32, "b" * 64,
    )
    assert intent.string_extras == {"destination": url}
    script = active_delivery.source(
        intent, "VAL_" + "d" * 32, "TASK_" + "d" * 32, context.definition.session_id,
    )
    assert 'value.putExtra(name, binding.string_extras[name])' in script
    assert '"string_extras":{"destination":"https://external.example/from-observation"}' in script


@pytest.mark.parametrize("installed_case", [LINK], indirect=True)
def test_multiple_webviews_keep_navigation_callbacks_instance_scoped(client, installed_case):
    body, _, options, _, _ = installed_case
    options["multiple_webviews"] = True
    options["navigation_callbacks"] = True
    validation = prepare(client, body)
    submit(client, validation)
    report = wait_validation(client, validation)["execution"]["intent"]
    findings = [
        item for item in external_navigation_findings(report)
        if item["validation_status"] == "CONFIRMED"
    ]
    assert len(findings) == 2
    assert {item["webview_instance_id"] for item in findings} == {"wv-1", "wv-2"}
    events_by_ref = {item["evidence_ref"]: item for item in report["runtime_events"]}
    for finding in findings:
        flow = finding["data_flow"]
        assert events_by_ref[flow["load_observation_ref"]]["webview_instance_id"] == finding["webview_instance_id"]
        assert events_by_ref[flow["page_started_observation_ref"]]["webview_instance_id"] == finding["webview_instance_id"]
        assert events_by_ref[flow["page_finished_observation_ref"]]["webview_instance_id"] == finding["webview_instance_id"]


@pytest.mark.parametrize("installed_case", [LINK], indirect=True)
def test_later_navigation_on_same_webview_cannot_reuse_its_callback(client, installed_case):
    from android_runtime.active.models import IntentDispatchObservation
    from android_runtime.tasks.models import TaskObservation
    from android_runtime.webview.analysis import FindingValidator

    body, _, options, _, _ = installed_case
    options["navigation_callbacks"] = True
    validation = prepare(client, body)
    submit(client, validation)
    result = wait_validation(client, validation)
    report = IntentDispatchObservation.model_validate(result["execution"]["intent"])
    observations = [TaskObservation.model_validate(item) for item in result["runtime_result"]["observations"]]
    original_load = next(
        item for item in report.runtime_events
        if item.hook_name == "WebView.loadUrl" and item.webview_instance_id == "wv-1"
    )
    intervening = original_load.model_copy(
        deep=True,
        update={
            "observed_url": "https://different.example/intervening",
            "current_url": None,
            "event_monotonic_ms": original_load.event_monotonic_ms + 1,
            "evidence_ref": original_load.evidence_ref.rsplit("/", 1)[0] + "/99",
        },
    )
    report.runtime_events.insert(report.runtime_events.index(original_load) + 1, intervening)
    findings = FindingValidator().intent_delivery_findings(report, observations)
    original = next(
        item for item in findings
        if item.data_flow["load_observation_ref"] == original_load.evidence_ref
    )
    assert original.validation_status.value == "POTENTIAL"
    assert original.data_flow["page_finished_observation_ref"] is None

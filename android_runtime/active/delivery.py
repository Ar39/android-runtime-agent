"""Governed Intent delivery and Activity/WebView observation for installed apps."""

from __future__ import annotations

import hashlib
import re

from ..errors import RuntimeEngineError
from ..intents.candidate_models import IntentSecurityCandidate, IntentValidationPlan
from ..intents.installed import SCOPE, installed_intent_kind
from ..intents.models import IntentObservationPayload
from ..scripts.models import ScriptCapability, ScriptEvidence
from ..tasks.models import TaskResult, TaskTarget
from .approval import canonical_json
from .canary import controlled_canary
from .models import (
    ActiveValidation,
    ActivityDispatchReceipt,
    IntentBinding,
    IntentDispatchObservation,
    RuntimeObservationEvidence,
)

_COMPONENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_$]*)+")


def _target_id(target: TaskTarget) -> str:
    return hashlib.sha256(canonical_json(target.model_dump(mode="json")).encode()).hexdigest()


def binding(
    target: TaskTarget,
    candidate: IntentSecurityCandidate,
    plan: IntentValidationPlan,
    dispatch_id: str,
    installed_hash: str,
) -> IntentBinding:
    route = installed_intent_kind(candidate, plan.test_inputs)
    if (
        not route or SCOPE not in plan.safety_constraints
        or plan.candidate_id != candidate.candidate_id
        or {"NO_ACTIVE_INTENT_DISPATCH", "NO_COMPONENT_START"}.intersection(plan.safety_constraints)
        or target.package_name != candidate.package_name
    ):
        raise RuntimeEngineError(
            "ACTIVE_INTENT_BLOCKED",
            "Only a complete discovered installed-app Candidate and governed observation Plan are supported",
            http_status=403,
        )
    string_extras = {}
    for test_input in plan.test_inputs:
        snapshot = test_input.extras
        if snapshot is None:
            continue
        for item in snapshot.items:
            if not item.value_available or item.value_type not in {"java.lang.String", "string"}:
                continue
            if not isinstance(item.value, str):
                continue
            if item.name in string_extras and string_extras[item.name] != item.value:
                raise RuntimeEngineError(
                    "ACTIVE_INTENT_BLOCKED",
                    "Approved Intent string extras are inconsistent across the persisted Validation Plan",
                    http_status=403,
                )
            string_extras[item.name] = item.value
    inputs = [candidate.model_dump(mode="json"), plan.model_dump(mode="json")]
    return IntentBinding(
        candidate_id=candidate.candidate_id,
        plan_id=plan.plan_id,
        package_name=target.package_name,
        device_id=target.device_serial,
        process_id=target.pid,
        dispatch_id=dispatch_id,
        target_id=_target_id(target),
        input_hash=hashlib.sha256(canonical_json(inputs).encode()).hexdigest(),
        component=candidate.component_name,
        action=route.action,
        categories=route.categories,
        data_uri=route.data_uri,
        string_extras=string_extras,
        intent_type=route.kind,
        resolver_required=route.kind == "DEEP_LINK",
        apk_sha256=installed_hash,
    )


def envelope(intent: IntentBinding, validation_id: str, task_id: str, session_id: str, file_access_fixture=None) -> dict:
    binding_document = intent.model_dump(mode="json")
    if not intent.string_extras:
        # Preserve the established v1 binding shape when no extras are bound.
        binding_document.pop("string_extras", None)
    result = {
        "validation_id": validation_id,
        "task_id": task_id,
        "session_id": session_id,
        **binding_document,
    }
    if file_access_fixture is not None:
        result["file_access_fixture"] = file_access_fixture.model_dump(mode="json")
        result["file_access_canary"] = controlled_canary()
    return result


def source(intent: IntentBinding, validation_id: str, task_id: str, session_id: str, file_access_fixture=None) -> str:
    document = canonical_json(envelope(intent, validation_id, task_id, session_id, file_access_fixture))
    script = "'use strict';\nconst binding = " + document + ";\n" + r"""Java.performNow(function () {
  const app = Java.use('android.app.ActivityThread').currentApplication();
  if (!app || String(app.getPackageName()) !== binding.package_name || Process.id !== binding.process_id) {
    throw Error('Installed-app Target or process identity changed');
  }
  const Activity = Java.use('android.app.Activity');
  const ContextWrapper = Java.use('android.content.ContextWrapper');
  const Intent = Java.use('android.content.Intent');
  const Uri = Java.use('android.net.Uri');
  const System = Java.use('java.lang.System');
  const SystemClock = Java.use('android.os.SystemClock');
  const installed = [];
  const unavailable = [];
  const targetActivities = {};
  const webViewOwners = {};
  const postureCollected = {};
  let debuggingCollected = false;
  let dispatchMonotonicMs = null;
  let sent = false;
  let finished = false;
  let fileAccessStarted = false;
  let fileAccessAttempted = false;
  let filePageFinished = false;
  let fileCanaryPath = null;
  let fileEventContext = null;
  let fileRequestId = null;
  let fileFixtureRoot = null;
  let fileCleanupDone = false;
  let fileRequestClientClass = null;
  let fileValueCallbackClass = null;
  const fileHookResetters = [];
  const fileFixture = binding.file_access_fixture || null;

  function monotonicNow() {
    return Number(SystemClock.elapsedRealtime());
  }
  function identity(value) {
    return String(System.identityHashCode(value));
  }
  function emit(type, extra) {
    const value = extra || {};
    value.type = type;
    value.binding = binding;
    send(value);
  }
  function intentMatches(value) {
    if (value === null) return false;
    return String(value.getAction()) === String(binding.action)
      && String(value.getDataString()) === String(binding.data_uri);
  }
  function stringExtras(value) {
    const result = {status:'COMPLETE', total_count:0, items:[]};
    try {
      const extras = value.getExtras();
      if (extras === null) {
        if (Object.keys(binding.string_extras || {}).length > 0) result.status = 'PARTIAL';
        return result;
      }
      const keys = Array.from(new Set(extras.keySet().toArray().map(String)));
      const bound = Object.keys(binding.string_extras || {});
      const ordered = bound.concat(keys.filter(function (name) { return !bound.includes(name); }));
      result.total_count = keys.length;
      for (let index = 0; index < ordered.length && index < 16; index += 1) {
        const name = ordered[index];
        try {
          const extra = value.getStringExtra(name);
          if (extra !== null) result.items.push({
            name:name, value_type:'java.lang.String', value:String(extra), value_available:true
          });
        } catch (_) { result.status = 'PARTIAL'; }
      }
      if (ordered.length > 16 || bound.some(function (name) { return !keys.includes(name); })) result.status = 'PARTIAL';
    } catch (error) {
      result.status = 'UNAVAILABLE';
      result.reason = String(error);
    }
    return result;
  }
  function trackActivity(receiver, lifecycle) {
    const component = String(receiver.getClass().getName());
    if (component !== binding.component) return null;
    const id = identity(receiver);
    targetActivities[id] = {component:component, lifecycle:lifecycle};
    return id;
  }
  function receive(receiver, value, hook, lifecycle) {
    const component = String(receiver.getClass().getName());
    const instance = trackActivity(receiver, lifecycle);
    if (component !== binding.component || instance === null || !intentMatches(value)) return;
    if (dispatchMonotonicMs === null) return;
    emit('activity_received', {
      dispatch_id: binding.dispatch_id,
      component: component,
      activity_instance_id: instance,
      activity_lifecycle_state: lifecycle,
      event_monotonic_ms: monotonicNow(),
      action: value.getAction(),
      data_uri: value.getDataString(),
      extras: stringExtras(value),
      hook: hook,
      pid: Process.id
    });
    if (fileFixture !== null) {
      try { startFileAccessFixture(receiver); } catch (error) {
        emit('file_access_error', {detail:String(error)});
      }
    }
  }
  function lifecycleHook(name, state) {
    Activity[name].overload().implementation = function () {
      try { trackActivity(this, state); } catch (_) {}
      return this[name]();
    };
    installed.push('Activity.' + name);
  }
  function installActivityHooks() {
    Activity.onCreate.overload('android.os.Bundle').implementation = function (bundle) {
      try { receive(this, this.getIntent(), 'Activity.onCreate', 'CREATED'); } catch (error) {
        emit('observation_error', {hook:'Activity.onCreate', detail:String(error)});
      }
      return this.onCreate(bundle);
    };
    installed.push('Activity.onCreate');
    Activity.onNewIntent.overload('android.content.Intent').implementation = function (value) {
      try { receive(this, value, 'Activity.onNewIntent', 'NEW_INTENT'); } catch (error) {
        emit('observation_error', {hook:'Activity.onNewIntent', detail:String(error)});
      }
      return this.onNewIntent(value);
    };
    installed.push('Activity.onNewIntent');
    lifecycleHook('onStart', 'STARTED');
    lifecycleHook('onResume', 'RESUMED');
    lifecycleHook('onPause', 'PAUSED');
    lifecycleHook('onStop', 'STOPPED');
    lifecycleHook('onDestroy', 'DESTROYED');
  }
  function activityDetails(view) {
    let context = null;
    let originalClass = null;
    try {
      context = view.getContext();
      originalClass = context === null ? null : String(context.getClass().getName());
    } catch (_) {}
    let activity = null;
    for (let depth = 0; context !== null && depth < 8; depth += 1) {
      try {
        activity = Java.cast(context, Activity);
        break;
      } catch (_) {}
      try {
        const wrapper = Java.cast(context, ContextWrapper);
        const base = wrapper.getBaseContext();
        if (base === null || identity(base) === identity(context)) break;
        context = base;
      } catch (_) { break; }
    }
    if (activity === null) {
      return {context_class:originalClass, activity_class:null, activity_instance_id:null,
              activity_lifecycle_state:null};
    }
    const activityClass = String(activity.getClass().getName());
    const activityId = identity(activity);
    const tracked = targetActivities[activityId];
    return {
      context_class: originalClass,
      activity_class: activityClass,
      activity_instance_id: activityId,
      activity_lifecycle_state: tracked ? tracked.lifecycle : 'UNKNOWN'
    };
  }
  const settingSpecs = [
    {name:'javaScriptEnabled', method:'getJavaScriptEnabled', type:'boolean', min:1},
    {name:'allowFileAccess', method:'getAllowFileAccess', type:'boolean', min:1},
    {name:'allowContentAccess', method:'getAllowContentAccess', type:'boolean', min:1},
    {name:'allowFileAccessFromFileURLs', method:'getAllowFileAccessFromFileURLs', type:'boolean', min:16},
    {name:'allowUniversalAccessFromFileURLs', method:'getAllowUniversalAccessFromFileURLs', type:'boolean', min:16},
    {name:'mixedContentMode', method:'getMixedContentMode', type:'integer', min:21},
    {name:'safeBrowsingEnabled', method:'getSafeBrowsingEnabled', type:'boolean', min:26},
    {name:'domStorageEnabled', method:'getDomStorageEnabled', type:'boolean', min:1}
  ];
  function readSetting(settings, spec, sdk) {
    if (sdk < spec.min) return {property:spec.name, observed_value:null, collection_status:'UNSUPPORTED',
      source_method:spec.method, error:'API level ' + sdk + ' is below ' + spec.min};
    try {
      if (settings === null || settings[spec.method] === undefined) {
        return {property:spec.name, observed_value:null, collection_status:'UNSUPPORTED', source_method:spec.method, error:null};
      }
      const value = settings[spec.method]();
      if (spec.type === 'boolean' && typeof value !== 'boolean'
          || spec.type === 'integer' && typeof value !== 'number') {
        return {property:spec.name, observed_value:null, collection_status:'ERROR', source_method:spec.method,
          error:'Unexpected Getter return type'};
      }
      return {property:spec.name, observed_value:value, collection_status:'OBSERVED', source_method:spec.method, error:null};
    } catch (error) {
      return {property:spec.name, observed_value:null, collection_status:'ERROR', source_method:spec.method, error:String(error)};
    }
  }
  function collectPosture(view, details, webviewId, ownerConflict) {
    if (postureCollected[webviewId]) return;
    postureCollected[webviewId] = true;
    let settings = null;
    let settingsError = null;
    try { settings = view.getSettings(); } catch (error) { settingsError = String(error); }
    const sdk = Number(Java.use('android.os.Build$VERSION').SDK_INT.value);
    const properties = settingSpecs.map(function (spec) {
      if (settingsError !== null) return {property:spec.name, observed_value:null, collection_status:'UNAVAILABLE',
        source_method:spec.method, error:settingsError};
      return readSetting(settings, spec, sdk);
    });
    const dispatchId = dispatchMonotonicMs === null ? null : binding.dispatch_id;
    emit('webview_settings_observation', {
      dispatch_id:dispatchId, webview_instance_id:webviewId,
      activity_class:details.activity_class, activity_instance_id:details.activity_instance_id,
      activity_lifecycle_state:details.activity_lifecycle_state,
      attribution_hint:ownerConflict ? 'AMBIGUOUS_ATTRIBUTION' : 'UNSPECIFIED',
      controlled_fixture_id:controlledFixtureId(view),
      event_monotonic_ms:monotonicNow(), properties:properties
    });
    if (!debuggingCollected) {
      debuggingCollected = true;
      let debugging = {property:'webContentsDebuggingEnabled', observed_value:null,
        collection_status:'UNSUPPORTED', source_method:'WebView.isWebContentsDebuggingEnabled',
        error:'Android exposes no public read-only Web contents debugging Getter'};
      emit('webview_debugging_observation', {
        dispatch_id:dispatchId, scope:'PROCESS_GLOBAL', webview_instance_id:null, activity_instance_id:null,
        event_monotonic_ms:monotonicNow(), property:debugging
      });
    }
  }
  function interfaceEvent(view, eventName, interfaceClass, interfaceName, hook, method) {
    const details = activityDetails(view);
    emit('javascript_interface_observation', {
      dispatch_id:dispatchMonotonicMs === null ? null : binding.dispatch_id,
      webview_instance_id:identity(view), activity_class:details.activity_class,
      activity_instance_id:details.activity_instance_id,
      activity_lifecycle_state:details.activity_lifecycle_state,
      event:eventName, interface_class:interfaceClass, interface_name:interfaceName,
      hook:hook, method:method, event_monotonic_ms:monotonicNow()
    });
  }
  function controlledFixtureId(view) {
    if (fileFixture === null || view === null) return null;
    try {
      const tag = view.getTag();
      const expected = 'phase3f2:' + fileFixture.fixture_id;
      return tag !== null && String(tag) === expected ? fileFixture.fixture_id : null;
    } catch (_) { return null; }
  }
  function webviewEvent(view, hook, method, url) {
    if (view === null) return;
    const details = activityDetails(view);
    const webviewId = identity(view);
    const owner = details.activity_instance_id;
    const previous = webViewOwners[webviewId];
    let ownerConflict = false;
    if (owner !== null) {
      ownerConflict = previous !== undefined && previous !== owner;
      if (previous === undefined) webViewOwners[webviewId] = owner;
    }
    const event = {
      dispatch_id: dispatchMonotonicMs === null ? null : binding.dispatch_id,
      webview_instance: webviewId,
      webview_instance_id: webviewId,
      context_class: details.context_class,
      activity_class: details.activity_class,
      activity_instance_id: details.activity_instance_id,
      activity_lifecycle_state: details.activity_lifecycle_state,
      attribution_hint: ownerConflict ? 'AMBIGUOUS_ATTRIBUTION' : 'UNSPECIFIED',
      controlled_fixture_id: controlledFixtureId(view),
      event_monotonic_ms: monotonicNow(),
      hook: hook,
      method: method,
      observed_url: url === undefined || url === null ? null : String(url)
    };
    if (hook === 'WebViewClient.onPageFinished') {
      try { event.current_url = String(view.getUrl()); } catch (_) { event.current_url = null; }
    }
    if (hook === 'WebView.loadUrl') {
      try {
        const frames = Java.use('java.lang.Thread').currentThread().getStackTrace();
        event.call_stack = '';
        for (let index = 0; index < frames.length && index < 12; index += 1) event.call_stack += String(frames[index]) + ' <- ';
      } catch (_) {}
    }
    emit('webview_invocation', event);
    try {
      if (fileFixture === null || hook !== 'WebView.$init') {
        collectPosture(view, details, webviewId, ownerConflict);
      }
    } catch (error) {
      emit('observation_error', {hook:'WebSettings.getters', detail:String(error)});
    }
  }
  const fileCanary = binding.file_access_canary || null;
  const fileCanaryId = fileCanary === null ? null : fileCanary.canary_id;
  function fileEvent(type, extra) {
    const value = Object.assign({}, fileEventContext || {}, extra || {});
    if (value.event_monotonic_ms === undefined) value.event_monotonic_ms = monotonicNow();
    emit(type, value);
  }
  function nativeFileResult(path, result, error) {
    if (fileCanaryPath === null || path !== fileCanaryPath || fileEventContext === null) return;
    fileEvent('file_access_native_observation', {
      native_result:result, native_error:error || null, process_scope:'APP_PROCESS_ONLY',
      hook:'java.io.FileInputStream', method:'$init'
    });
  }
  function cleanupFileAccessFixture() {
    if (fileFixture === null || fileCleanupDone) return;
    if (!Java.isMainThread()) {
      const Latch = Java.use('java.util.concurrent.CountDownLatch');
      const TimeUnit = Java.use('java.util.concurrent.TimeUnit');
      const latch = Latch.$new(1);
      Java.scheduleOnMainThread(function () {
        try { cleanupFileAccessFixture(); } finally { latch.countDown(); }
      });
      if (!latch.await(3, TimeUnit.SECONDS.value)) {
        fileEvent('file_access_error', {detail:'Controlled File Access cleanup timed out on the main thread', fixture_id:fileFixture.fixture_id});
      }
      return;
    }
    fileCleanupDone = true;
    const errors = [];
    fileHookResetters.slice().reverse().forEach(function (reset) {
      try { reset(); } catch (error) { errors.push('HOOK:' + String(error)); }
    });
    const view = globalThis.phase3f2Fixture || null;
    if (view !== null) {
      try { view.setWebViewClient(null); } catch (error) { errors.push('OBSERVER:' + String(error)); }
      try { view.destroy(); } catch (error) { errors.push('WEBVIEW:' + String(error)); }
    }
    globalThis.phase3f2Fixture = null;
    if (fileFixtureRoot !== null) {
      ['source/page.html', 'source/canary.txt', 'target/canary.txt'].forEach(function (relative) {
        try {
          const file = Java.use('java.io.File').$new(fileFixtureRoot, relative);
          if (file.exists() && !file.delete()) throw Error('delete returned false');
        } catch (error) { errors.push('CANARY:' + String(error)); }
      });
      try { Java.use('java.io.File').$new(fileFixtureRoot, 'source').delete(); } catch (_) {}
      try { Java.use('java.io.File').$new(fileFixtureRoot, 'target').delete(); } catch (_) {}
      try { fileFixtureRoot.delete(); } catch (_) {}
    }
    if (view !== null) {
      try { view.$dispose(); } catch (error) { errors.push('WEBVIEW_REFERENCE:' + String(error)); }
    }
    const retainedReceiver = globalThis.phase3f2FixtureReceiver || null;
    globalThis.phase3f2FixtureReceiver = null;
    if (retainedReceiver !== null) {
      try { retainedReceiver.$dispose(); } catch (error) { errors.push('ACTIVITY_REFERENCE:' + String(error)); }
    }
    fileEvent('file_access_cleanup', {cleanup_status:errors.length ? 'FAILED' : 'COMPLETE', cleanup_errors:errors});
    fileEventContext = null;
    if (sent && !finished) {
      finished = true;
      emit('runtime_task_complete', {sent:sent});
    }
    fileCanaryPath = null;
    fileFixtureRoot = null;
    fileRequestId = null;
    fileRequestClientClass = null;
    fileValueCallbackClass = null;
    fileHookResetters.length = 0;
  }
  function installFileAccessHooks() {
    if (fileFixture === null) return;
    optionalHook('java.io.FileInputStream', function () {
      const Stream = Java.use('java.io.FileInputStream');
      ['java.lang.String', 'java.io.File'].forEach(function (type) {
        const overload = Stream.$init.overload(type);
        overload.implementation = function () {
          const args = arguments;
          const path = type === 'java.io.File' ? String(args[0].getAbsolutePath()) : String(args[0]);
          try { const result = overload.apply(this, args); nativeFileResult(path, 'ALLOWED', null); return result; }
          catch (error) { nativeFileResult(path, 'DENIED', String(error.getClass().getName())); throw error; }
        };
        fileHookResetters.push(function () { overload.implementation = null; });
      });
    });
    optionalHook('WebView.evaluateJavascript', function () {
      const overload = Java.use('android.webkit.WebView').evaluateJavascript.overload('java.lang.String', 'android.webkit.ValueCallback');
      overload.implementation = function () { return overload.apply(this, arguments); };
      fileHookResetters.push(function () { overload.implementation = null; });
    });
    optionalHook('WebViewClient.shouldInterceptRequest', function () {
      fileRequestClientClass = Java.registerClass({
        name:'com.insecureshop.phase3f2.RequestObserver', superClass:Java.use('android.webkit.WebViewClient'),
        methods:{shouldInterceptRequest:[{returnType:'android.webkit.WebResourceResponse',
          argumentTypes:['android.webkit.WebView', 'android.webkit.WebResourceRequest'],
          implementation:function (current, request) {
            try {
              const actual = String(request.getUrl().toString());
              const requestId = String(request.getUrl().getQueryParameter('request_id'));
              if (fileEventContext !== null && requestId === fileRequestId) {
                fileEvent('file_access_request_observation', {request_observed:true, request_uri:actual});
              }
            } catch (_) {}
            return null;
          }}],
        onPageFinished:[{returnType:'void', argumentTypes:['android.webkit.WebView', 'java.lang.String'],
          implementation:function (current, url) { runFileAccessRequest(current, String(url)); }}]}
      });
    });
    optionalHook('android.webkit.ValueCallback', function () {
      fileValueCallbackClass = Java.registerClass({
        name:'com.insecureshop.phase3f2.CanaryCallback' + fileFixture.fixture_id.replace(/[^A-Za-z0-9]/g, ''),
        implements:[Java.use('android.webkit.ValueCallback')],
        methods:{onReceiveValue:[{returnType:'void', argumentTypes:['java.lang.Object'], implementation:function (raw) {
          try {
            let parsed = null;
            try { parsed = JSON.parse(JSON.parse(String(raw))); } catch (_) {}
            const content = parsed !== null && parsed.status === 'LOADED' && typeof parsed.content === 'string'
              ? Java.use('android.util.Base64').encodeToString(Java.use('java.lang.String').$new(parsed.content).getBytes('UTF-8'), 2) : null;
            fileEvent('file_access_callback', {callback_status:parsed === null ? 'ERROR' : parsed.status,
              observed_content_base64:content});
            fileEvent('file_access_fixture_complete', {});
          } catch (error) { fileEvent('file_access_error', {detail:String(error), fixture_id:fileFixture.fixture_id}); }
          finally { cleanupFileAccessFixture(); }
        }}]}
      });
    });
    rpc.exports.cleanup = cleanupFileAccessFixture;
    rpc.exports.bindRequest = function (requestId) {
      if (fileEventContext === null || fileCleanupDone || fileRequestId !== null
          || !/^RFA_[0-9a-f]{32}$/.test(requestId)) throw Error('Controlled Request binding is invalid or already complete');
      fileRequestId = requestId;
      fileEventContext.request_id = requestId;
      fileEventContext.request_uri = fileEventContext.resource_uri + '?request_id=' + requestId;
      if (filePageFinished) Java.scheduleOnMainThread(function () {
        runFileAccessRequest(globalThis.phase3f2Fixture, fileEventContext.source_origin + '/page.html');
      });
      return fileEventContext;
    };
  }
  function fileCommon(view, receiver, resourceUri, sourceOrigin, targetOrigin) {
    const wid = identity(view);
    return {
      fixture_id:fileFixture.fixture_id, scenario:fileFixture.scenario, canary_id:fileCanaryId,
      request_id:null, dispatch_id:binding.dispatch_id, webview_instance_id:wid,
      activity_instance_id:identity(receiver),
      activity_lifecycle_state:(targetActivities[identity(receiver)] || {}).lifecycle || 'UNKNOWN',
      resource_uri:resourceUri, request_uri:null,
      source_origin:sourceOrigin, target_origin:targetOrigin, access_type:'FILE'
    };
  }
  function runFileAccessRequest(view, url) {
    if (fileEventContext === null || fileCleanupDone || fileAccessAttempted) return;
    if (url !== fileEventContext.source_origin + '/page.html') return;
    filePageFinished = true;
    if (fileRequestId === null) return;
    fileAccessAttempted = true;
    const expression = '(function(){try{var x=new XMLHttpRequest();x.open("GET",' + JSON.stringify(fileEventContext.request_uri) + ',false);x.send(null);' +
      'return JSON.stringify({status:"LOADED",content:x.responseText});}catch(e){return JSON.stringify({status:"DENIED"});}})();';
    fileEvent('file_access_attempt', {access_attempted:true});
    try {
      if (fileValueCallbackClass === null) throw Error('ValueCallback Observer is unavailable');
      view.evaluateJavascript(expression, fileValueCallbackClass.$new());
    } catch (error) {
      fileEvent('file_access_error', {detail:String(error), fixture_id:fileFixture.fixture_id});
      cleanupFileAccessFixture();
    }
  }
  function startFileAccessFixture(receiver) {
    if (fileAccessStarted) return;
    fileAccessStarted = true;
    let retainedReceiver = null;
    try {
      retainedReceiver = Java.retain(receiver);
      globalThis.phase3f2FixtureReceiver = retainedReceiver;
    } catch (error) {
      fileEvent('file_access_error', {detail:String(error), fixture_id:fileFixture.fixture_id});
      cleanupFileAccessFixture();
      return;
    }
    const createFixture = function () {
      let view = null;
      try {
        const File = Java.use('java.io.File');
        const Output = Java.use('java.io.FileOutputStream');
        const WebView = Java.use('android.webkit.WebView');
        view = Java.retain(WebView.$new(retainedReceiver));
        globalThis.phase3f2Fixture = view;
        view.setTag('phase3f2:' + fileFixture.fixture_id);
        const settings = view.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(fileFixture.scenario !== 'CONFIG_DISABLED_DENIED');
        settings.setAllowContentAccess(fileFixture.scenario === 'CONFIG_ENABLED_NO_ACCESS');
        settings.setAllowFileAccessFromFileURLs(['SAME_ORIGIN', 'RISKY_FILE_ORIGIN_ACCESS', 'CONFIG_ENABLED_NO_ACCESS'].includes(fileFixture.scenario));
        settings.setAllowUniversalAccessFromFileURLs(fileFixture.scenario === 'CONFIG_ENABLED_NO_ACCESS');
        if (fileRequestClientClass === null) throw Error('WebResourceRequest Observer is unavailable');
        view.setWebViewClient(fileRequestClientClass.$new());
        collectPosture(view, activityDetails(view), identity(view), false);
        if (fileFixture.scenario === 'CONTENT_URI') {
          fileEvent('file_access_unsupported', {fixture_id:fileFixture.fixture_id, scenario:fileFixture.scenario,
            support_status:'UNSUPPORTED', detail:'No real dedicated ContentProvider Fixture is registered'});
          cleanupFileAccessFixture();
          return;
        }
        let resourceUri, sourceOrigin, targetOrigin;
        const root = File.$new(retainedReceiver.getCacheDir(), 'phase3f2/' + fileFixture.fixture_id);
        fileFixtureRoot = root;
        const source = File.$new(root, 'source');
        const target = File.$new(root, fileFixture.scenario === 'SAME_ORIGIN' ? 'source' : 'target');
        source.mkdirs(); target.mkdirs();
        const canary = File.$new(target, 'canary.txt');
        fileCanaryPath = String(canary.getAbsolutePath());
        const output = Output.$new(canary);
        const canaryBytes = Java.use('android.util.Base64').decode(fileCanary.content_base64, 0);
        if (canaryBytes.length > fileCanary.max_bytes || canaryBytes.length !== fileCanary.size_bytes) {
          throw Error('Trusted Canary size binding failed');
        }
        try { output.write(canaryBytes); }
        finally { output.close(); }
        resourceUri = 'file://' + fileCanaryPath;
        targetOrigin = 'file://' + String(target.getAbsolutePath());
        if (fileFixture.scenario === 'FILE_ORIGIN') {
          sourceOrigin = 'https://phase3f2.invalid';
          view.loadDataWithBaseURL(sourceOrigin, '<html><body>phase3f2</body></html>', 'text/html', 'UTF-8', null);
        } else {
          sourceOrigin = 'file://' + String(source.getAbsolutePath());
          const page = File.$new(source, 'page.html');
          const pageOutput = Output.$new(page);
          try { pageOutput.write(Java.use('java.lang.String').$new('<html><body>phase3f2</body></html>').getBytes('UTF-8')); }
          finally { pageOutput.close(); }
          view.loadUrl('file://' + String(page.getAbsolutePath()));
        }
        const common = fileCommon(view, retainedReceiver, resourceUri, sourceOrigin, targetOrigin);
        fileEventContext = common;
        emit('file_access_fixture_ready', {fixture_id:fileFixture.fixture_id, request:common});
        if (fileFixture.scenario === 'CONFIG_ENABLED_NO_ACCESS') {
          fileEvent('file_access_fixture_complete', {});
          cleanupFileAccessFixture();
          return;
        }
      } catch (error) {
        fileEvent('file_access_error', {detail:String(error), fixture_id:fileFixture.fixture_id});
        cleanupFileAccessFixture();
      }
    };
    if (Java.isMainThread()) createFixture();
    else Java.scheduleOnMainThread(createFixture);
  }
  function optionalHook(name, install) {
    try { install(); installed.push(name); }
    catch (error) { unavailable.push({hook:name, detail:String(error)}); }
  }
  function installWebViewHooks() {
    optionalHook('WebView.$init', function () {
      const WebView = Java.use('android.webkit.WebView');
      WebView.$init.overloads.forEach(function (overload) {
        overload.implementation = function () {
          const result = overload.apply(this, arguments);
          try { webviewEvent(this, 'WebView.$init', '$init', null); } catch (_) {}
          return result;
        };
      });
    });
    optionalHook('WebView.loadUrl', function () {
      const WebView = Java.use('android.webkit.WebView');
      WebView.loadUrl.overloads.forEach(function (overload) {
        overload.implementation = function () {
          const args = arguments;
          const result = overload.apply(this, args);
          try { webviewEvent(this, 'WebView.loadUrl', 'loadUrl', args.length ? args[0] : null); } catch (_) {}
          return result;
        };
      });
    });
    ['loadData', 'loadDataWithBaseURL'].forEach(function (method) {
      optionalHook('WebView.' + method, function () {
        const WebView = Java.use('android.webkit.WebView');
        WebView[method].overloads.forEach(function (overload) {
          overload.implementation = function () {
            const args = arguments;
            const result = overload.apply(this, args);
            try {
              const url = method === 'loadDataWithBaseURL' && args.length ? args[0] : null;
              webviewEvent(this, 'WebView.' + method, method, url);
            } catch (_) {}
            return result;
          };
        });
      });
    });
    optionalHook('WebView.setWebViewClient', function () {
      const WebView = Java.use('android.webkit.WebView');
      WebView.setWebViewClient.overloads.forEach(function (overload) {
        overload.implementation = function () {
          const result = overload.apply(this, arguments);
          try { webviewEvent(this, 'WebView.setWebViewClient', 'setWebViewClient', null); } catch (_) {}
          return result;
        };
      });
    });
    optionalHook('WebView.addJavascriptInterface', function () {
      const WebView = Java.use('android.webkit.WebView');
      const overload = WebView.addJavascriptInterface.overload('java.lang.Object', 'java.lang.String');
      overload.implementation = function (object, name) {
        const result = overload.apply(this, arguments);
        try { interfaceEvent(this, 'REGISTERED', String(object.getClass().getName()), String(name),
          'WebView.addJavascriptInterface', 'addJavascriptInterface'); } catch (_) {}
        return result;
      };
    });
    optionalHook('WebView.removeJavascriptInterface', function () {
      const WebView = Java.use('android.webkit.WebView');
      const overload = WebView.removeJavascriptInterface.overload('java.lang.String');
      overload.implementation = function (name) {
        const result = overload.apply(this, arguments);
        try { interfaceEvent(this, 'REMOVED', null, String(name),
          'WebView.removeJavascriptInterface', 'removeJavascriptInterface'); } catch (_) {}
        return result;
      };
    });
    optionalHook('WebViewClient.shouldOverrideUrlLoading', function () {
      const Client = Java.use('android.webkit.WebViewClient');
      Client.shouldOverrideUrlLoading.overloads.forEach(function (overload) {
        overload.implementation = function () {
          const args = arguments;
          const result = overload.apply(this, args);
          try {
            let url = null;
            if (args.length > 1 && args[1] !== null) {
              try { url = args[1].getUrl().toString(); } catch (_) { url = String(args[1]); }
            }
            webviewEvent(args.length ? args[0] : null,
                         'WebViewClient.shouldOverrideUrlLoading', 'shouldOverrideUrlLoading', url);
          } catch (_) {}
          return result;
        };
      });
    });
    ['onPageStarted', 'onPageFinished'].forEach(function (callback) {
      optionalHook('WebViewClient.' + callback, function () {
        const Client = Java.use('android.webkit.WebViewClient');
        Client[callback].overloads.forEach(function (overload) {
          overload.implementation = function () {
            const args = arguments;
            const result = overload.apply(this, args);
            try {
              const url = args.length > 1 && args[1] !== null ? String(args[1]) : null;
              webviewEvent(args.length ? args[0] : null, 'WebViewClient.' + callback, callback, url);
            } catch (_) {}
            return result;
          };
        });
      });
    });
  }

  installActivityHooks();
  installWebViewHooks();
  installFileAccessHooks();
  emit('hooks_installed', {installed:installed, unavailable:unavailable});

  const value = Intent.$new();
  if (binding.action !== null) value.setAction(binding.action);
  binding.categories.forEach(function (category) { value.addCategory(category); });
  if (binding.data_uri !== null) value.setData(Uri.parse(binding.data_uri));
  Object.keys(binding.string_extras || {}).forEach(function (name) { value.putExtra(name, binding.string_extras[name]); });
  value.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK.value);

  let resolverMatched = false;
  if (binding.intent_type === 'DEEP_LINK') {
    const manager = app.getPackageManager();
    const matches = manager.queryIntentActivities(value, 0);
    const ResolveInfo = Java.use('android.content.pm.ResolveInfo');
    const ActivityInfo = Java.use('android.content.pm.ActivityInfo');
    const candidates = [];
    for (let index = 0; index < matches.size(); index += 1) {
      const resolveInfo = Java.cast(matches.get(index), ResolveInfo);
      const info = Java.cast(resolveInfo.activityInfo.value, ActivityInfo);
      candidates.push(String(info.packageName.value) + '/' + String(info.name.value));
    }
    let status = 'NO_MATCH';
    let selected = null;
    if (candidates.length === 1) {
      status = 'RESOLVER_MATCHED';
      selected = candidates[0];
      resolverMatched = selected === binding.package_name + '/' + binding.component;
    } else if (candidates.length > 1) {
      status = 'AMBIGUOUS';
    }
    emit('resolver_result', {status:status, candidates:candidates, selected_component:selected});
  } else {
    value.setClassName(binding.package_name, binding.component);
  }

  if (binding.intent_type === 'EXPLICIT_ACTIVITY' || resolverMatched) {
    dispatchMonotonicMs = monotonicNow();
    emit('dispatch_started', {dispatch_id:binding.dispatch_id,
                              dispatch_monotonic_ms:dispatchMonotonicMs});
    try {
      app.startActivity(value);
      sent = true;
      emit('intent_sent', {dispatch_id:binding.dispatch_id});
    } catch (error) {
      emit('dispatch_failed', {dispatch_id:binding.dispatch_id, detail:String(error)});
    }
  }

  let count = 0;
  const timer = setInterval(function () {
    count += 1;
    if (count >= (fileFixture === null ? 20 : 60) && !finished) {
      finished = true;
      clearInterval(timer);
      emit('runtime_task_complete', {sent:sent});
    }
  }, 50);
});"""
    # Leading JavaScript indentation has no runtime semantics.  Keep the
    # registered Artifact bounded without changing Hooks or policy limits.
    return "\n".join(line.lstrip() for line in script.splitlines())


def summary(record: ActiveValidation) -> IntentDispatchObservation:
    states = {
        "PENDING_AUTHORIZATION": "PREPARED",
        "AUTHORIZED": "AUTHORIZED",
        "READY": "SUBMITTED",
        "RUNNING": "SUBMITTED",
        "CANCELLED": "CANCELLED",
        "FAILED": "FAILED",
    }
    return IntentDispatchObservation(
        **record.intent.model_dump(),
        dispatch_status=states.get(record.status.value, "BLOCKED"),
        resolver_status="NOT_REQUIRED" if record.intent.intent_type == "EXPLICIT_ACTIVITY" else "PENDING",
    )


def _valid_component(value: object) -> bool:
    return isinstance(value, str) and bool(_COMPONENT_RE.fullmatch(value))


def _optional_text(value: object, maximum: int) -> bool:
    return value is None or isinstance(value, str) and 0 < len(value) <= maximum


def _webview_attribution(
    payload: dict,
    activity_receipts: dict[tuple[str, str], ActivityDispatchReceipt],
    target_component: str,
    event_wall_time=None,
) -> tuple[str, str, ActivityDispatchReceipt | None]:
    """Use only Receipt boundaries that existed when the WebView message arrived."""
    activity_class = payload.get("activity_class")
    activity_instance = payload.get("activity_instance_id")
    lifecycle = payload.get("activity_lifecycle_state")
    dispatch_id = payload.get("dispatch_id")
    event_monotonic = payload.get("event_monotonic_ms")
    if type(event_monotonic) is not int or event_monotonic < 0:
        return "UNATTRIBUTED", "The event has no valid device monotonic timestamp; temporal attribution cannot be proven", None
    if not isinstance(dispatch_id, str) or not dispatch_id:
        return "UNATTRIBUTED", "The WebView event has no trustworthy Dispatch ID", None
    if payload.get("attribution_hint") == "AMBIGUOUS_ATTRIBUTION":
        return "AMBIGUOUS_ATTRIBUTION", "The WebView was observed with conflicting Activity owner identities", None
    if activity_instance is not None and activity_class is None:
        return "AMBIGUOUS_ATTRIBUTION", "Activity instance identity is present without an Activity class", None
    if activity_class == target_component and activity_instance is not None:
        receipt = activity_receipts.get((dispatch_id, activity_instance))
        if receipt is None:
            other_dispatch = any(
                instance == activity_instance for _dispatch, instance in activity_receipts
            )
            reason = (
                "Activity RECEIVED for this instance belongs to a different Dispatch"
                if other_dispatch else
                "WebView event occurred before Activity RECEIVED was observed for this Activity instance and Dispatch"
            )
            return "PROCESS_LEVEL_OBSERVATION", reason, None
        if receipt.activity_class != target_component or receipt.dispatch_id != dispatch_id:
            return "AMBIGUOUS_ATTRIBUTION", "Activity instance, class, and Dispatch Receipt binding are inconsistent", receipt
        if lifecycle == "DESTROYED":
            return "AMBIGUOUS_ATTRIBUTION", "The matching Activity instance was already destroyed", receipt
        if event_wall_time is not None and event_wall_time < receipt.received_wall_time:
            return "PROCESS_LEVEL_OBSERVATION", "WebView wall time precedes the Activity RECEIVED wall-time boundary", receipt
        if event_monotonic <= receipt.received_monotonic_time:
            return "PROCESS_LEVEL_OBSERVATION", "WebView monotonic timestamp must be strictly later than Activity RECEIVED", receipt
        return (
            "TARGET_ACTIVITY_OBSERVED",
            "WebView event is strictly later than the exact Activity instance RECEIVED boundary for this Dispatch",
            receipt,
        )
    if activity_class is not None and activity_class != target_component:
        return "PROCESS_LEVEL_OBSERVATION", "The WebView belongs to a different Activity in the target process", None
    if len(activity_receipts) > 1:
        return "AMBIGUOUS_ATTRIBUTION", "Multiple Activity Receipt boundaries exist and the WebView has no unique instance identity", None
    if activity_class == target_component:
        return "PROCESS_LEVEL_OBSERVATION", "Activity class is available but instance identity is unavailable", None
    if payload.get("webview_instance") or payload.get("context_class"):
        return "PROCESS_LEVEL_OBSERVATION", "Only process/WebView Context evidence is available; no Activity instance association was proven", None
    return "UNATTRIBUTED", "No trustworthy Activity or WebView instance association is available", None


def read_events(
    record: ActiveValidation,
    result: TaskResult,
    evidence: ScriptEvidence,
    report: IntentDispatchObservation,
    refs: list[str],
) -> bool:
    expected = envelope(record.intent, record.validation_id, record.runtime_task_id, record.session_id,
                        file_access_fixture=record.file_access_fixture)
    if (
        report.candidate_id != record.candidate_id
        or report.plan_id != record.validation_plan_id
        or report.device_id != record.device_id
        or report.process_id != record.target.pid
        or report.package_name != record.target_package
        or not record.authorization
        or record.authorization.intent != record.intent
        or report.target_id != _target_id(record.target)
        or evidence.script_id != record.script_artifact.script_id
        or evidence.script_version != 1
        or result.result.get("script_hash") != evidence.script_hash
        or result.result.get("script_id") != evidence.script_id
        or evidence.capabilities != [ScriptCapability.JAVA_HOOK]
        or not evidence.execution_source_hash
        or evidence.execution_source_hash != result.result.get("execution_source_hash")
        or evidence.message_count != len(evidence.frida_messages)
        or evidence.dropped_message_count
        or len(evidence.frida_messages) != len(result.observations)
        or len(evidence.frida_messages) > 96
    ):
        return False

    complete = False
    hooks_seen = False
    resolver_seen = False
    last_timestamp = None
    activity_receipts: dict[tuple[str, str], ActivityDispatchReceipt] = {}
    pending_webviews = []
    for index, (message, observation) in enumerate(zip(evidence.frida_messages, result.observations), 1):
        ref = f"script://{evidence.execution_id}/message/{index}"
        payload = message.payload
        if (
            complete or message.sequence != index or message.evidence_ref != ref
            or message.message_type != "send" or not message.timestamp.tzinfo
            or not result.started_at or not result.started_at.tzinfo
            or message.timestamp < result.started_at
            or (last_timestamp is not None and message.timestamp < last_timestamp)
            or (result.completed_at and (not result.completed_at.tzinfo or message.timestamp > result.completed_at))
            or ref not in evidence.observation_refs or ref not in result.evidence_refs
            or observation.evidence_ref != ref
            or observation.source != f"frida://{evidence.execution_id}"
            or observation.target != record.target
            or observation.observation_type != "FRIDA_MESSAGE"
            or observation.data != {"message_type": "send", "payload": payload}
            or not isinstance(payload, dict) or payload.get("binding") != expected
            or not isinstance(payload.get("type"), str)
        ):
            return False
        last_timestamp = message.timestamp
        kind = payload["type"]
        common = {"type", "binding"}
        include_ref = True
        if kind == "hooks_installed" and index == 1 and not hooks_seen:
            if set(payload) != common | {"installed", "unavailable"}:
                return False
            installed = payload["installed"]
            unavailable = payload["unavailable"]
            if (not isinstance(installed, list) or not isinstance(unavailable, list)
                    or any(not isinstance(item, str) for item in installed)):
                return False
            if not {"Activity.onCreate", "Activity.onNewIntent"}.issubset(installed):
                return False
            for name in installed:
                report.hook_statuses[name] = "INSTALLED"
            for item in unavailable:
                if not isinstance(item, dict) or not isinstance(item.get("hook"), str):
                    return False
                report.hook_statuses[item["hook"]] = "UNAVAILABLE"
            hooks_seen = True
        elif kind == "resolver_result" and hooks_seen and not resolver_seen and report.dispatch_started_at is None:
            if (record.intent.intent_type != "DEEP_LINK"
                    or set(payload) != common | {"status", "candidates", "selected_component"}):
                return False
            status = payload["status"]
            candidates = payload["candidates"]
            selected = payload["selected_component"]
            if (status not in {"RESOLVER_MATCHED", "AMBIGUOUS", "NO_MATCH"}
                    or not isinstance(candidates, list) or len(candidates) > 32
                    or len(set(candidates)) != len(candidates)
                    or any(not isinstance(item, str) or "/" not in item for item in candidates)):
                return False
            names = [item.rsplit("/", 1)[1] for item in candidates]
            if ((status == "RESOLVER_MATCHED" and (len(candidates) != 1 or selected != candidates[0]))
                    or (status == "AMBIGUOUS" and (len(candidates) < 2 or selected is not None))
                    or (status == "NO_MATCH" and (candidates or selected is not None))
                    or any(not _valid_component(item) for item in names)):
                return False
            report.resolver_status = status
            report.resolver_candidates = candidates
            report.resolved_component = selected.rsplit("/", 1)[1] if isinstance(selected, str) else None
            if status != "RESOLVER_MATCHED" or report.resolved_component != record.intent.component:
                report.dispatch_status = "BLOCKED"
            resolver_seen = True
        elif kind == "dispatch_started" and hooks_seen and report.dispatch_started_at is None:
            if (set(payload) != common | {"dispatch_id", "dispatch_monotonic_ms"}
                    or payload["dispatch_id"] != record.intent.dispatch_id
                    or type(payload["dispatch_monotonic_ms"]) is not int
                    or payload["dispatch_monotonic_ms"] < 0):
                return False
            if record.intent.intent_type == "DEEP_LINK" and (
                not resolver_seen or report.resolver_status != "RESOLVER_MATCHED"
                or report.resolved_component != record.intent.component
            ):
                return False
            report.dispatch_started_at = message.timestamp
            report.dispatch_monotonic_ms = payload["dispatch_monotonic_ms"]
        elif kind == "intent_sent" and report.dispatch_started_at and not report.dispatched_at:
            if set(payload) != common | {"dispatch_id"} or payload["dispatch_id"] != record.intent.dispatch_id:
                return False
            report.dispatch_status = "SENT"
            report.dispatched_at = message.timestamp
        elif kind == "activity_received" and report.dispatch_started_at:
            required = common | {
                "dispatch_id", "component", "action", "data_uri", "hook", "pid",
                "activity_instance_id", "activity_lifecycle_state", "event_monotonic_ms",
            }
            allowed = required | {"extras"}
            if not required.issubset(payload) or not set(payload).issubset(allowed):
                return False
            if (payload["dispatch_id"] != record.intent.dispatch_id
                    or payload["component"] != record.intent.component
                    or payload["action"] != record.intent.action
                    or payload["data_uri"] != record.intent.data_uri
                    or payload["hook"] not in {"Activity.onCreate", "Activity.onNewIntent"}
                    or payload["pid"] != record.target.pid
                    or not _optional_text(payload["activity_instance_id"], 128)
                    or not _optional_text(payload["activity_lifecycle_state"], 64)
                    or type(payload["event_monotonic_ms"]) is not int
                    or payload["event_monotonic_ms"] < report.dispatch_monotonic_ms):
                return False
            if len(report.events) >= 16:
                return False
            instance = payload["activity_instance_id"]
            receipt = None
            if instance is not None:
                receipt = ActivityDispatchReceipt(
                    dispatch_id=payload["dispatch_id"],
                    activity_class=payload["component"],
                    activity_instance_id=instance,
                    received_wall_time=message.timestamp,
                    received_monotonic_time=payload["event_monotonic_ms"],
                )
                key = (payload["dispatch_id"], instance)
                activity_receipts[key] = receipt
                report.activity_receipts.append(receipt)
            normalized = IntentObservationPayload(
                task_id=record.runtime_task_id,
                session_id=record.session_id,
                package_name=record.target_package,
                event_type="ACTIVITY_INTENT_RECEIVED",
                delivery_stage="RECEIVED",
                target_component=payload["component"],
                intent_target_package=record.target_package,
                action=payload["action"],
                categories=list(record.intent.categories),
                timestamp=message.timestamp,
                data_uri={
                    "uri": record.intent.data_uri,
                    "scheme": record.intent.data_uri.split(":", 1)[0],
                    "host": record.intent.data_uri.split("://", 1)[1].split("/", 1)[0] if "://" in record.intent.data_uri else None,
                    "path": "/" + record.intent.data_uri.split("://", 1)[1].split("/", 1)[1] if "://" in record.intent.data_uri and "/" in record.intent.data_uri.split("://", 1)[1] else None,
                } if record.intent.data_uri else None,
                extras=payload.get("extras", {"status": "UNAVAILABLE", "total_count": None, "items": []}),
                observation_source="frida_activity_hook",
                hook_name=payload["hook"],
                runtime_behavior="RECEIVED",
                callback_completed=False,
                evidence_refs=[ref],
                confidence="HIGH",
            )
            actual_extras = {
                item.get("name"): item.get("value")
                for item in payload.get("extras", {}).get("items", [])
                if isinstance(item, dict) and item.get("value_available") is True
            }
            if any(actual_extras.get(name) != value for name, value in record.intent.string_extras.items()):
                return False
            report.events.append(normalized)
            report.observed_at = message.timestamp
            report.received_at = report.received_at or message.timestamp
            report.observation_source = normalized.observation_source
            report.observation_status = "RECEIVED"
            report.runtime_events.append(RuntimeObservationEvidence(
                process_identity=record.target.process_identity,
                dispatch_id=record.intent.dispatch_id,
                activity=payload["component"],
                activity_class=payload["component"],
                activity_instance_id=instance,
                activity_lifecycle_state=payload["activity_lifecycle_state"],
                hook_name=payload["hook"],
                hook_status="INVOKED",
                method_invocation=payload["hook"],
                observed_url=payload["data_uri"],
                timestamp=message.timestamp,
                event_timestamp=message.timestamp,
                event_monotonic_ms=payload["event_monotonic_ms"],
                received_wall_time=message.timestamp,
                received_monotonic_time=payload["event_monotonic_ms"],
                attribution="TARGET_ACTIVITY_OBSERVED",
                attribution_reason="The hooked receiver is the Activity that received this Dispatch",
                artifact_hash=evidence.script_hash,
                evidence_ref=ref,
            ))
        elif kind in {"webview_invocation", "webview_client_invocation"} and hooks_seen:
            allowed = common | {
                "dispatch_id", "hook", "observed_url", "event_monotonic_ms",
                "activity_class", "activity_instance_id", "activity_lifecycle_state",
                "context_class", "attribution_hint", "webview_instance_id", "controlled_fixture_id",
                "current_url", "call_stack",
            }
            if kind == "webview_invocation":
                allowed |= {"webview_instance", "method"}
            if (not set(payload).issubset(allowed) or not isinstance(payload.get("hook"), str)
                    or len(payload["hook"]) > 255
                    or not _optional_text(payload.get("context_class"), 512)
                    or not _optional_text(payload.get("activity_class"), 512)
                    or not _optional_text(payload.get("activity_instance_id"), 128)
                    or not _optional_text(payload.get("activity_lifecycle_state"), 64)
                    or not _optional_text(payload.get("webview_instance"), 128)
                    or not _optional_text(payload.get("webview_instance_id"), 128)
                    or not _optional_text(payload.get("controlled_fixture_id"), 128)
                    or payload.get("attribution_hint", "UNSPECIFIED") not in {"UNSPECIFIED", "AMBIGUOUS_ATTRIBUTION"}
                    or payload.get("dispatch_id") not in (None, record.intent.dispatch_id)):
                return False
            method = payload.get("method") or payload["hook"]
            if not isinstance(method, str) or not method or len(method) > 255:
                return False
            url = payload.get("observed_url")
            if url is not None and (not isinstance(url, str) or len(url) > 4096):
                return False
            current_url = payload.get("current_url")
            if current_url is not None and (not isinstance(current_url, str) or len(current_url) > 4096):
                return False
            call_stack = payload.get("call_stack")
            if call_stack is not None and (not isinstance(call_stack, str) or len(call_stack) > 8192):
                return False
            if kind == "webview_invocation" and not isinstance(payload.get("webview_instance"), str):
                return False
            event_monotonic = payload.get("event_monotonic_ms")
            if event_monotonic is not None and (type(event_monotonic) is not int or event_monotonic < 0):
                return False
            before_boundary = (
                report.dispatch_started_at is None
                or payload.get("dispatch_id") != record.intent.dispatch_id
                or message.timestamp < report.dispatch_started_at
                or event_monotonic is not None and event_monotonic < report.dispatch_monotonic_ms
            )
            if before_boundary:
                report.webview_excluded_event_count += 1
                include_ref = False
            else:
                # Freeze the Receipt evidence visible at this original message
                # position.  Later Activity RECEIVED events must never upgrade it.
                pending_webviews.append((payload, message, ref, method, url, dict(activity_receipts)))
        elif kind in {"webview_settings_observation", "webview_debugging_observation", "javascript_interface_observation"} and hooks_seen:
            # Raw posture messages remain in Script Evidence for the independent
            # Phase 3E verifier.  They do not upgrade Phase 3D WebView Live counts.
            include_ref = False
            event_monotonic = payload.get("event_monotonic_ms")
            if (type(event_monotonic) is not int or event_monotonic < 0
                    or payload.get("dispatch_id") not in (None, record.intent.dispatch_id)):
                return False
            if kind == "webview_settings_observation":
                properties = payload.get("properties")
                if (not isinstance(properties, list) or len(properties) != 8
                        or not _optional_text(payload.get("webview_instance_id"), 128)):
                    return False
            elif kind == "webview_debugging_observation":
                if payload.get("scope") != "PROCESS_GLOBAL" or not isinstance(payload.get("property"), dict):
                    return False
            elif (not _optional_text(payload.get("webview_instance_id"), 128)
                    or payload.get("event") not in {"REGISTERED", "REMOVED"}
                    or not _optional_text(payload.get("interface_name"), 255)
                    or payload.get("hook") not in {"WebView.addJavascriptInterface", "WebView.removeJavascriptInterface"}):
                return False
        elif kind in {"file_access_attempt", "file_access_native_observation", "file_access_callback",
                      "file_access_request_observation", "file_access_renderer_observation",
                      "file_access_renderer_ready", "file_access_renderer_bound", "file_access_fixture_ready",
                      "file_access_fixture_complete", "file_access_cleanup", "file_access_unsupported",
                      "file_access_error"} and hooks_seen:
            # Preserve governed raw Fixture messages for the independent Phase 3F-2
            # verifier. They never upgrade Intent/WebView Live counters by themselves.
            include_ref = False
            fixture = record.file_access_fixture
            if fixture is None or payload.get("fixture_id") != fixture.fixture_id:
                return False
            if kind == "file_access_error":
                if (set(payload) != common | {"fixture_id", "detail"}
                        or not _optional_text(payload.get("detail"), 1000)):
                    return False
                continue
            if kind == "file_access_unsupported":
                if (payload.get("support_status") != "UNSUPPORTED"
                        or payload.get("scenario") != fixture.scenario.value
                        or not _optional_text(payload.get("detail"), 1000)):
                    return False
                continue
            if kind == "file_access_renderer_ready":
                source_process = payload.get("source_process")
                identities = payload.get("hook_identities")
                if (set(payload) != common | {"fixture_id", "execution_id", "process_identity", "source_process",
                                              "hook", "hook_identities", "observation_timestamp"}
                        or payload.get("execution_id") != record.execution_id
                        or payload.get("hook") != "chromium.renderer.CanaryAccess"
                        or not _optional_text(payload.get("process_identity"), 512)
                        or payload.get("process_identity") == record.target.process_identity
                        or not isinstance(source_process, dict)
                        or set(source_process) != {"pid", "name", "arch", "platform", "applications"}
                        or type(source_process.get("pid")) is not int
                        or source_process["pid"] <= 0 or source_process["pid"] == record.target.pid
                        or "sandboxed_process" not in str(source_process.get("name"))
                        or source_process.get("applications") != [record.target_package]
                        or not isinstance(identities, dict) or not identities
                        or not all(isinstance(key, str) and isinstance(value, str) and value
                                   for key, value in identities.items())
                        or not _optional_text(payload.get("observation_timestamp"), 64)):
                    return False
                report.hook_statuses["chromium.renderer.CanaryAccess"] = "INSTALLED"
                continue
            if kind == "file_access_fixture_ready":
                request = payload.get("request")
                if (set(payload) != common | {"fixture_id", "request"}
                        or not isinstance(request, dict) or request.get("fixture_id") != fixture.fixture_id
                        or request.get("scenario") != fixture.scenario.value):
                    return False
                continue
            if kind == "file_access_cleanup" and "dispatch_id" not in payload:
                if payload.get("cleanup_status") not in {"COMPLETE", "FAILED"} or not isinstance(payload.get("cleanup_errors"), list):
                    return False
                continue
            expected_file_fields = {
                "type", "binding", "fixture_id", "scenario", "dispatch_id", "webview_instance_id",
                "activity_instance_id", "activity_lifecycle_state", "resource_uri", "source_origin",
                "target_origin", "access_type", "event_monotonic_ms", "request_id", "canary_id", "request_uri",
            }
            specific = {
                "file_access_attempt": {"access_attempted"},
                "file_access_request_observation": {"request_observed"},
                "file_access_native_observation": {"native_result", "native_error", "hook", "method", "process_scope"},
                "file_access_renderer_observation": {"renderer_result", "renderer_evidence", "hook", "method",
                    "execution_id", "process_identity", "source_process", "observation_timestamp", "hook_identity"},
                "file_access_renderer_bound": {"hook", "hook_identities", "execution_id", "process_identity",
                    "source_process", "observation_timestamp"},
                "file_access_callback": {"callback_status", "observed_content_base64"},
                "file_access_fixture_complete": set(),
                "file_access_cleanup": {"cleanup_status", "cleanup_errors"},
            }[kind]
            if (set(payload) != expected_file_fields | specific or payload.get("scenario") != fixture.scenario.value
                    or payload.get("dispatch_id") != record.intent.dispatch_id
                    or type(payload.get("event_monotonic_ms")) is not int
                    or not _optional_text(payload.get("webview_instance_id"), 128)
                    or not _optional_text(payload.get("activity_instance_id"), 128)
                    or payload.get("activity_lifecycle_state") not in {"CREATED", "NEW_INTENT", "STARTED", "RESUMED", "PAUSED", "STOPPED"}):
                return False
        elif kind == "observation_error" and hooks_seen:
            if set(payload) != common | {"hook", "detail"} or not isinstance(payload["hook"], str):
                return False
            in_dispatch = report.dispatch_started_at is not None and message.timestamp >= report.dispatch_started_at
            report.runtime_events.append(RuntimeObservationEvidence(
                process_identity=record.target.process_identity,
                dispatch_id=record.intent.dispatch_id if in_dispatch else None,
                hook_name=payload["hook"],
                hook_status="FAILED",
                timestamp=message.timestamp,
                event_timestamp=message.timestamp,
                attribution="UNATTRIBUTED",
                attribution_reason="Observation failure carries no target Activity attribution",
                artifact_hash=evidence.script_hash,
                evidence_ref=ref,
                detail=str(payload["detail"])[:1000],
            ))
        elif kind == "dispatch_failed" and report.dispatch_started_at and not report.dispatched_at:
            if (set(payload) != common | {"dispatch_id", "detail"}
                    or payload["dispatch_id"] != record.intent.dispatch_id):
                return False
            report.dispatch_status = "FAILED"
        elif kind == "runtime_task_complete" and hooks_seen:
            if set(payload) != common | {"sent"} or payload["sent"] != bool(report.dispatched_at):
                return False
            complete = True
        else:
            return False
        if include_ref:
            refs.append(ref)

    for payload, message, ref, method, url, receipt_snapshot in pending_webviews:
        attribution, reason, receipt = _webview_attribution(
            payload, receipt_snapshot, record.intent.component, event_wall_time=message.timestamp)
        activity_class = payload.get("activity_class")
        webview_id = payload.get("webview_instance_id") or payload.get("webview_instance")
        report.runtime_events.append(RuntimeObservationEvidence(
            process_identity=record.target.process_identity,
            dispatch_id=record.intent.dispatch_id,
            activity=activity_class if attribution == "TARGET_ACTIVITY_OBSERVED" else None,
            activity_class=activity_class,
            activity_instance_id=payload.get("activity_instance_id"),
            activity_lifecycle_state=payload.get("activity_lifecycle_state"),
            context_class=payload.get("context_class"),
            webview_instance=payload.get("webview_instance"),
            webview_instance_id=webview_id,
            hook_name=payload["hook"],
            hook_status="INVOKED",
            method_invocation=method,
            observed_url=url,
            current_url=payload.get("current_url"),
            call_stack=payload.get("call_stack"),
            timestamp=message.timestamp,
            event_timestamp=message.timestamp,
            event_monotonic_ms=payload.get("event_monotonic_ms"),
            received_wall_time=receipt.received_wall_time if receipt else None,
            received_monotonic_time=receipt.received_monotonic_time if receipt else None,
            attribution=attribution,
            attribution_reason=reason,
            artifact_hash=evidence.script_hash,
            evidence_ref=ref,
        ))
        if report.observed_at is None or message.timestamp > report.observed_at:
            report.observed_at = message.timestamp
        refs.append(ref)
    if record.intent.intent_type == "DEEP_LINK" and not resolver_seen:
        return False
    from ..webview.analysis import FindingValidator
    report.findings.extend(FindingValidator().intent_delivery_findings(report, result.observations))
    return complete and hooks_seen

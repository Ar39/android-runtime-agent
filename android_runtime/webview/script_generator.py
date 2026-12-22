"""Composable WebView runtime observation Script generation (not an executor)."""

from __future__ import annotations

from dataclasses import dataclass
import json

from ..scripts.models import ScriptCapability
from .models import WebViewTestScope


@dataclass
class GeneratedWebViewScript:
    source: str
    purpose: str
    capabilities: list[ScriptCapability]
    expected_observations: list[str]


class WebViewScriptGenerator:
    """Build only the requested observation segments; custom LLM source stays unchanged."""

    def build(self, scopes: list[WebViewTestScope], *, controlled_fixture: bool = False) -> GeneratedWebViewScript:
        selected = set(scopes)
        sections = [self._runtime_helpers()]
        expected = ["webview_instance"]
        capabilities = [ScriptCapability.JAVA_HOOK, ScriptCapability.METHOD_TRACE]
        if WebViewTestScope.CONFIGURATION in selected:
            sections.append(self._configuration_section())
            expected.append("webview_config")
        if WebViewTestScope.JAVASCRIPT_BRIDGE in selected:
            sections.append(self._bridge_section())
            expected.extend([
                "javascript_interface_registered",
                "javascript_interface_removed",
                "javascript_bridge_call",
                "bridge_call_tracking_ready",
                "bridge_call_tracking_unavailable",
                "webview_destroyed",
            ])
            capabilities.append(ScriptCapability.ARGUMENT_INSPECTION)
        if WebViewTestScope.NAVIGATION in selected:
            sections.append(self._navigation_section(WebViewTestScope.FILE_ACCESS in selected))
            expected.extend([
                "webview_url_load",
                "webview_navigation_callback",
                "webview_javascript_evaluation",
                "webview_external_navigation",
                "webview_navigation_hook_installation",
            ])
            capabilities.extend([ScriptCapability.ARGUMENT_INSPECTION, ScriptCapability.RETURN_VALUE_INSPECTION])
        if WebViewTestScope.MIXED_CONTENT in selected:
            sections.append(self._mixed_content_section())
            expected.extend([
                "mixed_content_mode_set",
                "mixed_content_request",
                "mixed_content_request_result",
            ])
            capabilities.append(ScriptCapability.ARGUMENT_INSPECTION)
        if WebViewTestScope.SSL in selected:
            sections.append(self._ssl_section())
            expected.extend(["ssl_error_callback", "ssl_handler_proceed", "ssl_handler_cancel"])
        if WebViewTestScope.FILE_ACCESS in selected:
            sections.append(self._file_access_section(WebViewTestScope.NAVIGATION not in selected))
            expected.append("webview_file_url_load")
        sections.append(self._discovery_section(
            WebViewTestScope.JAVASCRIPT_BRIDGE in selected,
            controlled_fixture=controlled_fixture,
        ))
        sections.append('setTimeout(function () { send({type: "runtime_task_complete"}); }, 3000);')
        return GeneratedWebViewScript(
            source="\n\n".join(sections),
            purpose="Observe authorized WebView instances, configuration, bridges, navigation, SSL handling, and file URL usage without changing their behavior",
            capabilities=list(dict.fromkeys(capabilities)),
            expected_observations=list(dict.fromkeys(expected)),
        )

    def build_navigation_test_script(self, webview_instance_id: str | int, test_url: str) -> GeneratedWebViewScript:
        """Build the active test that follows an observed WebView instance."""
        binding = {
            "webview_instance_id": str(webview_instance_id),
            "test_url": test_url,
        }
        trigger = r"""
navigationHarnessInput = true;
var navigationTest = __BINDING_JSON__;
var navigationCurrentInvocation = null;
function emitNavigationTest(method, status, error) {
  emit({
    type: "webview_navigation_test_result",
    method: method,
    status: status,
    error: error,
    navigation_id: navigationCurrentInvocation,
    webview_instance_id: navigationTest.webview_instance_id,
    url: navigationTest.test_url,
    harness_input: true,
    input_source: "HARNESS_PROVIDED",
    untrusted_input: false,
    untrusted_input_source: null,
    timestamp: new Date().toISOString()
  });
}
function triggerNavigationMethod(view, method) {
  navigationSequence += 1;
  navigationCurrentInvocation = "NAV_" + navigationSequence;
  navigationPreassignedInvocations[navigationCurrentInvocation] = {
    view: view,
    method: method,
    url: navigationTest.test_url
  };
  emitNavigationTest(method, "METHOD_ATTEMPTED", null);
  try {
    if (method === "loadUrl") {
      view.loadUrl(navigationTest.test_url);
    } else if (method === "postUrl") {
      view.postUrl(navigationTest.test_url, Java.array("byte", []));
    } else if (method === "loadDataWithBaseURL") {
      view.loadDataWithBaseURL(
        navigationTest.test_url,
        "<html><body>phase3f4-navigation</body></html>",
        "text/html", "UTF-8", navigationTest.test_url
      );
    }
    emitNavigationTest(method, "METHOD_RETURNED", null);
  } catch (error) {
    emitNavigationTest(method, "METHOD_FAILED", String(error && error.message ? error.message : error));
  } finally {
    navigationCurrentInvocation = null;
  }
}
var navigationTestInstanceFound = false;
Java.scheduleOnMainThread(function () {
  Java.choose("android.webkit.WebView", {
    onMatch: function (view) {
      if (String(bridgeIdentity(view)) !== String(navigationTest.webview_instance_id)) return;
      navigationTestInstanceFound = true;
      triggerNavigationMethod(view, "loadUrl");
      triggerNavigationMethod(view, "postUrl");
      triggerNavigationMethod(view, "loadDataWithBaseURL");
    },
    onComplete: function () {
      setTimeout(function () {
        emit({
          type: "webview_navigation_test_instance_result",
          webview_instance_id: navigationTest.webview_instance_id,
          instance_found: navigationTestInstanceFound,
          url: navigationTest.test_url,
          untrusted_input: true,
          timestamp: new Date().toISOString()
        });
      }, 100);
    }
  });
});
setTimeout(function () { send({type: "runtime_task_complete"}); }, 2000);
""".replace("__BINDING_JSON__", json.dumps(binding)).replace("\\n", "\n")
        source = "\n\n".join([
            self._runtime_helpers(),
            self._navigation_section(False),
            trigger,
        ])
        return GeneratedWebViewScript(
            source=source,
            purpose="Exercise loadUrl, postUrl, and loadDataWithBaseURL on an observed WebView and collect navigation decisions",
            capabilities=[
                ScriptCapability.JAVA_HOOK,
                ScriptCapability.METHOD_TRACE,
                ScriptCapability.ARGUMENT_INSPECTION,
                ScriptCapability.RETURN_VALUE_INSPECTION,
                ScriptCapability.RUNTIME_PROBE,
            ],
            expected_observations=[
                "webview_navigation_test_started",
                "webview_url_load",
                "webview_navigation_callback",
                "webview_external_navigation",
                "webview_navigation_hook_installation",
            ],
        )

    @staticmethod
    def _runtime_helpers() -> str:
        return r'''
function emit(value) {
  send(value);
}
function safeCall(fn) {
  try {
    return {status: "CONFIRMED", value: fn()};
  } catch (error) {
    return {status: "UNAVAILABLE", error: String(error)};
  }
}
function contextOf(view) {
  return safeCall(function () {
    var context = view.getContext();
    var current = context;
    for (var index = 0; index < 4 && current !== null; index++) {
      var name = current.getClass().getName();
      if (name.indexOf("Activity") !== -1) {
        return name;
      }
      try {
        current = current.getBaseContext();
      } catch (_) {
        break;
      }
    }
    return context.getClass().getName();
  });
}
var bridgeBindings = [];
var bridgeHooks = [];

function bridgeIdentity(object) {
  return Java.use("java.lang.System").identityHashCode(object);
}
function sameJavaObject(left, right) {
  if (left === right) {
    return true;
  }
  if (left === null || right === null || left === undefined || right === undefined) {
    return false;
  }
  try {
    return left.$isSameObject(right);
  } catch (_) {
    try {
      return bridgeIdentity(left) === bridgeIdentity(right);
    } catch (_) {
      return false;
    }
  }
}
function bridgeClassName(object) {
  return String(object.getClass().getName());
}
function bridgeMethodOwner(object) {
  try {
    var loader = object.getClass().getClassLoader();
    if (loader !== null && loader !== undefined && Java.ClassFactory && Java.ClassFactory.get) {
      return Java.ClassFactory.get(loader).use(bridgeClassName(object));
    }
  } catch (_) {
    // Framework/bootstrap classes and older Frida bridges can use the
    // instance's own method dispatcher below.
  }
  return object;
}
function bridgeOverloadSignature(overload) {
  var types = overload.argumentTypes || [];
  var names = [];
  for (var index = 0; index < types.length; index++) {
    names.push(String(types[index].className));
  }
  return names.join(",");
}
function bridgeHookKey(object, methodName, overload) {
  try {
    // A Frida overload handle identifies the actual class method, including
    // inherited methods shared by more than one Bridge registration.
    if (overload.handle !== null && overload.handle !== undefined) {
      return String(overload.handle);
    }
  } catch (_) {
    // Fall back to the class/method signature below.
  }
  return bridgeClassName(object) + "." + methodName + "(" + bridgeOverloadSignature(overload) + ")";
}
function findBridgeHook(key) {
  for (var index = 0; index < bridgeHooks.length; index++) {
    if (bridgeHooks[index].key === key) {
      return bridgeHooks[index];
    }
  }
  return null;
}
function bridgeMethodStatus(binding, methodName) {
  for (var index = 0; index < binding.method_status.length; index++) {
    if (binding.method_status[index].name === methodName) {
      return binding.method_status[index].status;
    }
  }
  return null;
}
function setBridgeMethodStatus(binding, methodName, status) {
  for (var index = 0; index < binding.method_status.length; index++) {
    if (binding.method_status[index].name === methodName) {
      binding.method_status[index].status = status;
      return;
    }
  }
  binding.method_status.push({name: methodName, status: status});
}
function addBridgeValue(values, value) {
  if (values.indexOf(value) === -1) {
    values.push(value);
  }
}
function bindBridge(view, object, interfaceName) {
  var name = String(interfaceName);
  var binding = null;
  for (var index = 0; index < bridgeBindings.length; index++) {
    var candidate = bridgeBindings[index];
    if (!sameJavaObject(candidate.view, view) || candidate.interface_name !== name) {
      continue;
    }
    if (sameJavaObject(candidate.object, object)) {
      if (binding === null) {
        binding = candidate;
      } else {
        candidate.active = false;
      }
    } else {
      // A new object replaces only this WebView/interface registration. Other
      // WebViews or interface names may still use the old object.
      candidate.active = false;
    }
  }
  if (binding === null) {
    binding = {
      view: view,
      object: object,
      interface_name: name,
      interface_class: bridgeClassName(object),
      active: true,
      registration_observed: false,
      methods: null,
      methods_error: null,
      method_status: [],
      ready_methods: [],
      hook_keys: [],
      unavailable_status: null
    };
    bridgeBindings.push(binding);
  }
  binding.active = true;
  return binding;
}
function unbindBridge(view, interfaceName) {
  var name = String(interfaceName);
  for (var index = 0; index < bridgeBindings.length; index++) {
    var binding = bridgeBindings[index];
    if (sameJavaObject(binding.view, view) && binding.interface_name === name) {
      binding.active = false;
      // A later registration is a new registration observation, but the
      // installed method Hook and its ready state are retained for de-duping.
      binding.registration_observed = false;
    }
  }
}
function bridgeIdentityOrNull(object) {
  try {
    return bridgeIdentity(object);
  } catch (_) {
    return null;
  }
}
function bridgeValueSnapshot(value) {
  if (value === null || value === undefined) {
    return null;
  }
  var valueType = typeof value;
  if (valueType === "string" || valueType === "number" || valueType === "boolean") {
    return value;
  }
  if (valueType === "bigint") {
    return String(value);
  }
  try {
    // Do not call an argument's methods or serialize its fields merely to
    // produce evidence. Object values retain only non-content identity data.
    return {
      value_kind: "java_object",
      java_class: bridgeClassName(value),
      object_id: bridgeIdentityOrNull(value)
    };
  } catch (_) {
    return {value_kind: "unavailable"};
  }
}
function bridgeExceptionText(error) {
  try {
    return String(error);
  } catch (_) {
    return "Bridge method threw an exception";
  }
}
function bridgeInvocationAttribution(receiver, hookKey) {
  var known = [];
  var active = [];
  for (var index = 0; index < bridgeBindings.length; index++) {
    var binding = bridgeBindings[index];
    if (!sameJavaObject(binding.object, receiver) || binding.hook_keys.indexOf(hookKey) === -1) {
      continue;
    }
    known.push(binding);
    if (binding.active) {
      active.push(binding);
    }
  }
  if (known.length === 0) {
    return null;
  }
  var knownNames = [];
  var candidateNames = [];
  var candidateIds = [];
  for (var knownIndex = 0; knownIndex < known.length; knownIndex++) {
    addBridgeValue(knownNames, known[knownIndex].interface_name);
  }
  for (var activeIndex = 0; activeIndex < active.length; activeIndex++) {
    addBridgeValue(candidateNames, active[activeIndex].interface_name);
    var candidateId = bridgeIdentityOrNull(active[activeIndex].view);
    if (candidateId !== null) {
      addBridgeValue(candidateIds, candidateId);
    }
  }
  var sameView = active.length > 0;
  for (var viewIndex = 1; viewIndex < active.length; viewIndex++) {
    if (!sameJavaObject(active[0].view, active[viewIndex].view)) {
      sameView = false;
    }
  }
  var uniqueInstanceId = sameView && candidateIds.length === 1 ? candidateIds[0] : null;
  var status = active.length === 0 ? "unverified" : (uniqueInstanceId !== null ? "verified" : "ambiguous");
  var interfaceStatus = active.length === 0 ? "unverified" : (candidateNames.length === 1 ? "verified" : "ambiguous");
  var interfaceName = candidateNames.length === 1 ? candidateNames[0] : null;
  if (active.length === 0 && knownNames.length === 1) {
    interfaceName = knownNames[0];
  }
  var reasons = [];
  if (active.length === 0) {
    reasons.push("No active WebView registration remains for this Bridge receiver; stale attribution is not trusted");
  } else if (uniqueInstanceId === null) {
    reasons.push("The Bridge receiver is associated with multiple WebView instances; the originating WebView cannot be verified");
  }
  if (interfaceStatus === "ambiguous") {
    reasons.push("The Bridge receiver is associated with multiple interface names; the originating interface cannot be verified");
  }
  var reason = reasons.length > 0 ? reasons.join("; ") : null;
  return {
    status: status,
    interface_status: interfaceStatus,
    interface_name: interfaceName,
    candidate_webview_instance_ids: candidateIds,
    candidate_interface_names: candidateNames,
    instance_id: status === "verified" ? uniqueInstanceId : null,
    view: status === "verified" ? active[0].view : null,
    stale: active.length === 0,
    reason: reason
  };
}
function bridgeInvocationContext(record, receiver, args) {
  var attribution = bridgeInvocationAttribution(receiver, record.key);
  if (attribution === null) {
    return null;
  }
  var argumentSnapshots = [];
  for (var index = 0; index < args.length; index++) {
    argumentSnapshots.push(bridgeValueSnapshot(args[index]));
  }
  var page = null;
  if (attribution.view !== null) {
    page = safeCall(function () { return attribution.view.getUrl(); });
  }
  return {
    attribution: attribution,
    arguments: argumentSnapshots,
    page: page,
    invocation_time: new Date().toISOString()
  };
}
function unbindWebView(view) {
  for (var index = 0; index < bridgeBindings.length; index++) {
    if (sameJavaObject(bridgeBindings[index].view, view)) {
      bridgeBindings[index].active = false;
      bridgeBindings[index].registration_observed = false;
    }
  }
}
function installBridgeHook(object, methodName, overload) {
  var key = bridgeHookKey(object, methodName, overload);
  var existing = findBridgeHook(key);
  if (existing !== null) {
    return existing;
  }
  var record = {
    key: key,
    method_name: methodName,
    signature: bridgeOverloadSignature(overload),
    interface_class: bridgeClassName(object),
    overload: overload
  };
  record.overload.implementation = function () {
    var receiver = this;
    var args = arguments;
    // Capture attribution before invoking target code. The target may remove
    // its own registration or destroy a WebView during the original call.
    var context = null;
    try {
      context = bridgeInvocationContext(record, receiver, args);
    } catch (_) {
      // Observation construction must never prevent the original invocation.
    }
    var result;
    var thrown = null;
    var threw = false;
    try {
      // Call the exact original overload once with untouched arguments.
      result = record.overload.apply(receiver, args);
    } catch (error) {
      threw = true;
      thrown = error;
    }
    if (context !== null) {
      try {
        var attribution = context.attribution;
        var receiverClass = safeCall(function () { return bridgeClassName(receiver); });
        var page = context.page;
        var returnAvailable = !threw && result !== undefined;
        emit({
          type: "javascript_bridge_call",
          webview_instance_id: attribution.instance_id,
          attribution_status: attribution.status,
          interface_attribution_status: attribution.interface_status,
          candidate_webview_instance_ids: attribution.candidate_webview_instance_ids,
          candidate_interface_names: attribution.candidate_interface_names,
          attribution_reason: attribution.reason,
          stale_binding: attribution.stale,
          bridge_object_id: bridgeIdentityOrNull(receiver),
          interface_name: attribution.interface_name,
          interface_class: receiverClass.status === "CONFIRMED" ? receiverClass.value : record.interface_class,
          method_name: record.method_name,
          method_signature: record.signature,
          arguments: context.arguments,
          return_value: returnAvailable ? bridgeValueSnapshot(result) : null,
          return_value_available: returnAvailable,
          exception_thrown: threw,
          exception: threw ? bridgeExceptionText(thrown) : null,
          original_invocation_count: 1,
          invocation_time: context.invocation_time,
          current_page_url: page,
          url: page !== null && page.status === "CONFIRMED" ? page.value : null,
          origin_source: attribution.status === "verified" ? "webview_current_url" : "unverified_bridge_attribution",
          origin_verified: false,
          origin_trusted: null,
          call_observed: true,
          evidence_source: "annotated_method_hook"
        });
      } catch (_) {
        // Observation transport failures must not replace App behavior.
      }
    }
    if (threw) {
      throw thrown;
    }
    return result;
  };
  bridgeHooks.push(record);
  return record;
}
function discoverExistingInterfaces(view) {
  var interfaces;
  try {
    interfaces = view.getJavascriptInterfaces();
    var names = interfaces.keySet().toArray();
    for (var index = 0; index < names.length; index++) {
      var name = String(names[index]);
      try {
        var object = interfaces.get(name);
        observeBridge(view, object, name, "existing_instance");
      } catch (error) {
        emit({
          type: "bridge_call_tracking_unavailable",
          capability_status: "BLOCKED",
          webview_instance_id: bridgeIdentity(view),
          interface_name: name,
          error: String(error)
        });
      }
    }
  } catch (error) {
    emit({
      type: "javascript_interfaces_unavailable",
      webview_instance_id: bridgeIdentity(view),
      error: String(error)
    });
  }
}
function exposedMethods(object) {
  var exposed = [];
  var methods = object.getClass().getMethods();
  var annotationClass = Java.use("android.webkit.JavascriptInterface").class;
  for (var index = 0; index < methods.length; index++) {
    var method = methods[index];
    try {
      if (method.getAnnotation(annotationClass) !== null) {
        exposed.push({
          name: method.getName(),
          parameter_count: method.getParameterTypes().length,
          return_type: method.getReturnType().getName()
        });
      }
    } catch (_) {
      // Reflection metadata for one method does not invalidate the others.
    }
  }
  return exposed;
}
function hookBridgeMethods(view, object, interfaceName, methods, binding) {
  if (binding === undefined || binding === null) {
    binding = bindBridge(view, object, interfaceName);
  }
  if (methods === undefined || methods === null) {
    if (binding.methods === null) {
      try {
        binding.methods = exposedMethods(object);
      } catch (error) {
        binding.methods = [];
        binding.methods_error = String(error);
      }
    }
    methods = binding.methods;
  }
  if (binding.methods_error !== null) {
    if (binding.unavailable_status !== "BLOCKED") {
      binding.unavailable_status = "BLOCKED";
      emit({
        type: "bridge_call_tracking_unavailable",
        capability_status: "BLOCKED",
        webview_instance_id: bridgeIdentity(view),
        interface_name: binding.interface_name,
        interface_class: binding.interface_class,
        error: binding.methods_error
      });
    }
    return;
  }
  var methodNames = [];
  for (var methodIndex = 0; methodIndex < methods.length; methodIndex++) {
    addBridgeValue(methodNames, String(methods[methodIndex].name));
  }
  if (methodNames.length === 0) {
    if (binding.unavailable_status !== "NOT_APPLICABLE") {
      binding.unavailable_status = "NOT_APPLICABLE";
      emit({
        type: "bridge_call_tracking_unavailable",
        capability_status: "NOT_APPLICABLE",
        webview_instance_id: bridgeIdentity(view),
        interface_name: binding.interface_name,
        interface_class: binding.interface_class,
        reason: "No annotated methods are available for invocation tracking"
      });
    }
    return;
  }
  var newlyReady = [];
  var methodOwner = bridgeMethodOwner(object);
  for (var index = 0; index < methodNames.length; index++) {
    var methodName = methodNames[index];
    if (binding.ready_methods.indexOf(methodName) !== -1) {
      continue;
    }
    var previousStatus = bridgeMethodStatus(binding, methodName);
    try {
      var overloads = methodOwner[methodName].overloads;
      if (overloads.length === 0) {
        throw new Error("No Frida overload is available");
      }
      var keys = [];
      for (var overloadIndex = 0; overloadIndex < overloads.length; overloadIndex++) {
        var hook = installBridgeHook(object, methodName, overloads[overloadIndex]);
        addBridgeValue(keys, hook.key);
      }
      for (var keyIndex = 0; keyIndex < keys.length; keyIndex++) {
        addBridgeValue(binding.hook_keys, keys[keyIndex]);
      }
      addBridgeValue(binding.ready_methods, methodName);
      setBridgeMethodStatus(binding, methodName, "READY");
      newlyReady.push(methodName);
    } catch (error) {
      setBridgeMethodStatus(binding, methodName, "BLOCKED");
      if (previousStatus !== "BLOCKED") {
        emit({
          type: "bridge_method_hook_unavailable",
          capability_status: "BLOCKED",
          webview_instance_id: bridgeIdentity(view),
          interface_name: binding.interface_name,
          interface_class: binding.interface_class,
          method_name: methodName,
          error: String(error)
        });
      }
    }
  }
  if (newlyReady.length > 0) {
    binding.unavailable_status = null;
    emit({
      type: "bridge_call_tracking_ready",
      webview_instance_id: bridgeIdentity(view),
      interface_name: binding.interface_name,
      interface_class: binding.interface_class,
      method_names: newlyReady,
      hooked_method_count: binding.ready_methods.length,
      origin_verified: false
    });
  }
  if (binding.ready_methods.length === 0 && binding.unavailable_status !== "BLOCKED") {
    binding.unavailable_status = "BLOCKED";
    emit({
      type: "bridge_call_tracking_unavailable",
      capability_status: "BLOCKED",
      webview_instance_id: bridgeIdentity(view),
      interface_name: binding.interface_name,
      interface_class: binding.interface_class,
      reason: "All annotated method hooks failed"
    });
  }
}
function observeBridge(view, object, interfaceName, discoverySource) {
  var binding = bindBridge(view, object, interfaceName);
  if (!binding.registration_observed) {
    if (binding.methods === null) {
      try {
        binding.methods = exposedMethods(object);
      } catch (error) {
        binding.methods = [];
        binding.methods_error = String(error);
      }
    }
    emit({
      type: "javascript_interface_registered",
      webview_instance_id: bridgeIdentity(view),
      interface_name: binding.interface_name,
      java_class: binding.interface_class,
      interface_class: binding.interface_class,
      exposed_methods: binding.methods,
      discovery_source: discoverySource,
      process_identity: null
    });
    binding.registration_observed = true;
  }
  hookBridgeMethods(view, object, binding.interface_name, binding.methods, binding);
}
function hookOverloads(owner, name, callback) {
  try {
    var overloads = owner[name].overloads;
    for (var index = 0; index < overloads.length; index++) {
      overloads[index].implementation = callback;
    }
  } catch (error) {
    emit({type: "hook_unavailable", method: name, error: String(error)});
  }
}
'''

    @staticmethod
    def _configuration_section() -> str:
        return r'''
function configurationOf(view) {
  var settings = view.getSettings();
  return {
    javascript_enabled: safeCall(function () { return settings.getJavaScriptEnabled(); }),
    allow_file_access: safeCall(function () { return settings.getAllowFileAccess(); }),
    allow_content_access: safeCall(function () { return settings.getAllowContentAccess(); }),
    allow_file_access_from_file_urls: safeCall(function () { return settings.getAllowFileAccessFromFileURLs(); }),
    allow_universal_access_from_file_urls: safeCall(function () { return settings.getAllowUniversalAccessFromFileURLs(); }),
    mixed_content_mode: safeCall(function () { return settings.getMixedContentMode(); }),
    safe_browsing: safeCall(function () { return settings.getSafeBrowsingEnabled(); }),
    webview_debugging: safeCall(function () { return Java.use("android.webkit.WebView").isWebViewDebuggingEnabled(); }),
    third_party_cookies: safeCall(function () {
      return Java.use("android.webkit.CookieManager").getInstance().acceptThirdPartyCookies(view);
    })
  };
}
'''

    @staticmethod
    def _bridge_section() -> str:
        return r'''
hookOverloads(Java.use("android.webkit.WebView"), "addJavascriptInterface", function (object, name) {
  var registered = this.addJavascriptInterface(object, name);
  try {
    observeBridge(this, object, String(name), "addJavascriptInterface");
  } catch (error) {
    try {
      emit({
        type: "bridge_call_tracking_unavailable",
        capability_status: "BLOCKED",
        webview_instance_id: bridgeIdentity(this),
        interface_name: String(name),
        error: String(error)
      });
    } catch (_) {}
  }
  return registered;
});
hookOverloads(Java.use("android.webkit.WebView"), "removeJavascriptInterface", function (name) {
  var removed = this.removeJavascriptInterface(name);
  try {
    unbindBridge(this, String(name));
    emit({type: "javascript_interface_removed", webview_instance_id: bridgeIdentity(this), interface_name: String(name)});
  } catch (error) {
    try {
      emit({
        type: "bridge_call_tracking_unavailable",
        capability_status: "BLOCKED",
        webview_instance_id: bridgeIdentity(this),
        interface_name: String(name),
        error: String(error)
      });
    } catch (_) {}
  }
  return removed;
});
hookOverloads(Java.use("android.webkit.WebView"), "destroy", function () {
  var destroyed = this.destroy();
  try {
    unbindWebView(this);
    emit({type: "webview_destroyed", webview_instance_id: bridgeIdentity(this)});
  } catch (error) {
    try {
      emit({
        type: "bridge_call_tracking_unavailable",
        capability_status: "BLOCKED",
        webview_instance_id: bridgeIdentity(this),
        error: String(error)
      });
    } catch (_) {}
  }
  return destroyed;
});
'''

    @staticmethod
    def _navigation_section(include_file_detection: bool) -> str:
        file_detection = '  if (url.indexOf("file://") === 0 || url.indexOf("content://") === 0) {\n    emit({type: "webview_file_url_load", webview_instance_id: bridgeIdentity(this), url: url, method: "loadUrl", navigation_id: entry.navigation_id});\n  }\n' if include_file_detection else ""
        return '\nvar navigationSequence = 0;\nvar navigationAssociations = {};\nvar navigationCurrentDecision = null;\nvar navigationCurrentView = null;\nvar navigationHarnessInput = false;\nvar navigationInputSource = null;\nvar navigationCurrentInvocation = null;\nvar navigationPreassignedInvocations = {};\nfunction navigationTimestamp() { return new Date().toISOString(); }\nfunction navigationMonotonicMs() {\n  return safeCall(function () { return Java.use("android.os.SystemClock").elapsedRealtime(); });\n}\nfunction schemeOf(url) {\n  var match = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(String(url || ""));\n  return match === null ? null : match[1].toLowerCase();\n}\nfunction navigationStackSource() {\n  return safeCall(function () {\n    var frames = Java.use("java.lang.Thread").currentThread().getStackTrace();\n    var names = [];\n    for (var index = 0; index < frames.length; index++) {\n      var value = String(frames[index]);\n      if (value.indexOf("java.lang.Thread") === 0 || value.indexOf("dalvik.system.VMStack") === 0) continue;\n      names.push(value);\n      if (names.length === 3) break;\n    }\n    return names.join(" <- ");\n  });\n}\nfunction navigationIdFor(view, url, method, source, untrustedInput) {\n  var instanceId = bridgeIdentity(view);\n  var navigationId = null;\n  if (navigationCurrentInvocation !== null && navigationPreassignedInvocations[navigationCurrentInvocation] !== undefined) {\n    var preassigned = navigationPreassignedInvocations[navigationCurrentInvocation];\n    if (String(preassigned.view) === String(view) && preassigned.method === method && String(preassigned.url) === String(url)) {\n      navigationId = navigationCurrentInvocation;\n    }\n  }\n  if (navigationId === null) {\n    navigationSequence += 1;\n    navigationId = "NAV_" + navigationSequence;\n  }\n  var key = instanceId + "\\u0000" + String(url) + "\\u0000" + navigationId;\n  navigationAssociations[key] = navigationId;\n  return {\n    navigation_id: navigationId,\n    webview_instance_id: instanceId,\n    url: String(url),\n    method: method,\n    scheme: schemeOf(url),\n    source: untrustedInput === true && navigationInputSource !== null ? navigationInputSource : source,\n    input_source: untrustedInput === true ? navigationInputSource : "APP_ORIGIN",\n    harness_input: untrustedInput === true,\n    input_source: untrustedInput === true ? navigationInputSource : "APP_ORIGIN",\n    untrusted_input: false,\n    untrusted_input_source: null,\n    untrusted_input_status: "NOT_OBSERVED",\n    timestamp: navigationTimestamp(),\n    event_monotonic_ms: navigationMonotonicMs()\n  };\n}\nfunction emitNavigationEntry(view, url, method, untrustedInput) {\n  var source = navigationStackSource();\n  var details = navigationIdFor(view, url, method, source, untrustedInput);\n  navigationCurrentInvocation = details.navigation_id;\n  return Object.assign({type: "webview_url_load"}, details);\n}\nfunction navigationArgumentUrl(value) {\n  if (value === null || value === undefined) return null;\n  try {\n    var className = String(value.getClass().getName());\n    if (className === "java.lang.String") return String(value);\n    if (className === "android.net.Uri") return String(value);\n    if (value.getUrl !== undefined) return String(value.getUrl());\n    if (value.getUrlForMainFrame !== undefined) return String(value.getUrlForMainFrame());\n  } catch (_) {}\n  return null;\n}\nfunction currentWebviewUrl(view) {\n  return safeCall(function () { return String(view.getUrl()); });\n}\nfunction requestIsMain(value) {\n  try { return value.isMainFrame(); } catch (_) { return null; }\n}\nfunction navigationClientClass(receiver) {\n  return safeCall(function () { return String(receiver.getClass().getName()); });\n}\nfunction emitNavigationCallback(name, receiver, view, url, result, mainFrame, declared) {\n  var instanceId = view === null || view === undefined ? null : bridgeIdentity(view);\n  if ((url === null || url === undefined) && navigationCurrentView !== null) {\n    var currentUrl = currentWebviewUrl(navigationCurrentView);\n    if (currentUrl.status === "CONFIRMED") url = currentUrl.value;\n  }\n  if ((url === null || url === undefined) && view !== null) {\n    var fallbackUrl = currentWebviewUrl(view);\n    if (fallbackUrl.status === "CONFIRMED") url = fallbackUrl.value;\n  }\n  var key = instanceId + "\\u0000" + String(url);\n  var navigationId = navigationAssociations[key];\n  var decision = "UNKNOWN";\n  if (name === "shouldOverrideUrlLoading" && result !== null && result !== undefined) {\n    decision = result === true ? "BLOCKED" : (result === false ? "ALLOWED" : "UNKNOWN");\n  }\n  emit({\n    type: "webview_navigation_callback",\n    callback: name,\n    webview_instance_id: instanceId,\n    java_class: navigationClientClass(receiver),\n    runtime_override: declared === true,\n    url: url === null ? null : String(url),\n    scheme: schemeOf(url),\n    navigation_id: navigationId === undefined ? null : navigationId,\n    association_status: navigationId === null || navigationId === undefined ? "AMBIGUOUS_CALLBACK" : "MATCHED_TO_ACTIVE_CALLBACK",\n    decision: decision,\n    main_frame: mainFrame,\n    load_status: name === "onPageStarted" ? "LOAD_STARTED" : (name === "onPageFinished" ? "LOADED" : null),\n    source: navigationStackSource(),\n    timestamp: navigationTimestamp(),\n    event_monotonic_ms: navigationMonotonicMs(),\n    return_value: result === undefined ? null : result\n  });\n  return navigationId === undefined ? null : navigationId;\n}\nfunction setNavigationDecisionContext(navigationId, view) {\n  navigationCurrentDecision = navigationId;\n  navigationCurrentView = view;\n}\nfunction clearNavigationDecisionContext() {\n  navigationCurrentDecision = null;\n  navigationCurrentView = null;\n}\nfunction currentPackageName() {\n  return safeCall(function () {\n    return String(Java.use("android.app.ActivityThread").currentApplication().getPackageName());\n  });\n}\nfunction intentTarget(intent) {\n  if (intent === null || intent === undefined) return {};\n  var details = safeCall(function () {\n    var component = intent.getComponent();\n    return {\n      action: String(intent.getAction()),\n      data: String(intent.getData()),\n      component: component === null ? null : String(component),\n      target_package: component === null ? null : String(component.getPackageName()),\n      intent_uri: String(intent.toUri(0))\n    };\n  });\n  return details.value || {};\n}\nfunction externalNavigationStatus(className, method, result, error) {\n  var status = "ATTEMPTED";\n  if (error !== null) status = "FAILED";\n  else if (result !== undefined && result !== null && result === 0) status = "START_REQUEST_ACCEPTED";\n  return {\n    launcher_class: className,\n    launcher_method: method,\n    status: status,\n    return_value: result === undefined ? null : result\n  };\n}\nfunction emitExternalNavigation(kind, className, methodName, result, error, intent) {\n  var target = intentTarget(intent);\n  var ownPackage = currentPackageName();\n  var ownValue = ownPackage.value === undefined ? null : ownPackage.value;\n  var targetPackage = target.target_package || null;\n  emit({\n    type: "webview_external_navigation",\n    navigation_id: navigationCurrentDecision,\n    association_status: navigationCurrentDecision === null ? "NO_ACTIVE_NAVIGATION_CALLBACK" : "MATCHED_TO_DECISION",\n    launcher_kind: kind,\n    webview_instance_id: null,\n    url: target.data || null,\n    scheme: schemeOf(target.data),\n    target_package: targetPackage,\n    own_package: ownValue,\n    target_is_external: targetPackage !== null && targetPackage !== ownValue,\n    intent: target,\n    external_navigation: externalNavigationStatus(className, methodName, result, error),\n    source: navigationStackSource(),\n    timestamp: navigationTimestamp(),\n    event_monotonic_ms: navigationMonotonicMs()\n  });\n}\nhookOverloads(Java.use("android.webkit.WebView"), "loadUrl", function () {\n  var url = String(arguments[0]);\n  var entry = emitNavigationEntry(this, url, "loadUrl", navigationHarnessInput);\n  emit(Object.assign({}, entry, {hook_phase: "HOOK_ENTRY"}));\n__FILE_DETECTION__\n  var result = this.loadUrl.apply(this, arguments);\n  entry.load_return_status = "RETURNED";\n  entry.hook_phase = "HOOK_RETURN";\n  emit(entry);\n  return result;\n});\nhookOverloads(Java.use("android.webkit.WebView"), "postUrl", function () {\n  var entry = emitNavigationEntry(this, arguments[0], "postUrl", navigationHarnessInput);\n  emit(Object.assign({}, entry, {hook_phase: "HOOK_ENTRY"}));\n  var result = this.postUrl.apply(this, arguments);\n  entry.load_return_status = "RETURNED";\n  entry.hook_phase = "HOOK_RETURN";\n  emit(entry);\n  return result;\n});\nhookOverloads(Java.use("android.webkit.WebView"), "loadDataWithBaseURL", function () {\n  var entry = emitNavigationEntry(this, arguments[0], "loadDataWithBaseURL", navigationHarnessInput);\n  entry.history_url = arguments.length > 4 ? String(arguments[4]) : null;\n  emit(Object.assign({}, entry, {hook_phase: "HOOK_ENTRY"}));\n  var result = this.loadDataWithBaseURL.apply(this, arguments);\n  entry.load_return_status = "RETURNED";\n  entry.hook_phase = "HOOK_RETURN";\n  emit(entry);\n  return result;\n});\nhookOverloads(Java.use("android.webkit.WebView"), "evaluateJavascript", function (script, callback) {\n  emit({type: "webview_javascript_evaluation", source_length: String(script).length});\n  return this.evaluateJavascript(script, callback);\n});\ntry {\n  hookOverloads(Java.use("android.content.Context"), "startActivity", function () {\n    var intent = null;\n    for (var index = 0; index < arguments.length; index++) {\n      if (arguments[index] !== null && arguments[index] !== undefined) {\n        try {\n          if (String(arguments[index].getClass().getName()) === "android.content.Intent") intent = arguments[index];\n        } catch (_) {}\n      }\n    }\n    var result;\n    try {\n      result = this.startActivity.apply(this, arguments);\n      emitExternalNavigation("APP_START_ACTIVITY", "android.content.Context", "startActivity", result, null, intent);\n    } catch (error) {\n      emitExternalNavigation("APP_START_ACTIVITY", "android.content.Context", "startActivity", undefined, String(error), intent);\n      throw error;\n    }\n    return result;\n  });\n} catch (error) {\n  emit({type: "hook_unavailable", method: "Context.startActivity", error: String(error)});\n}\n["android.app.IActivityTaskManager$Stub$Proxy", "android.app.IActivityManager$Stub$Proxy"].forEach(function (className) {\n  try {\n    var ProxyClass = Java.use(className);\n    if (ProxyClass.startActivity === undefined || ProxyClass.startActivity === null) return;\n    ProxyClass.startActivity.overloads.forEach(function (overload) {\n      var signature = bridgeOverloadSignature(overload);\n      overload.implementation = function () {\n        var intent = null;\n        for (var index = 0; index < arguments.length; index++) {\n          if (arguments[index] !== null && arguments[index] !== undefined) {\n            try {\n              if (String(arguments[index].getClass().getName()) === "android.content.Intent") intent = arguments[index];\n            } catch (_) {}\n          }\n        }\n        var result = overload.apply(this, arguments);\n        emitExternalNavigation("BINDER_START_ACTIVITY", className, "startActivity(" + signature + ")", result, null, intent);\n        return result;\n      };\n    });\n  } catch (_) {}\n});\nvar navigationBaseHooks = [];\nvar navigationSubclassHooks = [];\nvar navigationHookFailures = [];\nvar navigationDiscoveredClients = 0;\nvar navigationDiscoveredClientClasses = {};\nvar navigationEnumerationCompleted = false;\nvar navigationClientHookKeys = {};\nfunction navigationDeclaredMethods(runtimeClass) {\n  var names = {};\n  var methods = runtimeClass.getDeclaredMethods();\n  for (var index = 0; index < methods.length; index++) names[String(methods[index].getName())] = true;\n  return names;\n}\nfunction navigationClassWrapper(runtimeClass) {\n  var className = String(runtimeClass.getName());\n  var loader = runtimeClass.getClassLoader();\n  if (loader !== null && loader !== undefined && Java.ClassFactory && Java.ClassFactory.get) {\n    return Java.ClassFactory.get(loader).use(className);\n  }\n  return Java.use(className);\n}\nfunction installNavigationClientHook(wrapper, className, name, overload, kind) {\n  var signature = bridgeOverloadSignature(overload);\n  var key = className + "." + name + "(" + signature + ")";\n  if (navigationClientHookKeys[key]) return false;\n  try {\n    overload.implementation = function () {\n      var view = arguments.length > 0 ? arguments[0] : null;\n      var url = arguments.length > 1 ? navigationArgumentUrl(arguments[1]) : null;\n      var mainFrame = arguments.length > 1 ? requestIsMain(arguments[1]) : null;\n      var result;\n      var navigationId = emitNavigationCallback(name, this, view, url, undefined, mainFrame, kind === "subclass");\n      setNavigationDecisionContext(navigationId, view);\n      try {\n        result = overload.apply(this, arguments);\n      } finally {\n        clearNavigationDecisionContext();\n        emitNavigationCallback(name, this, view, url, result, mainFrame, kind === "subclass");\n      }\n      return result;\n    };\n    navigationClientHookKeys[key] = true;\n    (kind === "base" ? navigationBaseHooks : navigationSubclassHooks).push(key);\n    return true;\n  } catch (error) {\n    navigationHookFailures.push({class_name: className, method: name, signature: signature, error: String(error)});\n    return false;\n  }\n}\nfunction installNavigationBaseClass() {\n  ["shouldOverrideUrlLoading", "onPageStarted", "onPageFinished", "onReceivedError"].forEach(function (name) {\n    Java.use("android.webkit.WebViewClient")[name].overloads.forEach(function (overload) {\n      installNavigationClientHook(\n        Java.use("android.webkit.WebViewClient"), "android.webkit.WebViewClient", name, overload, "base"\n      );\n    });\n  });\n}\nfunction installNavigationClientOverride(client) {\n  navigationDiscoveredClients += 1;\n  var runtimeClass = client.getClass();\n  var className = String(runtimeClass.getName());\n  navigationDiscoveredClientClasses[className] = true;\n  if (className === "android.webkit.WebViewClient") return;\n  var declared = navigationDeclaredMethods(runtimeClass);\n  var wrapper = navigationClassWrapper(runtimeClass);\n  ["shouldOverrideUrlLoading", "onPageStarted", "onPageFinished", "onReceivedError"].forEach(function (name) {\n    if (!declared[name]) return;\n    wrapper[name].overloads.forEach(function (overload) {\n      installNavigationClientHook(wrapper, className, name, overload, "subclass");\n    });\n  });\n}\nfunction reportNavigationHooks(error) {\n  var payload = {\n    type: error === null ? "webview_navigation_hook_installation" : "webview_navigation_hook_unavailable",\n    discovered_clients: navigationDiscoveredClients,\n    discovered_client_classes: Object.keys(navigationDiscoveredClientClasses),\n    base_class_hooks_installed: navigationBaseHooks.length,\n    base_hooks: navigationBaseHooks,\n    subclass_override_hooks_installed: navigationSubclassHooks.length,\n    subclass_hooks: navigationSubclassHooks,\n    hook_failures: navigationHookFailures,\n    enumeration_completed: navigationEnumerationCompleted\n  };\n  if (error !== null) payload.hook_failures = navigationHookFailures.concat([{error: String(error)}]);\n  emit(payload);\n}\ninstallNavigationBaseClass();\ntry {\n  Java.choose("android.webkit.WebViewClient", {\n    onMatch: function (client) {\n      try { installNavigationClientOverride(client); } catch (error) {\n        navigationHookFailures.push({\n          class_name: String(client.getClass().getName()), method: "Java.choose.onMatch",\n          signature: "instance", error: String(error)\n        });\n      }\n    },\n    onComplete: function () {\n      navigationEnumerationCompleted = true;\n      reportNavigationHooks(null);\n    }\n  });\n} catch (error) {\n  reportNavigationHooks(error);\n}\n'.replace("__FILE_DETECTION__", file_detection).replace("function navigationIdFor(view, url, method, source, untrustedInput) {\n  var instanceId = bridgeIdentity(view);\n  navigationSequence += 1;\n  var navigationId = \"NAV_\" + navigationSequence;\n  var key = instanceId + \"\\u0000\" + String(url) + \"\\u0000\" + navigationId;\n  navigationAssociations[key] = navigationId;", "function navigationIdFor(view, url, method, source, untrustedInput) {\n  var instanceId = bridgeIdentity(view);\n  var navigationId = null;\n  if (navigationCurrentInvocation !== null && navigationPreassignedInvocations[navigationCurrentInvocation] !== undefined) {\n    var preassigned = navigationPreassignedInvocations[navigationCurrentInvocation];\n    if (String(preassigned.view) === String(view) && preassigned.method === method && String(preassigned.url) === String(url)) {\n      navigationId = navigationCurrentInvocation;\n    }\n  }\n  if (navigationId === null) {\n    navigationSequence += 1;\n    navigationId = \"NAV_\" + navigationSequence;\n  }\n  var key = instanceId + \"\\u0000\" + String(url) + \"\\u0000\" + navigationId;\n  navigationAssociations[key] = navigationId;").replace("var details = Object.assign(\n    {type: \"webview_url_load\"},\n    navigationIdFor(view, url, method, source, untrustedInput)\n  );", "var details = navigationIdFor(view, url, method, source, untrustedInput);\n  navigationCurrentInvocation = details.navigation_id;\n  var result = Object.assign({type: \"webview_url_load\"}, details);\n  return result;").replace("var key = instanceId + \"\\u0000\" + String(url);\n  var navigationId = navigationAssociations[key];\n  if (navigationId === undefined) {\n    navigationSequence += 1;\n    navigationId = \"NAV_\" + navigationSequence;\n    navigationAssociations[key] = navigationId;\n  }", "navigationSequence += 1;\n  var navigationId = \"NAV_\" + navigationSequence;\n  var key = instanceId + \"\\u0000\" + String(url) + \"\\u0000\" + navigationId;\n  navigationAssociations[key] = navigationId;").replace("var key = instanceId + \"\\u0000\" + String(url);\n  var navigationId = navigationAssociations[key];\n", "var navigationId = navigationCurrentDecision;\n")


    @staticmethod
    def _mixed_content_section() -> str:
        return r"""
var mixedContentCurrentPages = {};
var mixedContentLastRequests = {};
function mixedContentResourceType(url, isMainFrame) {
  var path = String(url).toLowerCase();
  if (path.indexOf(".js") !== -1 || path.indexOf("javascript") !== -1) return "SCRIPT";
  if (path.indexOf(".css") !== -1) return "CSS";
  if (path.indexOf(".htm") !== -1 || path.indexOf("iframe") !== -1 || isMainFrame) return "IFRAME";
  if (path.indexOf(".png") !== -1 || path.indexOf(".jpg") !== -1 || path.indexOf(".jpeg") !== -1 || path.indexOf(".gif") !== -1 || path.indexOf(".webp") !== -1) return "IMAGE";
  return "UNKNOWN";
}
function mixedContentRequestDetails(view, request) {
  var url = String(request.getUrl());
  var isMainFrame = false;
  try { isMainFrame = Boolean(request.isForMainFrame()); } catch (_) {}
  var headers = {};
  try {
    var requestHeaders = request.getRequestHeaders();
    if (requestHeaders !== null) {
      var keySet = requestHeaders.keySet();
      var iterator = keySet.iterator();
      while (iterator.hasNext()) {
        var key = String(iterator.next());
        headers[key] = String(requestHeaders.get(key));
      }
    }
  } catch (_) {}
  var pageUrl = null;
  if (isMainFrame) {
    pageUrl = url;
    mixedContentCurrentPages[bridgeIdentity(view)] = url;
  } else {
    try { pageUrl = String(view.getUrl()); } catch (_) {}
    if (pageUrl === "null" || pageUrl === null || pageUrl === undefined) {
      pageUrl = mixedContentCurrentPages[bridgeIdentity(view)] || null;
    }
  }
  return {
    url: url,
    is_main_frame: isMainFrame,
    headers: headers,
    page_url: pageUrl
  };
}
function isMixedContentRequest(pageUrl, resourceUrl) {
  return String(pageUrl).toLowerCase().indexOf("https://") === 0 &&
         String(resourceUrl).toLowerCase().indexOf("http://") === 0;
}
function emitMixedContentRequest(view, request) {
  var details = mixedContentRequestDetails(view, request);
  if (isMixedContentRequest(details.page_url, details.url)) {
    var payload = {
      type: "mixed_content_request",
      webview_instance_id: bridgeIdentity(view),
      page_url: details.page_url,
      resource_url: details.url,
      resource_type: mixedContentResourceType(details.url, details.is_main_frame),
      is_main_frame: details.is_main_frame,
      request_headers: details.headers,
      status: "ATTEMPTED",
      renderer_pid: null
    };
    mixedContentLastRequests[details.url] = payload;
    emit(payload);
  }
}
function emitMixedContentResult(view, request, error, status) {
  var details = mixedContentRequestDetails(view, request);
  if (isMixedContentRequest(details.page_url, details.url)) {
    emit({
      type: "mixed_content_request_result",
      webview_instance_id: bridgeIdentity(view),
      page_url: details.page_url,
      resource_url: details.url,
      resource_type: mixedContentResourceType(details.url, details.is_main_frame),
      status: status,
      error: error,
      renderer_pid: null
    });
  }
}
hookOverloads(Java.use("android.webkit.WebSettings"), "setMixedContentMode", function (mode) {
  var result = this.setMixedContentMode(mode);
  emit({type: "mixed_content_mode_set", mode: mode, webview_instance_id: null, renderer_pid: null});
  return result;
});
var WebViewClientClass = Java.use("android.webkit.WebViewClient");
var mixedContentClientHookKeys = {};
var mixedContentBaseHooks = [];
var mixedContentSubclassHooks = [];
var mixedContentHookFailures = [];
var mixedContentDiscoveredClients = 0;
var mixedContentDiscoveredClientClasses = {};
var mixedContentEnumerationCompleted = false;
function declaredMethodNames(runtimeClass) {
  var names = {};
  var methods = runtimeClass.getDeclaredMethods();
  for (var index = 0; index < methods.length; index++) {
    names[String(methods[index].getName())] = true;
  }
  return names;
}
function classWrapperFor(runtimeClass) {
  var className = String(runtimeClass.getName());
  var loader = runtimeClass.getClassLoader();
  if (loader !== null && loader !== undefined && Java.ClassFactory && Java.ClassFactory.get) {
    return Java.ClassFactory.get(loader).use(className);
  }
  return Java.use(className);
}
function installMixedContentHook(wrapper, className, name, overload, kind) {
  var signature = bridgeOverloadSignature(overload);
  var key = className + "." + name + "(" + signature + ")";
  if (mixedContentClientHookKeys[key]) return false;
  try {
    overload.implementation = function () {
      var args = arguments;
      var view = args.length > 0 ? args[0] : null;
      var request = args.length > 1 ? args[1] : null;
      if (name === "shouldInterceptRequest" && view !== null && request !== null) {
        emitMixedContentRequest(view, request);
      }
      var result = overload.apply(this, args);
      if (name === "shouldInterceptRequest" && view !== null && request !== null && result !== null && result !== undefined) {
        // A non-null response proves app interception, not successful rendering.
        emitMixedContentResult(view, request, "APP_INTERCEPTED", "ATTEMPTED");
      }
      if (name === "onReceivedError" && view !== null && request !== null) {
        var detail = null;
        try { detail = String(args[2].getDescription()); } catch (_) {}
        // Generic network/DNS failures are not Mixed Content policy BLOCK proof.
        emitMixedContentResult(view, request, detail, "UNKNOWN");
      }
      if (name === "onReceivedHttpError" && view !== null && request !== null) {
        var reason = null;
        try { reason = String(args[2].getReasonPhrase()); } catch (_) {}
        emitMixedContentResult(view, request, reason, "UNKNOWN");
      }
      return result;
    };
    mixedContentClientHookKeys[key] = true;
    (kind === "base" ? mixedContentBaseHooks : mixedContentSubclassHooks).push(key);
    return true;
  } catch (error) {
    mixedContentHookFailures.push({
      class_name: className, method: name, signature: signature, error: String(error)
    });
    return false;
  }
}
function hookMixedContentBaseClass() {
  ["shouldInterceptRequest", "onReceivedError", "onReceivedHttpError"].forEach(function (name) {
    WebViewClientClass[name].overloads.forEach(function (overload) {
      installMixedContentHook(
        WebViewClientClass, "android.webkit.WebViewClient", name, overload, "base"
      );
    });
  });
}
function hookMixedContentClientOverride(client) {
  mixedContentDiscoveredClients += 1;
  var runtimeClass = client.getClass();
  var className = String(runtimeClass.getName());
  mixedContentDiscoveredClientClasses[className] = true;
  if (className === "android.webkit.WebViewClient") return;
  // Only methods actually declared by this runtime class are subclass overrides.
  // Inherited framework methods remain covered by the base-class hooks below.
  var declared = declaredMethodNames(runtimeClass);
  var wrapper = classWrapperFor(runtimeClass);
  ["shouldInterceptRequest", "onReceivedError", "onReceivedHttpError"].forEach(function (name) {
    if (!declared[name]) return;
    wrapper[name].overloads.forEach(function (overload) {
      installMixedContentHook(wrapper, className, name, overload, "subclass");
    });
  });
}
// Base-class hooks are installed immediately and cover inherited callbacks,
// including custom clients that do not override the three Mixed Content methods.
hookMixedContentBaseClass();
function reportMixedContentHooks(error) {
  var payload = {
    type: error === null ? "mixed_content_client_hooks_installed" : "mixed_content_client_hooks_unavailable",
    discovered_clients: mixedContentDiscoveredClients,
    discovered_client_classes: Object.keys(mixedContentDiscoveredClientClasses),
    base_class_hooks_installed: mixedContentBaseHooks.length,
    base_hooks: mixedContentBaseHooks,
    subclass_override_hooks_installed: mixedContentSubclassHooks.length,
    subclass_hooks: mixedContentSubclassHooks,
    hook_failures: mixedContentHookFailures,
    enumeration_completed: mixedContentEnumerationCompleted
  };
  if (error !== null) {
    payload.hook_failures = mixedContentHookFailures.concat([{error: String(error)}]);
  }
  emit(payload);
}
try {
  // Java.choose enumeration is asynchronous in current Frida implementations:
  // it may return before all onMatch callbacks and onComplete have executed.
  // The final report is therefore generated only from onComplete, after every
  // discovered instance and subclass override has been processed.
  Java.choose("android.webkit.WebViewClient", {
    onMatch: function (client) {
      try {
        hookMixedContentClientOverride(client);
      } catch (matchError) {
        mixedContentHookFailures.push({
          class_name: String(client.getClass().getName()),
          method: "Java.choose.onMatch",
          signature: "instance",
          error: String(matchError)
        });
      }
    },
    onComplete: function () {
      mixedContentEnumerationCompleted = true;
      reportMixedContentHooks(null);
    }
  });
} catch (error) {
  // A synchronous Java.choose API failure is a real enumeration error. Normal
  // asynchronous waiting is never treated as failure here.
  reportMixedContentHooks(error);
}
"""

    @staticmethod
    def _ssl_section() -> str:
        return r'''
Java.choose("android.webkit.WebViewClient", {
  onMatch: function (client) {
    hookOverloads(client, "onReceivedSslError", function (view, handler, error) {
      var details = {type: "ssl_error_callback", callback: "onReceivedSslError"};
      details.url = safeCall(function () { return error.getUrl(); });
      details.primary_error = safeCall(function () { return error.getPrimaryError(); });
      emit(details);
      return this.onReceivedSslError(view, handler, error);
    });
  },
  onComplete: function () {}
});
try {
  var SslErrorHandler = Java.use("android.net.http.SslErrorHandler");
  SslErrorHandler.proceed.implementation = function () {
    emit({type: "ssl_handler_proceed", decision: "proceed"});
    return this.proceed();
  };
  SslErrorHandler.cancel.implementation = function () {
    emit({type: "ssl_handler_cancel", decision: "cancel"});
    return this.cancel();
  };
} catch (error) {
  emit({type: "hook_unavailable", method: "SslErrorHandler", error: String(error)});
}
'''

    @staticmethod
    def _file_access_section(include_load_url: bool) -> str:
        load_url_hook = r'''
hookOverloads(Java.use("android.webkit.WebView"), "loadUrl", function () {
  var url = String(arguments[0]);
  if (url.indexOf("file://") === 0 || url.indexOf("content://") === 0) {
    emit({type: "webview_file_url_load", webview_instance_id: Java.use("java.lang.System").identityHashCode(this), url: url, method: "loadUrl"});
  }
  return this.loadUrl.apply(this, arguments);
});
''' if include_load_url else ""
        return load_url_hook + r'''
hookOverloads(Java.use("android.webkit.WebView"), "loadDataWithBaseURL", function (baseUrl, data, mimeType, encoding, historyUrl) {
  var base = String(baseUrl);
  if (base.indexOf("file://") === 0 || base.indexOf("content://") === 0) {
    emit({type: "webview_file_url_load", webview_instance_id: Java.use("java.lang.System").identityHashCode(this), url: base, method: "loadDataWithBaseURL"});
  }
  return this.loadDataWithBaseURL(baseUrl, data, mimeType, encoding, historyUrl);
});
'''

    @staticmethod
    def _discovery_section(include_bridge: bool, controlled_fixture: bool = False) -> str:
        # Controlled fixtures are registered before this Script starts, just like
        # pre-existing App interfaces. Never re-register the fixture here.
        bridge_discovery = "discoverExistingInterfaces(view);" if include_bridge else ""
        if controlled_fixture and include_bridge:
            bridge_discovery += r'''
      if (String(view.getTag()) === "phase3aFixture") {
        try {
          var fixtureBridge = view.getJavascriptInterfaces().get("phase3aBridge");
          if (fixtureBridge === null || fixtureBridge === undefined) {
            throw new Error("The pre-registered controlled Bridge is missing");
          }
          // This is an explicit harmless JavaScript call to the tagged test
          // fixture, not an invocation of a host App Bridge or a trust claim.
          var expression = "(function(){return phase3aBridge.phase3aPing('controlled-" + String(bridgeIdentity(view)) + "');})()";
          view.evaluateJavascript(expression, null);
        } catch (error) {
          emit({
            type: "controlled_fixture_invocation_unavailable",
            capability_status: "BLOCKED",
            webview_instance_id: bridgeIdentity(view),
            error: String(error)
          });
        }
      }
'''
        return r'''
Java.scheduleOnMainThread(function () {
  Java.choose("android.webkit.WebView", {
    onMatch: function (view) {
      var details = {
        type: "webview_instance",
        instance_id: Java.use("java.lang.System").identityHashCode(view),
        webview_instance_id: Java.use("java.lang.System").identityHashCode(view),
        java_class: view.getClass().getName(),
        activity_context_class: contextOf(view),
        current_url: safeCall(function () { return view.getUrl(); }),
        original_url: safeCall(function () { return view.getOriginalUrl(); }),
        progress: safeCall(function () { return view.getProgress(); })
      };
      if (typeof configurationOf === "function") {
        details.configuration = configurationOf(view);
      }
      emit(details);
      ''' + bridge_discovery + r'''
    },
    onComplete: function () {}
  });
});
'''

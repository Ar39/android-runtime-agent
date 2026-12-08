"""Composable WebView runtime observation Script generation (not an executor)."""

from __future__ import annotations

from dataclasses import dataclass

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
            expected.extend(["javascript_interface_registered", "javascript_interface_removed"])
            capabilities.append(ScriptCapability.ARGUMENT_INSPECTION)
        if WebViewTestScope.NAVIGATION in selected:
            sections.append(self._navigation_section(WebViewTestScope.FILE_ACCESS in selected))
            expected.extend(["webview_url_load", "webview_navigation_callback", "webview_javascript_evaluation"])
            capabilities.extend([ScriptCapability.ARGUMENT_INSPECTION, ScriptCapability.RETURN_VALUE_INSPECTION])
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
function discoverExistingInterfaces(view) {
  try {
    var interfaces = view.getJavascriptInterfaces();
    var names = interfaces.keySet().toArray();
    for (var index = 0; index < names.length; index++) {
      var name = String(names[index]);
      var object = interfaces.get(name);
      emit({
        type: "javascript_interface_registered",
        interface_name: name,
        java_class: object.getClass().getName(),
        exposed_methods: exposedMethods(object),
        discovery_source: "existing_instance"
      });
    }
  } catch (error) {
    emit({type: "javascript_interfaces_unavailable", error: String(error)});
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
function hookBridgeMethods(view, object, interfaceName) {
  var methods = exposedMethods(object);
  if (methods.length === 0) {
    emit({
      type: "bridge_call_tracking_unavailable",
      capability_status: "NOT_APPLICABLE",
      interface_name: interfaceName,
      reason: "No annotated methods are available for invocation tracking"
    });
    return;
  }
  var hooked = 0;
  methods.forEach(function (method) {
    try {
      var overloads = object[method.name].overloads;
      for (var index = 0; index < overloads.length; index++) {
        overloads[index].implementation = function () {
          var page = safeCall(function () { return view.getUrl(); });
          emit({
            type: "javascript_bridge_call",
            webview_instance_id: Java.use("java.lang.System").identityHashCode(view),
            interface_name: interfaceName,
            interface_class: object.getClass().getName(),
            method_name: method.name,
            invocation_time: new Date().toISOString(),
            current_page_url: page,
            url: page.status === "CONFIRMED" ? page.value : null,
            origin_source: "webview_current_url",
            origin_verified: false,
            origin_trusted: null,
            call_observed: true,
            evidence_source: "annotated_method_hook"
          });
          return this[method.name].apply(this, arguments);
        };
      }
      if (overloads.length > 0) {
        hooked++;
      }
    } catch (error) {
      emit({
        type: "bridge_method_hook_unavailable",
        capability_status: "BLOCKED",
        interface_name: interfaceName,
        method_name: method.name,
        error: String(error)
      });
    }
  });
  if (hooked === 0) {
    emit({
      type: "bridge_call_tracking_unavailable",
      capability_status: "BLOCKED",
      interface_name: interfaceName,
      reason: "All annotated method hooks failed"
    });
  } else {
    emit({
      type: "bridge_call_tracking_ready",
      interface_name: interfaceName,
      hooked_method_count: hooked,
      origin_verified: false
    });
  }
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
  hookBridgeMethods(this, object, String(name));
  emit({
    type: "javascript_interface_registered",
    webview_instance_id: Java.use("java.lang.System").identityHashCode(this),
    interface_name: String(name),
    java_class: object.getClass().getName(),
    exposed_methods: exposedMethods(object),
    process_identity: null
  });
  return registered;
});
hookOverloads(Java.use("android.webkit.WebView"), "removeJavascriptInterface", function (name) {
  emit({type: "javascript_interface_removed", webview_instance_id: Java.use("java.lang.System").identityHashCode(this), interface_name: String(name)});
  return this.removeJavascriptInterface(name);
});
'''

    @staticmethod
    def _navigation_section(include_file_detection: bool) -> str:
        file_detection = r'''
  if (url.indexOf("file://") === 0 || url.indexOf("content://") === 0) {
    emit({type: "webview_file_url_load", webview_instance_id: Java.use("java.lang.System").identityHashCode(this), url: url, method: "loadUrl"});
  }
''' if include_file_detection else ""
        return r'''
hookOverloads(Java.use("android.webkit.WebView"), "loadUrl", function () {
  var url = String(arguments[0]);
  emit({type: "webview_url_load", webview_instance_id: Java.use("java.lang.System").identityHashCode(this), url: url, method: "loadUrl"});
''' + file_detection + r'''
  return this.loadUrl.apply(this, arguments);
});
hookOverloads(Java.use("android.webkit.WebView"), "evaluateJavascript", function (script, callback) {
  emit({type: "webview_javascript_evaluation", source_length: String(script).length});
  return this.evaluateJavascript(script, callback);
});
Java.choose("android.webkit.WebViewClient", {
  onMatch: function (client) {
    ["shouldOverrideUrlLoading", "shouldInterceptRequest", "onPageStarted", "onPageFinished"].forEach(function (name) {
      hookOverloads(client, name, function () {
        var details = {type: "webview_navigation_callback", callback: name};
        if (arguments.length > 0 && arguments[0] !== null) {
          details.webview_instance_id = Java.use("java.lang.System").identityHashCode(arguments[0]);
        }
        if (arguments.length > 1 && arguments[1] !== null) {
          details.url = String(arguments[1]);
        }
        if (name === "onPageFinished") {
          details.loading = false;
        } else if (name === "onPageStarted") {
          details.loading = true;
        }
        emit(details);
        return this[name].apply(this, arguments);
      });
    });
  },
  onComplete: function () {}
});
'''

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
        if controlled_fixture and include_bridge:
            bridge_discovery = r'''
      if (String(view.getTag()) === "phase3aFixture") {
        view.addJavascriptInterface(view, "phase3aBridge");
      } else {
        discoverExistingInterfaces(view);
      }
'''
        else:
            bridge_discovery = "discoverExistingInterfaces(view);" if include_bridge else ""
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

"""Passive, governed Frida JavaScript generation for runtime Intent observation."""

from __future__ import annotations

import json
from dataclasses import dataclass

from ..scripts.models import ScriptCapability
from .models import IntentObservationTaskParameters


@dataclass(frozen=True)
class GeneratedIntentScript:
    source: str
    purpose: str
    capabilities: list[ScriptCapability]
    expected_observations: list[str]


class IntentScriptGenerator:
    """Generate observation-only code; no Intent dispatch is generated here."""

    def build(self, parameters: IntentObservationTaskParameters, *, task_id: str, session_id: str, package_name: str) -> GeneratedIntentScript:
        values = {
            "TARGET_PACKAGE": package_name,
            "TASK_ID": task_id,
            "SESSION_ID": session_id,
            "CAPTURE_VALUES": parameters.capture_values,
            "MAX_EXTRAS": parameters.max_extras,
            "MAX_VALUE_CHARS": parameters.max_value_chars,
            "MAX_DEPTH": parameters.max_nesting_depth,
            "INCLUDE_CURRENT": parameters.include_current_state,
            "INCLUDE_ACTIVITY": parameters.include_activity,
            "INCLUDE_SERVICE": parameters.include_service,
            "INCLUDE_BROADCAST": parameters.include_broadcast,
            "INCLUDE_CREATION": parameters.include_creation,
            "INCLUDE_ACCESS": parameters.include_intent_access,
            "WINDOW_MS": round(parameters.observation_window_seconds * 1000),
        }
        constants = "\n".join(f"var {key} = {json.dumps(value)};" for key, value in values.items())
        source = r'''
function emit(value) { send(value); }
function safeCall(fn) {
  try { return {status: "CONFIRMED", value: fn()}; }
  catch (error) { return {status: "UNAVAILABLE", error: String(error)}; }
}
function identity(object) { return Java.use("java.lang.System").identityHashCode(object); }
function className(object) {
  var result = safeCall(function () { return object.getClass().getName(); });
  return result.status === "CONFIRMED" ? String(result.value) : null;
}
function boundedText(value) {
  if (value === null || value === undefined) return {value: null, truncated: false, reason: null};
  var text = String(value);
  if (text.length > MAX_VALUE_CHARS) {
    return {value: text.substring(0, MAX_VALUE_CHARS), truncated: true, reason: "value_length_limit"};
  }
  return {value: text, truncated: false, reason: null};
}
function componentSnapshot(intent) {
  var component = safeCall(function () { return intent.getComponent(); });
  if (component.status !== "CONFIRMED" || component.value === null) {
    return {name: null, package_name: null, external: false, reason: component.error || "component_unavailable"};
  }
  var packageName = safeCall(function () { return component.value.getPackageName(); });
  if (packageName.status === "CONFIRMED" && packageName.value !== null && packageName.value !== TARGET_PACKAGE) {
    return {name: null, package_name: null, external: true, reason: "external_component_not_observed"};
  }
  var name = safeCall(function () { return component.value.getClassName(); });
  return {
    name: name.status === "CONFIRMED" ? String(name.value) : null,
    package_name: packageName.status === "CONFIRMED" ? packageName.value : null,
    external: false,
    reason: name.error || null
  };
}
function uriSnapshot(intent) {
  var raw = safeCall(function () { return intent.getDataString(); });
  if (raw.status !== "CONFIRMED") return {uri: null, scheme: null, host: null, path: null, redacted: false, truncated: false, reason: raw.error};
  if (raw.value === null) return {uri: null, scheme: null, host: null, path: null, redacted: false, truncated: false, reason: "no_data_uri"};
  var uri = safeCall(function () { return Java.use("android.net.Uri").parse(String(raw.value)); });
  if (uri.status !== "CONFIRMED") return {uri: null, scheme: null, host: null, path: null, redacted: true, truncated: false, reason: uri.error};
  var scheme = safeCall(function () { return uri.value.getScheme(); });
  var host = safeCall(function () { return uri.value.getHost(); });
  var path = safeCall(function () { return uri.value.getPath(); });
  var schemeValue = scheme.status === "CONFIRMED" ? scheme.value : null;
  var hostValue = host.status === "CONFIRMED" ? host.value : null;
  var pathValue = path.status === "CONFIRMED" ? path.value : null;
  var port = safeCall(function () { return uri.value.getPort(); });
  var portValue = port.status === "CONFIRMED" && port.value >= 0 ? port.value : null;
  if (CAPTURE_VALUES) {
    var bounded = boundedText(raw.value);
    return {uri: bounded.value, scheme: schemeValue, host: hostValue, port: portValue, path: pathValue, redacted: false, truncated: bounded.truncated, reason: bounded.reason};
  }
  return {
    uri: schemeValue !== null ? schemeValue + "://" + (hostValue || "") + (pathValue || "") : null,
    scheme: schemeValue,
    host: hostValue,
    port: portValue,
    path: pathValue,
    redacted: true,
    truncated: false,
    reason: "query, fragment and userinfo omitted"
  };
}
function isPrimitiveValue(value) {
  if (value === null || value === undefined) return true;
  var valueType = typeof value;
  if (valueType === "string" || valueType === "number" || valueType === "boolean") return true;
  var names = ["java.lang.String", "java.lang.Boolean", "java.lang.Character", "java.lang.Byte", "java.lang.Short", "java.lang.Integer", "java.lang.Long", "java.lang.Float", "java.lang.Double"];
  for (var index = 0; index < names.length; index++) {
    if (Java.use(names[index]).class.isInstance(value)) return true;
  }
  return false;
}
function primitiveValue(value, name) {
  var bounded = boundedText(value);
  return {
    name: name,
    value_type: className(value) || typeof value,
    value: bounded.value,
    value_available: true,
    filtered: false,
    truncated: bounded.truncated,
    reason: bounded.reason
  };
}
function valueSnapshot(value, name, depth) {
  if (value === null || value === undefined) {
    return {name: name, value_type: "NULL", value: null, value_available: true, filtered: false, truncated: false, reason: null};
  }
  var type = className(value) || typeof value;
  if (depth > MAX_DEPTH) {
    return {name: name, value_type: type, value: null, value_available: false, filtered: true, truncated: true, reason: "nesting_depth_limit"};
  }
  if (!CAPTURE_VALUES) {
    return {name: name, value_type: type, value: null, value_available: false, filtered: true, truncated: false, reason: "capture_values_disabled"};
  }
  var valueType = typeof value;
  if (valueType === "string" || valueType === "number" || valueType === "boolean") {
    return primitiveValue(value, name);
  }
  if (isPrimitiveValue(value)) {
    return primitiveValue(value, name);
  }
  var bundleClass = Java.use("android.os.Bundle").class;
  if (bundleClass.isInstance(value)) {
    var nested = extrasFromBundle(value, depth + 1);
    return {name: name, value_type: type, value: nested, value_available: true, filtered: nested.filtered, truncated: nested.truncated, reason: nested.reason};
  }
  var intentClass = Java.use("android.content.Intent").class;
  if (intentClass.isInstance(value)) {
    var nestedIntent = intentSnapshot(value, depth + 1);
    return {name: name, value_type: type, value: nestedIntent, value_available: true, filtered: false, truncated: depth + 1 >= MAX_DEPTH, reason: depth + 1 >= MAX_DEPTH ? "nested_intent_depth_limit" : null};
  }
  var arrayClass = Java.use("java.lang.reflect.Array");
  var isArray = safeCall(function () { return value.getClass().isArray(); });
  if (isArray.status === "CONFIRMED" && isArray.value === true) {
    var length = safeCall(function () { return arrayClass.getLength(value); });
    var items = [];
    var truncated = false;
    if (length.status === "CONFIRMED") {
      for (var index = 0; index < length.value; index++) {
        if (index >= MAX_EXTRAS) { truncated = true; break; }
        var item = safeCall(function () { return arrayClass.get(value, index); });
        if (item.status === "CONFIRMED") {
          var itemType = className(item.value) || "NULL";
          if (item.value === null || isPrimitiveValue(item.value)) {
            items.push(primitiveValue(item.value, String(index)));
          } else {
            truncated = true;
            items.push({name: String(index), value_type: itemType, value: null, value_available: false, filtered: true, truncated: true, reason: "array_object_not_expanded"});
          }
        } else {
          truncated = true;
          items.push({name: String(index), value_type: "UNAVAILABLE", value: null, value_available: false, filtered: true, truncated: true, reason: item.error});
        }
      }
    }
    return {name: name, value_type: type, value: {length: length.status === "CONFIRMED" ? length.value : null, items: items}, value_available: true, filtered: false, truncated: truncated || (length.status === "CONFIRMED" && length.value > MAX_EXTRAS), reason: length.error || null};
  }
  return {name: name, value_type: type, value: null, value_available: false, filtered: true, truncated: false, reason: "unsupported_object_not_expanded"};
}
function extrasFromBundle(bundle, depth) {
  var keysResult = safeCall(function () { return bundle.keySet().toArray(); });
  if (keysResult.status !== "CONFIRMED") {
    return {status: "UNAVAILABLE", total_count: null, items: [], truncated: false, filtered: true, reason: keysResult.error};
  }
  var keys = keysResult.value.slice().sort();
  var items = [];
  var truncated = keys.length > MAX_EXTRAS;
  var filtered = false;
  for (var index = 0; index < keys.length && index < MAX_EXTRAS; index++) {
    var key = String(keys[index]);
    var value = safeCall(function () { return bundle.get(key); });
    if (value.status !== "CONFIRMED") {
      filtered = true;
      items.push({name: key, value_type: "UNAVAILABLE", value: null, value_available: false, filtered: true, truncated: false, reason: value.error});
    } else {
      var item = valueSnapshot(value.value, key, depth);
      items.push(item);
      filtered = filtered || item.filtered;
      truncated = truncated || item.truncated;
    }
  }
  return {status: truncated || filtered ? "PARTIAL" : "COMPLETE", total_count: keys.length, items: items, truncated: truncated, filtered: filtered, reason: truncated || filtered ? "extras_limits_or_filters_applied" : null};
}
function extrasSnapshot(intent, depth) {
  var extras = safeCall(function () { return intent.getExtras(); });
  if (extras.status !== "CONFIRMED") return {status: "UNAVAILABLE", total_count: null, items: [], truncated: false, filtered: true, reason: extras.error};
  if (extras.value === null) return {status: "COMPLETE", total_count: 0, items: [], truncated: false, filtered: false, reason: null};
  return extrasFromBundle(extras.value, depth);
}
function intentSnapshot(intent, depth) {
  var action = safeCall(function () { return intent.getAction(); });
  var categories = safeCall(function () {
    var values = intent.getCategories();
    if (values === null) return null;
    var result = [];
    var iterator = values.iterator();
    while (iterator.hasNext()) result.push(String(iterator.next()));
    return result;
  });
  var flags = safeCall(function () { return intent.getFlags(); });
  var mimeType = safeCall(function () { return intent.getType(); });
  var component = componentSnapshot(intent);
  var extras = extrasSnapshot(intent, depth);
  return {
    action: action.status === "CONFIRMED" ? action.value : null,
    categories: categories.status === "CONFIRMED" ? categories.value : null,
    flags: flags.status === "CONFIRMED" ? flags.value : null,
    data_uri: uriSnapshot(intent),
    mime_type: mimeType.status === "CONFIRMED" ? mimeType.value : null,
    extras: extras,
    target_component: component.name,
    intent_target_package: component.package_name,
    limitations: [
      component.reason, extras.reason,
      action.error ? "getAction: " + action.error : null,
      categories.error ? "getCategories: " + categories.error : null,
      flags.error ? "getFlags: " + flags.error : null,
      mimeType.error ? "getType: " + mimeType.error : null
    ].filter(function (item) { return item !== null && item !== undefined; })
  };
}
function callerSnapshot(receiver) {
  var caller = safeCall(function () { return receiver.getCallingPackage(); });
  if (caller.status === "CONFIRMED" && caller.value !== null) {
    return {package_name: String(caller.value), component_name: null, status: "REPORTED", verified: false, source: "activity_getCallingPackage"};
  }
  return {package_name: null, component_name: null, status: "UNAVAILABLE", verified: false, source: "activity_getCallingPackage"};
}
function activityIntentField(activity) {
  return safeCall(function () {
    var field = Java.use("android.app.Activity").class.getDeclaredField("mIntent");
    field.setAccessible(true);
    var value = field.get(activity);
    return value === null ? null : Java.cast(value, Java.use("android.content.Intent"));
  });
}
var internalDepth = 0;
function currentIntent(activity) {
  internalDepth++;
  try {
    var field = activityIntentField(activity);
    if (field.status === "CONFIRMED" && field.value !== null) {
      var probe = safeCall(function () { return field.value.getAction(); });
      if (probe.status === "CONFIRMED") return field.value;
    }
    var current = safeCall(function () { return activity.getIntent(); });
    return current.status === "CONFIRMED" ? current.value : null;
  } finally { internalDepth--; }
}
function emitIntent(eventType, stage, receiver, intent, hookName, behavior, completed, exception, source) {
  if (intent === null || intent === undefined) return;
  var snapshot = intentSnapshot(intent, 0);
  var sent = stage === "SENT" || stage === "CREATED";
  var confidence = stage === "RECEIVED" || stage === "PROCESSING" ? "MEDIUM" : "LOW";
  if (snapshot.extras.status === "UNAVAILABLE") confidence = "LOW";
  var limitations = snapshot.limitations.slice();
  limitations.push("Intent observation is not a vulnerability verdict");
  if (stage !== "CURRENT_STATE") limitations.push("Caller identity is not independently verified");
  emit({
    type: "intent_observation",
    event_type: eventType,
    delivery_stage: stage,
    task_id: TASK_ID,
    session_id: SESSION_ID,
    package_name: TARGET_PACKAGE,
    source_component: stage === "SENT" ? className(receiver) : null,
    target_component: sent ? snapshot.target_component : className(receiver),
    intent_target_package: snapshot.intent_target_package,
    action: snapshot.action,
    data_uri: snapshot.data_uri,
    mime_type: snapshot.mime_type,
    categories: snapshot.categories,
    extras: snapshot.extras,
    flags: snapshot.flags,
    observation_source: source || "frida_java_hook",
    hook_name: hookName,
    caller_identity: stage === "SENT" || stage === "CREATED" ? null : callerSnapshot(receiver),
    runtime_behavior: behavior,
    callback_completed: completed,
    exception: exception,
    timestamp: new Date().toISOString(),
    confidence: confidence,
    limitations: limitations,
    evidence_refs: []
  });
}
var hookRecords = {};
var hookNames = [];
var hookErrors = [];
function hookMethod(owner, methodName, eventType, stage, behavior) {
  try {
    var overloads = owner[methodName].overloads;
    if (overloads.length === 0) throw new Error("no overloads available");
    for (var index = 0; index < overloads.length; index++) {
      (function (overload) {
        var key = String(overload.handle);
        if (hookRecords[key]) return;
        overload.implementation = function () {
          var receiver = this;
          var args = arguments;
          var result;
          var thrown = null;
          try { result = overload.apply(receiver, args); }
          catch (error) { thrown = error; }
          var intent = methodName === "$init" ? this : (methodName === "onReceive" ? args[1] : args[0]);
          if (methodName === "onCreate") {
            var current = safeCall(function () { return currentIntent(receiver); });
            intent = current.status === "CONFIRMED" ? current.value : null;
          }
          if (methodName === "getIntent") {
            intent = result;
            if (internalDepth === 0 && INCLUDE_ACCESS && thrown === null) {
              emitIntent(eventType, stage, receiver, intent, owner.$className + "." + methodName, "GETTER_RETURNED", true, null, "frida_java_hook");
            }
          } else {
            emitIntent(eventType, stage, receiver, intent, owner.$className + "." + methodName, thrown === null ? behavior : behavior + "_THREW", thrown === null ? true : false, thrown === null ? null : String(thrown), "frida_java_hook");
          }
          if (thrown !== null) throw thrown;
          return result;
        };
        hookRecords[key] = true;
        hookNames.push(owner.$className + "." + methodName + "/" + overload.argumentTypes.length);
      })(overloads[index]);
    }
  } catch (error) {
    hookErrors.push({hook: owner.$className + "." + methodName, capability_status: "BLOCKED", error: String(error)});
  }
}
function hookNamed(owner, methodName, eventType, stage, behavior) {
  hookMethod(owner, methodName, eventType, stage, behavior);
}
function chooseSafely(className, options) {
  try {
    Java.choose(className, options);
  } catch (error) {
    hookErrors.push({hook: className, capability_status: "BLOCKED", error: String(error)});
  }
}
var ContextWrapper = null;
if (INCLUDE_ACTIVITY || INCLUDE_SERVICE || INCLUDE_BROADCAST) {
  ContextWrapper = Java.use("android.content.ContextWrapper");
}
if (INCLUDE_ACTIVITY) {
  var Activity = Java.use("android.app.Activity");
  hookNamed(Activity, "onCreate", "ACTIVITY_INTENT_RECEIVED", "PROCESSING", "CALLBACK_RETURNED");
  hookNamed(Activity, "onNewIntent", "ACTIVITY_NEW_INTENT_RECEIVED", "RECEIVED", "CALLBACK_RETURNED");
  hookNamed(Activity, "startActivity", "ACTIVITY_INTENT_SENT", "SENT", "INVOCATION_RETURNED");
  hookNamed(Activity, "startActivityForResult", "ACTIVITY_INTENT_SENT", "SENT", "INVOCATION_RETURNED");
  hookNamed(Activity, "getIntent", "ACTIVITY_INTENT_ACCESSED", "ACCESSED", "GETTER_RETURNED");
  hookNamed(ContextWrapper, "startActivity", "CONTEXT_INTENT_SENT", "SENT", "INVOCATION_RETURNED");
}
if (INCLUDE_SERVICE) {
  var Service = Java.use("android.app.Service");
  hookNamed(Service, "onStartCommand", "SERVICE_INTENT_RECEIVED", "PROCESSING", "CALLBACK_RETURNED");
  chooseSafely("android.app.Service", {
    onMatch: function (service) {
      hookNamed(service, "onBind", "SERVICE_BIND_RECEIVED", "RECEIVED", "CALLBACK_RETURNED");
    },
    onComplete: function () {}
  });
  hookNamed(ContextWrapper, "startService", "SERVICE_START_REQUESTED", "SENT", "INVOCATION_RETURNED");
  hookNamed(ContextWrapper, "bindService", "SERVICE_BIND_REQUESTED", "SENT", "INVOCATION_RETURNED");
}
if (INCLUDE_BROADCAST) {
  chooseSafely("android.content.BroadcastReceiver", {
    onMatch: function (receiver) {
      hookNamed(receiver, "onReceive", "BROADCAST_RECEIVED", "PROCESSING", "CALLBACK_RETURNED");
    },
    onComplete: function () {}
  });
  hookNamed(ContextWrapper, "sendBroadcast", "BROADCAST_SENT", "SENT", "INVOCATION_RETURNED");
}
if (INCLUDE_CREATION) {
  hookNamed(Java.use("android.content.Intent"), "$init", "INTENT_CREATED", "CREATED", "CONSTRUCTED");
}
var readyErrors = hookErrors.slice();
emit({
  type: "intent_monitor_ready",
  task_id: TASK_ID,
  session_id: SESSION_ID,
  ready: readyErrors.length === 0,
  capability_status: readyErrors.length === 0 ? "READY" : (hookNames.length > 0 ? "PARTIAL" : "BLOCKED"),
  hooks: hookNames,
  errors: readyErrors,
  observation_source: "frida_java_hook"
});
if (INCLUDE_CURRENT) {
  chooseSafely("android.app.Activity", {
    onMatch: function (activity) {
    var field = activityIntentField(activity);
      if (field.status === "CONFIRMED" && field.value !== null) {
        emitIntent("ACTIVITY_CURRENT_INTENT", "CURRENT_STATE", activity, field.value, "Activity.mIntent", "CURRENT_STATE_SNAPSHOT", null, null, "activity_mIntent_field");
      } else if (field.status !== "CONFIRMED") {
        emit({type: "intent_observation_limitation", task_id: TASK_ID, session_id: SESSION_ID, capability_status: "UNAVAILABLE", reason: field.error, observation_source: "activity_mIntent_field"});
      }
    },
    onComplete: function () {}
  });
}
setTimeout(function () { send({type: "runtime_task_complete"}); }, WINDOW_MS);
'''
        source = "Java.perform(function () {\n" + constants + "\n" + source + "\n});\n"
        return GeneratedIntentScript(
            source=source,
            purpose="Passively observe actual Intent creation, dispatch, delivery and current Activity state in the authorized process without dispatching Intents",
            capabilities=[ScriptCapability.JAVA_HOOK, ScriptCapability.METHOD_TRACE, ScriptCapability.ARGUMENT_INSPECTION],
            expected_observations=["intent_monitor_ready", "intent_observation", "intent_observation_limitation", "runtime_task_complete"],
        )

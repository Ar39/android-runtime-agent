const fs = require("node:fs");
const vm = require("node:vm");

const scenario = process.argv[2];
const source = fs.readFileSync(0, "utf8");
const events = [];
const originalCalls = [];
const hookInstalls = [];
const timers = [];
const instances = {activity: [], service: [], receiver: []};
const classCache = new Map();
let nextObjectId = 1000;

function send(value) { events.push(JSON.parse(JSON.stringify(value))); }
function classObject(name) {
  if (classCache.has(name)) return classCache.get(name);
  const value = {
    $className: name,
    getName() { return name; },
    isArray() { return name.startsWith("["); },
    isInstance(object) {
      if (object === null || object === undefined) return false;
      if (name === "java.lang.String") return typeof object === "string" || object.__type === "string";
      if (name === "java.lang.Boolean") return typeof object === "boolean" || object.__type === "boolean";
      if (["java.lang.Integer", "java.lang.Long", "java.lang.Short", "java.lang.Byte", "java.lang.Float", "java.lang.Double"].includes(name)) {
        return typeof object === "number" || object.__type === "number";
      }
      if (name === "java.lang.Character") return object.__type === "char";
      if (name === "android.os.Bundle") return object.__type === "bundle";
      if (name === "android.content.Intent") return object.__type === "intent";
      return object.__className === name || object.__type === name;
    },
    getDeclaredField(fieldName) {
      if (name === "android.app.Activity" && fieldName === "mIntent") {
        return {
          setAccessible() {},
          get(receiver) {
            // Reflective Field.get() is typed as java.lang.Object. The
            // generated script must cast it back to Intent before use.
            return {__type: "reflective_object", value: receiver.__intent};
          },
        };
      }
      throw new Error(`NoSuchFieldException: ${name}.${fieldName}`);
    },
  };
  classCache.set(name, value);
  value.class = value;
  return value;
}
function makeOverload(name, argsCount, original, options = {}) {
  let implementation = null;
  const overload = {
    methodName: name,
    argumentTypes: Array.from({length: argsCount}, (_, index) => ({className: `arg${index}`})),
    handle: `${name}/${argsCount}`,
    _inHook: false,
    invoke(receiver, args) {
      if (implementation && !this._inHook) {
        this._inHook = true;
        try { return implementation.apply(receiver, args); }
        finally { this._inHook = false; }
      }
      return original.apply(receiver, args);
    },
    apply(receiver, args) { return this.invoke(receiver, args); },
  };
  Object.defineProperty(overload, "implementation", {
    get() { return implementation; },
    set(value) {
      if (options.fail) throw new Error(`injected hook failure: ${name}`);
      implementation = value;
      hookInstalls.push(this.handle);
    },
  });
  return overload;
}
function makeMethod(name, overloads) {
  const method = function (...args) {
    const overload = overloads.find(item => item.argumentTypes.length === args.length) || overloads[0];
    return overload.invoke(this, args);
  };
  method.overloads = overloads;
  method.apply = (receiver, args) => {
    const overload = overloads.find(item => item.argumentTypes.length === args.length) || overloads[0];
    return overload.invoke(receiver, args);
  };
  return method;
}
function classWithMethods(name, definitions) {
  const classObjectValue = classObject(name);
  for (const [methodName, overloads] of Object.entries(definitions)) {
    classObjectValue[methodName] = makeMethod(methodName, overloads);
  }
  return classObjectValue;
}
function objectOfType(type, value, className = type) {
  return {
    __type: type,
    __className: className,
    value,
    getClass() { return classObject(className); },
  };
}
function componentName(packageName, className) {
  const component = objectOfType("component", null, "android.content.ComponentName");
  component.getPackageName = () => packageName;
  component.getClassName = () => className;
  return component;
}
function makeIntent(action, data, categories, extras, options = {}) {
  const bundle = {
    __type: "bundle",
    values: extras,
    keySet() { return {toArray: () => Object.keys(this.values)}; },
    get(key) { return this.values[key]; },
  };
  const intent = objectOfType("intent", null, "android.content.Intent");
  intent.__id = ++nextObjectId;
  intent.action = action;
  intent.data = data;
  intent.categories = categories;
  intent.flags = options.flags === undefined ? 0 : options.flags;
  intent.component = options.component || null;
  intent.packageName = options.packageName || null;
  intent.mimeType = options.mimeType || null;
  intent.getAction = () => intent.action;
  intent.getDataString = () => intent.data;
  intent.getCategories = () => intent.categories === null ? null : ({
    toArray: () => intent.categories,
    iterator: () => {
      let index = 0;
      return {
        hasNext: () => index < intent.categories.length,
        next: () => intent.categories[index++],
      };
    },
  });
  intent.getFlags = () => intent.flags;
  intent.getExtras = () => Object.keys(extras).length ? bundle : null;
  intent.getComponent = () => intent.component;
  intent.getPackage = () => intent.packageName;
  intent.getType = () => intent.mimeType;
  return intent;
}
function registerOriginal(owner, methodName, argsCount, body, options = {}) {
  const overload = makeOverload(`${owner.$className}.${methodName}`, argsCount, body, options);
  owner[methodName] = makeMethod(methodName, [overload]);
  return overload;
}

const Activity = classWithMethods("android.app.Activity", {});
const Service = classWithMethods("android.app.Service", {});
const ContextWrapper = classWithMethods("android.content.ContextWrapper", {});
const Receiver = classWithMethods("android.content.BroadcastReceiver", {});
const IntentClass = classObject("android.content.Intent");
const UriClass = classObject("android.net.Uri");
UriClass.parse = function (text) {
  const parsed = new URL(text);
  return {
    getScheme: () => parsed.protocol.slice(0, -1),
    getHost: () => parsed.hostname,
    getPath: () => parsed.pathname,
    getQuery: () => parsed.search.slice(1),
    getFragment: () => parsed.hash.slice(1),
  };
};
const SystemClass = classObject("java.lang.System");
SystemClass.identityHashCode = object => object.__id;
const ArrayClass = classObject("java.lang.reflect.Array");
ArrayClass.getLength = value => value.values.length;
ArrayClass.get = (value, index) => value.values[index];

const Java = {
  use(name) {
    if (name === "android.app.Activity") return Activity;
    if (name === "android.app.Service") return Service;
    if (name === "android.content.ContextWrapper") return ContextWrapper;
    if (name === "android.content.BroadcastReceiver") return Receiver;
    if (name === "android.content.Intent") return IntentClass;
    if (name === "android.net.Uri") return UriClass;
    if (name === "java.lang.System") return SystemClass;
    if (name === "java.lang.reflect.Array") return ArrayClass;
    return classObject(name);
  },
  perform(callback) { callback(); },
  cast(value, targetClass) {
    const unwrapped = value && value.__type === "reflective_object" ? value.value : value;
    if (unwrapped !== null && unwrapped !== undefined && !targetClass.isInstance(unwrapped)) {
      throw new Error(`ClassCastException: ${targetClass.$className}`);
    }
    return unwrapped;
  },
  choose(name, callbacks) {
    const values = name === "android.app.Activity" ? instances.activity : name === "android.app.Service" ? instances.service : instances.receiver;
    for (const value of values) callbacks.onMatch(value);
    callbacks.onComplete();
  },
  scheduleOnMainThread(callback) { callback(); },
};

function makeActivity(id, intent, options = {}) {
  const activity = Object.create(Activity);
  activity.__id = id;
  activity.__intent = intent;
  activity.__className = "com.example.app.TestActivity";
  activity.getClass = () => classObject(activity.__className);
  activity.getCallingPackage = () => options.callerPackage || null;
  activity.getIntent = Activity.getIntent;
  activity.onCreate = Activity.onCreate;
  activity.onNewIntent = Activity.onNewIntent;
  activity.startActivity = Activity.startActivity;
  activity.startActivityForResult = Activity.startActivityForResult;
  instances.activity.push(activity);
  return activity;
}
function makeService(id, intent) {
  const service = Object.create(Service);
  service.__id = id;
  service.__intent = intent;
  service.__className = "com.example.app.TestService";
  service.getClass = () => classObject(service.__className);
  instances.service.push(service);
  return service;
}
function makeReceiver(id) {
  const receiver = Object.create(Receiver);
  receiver.__id = id;
  receiver.__className = "com.example.app.TestReceiver";
  receiver.getClass = () => classObject(receiver.__className);
  instances.receiver.push(receiver);
  return receiver;
}

registerOriginal(Activity, "onCreate", 1, function () { originalCalls.push({method: "onCreate", receiver: this}); return "created"; });
registerOriginal(Activity, "onNewIntent", 1, function (intent) { originalCalls.push({method: "onNewIntent", receiver: this, intent}); return "new-intent"; });
registerOriginal(Activity, "startActivity", 1, function (intent) { originalCalls.push({method: "startActivity", receiver: this, intent}); return "started"; });
registerOriginal(Activity, "startActivityForResult", 2, function (intent) { originalCalls.push({method: "startActivityForResult", receiver: this, intent}); return 7; });
registerOriginal(Activity, "getIntent", 0, function () { originalCalls.push({method: "getIntent", receiver: this}); return this.__intent; });
registerOriginal(Service, "onStartCommand", 3, function (intent) { originalCalls.push({method: "onStartCommand", receiver: this, intent}); return 11; });
registerOriginal(Service, "onBind", 1, function (intent) { originalCalls.push({method: "onBind", receiver: this, intent}); return "bound"; });
registerOriginal(ContextWrapper, "startActivity", 1, function (intent) { originalCalls.push({method: "contextStartActivity", receiver: this, intent}); return "context-started"; });
registerOriginal(ContextWrapper, "startService", 1, function (intent) { originalCalls.push({method: "startService", receiver: this, intent}); return "service-requested"; });
registerOriginal(ContextWrapper, "bindService", 3, function (intent) { originalCalls.push({method: "bindService", receiver: this, intent}); return true; });
registerOriginal(ContextWrapper, "sendBroadcast", 1, function (intent) { originalCalls.push({method: "sendBroadcast", receiver: this, intent}); return "broadcast-sent"; });
registerOriginal(Receiver, "onReceive", 2, function (context, intent) { originalCalls.push({method: "onReceive", receiver: this, intent}); return "received"; });
registerOriginal(IntentClass, "$init", 0, function () { originalCalls.push({method: "Intent.$init", receiver: this}); });

const objects = {};
if (scenario === "failure") {
  const failing = classWithMethods("com.example.app.FailingActivity", {});
  registerOriginal(failing, "onNewIntent", 1, function (intent) { originalCalls.push({method: "failingOnNewIntent", receiver: this, intent}); return "unreachable"; }, {fail: true});
  Activity.onNewIntent = failing.onNewIntent;
}
if (scenario === "existing") {
  objects.intent = makeIntent("android.intent.action.VIEW", "https://example.test/open?id=7", ["android.intent.category.DEFAULT"], {id: "safe"});
  objects.activity = makeActivity(101, objects.intent, {callerPackage: "com.example.caller"});
} else if (scenario === "redaction") {
  objects.intent = makeIntent("android.intent.action.VIEW", "https://user:pass@example.test/open?token=secret", ["android.intent.category.DEFAULT"], {token: "secret", number: 7});
  objects.activity = makeActivity(102, objects.intent);
} else if (scenario === "limits") {
  const nested = {__type: "bundle", values: {deep: "value"}, keySet() { return {toArray: () => Object.keys(this.values)}; }, get(key) { return this.values[key]; }};
  const custom = objectOfType("parcelable", {secret: true}, "com.example.CustomParcelable");
  custom.toString = () => { throw new Error("business toString must not run"); };
  objects.intent = makeIntent("android.intent.action.VIEW", "custom://example.test/path", ["android.intent.category.DEFAULT"], {
    first: "abcdefgh",
    second: nested,
    third: custom,
    fourth: {__type: "array", values: [1, 2, 3], getClass: () => classObject("[I")},
  });
  objects.activity = makeActivity(103, objects.intent);
} else if (scenario === "services" || scenario === "broadcast_only") {
  objects.intent = makeIntent("android.intent.action.VIEW", null, [], {value: "x"});
  objects.service = makeService(104, objects.intent);
  objects.context = Object.create(ContextWrapper);
  objects.context.__id = 105;
  objects.context.getClass = () => classObject("com.example.app.TestContext");
  objects.receiver = makeReceiver(106);
} else if (scenario === "count_limit") {
  objects.intent = makeIntent("android.intent.action.VIEW", null, [], {first: "one", second: "two"});
  objects.activity = makeActivity(108, objects.intent);
} else if (scenario === "creation") {
  objects.intent = makeIntent("android.intent.action.VIEW", null, [], {});
} else if (scenario === "failure") {
  objects.intent = makeIntent("android.intent.action.VIEW", null, [], {});
  objects.activity = makeActivity(107, objects.intent);
} else {
  throw new Error(`Unknown scenario: ${scenario}`);
}

const sandbox = {Java, send, setTimeout: (callback) => { timers.push(callback); return 1; }, console};
vm.createContext(sandbox);
vm.runInContext(source, sandbox, {filename: "generated-intent.js"});
function invoke(receiver, method, ...args) {
  try { return receiver[method](...args); }
  catch (error) { events.push({type: "harness_exception", error: String(error)}); throw error; }
}
function complete() { timers.splice(0).forEach(callback => callback()); }
if (scenario === "existing") {
  invoke(objects.activity, "onNewIntent", objects.intent);
  invoke(objects.activity, "onCreate");
  invoke(objects.activity, "startActivity", objects.intent);
  invoke(objects.activity, "startActivityForResult", objects.intent, 2);
  invoke(objects.activity, "getIntent");
} else if (scenario === "redaction" || scenario === "limits" || scenario === "count_limit") {
  invoke(objects.activity, "onNewIntent", objects.intent);
} else if (scenario === "services" || scenario === "broadcast_only") {
  invoke(objects.context, "startActivity", objects.intent);
  invoke(objects.context, "startService", objects.intent);
  invoke(objects.context, "bindService", objects.intent, null, 0);
  invoke(objects.context, "sendBroadcast", objects.intent);
  invoke(objects.service, "onStartCommand", objects.intent, 0, 0);
  invoke(objects.service, "onBind", objects.intent);
  invoke(objects.receiver, "onReceive", null, objects.intent);
} else if (scenario === "creation") {
  IntentClass.$init.call(objects.intent);
} else if (scenario === "failure") {
  invoke(objects.activity, "onNewIntent", objects.intent);
}
complete();
process.stdout.write(JSON.stringify({events, originalCalls: originalCalls.map(call => ({method: call.method, receiverId: call.receiver.__id, intentId: call.intent ? call.intent.__id : null})), hookInstalls}));

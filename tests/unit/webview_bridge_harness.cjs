const fs = require("node:fs");
const vm = require("node:vm");

const scenario = process.argv[2];
const source = fs.readFileSync(0, "utf8");
const events = [];
const originalCalls = [];
const hookInstalls = [];
const annotation = {name: "android.webkit.JavascriptInterface"};
const classDefinitions = new Map();
const views = [];
const state = {invocationResults: [], invocationErrors: []};
let bridgeSequence = 1000;

function send(value) {
  events.push(JSON.parse(JSON.stringify(value)));
}

function makeOverload(ownerName, methodName, argumentCount, original, options = {}) {
  let implementation = null;
  const overload = {
    ownerName,
    methodName,
    argumentTypes: Array.from({length: argumentCount}, (_, index) => ({className: `arg${index}`})),
    handle: `${ownerName}.${methodName}/${argumentCount}`,
    _inHook: false,
    invoke(receiver, args) {
      if (implementation && !this._inHook) {
        this._inHook = true;
        try {
          return implementation.apply(receiver, args);
        } finally {
          this._inHook = false;
        }
      }
      return original.apply(receiver, args);
    },
    apply(receiver, args) {
      return this.invoke(receiver, args);
    },
  };
  Object.defineProperty(overload, "implementation", {
    get() { return implementation; },
    set(value) {
      if (options.failHook) {
        throw new Error(`injected hook failure for ${methodName}`);
      }
      implementation = value;
      hookInstalls.push(this.handle);
    },
  });
  return overload;
}

function makeMethod(ownerName, methodName, overloads) {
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

function reflectionMethod(name, parameterCount, returnType = "java.lang.String") {
  return {
    getName() { return name; },
    getParameterTypes() { return Array.from({length: parameterCount}, () => ({})); },
    getReturnType() { return {getName() { return returnType; }}; },
    getAnnotation(candidate) { return candidate === annotation ? annotation : null; },
  };
}

function bridgeClass(className, definitions) {
  if (classDefinitions.has(className)) {
    return classDefinitions.get(className);
  }
  const definition = {className, overloads: {}, reflectionMethods: []};
  for (const item of definitions) {
    const overloads = item.overloads || [item.argumentCount || 0];
    const methodOverloads = overloads.map((argumentCount, index) => makeOverload(
      className,
      item.name,
      argumentCount,
      function (...args) {
        originalCalls.push({className, methodName: item.name, receiver: this, args});
        if (item.throwError) {
          throw new Error(item.throwError);
        }
        return item.result === undefined ? `${item.name}:${args.join(",")}` : item.result;
      },
      {failHook: item.failHook && index === 0},
    ));
    definition.overloads[item.name] = methodOverloads;
    definition.reflectionMethods.push(reflectionMethod(item.name, overloads[0], item.returnType));
  }
  const classObject = {
    getName() { return className; },
    getMethods() { return definition.reflectionMethods; },
  };
  definition.classObject = classObject;
  for (const [name, overloads] of Object.entries(definition.overloads)) {
    definition[name] = makeMethod(className, name, overloads);
  }
  definition.getClass = function () { return classObject; };
  definition.$isSameObject = function (other) { return this === other; };
  classDefinitions.set(className, definition);
  return definition;
}

function makeBridge(className, definitions) {
  const bridge = Object.create(bridgeClass(className, definitions));
  bridge.id = ++bridgeSequence;
  return bridge;
}

const webViewClass = {
  addJavascriptInterface: null,
  removeJavascriptInterface: null,
};
webViewClass.addJavascriptInterface = makeMethod("android.webkit.WebView", "addJavascriptInterface", [
  makeOverload("android.webkit.WebView", "addJavascriptInterface", 2, function (object, name) {
    this.interfaces[String(name)] = object;
  }),
]);
webViewClass.removeJavascriptInterface = makeMethod("android.webkit.WebView", "removeJavascriptInterface", [
  makeOverload("android.webkit.WebView", "removeJavascriptInterface", 1, function (name) {
    delete this.interfaces[String(name)];
  }),
]);
webViewClass.destroy = makeMethod("android.webkit.WebView", "destroy", [
  makeOverload("android.webkit.WebView", "destroy", 0, function () {
    this.destroyed = true;
  }),
]);

function makeView(id, url = "https://example.test/page") {
  const view = Object.create(webViewClass);
  view.id = id;
  view.url = url;
  view.destroyed = false;
  view.tag = null;
  view.interfaces = {};
  view.getJavascriptInterfaces = function () {
    return {
      keySet: () => ({toArray: () => Object.keys(this.interfaces)}),
      get: name => this.interfaces[name],
    };
  };
  view.getUrl = function () { return this.url; };
  view.getOriginalUrl = function () { return this.url; };
  view.getProgress = function () { return 100; };
  view.getContext = function () {
    return {
      getClass: () => ({getName: () => "com.example.app.MainActivity"}),
      getBaseContext: () => { throw new Error("no base context"); },
    };
  };
  view.getClass = function () { return {getName: () => "android.webkit.WebView"}; };
  view.$isSameObject = function (other) { return this === other; };
  views.push(view);
  return view;
}

const Java = {
  use(name) {
    if (name === "java.lang.System") {
      return {identityHashCode(object) { return object.id; }};
    }
    if (name === "android.webkit.WebView") {
      return webViewClass;
    }
    if (name === "android.webkit.JavascriptInterface") {
      return {class: annotation};
    }
    throw new Error(`Unexpected Java.use(${name})`);
  },
  scheduleOnMainThread(callback) { callback(); },
  choose(name, callbacks) {
    if (name !== "android.webkit.WebView") {
      throw new Error(`Unexpected Java.choose(${name})`);
    }
    for (const view of views) {
      callbacks.onMatch(view);
    }
    callbacks.onComplete();
  },
};

const scenarioObjects = {};
if (scenario === "existing") {
  scenarioObjects.view = makeView(101);
  scenarioObjects.bridge = makeBridge("com.example.ExistingBridge", [
    {name: "ping", overloads: [1, 2]},
    {name: "explode", argumentCount: 0, throwError: "original bridge exception"},
  ]);
  scenarioObjects.view.interfaces.native = scenarioObjects.bridge;
} else if (scenario === "new") {
  scenarioObjects.view = makeView(102);
  scenarioObjects.bridge = makeBridge("com.example.NewBridge", [{name: "ping", argumentCount: 1}]);
} else if (scenario === "duplicate") {
  scenarioObjects.view = makeView(103);
  scenarioObjects.bridge = makeBridge("com.example.DuplicateBridge", [{name: "ping", argumentCount: 1}]);
  scenarioObjects.view.interfaces.native = scenarioObjects.bridge;
} else if (scenario === "multiple") {
  scenarioObjects.first = makeView(104, "https://one.example.test");
  scenarioObjects.second = makeView(105, "https://two.example.test");
  scenarioObjects.firstBridge = makeBridge("com.example.SharedBridge", [{name: "ping", argumentCount: 1}]);
  scenarioObjects.secondBridge = makeBridge("com.example.SharedBridge", [{name: "ping", argumentCount: 1}]);
  scenarioObjects.first.interfaces.native = scenarioObjects.firstBridge;
  scenarioObjects.second.interfaces.native = scenarioObjects.secondBridge;
} else if (scenario === "shared") {
  scenarioObjects.first = makeView(108, "https://shared-one.example.test");
  scenarioObjects.second = makeView(109, "https://shared-two.example.test");
  scenarioObjects.bridge = makeBridge("com.example.SharedObjectBridge", [{name: "ping", argumentCount: 1}]);
  scenarioObjects.first.interfaces.native = scenarioObjects.bridge;
  scenarioObjects.second.interfaces.native = scenarioObjects.bridge;
} else if (scenario === "aliases") {
  scenarioObjects.view = makeView(110);
  scenarioObjects.bridge = makeBridge("com.example.AliasBridge", [{name: "ping", argumentCount: 1}]);
  scenarioObjects.view.interfaces.first = scenarioObjects.bridge;
  scenarioObjects.view.interfaces.second = scenarioObjects.bridge;
} else if (scenario === "destroy") {
  scenarioObjects.view = makeView(111);
  scenarioObjects.bridge = makeBridge("com.example.DestroyBridge", [{name: "ping", argumentCount: 1}]);
  scenarioObjects.view.interfaces.native = scenarioObjects.bridge;
} else if (scenario === "failure") {
  scenarioObjects.view = makeView(106);
  scenarioObjects.bridge = makeBridge("com.example.FailingBridge", [
    {name: "blocked", argumentCount: 0, failHook: true, result: "original-result"},
  ]);
  scenarioObjects.view.interfaces.native = scenarioObjects.bridge;
} else {
  throw new Error(`Unknown scenario: ${scenario}`);
}

const sandbox = {Java, views, send, setTimeout: () => 0, console};
vm.createContext(sandbox);
vm.runInContext(source, sandbox, {filename: "generated-webview.js"});

function invoke(bridge, method, args) {
  try {
    state.invocationResults.push(bridge[method](...args));
  } catch (error) {
    state.invocationErrors.push(String(error));
  }
}

if (scenario === "existing") {
  invoke(scenarioObjects.bridge, "ping", ["hello", 7]);
  invoke(scenarioObjects.bridge, "ping", ["short"]);
  invoke(scenarioObjects.bridge, "explode", []);
} else if (scenario === "new") {
  scenarioObjects.view.addJavascriptInterface(scenarioObjects.bridge, "native");
  invoke(scenarioObjects.bridge, "ping", ["new"]);
} else if (scenario === "duplicate") {
  vm.runInContext("discoverExistingInterfaces(views[0]);", sandbox);
  scenarioObjects.view.removeJavascriptInterface("native");
  scenarioObjects.view.addJavascriptInterface(scenarioObjects.bridge, "native");
  vm.runInContext("discoverExistingInterfaces(views[0]);", sandbox);
  invoke(scenarioObjects.bridge, "ping", ["once"]);
} else if (scenario === "multiple") {
  invoke(scenarioObjects.firstBridge, "ping", ["first"]);
  invoke(scenarioObjects.secondBridge, "ping", ["second"]);
} else if (scenario === "shared") {
  invoke(scenarioObjects.bridge, "ping", ["first"]);
  invoke(scenarioObjects.bridge, "ping", ["second"]);
} else if (scenario === "aliases") {
  invoke(scenarioObjects.bridge, "ping", ["alias"]);
} else if (scenario === "destroy") {
  invoke(scenarioObjects.bridge, "ping", ["before-destroy"]);
  scenarioObjects.view.removeJavascriptInterface("native");
  invoke(scenarioObjects.bridge, "ping", ["after-remove"]);
  scenarioObjects.view.destroy();
  invoke(scenarioObjects.bridge, "ping", ["after-destroy"]);
} else if (scenario === "failure") {
  invoke(scenarioObjects.bridge, "blocked", []);
}

process.stdout.write(JSON.stringify({
  events,
  originalCalls: originalCalls.map(call => ({
    className: call.className,
    methodName: call.methodName,
    receiverId: call.receiver.id || null,
    args: call.args,
  })),
  hookInstalls,
  invocationResults: state.invocationResults,
  invocationErrors: state.invocationErrors,
}));

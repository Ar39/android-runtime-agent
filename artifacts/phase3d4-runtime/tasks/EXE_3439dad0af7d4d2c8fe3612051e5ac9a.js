'use strict';
const binding = {"action":"android.intent.action.VIEW","apk_sha256":"a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd","candidate_id":"CAND_5f65a561bef4b0f6b0a1d24b","categories":["android.intent.category.DEFAULT","android.intent.category.BROWSABLE"],"component":"com.insecureshop.WebViewActivity","data_uri":"insecureshop://com.insecureshop","device_id":"9B071FFBA005TL","dispatch_id":"DSP_045b7d05871f4e288eb4b3f8c98d3cd3","input_hash":"5e39ee4f52d06c46090f4e8cee6c90c9a4ff60cb823056a5d6b708f80ef562a6","intent_type":"DEEP_LINK","mime_type":null,"package_name":"com.insecureshop","plan_id":"IVP_23bde1d1d9fc6747a1c2dec9","process_id":32237,"resolver_required":true,"session_id":"SES_df9037fdbcb34dcda665e1a04769944f","target_id":"8d735336325f1c29f1736eb3d7eaa02dd4749ef05a40639b6fd8c5d7f41b0b91","task_id":"TASK_402352c999f0ccbc76e9de6d0c094ce7","validation_id":"VAL_318bc4af9b184ff094696ce4527cf21f"};
Java.performNow(function () {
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
  let dispatchMonotonicMs = null;
  let sent = false;
  let finished = false;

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
      hook: hook,
      pid: Process.id
    });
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
    emit('webview_invocation', {
      dispatch_id: dispatchMonotonicMs === null ? null : binding.dispatch_id,
      webview_instance: webviewId,
      webview_instance_id: webviewId,
      context_class: details.context_class,
      activity_class: details.activity_class,
      activity_instance_id: details.activity_instance_id,
      activity_lifecycle_state: details.activity_lifecycle_state,
      attribution_hint: ownerConflict ? 'AMBIGUOUS_ATTRIBUTION' : 'UNSPECIFIED',
      event_monotonic_ms: monotonicNow(),
      hook: hook,
      method: method,
      observed_url: url === undefined || url === null ? null : String(url)
    });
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
    ['setWebViewClient', 'addJavascriptInterface'].forEach(function (method) {
      optionalHook('WebView.' + method, function () {
        const WebView = Java.use('android.webkit.WebView');
        WebView[method].overloads.forEach(function (overload) {
          overload.implementation = function () {
            const result = overload.apply(this, arguments);
            try { webviewEvent(this, 'WebView.' + method, method, null); } catch (_) {}
            return result;
          };
        });
      });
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
  }

  installActivityHooks();
  installWebViewHooks();
  emit('hooks_installed', {installed:installed, unavailable:unavailable});

  const value = Intent.$new();
  if (binding.action !== null) value.setAction(binding.action);
  binding.categories.forEach(function (category) { value.addCategory(category); });
  if (binding.data_uri !== null) value.setData(Uri.parse(binding.data_uri));
  value.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK.value);

  let resolverMatched = false;
  if (binding.intent_type === 'DEEP_LINK') {
    // No Component and no Package are set on this implicit Intent.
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
    if (count >= 20 && !finished) {
      finished = true;
      clearInterval(timer);
      emit('runtime_task_complete', {sent:sent});
    }
  }, 50);
});
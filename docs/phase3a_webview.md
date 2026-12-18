# Phase 3A — Android WebView Runtime Security Testing

Phase 3A adds a focused WebView testing capability to the existing Hermes + Python Runtime Engine architecture. It reuses Phase 1 Session identity/lifecycle and Phase 2 Task/Script Governance rather than introducing another executor, scanner, or agent framework.

## Execution architecture

```text
Authorized user goal
  │
  ▼
Hermes WebView Skill
  ├── Selects scope and constraints from runtime facts
  ├── Optionally generates complete custom Frida JavaScript
  └── Reviews Findings against Observation and Evidence
  │
  ▼
POST /api/v1/webview/tests
  │
  ├── WebView Test Runner
  │   ├── Revalidates exact Session/start-time target
  │   ├── Builds a scoped plan
  │   └── Submits ordinary RuntimeTask objects only
  │
  ├── Existing Task Manager
  │   └── FRIDA_SCRIPT_EXECUTE
  │       ├── Script Validator / Policy
  │       ├── Frida 17 Java Bridge composition
  │       ├── Script Executor / Monitor
  │       └── Evidence Collector
  │
  ├── WebView Script Generator
  │   ├── Main-Thread instance/configuration discovery
  │   ├── Bridge registration/removal and annotation metadata
  │   ├── Navigation / SSL / file URL observation
  │   └── Controlled fixture support only when explicitly marked
  │
  └── Finding Validator + persisted WebView Report
```

No direct Frida Session object, raw Frida route, general shell, or second Task scheduler is exposed. Custom source is still submitted as `FRIDA_SCRIPT_EXECUTE` with server-computed hash and exact target identity.

## Input Contract

Required fields:

- `device_serial`, `session_id`, `package_name`, `process_name`, `pid`, `process_identity`
- `test_scope`: `DISCOVERY`, `CONFIGURATION`, `JAVASCRIPT_BRIDGE`, `NAVIGATION`, `SSL`, `FILE_ACCESS`
- `test_constraints`: observation-only behavior, network/file-read controls, runtime-fixture permission, timeout and Finding limits
- Optional complete `custom_scripts`; capability labels are optional audit metadata

Example:

```json
{
  "device_serial": "emulator-5554",
  "session_id": "SES_11111111111111111111111111111111",
  "package_name": "com.example.app",
  "process_name": "com.example.app",
  "pid": 1234,
  "process_identity": "pi.v1.start_time_identity",
  "test_scope": ["DISCOVERY", "CONFIGURATION", "JAVASCRIPT_BRIDGE"],
  "test_constraints": {
    "observe_only": true,
    "allow_network": false,
    "allow_file_reads": false,
    "allow_runtime_fixture": false,
    "max_script_timeout": 30
  },
  "custom_scripts": [],
  "metadata": {}
}
```

Normative schemas are `contracts/webview_test_input.schema.json`, `webview_finding.schema.json`, and `webview_test_report.schema.json`.

## Observation scope

### Discovery and configuration

Discovery runs on Android's Main Looper thread to satisfy WebView thread affinity. It records instance identity, Java class, Activity/context class, process identity, current/original URL and progress. Configuration getters cover JavaScript, file/content access, file-URL access, universal file-URL access, mixed content, Safe Browsing, debugging, and third-party cookies.

Getter failures remain `UNAVAILABLE` and become limitations. No WebView instance produces a scoped negative result, not proof that the App never uses WebView.

### JavaScript Bridge

Hooks observe `addJavascriptInterface` and `removeJavascriptInterface`, and `discoverExistingInterfaces(view)` sends pre-existing registrations through the same invocation-tracking path as new registrations. Binding identity includes the WebView object, interface name and Bridge object; actual overloads are installed once and dispatched by the receiver, so duplicate discovery and re-registration do not wrap a method repeatedly. A unique active WebView receives `attribution_status=verified` and its real instance ID. If one receiver is associated with multiple WebViews, one invocation produces only one `ambiguous` Observation with `webview_instance_id=null` and candidate IDs; it never emits fabricated per-WebView calls. Interface aliases are represented separately with `interface_attribution_status`. Removed or destroyed bindings become `unverified`. The original overload is called exactly once with untouched arguments, and its return value and exceptions propagate unchanged. Observations include argument/return/exception evidence, `attribution_reason`, candidates, method signature and `origin_verified=false`; ambiguous attributions cannot become HIGH/CONFIRMED Findings. Reflection, ClassLoader, overload or Hook failures become `bridge_call_tracking_unavailable`/`bridge_method_hook_unavailable` with `BLOCKED`/`NOT_APPLICABLE`, and are included in report limitations rather than fabricated calls.

Only an actual dangerous-method invocation with `origin_verified=true` and `origin_trusted=false` can produce a HIGH/CONFIRMED finding. Trusted-origin invocation is POTENTIAL, and unknown origin is INCONCLUSIVE. A method name containing getToken/readFile/execute is never sufficient by itself. Interface registration alone is not a vulnerability. Existing-interface enumeration is attempted but may be unavailable on the device/API level; this is reported, not replaced with invented methods.

### Navigation and SSL

The Script observes load/evaluation and client callbacks while calling original behavior. HTTP `loadUrl` and HTTP `onPageFinished` have different evidence levels. Suspicious schemes remain potential until navigation and caller trust are established.

`onReceivedSslError`, `SslErrorHandler.proceed`, and `SslErrorHandler.cancel` are separate observations. Callback presence is inconclusive. Only actual proceed behavior with an unconditional/missing trust check can produce a confirmed high-risk finding; incomplete surrounding conditions downgrade the result.

### File access

`file://` and `content://` strings are observed without reading file contents. Unsafe settings and actual local URL loading are evaluated independently, then associated only by a matching `webview_instance_id`. A dangerous setting on WebView A is never combined with a URL load on WebView B. Missing or cross-instance IDs remain POTENTIAL with an explicit limitation. Configuration plus file URL loading still does not prove local data access or sensitive disclosure; no real sensitive file is read, exported, uploaded, or modified.

## Observation retention and integrity

The report does not blindly keep the first 128 Observations. Every Finding-referenced Observation is preserved, even when it appears after index 128 or when more than 128 referenced Observations must be kept inline. Remaining inline slots are filled with unreferenced Observations up to 128. A full Observation Artifact is also persisted before the report whenever inline truncation occurs.

`observations_total`, `observations_retained`, `observations_truncated`, `truncation_reason`, `observation_artifact_ref`, and `integrity_warning` make the retention policy auditable. Missing Finding references fail with `WEBVIEW_EVIDENCE_INTEGRITY_ERROR` before a report is accepted. Observation Artifact and report writes are mode `0600` atomic writes; Artifact-first ordering avoids leaving a report with a broken Artifact reference.

## Finding validation

`WebViewFinding` includes severity, confidence, validation status, affected component, package/process, root cause, impact, remediation, limitations, and mandatory Evidence/Observation references.

- `CONFIRMED`: exact runtime behavior is evidenced.
- `POTENTIAL`: suspicious configuration/behavior lacks complete origin or exploitability evidence.
- `NOT_REPRODUCED`: a behavior could not be reproduced.
- `INCONCLUSIVE`: evidence is insufficient to decide.

`INFO` records facts such as JavaScript enabled, instance inventory, registration, or SSL cancellation. INFO is not a vulnerability. Findings are deduplicated by behavior/component, and all references point back to Task Observation IDs and `script://...` Evidence.

## Dynamic custom Scripts

Hermes may submit complete JavaScript through `custom_scripts`. The Runner does not concatenate or alter that source. Each custom Task receives its own execution ID and Evidence record. Script type is still `FRIDA_SCRIPT_EXECUTE`; there is no WebView-specific bypass.

Controlled runtime fixtures are a separate, explicitly marked test environment. They can create/tag an object and register a test interface, but are never evidence of natural host behavior or a host vulnerability. Network and real file access remain disabled. Cleanup destroys only the tagged fixture.

## API and Hermes

- `POST /api/v1/webview/tests` executes a plan and returns a report.
- `GET /api/v1/webview/tests/{test_run_id}` retrieves the persisted report.
- `android_webview_security_test` exposes the same governed API to Hermes.
- `android_get_webview_test_report` retrieves prior reports.

Load the Skill with:

```text
skill_view("android-runtime:android-webview-security-testing")
```

## Live evidence model

The real-device controlled fixture uses harmless `loadData` HTML, disabled file/content/universal-file access, and an in-memory DEX class with a real `@JavascriptInterface` `phase3aPing(String)` method. The same Bridge object is registered before Discovery into two tagged WebViews. Discovery uses each instance's `evaluateJavascript` for controlled calls; supported runtimes must emit one `ambiguous` Observation per invocation with `webview_instance_id=null` and both candidate IDs, never two falsely attributed per-WebView calls. On the current Pixel 4 XL / Android 13 environment, `getJavascriptInterfaces()` is absent, so the real shared-Bridge invocation regression is **NOT RUN/SKIPPED** with an explicit limitation; no Live PASS or host vulnerability is claimed. See [`phase3a_review_fix_3.md`](phase3a_review_fix_3.md) for the actual result. No real network or sensitive file is accessed.

See `docs/phase3a_report.md` for exact Unit/Integration/E2E/Live results and remaining limitations.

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
- Optional complete `custom_scripts` and `metadata`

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

Hooks observe `addJavascriptInterface` and `removeJavascriptInterface`, interface names, object classes, annotated method metadata, parameters and return types. Existing-interface enumeration is attempted but may be unavailable on the device/API level; this is reported, not replaced with invented methods.

Registration alone is not a vulnerability. Sensitive methods produce a potential finding unless there is actual untrusted-origin invocation evidence. An empty exposed-method list is a reflection result, not proof that a method can be called.

### Navigation and SSL

The Script observes load/evaluation and client callbacks while calling original behavior. HTTP `loadUrl` and HTTP `onPageFinished` have different evidence levels. Suspicious schemes remain potential until navigation and caller trust are established.

`onReceivedSslError`, `SslErrorHandler.proceed`, and `SslErrorHandler.cancel` are separate observations. Callback presence is inconclusive. Only actual proceed behavior with an unconditional/missing trust check can produce a confirmed high-risk finding; incomplete surrounding conditions downgrade the result.

### File access

`file://` and `content://` strings are observed without reading file contents. Unsafe settings and actual local URL loading are evaluated independently. No real sensitive file is read, exported, uploaded, or modified.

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

The real-device fixture uses harmless `loadData` HTML and disabled file/content/universal-file access. It demonstrates real Android WebView instantiation, configuration, registration, Finding generation, Evidence linkage and cleanup. `WebView` itself has no annotated exposed methods in this fixture; no Bridge invocation or vulnerability is claimed.

See `docs/phase3a_report.md` for exact Unit/Integration/E2E/Live results and remaining limitations.

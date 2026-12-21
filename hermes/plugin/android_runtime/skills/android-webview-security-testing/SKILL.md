---
name: android-webview-security-testing
description: Plan and execute authorized WebView runtime security tests through governed Runtime Tasks, analyze WebView configuration, JavaScript Bridges, navigation, SSL handling and file URLs, and produce evidence-linked Findings without inventing vulnerabilities.
version: 0.3.0
metadata:
  hermes:
    tags: [android, webview, runtime, frida, security, evidence]
    requires_tools: [android_webview_security_test, android_get_webview_test_report, android_get_script_evidence]
---

# Android WebView Runtime Security Testing

Use this Skill only for an explicitly authorized, running Android App and its exact Session identity. It orchestrates the existing Hermes + Python Runtime Engine + Frida Governance architecture. It does not provide a second Frida connection, a fixed vulnerability scanner, or automatic vulnerability verdicts.

## Required input

Every test requires:

- `device_serial`, `session_id`, `package_name`, `process_name`, `pid`, and the current start-time `process_identity` returned by Session creation.
- `test_scope`, selecting one or more of `DISCOVERY`, `CONFIGURATION`, `JAVASCRIPT_BRIDGE`, `NAVIGATION`, `SSL`, and `FILE_ACCESS`.
- Passive observation uses `test_constraints` with `observe_only=true`, `allow_network=false`, and `allow_file_reads=false`.
- Active Navigation testing is a separate workflow. Do not set `navigation_test_url` unless an Operator has explicitly authorized a `WEBVIEW_NAVIGATION_VALIDATION`.
- For active Navigation, first run passive discovery, then prepare `WEBVIEW_NAVIGATION_VALIDATION` with the persisted discovery Task ID, observed `webview_instance_id`, and `navigation_test_url`; no Intent Candidate or Plan is fabricated. Request and forward the existing one-time TTY Operator Token before submission.
- `navigation_test_url` is Harness-provided test input. It is not evidence that the target App accepts attacker-controlled input and cannot by itself confirm a vulnerability.
- `allow_network=true` is required for HTTP/HTTPS navigation. `allow_file_reads=true` is required for file/content navigation. `javascript:`, `intent:`, and custom schemes require explicit authorized Navigation validation and semantic review; they are not ordinary network URLs.
- Optional `custom_scripts` containing complete Frida JavaScript, factual purpose, version, expected observations, timeout, and optional capability labels used only for audit metadata.

Never infer target identity from a package name alone or reuse an old PID after an App restart. If identity changes, create and attach a new Session first. `allow_runtime_fixture=true` is reserved for a controlled runtime fixture and is not evidence that the host App naturally uses WebView.

## Plan before executing

1. Review the user's authorized goal, current Session and previous Runtime Observation.
2. Start with `DISCOVERY` and `CONFIGURATION` when little is known. Add Bridge, Navigation, SSL, and File Access only when relevant to the goal and observed behavior.
3. Choose whether a complete custom Frida Script is justified. Generate it from current runtime evidence rather than guessing class or method names. The built-in discovery path is not a fixed-template restriction; complete custom source is supported through the same governed Task path.
4. Call `android_webview_security_test` with the exact input. The Runtime computes all hashes and performs target, syntax, policy, compile, lifecycle, output and Evidence validation.
5. If active Navigation is required, do not include `navigation_test_url` in the passive call. Prepare and authorize a separate `WEBVIEW_NAVIGATION_VALIDATION`, then execute it through the governed Active Validation workflow. A missing or invalid authorization records the active test as BLOCKED and does not call `loadUrl`, `postUrl`, or `loadDataWithBaseURL`.
5. Inspect every `executed_tests` Task status and `script_status`, plus `skipped_tests` and `limitations`, before interpreting Observations. `TIMED_OUT`, `STOP_UNCONFIRMED`, cancellation, target mismatch, or missing Evidence is not a successful test.
6. Use `android_get_webview_test_report` and `android_get_script_evidence` to trace the report to specific Tasks, executions, original/executed source, and messages.

## What to look for

### Discovery and configuration

- Instance ID, Java class, Activity/context class, process identity, current/original URL, progress/loading state, and instance count.
- JavaScript, file/content access, file-URL access, universal file-URL access, mixed content, Safe Browsing, debugging, and third-party cookies.
- `CONFIRMED`, `UNAVAILABLE`, and not-applicable states are different. A getter failure is not a vulnerability and must appear in limitations.

### JavaScript Bridge

- Registration/removal, interface object class, annotated methods, parameters and return types.
- Interface registration alone is not a vulnerability. Sensitive method names or high privileges justify further review, usually `POTENTIAL`, not automatic `CONFIRMED` exploitation.
- A high-confidence Bridge finding requires real invocation evidence linking an untrusted page origin to a sensitive Native method, not merely a dangerous method name.

### Navigation

- `loadUrl`, `shouldOverrideUrlLoading`, `shouldInterceptRequest`, page start/finish, and `evaluateJavascript`.
- A cleartext `loadUrl` request is only a potential issue until completion is observed. `onPageFinished` for HTTP confirms cleartext delivery, not necessarily sensitive-data exposure.
- Suspicious schemes require validation of actual navigation and trust context; do not infer exploitability from a string alone.

### SSL handling

- `onReceivedSslError`, `SslErrorHandler.proceed`, and `SslErrorHandler.cancel` are different facts.
- Callback presence is inconclusive. Actual `proceed` with an unconditional or demonstrably missing trust check can confirm insecure behavior. If surrounding conditions are unavailable, downgrade severity/status and state the limitation.
- Do not trigger real SSL failures or access untrusted hosts merely to produce evidence.

### File access

- Observe `file://` and `content://` URL strings and relevant settings. Do not read, export, upload, or modify real device files.
- Universal/file-URL access settings are risky configurations, not proof of disclosure. Actual local URL loading plus unsafe configuration is stronger evidence, but still requires careful impact analysis.

## Finding validation rules

Use these statuses literally:

- `CONFIRMED`: the exact behavior is supported by runtime Observation and Evidence.
- `POTENTIAL`: suspicious configuration or behavior exists, but origin, invocation, exploitability, or impact is incomplete.
- `NOT_REPRODUCED`: an attempted behavior could not be reproduced; preserve the method and limits.
- `INCONCLUSIVE`: evidence is insufficient to decide.

`INFO` can record a confirmed fact such as JavaScript enabled, a discovered WebView instance, or an SSL cancel decision. INFO facts are not vulnerabilities. Do not turn configuration presence, interface registration, method existence, generated source, or an LLM hypothesis into a confirmed vulnerability.

Every Finding must include `finding_id`, category, severity, confidence, affected component, package/process, `evidence_refs`, `observation_refs`, root cause, impact, validation status, remediation, and limitations. Deduplicate by behavior and component rather than creating one Finding per repeated callback.

## Report interpretation

- `test_plan.planned_tests` describes what was requested, not what succeeded.
- `executed_tests` provides actual Task/Execution IDs and status.
- `observations` contains normalized runtime facts. Frida messages have `RUNTIME_REPORTED` confidence, not automatic vulnerability confidence.
- `findings` must remain linked to those Observations and `script://...` Evidence refs.
- `skipped_tests` distinguishes `NOT_RUN` from `BLOCKED`. No WebView instance is a scoped negative result, not an execution failure and not proof that the App never uses WebView.
- `limitations` records unavailable getters, missing evidence, partial execution, unobserved invocations, and controlled fixture constraints.
- `execution_summary` distinguishes succeeded, failed, skipped, and Finding counts.

## Safety and evidence boundaries

Do not use general shell tools or direct Frida connections to bypass governance. Do not load untrusted URLs, access real user files, export data, install APKs, Root devices, modify device settings, start/upgrade Frida Server, bypass certificate pinning/Root detection/anti-debugging, or perform destructive testing. Runtime fixtures must use harmless content and be cleaned up, and must never be described as natural App behavior.

When evidence is missing, state exactly which class, method, URL, configuration, invocation, or execution result is unknown. Preserve original Task/Script errors and stop semantics instead of writing a reassuring but unsupported conclusion.

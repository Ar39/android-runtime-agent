# Phase 3F-2 — WebView File Access Boundary Validation

## Scope and governance

Phase 3F-2 adds one fixed `WEBVIEW_FILE_ACCESS_VALIDATION` ActiveValidation capability. It uses the existing Python Runtime Engine for Target/Session/Process/Execution/Dispatch binding, Operator Approval, one-time Tokens, 600-second maximum Authorization TTL, Worker reauthorization, registered Artifact source and SHA-256 verification. No parallel executor, arbitrary Frida Script, arbitrary JavaScript, Shell, ADB, network capture or file path input is introduced.

The six fixed scenarios are SAME_ORIGIN, CROSS_ORIGIN, FILE_ORIGIN, CONTENT_URI, CONFIG_ENABLED_NO_ACCESS and CONFIG_DISABLED_DENIED. File resources are limited to the current authorized application's `cache/phase3f2/<fixture_id>` Canary directory. Content access is limited to `com.insecureshop.phase3f2.fixture`. Configuration changes apply only to a newly created, tagged test WebView.

## Evidence and independent decision

Raw messages remain in the existing Script Evidence and Task Result. `verify_posture_execution()` verifies Artifact/source identity, message sequence/ref integrity, Activity Receipt, WebView Anchor, current instance settings and File Access event timing. `verify_file_access_boundary()` then independently validates the complete Candidate/Runtime Plan chain and recomputes the unique current WebView.

An ACCESS_ALLOWED result requires a governed Attempt, an exact native FileInputStream/ContentResolver observation and a callback containing the expected Canary SHA-256. ACCESS_DENIED requires native denial plus a matching denial callback. Attempt, configuration, HTTP state or JavaScript callback alone cannot prove access. Missing evidence produces ACCESS_ATTEMPTED, INSUFFICIENT_EVIDENCE, BLOCKED or UNSUPPORTED as appropriate.

`boundary_violation=true` is limited to an independently proven allowed access where the fixed scenario expects denial. It does not assert arbitrary file readability, sensitive-data exposure or host exploitability.

## Live status

No DEVICE_LIVE result is inferred from unit/integration fixtures. Live execution requires an explicitly selected authorized device and the trusted Operator TTY. Renderer-only accesses that cannot produce native evidence are reported as insufficient rather than assumed allowed or denied.

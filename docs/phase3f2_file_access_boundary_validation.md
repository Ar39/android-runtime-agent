# Phase 3F-2 — WebView File Access Boundary Validation

## Governance and scope

Phase 3F-2 uses the existing Python Runtime Engine, ActiveValidation authorization, Operator Approval, one-time Tokens, Worker reauthorization, Target/Session/Process/Execution/Dispatch binding and registered Artifact hashes. The fixed `WEBVIEW_FILE_ACCESS_VALIDATION` capability accepts only a Fixture ID and registered scenario; it does not accept file paths, Provider authorities, JavaScript, Frida source or Shell commands.

The Agent-created WebView is a controlled Platform Behavior Fixture. Results do not prove that an original InsecureShop WebView is vulnerable.

## Request-correlated Evidence

Every active Canary request has a deterministic `request_id` derived from Validation, Task, Dispatch, Fixture, scenario, current WebView instance and fixed `canary_id`. Attempt, WebResourceRequest, App-process observation, Renderer observation, Callback and Cleanup carry that identity. The Python Verifier recomputes the ID and checks exact resource URI, `request_uri`, Origin and original message ordering.

App-process FileInputStream observations are explicitly `APP_PROCESS_ONLY` and are not sufficient to prove WebView Renderer access. ACCESS_ALLOWED or ACCESS_DENIED requires matching trusted Renderer Evidence and Callback evidence. Without Renderer Evidence the result is INSUFFICIENT_EVIDENCE. JavaScript callback hashes and script-reported SUCCESS are not independently sufficient.

Synthetic and Mock tests exercise this logic but never produce a real BOUNDARY_VIOLATION_VERIFIED Finding.

## Scenarios

- SAME_ORIGIN: controlled same-File-Origin request.
- CROSS_ORIGIN_DENIED: File Origin A to B with safe file-origin settings.
- RISKY_FILE_ORIGIN_ACCESS: File Origin A to B with file-from-file access enabled and an actual request.
- FILE_ORIGIN: controlled non-File Source to a File Canary, distinct from File-to-File cross-origin.
- CONFIG_ENABLED_NO_ACCESS: configuration-risk observation only; no request and no boundary Finding.
- CONFIG_DISABLED_DENIED: disabled configuration with an actual request.
- CONTENT_URI: UNSUPPORTED because no real dedicated ContentProvider Fixture is registered. No mock Provider success is emitted.

## Lifecycle

Evidence messages are emitted before cleanup. Normal completion, Fixture errors and the internal watchdog invoke cleanup; Runtime unload invokes the fixed RPC cleanup before unloading. Cleanup restores Hooks, destroys only the Fixture WebView, clears global references and deletes only fixed Canary paths. Cleanup failure is reported separately and does not overwrite the original access result. Missing cleanup confirmation remains a limitation.

## Live status

No DEVICE_LIVE result is inferred from synthetic or integration tests. Live execution requires an explicitly selected authorized device and trusted Operator TTY. Renderer-side evidence is currently unavailable in the governed Runtime, so active file access cannot produce a verified real-device boundary Finding under that limitation.

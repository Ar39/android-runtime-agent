# Testing and Evidence

## Test layers

### Unit Tests (Mock only)

Run:

```bash
uv run pytest tests/unit -q
```

Coverage includes:

- ADB argument/serial validation, explicit device binding, timeouts, non-zero exits, multiple devices, process/package/foreground parsing, and unsupported commands;
- Frida Client/Server version matching and unknown versions, protocol/permission/Attach failures, Frida 17.31 C-API cancellation compatibility, display-label handling, detach callbacks, device loss, and callback-deadlock regression;
- Runtime Inspector package/PID/process matching and multi-process selection;
- Session creation, binding, transitions, persistence, restart downgrade, device/process/Frida loss, post-Attach identity revalidation, and cleanup;
- Real-thread Attach/Attach, Attach/Detach, and Detach/Detach races, lock cleanup, commit/persistence rollback, cleanup-failure retry, and live-reference tracking;
- Observation Session-state versus attachment-result consistency, including delayed detached events and failed identity checks;
- Observation Pydantic + JSON Schema validation and schema drift;
- API configuration loopback enforcement and recursive error redaction;
- Hermes registration, tool schemas/arguments, Attach argument forms, error envelopes, loopback-only URL policy, malformed/HTML/network responses, and Skill consistency.

No Unit Test requires a real Android device.

### Integration Tests

Run:

```bash
uv run pytest tests/integration -q
```

Integration coverage uses real FastAPI routing and core services with deterministic adapter mocks:

1. API health and device list/info/running apps;
2. multiple-device return behavior;
3. Session create/status/Attach/Observation/Detach lifecycle;
4. invalid serial, package, Session ID, extra fields, and wrong PID;
5. uniform internal error responses without sensitive details;
6. Frida-unavailable degradation;
7. absence of generic shell/Script routes;
8. a real Uvicorn server bound to an ephemeral `127.0.0.1` port and an actual `httpx` health request;
9. real-network Attach/Detach deadline tests proving the 504 is observable while the synchronous worker remains blocked, followed by final-state polling and cleanup.

The Uvicorn test proves network startup separately from FastAPI's in-process test client.

### Live Device Smoke Test

Run only against an authorized device and an already-running, explicitly selected app:

```bash
ANDROID_RUNTIME_LIVE_SERIAL=emulator-5554 \
ANDROID_RUNTIME_LIVE_PACKAGE=com.example.app \
uv run pytest tests/live/test_live_device_smoke.py -q -s
```

If the package has multiple processes, also set `ANDROID_RUNTIME_LIVE_PID`. If serial/package are absent, Pytest reports `SKIPPED`; Mock output is never accepted as a live result.

The live test performs and records:

1. exact device identification;
2. Android/device/Frida information;
3. current target package/process/PID;
4. Session creation and binding;
5. Frida protocol status;
6. Attach;
7. reconciled `ATTACHED` status;
8. Observation with verified identity;
9. Detach and `CLOSED` status;
10. Frida status plus release of live session/device references.

Detailed evidence defaults to `artifacts/live_smoke_evidence.json`; override with `ANDROID_RUNTIME_LIVE_EVIDENCE`. `artifacts/` is Git-ignored. The test attempts Detach in failure cleanup and reports cleanup errors instead of hiding them.

## Phase 2 Runtime Task and Script tests

Phase 2 adds independent suites for:

- `test_phase2_contracts.py` — all eight Task types, independent parameter Schemas, Task/Script JSON Schema, source/hash/timeout/target/capability validation.
- `test_phase2_validators.py` — Session/target/attachment/start-time identity, Node syntax, policy rejection, Java/Native capability declaration.
- `test_script_executor.py` — real callback lifecycle using controlled Frida fakes: compile/load/messages/completion/timeout/stop/unload, stop-unconfirmed retry, output limits, Session loss, redaction, and Frida 17 Bridge/source Evidence.
- `test_task_manager.py` — success/failure/timeout/cancel, per-Session serialization, cross-Session parallelism, Task/Script status mapping, stop-task control-plane behavior, and durable results.
- `test_phase2_review_recovery_cancellation.py` — restart recovery with valid/missing/corrupt Evidence, no fake Frida handle, and controlled cancellation races before creation, before Load, while running, after unload failure, and after repeated cancellation.
- `test_phase2_timeout_cancellation_review.py` — deterministic Timeout intent preservation, repeated cancellation after Timeout, running Timeout unload, and unload-failure retry without losing the original Timeout result.
- `test_hermes_plugin.py` — all sixteen tools, governed Task request construction, no client hash, target/capability/ID validation.
- `test_webview_contracts.py` — WebView input/Finding/report Schemas, scoped Script generation, source hash and Frida 17 syntax/policy validation, and controlled-fixture no-re-registration guarantees.
- `test_webview_bridge_hooks.py` — executes generated JavaScript in Node VM for pre-existing/new Bridges, duplicate discovery, re-registration, multiple WebViews, shared-object ambiguous attribution, interface aliases, remove/destroy lifecycle, Hook failure, and original argument/return/exception behavior. These are deterministic local behavior tests, not Live evidence.
- `test_webview_analysis.py` — no-WebView, partial configuration, JavaScript/Bridge/navigation/SSL/file-access evidence levels, trusted/untrusted/unknown Bridge origins, per-instance File Access association, untrusted Bridge invocation, and Finding deduplication.
- `test_webview_evidence_integrity.py` — <128, =128, >128 Observation retention, references beyond index 128, multiple Finding references, full Observation Artifact, persistence-failure handling, and missing-reference integrity errors.
- `test_webview_runner.py` — Task orchestration, target mismatch, custom source preservation, timeout limitation, attach/detach ownership, report persistence and Evidence links.
- `test_webview_runtime.py` — controlled real WebView fixture on Android: Main-Thread instance/configuration, interface registration, Finding/Evidence integrity, and cleanup without network or real file access.
- `test_runtime_api.py` — ordinary Task lifecycle plus dynamic Java Task → Observation → Stop → Evidence → Detach and WebView API report generation through real FastAPI routes.

Run real dynamic Hook integration only with an explicit authorized device and running app:

```bash
ANDROID_RUNTIME_LIVE_SERIAL=emulator-5554 \
ANDROID_RUNTIME_LIVE_PACKAGE=com.example.app \
uv run pytest tests/live/test_phase2_frida_scripts.py -q -s
```

The Java Live scenario hooks `java.lang.String.length`, invokes the original method, and requires an actual returned value in Evidence. The Native scenario hooks `libc:getpid` through Frida 17's `Module.getGlobalExportByName` and requires an actual `native_hook` message. If the Native invocation is not observed, it reports `NOT RUN/SKIPPED`; loading alone is not a pass.

The WebView Live scenario creates two tagged, harmless WebView fixtures in an authorized process, loads one real `@JavascriptInterface` fixture object in memory, and registers that same object into both WebViews before Discovery starts. Discovery uses each instance's `evaluateJavascript` for a harmless `phase3aPing` call. A supported runtime must produce one `ambiguous` Observation per invocation with a null instance ID and both candidate instance IDs, not falsely unique per-WebView observations. The test does not infer Origin trust or promote Harness results to a host vulnerability. If the platform cannot enumerate existing interfaces or install the Hook, the report is retained and the test is explicitly `NOT RUN/SKIPPED`, never replaced with a Mock pass. Cleanup removes only tagged fixtures and clears their tags.

```bash
ANDROID_RUNTIME_LIVE_SERIAL=emulator-5554 \
ANDROID_RUNTIME_LIVE_PACKAGE=com.google.android.apps.nexuslauncher \
uv run pytest tests/live/test_webview_runtime.py -q -s
```

## Phase 3B Intent and Deep Link tests

Stage 1 adds read-only Intent Surface Discovery coverage:

- `test_intent_models.py` — strict Component/Route contracts, deterministic identities, Java-package versus APK-owner isolation, permission metadata, and JSON Schema parity.
- `test_intent_uri.py` — URI normalization, one-pass decoding, duplicate/ordered query parameters, empty values, invalid encoding, IPv6 and bounded inputs.
- `test_intent_discovery.py` — real Package Manager sample parsing, resolver deduplication, permission conflicts, provider exclusion, target isolation and truncation.
- `test_intent_task_handler.py` — Task/Evidence construction and DeviceManager forwarding.
- `test_intent_dump_integrity.py` — complete/empty/timeout/truncated/unsupported/permission-denied dumps, stdout/stderr and prefixless diagnostics, punctuation boundaries, package-not-found, unknown formats, benign stderr warnings and ordinary logs, component-name/prose false-positive controls, and fail-closed ADB/Parser validation.
- `test_hermes_plugin.py` — Hermes `INTENT_SURFACE_DISCOVERY` submission, unknown TaskType rejection, Tool Schema enum and Skill workflow consistency.
- `test_intent_surface_discovery_task_lifecycle` in `tests/integration/test_runtime_api.py` — actual FastAPI + TaskManager Discovery Task execution.

Run the read-only Live test only with an explicitly authorized, running target. It never dispatches an Intent:

```bash
ANDROID_RUNTIME_LIVE_SERIAL=emulator-5554 \
ANDROID_RUNTIME_LIVE_PACKAGE=com.example.app \
uv run pytest tests/live/test_intent_surface_discovery.py -q -s
```

The Live result is declaration evidence only; exported state, runtime delivery, caller identity and vulnerability status remain unverified. See `docs/phase3b_intent_discovery.md` for Stage 1 results, `docs/phase3b_review_fix_1.md` for Hermes exposure and Package Dump completeness validation, `docs/phase3b_review_fix_2.md` for stderr diagnostic integrity, `docs/phase3b_review_fix_3.md` for prefixless diagnostic classification, and `docs/phase3b_review_fix_4.md` for punctuation boundaries.

Stage 2 adds passive Runtime Intent Observation coverage:

- `test_intent_observation_hooks.py` and `intent_observation_harness.cjs` — generated JavaScript behavior, overload preservation, reflective Intent casting, independent observation scopes, creation/send/receive/current-state stages, redaction and bounded extras.
- `test_intent_observation_models.py` — Observation and Correlation contracts, conservative Surface matching, Evidence references and the rule that business outcome is never inferred.
- `test_intent_observation_task_lifecycle_and_surface_correlation` in `tests/integration/test_runtime_api.py` — real FastAPI + TaskManager + governed Script execution, target validation, timeout and unload.

Run the Observation Live test only on an explicitly authorized, running target. It reads the existing Activity `mIntent` field and never dispatches an Intent:

```bash
ANDROID_RUNTIME_LIVE_SERIAL=emulator-5554 \
ANDROID_RUNTIME_LIVE_PACKAGE=com.google.android.apps.nexuslauncher \
uv run pytest tests/live/test_intent_observation.py -q -s
```

A current-state snapshot does not prove a new delivery, caller identity, business success or a vulnerability. Missing Activity state or unsupported Hooks produce `SKIPPED`/`UNSUPPORTED`, not a fabricated PASS. See `docs/phase3b_intent_observation.md` for the Stage 2 implementation report and Live evidence summary.

The review-fix correlation tests cover Android's incoming-category subset rule (`observed.categories ⊆ filter.categories`) and destination-package binding before component/Route association. Unknown packages remain `INSUFFICIENT_EVIDENCE`; external packages cannot inherit a matching class name's Surface IDs.

A separate delivery Live test waits for `intent_monitor_ready`, then uses either an allowlisted normal UI keyevent sequence or one bounded `ANDROID_RUNTIME_LIVE_UI_TAP=x,y` touch outside the passive Script. It requires an actual `SENT`, `RECEIVED` or `PROCESSING` Observation and its Evidence link; `CURRENT_STATE` alone is not accepted:

```bash
ANDROID_RUNTIME_LIVE_SERIAL=emulator-5554 \
ANDROID_RUNTIME_LIVE_PACKAGE=com.google.android.apps.nexuslauncher \
ANDROID_RUNTIME_LIVE_UI_KEYEVENTS=KEYCODE_DPAD_CENTER \
uv run pytest tests/live/test_intent_observation.py::test_live_intent_observation_captures_normal_ui_delivery -q -s
```

For a touch-driven controlled App, select its current public UI control and use, for example, `ANDROID_RUNTIME_LIVE_UI_TAP=888,2460` only when those coordinates identify that authorized control on the current device. On the unlocked Pixel 4 XL, tapping the existing Native Test control produced a real `ACTIVITY_INTENT_SENT / SENT` Observation with source `NexusLauncherActivity` and resolvable Script Evidence; its implicit destination package remained `null`, so Surface correlation stayed `INSUFFICIENT_EVIDENCE`.

If the device is locked, no suitable UI flow exists, or no delivery event is observed, this test is `SKIPPED`. See `docs/phase3b_intent_observation_review_fix.md` for the review-fix results and the actual Live status.

## Phase 3B-3 Candidate Analysis and Validation Plans

Stage 3 adds offline Candidate, Risk Assessment and non-executable Validation Plan analysis over successful Phase 3B-1/3B-2 Task results:

- `test_intent_candidate_analysis.py` — exact and ambiguous correlation, package/component/category/URI rules, incomplete evidence, exported/permission/Deep Link risk, nullable unknowns, plan safety and narrative-only LLM validation, plus Pydantic/JSON Schema parity.
- `test_intent_candidate_analysis_*` in `tests/integration/test_runtime_api.py` — Surface-only, Observation-only, combined detached/offline analysis, reference failures, Task/Session/Target binding and source Evidence preservation without a new Frida Script.
- `test_candidate_analysis_task_contract_matches_json_schema` and the Hermes submission test — additive TaskType and existing-tool integration.

Run the focused offline tests with:

```bash
uv run pytest tests/unit/test_intent_candidate_analysis.py \
  tests/unit/test_phase2_contracts.py \
  tests/unit/test_hermes_plugin.py \
  tests/integration/test_runtime_api.py -q
```

The analysis Task accepts only successful, same-Session/target Surface and Observation Task IDs. It uses persisted results with `refresh=False`, does not require Attach, and produces `task://<analysis-task>/result` plus upstream Task/Script Evidence refs. No plan is an execution script, and no active Intent dispatch is introduced. This stage has no new Live requirement; offline or previous Live evidence must not be reported as a new Live PASS. See `docs/phase3b_intent_candidate_analysis.md` for the implementation report and examples, `docs/phase3b_intent_candidate_analysis_review_fix.md` for the capacity, ambiguity and Plan truncation review fixes, and `docs/phase3b_intent_candidate_analysis_review_fix_2.md` for the Surface aggregation capacity fix.

## Phase 3C Intent validation orchestration

Phase 3C adds Python-constrained Decision, Proposal, Runtime orchestration, and Result Evaluation over persisted Candidate Analysis:

- `test_intent_decision_engine.py` — unique acceptance, ambiguous/unmatched/insufficient/blocked/low-confidence cases, missing plan/target/Evidence, and invalid/conflicting/unavailable LLM suggestions.
- `test_intent_orchestration.py` — Proposal binding, attached/offline preflight, submission and result failures, duplicate/concurrent idempotency, source Evidence validation, schema parity, and delivery/business outcome separation.
- `test_task_manager.py` — real TaskManager compare-and-reuse and concurrent idempotent submission.
- `test_runtime_api.py` — FastAPI PREPARE/SUBMIT/EVALUATE, attached Observation, offline detached Analysis, and duplicate submission after Detach.
- `test_hermes_plugin.py` — selector-only forwarding, schema validation, and Skill workflow consistency. Phase 3D-1 recovery adds six Active Validation tools for a current total of 25.

Run the focused suites with:

```bash
uv run pytest tests/unit/test_intent_decision_engine.py \
  tests/unit/test_intent_orchestration.py \
  tests/unit/test_task_manager.py \
  tests/unit/test_hermes_plugin.py \
  tests/integration/test_runtime_api.py -q
```

Only existing passive `INTENT_RUNTIME_OBSERVATION` and offline `INTENT_CANDIDATE_ANALYSIS` can be proposed. PREPARE/SUBMIT uses fresh TaskValidator preflight for new Observation Tasks; existing Tasks are reused before attachment checks. Offline Analysis uses `refresh=False`. No active Intent dispatch, component launch, fuzzing, or business-impact validation is introduced. See `docs/phase3c_intent_orchestration.md` for the architecture, exact results, and current limitations.

## Phase 3D-1 Active Validation Framework

Phase 3D-1 adds one explicitly authorized `RUNTIME_PROBE` Capability over the existing `FRIDA_SCRIPT_EXECUTE` Task lifecycle. It does not dispatch Intents, launch components, fuzz Deep Links, mutate business state, or execute arbitrary Active Validation Scripts. The probe validates authorization, Target/process identity, registered Artifact/hash, Execution Policy, Task/Execution/Evidence binding, cancellation, timeout, and idempotency.

- `test_active_validation_contracts.py` — strict request/policy/authorization/Artifact models, secret-safe Token handling, server hash verification, and ten JSON Schema parity checks.
- `test_active_validation_hermes.py` — six-tool forwarding, opaque Token requirements, unknown Capability/action rejection, and Skill consistency.
- `test_operator_console_wiring.py` — lazy ASGI construction and exact CLI app/service/store identity.
- `test_active_validation_api.py` — missing/expired/destructive authorization and one complete, idempotent execution/Evidence chain.
- `test_active_validation_governance.py` — Package/Device/Session/Plan/process binding, detached sessions, direct TaskManager bypass attempts, size/action/payload/retry/access limits, unregistered/tampered Scripts, worker revalidation, timeout, and cancellation.
- `test_active_validation_evidence.py` — missing Execution ID, Script hash mismatch, cross-Task Observation, cross-Session Evidence, unrelated refs, missing probe, failed partial Evidence, and Candidate/Plan membership.
- `test_active_validation_operator_approval.py` — real PTY Operator approval, forged/cross-context/replayed Tokens, concurrent consumption, immutable authorization, missing grants, headless/confirmation/write-failure handling, and Token secret hygiene.
- `test_active_validation_recovery_ttl.py` — exact/over-max TTL, malformed expiry, original-lifetime tampering, Worker expiry/window checks, persistence failure, and restart/legacy behavior.
- `test_active_validation_review_followup.py` — non-mutating failed approvals, cross-validation expired-token isolation, headless error precedence, issue/consume Plan guards, and stale cancel/status retries.
- `test_operator_console_lifecycle.py` — raw-mode PTY command loops, overlong input recovery, Operator revoke/replacement, Token write timeout/close, consumed-grant irreversibility, and startup rollback.

```bash
uv run pytest -q \
  tests/unit/test_active_validation_contracts.py \
  tests/unit/test_active_validation_hermes.py \
  tests/unit/test_operator_console_wiring.py \
  tests/integration/test_active_validation_api.py \
  tests/integration/test_active_validation_governance.py \
  tests/integration/test_active_validation_evidence.py \
  tests/integration/test_active_validation_operator_approval.py \
  tests/integration/test_active_validation_recovery_ttl.py \
  tests/integration/test_active_validation_review_followup.py \
  tests/integration/test_operator_console_lifecycle.py
```

Integration uses real FastAPI routing, TaskValidator, TaskManager, ScriptExecutor, JSON persistence, ScriptEvidence, and an OS pseudo-terminal for the actual Operator console, with deterministic Frida adapter fakes. These tests are not real Android Live evidence. No Phase 3D-1 real-device active probe has been run unless a separate explicitly authorized Live result is reported. See `docs/phase3d1_active_validation.md` for the original architecture and `docs/phase3d1_recovery_approval_ttl.md` for the current trusted approval/TTL controls and verification.

## Full verification

```bash
uv sync
uv run python -m compileall -q android_runtime hermes scripts
uv run python scripts/export_contracts.py
uv run pytest -q
uv run python scripts/check_environment.py
hermes plugins doctor hermes/plugin/android_runtime --ci
node --check tests/unit/webview_bridge_harness.cjs
node --check tests/unit/intent_observation_harness.cjs
```

`uv run pytest -q` skips Live tests when their explicit live variables are absent. The environment checker is independent and will fail if no ready device exists; it does not treat a skipped Live test as environmental readiness.

## Evidence integrity

- Unit/Integration claims come from Pytest exit status and counts.
- Live claims come from the real-device test plus its structured evidence file.
- Hermes claims require actual Hermes tool invocation and corresponding Runtime API request logs, not merely a loaded Plugin.
- API health alone is not Phase 1 completion evidence.
- Frida Server version remains `null` when not exposed; no version is inferred from the Client.
- Sensitive device identifiers should be masked in published reports. Local evidence remains Git-ignored and should be handled as private operational data.

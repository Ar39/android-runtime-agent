---
name: android-runtime-testing
description: Discover Android devices, explicitly select a running app, manage Runtime Sessions and Tasks, generate governed Frida Scripts, and interpret structured runtime evidence without inventing vulnerability findings.
version: 0.4.0
metadata:
  hermes:
    tags: [android, runtime, adb, frida, recon, dynamic-hook, evidence]
    requires_tools: [android_runtime_status, android_list_devices, android_attach_session, android_runtime_recon, android_submit_runtime_task, android_execute_frida_script]
---

# Android Runtime Foundation and Governed Tasks

Use this Skill only for authorized runtime reconnaissance and testing of an app the user has explicitly selected. Phase 1 provides environment discovery, process identification, Frida compatibility checks, connection-only Attach, Observation collection, and cleanup. Phase 2 adds governed Runtime Tasks and dynamic Frida JavaScript execution with identity/policy validation, monitoring, stop handling, and evidence. It does not provide a sandbox, automatic vulnerability verdicts, or permission to exceed the authorized target.

## Required discovery workflow

1. Call `android_runtime_status` with no arguments. Distinguish API health from environment readiness: a running API does not imply that ADB, a device, or Frida Server is ready.
2. Call `android_list_devices`. Never pick a device silently. If no ready device exists, report the exact state. If multiple devices exist, ask the user which serial to use.
3. Call `android_get_device_info` with the explicit `device_serial`. Review Android version, device state, Frida reachability, compatibility, and collection errors.
4. Call `android_list_running_apps` for that same serial. This lists running candidates only; it is not permission to target every app. Ask the user to select a `package_name`, and use the PID/process name associated with that package on the same device.
5. Call `android_attach_session` with exactly `device_serial`, `package_name`, and `pid`. Alternatively, use only a previously created, unattached `session_id`. Never mix the two forms. Attach establishes a Frida connection only; it does not itself load a Script.
6. Preserve the complete Session response. Its `device_serial`, `package_name`, `process_name`, `pid`, and `process_identity` form the required Task target. Never replace them with a newly guessed process.
7. Always call `android_detach_session` when all Tasks and Scripts are finished. Verify `CLOSED` or report the structured cleanup error. A Detach error is not proof of cleanup; check status and retain the binding for retry.

## Runtime Task workflow

Use `android_submit_runtime_task` only for these ordinary Task types:

- `DEVICE_INFO`
- `APP_PROCESS_LIST`
- `APP_PROCESS_INFO`
- `RUNTIME_OBSERVATION`
- `APP_RUNTIME_ATTACH`
- `APP_RUNTIME_DETACH`
- `INTENT_SURFACE_DISCOVERY`
- `INTENT_RUNTIME_OBSERVATION`
- `INTENT_CANDIDATE_ANALYSIS`

Pass the exact Session target and only parameters defined for that Task type. Query `android_get_runtime_task` until the Task reaches an actual result state. Use `android_get_task_observations` for normalized runtime evidence.

### Read-only Intent and Deep Link discovery

For an explicitly selected Session target, submit `INTENT_SURFACE_DISCOVERY` with only its documented parameters. This is a read-only Package Manager operation and does not require Frida Attach; do not Attach solely for this Task. Poll `android_get_runtime_task` until `SUCCEEDED`, `FAILED`, `TIMED_OUT`, `CANCELLED`, or `STOP_UNCONFIRMED`, then call `android_get_task_observations` and preserve every Observation/Evidence reference.

The result is declaration evidence, not runtime-verified reachability. `exported`, runtime delivery, caller identity, and sensitive impact remain unverified when their fields are `null` or the Route is `runtime_unverified`. A missing permission value is not proof of missing protection. Do not replace this Task with arbitrary ADB commands or treat an exported/filter declaration as a vulnerability.

### Passive runtime Intent observation

Use an ATTACHED Session and submit `INTENT_RUNTIME_OBSERVATION` with a bounded `observation_window_seconds`. Optionally set `surface_task_id` to a successful `INTENT_SURFACE_DISCOVERY` Task from the same Session/target. Poll `android_get_runtime_task` to a terminal state, then use `android_get_task_observations` and `android_get_script_evidence` for the actual events and Evidence references.

This Task is passive: it never dispatches an Intent, starts a component, performs Deep Link fuzzing, or invokes a business method for side effects. `intent_monitor_ready` records Hook coverage and unavailable capabilities. `intent_observation` distinguishes Intent creation, send API calls, component delivery/callbacks and current-state snapshots; none alone proves business success or a vulnerability. Missing fields, redacted extras, unknown callers, partial Hook coverage and `runtime_unverified` Surface correlation must remain explicit limitations.

### Offline Intent Candidate Analysis

After one or more successful `INTENT_SURFACE_DISCOVERY` and/or `INTENT_RUNTIME_OBSERVATION` Tasks, submit `INTENT_CANDIDATE_ANALYSIS` with bounded `surface_task_ids` and/or `observation_task_ids`. At least one source is required; every referenced Task must belong to the exact same Session and TaskTarget. Do not submit raw Surface, Observation, Script, or Evidence payloads as a substitute for governed Task references.

This Task is deterministic offline analysis and does not require Attach, a live device, a new Frida Script, or any Intent dispatch. Poll the analysis Task to a terminal state, then query `android_get_task_observations`. Follow each Candidate's `surface_task_ids`, `observation_ids`, and `evidence_refs` back to the original Task and Script Evidence. `matched`, `partial_match`, `unmatched`, `insufficient_evidence`, and Candidate-level `ambiguous` are evidence states, not vulnerability verdicts. SENT and CURRENT_STATE do not prove RECEIVED/PROCESSING or business success.

Validation Plans are non-executable review artifacts and do not execute themselves. Exported/Deep Link facts, unknown permissions, missing destinations, and incomplete Evidence remain explicit; no plan may directly start a component, mutate an Intent, or trigger payment, deletion, publication, transfer, or account changes. Optional narrative suggestions must contain only narrative text and safe review steps; Python controls correlation, facts, risk, status, and Evidence. Never use an LLM suggestion to turn UNKNOWN into CONFIRMED. Phase 3D-1 can bind a READY Plan to an explicitly authorized framework probe, but it does not execute the Plan's Intent test steps automatically.

### Intent validation orchestration

After the Candidate Analysis Task reaches `SUCCEEDED`, call `android_orchestrate_intent_validation` with `operation=PREPARE`, its `analysis_task_id`, `candidate_id`, and optionally `validation_plan_id`. Read the Python Decision and Proposal rather than choosing a task yourself. The response binds the original Session and exact TaskTarget; do not supply a replacement target, package, Evidence refs, task parameters, or Proposal JSON.

Submit only when the Decision is `ACCEPT_FOR_VALIDATION` and the Proposal is `READY`, by calling the same tool with `operation=SUBMIT` and the selectors plus `proposal_id`. The only supported downstream TaskTypes are passive `INTENT_RUNTIME_OBSERVATION` and offline `INTENT_CANDIDATE_ANALYSIS`. Observation still requires a fresh ATTACHED Session and process identity; offline Analysis can use persisted Evidence after Detach. Active dispatch, component launch, fuzzing, permission bypass, and business-impact validation are BLOCKED.

Poll with `operation=EVALUATE` using the same selectors and `proposal_id`. Repeated SUBMIT/EVALUATE uses the deterministic Proposal and Runtime Task IDs; do not create another Task on retry. A completed Task or an `INVOCATION_SENT` event does not prove `DESTINATION_RECEIVED`, and RECEIVED/PROCESSING does not prove a vulnerability or business success. `security_outcome` and `business_outcome_verified` must remain conservative unless independent impact Evidence exists. Follow the Evaluation's `source_task_ids`, Observation IDs, and Evidence refs back to the original Tasks and Script Evidence.

Optional PREPARE suggestions may contain only `decision` and `reasoning`. A conflicting, malformed, or unavailable LLM suggestion cannot authorize execution or change Python's target, Decision, TaskType, or Evidence. If a Proposal is BLOCKED or FAILED, preserve its `failure_reason` and collect the missing Evidence instead of retrying blindly.

### Phase 3D-3 InsecureShop delivery and WebView observation

Use the same six Active Validation tools and controlling-TTY console workflow as below. Only a READY `INSTALLED_APP_OBSERVATION_ONLY` plan for the actually installed `com.insecureshop` target can request `INTENT_DELIVERY_PROBE`. Supply the three persisted selectors and validation type only; do not supply an action payload or use a custom Script. Python rediscovers the device APK hash and derives the Activity, action, categories and URI from Manifest Evidence. Implicit Deep Links use the Android Resolver without a Component or Package override. Request and forward approval for this capability only. Read `execution.intent` from status. Resolver match, SENT, Activity RECEIVED and WebView method invocation are separate states; hook installation is not invocation and `loadUrl` is not successful page loading or a vulnerability. Missing observations are INSUFFICIENT_EVIDENCE. Only post-Dispatch `TARGET_ACTIVITY_OBSERVED` WebView events are target Activity evidence; process-level, ambiguous, unattributed and pre-Dispatch events are not. Stop on ambiguity, refusal, Target/APK/Session changes, cancellation or timeout.

### Phase 3D-1 explicitly authorized Active Validation

Phase 3D-1 adds only the governed `RUNTIME_PROBE` capability. It emits one runtime message through the existing Frida Task/Script lifecycle and does not dispatch Intents, start components, mutate app business state, access files/network, or execute the Validation Plan's Intent test steps. It proves the authorization and execution chain, not a vulnerability.

1. Call `android_prepare_active_validation` with the successful Candidate Analysis Task ID, Candidate ID, Validation Plan ID, `RUNTIME_PROBE`, bounded execution policy, and one bounded action. The target and registered Script Artifact are derived by Python. You cannot provide another target, arbitrary Script source, or Script Hash.
2. Call `android_request_active_validation_approval` with the Validation ID and an unexpired timezone-aware `expires_at` no more than 10 minutes in the future. Python derives and returns the non-secret approval context; this response is not an Approval Token. Repeating the identical request is idempotent. A different live expiry is a conflict: ask the Operator to revoke the existing request rather than trying to extend or replace it through Agent parameters.
3. Ask the human Operator to review that exact context in the Runtime process's controlling-TTY console and run `approve APR_...`. The Operator must type the displayed request-specific confirmation. Only that trusted console can generate the one-time 43-character Approval Token. To cancel or replace a pending or issued-but-unconsumed request, the Operator can run `revoke APR_...`; there is no Agent revoke tool and consumed grants cannot be revoked. Never generate, derive, hardcode, or fabricate a Token, and never treat `EXPLICIT_HUMAN_APPROVAL`, an approval reference, localhost, or an API path as proof of approval.
4. Only after the human supplies the resulting Token, call `android_authorize_active_validation` with the exact Validation ID, `ACTIVE_VALIDATION`, exactly the approved Capabilities, the same `expires_at`, and `approval_token`. READ_ONLY/PASSIVE_OBSERVATION cannot authorize this active probe, and DESTRUCTIVE_ACTION is rejected. A Token is single-use and bound to its Validation, Target, Session, Candidate, Plan, Capabilities, Script Hash, and expiry.
5. Call `android_submit_active_validation`. A new execution requires a fresh ATTACHED Session and matching device/package/PID/process identity. Authorization, consumed Operator grant, and Artifact registration are checked again inside TaskValidator. The Runtime caps Task timeout by the authorization window and generates the Execution ID.
6. Poll `android_get_active_validation_status`. Repeating SUBMIT with the same Validation ID reuses its deterministic Runtime Task and Execution ID; it does not create another Script. Use `android_cancel_active_validation` when needed and preserve the actual Task/Script status and `operation_may_still_be_running`.

Only `COMPLETED` plus `evidence_chain_status=COMPLETE` means the governed probe chain completed. Missing Execution IDs, mismatched Script hashes, cross-Task/Session Observations, cancellation, timeout, and partial Evidence produce FAILED/CANCELLED with INSUFFICIENT_EVIDENCE or NEEDS_REVIEW. `security_outcome` remains NOT_EVALUATED and `business_outcome_verified` remains false; no vulnerability or business impact is inferred.

Use `APP_RUNTIME_ATTACH` and `APP_RUNTIME_DETACH` when the Task lifecycle should own Attach/Detach; use the Phase 1 tools when managing the Session directly. Do not issue conflicting lifecycle operations concurrently on one Session.

`FRIDA_SCRIPT_STOP` is also available through the Runtime Task API, but `android_stop_script_execution` is the direct control-plane tool for stopping a known execution. Stop operations do not wait for the Session's ordinary execution lock.

## Dynamic Frida Script generation

Hermes may generate complete Frida JavaScript based on the user's authorized goal, current App metadata, previous Observations, discovered classes/methods/exports, and the current plan. Generation is separate from execution: submit the source only through `android_execute_frida_script`. The Runtime computes `script_hash`; never supply a hash or call a lower-level Frida API.

Required submission fields:

- exact `session_id` and Session `target`, including `process_identity`;
- complete `source` and a bounded, factual `purpose`;
- a positive `script_version`; capability labels are optional audit metadata;
- a reasonable `timeout` and optional `expected_observations`/`metadata`.

Capability labels are for authorization, audit, and risk classification only. They do not restrict actual JavaScript privileges. Static checks and Frida compilation are not a sandbox, and output limits do not provide CPU or memory isolation.

### Frida 17 runtime notes

- The Runtime composes trusted `frida-java-bridge` code from the installed `frida-tools` package when `JAVA_HOOK` is declared. Do not use `require('frida-java-bridge')` or any other external module loader; module loading is prohibited.
- Original LLM source and its hash are preserved separately from the composed execution bundle, its hash, and the Bridge version/hash.
- For global Native exports on Frida 17.31, use `Module.getGlobalExportByName(...)`. Do not assume older static `Module.getExportByName(...)` examples are valid on the installed runtime.
- `NativeFunction`, `SystemFunction`, `NativeCallback`, Memory writes/patches, Interceptor mutation, and File/Network operations are allowed for dynamically generated testing Scripts. Declare the corresponding audit capabilities and rely on Runtime timeout/output limits and durable Evidence.

### Minimal safe Java example

```javascript
Java.perform(function () {
  var StringClass = Java.use("java.lang.String");
  StringClass.length.implementation = function () {
    var result = this.length();
    send({type: "java_hook", method: "String.length", return_value: result});
    return result;
  };
  StringClass.$new("phase2").length();
  send({type: "runtime_task_complete"});
});
```

This example observes a return value and calls the original method. It is not a vulnerability test or a template restriction; Hermes may generate different authorized Java/Native hooks when justified by evidence.

### Minimal Native observation example

```javascript
Interceptor.attach(Module.getGlobalExportByName("getpid"), {
  onEnter(args) {
    send({type: "native_hook", export_name: "getpid"});
  }
});
```

A loaded Native Hook without a matching invocation is not a successful Native observation. Report `NOT RUN` or `BLOCKED` when no suitable export/trigger or actual runtime message exists.

## Task and Script status handling

- `PENDING`, `VALIDATING`, and `RUNNING` are not completion evidence.
- `SUCCEEDED` means the registered Task handler completed; it does not prove a vulnerability.
- `FAILED` may still contain valid Observations and Evidence; preserve and interpret them.
- `TIMED_OUT` means the deadline occurred. Check `operation_may_still_be_running` and Script status to learn whether cleanup actually finished.
- `CANCEL_REQUESTED` is only a request. `CANCELLED` is recorded after the worker reaches its cancellation result.
- `STOP_UNCONFIRMED` means stop/unload could not be confirmed. Do not report the Script as stopped; query again or retry stop after checking state.
- Script states `SCRIPT_READY`, `SCRIPT_RUNNING`, `SCRIPT_STOP_REQUESTED`, `SCRIPT_STOPPED`, `SCRIPT_COMPLETED`, `SCRIPT_FAILED`, `SCRIPT_TIMED_OUT`, and `SCRIPT_STOP_UNCONFIRMED` describe different facts and must not be collapsed into success/failure text.
- If a Phase 1 Attach/Detach request returns `REQUEST_TIMEOUT` with `operation_may_still_be_running=true`, do not retry blindly: poll the supplied Session URL and report the committed state.

## Observations and Evidence

- `session_status` is the Session lifecycle state at collection time. `runtime.frida_attached` is a separate attachment check: `true` only when both process identity and the Frida attachment were verified, `false` when detachment is confirmed, and `null` when unconfirmed.
- A failed `process.identity_verified` check always makes `runtime.frida_attached` unknown (`null`), even if a detached event is delayed.
- Frida `send()` messages become `FRIDA_MESSAGE` Observations with `RUNTIME_REPORTED` confidence. They are direct script reports, not automatically verified vulnerabilities.
- `script_id`, `script_version`, `execution_id`, `task_id`, `session_id`, target identity, original source hash, execution bundle hash, validation result, timestamps, status, messages, errors, and observation refs must remain linked.
- Use `android_get_script_execution` for current state and `android_get_script_evidence` for the auditable record. Use `android_stop_script_execution` before Detach if a Script is still active.
- `frida_server_version`, `logcat`, and other unknown values remain `null`; never fill gaps with guesses.
- Read every item in `collection_errors`. Partial evidence can be useful, but its missing verification must be stated.
- LLM analysis must remain an analysis hypothesis unless it is independently supported by collected runtime evidence. Do not create a vulnerability verdict from capability labels or generated source alone.

## Diagnosing failures

- **Device/environment issue:** `ADB_NOT_INSTALLED`, `DEVICE_NOT_FOUND`, `DEVICE_OFFLINE`, `DEVICE_UNAUTHORIZED`, `FRIDA_SERVER_UNAVAILABLE`, and `FRIDA_VERSION_INCOMPATIBLE` concern the environment or connection. Do not relabel them as app defects.
- **App/process selection issue:** `APP_PROCESS_NOT_FOUND`, `MULTIPLE_APP_PROCESSES`, `PROCESS_IDENTITY_MISMATCH`, and `PROCESS_IDENTITY_UNAVAILABLE` concern the selected identity. Return to the running-app list and require an explicit current PID/identity; never silently inherit a new PID.
- **Task/Script validation issue:** unknown Task types/parameters, `JAVASCRIPT_SYNTAX`, policy rejection, `SESSION_NOT_ATTACHED`, `FRIDA_ATTACHMENT_MISMATCH`, and target mismatches require corrected input, not repeated blind retries.
- **Session lifecycle issue:** `SESSION_NOT_FOUND`, `SESSION_INVALID_STATE`, and recovered `DISCONNECTED` states require a new session or corrected identifier.
- **Plugin/API issue:** `RUNTIME_UNREACHABLE`, `REQUEST_TIMEOUT`, and `INVALID_RUNTIME_RESPONSE` do not prove anything about the app. Start or inspect the local Runtime Engine first.
- A `retryable` error only means the same operation may be retried after the stated condition changes. Respect validation and authorization errors without repeated retries.

## Evidence limits and prohibitions

When evidence is insufficient, say exactly what is missing and which check failed. Do not fabricate device properties, process information, Frida versions, attachments, observations, Native hits, Task results, or live-device results.

Do not use general shell tools to bypass these governed tools. Do not execute arbitrary ADB commands, install/upgrade/start Frida Server, Root a device, install APKs, change device settings, perform unauthorized persistence/file/network/system operations, bypass anti-debugging/Root detection/certificate pinning/device security controls, read unrelated apps' private data, or perform destructive testing. Dynamic Scripts are permitted only within the documented target, policy, monitoring, and evidence boundaries.

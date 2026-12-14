# Runtime API Reference

Base URL: `http://127.0.0.1:8765`

All success responses are JSON objects. Unknown optional values are emitted as `null`. Validation and operation failures use the same error shape; there are no shell, arbitrary command, or ungoverned Frida Script endpoints.

## Endpoints

| Method | Path | Purpose | Success |
|---|---|---|---|
| GET | `/health` | Runtime service, ADB/Frida Client, and device-count status | 200 |
| GET | `/api/v1/devices` | List every ADB-visible device; no implicit selection | 200 |
| GET | `/api/v1/devices/{serial}` | Device/Android/Frida information for an explicit serial | 200 |
| GET | `/api/v1/devices/{serial}/apps/running` | Running app process candidates on that serial | 200 |
| POST | `/api/v1/sessions` | Create and bind a Runtime Session | 201 |
| GET | `/api/v1/sessions/{session_id}` | Read and reconcile Session state | 200 |
| POST | `/api/v1/sessions/{session_id}/attach` | Attach the server-bound process without Scripts | 200 |
| POST | `/api/v1/sessions/{session_id}/detach` | Detach and close/clean up the Session | 200 |
| GET | `/api/v1/sessions/{session_id}/observation` | Collect a fresh structured Observation | 200 |

## Runtime Task and Script endpoints

| Method | Path | Purpose | Success |
|---|---|---|---|
| GET | `/api/v1/task-types` | List the eleven registered Task types and independent parameter Schemas | 200 |
| POST | `/api/v1/tasks` | Submit an ordinary or governed dynamic-Script Runtime Task | 202 |
| GET | `/api/v1/tasks/{task_id}` | Query actual Task status, result, Observations, errors, and Evidence links | 200 |
| POST | `/api/v1/tasks/{task_id}/cancel` | Request cancellation and return the current actual state | 200 |
| GET | `/api/v1/tasks/{task_id}/observations` | Get normalized Task Observations | 200 |
| POST | `/api/v1/intents/validation/orchestration` | Prepare, submit, or evaluate a Python-governed Intent validation Proposal through existing Runtime Tasks | 200 |
| POST | `/api/v1/active-validations/prepare` | Bind a persisted Candidate/READY Plan to a governed Active Validation probe | 201 |
| POST | `/api/v1/active-validations/{validation_id}/approval-request` | Derive a non-secret approval context for human review; never issue a Token over HTTP | 200 |
| POST | `/api/v1/active-validations/{validation_id}/authorize` | Atomically consume a trusted one-time Operator Token and create bounded authorization | 200 |
| POST | `/api/v1/active-validations/{validation_id}/submit` | Authorize/revalidate and submit through existing TaskValidator/TaskManager | 202 |
| GET | `/api/v1/active-validations/{validation_id}` | Get actual Validation/Task/Script status and bound Evidence | 200 |
| POST | `/api/v1/active-validations/{validation_id}/cancel` | Request cancellation and retain partial Evidence status | 200 |
| GET | `/api/v1/script-executions/{execution_id}` | Query Script validation/load/run/stop state | 200 |
| POST | `/api/v1/script-executions/{execution_id}/stop` | Request unload and return stopped or stop-unconfirmed state | 200 |
| GET | `/api/v1/script-executions/{execution_id}/evidence` | Get source/version/target/message Evidence | 200 |
| POST | `/api/v1/webview/tests` | Plan and execute an authorized WebView runtime security test through governed Runtime Tasks | 200 |
| GET | `/api/v1/webview/tests/{test_run_id}` | Get a persisted WebView report, Findings, Evidence refs, skipped tests, and limitations | 200 |

Task submission is asynchronous and returns `PENDING`; Script Task submission also returns a stable `script_execution_id`. Before the worker creates its record, the status endpoint can return `SCRIPT_CREATED` rather than a transient 404. Dynamic source is accepted only inside `FRIDA_SCRIPT_EXECUTE` Task parameters—there is no alternate raw Frida execution route.

The Intent orchestration endpoint accepts only analysis/candidate/plan/proposal selectors. It rebuilds deterministic Proposals from persisted Candidate Analysis results and uses existing Runtime Tasks, never client-provided targets or arbitrary execution parameters. Repeated SUBMIT/EVALUATE reuses the deterministic Runtime Task when its definition matches; a same-ID definition conflict is rejected. Observation requires fresh ATTACHED preflight, while offline Candidate Analysis uses persisted Evidence after Detach. Task or Proposal completion does not prove a vulnerability or business outcome.

The Active Validation API derives the Target from a canonical Candidate Analysis Task; clients cannot supply a replacement Target, Script source, or Script Hash. Phase 3D-1 registers only `RUNTIME_PROBE`, which emits one runtime message and performs no Intent dispatch, component launch, file/network access, or business-state mutation.

Authorization requires a one-time Token issued only by the Runtime controlling-TTY Operator console. The approval-request endpoint returns a non-secret context, never a Token or digest. The authorize endpoint validates Token authenticity, exact Validation/Target/Session/Candidate/Plan/Capability/Script Hash/expiry binding, and single consumption. Legacy `confirmation` and `approval_reference` fields are compatibility-only and never establish approval. `localhost`, route names, and `operator_approved` are not identity credentials.

Authorization expiry must be UTC-aware, in the future, and no more than 600 seconds from issuance; the original lifetime is checked again at submit/preflight/worker boundaries. The worker also requires the matching process-local consumed grant and enough remaining window for the complete Task timeout. Candidate/Plan/Artifact binding is revalidated at approval request, Token issue/activation, and consumption. Failed approval attempts do not terminally mutate a Pending Validation; an expired Token or an Operator `revoke APR_...` permits a fresh approval flow. Approval is unavailable and fails closed when no trusted TTY exists. Token/grant state is process-local and is not restored as execution authority after restart. See [Trusted Operator Approval recovery](phase3d1_recovery_approval_ttl.md).

Submission uses deterministic Runtime Task IDs and the existing atomic idempotent TaskManager path, so one Validation ID has one Execution ID. Actual Task/Script cancellation, timeout, STOP_UNCONFIRMED, and `operation_may_still_be_running` are preserved. `COMPLETED` additionally requires `evidence_chain_status=COMPLETE`: canonical Task/Script Evidence and exactly one probe Observation must match the Validation, Target, Session, Script Execution, and Script Hash. Partial or mismatched Evidence yields FAILED/CANCELLED with INSUFFICIENT_EVIDENCE or NEEDS_REVIEW. Probe completion still reports `security_outcome=NOT_EVALUATED` and `business_outcome_verified=false`; it is not a vulnerability verdict.

Task and Script results include `operation_may_still_be_running` where appropriate. `TIMED_OUT` does not itself prove cleanup, `STOP_UNCONFIRMED` does not prove stop, and Task failure does not close the Session. Evidence exposes controlled `script://.../source` and `script://.../execution-source` references rather than host filesystem paths.

Normative contracts:

- `contracts/runtime_task.schema.json` — a `oneOf` union with independent parameter Schemas for all eleven Task types.
- `contracts/intent_candidate.schema.json` — offline Candidate and provenance.
- `contracts/intent_risk_assessment.schema.json` — deterministic risk reasons, confidence and missing evidence.
- `contracts/intent_validation_plan.schema.json` — non-executable validation plans and safety constraints.
- `contracts/intent_candidate_analysis.schema.json` — bound Candidate/Plan analysis results.
- `contracts/intent_agent_decision.schema.json` — Python-constrained Agent Decision.
- `contracts/intent_task_proposal.schema.json` — existing-Task Proposal and deterministic identity.
- `contracts/intent_validation_evaluation.schema.json` — delivery, security, and business-outcome evaluation.
- `contracts/intent_orchestration.schema.json` — PREPARE/SUBMIT/EVALUATE selectors.
- `contracts/intent_orchestration_response.schema.json` — Decision, Proposal, TaskResult, and Evaluation response.
- `contracts/frida_script.schema.json` — original LLM source and server-computed `script_hash`.
- `contracts/runtime_observation.schema.json` — Phase 1 Observation plus the current process identity fields.
- `contracts/webview_test_input.schema.json` — exact WebView target, scope, constraints, and optional complete custom Frida Scripts.
- `contracts/webview_finding.schema.json` — severity/confidence/validation status plus required Observation and Evidence references.
- `contracts/webview_test_report.schema.json` — plan, execution summary, Observations, Findings, skipped tests, and limitations.
- `contracts/active_validation.schema.json` — Python-controlled Active Validation lifecycle, Target binding, authorization, policy, Artifact, and Evidence refs.
- `contracts/active_validation_prepare.schema.json` — Candidate/Plan selectors, bounded probe actions, and Execution Policy.
- `contracts/active_validation_approval_request.schema.json` — requested timezone-aware approval expiry only.
- `contracts/active_validation_approval_request_view.schema.json` — non-secret, server-derived approval context; no Token or digest.
- `contracts/active_validation_authorization_request.schema.json` — Capability set, expiry, and write-only one-time Operator Token; legacy assertions are non-authoritative.
- `contracts/active_authorization.schema.json` — server-generated authorization record bound to Target/Session/Plan/process identity.
- `contracts/active_execution_policy.schema.json` — timeout, size/action/retry limits, Capabilities, and access switches.
- `contracts/active_script_artifact.schema.json` — registered server-owned source, hash, Target, Capability, and Execution binding.
- `contracts/active_validation_result.schema.json` — actual Task/Script/Execution status and Evidence-chain result.
- `contracts/active_validation_response.schema.json` — Validation record, Execution result, and actual Runtime TaskResult.

## Create Session

Request:

```json
{
  "device_serial": "emulator-5554",
  "package_name": "com.example.app",
  "pid": 1234
}
```

- `device_serial`: 1–128 characters from the explicit serial allowlist.
- `package_name`: qualified Java/Android package name, maximum 255 characters.
- `pid`: optional integer 1–4194304. It may be omitted only when the package has exactly one running process. Multiple candidates produce `MULTIPLE_APP_PROCESSES`.
- Additional properties are rejected.

The server checks the current device and package/PID/process identity. It does not trust a later client-supplied PID because Attach/Detach/Observation accept only the Session ID.

## Uniform error response

```json
{
  "error_code": "PROCESS_IDENTITY_MISMATCH",
  "error_message": "The requested PID does not belong to the selected package",
  "retryable": false,
  "context": {
    "device_serial": "emulator-5554",
    "package_name": "com.example.app",
    "pid": 9999,
    "actual_process_name": "com.other.app"
  }
}
```

`retryable` does not mean an invalid request should be retried unchanged. It indicates whether the same operation may succeed after the stated transient condition changes.

Common status/code mappings:

| HTTP | Example codes |
|---|---|
| 404 | `DEVICE_NOT_FOUND`, `APP_PROCESS_NOT_FOUND`, `SESSION_NOT_FOUND` |
| 409 | `MULTIPLE_APP_PROCESSES`, `PROCESS_IDENTITY_MISMATCH`, `SESSION_INVALID_STATE`, `FRIDA_VERSION_INCOMPATIBLE`, `ACTIVE_APPROVAL_TOKEN_REPLAYED`, `ACTIVE_APPROVAL_REQUEST_CONFLICT`, `ACTIVE_AUTHORIZATION_IMMUTABLE` |
| 422 | `SCHEMA_VALIDATION_ERROR`, `INVALID_ARGUMENT`, `ADB_COMMAND_UNSUPPORTED`, `ACTIVE_CAPABILITY_UNSUPPORTED`, `ACTIVE_PAYLOAD_LIMIT_EXCEEDED`, `ACTIVE_SCRIPT_SIZE_EXCEEDED` |
| 403 | `FRIDA_PERMISSION_DENIED`, `ACTIVE_AUTHORIZATION_REQUIRED`, `ACTIVE_AUTHORIZATION_EXPIRED`, `ACTIVE_AUTHORIZATION_TTL_EXCEEDED`, `ACTIVE_AUTHORIZATION_BINDING_MISMATCH`, `ACTIVE_APPROVAL_TOKEN_INVALID`, `ACTIVE_APPROVAL_GRANT_UNAVAILABLE`, `ACTIVE_AUTHORIZATION_PROVENANCE_INVALID`, `ACTIVE_DESTRUCTIVE_FORBIDDEN` |
| 503 | `ADB_NOT_INSTALLED`, `FRIDA_SERVER_UNAVAILABLE`, `ACTIVE_OPERATOR_APPROVAL_UNAVAILABLE` |
| 504 | `ADB_TIMEOUT`, `FRIDA_TIMEOUT`, `REQUEST_TIMEOUT` |
| 500 | `INTERNAL_RUNTIME_ERROR`, `INVALID_CONFIGURATION`, `INVALID_SESSION_STATE` |

## Attach/Detach request timeout

FastAPI synchronous routes run in worker threads. `asyncio.wait_for` enforces the HTTP response deadline but **does not cancel the underlying synchronous ADB/Frida operation**. Those operations retain their own independent deadlines.

For an Attach/Detach HTTP deadline, `REQUEST_TIMEOUT` therefore means **operation pending**, not operation failure and not confirmation of success:

```json
{
  "error_code": "REQUEST_TIMEOUT",
  "error_message": "Request deadline exceeded; synchronous attach may still be running. Poll the Runtime Session before any retry; this response is not a final operation result",
  "retryable": false,
  "context": {
    "session_id": "SES_11111111111111111111111111111111",
    "operation": "attach",
    "operation_may_still_be_running": true,
    "poll_url": "/api/v1/sessions/SES_11111111111111111111111111111111"
  }
}
```

Poll the supplied Session URL before retrying. The status operation serializes with the in-flight lifecycle operation and returns its committed state. A completed Attach appears as `ATTACHED`; a successful Detach appears as `CLOSED`. A Detach failure retains its attachment binding for cleanup retry instead of falsely reporting `CLOSED`.

## Observation example

The following is a structural example, not a live-device claim:

```json
{
  "observation_id": "OBS_00000000000000000000000000000000",
  "session_id": "SES_11111111111111111111111111111111",
  "session_status": "ATTACHED",
  "timestamp": "2026-12-02T10:00:00Z",
  "device": {
    "serial": "emulator-5554",
    "model": "Pixel 6 Pro",
    "android_version": "12",
    "state": "device"
  },
  "application": {
    "package_name": "com.example.app",
    "process_name": "com.example.app",
    "pid": 1234,
    "foreground": false
  },
  "process": {
    "pid": 1234,
    "name": "com.example.app",
    "state": "S",
    "running": true,
    "identity_verified": true,
    "process_identity": "pi.v1.example"
  },
  "runtime": {
    "frida_available": true,
    "frida_server_reachable": true,
    "frida_attached": true,
    "frida_client_version": "17.31.0",
    "frida_server_version": null,
    "frida_compatible": null
  },
  "capabilities": {"adb": true, "frida": true, "logcat": null},
  "collection_errors": []
}
```

`session_status` is the Runtime Session's lifecycle state at the end of collection. `runtime.frida_attached` is a separate, independently checked fact about the Frida attachment during this Observation. It is required but nullable: if process identity or attachment state cannot be confirmed, it is `null` and `collection_errors` explains the uncertainty. In particular, an identity failure never produces `frida_attached=true` merely because the Session was previously attached.

The normative schema is `contracts/runtime_observation.schema.json`; regenerate it after contract changes with:

```bash
uv run python scripts/export_contracts.py
```

## Health versus readiness

`GET /health` returning `status: ok` proves the API is running. It does not assert that a device or Frida Server is ready. Inspect `device_count`, `connected_device_count`, component fields, and `collection_errors`, or run `scripts/check_environment.py` for a strict overall readiness verdict.

# Architecture and Security Invariants

## Scope

Phase 1 is a Runtime Foundation for authorized testing of an explicitly selected app on a locally connected Android device. It deliberately excludes vulnerability scanners, exploit logic, autonomous test planning, capability plugins beyond the foundational tools, and Phase 2/3 functionality.

## Component responsibilities

| Component | Responsibility | Must not do |
|---|---|---|
| Hermes Agent | Understand the task, select explicit identifiers with the user, call structured tools, interpret observations | Execute arbitrary ADB/Frida commands through this integration |
| Hermes Plugin | Validate tool arguments and call fixed loopback API routes | Hold device state, make LLM decisions inside Python, expose shell/script execution |
| FastAPI | Strict request/response schemas, uniform errors, request deadlines, server-side Session lookup | Trust a client-supplied replacement PID or listen on non-loopback by default |
| Device Manager | Single business-layer entry point for ADB/Frida device facts | Let other business modules independently select devices |
| ADB Adapter | Fixed read-only subprocess operations with explicit serial and timeout | Root, modify settings, install packages, select a device implicitly |
| Frida Adapter | Server protocol checks, process enumeration, connection-only Attach/Detach and lifecycle callbacks | Create Script, inject Hooks, manage Server installation, bypass protections |
| Runtime Inspector | Correlate installed packages, running processes, foreground app, and Frida attachability | Target every installed app or read private app data |
| Session Manager | Bind identity, enforce transitions, persist/recover state, reconcile disconnects, clean resources | Reuse a Session across devices/apps/PIDs or restore stale Frida handles |
| Observation Contract | Versioned structured point-in-time facts and collection errors | Infer unknown fields or claim vulnerability results |

## ADB command policy

All device commands are built as argument arrays and include `-s <serial>` before the fixed operation. The only device operations are:

- `get-state`, `devices -l`, and `getprop` for device/system metadata;
- `ps -A -o PID=,STAT=,NAME=` for process metadata;
- `pm list packages` for package identifiers;
- `dumpsys activity activities` for foreground Activity metadata.

There is no public adapter method accepting a shell string. External values are never concatenated into shell syntax. Every subprocess uses `stdin=DEVNULL`, captured output, `shell=False`, non-zero exit handling, and a timeout.

## Frida identity and compatibility

Frida device lookup matches the ADB serial exactly. The adapter does not fall back to an arbitrary USB/local device.

Compatibility has two distinct evidence levels:

1. `query_system_parameters()` succeeds, proving basic protocol communication.
2. If the API exposes `frida_version`, it must exactly equal the Client version for `compatible=true`. A mismatch is an error. If it is absent, version and compatibility remain `null` rather than being inferred.

Successful Attach is a separate operational fact. Android Frida process enumeration can return a display label instead of a package process name. ADB is therefore authoritative for package/PID/process identity. A different qualified Frida package name is treated as a conflict; a human-readable label is not. The Session Manager revalidates ADB identity after Attach before marking the Session `ATTACHED`.

No Frida Script object is created anywhere in the implementation.

## Session state model

```text
CREATED → DEVICE_CONNECTED → APP_IDENTIFIED → FRIDA_READY → ATTACHED
                                      ↑              │
                                      └──────────────┘ (Frida temporarily unavailable)
```

From active states:

- device loss/process exit/Frida loss → `DISCONNECTED`;
- identity mismatch or unrecoverable identity failure → `FAILED`;
- explicit Detach and successful cleanup → `CLOSED`.

`DISCONNECTED` and `FAILED` Sessions cannot be reattached as though they were live. They can be closed for cleanup, but a new runtime target requires a new Session. Attach failures retain structured `last_error` and never fabricate `ATTACHED`.

Each Session has a reference-counted lifecycle lock. Attach, Detach, status reconciliation, and Observation collection for the same Session are serialized; the lock and its waiters are tracked and the lock object is removed after the Session is closed and the last user leaves. Different Sessions can proceed independently. The global data lock protects only records and JSON writes and is never held across ADB/Frida calls.

A successful Frida Attach has a local owner until its Session commit succeeds. Post-Attach identity failure, state-transition failure, or persistence failure triggers compensating Detach. If compensation succeeds, the attachment ID is cleared. If it fails, the original error code is preserved, structured `cleanup_error` is added, and the ID remains bound to a non-`CLOSED` Session for retry. Detach failure likewise never fabricates `CLOSED`; confirmed detached events may still complete cleanup.

Each record binds:

- `session_id` and `device_serial`;
- `package_name`, `process_name`, and `pid`;
- verified `android_version` and available Frida version metadata;
- optional live Frida attachment identifier;
- `created_at`, `updated_at`, `status`, and `last_error`.

The Attach API accepts only a Session ID. The target serial/package/PID used by the operation comes from the server-side persisted record.

## Persistence and recovery

The JSON document has `schema_version: 1.0` and a Session array. Writes occur in the same directory with flush, `fsync`, mode `0600`, and atomic replacement. Invalid or unsupported state fails explicitly instead of being silently discarded.

Frida handles are process-local and never persisted. On restoration, an `ATTACHED` record is changed to `DISCONNECTED`, its attachment identifier is removed, and `SESSION_RECOVERED_DISCONNECTED` is recorded. No restored Session is assumed to have a live Frida connection.

## Request deadlines and completion semantics

The HTTP middleware deadline does not cancel FastAPI's synchronous worker thread. ADB and Frida retain independent deadlines and Frida cancellation contexts. For Attach/Detach, a `REQUEST_TIMEOUT` response contains `operation_may_still_be_running=true`, the Session ID, operation name, and a status poll URL. It is explicitly not a final operation result and is not blindly retryable. Polling serializes with the worker and exposes its eventual committed state; no background task queue is introduced.

## Observation semantics

An Observation contains device, application, process, runtime, capabilities, and collection errors. It is newly identified and timestamped on every collection.

- `process.identity_verified` is true only after a fresh package/PID/process match.
- `session_status` is the Session lifecycle state at the end of collection; it is not a substitute for independent attachment verification.
- `runtime.frida_attached` is required but nullable and reflects a fresh Frida status check only when the process identity is verified. Identity failure or an unconfirmable status produces `null`, never an assumed `true`.
- `capabilities.logcat` is `null` in Phase 1 because it was not probed or collected.
- Partial collection is allowed: independent errors are listed and unknown values remain `null`.
- No observation field is a vulnerability verdict.

The source of truth is `android_runtime.models.RuntimeObservation`. `scripts/export_contracts.py` generates `contracts/runtime_observation.schema.json`; tests compare the artifact to the Pydantic schema and validate examples with both Pydantic and JSON Schema.

## Error and logging policy

Expected failures carry `error_code`, `error_message`, `retryable`, `context`, and an internal HTTP status. Validation errors, not-found resources, state conflicts, environment unavailability, and timeouts are distinct.

Error messages/context are bounded and recursively redacted for token/password/secret/API-key/authorization patterns. Traceback content is removed from external error text. Unexpected API exceptions return a generic internal error and are logged by exception type and route, not request secrets. Plugin HTTP errors must be JSON; HTML error pages are never returned as normal tool results.

## Local-only threat boundary

Loopback binding limits network exposure but is not caller identity. The ordinary Runtime API does not use a general transport authentication token; non-loopback binding is rejected, and the Plugin disables proxies/redirects, restricts URLs to loopback HTTP, limits responses to 2 MiB, and requires JSON objects.

ACTIVE_VALIDATION has a separate stronger approval boundary: only the Runtime process's controlling-TTY Operator console can generate a one-time, context-bound Approval Token. Python verifies its digest, exact binding, expiry and atomic single consumption; preflight and the TaskManager worker also require the matching process-local consumed grant. Hermes and ordinary localhost callers can request approval but cannot mint a Token or approve themselves. No TTY means approval is unavailable and fails closed. The single-process/TTY trust and restart limitations are documented in [Phase 3D-1 recovery](phase3d1_recovery_approval_ttl.md).

Installing/enabling a Hermes Plugin is a separate user-consent boundary. The installer refuses to overwrite an existing Plugin and never edits unrelated Hermes settings.

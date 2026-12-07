---
name: android-runtime-testing
description: Discover Android devices, explicitly select a running app, establish and clean up a connection-only Runtime Session, and interpret structured Runtime Observations without vulnerability testing.
version: 0.1.0
metadata:
  hermes:
    tags: [android, runtime, adb, frida, recon]
    requires_tools: [android_runtime_status, android_list_devices, android_attach_session, android_runtime_recon]
---

# Android Runtime Foundation

Use this Skill only for authorized runtime reconnaissance of an app the user has explicitly selected. Phase 1 performs environment discovery, process identification, Frida compatibility checks, connection-only Attach, Observation collection, and cleanup. It does **not** perform vulnerability scanning, exploitation, arbitrary instrumentation, or autonomous test planning.

## Required tool workflow

1. Call `android_runtime_status` with no arguments. Distinguish API health from environment readiness: a running API does not imply that ADB, a device, or Frida Server is ready.
2. Call `android_list_devices`. Never pick a device silently. If no ready device exists, report the exact state. If multiple devices exist, ask the user which serial to use.
3. Call `android_get_device_info` with the explicit `device_serial`. Review Android version, device state, Frida reachability, compatibility, and collection errors.
4. Call `android_list_running_apps` for that same serial. This lists running candidates only; it is not permission to target every app. Ask the user to select a `package_name`, and use the PID/process name associated with that package on the same device.
5. Call `android_attach_session` with exactly `device_serial`, `package_name`, and `pid`. Alternatively, use only a previously created, unattached `session_id`. Never mix the two forms. Attach establishes a Frida connection only; it injects no test Hook.
6. Call `android_get_session_status` and then `android_runtime_recon` with the returned `session_id`. Treat the Observation as point-in-time evidence, not as a vulnerability result. If Attach or Detach returns `REQUEST_TIMEOUT` with `operation_pending=true`, do not retry blindly: poll the supplied Session URL and report the committed state.
7. Always call `android_detach_session` when finished, including after a later recon step fails. Verify `CLOSED` or report the structured cleanup error. A Detach error is not proof of cleanup; retain the Session binding and retry only after checking status. If a session is already `DISCONNECTED` or `FAILED`, do not reuse it for a different PID, package, or device; create a new explicitly bound session.

## Interpreting Observations

- `device`, `application`, and `process` identify the exact observation target.
- `process.identity_verified=true` means the stored PID/process/package binding was rechecked at collection time.
- `session_status` is the Session lifecycle state at collection time. `runtime.frida_attached` is a separate attachment check: `true` only when both process identity and the Frida attachment were verified, `false` when detachment is confirmed, and `null` when the result cannot be confirmed.
- A failed `process.identity_verified` check always makes `runtime.frida_attached` unknown (`null`), even if the Session was previously `ATTACHED` or a detached event is delayed. After Runtime restart, a recovered stale connection must not be treated as attached.
- `capabilities.adb` and `capabilities.frida` describe currently available foundational capabilities only. They are not security findings.
- `frida_server_version` may be `null` when the installed Frida Python API does not expose it. Successful protocol negotiation is not evidence for an invented version string.
- `logcat=null` means capability was not verified. Unknown values remain `null`; never fill gaps with guesses.
- Read every item in `collection_errors`. Partial observations can be useful, but their missing evidence must be stated.

## Diagnosing failures

- **Device/environment issue:** `ADB_NOT_INSTALLED`, `DEVICE_NOT_FOUND`, `DEVICE_OFFLINE`, `DEVICE_UNAUTHORIZED`, `FRIDA_SERVER_UNAVAILABLE`, and `FRIDA_VERSION_INCOMPATIBLE` concern the environment or connection. Do not relabel them as app defects.
- **App/process selection issue:** `APP_PROCESS_NOT_FOUND`, `MULTIPLE_APP_PROCESSES`, and `PROCESS_IDENTITY_MISMATCH` concern the selected process identity. Return to the running-app list and require an explicit current PID; never silently inherit a new PID.
- **Session lifecycle issue:** `SESSION_NOT_FOUND`, `SESSION_INVALID_STATE`, and recovered `DISCONNECTED` states require a new session or corrected identifier. Do not retry an invalid transition repeatedly.
- **Plugin/API issue:** `RUNTIME_UNREACHABLE`, `REQUEST_TIMEOUT`, and `INVALID_RUNTIME_RESPONSE` do not prove anything about the app. Start or inspect the local Runtime Engine first.
- A `retryable` error only means the same operation may be retried after the stated condition changes. Respect validation and authorization errors without repeated retries.

## Evidence limits and prohibitions

When evidence is insufficient, say exactly what is missing and which check failed. Do not fabricate device properties, process information, Frida versions, attachments, observations, or live-device results.

Do not use general shell tools to work around these fixed-purpose tools. Do not execute arbitrary ADB commands or Frida Scripts, install/upgrade Frida Server, Root a device, change device settings, bypass anti-debugging/Root detection/certificate pinning, read other apps' private data, or perform vulnerability tests in Phase 1.

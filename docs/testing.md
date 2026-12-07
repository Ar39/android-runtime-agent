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

## Full verification

```bash
uv sync
uv run python -m compileall -q android_runtime hermes scripts
uv run python scripts/export_contracts.py
uv run pytest -q
uv run python scripts/check_environment.py
hermes plugins doctor hermes/plugin/android_runtime --ci
```

`uv run pytest -q` skips only the live test when its explicit live variables are absent. The environment checker is independent and will fail if no ready device exists; it does not treat a skipped live test as environmental readiness.

## Evidence integrity

- Unit/Integration claims come from Pytest exit status and counts.
- Live claims come from the real-device test plus its structured evidence file.
- Hermes claims require actual Hermes tool invocation and corresponding Runtime API request logs, not merely a loaded Plugin.
- API health alone is not Phase 1 completion evidence.
- Frida Server version remains `null` when not exposed; no version is inferred from the Client.
- Sensitive device identifiers should be masked in published reports. Local evidence remains Git-ignored and should be handled as private operational data.

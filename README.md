# Android Runtime Agent — Phase 1

Hermes Agent + local Python 3.12 Runtime Engine for **authorized dynamic reconnaissance of an explicitly selected, running Android app**.

Phase 1 provides device/process discovery, Frida environment checks, connection-only Runtime Sessions, structured Runtime Observations, JSON persistence, a loopback FastAPI, and a native Hermes Plugin + Skill. It is not an APK static scanner and does not perform vulnerability testing.

**Verified status:** `PASS WITH LIMITATIONS`. The repository includes real-device and real-Hermes evidence; see [Phase 1 delivery report](docs/phase1_report.md). Frida Server version can remain `null` when the Python API does not expose it, and device/app-specific Attach behavior can vary.

## Architecture

```text
User
  │
  ▼
Hermes Agent v0.23+
  │  native Plugin: eight fixed-purpose JSON tools + namespaced Skill
  │  loopback HTTP only; no ADB/Frida MCP server
  ▼
FastAPI on 127.0.0.1:8765
  │
  ├── Device Manager ─── ADB Adapter ─── explicit `adb -s SERIAL` read-only operations
  │                  └── Frida Adapter ── Device/Process/Attach/Detach Python API only
  ├── Runtime Inspector
  ├── Session Manager ─── atomic local JSON persistence and restart recovery
  └── Runtime Observation ─── Pydantic + Draft 2020-12 JSON Schema
```

Hermes never receives a general shell, arbitrary ADB command, arbitrary Frida Script, or Python execution entry point from this project. The Runtime Engine makes no LLM decisions.

## Implemented boundaries

- Explicit `device_serial`, `package_name`, and PID binding; no implicit current device or app.
- Multiple devices/processes are returned for explicit selection, never silently resolved.
- ADB subprocess argument arrays, `shell=False`, and deadlines on every command.
- Fixed read-only ADB operations; no Root or device configuration changes.
- Frida Client/Server protocol check and exact version comparison **when a Server version is exposed**.
- No Frida Server download/install/upgrade, no JavaScript, no Hooks, no anti-debug/Root/pinning bypass.
- PID/process/package identity checks before and after Attach and during Observation collection.
- Reference-counted per-Session lifecycle locks, plus rollback for post-Attach identity/commit/persistence failures.
- Detach failures retain manageable attachment bindings; closed Sessions release their lifecycle lock objects.
- Attach/Detach HTTP 504 responses explicitly require Session polling (`operation_pending`), because synchronous workers are not falsely assumed cancelled.
- Observations expose `session_status` separately from the required-but-nullable `runtime.frida_attached` collection result.
- Device loss, process exit, Frida detach, and Runtime restart invalidate stale Sessions.
- Atomic `0600` Session state writes; recovered live-looking connections become `DISCONNECTED`.
- Structured API/Plugin errors with no HTML, credentials, or Python Traceback as normal results.
- Unknown/unavailable observation fields remain `null`; capabilities are not vulnerability findings.

## Prerequisites

- macOS or Linux with `uv` and managed Python 3.12 (this project is intentionally limited to 3.12.x).
- Android Platform Tools (`adb`) on `PATH`.
- An authorized emulator or USB device already running the target app.
- A manually installed, running, compatible Frida Server on that device.
- Hermes Agent with native `plugin.yaml + register(ctx)` support. Verified with v0.23.1.
- Burp Proxy is **not** a Phase 1 dependency.

The Runtime does not start apps, Root devices, configure proxies, or manage Frida Server.

## From-zero setup

```bash
cd android-runtime-agent
uv sync
uv run python --version
uv run python scripts/check_environment.py
```

`uv sync` uses `.python-version` and creates `.venv` with the locked dependencies in `uv.lock`. The environment checker exits non-zero unless Python, uv, ADB Server, an online device, Frida Client/Server, Hermes, and the real Hermes Plugin API all pass. A missing device is never reported as `PASS`.

Optional environment overrides are documented in `.env.example`; defaults come from `config/default.yaml`. No secrets are required by the Runtime API or Plugin.

### Start the Runtime API

```bash
uv run android-runtime --config config/default.yaml
```

The default listener is **http://127.0.0.1:8765**. Non-loopback hosts, including `0.0.0.0`, are rejected by configuration validation.

```bash
curl --fail --silent http://127.0.0.1:8765/health
curl --fail --silent http://127.0.0.1:8765/api/v1/devices
```

OpenAPI is available at `http://127.0.0.1:8765/docs` while the local server is running.

### Explicit Session lifecycle

First list running apps for one serial and select an authorized package/PID:

```bash
curl --fail --silent \
  http://127.0.0.1:8765/api/v1/devices/emulator-5554/apps/running
```

Then substitute actual values returned for **the same device**:

```bash
curl --fail --silent -X POST http://127.0.0.1:8765/api/v1/sessions \
  -H 'Content-Type: application/json' \
  --data '{"device_serial":"emulator-5554","package_name":"com.example.app","pid":1234}'

# Use the returned SES_... identifier, not a client-selected replacement PID.
curl --fail --silent -X POST \
  http://127.0.0.1:8765/api/v1/sessions/SES_REPLACE_ME/attach
curl --fail --silent \
  http://127.0.0.1:8765/api/v1/sessions/SES_REPLACE_ME/observation
curl --fail --silent -X POST \
  http://127.0.0.1:8765/api/v1/sessions/SES_REPLACE_ME/detach
```

`SES_REPLACE_ME` is a placeholder, not a valid ID. See [API reference](docs/api.md).

## Hermes Plugin and Skill

Installation is separate and explicit. Review the source first. The installer refuses to overwrite an existing Plugin directory. **Choose one fresh-install action below** (copy-only and install-and-enable are alternatives, not sequential commands):

```bash
# Alternative 1: copy only, then run Hermes Doctor.
uv run python scripts/install_hermes_plugin.py

# Alternative 2: fresh install and add android-runtime to plugins.enabled.
uv run python scripts/install_hermes_plugin.py --enable

# If you previously used copy-only, enable the existing Plugin with:
hermes plugins enable android-runtime

# Or use an isolated Hermes home for a fresh install.
uv run python scripts/install_hermes_plugin.py \
  --hermes-home /path/to/isolated-hermes --enable
```

Start a new Hermes session after installation. The Plugin's toolset is `android_runtime`.

```bash
hermes plugins show android-runtime
hermes -z 'Discover the connected Android device and report its runtime status only.' \
  -t android_runtime
```

Load the bundled Skill inside Hermes with:

```text
skill_view("android-runtime:android-runtime-testing")
```

The Skill guides discovery, explicit target selection, Session setup/cleanup, Observation interpretation, and insufficient-evidence handling. It does not instruct the Agent to perform vulnerability tests. See [Hermes integration](docs/hermes_integration.md).

## Tests

```bash
# Mocked unit and integration suites; no real device required.
uv run pytest tests/unit tests/integration -q

# Full default run: live test is explicitly SKIPPED without live variables.
uv run pytest -q

# Real-device test, only for an authorized, already-running target.
ANDROID_RUNTIME_LIVE_SERIAL=emulator-5554 \
ANDROID_RUNTIME_LIVE_PACKAGE=com.example.app \
uv run pytest tests/live/test_live_device_smoke.py -q -s

# Optional when the package has multiple processes.
ANDROID_RUNTIME_LIVE_PID=1234
```

The live test never substitutes mocks. It writes detailed local evidence to `artifacts/live_smoke_evidence.json` (Git-ignored) and always attempts cleanup. See [testing guide](docs/testing.md).

## Runtime state and recovery

Default state: `.runtime/sessions.json`, relative to the project working directory. Override with `ANDROID_RUNTIME_STATE_FILE` or `sessions.state_file`.

- Writes use a same-directory temporary file, `fsync`, mode `0600`, and atomic `os.replace`.
- Live Frida handles are never serialized.
- A restored `ATTACHED` record is downgraded to `DISCONNECTED`; it cannot inherit a new PID.
- Normal service shutdown detaches active Sessions. Crash/restart recovery handles stale records.
- Closed Session JSON is operational metadata, not a vulnerability evidence database.

## Documentation

- [Architecture and security invariants](docs/architecture.md)
- [Runtime API reference](docs/api.md)
- [Hermes integration](docs/hermes_integration.md)
- [Testing and live evidence](docs/testing.md)
- [Phase 1 delivery report](docs/phase1_report.md)
- [Proposed Phase 2 scope](docs/phase2_proposal.md)

## Known limitations

- Frida 17.31 may expose only an app display label (for example `Settings`) and no Server version. Package/PID identity therefore uses ADB as the authoritative source, with Frida qualified-name conflict checks and post-Attach ADB revalidation.
- Exact Client/Server version comparison is possible only when `frida_version` is exposed. Otherwise `frida_compatible` remains `null`; successful Attach is reported separately, not converted into an invented version.
- Live verification in this delivery used one Pixel 4 XL with Android 13. The documented Pixel 6 Pro / Android 12 AVD was not simultaneously available.
- Some apps can time out during Frida Attach. This is returned as an environment/process-specific error and is not automatically labeled anti-debugging.
- Third-party `TestClient` currently emits a deprecation warning about its httpx integration; tests pass, and real Uvicorn startup is separately covered.

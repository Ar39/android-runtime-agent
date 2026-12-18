# Android Runtime Agent

Hermes Agent + local Python 3.12 Runtime Engine for **authorized runtime reconnaissance and governed dynamic security testing of an explicitly selected, running Android app**.

Phase 1 provides device/process discovery, Frida environment checks, connection-only Runtime Sessions, structured Observations, and safe lifecycle management. Phase 2 adds Runtime Task Contracts, a local Task Execution Engine, and governed dynamic Frida JavaScript execution. Phase 3A adds evidence-linked WebView runtime security testing: discovery, configuration, JavaScript Bridge, navigation, SSL handling, file URL analysis, and structured Findings. It is not an APK static scanner and does not turn LLM analysis or configuration presence into automatic vulnerability verdicts.

**Verification:** Phase 1 evidence is retained in [Phase 1 delivery report](docs/phase1_report.md). Phase 2 architecture is documented in [Phase 2 guide](docs/phase2.md). WebView architecture and verification are documented in [Phase 3A guide](docs/phase3a_webview.md) and [Phase 3A delivery report](docs/phase3a_report.md). Frida Server version can remain `null` when the Python API does not expose it, and device/app-specific behavior can vary.

## Architecture

```text
User
  │
  ▼
Hermes Agent v0.23+
  │  native Plugin: 25 governed JSON tools + a namespaced Skill
  │  loopback HTTP only; no ADB/Frida MCP server
  ▼
FastAPI on 127.0.0.1:8765
  │
  ├── Trusted Operator Console ─ controlling-TTY, one-time Active Validation approval
  │
  ├── Task Manager ─────── per-Session Task serialization, timeout/cancel, durable results
  │   └── Script Governance ─ syntax/policy/target validation, Frida 17 Bridge composition
  │       ├── Script Executor / Monitor ─ load, messages, timeout, stop/unload state
  │       └── Evidence Collector ─ original/executed source, messages, observations
  ├── WebView Test Runner ─ scoped planning, Task/Observation collection, Finding validation
  │   └── WebView Script Generator ─ discovery/config/bridge/navigation/SSL/file URL segments
  ├── Device Manager ─── ADB Adapter ─── explicit `adb -s SERIAL` read-only operations
  │                  └── Frida Adapter ── Session and governed Script lifecycle APIs
  ├── Runtime Inspector
  ├── Session Manager ─── atomic local JSON persistence and restart recovery
  └── Runtime Observation ─── Pydantic + Draft 2020-12 JSON Schema
```

Hermes never receives a general shell, arbitrary ADB command, ungoverned Frida execution route, or Frida Session object. Dynamic JavaScript is accepted only as a `FRIDA_SCRIPT_EXECUTE` Runtime Task and passes through Script Governance. The Runtime Engine makes no LLM decisions.

Active Validation additionally requires a one-time, context-bound Operator Approval Token generated only by the Runtime controlling-TTY console. Hermes may request approval and forward a human-supplied Token but cannot mint or self-approve one. Authorization is limited to 600 seconds and revalidated by the TaskManager worker. See [Trusted Operator Approval recovery](docs/phase3d1_recovery_approval_ttl.md).

**Phase 3D-2 delivery governance:** `INTENT_DELIVERY_PROBE` retains the governed Task, one-time Approval, Worker reauthorization and Evidence chain. The former private self-test APK has been retired; Phase 3D-3 now derives a bounded route from actual installed-app Manifest Evidence. `SENT` never proves receipt and WebView invocation never proves page-load success or a vulnerability.

**Phase 3D-3 (InsecureShop):** [Installed-app discovery and device QA](docs/phase3d3_insecureshop_live_validation.md) uses the actual device APK hash, Package Manager Activities/Intent Filters, the Android Resolver, and governed Activity/WebView Frida observation. No Fixture build is required. Use `scripts/insecureshop_live.py` for separate preflight, discovery, optional explicit local-APK installation, and TTY-approved Live runs. Only single-APK targets are supported; split layouts fail closed. WebView Evidence uses Dispatch/Activity-instance attribution, and Intent Delivery Live and WebView Observation Live are reported independently. Simulated tests are never reported as `DEVICE_LIVE`.

## Implemented boundaries

- Explicit `device_serial`, `package_name`, and PID binding; no implicit current device or app.
- Multiple devices/processes are returned for explicit selection, never silently resolved.
- ADB subprocess argument arrays, `shell=False`, and deadlines on every command.
- Fixed read-only ADB operations; no Root or device configuration changes.
- Frida Client/Server protocol check and exact version comparison **when a Server version is exposed**.
- No Frida Server download/install/start/upgrade, no automatic Root, no anti-debug/Root/pinning bypass.
- Dynamic JavaScript requires exact Session/start-time identity, JavaScript syntax validation, Frida compilation, and durable Evidence; capability labels are optional audit metadata and static checks are not a sandbox.
- Output byte/rate caps and execution deadlines are governance controls, not CPU or memory isolation.
- Original LLM source and composed Frida 17 execution bundle have separate hashes, Evidence references, and mode-`0600` persistence.
- PID/process/package identity checks before and after Attach and during Observation collection.
- Reference-counted per-Session lifecycle locks, plus rollback for post-Attach identity/commit/persistence failures.
- Detach failures retain manageable attachment bindings; closed Sessions release their lifecycle lock objects.
- Attach/Detach HTTP 504 responses explicitly require Session polling (`operation_may_still_be_running`), because synchronous workers are not falsely assumed cancelled.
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
- Node.js is recommended for independent JavaScript syntax checking; without it, Frida compilation remains mandatory and is reported as `FRIDA_COMPILE_ONLY`.
- The existing `frida-tools` package supplies the versioned `frida-java-bridge` required by Frida 17 custom agents.
- Burp Proxy is **not** a Phase 1 or Phase 2 dependency.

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

## Phase 2 Runtime Tasks and Dynamic Scripts

Use the Session response to build the exact Task target. Dynamic Scripts require its `process_identity`; do not substitute a PID or generate a client hash.

```text
Ordinary Task:
android_submit_runtime_task(
  task_type="DEVICE_INFO",
  session_id=session_id,
  target=session_target
)

Dynamic JavaScript:
android_execute_frida_script(
  session_id=session_id,
  target=session_target,
  source=complete_frida_javascript,
  purpose="Observe an authorized method",
  capabilities=[],
  script_version=1,
  timeout=30
)
```

The submit result includes `task_id` and, for a Script Task, `script_execution_id`. Use `android_get_runtime_task`, `android_get_task_observations`, `android_get_script_execution`, and `android_get_script_evidence` to inspect results. Use `android_stop_script_execution` before Detach when needed. `STOP_UNCONFIRMED` and `operation_may_still_be_running=true` must never be reported as successful cleanup.

Contracts:

- `contracts/runtime_task.schema.json`
- `contracts/frida_script.schema.json`
- `contracts/runtime_observation.schema.json`

See [Phase 2 architecture and examples](docs/phase2.md) for Task types, Script Governance, Native Hook API, and Evidence details.

## Phase 3A WebView Security Testing

After attaching an authorized Session, pass its exact target and start-time identity:

```text
android_webview_security_test(
  device_serial=serial,
  session_id=session_id,
  package_name=package_name,
  process_name=process_name,
  pid=pid,
  process_identity=process_identity,
  test_scope=["DISCOVERY", "CONFIGURATION", "JAVASCRIPT_BRIDGE"],
  test_constraints={
    "observe_only": True,
    "allow_network": False,
    "allow_file_reads": False,
    "max_script_timeout": 30
  },
  custom_scripts=[]
)
```

Use `android_get_webview_test_report(test_run_id)` to retrieve the persisted report and `android_get_script_evidence(execution_id)` for exact Task/Script evidence. Load the WebView Skill with `skill_view("android-runtime:android-webview-security-testing")`.

WebView Contracts:

- `contracts/webview_test_input.schema.json`
- `contracts/webview_finding.schema.json`
- `contracts/webview_test_report.schema.json`

A controlled runtime fixture may be used for Live testing, but it is not evidence of natural host behavior or a host vulnerability. See [Phase 3A architecture](docs/phase3a_webview.md).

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
- [Phase 3A WebView architecture and governance](docs/phase3a_webview.md)
- [Phase 3A WebView delivery report](docs/phase3a_report.md)
- [Phase 2 architecture, governance, and examples](docs/phase2.md)
- [Phase 2 delivery report](docs/phase2_report.md)
- [Phase 1 delivery report](docs/phase1_report.md)
- [Original Phase 2 scope proposal](docs/phase2_proposal.md)

## Known limitations

- Frida 17.31 may expose only an app display label (for example `Settings`) and no Server version. Package/PID identity therefore uses ADB as the authoritative source, with Frida qualified-name conflict checks and post-Attach ADB revalidation.
- Exact Client/Server version comparison is possible only when `frida_version` is exposed. Otherwise `frida_compatible` remains `null`; successful Attach is reported separately, not converted into an invented version.
- Live verification in this delivery used one Pixel 4 XL with Android 13. The documented Pixel 6 Pro / Android 12 AVD was not simultaneously available.
- Frida 17 no longer exposes a built-in `Java` global to custom agents. This project composes the official Bridge shipped by `frida-tools`; its version/hash and the composed execution-source hash are preserved in Evidence.
- Static policy checks cannot constrain all process-external side effects. Frida JavaScript is not sandboxed, and CPU/memory isolation is not guaranteed. Prohibited operations are blocked conservatively, not proven impossible by obfuscation or semantic equivalence.
- A loaded Native Hook without a matching runtime invocation is `NOT RUN`/`BLOCKED`, not a Native PASS. Likewise, WebView registration is not a vulnerability, and an empty reflection-derived exposed-method list is not proof of a callable Bridge method.
- Controlled WebView fixtures prove the test harness only; they must not be reported as natural App behavior or host vulnerabilities.
- Some apps can time out during Frida Attach or lack a usable Java runtime. These are environment/process-specific errors and are not automatically labeled anti-debugging or successful Hooks.
- Third-party `TestClient` currently emits a deprecation warning about its httpx integration; tests pass, and real Uvicorn startup is separately covered.

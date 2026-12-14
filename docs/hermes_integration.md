# Hermes Integration

## Verified API version

Integration was developed against the locally installed **Hermes Agent v0.23.1** and its accompanying official Plugin documentation. The implementation uses the native, documented API:

- `plugin.yaml` with a `register(ctx)` entry point in `__init__.py`;
- `ctx.register_tool(name=..., toolset=..., schema=..., handler=...)`;
- handlers receiving `args: dict`, accepting `**kwargs`, and returning JSON strings;
- `ctx.register_skill(name, path)` for a read-only, namespaced Plugin Skill;
- user-level discovery under `~/.hermes/plugins/` and explicit enablement through `plugins.enabled`.

No ADB MCP Server, Frida MCP Server, private Hermes monkeypatch, or alternate Agent Framework is used.

`hermes plugins doctor hermes/plugin/android_runtime --ci` verifies discovery, manifest parsing, import, and real registration. Phase 1 registered eight tools; Phase 2 registered sixteen; the current Phase 3D-1 recovery Plugin registers **25 tools** and its namespaced Skill.

## Tools

| Tool | Input | Runtime route / responsibility |
|---|---|---|
| `android_runtime_status` | none | `GET /health`; service and environment components |
| `android_list_devices` | none | `GET /api/v1/devices`; return all candidates |
| `android_get_device_info` | `device_serial` | Device/Android/Frida facts for one serial |
| `android_list_running_apps` | `device_serial` | Running package/process/PID candidates on that serial |
| `android_attach_session` | either `session_id` alone, or `device_serial + package_name + pid` | Create if needed, then connection-only Attach |
| `android_get_session_status` | `session_id` | Fresh/reconciled Session state |
| `android_runtime_recon` | `session_id` | Structured Runtime Observation only |
| `android_detach_session` | `session_id` | Required Agent-accessible cleanup and close |

The two Attach argument forms are mutually exclusive. The create form always requires an explicit PID so the model cannot silently choose between multiple app processes. An existing-Session call cannot override its device, package, or PID.

Every schema uses `additionalProperties: false` and explicit formats/ranges. Handlers repeat business validation so direct invocation cannot bypass it.

## Phase 2 Task and Script tools

| Tool | Responsibility |
|---|---|
| `android_submit_runtime_task` | Submit one of six ordinary Task types with an exact Session target |
| `android_execute_frida_script` | Submit complete generated JavaScript through `FRIDA_SCRIPT_EXECUTE` governance |
| `android_get_runtime_task` | Query Task status, result, Observations, and errors |
| `android_cancel_runtime_task` | Request cancellation and inspect actual completion state |
| `android_get_task_observations` | Retrieve normalized Task Observations |
| `android_get_script_execution` | Query Script validation/load/run/stop state |
| `android_stop_script_execution` | Request unload and inspect stopped/stop-unconfirmed state |
| `android_get_script_evidence` | Retrieve source/version/target/message Evidence |
| `android_webview_security_test` | Plan and execute an authorized WebView runtime test through governed Runtime Tasks |
| `android_get_webview_test_report` | Retrieve a persisted WebView report and its Finding/Evidence links |

The WebView tools accept the exact Session identity, scope and constraints. Optional complete custom Frida Scripts use the same `FRIDA_SCRIPT_EXECUTE` governance; no second Frida execution route is exposed. Findings distinguish INFO facts, potential risks, confirmed behaviors and inconclusive evidence. Controlled fixtures must be explicitly marked and are never host vulnerability evidence.

Dynamic Script input includes the exact `session_id`, complete Session target with `process_identity`, full `source`, `purpose`, `capabilities`, and `script_version`. The Plugin never accepts a client `script_hash`; the Runtime computes it. Frida 17 Java Bridge composition is performed by the Runtime, not by an LLM `require()` call. Every dynamic execution goes through the same Task API and Script Governance as local callers.

The Skill explains how Hermes generates source from authorized goals and prior Observations, how to use structured `send()` messages, when to request completion/stop, and why generated source or LLM analysis is not itself a vulnerability finding.

## Trusted Active Validation approval

The existing six Active Validation tools also support governed InsecureShop Intent delivery. For `INTENT_DELIVERY_PROBE`, pass only the three analysis selectors and validation type at prepare. Python derives the action and policy defaults from the actual installed APK and persisted Candidate. The operator must review `intent` in the console, including Device, APK hash, Activity, URI, dispatch ID and Target. Forward the approved capability unchanged. Read Resolver, dispatch, Activity and WebView runtime Evidence separately via `android_get_active_validation_status`; no direct dispatch tool or custom InsecureShop Script is exposed. See [Phase 3D-3](phase3d3_insecureshop_live_validation.md).

Hermes exposes `android_request_active_validation_approval` to create a non-secret approval request and `android_authorize_active_validation` to submit an opaque, one-time Token supplied by the human Operator. Only the Runtime process's controlling-TTY console can generate that Token after request-specific interactive confirmation. There is no Hermes approval-generation tool, no hardcoded Token, and no authorization exemption for the Agent.

Python verifies Token authenticity, exact context, expiry and atomic single use; the TaskManager worker verifies the consumed grant again. An Operator may revoke a pending or issued-but-unconsumed request only through the trusted console (`revoke APR_...`); there is no Agent or HTTP revoke path and consumed grants are irreversible. Prompt instructions such as “never fabricate approval” are behavior guidance only, not the security control. See [Trusted Operator Approval recovery](phase3d1_recovery_approval_ttl.md).

## Loopback client behavior

The Plugin uses only Python's standard library, so Hermes does not need to absorb the Runtime Engine's dependency set (`python_runtime: external`). It:

- accepts only plain HTTP on `127.0.0.1`, `[::1]`, or `localhost`;
- disables environment proxies and redirects;
- uses fixed route construction with quoted, validated identifiers;
- applies a configurable deadline and 2 MiB response cap;
- accepts only `application/json` objects;
- converts network/HTTP/parse errors to `error_code`, `error_message`, `retryable`, and `context`;
- never emits HTML or Traceback as a normal result.

Default URL: `http://127.0.0.1:8765`. Override with `ANDROID_RUNTIME_API_URL` only for another loopback listener. No general API transport token is used. A one-time Active Validation Operator Token is transported only in the authorize request body and is never logged by this repository's Plugin; external Hermes transcript/logging behavior is outside this repository's control.

## Installation

Project source:

```text
hermes/plugin/android_runtime/
├── plugin.yaml
├── __init__.py
├── schemas.py
├── tools.py
└── skills/android-runtime-testing/SKILL.md
```

Review, then choose one action:

```bash
# Install without enabling; refuses an existing destination.
uv run python scripts/install_hermes_plugin.py

# Install and explicitly enable in the selected Hermes home.
uv run python scripts/install_hermes_plugin.py --enable

# Isolated profile/home for validation.
uv run python scripts/install_hermes_plugin.py \
  --hermes-home /path/to/isolated-home --enable
```

The installer creates only `plugins/android-runtime`, invokes official Hermes Doctor, and calls `hermes plugins enable android-runtime` only with `--enable`. It does not edit existing Plugin files or unrelated settings. Start a new Hermes session after enabling; a long-running gateway may need its normal Plugin reload/restart workflow.

## Skill usage

The Plugin registers:

```text
android-runtime:android-runtime-testing
```

Load the general Runtime Skill with `skill_view("android-runtime:android-runtime-testing")` and the WebView Skill with `skill_view("android-runtime:android-webview-security-testing")`. Plugin Skills are read-only and intentionally not injected into the general automatic Skill index. Standalone source copies are retained under `hermes/skills/`; tests ensure they are identical to the bundled copies.

The Skill tells the Agent to discover, require explicit selection, establish/reconcile Sessions and Tasks, generate only governed dynamic Scripts, interpret observations/evidence and errors, and always stop/detach. It forbids ungoverned shell/Frida workarounds and does not treat generated source or LLM analysis as a vulnerability verdict.

## Real end-to-end verification

The delivery environment installed and enabled the Plugin with user approval, started the real Runtime on `127.0.0.1:8765`, and ran Hermes with `-t android_runtime`. The Agent called status, device list/info, running apps, Attach, Session status, Recon, and Detach for an explicitly bound stock wallpaper app.

Runtime access logs independently recorded this sequence:

```text
GET  /health                                                   200
GET  /api/v1/devices                                           200
GET  /api/v1/devices/{serial}                                  200
GET  /api/v1/devices/{serial}/apps/running                     200
POST /api/v1/sessions                                          201
POST /api/v1/sessions/{session_id}/attach                      200
GET  /api/v1/sessions/{session_id}                             200
GET  /api/v1/sessions/{session_id}/observation                 200
POST /api/v1/sessions/{session_id}/detach                      200
```

The final Session was `CLOSED` with a null attachment identifier. Local Git-ignored evidence files include `artifacts/hermes_e2e_output.txt`, `artifacts/hermes_runtime_api.log`, `artifacts/hermes_session_closed.json`, and `artifacts/hermes_plugin_show.txt`.

## Troubleshooting

- **Tool not visible:** check `hermes plugins show android-runtime`, enablement, and `-t android_runtime` selection. Start a new session.
- **`RUNTIME_UNREACHABLE`:** start `uv run android-runtime --config config/default.yaml` and check the loopback URL.
- **Plugin load errors:** run `hermes plugins doctor ~/.hermes/plugins/android-runtime --ci`; do not edit Hermes internals.
- **Device/Frida errors:** use structured error codes and `scripts/check_environment.py`; do not treat them as app findings.
- **Hermes source update warning:** this delivery does not auto-update Hermes. An available source update is unrelated to Plugin registration and should be handled through the user's normal maintenance process.

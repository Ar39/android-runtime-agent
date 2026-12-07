# Hermes Integration

## Verified API version

Integration was developed against the locally installed **Hermes Agent v0.23.1** and its accompanying official Plugin documentation. The implementation uses the native, documented API:

- `plugin.yaml` with a `register(ctx)` entry point in `__init__.py`;
- `ctx.register_tool(name=..., toolset=..., schema=..., handler=...)`;
- handlers receiving `args: dict`, accepting `**kwargs`, and returning JSON strings;
- `ctx.register_skill(name, path)` for a read-only, namespaced Plugin Skill;
- user-level discovery under `~/.hermes/plugins/` and explicit enablement through `plugins.enabled`.

No ADB MCP Server, Frida MCP Server, private Hermes monkeypatch, or alternate Agent Framework is used.

`hermes plugins doctor hermes/plugin/android_runtime --ci` verifies discovery, manifest parsing, import, and real registration. The delivery run registered eight tools and zero hooks successfully.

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

## Loopback client behavior

The Plugin uses only Python's standard library, so Hermes does not need to absorb the Runtime Engine's dependency set (`python_runtime: external`). It:

- accepts only plain HTTP on `127.0.0.1`, `[::1]`, or `localhost`;
- disables environment proxies and redirects;
- uses fixed route construction with quoted, validated identifiers;
- applies a configurable deadline and 2 MiB response cap;
- accepts only `application/json` objects;
- converts network/HTTP/parse errors to `error_code`, `error_message`, `retryable`, and `context`;
- never emits HTML or Traceback as a normal result.

Default URL: `http://127.0.0.1:8765`. Override with `ANDROID_RUNTIME_API_URL` only for another loopback listener. No authentication token is used or logged.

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

Load it explicitly with `skill_view("android-runtime:android-runtime-testing")`. Plugin Skills are read-only and intentionally not injected into the general automatic Skill index. A standalone source copy is retained at `hermes/skills/android-runtime-testing/SKILL.md`; tests ensure it is identical to the bundled copy.

The Skill tells the Agent to discover, require explicit selection, establish/reconcile Sessions, interpret observations and errors, and always detach. It specifically forbids vulnerability tests and arbitrary shell/Frida workarounds in Phase 1.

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

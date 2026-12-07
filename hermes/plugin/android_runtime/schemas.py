"""Model-facing JSON Schemas for the Android Runtime Hermes tools."""

_SERIAL = {
    "type": "string",
    "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
    "description": "Explicit ADB device serial. Never select a device implicitly.",
}
_PACKAGE = {
    "type": "string",
    "pattern": "^[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)+$",
    "maxLength": 255,
    "description": "Explicit Android application package name.",
}
_PID = {
    "type": "integer",
    "minimum": 1,
    "maximum": 4194304,
    "description": "PID previously observed for the selected package on the same device.",
}
_SESSION = {
    "type": "string",
    "pattern": "^SES_[a-f0-9]{32}$",
    "description": "Runtime Session identifier returned by android_attach_session.",
}
_EMPTY = {"type": "object", "properties": {}, "additionalProperties": False}


def _schema(name: str, description: str, parameters: dict) -> dict:
    return {"name": name, "description": description, "parameters": parameters}


ANDROID_RUNTIME_STATUS = _schema(
    "android_runtime_status",
    "Check local Runtime API, ADB, Frida Client, and connected-device counts. This is an environment status check, not a vulnerability scan.",
    _EMPTY,
)
ANDROID_LIST_DEVICES = _schema(
    "android_list_devices",
    "List all ADB-visible devices and their connection states. If several are present, ask the user to select one explicitly.",
    _EMPTY,
)
ANDROID_GET_DEVICE_INFO = _schema(
    "android_get_device_info",
    "Get Android version, model, connection state, and Frida readiness for one explicitly selected device.",
    {
        "type": "object",
        "properties": {"device_serial": _SERIAL},
        "required": ["device_serial"],
        "additionalProperties": False,
    },
)
ANDROID_LIST_RUNNING_APPS = _schema(
    "android_list_running_apps",
    "List currently running application processes on one device. This does not select a target or inspect private app data.",
    {
        "type": "object",
        "properties": {"device_serial": _SERIAL},
        "required": ["device_serial"],
        "additionalProperties": False,
    },
)
ANDROID_ATTACH_SESSION = _schema(
    "android_attach_session",
    "Create and attach a connection-only Runtime Session for an explicit device/package/PID, or attach an existing unattached session_id. No Frida Script is executed.",
    {
        "type": "object",
        "properties": {
            "device_serial": _SERIAL,
            "package_name": _PACKAGE,
            "pid": _PID,
            "session_id": _SESSION,
        },
        "oneOf": [
            {"required": ["session_id"]},
            {"required": ["device_serial", "package_name", "pid"]},
        ],
        "additionalProperties": False,
    },
)
ANDROID_GET_SESSION_STATUS = _schema(
    "android_get_session_status",
    "Read and reconcile the state of one Runtime Session. Never infer that a restored session is still attached.",
    {
        "type": "object",
        "properties": {"session_id": _SESSION},
        "required": ["session_id"],
        "additionalProperties": False,
    },
)
ANDROID_RUNTIME_RECON = _schema(
    "android_runtime_recon",
    "Collect a structured Runtime Observation for an existing session. Capabilities are environment facts, not vulnerability findings.",
    {
        "type": "object",
        "properties": {"session_id": _SESSION},
        "required": ["session_id"],
        "additionalProperties": False,
    },
)
ANDROID_DETACH_SESSION = _schema(
    "android_detach_session",
    "Detach and close one Runtime Session, releasing its Frida connection without changing device configuration.",
    {
        "type": "object",
        "properties": {"session_id": _SESSION},
        "required": ["session_id"],
        "additionalProperties": False,
    },
)

TOOL_SCHEMAS = {
    schema["name"]: schema
    for schema in (
        ANDROID_RUNTIME_STATUS,
        ANDROID_LIST_DEVICES,
        ANDROID_GET_DEVICE_INFO,
        ANDROID_LIST_RUNNING_APPS,
        ANDROID_ATTACH_SESSION,
        ANDROID_GET_SESSION_STATUS,
        ANDROID_RUNTIME_RECON,
        ANDROID_DETACH_SESSION,
    )
}

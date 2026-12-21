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

_TARGET = {
    "type": "object",
    "properties": {
        "device_serial": _SERIAL,
        "package_name": _PACKAGE,
        "process_name": {"type": "string", "minLength": 1, "maxLength": 255},
        "pid": _PID,
        "process_identity": {
            "type": ["string", "null"],
            "maxLength": 80,
            "description": "Start-time process identity returned by Session creation; required for dynamic Scripts.",
        },
    },
    "required": ["device_serial", "package_name", "process_name", "pid"],
    "additionalProperties": False,
}
_TASK_ID = {"type": "string", "pattern": "^TASK_[a-f0-9]{32}$"}
_EXECUTION_ID = {"type": "string", "pattern": "^EXE_[a-f0-9]{32}$"}
_TIMEOUT = {"type": "number", "exclusiveMinimum": 0.1, "maximum": 300}
_CAPABILITIES = {
    "type": "array",
    "items": {"type": "string", "minLength": 1, "maxLength": 128},
}

ANDROID_SUBMIT_RUNTIME_TASK = _schema(
    "android_submit_runtime_task",
    "Submit a governed Runtime Task for an explicit Session and target, including passive Intent observation and offline Candidate Analysis. Dynamic custom Scripts must use android_execute_frida_script instead.",
    {
        "type": "object",
        "properties": {
            "task_type": {
                "type": "string",
                "enum": ["DEVICE_INFO", "APP_PROCESS_LIST", "APP_PROCESS_INFO", "RUNTIME_OBSERVATION", "APP_RUNTIME_ATTACH", "APP_RUNTIME_DETACH", "INTENT_SURFACE_DISCOVERY", "INTENT_RUNTIME_OBSERVATION", "INTENT_CANDIDATE_ANALYSIS"],
            },
            "session_id": _SESSION,
            "target": _TARGET,
            "parameters": {"type": "object"},
            "timeout": _TIMEOUT,
            "metadata": {"type": "object"},
        },
        "required": ["task_type", "session_id", "target"],
        "additionalProperties": False,
    },
)
ANDROID_EXECUTE_FRIDA_SCRIPT = _schema(
    "android_execute_frida_script",
    "Submit complete LLM-generated Frida JavaScript through FRIDA_SCRIPT_EXECUTE governance. The Runtime computes the hash, validates target/policy/syntax, executes, monitors, and collects evidence. Capability labels are not a sandbox.",
    {
        "type": "object",
        "properties": {
            "session_id": _SESSION,
            "target": _TARGET,
            "source": {"type": "string", "minLength": 1, "maxLength": 131072},
            "purpose": {"type": "string", "minLength": 1, "maxLength": 500},
            "capabilities": _CAPABILITIES,
            "script_version": {"type": "integer", "minimum": 1, "maximum": 1000000},
            "script_id": {"type": "string", "pattern": "^SCR_[a-f0-9]{32}$"},
            "expected_observations": {"type": "array", "maxItems": 32, "items": {"type": "string", "maxLength": 200}},
            "timeout": _TIMEOUT,
            "metadata": {"type": "object"},
        },
        "required": ["session_id", "target", "source", "purpose", "script_version"],
        "additionalProperties": False,
    },
)
ANDROID_GET_RUNTIME_TASK = _schema(
    "android_get_runtime_task",
    "Get the current structured Runtime Task Result, including actual timeout/cancellation state and linked Observations.",
    {
        "type": "object",
        "properties": {"task_id": _TASK_ID},
        "required": ["task_id"],
        "additionalProperties": False,
    },
)
ANDROID_CANCEL_RUNTIME_TASK = _schema(
    "android_cancel_runtime_task",
    "Request Task cancellation and return the actual result. Cancellation or timeout does not prove that underlying work stopped.",
    {
        "type": "object",
        "properties": {"task_id": _TASK_ID},
        "required": ["task_id"],
        "additionalProperties": False,
    },
)
ANDROID_GET_TASK_OBSERVATIONS = _schema(
    "android_get_task_observations",
    "Get normalized runtime Observations linked to a Runtime Task. These are evidence, not automatic vulnerability verdicts.",
    {
        "type": "object",
        "properties": {"task_id": _TASK_ID},
        "required": ["task_id"],
        "additionalProperties": False,
    },
)
ANDROID_GET_SCRIPT_EXECUTION = _schema(
    "android_get_script_execution",
    "Get dynamic Script status, target, validation, message counts, stop state, and Observation links.",
    {
        "type": "object",
        "properties": {"execution_id": _EXECUTION_ID},
        "required": ["execution_id"],
        "additionalProperties": False,
    },
)
ANDROID_STOP_SCRIPT_EXECUTION = _schema(
    "android_stop_script_execution",
    "Request Script unload and return actual stopped or stop-unconfirmed state. Do not assume the request alone stopped the Script.",
    {
        "type": "object",
        "properties": {"execution_id": _EXECUTION_ID},
        "required": ["execution_id"],
        "additionalProperties": False,
    },
)
ANDROID_GET_SCRIPT_EVIDENCE = _schema(
    "android_get_script_evidence",
    "Get auditable Script Evidence linked to the exact script version, source hash, target process, messages, and execution status.",
    {
        "type": "object",
        "properties": {"execution_id": _EXECUTION_ID},
        "required": ["execution_id"],
        "additionalProperties": False,
    },
)

_WEBVIEW_CUSTOM_SCRIPT = {
    "type": "object",
    "properties": {
        "script_id": {"type": "string", "pattern": "^SCR_[a-f0-9]{32}$"},
        "script_version": {"type": "integer", "minimum": 1, "maximum": 1000000},
        "source": {"type": "string", "minLength": 1, "maxLength": 131072},
        "purpose": {"type": "string", "minLength": 1, "maxLength": 500},
        "capabilities": _CAPABILITIES,
        "expected_observations": {"type": "array", "maxItems": 32, "items": {"type": "string", "maxLength": 200}},
        "timeout": _TIMEOUT,
        "metadata": {"type": "object"},
    },
    "required": ["source", "purpose", "script_version"],
    "additionalProperties": False,
}

ANDROID_WEBVIEW_SECURITY_TEST = _schema(
    "android_webview_security_test",
    "Run an authorized WebView runtime security test through the existing governed Runtime Task engine. Discover instances/configuration/bridges/navigation/SSL/file URLs, optionally execute complete custom Frida Scripts, and return evidence-linked Findings—not automatic vulnerability verdicts.",
    {
        "type": "object",
        "properties": {
            "device_serial": _SERIAL,
            "session_id": _SESSION,
            "package_name": _PACKAGE,
            "process_name": {"type": "string", "minLength": 1, "maxLength": 255},
            "pid": _PID,
            "process_identity": {"type": "string", "minLength": 1, "maxLength": 80},
            "test_scope": {
                "type": "array",
                "minItems": 1,
                "uniqueItems": True,
                "items": {"type": "string", "enum": ["DISCOVERY", "CONFIGURATION", "JAVASCRIPT_BRIDGE", "NAVIGATION", "SSL", "FILE_ACCESS"]},
            },
            "test_constraints": {
                "type": "object",
                "properties": {
                    "observe_only": {"type": "boolean", "const": True},
                    "allow_network": {"type": "boolean"},
                    "allow_file_reads": {"type": "boolean"},
                    "allow_runtime_fixture": {"type": "boolean"},
                    "max_script_timeout": _TIMEOUT,
                    "max_findings": {"type": "integer", "minimum": 1, "maximum": 200},
                },
                "additionalProperties": False,
            },
            "custom_scripts": {"type": "array", "maxItems": 8, "items": _WEBVIEW_CUSTOM_SCRIPT},
            "metadata": {"type": "object"},
        },
        "required": ["device_serial", "session_id", "package_name", "process_name", "pid", "process_identity", "test_scope", "test_constraints"],
        "additionalProperties": False,
    },
)
ANDROID_ORCHESTRATE_INTENT_VALIDATION = _schema(
    "android_orchestrate_intent_validation",
    "Prepare, submit, or evaluate an existing Runtime Task from a persisted Intent Candidate Analysis. Only Python-selected passive Observation or offline Candidate Analysis can be proposed; no active Intent dispatch is available.",
    {
        "type": "object",
        "properties": {
            "operation": {"type": "string", "enum": ["PREPARE", "SUBMIT", "EVALUATE"]},
            "analysis_task_id": _TASK_ID,
            "candidate_id": {"type": "string", "pattern": "^CAND_[a-f0-9]{24}$"},
            "validation_plan_id": {"type": "string", "pattern": "^IVP_[a-f0-9]{24}$"},
            "proposal_id": {"type": "string", "pattern": "^PRP_[a-f0-9]{24}$"},
            "suggestion": {
                "type": "object",
                "properties": {
                    "decision": {"type": "string", "enum": ["ACCEPT_FOR_VALIDATION", "NEED_MORE_EVIDENCE", "DEFER", "REJECT", "BLOCKED"]},
                    "reasoning": {"type": "array", "maxItems": 16, "items": {"type": "string", "minLength": 1, "maxLength": 500}},
                },
                "required": ["decision", "reasoning"],
                "additionalProperties": False,
            },
        },
        "required": ["operation", "analysis_task_id", "candidate_id"],
        "additionalProperties": False,
    },
)
ANDROID_PREPARE_WEBVIEW_NAVIGATION_VALIDATION = _schema(
    "android_prepare_webview_navigation_validation",
    "Prepare an explicitly governed Active Navigation Validation from a preceding WebView discovery Task. The returned Validation remains PENDING_AUTHORIZATION until a trusted TTY Operator token is supplied.",
    ANDROID_WEBVIEW_SECURITY_TEST["parameters"],
)
ANDROID_GET_WEBVIEW_TEST_REPORT = _schema(
    "android_get_webview_test_report",
    "Get a persisted WebView test plan, execution summary, Observations, Findings, Evidence refs, skipped tests, and limitations by test_run_id.",
    {
        "type": "object",
        "properties": {"test_run_id": {"type": "string", "pattern": "^WVR_[a-f0-9]{32}$"}},
        "required": ["test_run_id"],
        "additionalProperties": False,
    },
)

_ACTIVE_VALIDATION_ID = {"type": "string", "pattern": "^VAL_[a-f0-9]{32}$"}
_ACTIVE_CAPABILITIES = {
    "type": "array",
    "items": {"type": "string", "enum": ["RUNTIME_PROBE", "INTENT_DELIVERY_PROBE"]},
    "minItems": 1,
    "maxItems": 4,
    "uniqueItems": True,
}
_ACTIVE_POLICY = {
    "type": "object",
    "properties": {
        "max_execution_time": {"type": "number", "exclusiveMinimum": 0.1, "maximum": 30.0},
        "max_script_size": {"type": "integer", "minimum": 1, "maximum": 131072},
        "max_payload_size": {"type": "integer", "minimum": 1, "maximum": 16384},
        "max_actions": {"type": "integer", "minimum": 0, "maximum": 8},
        "max_retries": {"type": "integer", "minimum": 0, "maximum": 3},
        "allowed_capabilities": _ACTIVE_CAPABILITIES,
        "network_access": {"type": "boolean"},
        "file_access": {"type": "boolean"},
        "process_access": {"type": "boolean"},
        "requires_user_approval": {"type": "boolean"},
    },
    "additionalProperties": False,
}
_ACTIVE_ACTIONS = {
    "type": "array",
    "minItems": 1,
    "maxItems": 8,
    "items": {
        "type": "object",
        "properties": {
            "action": _ACTIVE_CAPABILITIES["items"],
            "payload": {
                "type": "object",
                "maxProperties": 8,
                "propertyNames": {"minLength": 1, "maxLength": 64},
                "additionalProperties": {"type": ["string", "number", "boolean", "null"]},
            },
        },
        "required": ["action"],
        "if": {"properties": {"action": {"const": "INTENT_DELIVERY_PROBE"}}},
        "then": {"properties": {"payload": {"maxProperties": 0}}},
        "additionalProperties": False,
    },
}
ANDROID_PREPARE_ACTIVE_VALIDATION = _schema(
    "android_prepare_active_validation",
    "Prepare RUNTIME_PROBE or discovered InsecureShop INTENT_DELIVERY_PROBE from a persisted Candidate and READY Plan. Omit Intent payloads. Python derives the Target, installed APK binding and route. No execution at prepare.",
    {
        "type": "object",
        "properties": {
            "analysis_task_id": _TASK_ID,
            "candidate_id": {"type": "string", "pattern": "^CAND_[a-f0-9]{24}$"},
            "validation_plan_id": {"type": "string", "pattern": "^IVP_[a-f0-9]{24}$"},
            "validation_type": _ACTIVE_CAPABILITIES["items"],
            "execution_policy": _ACTIVE_POLICY,
            "requested_actions": _ACTIVE_ACTIONS,
        },
        "required": ["analysis_task_id", "candidate_id", "validation_plan_id", "validation_type"],
        "additionalProperties": False,
    },
)
ANDROID_REQUEST_ACTIVE_VALIDATION_APPROVAL = _schema(
    "android_request_active_validation_approval",
    "Request trusted human approval for one prepared Active Validation. This returns only a non-secret approval request view; the Operator must explicitly approve it in the Runtime controlling-TTY console before a one-time Token exists.",
    {
        "type": "object",
        "properties": {
            "validation_id": _ACTIVE_VALIDATION_ID,
            "expires_at": {"type": "string", "format": "date-time", "maxLength": 64},
        },
        "required": ["validation_id", "expires_at"],
        "additionalProperties": False,
    },
)
ANDROID_AUTHORIZE_ACTIVE_VALIDATION = _schema(
    "android_authorize_active_validation",
    "Consume a one-time Approval Token issued to the human Operator on the Runtime controlling TTY. Python verifies authenticity, exact Validation context, single use, and expiry; this tool cannot create approval.",
    {
        "type": "object",
        "properties": {
            "validation_id": _ACTIVE_VALIDATION_ID,
            "level": {"type": "string", "enum": ["READ_ONLY", "PASSIVE_OBSERVATION", "ACTIVE_VALIDATION", "DESTRUCTIVE_ACTION"]},
            "allowed_capabilities": _ACTIVE_CAPABILITIES,
            "expires_at": {"type": "string", "format": "date-time", "maxLength": 64},
            "approval_token": {
                "type": "string",
                "minLength": 43,
                "maxLength": 43,
                "pattern": "^[A-Za-z0-9_-]{43}$",
            },
        },
        "required": ["validation_id", "level", "allowed_capabilities", "expires_at", "approval_token"],
        "additionalProperties": False,
    },
)
ANDROID_SUBMIT_ACTIVE_VALIDATION = _schema(
    "android_submit_active_validation",
    "Submit an authorized Validation through TaskValidator and TaskManager. Repeating the same Validation ID is idempotent and reuses its Execution ID.",
    {
        "type": "object",
        "properties": {"validation_id": _ACTIVE_VALIDATION_ID},
        "required": ["validation_id"],
        "additionalProperties": False,
    },
)
ANDROID_GET_ACTIVE_VALIDATION_STATUS = _schema(
    "android_get_active_validation_status",
    "Get Python-controlled Validation state, actual Task/Script status, Execution ID, Evidence chain status, and partial-failure limitations.",
    {
        "type": "object",
        "properties": {"validation_id": _ACTIVE_VALIDATION_ID},
        "required": ["validation_id"],
        "additionalProperties": False,
    },
)
ANDROID_CANCEL_ACTIVE_VALIDATION = _schema(
    "android_cancel_active_validation",
    "Request cancellation through the existing TaskManager. Poll status for actual CANCELLED, FAILED, or STOP_UNCONFIRMED results; partial Evidence is not a successful validation.",
    {
        "type": "object",
        "properties": {"validation_id": _ACTIVE_VALIDATION_ID},
        "required": ["validation_id"],
        "additionalProperties": False,
    },
)

ANDROID_PREPARE_WEBVIEW_VALIDATION = {
    **ANDROID_PREPARE_ACTIVE_VALIDATION, "name": "android_prepare_webview_validation",
    "description": "Prepare the governed Bridge Registration Validation vertical slice using an existing InsecureShop Candidate and READY Plan. No script or JS input.",
}
ANDROID_AUTHORIZE_WEBVIEW_VALIDATION = {
    **ANDROID_AUTHORIZE_ACTIVE_VALIDATION, "name": "android_authorize_webview_validation",
    "description": "Forward the existing one-time Operator Token for WebView boundary validation; no self-approval.",
}
ANDROID_SUBMIT_WEBVIEW_VALIDATION = {
    **ANDROID_SUBMIT_ACTIVE_VALIDATION, "name": "android_submit_webview_validation",
    "description": "Submit a governed WebView boundary validation through the existing Active Validation Worker.",
}
ANDROID_GET_WEBVIEW_VALIDATION_STATUS = {
    **ANDROID_GET_ACTIVE_VALIDATION_STATUS, "name": "android_get_webview_validation_status",
    "description": "Read governed WebView validation Task and Evidence status without inferring vulnerability.",
}
ANDROID_CANCEL_WEBVIEW_VALIDATION = {
    **ANDROID_CANCEL_ACTIVE_VALIDATION, "name": "android_cancel_webview_validation",
    "description": "Cancel the existing governed WebView validation Runtime Task.",
}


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
        ANDROID_SUBMIT_RUNTIME_TASK,
        ANDROID_EXECUTE_FRIDA_SCRIPT,
        ANDROID_GET_RUNTIME_TASK,
        ANDROID_CANCEL_RUNTIME_TASK,
        ANDROID_GET_TASK_OBSERVATIONS,
        ANDROID_GET_SCRIPT_EXECUTION,
        ANDROID_STOP_SCRIPT_EXECUTION,
        ANDROID_GET_SCRIPT_EVIDENCE,
        ANDROID_ORCHESTRATE_INTENT_VALIDATION,
        ANDROID_PREPARE_ACTIVE_VALIDATION,
        ANDROID_REQUEST_ACTIVE_VALIDATION_APPROVAL,
        ANDROID_AUTHORIZE_ACTIVE_VALIDATION,
        ANDROID_SUBMIT_ACTIVE_VALIDATION,
        ANDROID_GET_ACTIVE_VALIDATION_STATUS,
        ANDROID_CANCEL_ACTIVE_VALIDATION,
        ANDROID_WEBVIEW_SECURITY_TEST,
        ANDROID_PREPARE_WEBVIEW_NAVIGATION_VALIDATION,
        ANDROID_GET_WEBVIEW_TEST_REPORT,
        ANDROID_PREPARE_WEBVIEW_VALIDATION,
        ANDROID_AUTHORIZE_WEBVIEW_VALIDATION,
        ANDROID_SUBMIT_WEBVIEW_VALIDATION,
        ANDROID_GET_WEBVIEW_VALIDATION_STATUS,
        ANDROID_CANCEL_WEBVIEW_VALIDATION,
    )
}

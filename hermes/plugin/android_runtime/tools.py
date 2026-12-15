"""Hermes tool handlers and a bounded, loopback-only Runtime API client."""

from __future__ import annotations

import json
import logging
import math
import os
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from typing import Any, Callable

logger = logging.getLogger(__name__)
_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_PACKAGE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
_SESSION_RE = re.compile(r"^SES_[a-f0-9]{32}$")
_TASK_RE = re.compile(r"^TASK_[a-f0-9]{32}$")
_EXECUTION_RE = re.compile(r"^EXE_[a-f0-9]{32}$")
_WEBVIEW_RUN_RE = re.compile(r"^WVR_[a-f0-9]{32}$")
_VALIDATION_RE = re.compile(r"^VAL_[a-f0-9]{32}$")
_ACTIVE_TYPES = ("RUNTIME_PROBE", "INTENT_DELIVERY_PROBE")
_SECRET_RE = re.compile(r"(?i)(token|password|secret|api[_-]?key|authorization)(\s*[:=]\s*)([^\s,;]+)")


class ToolFailure(Exception):
    def __init__(
        self,
        error_code: str,
        error_message: str,
        *,
        retryable: bool = False,
        context: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(error_message)
        self.error_code = error_code
        self.error_message = _safe_message(error_message)
        self.retryable = retryable
        self.context = context or {}


def _safe_message(value: object) -> str:
    text = str(value or "").strip()
    text = _SECRET_RE.sub(r"\1\2[REDACTED]", text)
    if "Traceback (most recent call last)" in text:
        text = text.split("Traceback (most recent call last)", 1)[0]
    return text[:800]


def _error(failure: ToolFailure) -> dict[str, Any]:
    return {
        "error_code": failure.error_code,
        "error_message": failure.error_message,
        "retryable": failure.retryable,
        "context": failure.context,
    }


def _json_result(action: Callable[[], dict[str, Any]]) -> str:
    try:
        result = action()
    except ToolFailure as exc:
        result = _error(exc)
    except Exception as exc:  # Hermes handlers must never leak a traceback as a tool result.
        logger.error("Android Runtime tool failed with %s", type(exc).__name__)
        result = _error(
            ToolFailure(
                "PLUGIN_INTERNAL_ERROR",
                "The Android Runtime Plugin could not complete the operation",
                context={"exception_type": type(exc).__name__},
            )
        )
    return json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


class RuntimeAPIClient:
    def __init__(
        self,
        base_url: str | None = None,
        timeout_seconds: float | None = None,
        opener: Any = None,
    ) -> None:
        raw_url = base_url or os.getenv("ANDROID_RUNTIME_API_URL", "http://127.0.0.1:8765")
        try:
            parsed = urllib.parse.urlsplit(raw_url)
            port = parsed.port
        except ValueError as exc:
            raise ToolFailure(
                "INVALID_PLUGIN_CONFIGURATION", "ANDROID_RUNTIME_API_URL has an invalid port"
            ) from exc
        if (
            parsed.scheme != "http"
            or parsed.hostname not in {"127.0.0.1", "::1", "localhost"}
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or (parsed.path not in {"", "/"})
        ):
            raise ToolFailure(
                "INVALID_PLUGIN_CONFIGURATION",
                "Runtime API URL must be plain HTTP on 127.0.0.1, ::1, or localhost without credentials",
            )
        host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
        self.base_url = f"http://{host}{f':{port}' if port is not None else ''}"
        raw_timeout = timeout_seconds if timeout_seconds is not None else os.getenv(
            "ANDROID_RUNTIME_API_TIMEOUT_SECONDS", "35"
        )
        try:
            self.timeout_seconds = float(raw_timeout)
        except (TypeError, ValueError) as exc:
            raise ToolFailure(
                "INVALID_PLUGIN_CONFIGURATION", "Runtime API timeout must be numeric"
            ) from exc
        if not 0.1 <= self.timeout_seconds <= 120:
            raise ToolFailure(
                "INVALID_PLUGIN_CONFIGURATION", "Runtime API timeout must be between 0.1 and 120 seconds"
            )
        self._opener = opener or urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect()
        )

    @staticmethod
    def _decode_response(response: Any) -> dict[str, Any]:
        content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise ToolFailure(
                "INVALID_RUNTIME_RESPONSE",
                "Runtime API returned a non-JSON response",
                context={"content_type": content_type or "unknown"},
            )
        body = response.read(_MAX_RESPONSE_BYTES + 1)
        if len(body) > _MAX_RESPONSE_BYTES:
            raise ToolFailure(
                "INVALID_RUNTIME_RESPONSE", "Runtime API response exceeded the 2 MiB safety limit"
            )
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ToolFailure(
                "INVALID_RUNTIME_RESPONSE", "Runtime API returned malformed JSON", retryable=True
            ) from exc
        if not isinstance(payload, dict):
            raise ToolFailure(
                "INVALID_RUNTIME_RESPONSE", "Runtime API JSON response must be an object"
            )
        return payload

    def request(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        if method not in {"GET", "POST"} or not path.startswith("/"):
            raise ToolFailure("PLUGIN_INTERNAL_ERROR", "Invalid internal Runtime API request")
        data = None
        headers = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            f"{self.base_url}{path}", data=data, headers=headers, method=method
        )
        try:
            with self._opener.open(request, timeout=self.timeout_seconds) as response:
                return self._decode_response(response)
        except urllib.error.HTTPError as exc:
            try:
                payload = self._decode_response(exc)
            except ToolFailure:
                payload = {}
            finally:
                exc.close()
            required = {"error_code", "error_message", "retryable", "context"}
            if required.issubset(payload):
                raise ToolFailure(
                    str(payload["error_code"]),
                    str(payload["error_message"]),
                    retryable=payload["retryable"] is True,
                    context=payload["context"] if isinstance(payload["context"], dict) else {},
                ) from None
            raise ToolFailure(
                "RUNTIME_HTTP_ERROR",
                f"Runtime API returned HTTP {exc.code} without a structured error",
                retryable=exc.code >= 500,
                context={"status_code": exc.code},
            ) from None
        except (urllib.error.URLError, socket.timeout, TimeoutError) as exc:
            reason = getattr(exc, "reason", exc)
            raise ToolFailure(
                "RUNTIME_UNREACHABLE",
                f"Cannot reach the local Runtime API: {_safe_message(reason)}",
                retryable=True,
                context={"base_url": self.base_url},
            ) from exc


def _get_client() -> RuntimeAPIClient:
    return RuntimeAPIClient()


def _validate_keys(args: Any, allowed: set[str], required: set[str] = set()) -> dict[str, Any]:
    if not isinstance(args, dict):
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "Tool arguments must be a JSON object")
    unknown = sorted(set(args) - allowed)
    missing = sorted(required - set(args))
    if unknown or missing:
        raise ToolFailure(
            "INVALID_TOOL_ARGUMENTS",
            "Tool arguments contain unknown or missing fields",
            context={"unknown_fields": unknown, "missing_fields": missing},
        )
    return args


def _serial(args: dict[str, Any]) -> str:
    value = args.get("device_serial")
    if not isinstance(value, str) or not _SERIAL_RE.fullmatch(value):
        raise ToolFailure(
            "INVALID_TOOL_ARGUMENTS", "device_serial has an invalid format", context={"field": "device_serial"}
        )
    return value


def _session(args: dict[str, Any]) -> str:
    value = args.get("session_id")
    if not isinstance(value, str) or not _SESSION_RE.fullmatch(value):
        raise ToolFailure(
            "INVALID_TOOL_ARGUMENTS", "session_id has an invalid format", context={"field": "session_id"}
        )
    return value


def _quoted(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def _no_args(args: Any) -> None:
    _validate_keys(args, set())


def android_runtime_status(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _no_args(args)
        return _get_client().request("GET", "/health")

    return _json_result(action)


def android_list_devices(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _no_args(args)
        return _get_client().request("GET", "/api/v1/devices")

    return _json_result(action)


def android_get_device_info(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _validate_keys(args, {"device_serial"}, {"device_serial"})
        serial = _serial(args)
        return _get_client().request("GET", f"/api/v1/devices/{_quoted(serial)}")

    return _json_result(action)


def android_list_running_apps(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _validate_keys(args, {"device_serial"}, {"device_serial"})
        serial = _serial(args)
        return _get_client().request("GET", f"/api/v1/devices/{_quoted(serial)}/apps/running")

    return _json_result(action)


def android_attach_session(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _validate_keys(args, {"device_serial", "package_name", "pid", "session_id"})
        client = _get_client()
        if "session_id" in args:
            if any(key in args for key in ("device_serial", "package_name", "pid")):
                raise ToolFailure(
                    "INVALID_TOOL_ARGUMENTS",
                    "Use either session_id alone or device_serial/package_name/pid, not both",
                )
            session_id = _session(args)
            created = False
        else:
            _validate_keys(args, {"device_serial", "package_name", "pid"}, {"device_serial", "package_name", "pid"})
            serial = _serial(args)
            package_name = args.get("package_name")
            pid = args.get("pid")
            if not isinstance(package_name, str) or len(package_name) > 255 or not _PACKAGE_RE.fullmatch(package_name):
                raise ToolFailure(
                    "INVALID_TOOL_ARGUMENTS", "package_name has an invalid format", context={"field": "package_name"}
                )
            if isinstance(pid, bool) or not isinstance(pid, int) or not 1 <= pid <= 4_194_304:
                raise ToolFailure(
                    "INVALID_TOOL_ARGUMENTS", "pid must be an integer between 1 and 4194304", context={"field": "pid"}
                )
            created_session = client.request(
                "POST",
                "/api/v1/sessions",
                {"device_serial": serial, "package_name": package_name, "pid": pid},
            )
            session_id = created_session.get("session_id")
            if not isinstance(session_id, str) or not _SESSION_RE.fullmatch(session_id):
                raise ToolFailure(
                    "INVALID_RUNTIME_RESPONSE", "Session creation response has no valid session_id"
                )
            created = True
        try:
            session = client.request(
                "POST", f"/api/v1/sessions/{_quoted(session_id)}/attach", {}
            )
        except ToolFailure as exc:
            context = dict(exc.context)
            context["session_id"] = session_id
            raise ToolFailure(
                exc.error_code, exc.error_message, retryable=exc.retryable, context=context
            ) from exc
        return {"created": created, "session": session}

    return _json_result(action)


def android_get_session_status(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _validate_keys(args, {"session_id"}, {"session_id"})
        session_id = _session(args)
        return _get_client().request("GET", f"/api/v1/sessions/{_quoted(session_id)}")

    return _json_result(action)


def android_runtime_recon(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _validate_keys(args, {"session_id"}, {"session_id"})
        session_id = _session(args)
        return _get_client().request("GET", f"/api/v1/sessions/{_quoted(session_id)}/observation")

    return _json_result(action)


def android_detach_session(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _validate_keys(args, {"session_id"}, {"session_id"})
        session_id = _session(args)
        return _get_client().request("POST", f"/api/v1/sessions/{_quoted(session_id)}/detach", {})

    return _json_result(action)


def _task_target(args: dict[str, Any]) -> dict[str, Any]:
    target = args.get("target")
    _validate_keys(
        target,
        {"device_serial", "package_name", "process_name", "pid", "process_identity"},
        {"device_serial", "package_name", "process_name", "pid"},
    )
    serial = target.get("device_serial")
    package_name = target.get("package_name")
    process_name = target.get("process_name")
    pid = target.get("pid")
    identity = target.get("process_identity")
    if not isinstance(serial, str) or not _SERIAL_RE.fullmatch(serial):
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "target.device_serial is invalid")
    if not isinstance(package_name, str) or not _PACKAGE_RE.fullmatch(package_name):
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "target.package_name is invalid")
    if not isinstance(process_name, str) or not process_name.strip() or len(process_name) > 255:
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "target.process_name is invalid")
    if isinstance(pid, bool) or not isinstance(pid, int) or not 1 <= pid <= 4_194_304:
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "target.pid is invalid")
    if identity is not None and (not isinstance(identity, str) or len(identity) > 80):
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "target.process_identity is invalid")
    result = {
        "device_serial": serial,
        "package_name": package_name,
        "process_name": process_name,
        "pid": pid,
    }
    if identity is not None:
        result["process_identity"] = identity
    return result


def _timeout(args: dict[str, Any]) -> float:
    value = args.get("timeout", 30.0)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0.1 < float(value) <= 300:
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "timeout must be greater than 0.1 and at most 300 seconds")
    return float(value)


def _task_id(args: dict[str, Any]) -> str:
    value = args.get("task_id")
    if not isinstance(value, str) or not _TASK_RE.fullmatch(value):
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "task_id has an invalid format")
    return value


def _execution_id(args: dict[str, Any]) -> str:
    value = args.get("execution_id")
    if not isinstance(value, str) or not _EXECUTION_RE.fullmatch(value):
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "execution_id has an invalid format")
    return value


def android_submit_runtime_task(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _validate_keys(args, {"task_type", "session_id", "target", "parameters", "timeout", "metadata"}, {"task_type", "session_id", "target"})
        task_type = args.get("task_type")
        if task_type not in {"DEVICE_INFO", "APP_PROCESS_LIST", "APP_PROCESS_INFO", "RUNTIME_OBSERVATION", "APP_RUNTIME_ATTACH", "APP_RUNTIME_DETACH", "INTENT_SURFACE_DISCOVERY", "INTENT_RUNTIME_OBSERVATION", "INTENT_CANDIDATE_ANALYSIS"}:
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "Ordinary Runtime Task type is unknown or requires the dedicated Script tool")
        parameters = args.get("parameters", {})
        metadata = args.get("metadata", {})
        if not isinstance(parameters, dict) or not isinstance(metadata, dict):
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "parameters and metadata must be JSON objects")
        body = {
            "task_type": task_type,
            "session_id": _session(args),
            "target": _task_target(args),
            "parameters": parameters,
            "timeout": _timeout(args),
            "metadata": metadata,
        }
        return _get_client().request("POST", "/api/v1/tasks", body)

    return _json_result(action)


def android_execute_frida_script(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        allowed = {"session_id", "target", "source", "purpose", "capabilities", "script_version", "script_id", "expected_observations", "timeout", "metadata"}
        required = {"session_id", "target", "source", "purpose", "capabilities", "script_version"}
        _validate_keys(args, allowed, required)
        target = _task_target(args)
        if "com.insecureshop" in (target["package_name"], target["process_name"]):
            raise ToolFailure("ACTIVE_INSTALLED_APP_SCRIPT_BLOCKED", "InsecureShop requires governed Active Validation")
        source = args.get("source")
        purpose = args.get("purpose")
        version = args.get("script_version")
        capabilities = args.get("capabilities")
        metadata = args.get("metadata", {})
        expected = args.get("expected_observations", [])
        known = {"JAVA_HOOK", "NATIVE_HOOK", "METHOD_TRACE", "ARGUMENT_INSPECTION", "RETURN_VALUE_INSPECTION", "STACK_TRACE", "MEMORY_INSPECTION", "RUNTIME_PROBE"}
        if not isinstance(source, str) or not source.strip() or len(source) > 131_072:
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "source must be non-empty Frida JavaScript within 128 KiB")
        if not isinstance(purpose, str) or not purpose.strip() or len(purpose) > 500:
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "purpose must be non-empty and at most 500 characters")
        if isinstance(version, bool) or not isinstance(version, int) or not 1 <= version <= 1_000_000:
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "script_version is invalid")
        if not isinstance(capabilities, list) or not capabilities or len(set(capabilities)) != len(capabilities) or any(item not in known for item in capabilities):
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "capabilities contains an unknown or duplicate capability")
        if not isinstance(metadata, dict) or not isinstance(expected, list) or any(not isinstance(item, str) or len(item) > 200 for item in expected):
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "metadata or expected_observations is invalid")
        parameters = {
            "script_version": version,
            "source": source,
            "purpose": purpose,
            "capabilities": capabilities,
            "expected_observations": expected,
            "metadata": metadata,
        }
        if "script_id" in args:
            script_id = args["script_id"]
            if not isinstance(script_id, str) or not re.fullmatch(r"SCR_[a-f0-9]{32}", script_id):
                raise ToolFailure("INVALID_TOOL_ARGUMENTS", "script_id has an invalid format")
            parameters["script_id"] = script_id
        body = {
            "task_type": "FRIDA_SCRIPT_EXECUTE",
            "session_id": _session(args),
            "target": _task_target(args),
            "parameters": parameters,
            "timeout": _timeout(args),
            "metadata": {},
        }
        return _get_client().request("POST", "/api/v1/tasks", body)

    return _json_result(action)


def android_get_runtime_task(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _validate_keys(args, {"task_id"}, {"task_id"})
        return _get_client().request("GET", f"/api/v1/tasks/{_quoted(_task_id(args))}")

    return _json_result(action)


def android_cancel_runtime_task(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _validate_keys(args, {"task_id"}, {"task_id"})
        return _get_client().request("POST", f"/api/v1/tasks/{_quoted(_task_id(args))}/cancel", {})

    return _json_result(action)


def android_get_task_observations(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _validate_keys(args, {"task_id"}, {"task_id"})
        return _get_client().request("GET", f"/api/v1/tasks/{_quoted(_task_id(args))}/observations")

    return _json_result(action)


def android_get_script_execution(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _validate_keys(args, {"execution_id"}, {"execution_id"})
        return _get_client().request("GET", f"/api/v1/script-executions/{_quoted(_execution_id(args))}")

    return _json_result(action)


def android_stop_script_execution(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _validate_keys(args, {"execution_id"}, {"execution_id"})
        return _get_client().request("POST", f"/api/v1/script-executions/{_quoted(_execution_id(args))}/stop", {})

    return _json_result(action)


def android_get_script_evidence(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _validate_keys(args, {"execution_id"}, {"execution_id"})
        return _get_client().request("GET", f"/api/v1/script-executions/{_quoted(_execution_id(args))}/evidence")

    return _json_result(action)


def _webview_custom_script(value: Any) -> dict[str, Any]:
    allowed = {"script_id", "script_version", "source", "purpose", "capabilities", "expected_observations", "timeout", "metadata"}
    _validate_keys(value, allowed, {"source", "purpose", "capabilities", "script_version"})
    source = value.get("source")
    purpose = value.get("purpose")
    capabilities = value.get("capabilities")
    version = value.get("script_version")
    expected = value.get("expected_observations", [])
    metadata = value.get("metadata", {})
    known = {"JAVA_HOOK", "NATIVE_HOOK", "METHOD_TRACE", "ARGUMENT_INSPECTION", "RETURN_VALUE_INSPECTION", "STACK_TRACE", "MEMORY_INSPECTION", "RUNTIME_PROBE"}
    if not isinstance(source, str) or not source.strip() or len(source) > 131_072:
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "custom script source must be non-empty and at most 128 KiB")
    if not isinstance(purpose, str) or not purpose.strip() or len(purpose) > 500:
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "custom script purpose is invalid")
    if isinstance(version, bool) or not isinstance(version, int) or not 1 <= version <= 1_000_000:
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "custom script_version is invalid")
    if not isinstance(capabilities, list) or not capabilities or len(set(capabilities)) != len(capabilities) or any(item not in known for item in capabilities):
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "custom script capabilities are invalid")
    if not isinstance(expected, list) or any(not isinstance(item, str) or not item.strip() or len(item) > 200 for item in expected):
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "custom expected_observations are invalid")
    if not isinstance(metadata, dict):
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "custom script metadata must be an object")
    result = {
        "source": source,
        "purpose": purpose,
        "capabilities": capabilities,
        "script_version": version,
        "expected_observations": expected,
        "metadata": metadata,
    }
    if "script_id" in value:
        script_id = value["script_id"]
        if not isinstance(script_id, str) or not re.fullmatch(r"SCR_[a-f0-9]{32}", script_id):
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "custom script_id is invalid")
        result["script_id"] = script_id
    if "timeout" in value:
        result["timeout"] = _timeout(value)
    return result


def _webview_input(args: dict[str, Any]) -> dict[str, Any]:
    allowed = {"device_serial", "session_id", "package_name", "process_name", "pid", "process_identity", "test_scope", "test_constraints", "custom_scripts", "metadata"}
    required = {"device_serial", "session_id", "package_name", "process_name", "pid", "process_identity", "test_scope", "test_constraints"}
    _validate_keys(args, allowed, required)
    package_name = args.get("package_name")
    process_name = args.get("process_name")
    pid = args.get("pid")
    identity = args.get("process_identity")
    scope = args.get("test_scope")
    constraints = args.get("test_constraints")
    metadata = args.get("metadata", {})
    custom_scripts = args.get("custom_scripts", [])
    if not isinstance(package_name, str) or not _PACKAGE_RE.fullmatch(package_name):
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "package_name is invalid")
    if not isinstance(process_name, str) or not process_name.strip() or len(process_name) > 255:
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "process_name is invalid")
    if isinstance(pid, bool) or not isinstance(pid, int) or not 1 <= pid <= 4_194_304:
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "pid is invalid")
    if not isinstance(identity, str) or not identity.strip() or len(identity) > 80:
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "process_identity is invalid")
    known_scopes = {"DISCOVERY", "CONFIGURATION", "JAVASCRIPT_BRIDGE", "NAVIGATION", "SSL", "FILE_ACCESS"}
    if not isinstance(scope, list) or not scope or len(set(scope)) != len(scope) or any(item not in known_scopes for item in scope):
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "test_scope contains an unknown or duplicate entry")
    _validate_keys(constraints, {"observe_only", "allow_network", "allow_file_reads", "allow_runtime_fixture", "max_script_timeout", "max_findings"})
    if constraints.get("observe_only", True) is not True:
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "observe_only must remain true")
    for key in ("allow_network", "allow_file_reads", "allow_runtime_fixture"):
        if key in constraints and not isinstance(constraints[key], bool):
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", f"{key} must be boolean")
    if "max_script_timeout" in constraints:
        _timeout({"timeout": constraints["max_script_timeout"]})
    if "max_findings" in constraints:
        maximum = constraints["max_findings"]
        if isinstance(maximum, bool) or not isinstance(maximum, int) or not 1 <= maximum <= 200:
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "max_findings must be between 1 and 200")
    if not isinstance(custom_scripts, list) or len(custom_scripts) > 8:
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "custom_scripts must be an array with at most 8 entries")
    if not isinstance(metadata, dict):
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "metadata must be an object")
    return {
        "device_serial": _serial(args),
        "session_id": _session(args),
        "package_name": package_name,
        "process_name": process_name,
        "pid": pid,
        "process_identity": identity,
        "test_scope": scope,
        "test_constraints": constraints,
        "custom_scripts": [_webview_custom_script(item) for item in custom_scripts],
        "metadata": metadata,
    }


def android_orchestrate_intent_validation(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        allowed = {"operation", "analysis_task_id", "candidate_id", "validation_plan_id", "proposal_id", "suggestion"}
        _validate_keys(args, allowed, {"operation"})
        operation = args.get("operation")
        if operation not in {"PREPARE", "SUBMIT", "EVALUATE"}:
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "operation must be PREPARE, SUBMIT, or EVALUATE")
        body: dict[str, Any] = {"operation": operation}
        for key, pattern in (
            ("analysis_task_id", _TASK_RE),
            ("candidate_id", re.compile(r"^CAND_[a-f0-9]{24}$")),
            ("validation_plan_id", re.compile(r"^IVP_[a-f0-9]{24}$")),
            ("proposal_id", re.compile(r"^PRP_[a-f0-9]{24}$")),
        ):
            value = args.get(key)
            if value is not None and (not isinstance(value, str) or not pattern.fullmatch(value)):
                raise ToolFailure("INVALID_TOOL_ARGUMENTS", f"{key} has an invalid format")
            if value is not None:
                body[key] = value
        if "analysis_task_id" not in body or "candidate_id" not in body:
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "analysis_task_id and candidate_id are required")
        if operation == "PREPARE" and "proposal_id" in args:
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "proposal_id is forbidden during PREPARE")
        if operation != "PREPARE" and "suggestion" in args:
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "suggestion is accepted only during PREPARE")
        if operation != "PREPARE" and "proposal_id" not in args:
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "proposal_id is required during SUBMIT/EVALUATE")
        suggestion = args.get("suggestion")
        if suggestion is not None:
            if not isinstance(suggestion, dict) or set(suggestion) != {"decision", "reasoning"}:
                raise ToolFailure("INVALID_TOOL_ARGUMENTS", "suggestion must contain only decision and reasoning")
            if suggestion["decision"] not in {"ACCEPT_FOR_VALIDATION", "NEED_MORE_EVIDENCE", "DEFER", "REJECT", "BLOCKED"}:
                raise ToolFailure("INVALID_TOOL_ARGUMENTS", "suggestion.decision is invalid")
            reasoning = suggestion["reasoning"]
            if not isinstance(reasoning, list) or len(reasoning) > 16 or any(
                not isinstance(item, str) or not item.strip() or len(item) > 500 for item in reasoning
            ):
                raise ToolFailure("INVALID_TOOL_ARGUMENTS", "suggestion.reasoning is invalid")
            body["suggestion"] = suggestion
        return _get_client().request("POST", "/api/v1/intents/validation/orchestration", body)

    return _json_result(action)


def android_webview_security_test(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        body = _webview_input(args)
        return _get_client().request("POST", "/api/v1/webview/tests", body)

    return _json_result(action)


def android_get_webview_test_report(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _validate_keys(args, {"test_run_id"}, {"test_run_id"})
        test_run_id = args.get("test_run_id")
        if not isinstance(test_run_id, str) or not _WEBVIEW_RUN_RE.fullmatch(test_run_id):
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "test_run_id has an invalid format")
        return _get_client().request("GET", f"/api/v1/webview/tests/{_quoted(test_run_id)}")

    return _json_result(action)


def _active_validation_id(args: dict[str, Any]) -> str:
    value = args.get("validation_id")
    if not isinstance(value, str) or not _VALIDATION_RE.fullmatch(value):
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "validation_id has an invalid format")
    return value


_ACTIVE_EXPIRY_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})"
)


def _active_expiry(args: dict[str, Any]) -> str:
    value = args.get("expires_at")
    if not isinstance(value, str) or not _ACTIVE_EXPIRY_RE.fullmatch(value):
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "expires_at must use extended RFC 3339 format with a timezone")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "expires_at is not a valid calendar timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "expires_at must include a timezone")
    return value


def _active_capabilities(value: Any) -> list[str]:
    if (
        not isinstance(value, list)
        or not 1 <= len(value) <= 4
        or len(set(value)) != len(value)
        or any(item not in _ACTIVE_TYPES for item in value)
    ):
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "Only unique registered capabilities are available")
    return value


def _active_policy(value: Any) -> dict[str, Any]:
    allowed = {
        "max_execution_time", "max_script_size", "max_payload_size", "max_actions", "max_retries",
        "allowed_capabilities", "network_access", "file_access", "process_access", "requires_user_approval",
    }
    _validate_keys(value, allowed)
    result = dict(value)
    numeric = {
        "max_execution_time": (0.1, 30.0, False),
        "max_script_size": (1, 131_072, True),
        "max_payload_size": (1, 16_384, True),
        "max_actions": (0, 8, True),
        "max_retries": (0, 3, True),
    }
    for key, (minimum, maximum, integer_only) in numeric.items():
        if key not in result:
            continue
        item = result[key]
        in_range = minimum < item <= maximum if key == "max_execution_time" else minimum <= item <= maximum
        if (
            isinstance(item, bool)
            or not isinstance(item, int if integer_only else (int, float))
            or isinstance(item, float) and not math.isfinite(item)
            or not in_range
        ):
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", f"execution_policy.{key} is outside its allowed range")
    for key in ("network_access", "file_access", "process_access", "requires_user_approval"):
        if key in result and not isinstance(result[key], bool):
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", f"execution_policy.{key} must be boolean")
    if "allowed_capabilities" in result:
        result["allowed_capabilities"] = _active_capabilities(result["allowed_capabilities"])
    return result


def _active_actions(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not 1 <= len(value) <= 8:
        raise ToolFailure("INVALID_TOOL_ARGUMENTS", "requested_actions must be a bounded non-empty array")
    result = []
    for item in value:
        _validate_keys(item, {"action", "payload"}, {"action"})
        if item["action"] not in _ACTIVE_TYPES or (item["action"] == "INTENT_DELIVERY_PROBE" and item.get("payload")):
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "Unsupported action or installed-app input")
        payload = item.get("payload", {})
        if not isinstance(payload, dict) or len(payload) > 8:
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "Action payload must be an object with at most 8 fields")
        for key, entry in payload.items():
            if not isinstance(key, str) or not 1 <= len(key) <= 64:
                raise ToolFailure("INVALID_TOOL_ARGUMENTS", "Action payload keys are invalid")
            if isinstance(entry, (dict, list)) or not isinstance(entry, (str, int, float, bool, type(None))):
                raise ToolFailure("INVALID_TOOL_ARGUMENTS", "Action payload values must be JSON scalars")
            if isinstance(entry, float) and not math.isfinite(entry):
                raise ToolFailure("INVALID_TOOL_ARGUMENTS", "Action payload numbers must be finite")
        result.append({"action": item["action"], "payload": payload})
    return result


def android_prepare_active_validation(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        allowed = {
            "analysis_task_id", "candidate_id", "validation_plan_id", "validation_type",
            "execution_policy", "requested_actions",
        }
        _validate_keys(args, allowed, {"analysis_task_id", "candidate_id", "validation_plan_id", "validation_type"})
        identifiers = {}
        for key, pattern in (
            ("analysis_task_id", _TASK_RE),
            ("candidate_id", re.compile(r"^CAND_[a-f0-9]{24}$")),
            ("validation_plan_id", re.compile(r"^IVP_[a-f0-9]{24}$")),
        ):
            value = args.get(key)
            if not isinstance(value, str) or not pattern.fullmatch(value):
                raise ToolFailure("INVALID_TOOL_ARGUMENTS", f"{key} has an invalid format")
            identifiers[key] = value
        if args.get("validation_type") not in _ACTIVE_TYPES:
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "Unsupported validation type")
        body: dict[str, Any] = {**identifiers, "validation_type": args["validation_type"]}
        if "execution_policy" in args:
            body["execution_policy"] = _active_policy(args["execution_policy"])
        if "requested_actions" in args:
            body["requested_actions"] = _active_actions(args["requested_actions"])
        return _get_client().request("POST", "/api/v1/active-validations/prepare", body)

    return _json_result(action)


def android_request_active_validation_approval(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        allowed = {"validation_id", "expires_at"}
        _validate_keys(args, allowed, allowed)
        validation_id = _active_validation_id(args)
        expires_at = _active_expiry(args)
        return _get_client().request(
            "POST",
            f"/api/v1/active-validations/{_quoted(validation_id)}/approval-request",
            {"expires_at": expires_at},
        )

    return _json_result(action)


def android_authorize_active_validation(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        allowed = {"validation_id", "level", "allowed_capabilities", "expires_at", "approval_token"}
        _validate_keys(args, allowed, allowed)
        validation_id = _active_validation_id(args)
        if args.get("level") not in {"READ_ONLY", "PASSIVE_OBSERVATION", "ACTIVE_VALIDATION", "DESTRUCTIVE_ACTION"}:
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "Authorization level is invalid")
        expires_at = _active_expiry(args)
        approval_token = args.get("approval_token")
        if not isinstance(approval_token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", approval_token):
            raise ToolFailure("INVALID_TOOL_ARGUMENTS", "approval_token must be an operator-issued opaque Token")
        body = {
            "level": args["level"],
            "allowed_capabilities": _active_capabilities(args["allowed_capabilities"]),
            "expires_at": expires_at,
            "approval_token": approval_token,
        }
        return _get_client().request("POST", f"/api/v1/active-validations/{_quoted(validation_id)}/authorize", body)

    return _json_result(action)


def android_submit_active_validation(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _validate_keys(args, {"validation_id"}, {"validation_id"})
        validation_id = _active_validation_id(args)
        return _get_client().request("POST", f"/api/v1/active-validations/{_quoted(validation_id)}/submit")

    return _json_result(action)


def android_get_active_validation_status(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _validate_keys(args, {"validation_id"}, {"validation_id"})
        validation_id = _active_validation_id(args)
        return _get_client().request("GET", f"/api/v1/active-validations/{_quoted(validation_id)}")

    return _json_result(action)


def android_cancel_active_validation(args: dict, **kwargs: Any) -> str:
    def action() -> dict[str, Any]:
        _validate_keys(args, {"validation_id"}, {"validation_id"})
        validation_id = _active_validation_id(args)
        return _get_client().request("POST", f"/api/v1/active-validations/{_quoted(validation_id)}/cancel")

    return _json_result(action)


# Phase 3F-1 WebView tools are deliberately thin wrappers over the existing
# Active Validation API.  No additional Runtime or Frida execution route exists.
def android_prepare_webview_validation(args: dict, **kwargs: Any) -> str:
    return android_prepare_active_validation(args, **kwargs)


def android_authorize_webview_validation(args: dict, **kwargs: Any) -> str:
    return android_authorize_active_validation(args, **kwargs)


def android_submit_webview_validation(args: dict, **kwargs: Any) -> str:
    return android_submit_active_validation(args, **kwargs)


def android_get_webview_validation_status(args: dict, **kwargs: Any) -> str:
    return android_get_active_validation_status(args, **kwargs)


def android_cancel_webview_validation(args: dict, **kwargs: Any) -> str:
    return android_cancel_active_validation(args, **kwargs)


HANDLERS = {
    "android_runtime_status": android_runtime_status,
    "android_list_devices": android_list_devices,
    "android_get_device_info": android_get_device_info,
    "android_list_running_apps": android_list_running_apps,
    "android_attach_session": android_attach_session,
    "android_get_session_status": android_get_session_status,
    "android_runtime_recon": android_runtime_recon,
    "android_detach_session": android_detach_session,
    "android_submit_runtime_task": android_submit_runtime_task,
    "android_execute_frida_script": android_execute_frida_script,
    "android_get_runtime_task": android_get_runtime_task,
    "android_cancel_runtime_task": android_cancel_runtime_task,
    "android_get_task_observations": android_get_task_observations,
    "android_get_script_execution": android_get_script_execution,
    "android_stop_script_execution": android_stop_script_execution,
    "android_get_script_evidence": android_get_script_evidence,
    "android_orchestrate_intent_validation": android_orchestrate_intent_validation,
    "android_prepare_active_validation": android_prepare_active_validation,
    "android_request_active_validation_approval": android_request_active_validation_approval,
    "android_authorize_active_validation": android_authorize_active_validation,
    "android_submit_active_validation": android_submit_active_validation,
    "android_get_active_validation_status": android_get_active_validation_status,
    "android_cancel_active_validation": android_cancel_active_validation,
    "android_webview_security_test": android_webview_security_test,
    "android_get_webview_test_report": android_get_webview_test_report,
    "android_prepare_webview_validation": android_prepare_webview_validation,
    "android_authorize_webview_validation": android_authorize_webview_validation,
    "android_submit_webview_validation": android_submit_webview_validation,
    "android_get_webview_validation_status": android_get_webview_validation_status,
    "android_cancel_webview_validation": android_cancel_webview_validation,
}

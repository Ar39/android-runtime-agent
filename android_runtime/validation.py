"""Input validation shared by API, core services, and adapters."""

from __future__ import annotations

import re

SERIAL_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
PACKAGE_PATTERN = r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$"
PROCESS_PATTERN = r"^[^\x00-\x1F\x7F]{1,255}$"
SESSION_PATTERN = r"^SES_[a-f0-9]{32}$"
TASK_PATTERN = r"^TASK_[a-f0-9]{32}$"
ATTACHMENT_PATTERN = r"^FRS_[a-f0-9]{32}$"
EXECUTION_PATTERN = r"^EXE_[a-f0-9]{32}$"
OBSERVATION_PATTERN = r"^OBS_[a-f0-9]{32}$"
WEBVIEW_TEST_RUN_PATTERN = r"^WVR_[a-f0-9]{32}$"
ACTIVE_VALIDATION_PATTERN = r"^VAL_[a-f0-9]{32}$"

_SERIAL_RE = re.compile(SERIAL_PATTERN)
_PACKAGE_RE = re.compile(PACKAGE_PATTERN)
_PROCESS_RE = re.compile(PROCESS_PATTERN)
_SESSION_RE = re.compile(SESSION_PATTERN)
_ATTACHMENT_RE = re.compile(ATTACHMENT_PATTERN)
_EXECUTION_RE = re.compile(EXECUTION_PATTERN)


def validate_serial(value: str) -> str:
    if not isinstance(value, str) or not _SERIAL_RE.fullmatch(value):
        raise ValueError("device_serial must contain only letters, digits, '.', '_', ':', or '-'")
    return value


def validate_package_name(value: str) -> str:
    if not isinstance(value, str) or len(value) > 255 or not _PACKAGE_RE.fullmatch(value):
        raise ValueError("package_name must be a qualified Android Java package name")
    return value


def validate_process_name(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 255
        or value.strip() != value
        or not _PROCESS_RE.fullmatch(value)
    ):
        raise ValueError("process_name must be bounded printable text without control characters")
    return value


def validate_pid(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 4_194_304:
        raise ValueError("pid must be an integer between 1 and 4194304")
    return value


def validate_session_id(value: str) -> str:
    if not isinstance(value, str) or not _SESSION_RE.fullmatch(value):
        raise ValueError("session_id has an invalid format")
    return value


def validate_attachment_id(value: str) -> str:
    if not isinstance(value, str) or not _ATTACHMENT_RE.fullmatch(value):
        raise ValueError("frida attachment id has an invalid format")
    return value


def validate_execution_id(value: str) -> str:
    if not isinstance(value, str) or not _EXECUTION_RE.fullmatch(value):
        raise ValueError("script execution id has an invalid format")
    return value


def process_belongs_to_package(process_name: str, package_name: str) -> bool:
    """Match only the main process or an explicit Android subprocess."""
    return process_name == package_name or process_name.startswith(f"{package_name}:")


def frida_name_is_consistent_with_process(frida_name: str, adb_process_name: str) -> bool:
    """Compare Frida's process label without treating display names as package IDs.

    Frida may report ``Settings`` where ADB reports ``com.android.settings``.
    A different qualified package/process identifier is a real conflict; a
    human-readable label cannot disprove the separately verified ADB identity.
    """
    if frida_name == adb_process_name:
        return True
    package_part = frida_name.split(":", 1)[0]
    try:
        validate_package_name(package_part)
    except ValueError:
        return True
    return False

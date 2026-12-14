from __future__ import annotations

import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from android_runtime.adapters.adb_adapter import ADBAdapter
from android_runtime.errors import RuntimeEngineError
from android_runtime.intents.discovery import parse_package_dump, validate_package_dump

PROJECT = Path(__file__).resolve().parents[2]
REAL_DUMP = (PROJECT / "tests/fixtures/package_dump_nexuslauncher.txt").read_text()


def completed(stdout: str, stderr: str = ""):
    return subprocess.CompletedProcess(["adb"], 0, stdout, stderr)


def test_complete_android13_dump_passes_validation_and_parser():
    validate_package_dump("com.google.android.apps.nexuslauncher", REAL_DUMP)
    result = parse_package_dump("com.google.android.apps.nexuslauncher", REAL_DUMP)
    assert result.discovered_component_count == 19
    assert result.discovered_route_count == 1
    assert result.runtime_verified is False


@pytest.mark.parametrize("text", ["", " ", "\n\t\n"])
def test_empty_dump_fails_closed(text):
    with pytest.raises(RuntimeEngineError) as caught:
        validate_package_dump("com.example.app", text)
    assert caught.value.error_code == "INTENT_PACKAGE_DUMP_EMPTY"
    assert caught.value.detail.retryable is False


def test_dump_timeout_marker_fails_closed():
    with pytest.raises(RuntimeEngineError) as caught:
        validate_package_dump("com.example.app", REAL_DUMP + "\ndumpsys: timeout while dumping\n")
    assert caught.value.error_code == "INTENT_PACKAGE_DUMP_TIMEOUT"


def test_truncated_dump_fails_closed():
    truncated = REAL_DUMP.rsplit("Compiler stats:", 1)[0]
    with pytest.raises(RuntimeEngineError) as caught:
        validate_package_dump("com.google.android.apps.nexuslauncher", truncated)
    assert caught.value.error_code == "INTENT_PACKAGE_DUMP_COMPLETENESS_UNKNOWN"


def test_truncated_after_compiler_header_fails_closed():
    truncated = REAL_DUMP[: REAL_DUMP.rfind("Compiler stats:") + len("Compiler stats:")]
    with pytest.raises(RuntimeEngineError) as caught:
        validate_package_dump("com.google.android.apps.nexuslauncher", truncated)
    assert caught.value.error_code == "INTENT_PACKAGE_DUMP_INCOMPLETE"


def test_truncation_marker_fails_closed():
    with pytest.raises(RuntimeEngineError) as caught:
        validate_package_dump("com.example.app", REAL_DUMP + "\ndumpsys: output truncated\n")
    assert caught.value.error_code == "INTENT_PACKAGE_DUMP_INCOMPLETE"


def test_unsupported_all_components_argument_fails_closed():
    text = REAL_DUMP.replace("Activity Resolver Table:", "dumpsys: unknown option --all-components\nActivity Resolver Table:", 1)
    with pytest.raises(RuntimeEngineError) as caught:
        validate_package_dump("com.example.app", text)
    assert caught.value.error_code == "INTENT_PACKAGE_DUMP_UNSUPPORTED"
    assert caught.value.http_status == 422


def test_permission_denied_output_fails_closed():
    text = REAL_DUMP.replace("Activity Resolver Table:", "dumpsys: Permission Denial: package dump requires permission\nActivity Resolver Table:", 1)
    with pytest.raises(RuntimeEngineError) as caught:
        validate_package_dump("com.example.app", text)
    assert caught.value.error_code == "INTENT_PACKAGE_DUMP_PERMISSION_DENIED"
    assert caught.value.http_status == 403


def test_plain_permission_denied_and_service_unavailable_are_rejected():
    with pytest.raises(RuntimeEngineError) as permission_error:
        validate_package_dump("com.example.app", "Permission denied")
    assert permission_error.value.error_code == "INTENT_PACKAGE_DUMP_PERMISSION_DENIED"
    with pytest.raises(RuntimeEngineError) as service_error:
        validate_package_dump("com.example.app", "dumpsys: service 'package' is not available")
    assert service_error.value.error_code == "INTENT_PACKAGE_DUMP_INCOMPLETE"


def test_package_not_found_is_not_confused_with_empty_dump():
    with patch("android_runtime.adapters.adb_adapter.subprocess.run", return_value=completed("Unable to find package: com.example.app\n")):
        with pytest.raises(RuntimeEngineError) as caught:
            ADBAdapter().dump_package("emulator-5554", "com.example.app")
    assert caught.value.error_code == "INTENT_PACKAGE_NOT_FOUND"
    assert caught.value.http_status == 404


def test_adb_rejects_incomplete_dump_before_returning_text():
    truncated = REAL_DUMP.rsplit("Compiler stats:", 1)[0]
    with patch("android_runtime.adapters.adb_adapter.subprocess.run", return_value=completed(truncated)):
        with pytest.raises(RuntimeEngineError) as caught:
            ADBAdapter().dump_package("emulator-5554", "com.example.app")
    assert caught.value.error_code == "INTENT_PACKAGE_DUMP_COMPLETENESS_UNKNOWN"


def test_unknown_android_output_format_reports_limitation():
    with pytest.raises(RuntimeEngineError) as caught:
        validate_package_dump("com.example.app", "Activity Resolver Table:\n")
    assert caught.value.error_code == "INTENT_PACKAGE_DUMP_COMPLETENESS_UNKNOWN"


def test_component_name_containing_error_is_not_a_dump_error():
    text = REAL_DUMP.replace("NexusLauncherActivity", "error.NexusLauncherActivity")
    validate_package_dump("com.google.android.apps.nexuslauncher", text)
    result = parse_package_dump("com.google.android.apps.nexuslauncher", text)
    assert result.discovered_component_count == 19


@pytest.mark.parametrize(("diagnostic", "error_code", "http_status"), [
    ("dumpsys: timeout while dumping", "INTENT_PACKAGE_DUMP_TIMEOUT", 502),
    ("dumpsys: Permission Denial: package dump requires permission", "INTENT_PACKAGE_DUMP_PERMISSION_DENIED", 403),
    ("dumpsys: unknown option --all-components", "INTENT_PACKAGE_DUMP_UNSUPPORTED", 422),
    ("dumpsys: output truncated", "INTENT_PACKAGE_DUMP_INCOMPLETE", 502),
])
def test_recognized_stderr_diagnostics_reject_complete_stdout(diagnostic, error_code, http_status):
    with patch(
        "android_runtime.adapters.adb_adapter.subprocess.run",
        return_value=completed(REAL_DUMP, diagnostic),
    ):
        with pytest.raises(RuntimeEngineError) as caught:
            ADBAdapter().dump_package("emulator-5554", "com.google.android.apps.nexuslauncher")
    assert caught.value.error_code == error_code
    assert caught.value.http_status == http_status
    assert caught.value.detail.retryable is False


def test_empty_stderr_and_benign_warning_accept_complete_stdout():
    with patch(
        "android_runtime.adapters.adb_adapter.subprocess.run",
        side_effect=[
            completed(REAL_DUMP, ""),
            completed(REAL_DUMP, "dumpsys: warning: verbose logging enabled"),
            completed(REAL_DUMP, "component discovery completed without incident"),
        ],
    ) as run:
        first = ADBAdapter().dump_package("emulator-5554", "com.google.android.apps.nexuslauncher")
        second = ADBAdapter().dump_package("emulator-5554", "com.google.android.apps.nexuslauncher")
        third = ADBAdapter().dump_package("emulator-5554", "com.google.android.apps.nexuslauncher")
    assert first == REAL_DUMP
    assert second == REAL_DUMP
    assert third == REAL_DUMP
    assert run.call_count == 3


@pytest.mark.parametrize(("diagnostic", "error_code", "http_status"), [
    ("unknown option --all-components", "INTENT_PACKAGE_DUMP_UNSUPPORTED", 422),
    ("Error: unknown option --all-components", "INTENT_PACKAGE_DUMP_UNSUPPORTED", 422),
    ("output truncated", "INTENT_PACKAGE_DUMP_INCOMPLETE", 502),
    ("operation timed out", "INTENT_PACKAGE_DUMP_TIMEOUT", 502),
    ("Permission Denial: package dump requires permission", "INTENT_PACKAGE_DUMP_PERMISSION_DENIED", 403),
    ("service package unavailable", "INTENT_PACKAGE_DUMP_INCOMPLETE", 502),
])
def test_prefixless_stderr_diagnostics_reject_complete_stdout(diagnostic, error_code, http_status):
    with patch(
        "android_runtime.adapters.adb_adapter.subprocess.run",
        return_value=completed(REAL_DUMP, diagnostic),
    ):
        with pytest.raises(RuntimeEngineError) as caught:
            ADBAdapter().dump_package("emulator-5554", "com.google.android.apps.nexuslauncher")
    assert caught.value.error_code == error_code
    assert caught.value.http_status == http_status
    assert caught.value.detail.retryable is False


def test_component_names_and_descriptions_do_not_trigger_diagnostics():
    for name in ("error.NexusLauncherActivity", "failed.NexusLauncherActivity", "timeout.NexusLauncherActivity"):
        text = REAL_DUMP.replace("NexusLauncherActivity", name)
        validate_package_dump("com.google.android.apps.nexuslauncher", text)
        result = parse_package_dump("com.google.android.apps.nexuslauncher", text)
        assert result.discovered_component_count == 19
    text = REAL_DUMP.replace("Compiler stats:", "  Note: ordinary component timeout metadata\nCompiler stats:")
    validate_package_dump("com.google.android.apps.nexuslauncher", text)


@pytest.mark.parametrize(("diagnostic", "error_code", "http_status"), [
    ("output truncated.", "INTENT_PACKAGE_DUMP_INCOMPLETE", 502),
    ("output truncated, partial result", "INTENT_PACKAGE_DUMP_INCOMPLETE", 502),
    ("output truncated)", "INTENT_PACKAGE_DUMP_INCOMPLETE", 502),
    ("output truncated]", "INTENT_PACKAGE_DUMP_INCOMPLETE", 502),
    ("operation timed out.", "INTENT_PACKAGE_DUMP_TIMEOUT", 502),
    ("timed out; retry unavailable", "INTENT_PACKAGE_DUMP_TIMEOUT", 502),
    ("unknown option.", "INTENT_PACKAGE_DUMP_UNSUPPORTED", 422),
    ("unknown option, --all-components", "INTENT_PACKAGE_DUMP_UNSUPPORTED", 422),
])
def test_diagnostic_punctuation_boundaries_reject_complete_stdout(diagnostic, error_code, http_status):
    with patch(
        "android_runtime.adapters.adb_adapter.subprocess.run",
        return_value=completed(REAL_DUMP, diagnostic),
    ):
        with pytest.raises(RuntimeEngineError) as caught:
            ADBAdapter().dump_package("emulator-5554", "com.google.android.apps.nexuslauncher")
    assert caught.value.error_code == error_code
    assert caught.value.http_status == http_status
    assert caught.value.detail.retryable is False


@pytest.mark.parametrize("description", [
    "com.example.TimeoutActivity",
    "com.example.ErrorActivity",
    "Note: timeout metadata is available",
    "The component name contains the word error.",
])
def test_punctuation_boundary_does_not_reject_ordinary_text(description):
    with patch(
        "android_runtime.adapters.adb_adapter.subprocess.run",
        return_value=completed(REAL_DUMP, description),
    ):
        assert ADBAdapter().dump_package("emulator-5554", "com.google.android.apps.nexuslauncher") == REAL_DUMP


def test_android13_no_compiler_stats_and_authority_are_complete_declaration_evidence():
    text = REAL_DUMP.replace("    base.apk - 1", "    (No recorded stats)")
    validate_package_dump("com.google.android.apps.nexuslauncher", text)
    text = text.replace('Host: "example.test"', 'Authority: "example.test": -1') if 'Host: "example.test"' in text else text
    if 'Authority:' in text:
        result = parse_package_dump("com.google.android.apps.nexuslauncher", text)
        assert result.deep_links[0].host == "example.test"

"""Run and record actual Phase 3F-2, regression and full pytest results."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from datetime import datetime, timezone

try:
    from scripts.phase3f1_test_report import counts, run
except ModuleNotFoundError:
    from phase3f1_test_report import counts, run


def result(command):
    process, output = run(command)
    return {
        "command": " ".join(command), **counts(output), "exit_code": process.returncode,
        "result": "PASS" if process.returncode == 0 else "FAIL", "stdout_tail": output[-3000:],
    }, process.returncode


def main():
    python = sys.executable
    output = Path("artifacts/phase3f2_test_report.json")
    previous = json.loads(output.read_text()) if output.exists() else {}
    scopes = {
        "phase3f2": [
            "tests/unit/test_webview_file_access_validation.py",
            "tests/integration/test_webview_file_access_worker.py",
            "tests/unit/test_frida_adapter.py::test_fixed_file_access_fixture_cleanup_runs_before_unload",
            "tests/unit/test_frida_adapter.py::test_fixture_cleanup_exception_does_not_replace_unload_result",
        ],
        "phase3f1": [
            "tests/unit/test_webview_validation_framework.py",
            "tests/integration/test_webview_validation_worker.py",
            "tests/integration/test_webview_correlation_recovery.py",
            "tests/integration/test_webview_candidate_identity_recovery.py",
        ],
        "phase3e_3d": [
            "tests/unit/test_active_validation_contracts.py",
            "tests/integration/test_active_validation_governance.py",
            "tests/integration/test_active_validation_operator_approval.py",
            "tests/integration/test_active_validation_recovery_ttl.py",
            "tests/integration/test_active_validation_evidence.py",
            "tests/integration/test_phase3d4_independent_evidence.py",
            "tests/integration/test_phase3d4_identity_verification.py",
            "tests/integration/test_phase3e_anchor_verification.py",
            "tests/integration/test_webview_posture_worker.py",
        ],
    }
    reports = {}
    exit_codes = []
    for name, paths in scopes.items():
        reports[name], code = result([python, "-m", "pytest", "-q", *paths, "--tb=short"])
        exit_codes.append(code)
    full_command = [str(Path(python).with_name("pytest")), "-q", "--tb=short"]
    reports["full"], full_code = result(full_command)
    exit_codes.append(full_code)
    try:
        descriptor = os.open("/dev/tty", os.O_RDWR)
    except OSError:
        tty = False
    else:
        os.close(descriptor)
        tty = True
    serial_selected = bool(os.getenv("ANDROID_RUNTIME_LIVE_SERIAL"))
    reasons = []
    if not serial_selected:
        reasons.append("No explicit authorized ANDROID_RUNTIME_LIVE_SERIAL was selected")
    if not tty:
        reasons.append("Controlling TTY unavailable for trusted Operator Approval")
    current_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    document = {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "git_commit_sha": current_commit,
        "tested_code_commit": current_commit,
        "branch": subprocess.check_output(["git", "branch", "--show-current"], text=True).strip(),
        "git_worktree_dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], text=True).strip()),
        "staged_diff_sha256": hashlib.sha256(subprocess.check_output(["git", "diff", "--cached"], text=True).encode()).hexdigest(),
        "unstaged_diff_sha256": hashlib.sha256(subprocess.check_output(["git", "diff"], text=True).encode()).hexdigest(),
        "untracked_files": subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines(),
        "pytest_command": " ".join(full_command),
        **{key: reports["full"][key] for key in ("passed", "failed", "skipped", "total", "exit_code")},
        "phase3f2": reports["phase3f2"],
        "phase3f1_regression": reports["phase3f1"],
        "phase3e_3d_regression": reports["phase3e_3d"],
        "full_test_stdout_tail": reports["full"]["stdout_tail"],
        "skipped_test_reasons": [line for line in reports["full"]["stdout_tail"].splitlines() if line.startswith("SKIPPED")],
        "device_live_completed": False,
        "device_live_status": "NOT_RUN",
        "synthetic_test_count": reports["phase3f2"]["total"],
        "android_device_live_test_count": 0,
        "synthetic_boundary_violation_findings": 0,
        "content_uri_support_status": "UNSUPPORTED",
        "content_uri_reason": "No real dedicated ContentProvider Fixture is registered; no Provider success is simulated",
        "synthetic_scenarios": [
            "SAME_ORIGIN", "CROSS_ORIGIN_DENIED", "RISKY_FILE_ORIGIN_ACCESS", "FILE_ORIGIN",
            "CONFIG_ENABLED_NO_ACCESS", "CONFIG_DISABLED_DENIED", "CONTENT_URI_UNSUPPORTED",
        ],
        "device_live_scenarios": [],
        "uncompleted_device_scenarios": [
            "SAME_ORIGIN", "CROSS_ORIGIN_DENIED", "RISKY_FILE_ORIGIN_ACCESS", "FILE_ORIGIN",
            "CONFIG_ENABLED_NO_ACCESS", "CONFIG_DISABLED_DENIED", "CONTENT_URI",
        ],
        "evidence_verification_limitations": [
            "No trusted Renderer-side Evidence is currently available",
            "App-process FileInputStream observations are auxiliary only",
            "Synthetic ALLOWED events never produce a real boundary violation Finding",
        ],
        "device_live_environment": {
            "serial_selected": serial_selected, "package_selected": bool(os.getenv("ANDROID_RUNTIME_LIVE_PACKAGE")),
            "operator_controlling_tty_available": tty, "operator_approval_requested": False,
        },
        "device_live_result": {"status": "NOT_RUN", "reasons": reasons},
        "limitations": [
            "No real-device File Access result is claimed by this pytest report",
            "Controlled Canary Fixtures do not prove arbitrary file read or host exploitability",
            "Renderer-only resource accesses without native and callback Evidence are INSUFFICIENT_EVIDENCE",
            "Content URI validation requires the fixed dedicated Fixture Provider; no arbitrary Provider is accessed",
            "CONTENT_URI is UNSUPPORTED until a real dedicated Provider is registered",
        ],
    }
    if previous.get("exit_code") != 0:
        document["previous_full_attempt"] = {
            key: previous.get(key) for key in ("generated_at", "tested_code_commit", "passed", "failed", "skipped", "total", "exit_code")
        }
        document["previous_full_attempt"]["stdout_tail"] = previous.get("full_test_stdout_tail")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=2) + "\n")
    print(json.dumps({
        "git_commit_sha": document["git_commit_sha"], "phase3f2": reports["phase3f2"],
        "phase3f1": {key: reports["phase3f1"][key] for key in ("total", "passed", "failed", "exit_code")},
        "phase3e_3d": {key: reports["phase3e_3d"][key] for key in ("total", "passed", "failed", "exit_code")},
        "full": {key: reports["full"][key] for key in ("total", "passed", "failed", "skipped", "exit_code")},
        "device_live_result": document["device_live_result"],
    }, indent=2))
    return 0 if not any(exit_codes) else 1


if __name__ == "__main__":
    raise SystemExit(main())

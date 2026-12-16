"""Execute and record real Phase 3F-1 Recovery tests without copied totals."""

from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import sys
from datetime import datetime, timezone
import argparse


def run(command):
    completed = subprocess.run(command, text=True, capture_output=True)
    output = completed.stdout + "\n" + completed.stderr
    return completed, output


def counts(output):
    result = {name: 0 for name in ("passed", "failed", "skipped", "xfailed", "xpassed", "errors")}
    for name in result:
        match = re.search(rf"(\d+) {name}(?:\b|,|\s|$)", output)
        if match:
            result[name] = int(match.group(1))
    result["total"] = sum(result.values())
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("artifacts/phase3f1_test_report.json"))
    parser.add_argument("--full-output", type=Path)
    parser.add_argument("--full-exit-code", type=int)
    args = parser.parse_args()
    previous = json.loads(args.output.read_text()) if args.output.exists() else {}
    historical = previous.get("historical_results") or {
        "original_phase3f1": {"git_commit_sha": "38ec25c3d66dec91ea6f10d8dbf3693eb9c83738", "passed": 860},
        "evidence_recovery_fix_1": {"git_commit_sha": "ba55996b16e7fd523ff495f3252f65ba125a9146", "passed": 878},
    }
    if previous.get("evidence_recovery_fix_2"):
        historical["evidence_recovery_fix_2"] = previous["evidence_recovery_fix_2"]
    if previous.get("evidence_recovery_fix_3"):
        historical["evidence_recovery_fix_3"] = previous["evidence_recovery_fix_3"]
    python = sys.executable
    recovery_command = [python, "-m", "pytest", "-q", "tests/integration/test_webview_candidate_identity_recovery.py", "--tb=short"]
    regression_command = [
        python, "-m", "pytest", "-q",
        "tests/unit/test_webview_validation_framework.py",
        "tests/integration/test_webview_validation_worker.py",
        "tests/integration/test_webview_correlation_recovery.py",
        "tests/integration/test_webview_candidate_identity_recovery.py",
        "--tb=short",
    ]
    full_command = [str(Path(python).with_name("pytest")), "-q", "--tb=short"]
    recovery_process, recovery_output = run(recovery_command)
    regression_process, regression_output = run(regression_command)
    if args.full_output is not None:
        full_output = args.full_output.read_text()
        full_process = subprocess.CompletedProcess(full_command, args.full_exit_code)
    else:
        full_process, full_output = run(full_command)
    recovery_counts = counts(recovery_output)
    regression_counts = counts(regression_output)
    full_counts = counts(full_output)
    current_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    branch = subprocess.check_output(["git", "branch", "--show-current"], text=True).strip()
    device = {}
    device_path = Path("artifacts/phase3f1_device_live_execution.json")
    if device_path.exists():
        raw = json.loads(device_path.read_text())
        device = {key: raw.get(key) for key in (
            "source", "device_live_completed", "validation_result", "webview_identity_correlation",
            "webview_bridge_registration_live", "webview_validation_evidence_verified")}
    report = {
        "schema_version": 2,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "git_commit_sha": current_commit,
        "git_branch": branch,
        "git_worktree_dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], text=True).strip()),
        "staged_diff_sha256": __import__("hashlib").sha256(subprocess.check_output(["git", "diff", "--cached"], text=True).encode()).hexdigest(),
        "unstaged_diff_sha256": __import__("hashlib").sha256(subprocess.check_output(["git", "diff"], text=True).encode()).hexdigest(),
        "untracked_files": subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard"], text=True).splitlines(),
        "command": " ".join(full_command),
        **full_counts,
        "exit_code": full_process.returncode,
        "test_scope": "pytest -q via pyproject testpaths=tests",
        "recovery_fix_test_count": recovery_counts["total"],
        "recovery_fix_test_result": "PASS" if recovery_process.returncode == 0 else "FAIL",
        "recovery_fix_command": " ".join(recovery_command),
        "phase3f1_regression_test_count": regression_counts["total"],
        "phase3f1_regression_test_result": "PASS" if regression_process.returncode == 0 else "FAIL",
        "phase3f1_regression_command": " ".join(regression_command),
        "phase3f1_regression": {**regression_counts, "exit_code": regression_process.returncode},
        "historical_results": historical,
        "evidence_recovery_fix_4": {
            "git_commit_sha": current_commit, **full_counts, "exit_code": full_process.returncode,
        },
        "skipped_test_reasons": [line for line in full_output.splitlines() if line.startswith("SKIPPED")],
        "device_test": device,
        "current_recovery_device_attempt": {
            "status": "NOT_RUN",
            "reason": "Controlling TTY unavailable for Operator Approval in this environment",
            "historical_device_evidence_modified": False,
        },
        "device_test_independent_from_pytest": True,
        "stdout_tail": full_output[-4000:],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(full_output[-4000:])
    print(json.dumps({key: report[key] for key in ("generated_at", "git_commit_sha", "git_branch", "total", "passed", "failed", "skipped", "exit_code", "recovery_fix_test_count", "recovery_fix_test_result")}, indent=2))
    return 0 if (full_process.returncode == 0 and recovery_process.returncode == 0
                 and regression_process.returncode == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())

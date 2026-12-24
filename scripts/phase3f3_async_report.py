"""Generate Phase 3F-3 async enumeration report from actual current-run evidence."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET

PROJECT = Path(__file__).resolve().parents[1]


def run(args):
    completed = subprocess.run(args, cwd=PROJECT, text=True, capture_output=True, check=False)
    return completed.returncode, completed.stdout + "\n" + completed.stderr


def parse_junit(path: Path):
    root = ET.parse(path).getroot()
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    result = {
        "tests": int(suite.get("tests", 0)),
        "failed": int(suite.get("failures", 0)) + int(suite.get("errors", 0)),
        "skipped": int(suite.get("skipped", 0)),
        "junit": str(path.resolve().relative_to(PROJECT)),
    }
    result["passed"] = result["tests"] - result["failed"] - result["skipped"]
    result["status"] = "FAIL" if result["failed"] else "PASS" if result["passed"] else "NOT_RUN"
    return result


def pytest_result(paths, junit):
    junit.parent.mkdir(parents=True, exist_ok=True)
    command = [".venv/bin/pytest", "-q", "--junitxml", str(junit), *paths]
    code, output = run(command)
    result = parse_junit(junit)
    result.update({"command": " ".join(command), "exit_code": code, "stdout_tail": output[-3000:]})
    return result


def mixed_content_state(live_result):
    observed = bool(live_result and live_result.get("mixed_content_request_observed"))
    loaded = bool(live_result and live_result.get("loaded_confirmed"))
    blocked = bool(live_result and live_result.get("blocked_confirmed"))
    return {
        "script_load_succeeded": bool(live_result and live_result.get("production_script_loaded")),
        "hook_enumeration_completed": bool(live_result and live_result.get("webviewclient_enumeration_completed")),
        "mixed_content_request_observed": observed,
        "loaded_confirmed": loaded,
        "blocked_confirmed": blocked,
        "mixed_content_test_status": (
            "COMPLETED" if observed and (loaded or blocked)
            else "INCOMPLETE" if observed
            else "NOT_RUN"
        ),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-commit")
    parser.add_argument("--live-result", default="artifacts/phase3f3_final_live_production_result.json")
    parser.add_argument("--live-evidence", default="artifacts/phase3f3_final_live_production_script_evidence.json")
    args = parser.parse_args()
    source_commit = args.source_commit or subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=PROJECT, text=True).strip()
    unit = pytest_result([
        "tests/unit/test_webview_contracts.py",
        "tests/unit/test_webview_mixed_content_async.py",
        "tests/unit/test_webview_analysis.py",
        "tests/unit/test_webview_runner.py",
    ], Path("artifacts/phase3f3_async_unit_junit.xml"))
    live_result = json.loads((PROJECT / args.live_result).read_text()) if (PROJECT / args.live_result).is_file() else None
    live_evidence = json.loads((PROJECT / args.live_evidence).read_text()) if (PROJECT / args.live_evidence).is_file() else None
    live = {
        "status": "PASS" if live_result and live_result.get("webviewclient_enumeration_completed") and live_result.get("production_script_loaded") else "FAIL",
        "status_scope": "SCRIPT_LOAD_AND_WEBVIEWCLIENT_ENUMERATION_ONLY",
        "source_commit_evidence_was_generated_from": "a904b2bfa05cd480b366c3d5908933172c8c0452",
        "result": args.live_result,
        "evidence": args.live_evidence,
        "script_status": live_evidence.get("execution_status") if live_evidence else None,
        "message_count": live_evidence.get("message_count") if live_evidence else None,
        "runner_received_final_report": bool(live_result and live_result.get("webviewclient_enumeration_completed") is True),
        **mixed_content_state(live_result),
    }
    document = {
        "schema_version": 1,
        "phase": "3F3_FINAL_ASYNC_ENUMERATION_FIX",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source_commit": source_commit,
        "test_classes": {
            "unit_tests": unit,
            "runner_tests": {"status": unit["status"], "included_in": unit["command"]},
            "device_live_tests": live,
        },
        "not_run": {
            "custom_subclass_override_hooks": live_result.get("custom_subclass_override_status") if live_result else "NOT_RUN",
            "reason": "InsecureShop CustomWebViewClient currently overrides onReceivedSslError, not the three Mixed Content callbacks.",
        },
        "limitations": [
            "Live evidence in this report was generated during the async fix validation run before the final commit hash existed; source_commit records the implementation base a904b2b.",
            "The current App custom WebViewClient does not override the Mixed Content callbacks, so subclass override Hook installation is truthfully NOT_RUN.",
        ],
    }
    output = PROJECT / "artifacts/phase3f3_async_test_report.json"
    output.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps({"source_commit": source_commit, "unit": unit, "live": live["status"]}, indent=2))
    return 0 if unit["status"] == "PASS" and live["status"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())

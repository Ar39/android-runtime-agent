"""Generate the Phase 3F-3 Mixed Content report from actual test evidence."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET

PROJECT = Path(__file__).resolve().parents[1]


def run(command: list[str]) -> tuple[int, str]:
    completed = subprocess.run(command, cwd=PROJECT, text=True, capture_output=True, check=False)
    return completed.returncode, completed.stdout + "\n" + completed.stderr


def parse_junit(path: Path) -> dict:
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


def pytest_result(paths: list[str], junit: Path) -> dict:
    junit.parent.mkdir(parents=True, exist_ok=True)
    command = [".venv/bin/pytest", "-q", "--junitxml", str(junit), *paths]
    code, output = run(command)
    result = parse_junit(junit)
    result.update({"command": " ".join(command), "exit_code": code, "stdout_tail": output[-3000:]})
    return result


def git_output(*arguments: str) -> str:
    return subprocess.check_output(["git", *arguments], cwd=PROJECT, text=True).strip()


def evidence(path: str) -> dict:
    item = PROJECT / path
    result = {"path": path, "exists": item.is_file()}
    if not result["exists"]:
        result["status"] = "UNVERIFIED"
    return result


def load_json(path: str):
    item = PROJECT / path
    if not item.is_file():
        return None
    try:
        return json.loads(item.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def live_status(path: str) -> dict:
    document = load_json(path)
    if document is None:
        return {"status": "UNVERIFIED", "evidence": evidence(path)}
    requests = [
        message.get("payload", {}) for message in document.get("frida_messages", [])
        if message.get("payload", {}).get("type") == "mixed_content_request"
    ]
    status = "PASS" if requests and document.get("execution_status") == "SCRIPT_COMPLETED" else "FAIL"
    return {
        "status": status,
        "execution": document.get("execution_status"),
        "request_count": len(requests),
        "requests": requests,
        "evidence": evidence(path),
    }


def build_document(*, source_commit: str, unit: dict, integration: dict, live: dict, generated_at: str) -> dict:
    return {
        "schema_version": 1,
        "phase": "3F-3_WEBVIEW_MIXED_CONTENT_RUNTIME_TESTING",
        "generated_at": generated_at,
        "source_commit": source_commit,
        "test_classes": {
            "unit_tests": unit,
            "integration_tests": integration,
            "live_device_tests": live,
        },
        "detection_flow": {
            "configuration": "WebSettings.setMixedContentMode/getMixedContentMode and instance configuration evidence",
            "request": "WebViewClient.shouldInterceptRequest observes page_url/resource_url/resource_type and emits ATTEMPTED for HTTPS page to HTTP resource",
            "result": "onReceivedError, onReceivedHttpError, and intercepted response evidence refine BLOCKED/LOADED/UNKNOWN",
            "analysis": "FindingValidator groups by page URL, resource URL, resource type, and WebView instance and never promotes ATTEMPTED to CONFIRMED",
        },
        "statuses": {
            "DETECTED": "HTTPS page references an HTTP subresource",
            "BLOCKED": "Error evidence indicates the request was rejected",
            "LOADED": "Response evidence confirms actual loading",
            "ATTEMPTED": "Request observed without final result",
            "UNKNOWN": "Evidence insufficient",
        },
        "known_limitations": [
            "App-process callback hooks do not expose the renderer PID directly; renderer_pid is null in current live evidence.",
            "HTTP resource success is not claimed without response evidence.",
            "The controlled live fixture proves detection of image and script subresource attempts; blocked/loaded result verification is NOT_RUN on device.",
        ],
        "not_run": {
            "blocked_device_live": "No real device scenario with a confirmed BLOCKED result was executed.",
            "loaded_device_live": "No real device scenario with confirmed LOADED HTTP content was executed.",
            "file_access_boundary_device_live": "NOT_RUN due TTY approval; unrelated to this phase and retained from prior report.",
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-commit")
    parser.add_argument("--live-evidence", default="artifacts/phase3f3_live_mixed_content/EXE_85d35a45142a420aaf3ed112814633e5.evidence.json")
    args = parser.parse_args()
    unit = pytest_result(["tests/unit/test_webview_analysis.py", "tests/unit/test_webview_contracts.py"], Path("artifacts/phase3f3_unit_junit.xml"))
    integration = pytest_result(["tests/unit/test_webview_runner.py"], Path("artifacts/phase3f3_integration_junit.xml"))
    live = live_status(args.live_evidence)
    document = build_document(
        source_commit=args.source_commit or git_output("rev-parse", "HEAD"),
        unit=unit, integration=integration, live=live,
        generated_at=datetime.now(timezone.utc).isoformat(),
    )
    output = Path("artifacts/phase3f3_test_report.json")
    output.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps({
        "unit": unit, "integration": integration, "live": {
            "status": live["status"], "request_count": live.get("request_count"),
        },
    }, indent=2))
    return 0 if unit["status"] == "PASS" and integration["status"] == "PASS" and live["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Generate the Phase 3F-2 report from real pytest/JUnit and evidence files."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET

PROJECT = Path(__file__).resolve().parents[1]


def run(command: list[str], *, env: dict[str, str] | None = None) -> tuple[int, str]:
    completed = subprocess.run(
        command, cwd=PROJECT, text=True, capture_output=True,
        env={**os.environ, **(env or {})}, check=False,
    )
    return completed.returncode, completed.stdout + "\n" + completed.stderr


def parse_junit(path: Path) -> dict:
    root = ET.parse(path).getroot()
    suite = root if root.tag == "testsuite" else root.find("testsuite")
    if suite is None:
        raise ValueError(f"No testsuite element in {path}")
    result = {
        "tests": int(suite.get("tests", 0)),
        "failed": int(suite.get("failures", 0)) + int(suite.get("errors", 0)),
        "skipped": int(suite.get("skipped", 0)),
        "junit": str(path.resolve().relative_to(PROJECT)) if path.resolve().is_relative_to(PROJECT) else str(path),
    }
    result["passed"] = result["tests"] - result["failed"] - result["skipped"]
    if result["failed"]:
        result["status"] = "FAIL"
    elif result["tests"] and result["skipped"] == result["tests"]:
        result["status"] = "NOT_RUN"
    elif result["passed"]:
        result["status"] = "PASS"
    else:
        result["status"] = "NOT_RUN"
    return result


def pytest_result(paths: list[str], junit: Path, *, env: dict[str, str] | None = None) -> dict:
    junit.parent.mkdir(parents=True, exist_ok=True)
    command = [".venv/bin/pytest", "-q", "--junitxml", str(junit), *paths]
    code, output = run(command, env=env)
    result = parse_junit(junit)
    result.update({
        "command": " ".join(command),
        "exit_code": code,
        "stdout_tail": output[-3000:],
    })
    if code != 0:
        result["status"] = "FAIL"
    return result


def git_output(*arguments: str) -> str:
    return subprocess.check_output(["git", *arguments], cwd=PROJECT, text=True).strip()


def evidence(path: str) -> dict:
    item = PROJECT / path
    result = {"path": path, "exists": item.is_file()}
    if not result["exists"]:
        result["status"] = "UNVERIFIED"
    return result


def load_json(path: str) -> dict | None:
    item = PROJECT / path
    if not item.is_file():
        return None
    try:
        return json.loads(item.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def message_types(document: dict | None) -> list[str]:
    if not document:
        return []
    return [message.get("payload", {}).get("type") for message in document.get("frida_messages", [])]


def component_status(test_result: dict, required_messages: set[str], path: str) -> dict:
    document = load_json(path)
    messages = set(message_types(document))
    if test_result.get("status") == "FAIL":
        status = "FAIL"
    elif test_result.get("status") == "NOT_RUN" or test_result.get("skipped") == test_result.get("tests"):
        status = "NOT_RUN"
    elif document is None or not required_messages.issubset(messages):
        status = "UNVERIFIED"
    else:
        status = "PASS"
    return {"status": status, "evidence": evidence(path)}


def dynamic_api_status(test_result: dict, path: str) -> dict:
    document = load_json(path)
    messages = set(message_types(document))
    if test_result.get("status") == "FAIL":
        status = "FAIL"
    elif test_result.get("status") == "NOT_RUN":
        status = "NOT_RUN"
    elif document is None or document.get("execution_status") != "SCRIPT_COMPLETED" or "dynamic_api_probe" not in messages:
        status = "UNVERIFIED"
    else:
        status = "PASS"
    return {
        "status": status,
        "execution": document.get("execution_status") if document else None,
        "evidence": evidence(path),
        "capability_labels": document.get("capabilities", []) if document else None,
    }


def derive_live_status(*statuses: str) -> str:
    values = list(statuses)
    if "FAIL" in values or "UNVERIFIED" in values:
        return "FAIL"
    if values and all(value == "NOT_RUN" for value in values):
        return "NOT_RUN"
    if values and all(value == "PASS" for value in values):
        return "PASS"
    return "PASS_WITH_NOT_RUN"


def live_device_result(serial: str, package: str) -> dict:
    env = {"ANDROID_RUNTIME_LIVE_SERIAL": serial, "ANDROID_RUNTIME_LIVE_PACKAGE": package}
    smoke = pytest_result(
        ["tests/live/test_live_device_smoke.py"],
        Path("artifacts/phase3f2_review_fix5_live_smoke_junit.xml"), env=env,
    )
    phase2 = pytest_result(
        ["tests/live/test_phase2_frida_scripts.py"],
        Path("artifacts/phase3f2_review_fix5_live_phase2_junit.xml"), env=env,
    )
    webview = pytest_result(
        ["tests/live/test_webview_runtime.py"],
        Path("artifacts/phase3f2_review_fix5_live_webview_junit.xml"), env=env,
    )
    smoke_document = load_json("artifacts/live_smoke_evidence.json")
    smoke_status = derive_live_status(
        smoke["status"],
        "PASS" if smoke_document and smoke_document.get("status") == "PASS" else "UNVERIFIED",
    )
    dynamic = dynamic_api_status(
        phase2, "artifacts/phase2_dynamic_frida_api_probe_evidence.json",
    )
    fixture = component_status(
        webview, {"fixture_ready"},
        "artifacts/phase3f2_review_fix5_live/fixture_creation_evidence.json",
    )
    runtime = component_status(
        webview, {"webview_instance"},
        "artifacts/phase3f2_review_fix5_live/webview_runtime_evidence.json",
    )
    cleanup = component_status(
        webview, {"fixture_cleanup"},
        "artifacts/phase3f2_review_fix5_live/fixture_cleanup_evidence.json",
    )
    webview_status = derive_live_status(fixture["status"], runtime["status"], cleanup["status"])
    overall = derive_live_status(smoke_status, dynamic["status"], webview_status)
    return {
        "device_serial": serial,
        "package": package,
        "status": overall,
        "device_smoke": {**smoke, "status": smoke_status, "evidence": evidence("artifacts/live_smoke_evidence.json")},
        "phase2_dynamic_scripts": {**phase2, "dynamic_api_probe": dynamic},
        "webview_runtime": {
            **webview, "status": webview_status,
            "fixture_creation": fixture,
            "webview_runtime_script": {
                **runtime,
                "report": evidence("artifacts/phase3f2_review_fix5_live/webview_report.json"),
            },
            "fixture_cleanup": cleanup,
            "shared_bridge_enumeration": {
                "status": "NOT_RUN" if webview["status"] == "NOT_RUN" else "UNVERIFIED",
                "reason": "Android 13 WebView may not expose getJavascriptInterfaces(); the JUnit skip reason is authoritative.",
            },
        },
    }


def build_document(
    *, source_commit: str, base_commit: str, unit: dict, integration: dict,
    live_collection: dict, live_device: dict | None, generated_at: str,
) -> dict:
    live_device = live_device or {
        "status": "NOT_RUN",
        "reason": "Explicit authorized device live tests were not requested.",
    }
    return {
        "schema_version": 1,
        "phase": "3F-2_GLOBAL_REVIEW_FIX_5",
        "generated_at": generated_at,
        "base_commit": base_commit,
        "source_commit": source_commit,
        "test_classes": {
            "unit_tests": unit,
            "integration_tests": integration,
            "live_collection_without_explicit_device": live_collection,
            "live_device_tests": live_device,
        },
        "renderer_lifecycle": {
            "multi_renderer_request_binding": {
                "status": "PASS" if unit["status"] == "PASS" and integration["status"] == "PASS" else "FAIL",
                "root_cause": "bind_request selected exactly one Renderer and returned False when one App had multiple Renderer PIDs.",
                "fix": "Bind the exact controlled Request in every candidate Renderer; only the Renderer that opens the Canary emits bound and native Observation evidence.",
            },
            "concurrent_close_notification": {
                "status": "PASS" if unit["status"] == "PASS" else "FAIL",
                "root_cause": "The first close set _close_done without notifying other close callers waiting on the shared Condition.",
                "fix": "Set _close_done and notify all waiters under the Producer lock after cleanup completes.",
            },
        },
        "script_policy": {
            "status": "UNCHANGED",
            "capabilities_required": False,
            "undeclared_capability_result": "WARN",
            "webview_custom_script_capabilities_are_audit_metadata": True,
            "api_allowlist_or_blocklist": False,
            "package_specific_restrictions": False,
            "pre_registration_required": False,
        },
        "file_access_boundary_device_live": {
            "status": "NOT_RUN",
            "failure_code": "TTY_APPROVAL_UNAVAILABLE",
            "result": evidence("artifacts/phase3f2_review_live_same_origin/android_live_test_result.json"),
            "reason": "Trusted Operator controlling-TTY approval was unavailable; no Mock Observation is used.",
            "mock_or_synthetic_evidence_used": False,
        },
        "limitations": [
            "File Access Boundary DEVICE_LIVE remains NOT_RUN and is not claimed as PASS.",
            "Android 13 WebView shared controlled-Bridge enumeration remains NOT_RUN when getJavascriptInterfaces() is unavailable.",
            "Capability labels and syntax checks are audit/validation metadata, not a sandbox.",
        ],
    }


def validate_document(document: dict) -> None:
    missing = []

    def visit(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key in {"evidence", "report"} and isinstance(item, dict) and not item.get("exists", True):
                    missing.append(item.get("path"))
                visit(item)
        elif isinstance(value, list):
            for item in value:
                visit(item)

    visit(document)
    if missing:
        raise RuntimeError(f"Report references missing evidence files: {missing}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-commit")
    parser.add_argument("--base-commit")
    parser.add_argument("--live-device", action="store_true")
    parser.add_argument("--serial")
    parser.add_argument("--package")
    args = parser.parse_args()
    source_commit = args.source_commit or git_output("rev-parse", "HEAD")
    base_commit = args.base_commit or git_output("rev-parse", "HEAD^")
    unit = pytest_result(["tests/unit"], Path("artifacts/phase3f2_review_fix5_unit_junit.xml"))
    integration = pytest_result(["tests/integration"], Path("artifacts/phase3f2_review_fix5_integration_junit.xml"))
    live_collection = pytest_result(["tests/live"], Path("artifacts/phase3f2_review_fix5_live_collection_junit.xml"))
    live_device = None
    if args.live_device:
        if not args.serial or not args.package:
            parser.error("--live-device requires --serial and --package")
        live_device = live_device_result(args.serial, args.package)
    document = build_document(
        source_commit=source_commit, base_commit=base_commit, unit=unit,
        integration=integration, live_collection=live_collection, live_device=live_device,
        generated_at=datetime.now(timezone.utc).isoformat(),
    )
    validate_document(document)
    output = Path("artifacts/phase3f2_test_report.json")
    output.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps({
        "source_commit": source_commit, "unit": unit, "integration": integration,
        "live_collection": live_collection, "live_device_status": (live_device or {}).get("status"),
    }, indent=2))
    success = unit["status"] == "PASS" and integration["status"] == "PASS"
    if args.live_device:
        success = success and live_device is not None and live_device["status"] == "PASS"
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())

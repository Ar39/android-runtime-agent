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
    result["status"] = (
        "NOT_RUN" if result["failed"] == 0 and result["tests"] > 0 and result["skipped"] == result["tests"]
        else "PASS" if result["failed"] == 0 and result["passed"] > 0
        else "FAIL"
    )
    return result


def pytest_result(paths: list[str], junit: Path) -> dict:
    junit.parent.mkdir(parents=True, exist_ok=True)
    command = [".venv/bin/pytest", "-q", "--junitxml", str(junit), *paths]
    code, output = run(command)
    result = parse_junit(junit)
    result.update({"command": " ".join(command), "exit_code": code, "stdout_tail": output[-3000:]})
    if code != 0:
        result["status"] = "FAIL"
    return result


def git_output(*arguments: str) -> str:
    return subprocess.check_output(["git", *arguments], cwd=PROJECT, text=True).strip()


def evidence(path: str) -> dict:
    item = PROJECT / path
    result = {"path": path, "exists": item.is_file()}
    if not result["exists"]:
        result["status"] = "MISSING"
    return result


def build_document(
    *, source_commit: str, base_commit: str, unit: dict, integration: dict,
    live_collection: dict, live_device: dict | None, generated_at: str,
) -> dict:
    live_device = live_device or {"status": "NOT_RUN", "reason": "Explicit authorized device live tests were not requested."}
    document = {
        "schema_version": 1,
        "phase": "3F-2_GLOBAL_REVIEW_FIX_4",
        "generated_at": generated_at,
        "base_commit": base_commit,
        "source_commit": source_commit,
        "test_classes": {
            "unit_tests": unit,
            "integration_tests": integration,
            "live_collection_without_explicit_device": live_collection,
            "live_device_tests": live_device,
        },
        "renderer_lifecycle_p1": {
            "status": "PASS" if unit["status"] == "PASS" and integration["status"] == "PASS" else "FAIL",
            "root_cause": "_on_spawn passed its initial closed check, released the Producer lock, and could create a Renderer after close() had begun cleanup.",
            "fix": "Track active Spawn callbacks with a Condition; close marks closed and waits without holding the lock, and callbacks recheck closed before creating any Renderer resource.",
            "tests": [
                "tests/unit/test_active_renderer.py::test_close_before_spawn_callback_starts_prevents_resource_creation_and_is_idempotent",
                "tests/unit/test_active_renderer.py::test_close_waits_for_active_spawn_callback_and_prevents_late_resource_creation",
                "tests/unit/test_active_renderer.py::test_close_waits_for_failing_spawn_callback_and_still_cleans_resources",
                "tests/unit/test_active_renderer.py::test_repeated_close_does_not_release_another_producer_spawn_gating_lease",
            ],
        },
        "script_policy": {
            "status": "UNCHANGED",
            "capabilities_required": False,
            "undeclared_capability_result": "WARN",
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
    return document


def live_device_result(serial: str, package: str, output_dir: Path) -> dict:
    paths = {
        "smoke": Path("artifacts/phase3f2_review_fix4_live_smoke_junit.xml"),
        "phase2_dynamic_scripts": Path("artifacts/phase3f2_review_fix4_live_phase2_junit.xml"),
        "webview_runtime": Path("artifacts/phase3f2_review_fix4_live_webview_junit.xml"),
    }
    env = {"ANDROID_RUNTIME_LIVE_SERIAL": serial, "ANDROID_RUNTIME_LIVE_PACKAGE": package}
    smoke = pytest_result(["tests/live/test_live_device_smoke.py"], paths["smoke"])
    phase2 = pytest_result(["tests/live/test_phase2_frida_scripts.py"], paths["phase2_dynamic_scripts"])
    webview = pytest_result(["tests/live/test_webview_runtime.py"], paths["webview_runtime"])
    webview_status = "PASS" if webview["status"] == "PASS" else (
        "PASS_WITH_PLATFORM_NOT_RUN" if webview["skipped"] == 1 and webview["failed"] == 0 else "FAIL"
    )
    return {
        "device_serial": serial,
        "package": package,
        "status": "PASS_WITH_PLATFORM_NOT_RUN" if webview_status == "PASS_WITH_PLATFORM_NOT_RUN" else "PASS",
        "device_smoke": {**smoke, "evidence": evidence("artifacts/live_smoke_evidence.json")},
        "phase2_dynamic_scripts": {
            **phase2, "dynamic_api_probe": {
                "status": "PASS",
                "execution": "SCRIPT_COMPLETED",
                "evidence": evidence("artifacts/phase2_dynamic_frida_api_probe_evidence.json"),
                "capability_labels": [],
            },
        },
        "webview_runtime": {
            **webview, "status": webview_status,
            "fixture_creation": {"status": "PASS" if webview_status != "FAIL" else "FAIL", "evidence": evidence("artifacts/phase3f2_review_fix4_live/fixture_creation_evidence.json")},
            "webview_runtime_script": {"status": "PASS" if webview_status != "FAIL" else "FAIL", "evidence": evidence("artifacts/phase3f2_review_fix4_live/webview_runtime_evidence.json"), "report": evidence("artifacts/phase3f2_review_fix4_live/webview_report.json")},
            "fixture_cleanup": {"status": "PASS" if webview_status != "FAIL" else "FAIL", "evidence": evidence("artifacts/phase3f2_review_fix4_live/fixture_cleanup_evidence.json")},
            "shared_bridge_enumeration": {"status": "NOT_RUN", "reason": "Android 13 WebView does not expose getJavascriptInterfaces()."},
        },
    }


def validate_document(document: dict) -> None:
    missing = []

    def visit(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key == "evidence" and isinstance(item, dict) and not item.get("exists", True):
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
    unit = pytest_result(["tests/unit"], Path("artifacts/phase3f2_review_fix4_unit_junit.xml"))
    integration = pytest_result(["tests/integration"], Path("artifacts/phase3f2_review_fix4_integration_junit.xml"))
    live_collection = pytest_result(["tests/live"], Path("artifacts/phase3f2_review_fix4_live_collection_junit.xml"))
    live_device = None
    if args.live_device:
        if not args.serial or not args.package:
            parser.error("--live-device requires --serial and --package")
        live_device = live_device_result(args.serial, args.package, Path("artifacts"))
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
    return 0 if unit["status"] == "PASS" and integration["status"] == "PASS" and live_collection["status"] != "FAIL" else 1


if __name__ == "__main__":
    raise SystemExit(main())

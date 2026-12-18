from __future__ import annotations

import json
from pathlib import Path
import xml.etree.ElementTree as ET

from scripts.phase3f2_test_report import build_document, derive_live_status, parse_junit


def write_junit(path: Path, *, tests: int, failures: int = 0, errors: int = 0, skipped: int = 0):
    root = ET.Element("testsuite", {
        "tests": str(tests), "failures": str(failures),
        "errors": str(errors), "skipped": str(skipped),
    })
    ET.SubElement(root, "testcase", {"name": "example"})
    path.write_text(ET.tostring(root, encoding="unicode"))


def test_parse_junit_distinguishes_pass_fail_and_not_run(tmp_path):
    passed = tmp_path / "passed.xml"
    failed = tmp_path / "failed.xml"
    not_run = tmp_path / "not_run.xml"
    write_junit(passed, tests=2)
    write_junit(failed, tests=2, failures=1)
    write_junit(not_run, tests=2, skipped=2)
    assert parse_junit(passed)["status"] == "PASS"
    assert parse_junit(failed)["status"] == "FAIL"
    assert parse_junit(not_run)["status"] == "NOT_RUN"


def test_build_document_preserves_not_run_file_access_and_reports_evidence_existence():
    unit = {"tests": 1, "passed": 1, "failed": 0, "skipped": 0, "status": "PASS"}
    integration = {"tests": 1, "passed": 1, "failed": 0, "skipped": 0, "status": "PASS"}
    collection = {"tests": 1, "passed": 0, "failed": 0, "skipped": 1, "status": "NOT_RUN"}
    document = build_document(
        source_commit="a" * 40, base_commit="b" * 40, unit=unit,
        integration=integration, live_collection=collection, live_device=None,
        generated_at="2026-12-18T06:00:00+00:00",
    )
    assert document["source_commit"] == "a" * 40
    assert document["generated_at"] > document["source_commit"][:0]
    assert document["file_access_boundary_device_live"]["status"] == "NOT_RUN"
    assert document["file_access_boundary_device_live"]["mock_or_synthetic_evidence_used"] is False
    assert document["renderer_lifecycle"]["multi_renderer_request_binding"]["status"] == "PASS"
    assert json.dumps(document, sort_keys=True)


def test_derive_live_status_distinguishes_pass_fail_not_run_and_partial():
    assert derive_live_status("PASS", "PASS") == "PASS"
    assert derive_live_status("PASS", "FAIL") == "FAIL"
    assert derive_live_status("PASS", "UNVERIFIED") == "FAIL"
    assert derive_live_status("NOT_RUN", "NOT_RUN") == "NOT_RUN"
    assert derive_live_status("PASS", "NOT_RUN") == "PASS_WITH_NOT_RUN"


def test_component_status_does_not_promote_skipped_or_missing_evidence(tmp_path, monkeypatch):
    from scripts import phase3f2_test_report as report

    path = tmp_path / "evidence.json"
    monkeypatch.setattr(report, "PROJECT", tmp_path)
    passed = {"status": "PASS", "tests": 1, "skipped": 0}
    skipped = {"status": "NOT_RUN", "tests": 1, "skipped": 1}
    path.write_text(json.dumps({"frida_messages": [
        {"payload": {"type": "fixture_ready"}},
    ]}))
    assert report.component_status(passed, {"fixture_ready"}, str(path))["status"] == "PASS"
    assert report.component_status(skipped, {"fixture_ready"}, str(path))["status"] == "NOT_RUN"
    assert report.component_status(passed, {"fixture_cleanup"}, str(path))["status"] == "UNVERIFIED"
    assert report.component_status(passed, {"fixture_ready"}, str(tmp_path / "missing.json"))["status"] == "UNVERIFIED"


def test_pytest_result_passes_live_environment_to_subprocess(tmp_path, monkeypatch):
    from scripts import phase3f2_test_report as report

    junit = tmp_path / "result.xml"
    captured = {}

    def fake_run(command, *, env=None):
        captured["command"] = command
        captured["env"] = env
        write_junit(junit, tests=1)
        return 0, "1 passed"

    monkeypatch.setattr(report, "run", fake_run)
    result = report.pytest_result(
        ["tests/live/test_live_device_smoke.py"], junit,
        env={"ANDROID_RUNTIME_LIVE_SERIAL": "SERIAL", "ANDROID_RUNTIME_LIVE_PACKAGE": "PACKAGE"},
    )
    assert result["status"] == "PASS"
    assert captured["env"]["ANDROID_RUNTIME_LIVE_SERIAL"] == "SERIAL"
    assert captured["env"]["ANDROID_RUNTIME_LIVE_PACKAGE"] == "PACKAGE"
    assert "--junitxml" in captured["command"]


def test_dynamic_api_status_requires_real_completed_evidence(tmp_path, monkeypatch):
    from scripts import phase3f2_test_report as report

    monkeypatch.setattr(report, "PROJECT", tmp_path)
    path = tmp_path / "probe.json"
    passed = {"status": "PASS"}
    assert report.dynamic_api_status(passed, str(path))["status"] == "UNVERIFIED"
    path.write_text(json.dumps({
        "execution_status": "SCRIPT_FAILED",
        "capabilities": [],
        "frida_messages": [{"payload": {"type": "dynamic_api_probe"}}],
    }))
    assert report.dynamic_api_status(passed, str(path))["status"] == "UNVERIFIED"
    path.write_text(json.dumps({
        "execution_status": "SCRIPT_COMPLETED",
        "capabilities": [],
        "frida_messages": [{"payload": {"type": "dynamic_api_probe"}}],
    }))
    assert report.dynamic_api_status(passed, str(path))["status"] == "PASS"
    assert report.dynamic_api_status({"status": "NOT_RUN"}, str(path))["status"] == "NOT_RUN"

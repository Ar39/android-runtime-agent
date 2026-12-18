from __future__ import annotations

import json
from pathlib import Path
import xml.etree.ElementTree as ET

from scripts.phase3f2_test_report import build_document, parse_junit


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
    assert document["renderer_lifecycle_p1"]["status"] == "PASS"
    assert json.dumps(document, sort_keys=True)

from __future__ import annotations

import json
import uuid

import pytest

from android_runtime.errors import RuntimeEngineError
from android_runtime.models import utc_now
from android_runtime.webview.analysis import FindingValidator
from android_runtime.webview.models import (
    WebViewExecutionSummary,
    WebViewTestPlan,
    WebViewTestReport,
)
from android_runtime.webview.runner import WebViewTestRunner
from tests.fakes.frida import make_session, make_target
from tests.unit.test_webview_analysis import obs


def make_report(tmp_path, observations, findings, run_id):
    runner = WebViewTestRunner(None, None, tmp_path)
    retention = runner._prepare_observation_retention(observations, findings, run_id)
    return WebViewTestReport(
        test_plan=WebViewTestPlan(
            test_run_id=run_id,
            target=make_target(make_session()),
            planned_tests=["WEBVIEW_RUNTIME_DISCOVERY"],
        ),
        executed_tests=[],
        **retention,
        findings=findings,
        evidence_refs=[],
        skipped_tests=[],
        limitations=[],
        execution_summary=WebViewExecutionSummary(
            total_tests=0,
            succeeded=0,
            failed=0,
            skipped=0,
            findings_count=len(findings),
            started_at=utc_now(),
        ),
    )


def test_less_than_128_observations_are_fully_retained(tmp_path):
    observations = [obs("webview_url_load", {"url": "http://example.test"})]
    findings = FindingValidator().analyze(observations).findings
    report = make_report(tmp_path, observations, findings, f"WVR_{uuid.uuid4().hex}")
    assert report.observations_total == 1
    assert report.observations_retained == 1
    assert report.observations_truncated == 0
    assert report.truncation_reason is None
    assert report.observation_artifact_ref is None


def test_exactly_128_observations_are_fully_retained(tmp_path):
    observations = [obs("other_event", {"index": index}) for index in range(127)]
    observations.append(obs("webview_url_load", {"url": "http://example.test"}))
    findings = FindingValidator().analyze(observations).findings
    report = make_report(tmp_path, observations, findings, f"WVR_{uuid.uuid4().hex}")
    assert report.observations_total == 128
    assert report.observations_retained == 128
    assert report.observations_truncated == 0
    assert report.truncation_reason is None
    assert report.observation_artifact_ref is None


def test_finding_reference_after_128_is_preserved_with_full_artifact(tmp_path):
    observations = [obs("other_event", {"index": index}) for index in range(128)]
    observations.append(obs("webview_url_load", {"url": "http://example.test"}))
    observations.append(obs("other_event", {"index": 129}))
    findings = FindingValidator().analyze(observations).findings
    run_id = f"WVR_{uuid.uuid4().hex}"
    report = make_report(tmp_path, observations, findings, run_id)
    referenced = set(findings[0].observation_refs)
    retained_ids = {item.observation_id for item in report.observations}
    assert referenced <= retained_ids
    assert report.observations_total == 130
    assert report.observations_retained == 128
    assert report.observations_truncated == 2
    assert report.truncation_reason
    assert report.integrity_warning
    assert report.observation_artifact_ref == f"webview://{run_id}/observations"
    runner = WebViewTestRunner(None, None, tmp_path)
    runner._save(report, observations)
    artifact = json.loads((tmp_path / "webview" / f"{run_id}.observations.json").read_text())
    assert artifact["observations_total"] == 130
    assert len(artifact["observations"]) == 130
    assert referenced <= {item["observation_id"] for item in artifact["observations"]}
    assert runner.get_report(run_id).observations[0].observation_id in referenced


def test_multiple_findings_references_remain_resolvable_beyond_capacity(tmp_path):
    observations = [obs("other_event", {"index": index}) for index in range(128)]
    observations.extend([
        obs("webview_url_load", {"url": "http://example.test"}),
        obs("ssl_handler_cancel", {}),
        obs("other_event", {"index": 130}),
    ])
    findings = FindingValidator().analyze(observations).findings
    run_id = f"WVR_{uuid.uuid4().hex}"
    report = make_report(tmp_path, observations, findings, run_id)
    retained_ids = {item.observation_id for item in report.observations}
    for finding in findings:
        assert set(finding.observation_refs) <= retained_ids
    assert len(findings) >= 2
    assert report.observations_retained == 128
    assert report.observations_truncated == 3


def test_artifact_persistence_failure_does_not_leave_invalid_report(tmp_path, monkeypatch):
    observations = [obs("other_event", {"index": index}) for index in range(128)]
    observations.append(obs("webview_url_load", {"url": "http://example.test"}))
    observations.append(obs("other_event", {"index": 129}))
    findings = FindingValidator().analyze(observations).findings
    run_id = f"WVR_{uuid.uuid4().hex}"
    report = make_report(tmp_path, observations, findings, run_id)
    runner = WebViewTestRunner(None, None, tmp_path)

    def fail_write(path, content):
        raise RuntimeEngineError("WEBVIEW_REPORT_PERSISTENCE_FAILED", "injected write failure", http_status=500)

    monkeypatch.setattr(runner, "_atomic_write", fail_write)
    with pytest.raises(RuntimeEngineError):
        runner._save(report, observations)
    assert not (tmp_path / "webview" / f"{run_id}.json").exists()


def test_all_referenced_beyond_capacity_has_zero_truncation(tmp_path):
    observations = [obs("webview_url_load", {"url": f"http://example.test/{index}"}) for index in range(130)]
    findings = FindingValidator().analyze(observations).findings
    report = make_report(tmp_path, observations, findings, f"WVR_{uuid.uuid4().hex}")
    assert report.observations_total == 130
    assert report.observations_retained == 130
    assert report.observations_truncated == 0
    assert report.truncation_reason is None
    assert report.observation_artifact_ref is None
    assert report.integrity_warning is None


def test_missing_finding_reference_is_rejected_during_report_generation(tmp_path):
    observations = [obs("other_event", {"index": index}) for index in range(129)]
    observations.append(obs("webview_url_load", {"url": "http://example.test"}))
    findings = FindingValidator().analyze(observations).findings
    findings[0].observation_refs.append("OBS_" + "0" * 32)
    with pytest.raises(RuntimeEngineError) as caught:
        make_report(tmp_path, observations, findings, f"WVR_{uuid.uuid4().hex}")
    assert caught.value.error_code == "WEBVIEW_EVIDENCE_INTEGRITY_ERROR"

import json
from pathlib import Path

import pytest

from android_runtime.active.models import FileAccessFixtureBinding
from android_runtime.webview_assessment import verify_posture_execution
from android_runtime.webview_assessment.models import WebViewPostureAssessment
from android_runtime.webview_validation import (
    WebViewValidationExecutor, correlate_runtime_webview, verify_file_access_boundary,
)
from android_runtime.webview_validation.workflow import build_validation_plan, candidate_from_assessment
from tests.integration.test_insecureshop_delivery import installed_case
from tests.integration.test_active_validation_api import issue_operator_token, wait_validation
from tests.integration.test_runtime_api import client, runtime  # noqa: F401
from android_runtime.models import utc_now
from datetime import timedelta

FIXTURE_ID = "FXF_" + "a" * 24


def execution_paths(service, validation_id):
    record = service.active_validation.store.get(validation_id)
    tasks = Path(service.tasks.state_dir)
    execution_id = record.execution_id
    return (tasks / "active-validations" / f"{validation_id}.json", tasks / f"{record.runtime_task_id}.json",
            tasks / f"{execution_id}.evidence.json", tasks / f"{execution_id}.js",
            tasks / f"{execution_id}.execution.js")


def execute(client, installed_case, runtime, scenario="SAME_ORIGIN", behavior="ALLOWED"):
    body, sent, options, _, _ = installed_case
    options["posture"] = True
    options["file_access_behavior"] = behavior
    service = runtime[0]
    fixture = FileAccessFixtureBinding(fixture_id=FIXTURE_ID, scenario=scenario)
    executor = WebViewValidationExecutor(service.active_validation)
    prepared = executor.prepare(body["analysis_task_id"], body["candidate_id"], body["validation_plan_id"], fixture)
    assessment_doc = json.loads(Path("artifacts/phase3e_webview_posture_result.json").read_text())["assessments"][0]
    assessment = WebViewPostureAssessment.model_validate(assessment_doc).model_copy(update={
        "device_id": prepared.device_id, "package_name": prepared.target_package,
        "apk_sha256": prepared.intent.apk_sha256, "source": "DEVICE_LIVE",
    })
    candidate = candidate_from_assessment(
        assessment, prepared, assessment.instances[0].webview_instance_id,
        validation_category="WEBVIEW_FILE_ACCESS_BOUNDARY_VALIDATION",
    )
    plan = build_validation_plan(candidate, prepared, fixture)
    expiry = utc_now() + timedelta(seconds=60)
    _, token = issue_operator_token(client, prepared.validation_id, expiry)
    executor.authorize(plan, expiry, token)
    with pytest.raises(Exception):
        executor.authorize(plan, expiry, token)
    executor.submit(plan)
    response = wait_validation(client, prepared.validation_id)
    assert response["execution"]["execution_status"] == "COMPLETED", (
        response["execution"].get("failure_reason"), response["execution"].get("limitations"))
    candidate = candidate.model_copy(update={"execution_id": response["execution"]["execution_id"]})
    paths = execution_paths(service, prepared.validation_id)
    verified = verify_posture_execution(*paths)
    assert verified["chain_complete"], (verified["checks"], verified["limitations"])
    correlation = correlate_runtime_webview(candidate, plan, verified)
    result = verify_file_access_boundary(
        verified, assessment_id=assessment.assessment_id, candidate_id=candidate.candidate_id,
        plan=plan, correlation=correlation, candidate=candidate, source="INTEGRATION_TEST",
    )
    return result, verified, paths, sent


@pytest.mark.parametrize(("scenario", "behavior", "expected", "violation"), [
    ("SAME_ORIGIN", "ALLOWED", "INSUFFICIENT_EVIDENCE", False),
    ("SAME_ORIGIN", "DENIED", "INSUFFICIENT_EVIDENCE", False),
    ("CROSS_ORIGIN_DENIED", "ALLOWED", "INSUFFICIENT_EVIDENCE", False),
    ("RISKY_FILE_ORIGIN_ACCESS", "ALLOWED", "INSUFFICIENT_EVIDENCE", False),
    ("FILE_ORIGIN", "ALLOWED", "INSUFFICIENT_EVIDENCE", False),
    ("CONTENT_URI", "ALLOWED", "UNSUPPORTED", False),
    ("CONFIG_ENABLED_NO_ACCESS", "ALLOWED", "ACCESS_NOT_OBSERVED", False),
])
def test_prepare_approve_submit_raw_evidence_and_file_access_verification(
        client, installed_case, runtime, scenario, behavior, expected, violation, tmp_path):
    result, verified, paths, sent = execute(client, installed_case, runtime, scenario, behavior)
    assert result.status == expected, (result.verification_checks, result.limitations)
    assert result.boundary_violation is violation
    assert result.vulnerability_verified is False
    assert result.source == "INTEGRATION_TEST" and result.source != "DEVICE_LIVE"
    assert result.verification_checks["request_identity_valid"]
    assert result.verification_checks["file_event_identity_valid"]
    assert result.verification_checks["renderer_evidence_valid"] is False
    assert len(sent) == 1
    assert verified["file_access_events"]
    for observation in result.observations:
        assert observation.execution_id == verified["identity"]["execution_id"]
        assert observation.runtime_webview_instance_id == "wv-1"
        assert observation.fixture_id == FIXTURE_ID
        assert observation.evidence_ref.startswith(f"script://{observation.execution_id}/message/")
    result_path = tmp_path / "file-access-result.json"
    manifest_path = tmp_path / "file-access-manifest.json"
    result_path.write_text(result.model_dump_json(indent=2))
    manifest_path.write_text(json.dumps({"result": result.model_dump(mode="json"), "evidence": verified}, default=str))
    assert json.loads(result_path.read_text())["status"] == expected
    assert json.loads(manifest_path.read_text())["evidence"]["chain_complete"] is True


def test_attempt_and_script_success_without_native_access_is_not_allowed(client, installed_case, runtime):
    result, verified, _, _ = execute(client, installed_case, runtime, behavior="ATTEMPT_ONLY")
    assert result.status == "INSUFFICIENT_EVIDENCE"
    assert not result.access_observed and not result.boundary_violation
    verified["verified"] = True
    verified["vulnerability_detected"] = True
    assert not result.boundary_violation


def test_tampered_raw_resource_evidence_is_blocked(client, installed_case, runtime, tmp_path):
    result, _, paths, _ = execute(client, installed_case, runtime)
    assert result.status == "INSUFFICIENT_EVIDENCE"
    evidence_path = Path(paths[2])
    document = json.loads(evidence_path.read_text())
    for message in document["frida_messages"]:
        if message["payload"].get("type") == "file_access_callback":
            message["payload"]["observed_content_hash"] = "0" * 64
    copied = tmp_path / "evidence.json"
    copied.write_text(json.dumps(document))
    modified_paths = list(paths)
    modified_paths[2] = copied
    # Task Result still contains the original payload, so the raw/archive mismatch is detected.
    verified = verify_posture_execution(*modified_paths)
    assert not verified["chain_complete"]
    assert not verified["checks"]["message_evidence_refs_valid"]

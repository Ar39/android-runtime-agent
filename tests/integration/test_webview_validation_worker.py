from datetime import timedelta
import json
from pathlib import Path

import pytest

from android_runtime.webview_assessment import assess_execution, verify_posture_execution
from android_runtime.webview_assessment.models import WebViewPostureAssessment
from android_runtime.webview_validation import WebViewValidationExecutor, correlate_runtime_webview, verify_bridge_registration
from android_runtime.webview_validation.workflow import build_validation_plan, candidate_from_assessment
from android_runtime.models import utc_now
from tests.integration.test_insecureshop_delivery import installed_case
from tests.integration.test_active_validation_api import issue_operator_token, wait_validation
from tests.integration.test_runtime_api import client, runtime  # noqa: F401


def execution_paths(service, validation_id):
    record = service.active_validation.store.get(validation_id)
    tasks = Path(service.tasks.state_dir)
    execution_id = record.execution_id
    return (tasks / "active-validations" / f"{validation_id}.json", tasks / f"{record.runtime_task_id}.json",
            tasks / f"{execution_id}.evidence.json", tasks / f"{execution_id}.js", tasks / f"{execution_id}.execution.js")


def test_prepare_approve_submit_and_independent_bridge_verification(client, installed_case, runtime):
    body, sent, options, _, _ = installed_case
    options["posture"] = True
    service = runtime[0]
    executor = WebViewValidationExecutor(service.active_validation)
    prepared = executor.prepare(body["analysis_task_id"], body["candidate_id"], body["validation_plan_id"])
    assessment_doc = json.loads(Path("artifacts/phase3e_webview_posture_result.json").read_text())["assessments"][0]
    assessment = WebViewPostureAssessment.model_validate(assessment_doc).model_copy(update={
        "device_id": prepared.device_id, "package_name": prepared.target_package,
        "apk_sha256": prepared.intent.apk_sha256, "source": "DEVICE_LIVE",
    })
    candidate = candidate_from_assessment(assessment, prepared, assessment.instances[0].webview_instance_id)
    plan = build_validation_plan(candidate, prepared)
    expiry = utc_now() + timedelta(seconds=60)
    _, token = issue_operator_token(client, prepared.validation_id, expiry)
    authorized = executor.authorize(plan, expiry, token)
    assert authorized.authorization is not None
    with pytest.raises(Exception):
        executor.authorize(plan, expiry, token)
    first = executor.submit(plan)
    second = executor.submit(plan)
    assert first.execution.execution_id == second.execution.execution_id
    response = wait_validation(client, prepared.validation_id)
    # Candidate creation precedes execution; bind its final identity to the actual Phase 3F execution.
    candidate = candidate.model_copy(update={"execution_id": response["execution"]["execution_id"]})
    assert response["execution"]["execution_status"] == "COMPLETED"
    verified = verify_posture_execution(*execution_paths(service, prepared.validation_id))
    assert verified["chain_complete"]
    correlation = correlate_runtime_webview(candidate, plan, verified)
    assert correlation.status == "VERIFIED"
    result = verify_bridge_registration(verified, assessment_id=assessment.assessment_id,
                                        candidate_id=candidate.candidate_id, plan=plan,
                                        source="INTEGRATION_TEST", correlation=correlation, candidate=candidate)
    assert result.status == "VERIFIED", (result.verification_checks, result.limitations, verified["limitations"], verified["checks"])
    assert result.source == "INTEGRATION_TEST" and result.source != "DEVICE_LIVE"
    assert result.vulnerability_verified is False and result.security_outcome == "NOT_EVALUATED"
    assert {item.interface_event for item in result.observations if item.observation_type == "INTERFACE"} == {"REGISTERED", "REMOVED"}
    assert len(sent) == 1
    status = executor.status(plan)
    assert status.validation.validation_id == prepared.validation_id

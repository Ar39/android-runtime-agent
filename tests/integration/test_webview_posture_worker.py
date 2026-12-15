from pathlib import Path

from android_runtime.webview_assessment import assess_execution, verify_posture_execution
from tests.integration.test_insecureshop_delivery import installed_case, prepare, submit  # noqa: F401
from tests.integration.test_active_validation_api import wait_validation
from tests.integration.test_runtime_api import client, runtime  # noqa: F401


def execution_paths(service, validation_id):
    record = service.active_validation.store.get(validation_id)
    execution_id = record.execution_id
    tasks = Path(service.tasks.state_dir)
    return (
        tasks / "active-validations" / f"{validation_id}.json", tasks / f"{record.runtime_task_id}.json",
        tasks / f"{execution_id}.evidence.json", tasks / f"{execution_id}.js", tasks / f"{execution_id}.execution.js",
    )


def test_governed_worker_posture_evidence_is_independently_assessed(client, installed_case, runtime):
    body, sent, options, _, _ = installed_case
    options["posture"] = True
    validation = prepare(client, body)
    submit(client, validation)
    result = wait_validation(client, validation)
    assert result["execution"]["execution_status"] == "COMPLETED"
    verified = verify_posture_execution(*execution_paths(runtime[0], validation))
    assert verified["chain_complete"], verified["limitations"]
    assessment = assess_execution(verified, source="INTEGRATION_TEST")
    assert assessment.assessment_status == "PARTIAL"
    assert assessment.source == "INTEGRATION_TEST" and assessment.source != "DEVICE_LIVE"
    values = {item.property: item.observed_value for item in assessment.observations if item.observation_type == "SETTING"}
    assert values["javaScriptEnabled"] is True and values["allowUniversalAccessFromFileURLs"] is True
    rules = {item.rule_id for item in assessment.findings}
    assert {"WEBVIEW_UNIVERSAL_FILE_ACCESS_ENABLED", "MIXED_CONTENT_ALWAYS_ALLOW",
            "WEBVIEW_JAVASCRIPT_INTERFACE_REGISTERED"} <= rules
    assert "WEBVIEW_DEBUGGING_ENABLED" not in rules
    interfaces = [item for item in assessment.observations if item.observation_type == "INTERFACE"]
    assert {item.interface_event for item in interfaces} == {"REGISTERED", "REMOVED"}
    assert all(item.vulnerability_verified is False for item in assessment.findings)
    assert len(sent) == 1


def test_posture_verifier_rejects_webview_instance_substitution(client, installed_case, runtime):
    body, _, options, _, _ = installed_case
    options["posture"] = True
    validation = prepare(client, body)
    submit(client, validation)
    wait_validation(client, validation)
    paths = list(execution_paths(runtime[0], validation))
    import json
    evidence = json.loads(paths[2].read_text())
    for message in evidence["frida_messages"]:
        if message["payload"].get("type") == "webview_settings_observation":
            message["payload"]["webview_instance_id"] = "different-webview"
    paths[2].write_text(json.dumps(evidence))
    verified = verify_posture_execution(*paths)
    assert not verified["chain_complete"]
    assessment = assess_execution(verified, source="INTEGRATION_TEST")
    assert assessment.assessment_status in {"PARTIAL", "BLOCKED"}
    assert assessment.independent_evidence_valid is False


def test_posture_verifier_rejects_abnormal_getter_return_type(client, installed_case, runtime):
    body, _, options, _, _ = installed_case
    options["posture"] = True
    validation = prepare(client, body)
    submit(client, validation)
    wait_validation(client, validation)
    paths = list(execution_paths(runtime[0], validation))
    import json
    evidence = json.loads(paths[2].read_text())
    for message in evidence["frida_messages"]:
        if message["payload"].get("type") == "webview_settings_observation":
            message["payload"]["properties"][0]["observed_value"] = "not-a-boolean"
    paths[2].write_text(json.dumps(evidence))
    verified = verify_posture_execution(*paths)
    assert not verified["chain_complete"]
    assessment = assess_execution(verified, source="INTEGRATION_TEST")
    assert assessment.assessment_status != "COMPLETE"
    assert not any(item.rule_id == "WEBVIEW_JAVASCRIPT_ENABLED" for item in assessment.findings)

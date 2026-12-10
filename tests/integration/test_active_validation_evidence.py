from __future__ import annotations

import json
from pathlib import Path

from tests.integration.test_active_validation_api import (  # noqa: F401 - imported pytest fixtures
    analysis_binding,
    authorize_validation,
    client,
    prepare_validation,
    runtime,
    submit_validation,
    wait_validation,
)


def complete_validation(client, analysis):
    prepared = prepare_validation(client, analysis)
    validation_id = prepared["validation"]["validation_id"]
    response = authorize_validation(client, validation_id)
    assert response.status_code == 200, response.text
    response = submit_validation(client, validation_id)
    assert response.status_code == 202, response.text
    return wait_validation(client, validation_id)


def test_missing_execution_id_cannot_remain_completed(client, runtime):
    service, _, analysis, _ = analysis_binding(client, runtime)
    completed = complete_validation(client, analysis)
    validation_id = completed["validation"]["validation_id"]
    task_id = completed["execution"]["task_id"]
    service.tasks._results[task_id].script_execution_id = None
    evaluated = client.get(f"/api/v1/active-validations/{validation_id}").json()
    assert evaluated["validation"]["status"] == "FAILED"
    assert evaluated["execution"]["execution_id"] is None
    assert evaluated["execution"]["evidence_chain_status"] == "INSUFFICIENT_EVIDENCE"
    assert f"script://{completed['execution']['execution_id']}/evidence" not in evaluated["execution"]["evidence_refs"]


def test_script_evidence_hash_mismatch_is_not_trusted(client, runtime):
    service, _, analysis, _ = analysis_binding(client, runtime)
    completed = complete_validation(client, analysis)
    validation_id = completed["validation"]["validation_id"]
    execution_id = completed["execution"]["execution_id"]
    path = Path(service.config.tasks.state_dir) / f"{execution_id}.evidence.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["script_hash"] = "0" * 64
    path.write_text(json.dumps(document), encoding="utf-8")
    evaluated = client.get(f"/api/v1/active-validations/{validation_id}").json()
    assert evaluated["validation"]["status"] == "FAILED"
    assert evaluated["execution"]["evidence_chain_status"] == "INSUFFICIENT_EVIDENCE"
    assert f"script://{execution_id}/evidence" not in evaluated["execution"]["evidence_refs"]
    assert not evaluated["execution"]["observation_refs"]


def test_observation_from_another_task_cannot_complete_validation(client, runtime):
    service, _, analysis, _ = analysis_binding(client, runtime)
    completed = complete_validation(client, analysis)
    validation_id = completed["validation"]["validation_id"]
    execution_id = completed["execution"]["execution_id"]
    execution = service.scripts._records[execution_id]
    probe = next(
        item for item in execution.observations
        if item.data.get("payload", {}).get("type") == "active_validation_probe"
    )
    probe.data["payload"]["task_id"] = "TASK_" + "f" * 32
    evaluated = client.get(f"/api/v1/active-validations/{validation_id}").json()
    assert evaluated["validation"]["status"] == "FAILED"
    assert evaluated["execution"]["evidence_chain_status"] == "INSUFFICIENT_EVIDENCE"
    assert not evaluated["execution"]["observation_refs"]


def test_script_evidence_from_another_session_is_not_trusted(client, runtime):
    service, _, analysis, _ = analysis_binding(client, runtime)
    completed = complete_validation(client, analysis)
    validation_id = completed["validation"]["validation_id"]
    execution_id = completed["execution"]["execution_id"]
    path = Path(service.config.tasks.state_dir) / f"{execution_id}.evidence.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["session_id"] = "SES_" + "f" * 32
    path.write_text(json.dumps(document), encoding="utf-8")
    evaluated = client.get(f"/api/v1/active-validations/{validation_id}").json()
    assert evaluated["validation"]["status"] == "FAILED"
    assert evaluated["execution"]["evidence_chain_status"] == "INSUFFICIENT_EVIDENCE"
    assert f"script://{execution_id}/evidence" not in evaluated["execution"]["evidence_refs"]


def test_script_completion_without_bound_probe_is_insufficient(client, runtime):
    _, _, analysis, _ = analysis_binding(client, runtime, omit_probe=True)
    completed = complete_validation(client, analysis)
    assert completed["runtime_result"]["status"] == "SUCCEEDED"
    assert completed["validation"]["status"] == "FAILED"
    assert completed["execution"]["evidence_chain_status"] == "INSUFFICIENT_EVIDENCE"
    assert completed["execution"]["observation_refs"] == []
    assert completed["execution"]["security_outcome"] == "NOT_EVALUATED"


def test_failed_execution_retains_partial_evidence_without_success(client, runtime):
    _, _, analysis, _ = analysis_binding(client, runtime, fail_after_probe=True)
    completed = complete_validation(client, analysis)
    assert completed["runtime_result"]["status"] == "FAILED"
    assert completed["validation"]["status"] == "FAILED"
    assert completed["execution"]["script_status"] == "SCRIPT_FAILED"
    assert completed["execution"]["evidence_chain_status"] == "NEEDS_REVIEW"
    assert completed["execution"]["observation_refs"]
    assert completed["execution"]["failure_reason"]
    assert completed["execution"]["security_outcome"] == "NOT_EVALUATED"


def test_candidate_and_plan_must_exist_in_the_persisted_analysis(client, runtime):
    _, _, analysis, executions = analysis_binding(client, runtime)
    body = {
        "analysis_task_id": analysis["task_id"],
        "candidate_id": "CAND_" + "f" * 24,
        "validation_plan_id": analysis["result"]["validation_plans"][0]["plan_id"],
        "validation_type": "RUNTIME_PROBE",
    }
    response = client.post("/api/v1/active-validations/prepare", json=body)
    assert response.status_code == 404
    assert response.json()["error_code"] == "INTENT_CANDIDATE_NOT_FOUND"
    body["candidate_id"] = analysis["result"]["candidates"][0]["candidate_id"]
    body["validation_plan_id"] = "IVP_" + "f" * 24
    response = client.post("/api/v1/active-validations/prepare", json=body)
    assert response.status_code == 404
    assert response.json()["error_code"] == "INTENT_VALIDATION_PLAN_NOT_FOUND"
    assert not executions


def test_unrelated_task_and_execution_evidence_refs_are_filtered(client, runtime):
    service, _, analysis, _ = analysis_binding(client, runtime)
    completed = complete_validation(client, analysis)
    validation_id = completed["validation"]["validation_id"]
    task_id = completed["execution"]["task_id"]
    unrelated = "script://EXE_" + "f" * 32 + "/evidence"
    service.tasks._results[task_id].evidence_refs.extend([
        f"task://TASK_{'f' * 32}/result",
        unrelated,
    ])
    evaluated = client.get(f"/api/v1/active-validations/{validation_id}").json()
    assert evaluated["validation"]["status"] == "COMPLETED"
    assert evaluated["execution"]["evidence_chain_status"] == "COMPLETE"
    assert unrelated not in evaluated["execution"]["evidence_refs"]
    assert f"task://TASK_{'f' * 32}/result" not in evaluated["execution"]["evidence_refs"]


def test_artifact_execution_mismatch_cannot_complete_validation(client, runtime):
    service, _, analysis, _ = analysis_binding(client, runtime)
    completed = complete_validation(client, analysis)
    validation_id = completed["validation"]["validation_id"]
    record = service.active_validation.store.get(validation_id)
    record = record.model_copy(update={
        "script_artifact": record.script_artifact.model_copy(update={"execution_id": "EXE_" + "f" * 32})
    })
    service.active_validation.store.save(record)
    evaluated = client.get(f"/api/v1/active-validations/{validation_id}").json()
    assert evaluated["validation"]["status"] == "FAILED"
    assert evaluated["execution"]["evidence_chain_status"] == "INSUFFICIENT_EVIDENCE"
    assert any("Artifact Execution ID" in item for item in evaluated["execution"]["limitations"])

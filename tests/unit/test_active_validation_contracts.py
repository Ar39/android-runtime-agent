from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import jsonschema
import pytest
from pydantic import ValidationError

from android_runtime.active.models import (
    ActiveAuthorization,
    ActiveAuthorizationRequest,
    ActiveExecutionPolicy,
    ActiveExecutionResult,
    ActiveScriptArtifact,
    ActiveValidation,
    ActiveValidationAction,
    ActiveValidationPrepareRequest,
    ActiveValidationResponse,
)
from android_runtime.scripts.models import compute_script_hash
from tests.fakes.frida import make_session, make_target

PROJECT = Path(__file__).resolve().parents[2]


def test_active_prepare_defaults_to_one_bounded_probe_and_forbids_unknown_fields():
    request = ActiveValidationPrepareRequest(
        analysis_task_id="TASK_" + "a" * 32,
        candidate_id="CAND_" + "a" * 24,
        validation_plan_id="IVP_" + "a" * 24,
    )
    assert request.validation_type.value == "RUNTIME_PROBE"
    assert request.execution_policy.max_retries == 0
    assert request.execution_policy.network_access is False
    assert request.execution_policy.file_access is False
    assert request.execution_policy.requires_user_approval is True
    assert len(request.requested_actions) == 1
    with pytest.raises(ValidationError):
        ActiveValidationPrepareRequest.model_validate({
            "analysis_task_id": "TASK_" + "a" * 32,
            "candidate_id": "CAND_" + "a" * 24,
            "validation_plan_id": "IVP_" + "a" * 24,
            "source": "send({type: 'unregistered'})",
        })
    with pytest.raises(ValidationError):
        ActiveValidationAction(action="UNKNOWN_CAPABILITY")
    with pytest.raises(ValidationError):
        ActiveValidationAction(action="RUNTIME_PROBE", payload={"value": float("nan")})


def test_authorization_requires_timezone_and_unique_registered_capabilities():
    base = {
        "level": "ACTIVE_VALIDATION",
        "allowed_capabilities": ["RUNTIME_PROBE"],
        "approval_reference": "human-approval",
        "confirmation": "EXPLICIT_HUMAN_APPROVAL",
    }
    with pytest.raises(ValidationError):
        ActiveAuthorizationRequest(expires_at=datetime(2026, 12, 10, 12), **base)
    with pytest.raises(ValidationError):
        ActiveAuthorizationRequest(
            expires_at=datetime(2026, 12, 10, 12).astimezone(),
            allowed_capabilities=["RUNTIME_PROBE", "RUNTIME_PROBE"],
            level="ACTIVE_VALIDATION",
            approval_reference="human-approval",
            confirmation="EXPLICIT_HUMAN_APPROVAL",
        )


def test_script_artifact_hash_is_server_verified():
    session = make_session()
    target = make_target(session)
    source = "send({type: 'active_validation_probe'});"
    with pytest.raises(ValidationError):
        ActiveScriptArtifact(
            artifact_id="ASA_" + "a" * 32,
            script_id="SCR_" + "a" * 32,
            validation_id="VAL_" + "a" * 32,
            candidate_id="CAND_" + "a" * 24,
            validation_plan_id="IVP_" + "a" * 24,
            session_id=session.session_id,
            target=target,
            capabilities=["RUNTIME_PROBE"],
            source=source,
            script_hash="0" * 64,
            purpose="Hash mismatch fixture",
        )
    assert len(compute_script_hash(source)) == 64


@pytest.mark.parametrize(
    ("filename", "model"),
    [
        ("active_validation.schema.json", ActiveValidation),
        ("active_validation_prepare.schema.json", ActiveValidationPrepareRequest),
        ("active_validation_authorization_request.schema.json", ActiveAuthorizationRequest),
        ("active_authorization.schema.json", ActiveAuthorization),
        ("active_execution_policy.schema.json", ActiveExecutionPolicy),
        ("active_script_artifact.schema.json", ActiveScriptArtifact),
        ("active_validation_result.schema.json", ActiveExecutionResult),
        ("active_validation_response.schema.json", ActiveValidationResponse),
    ],
)
def test_active_validation_json_schema_parity(filename, model):
    exported = json.loads((PROJECT / "contracts" / filename).read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(exported)
    assert {key: value for key, value in exported.items() if key not in {"$schema", "$id"}} == model.model_json_schema()


def test_frida_schema_includes_probe_and_server_computed_hash():
    exported = json.loads((PROJECT / "contracts/frida_script.schema.json").read_text(encoding="utf-8"))
    text = json.dumps(exported)
    assert "RUNTIME_PROBE" in text
    assert "script_hash" in exported["properties"]
    assert "script_hash" in exported["required"]

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest
from pydantic import ValidationError

from android_runtime.models import RuntimeObservation

PROJECT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = PROJECT / "contracts" / "runtime_observation.schema.json"


def sample() -> dict:
    return {
        "observation_id": "OBS_" + "0" * 32,
        "session_id": "SES_" + "1" * 32,
        "session_status": "ATTACHED",
        "timestamp": "2026-12-02T10:00:00Z",
        "device": {"serial": "emulator-5554", "model": "Pixel 6 Pro", "android_version": "12", "state": "device"},
        "application": {"package_name": "com.example.app", "process_name": "com.example.app", "pid": 1234, "foreground": None},
        "process": {"pid": 1234, "name": "com.example.app", "state": "S", "running": True, "identity_verified": True},
        "runtime": {
            "frida_available": True,
            "frida_server_reachable": True,
            "frida_attached": True,
            "frida_client_version": "17.0.0",
            "frida_server_version": None,
            "frida_compatible": None,
        },
        "capabilities": {"adb": True, "frida": True, "logcat": None},
        "collection_errors": [],
    }


def test_observation_pydantic_and_json_schema_validate_same_example():
    payload = sample()
    observation = RuntimeObservation.model_validate(payload)
    schema = json.loads(SCHEMA_PATH.read_text())
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    validator.validate(observation.model_dump(mode="json"))
    assert observation.runtime.frida_server_version is None
    assert observation.capabilities.logcat is None


def test_exported_schema_matches_pydantic_contract():
    exported = json.loads(SCHEMA_PATH.read_text())
    generated = RuntimeObservation.model_json_schema()
    assert {key: value for key, value in exported.items() if key not in {"$schema", "$id"}} == generated


def test_observation_requires_session_state_and_explicit_nullable_attachment():
    payload = sample()
    del payload["session_status"]
    with pytest.raises(ValidationError):
        RuntimeObservation.model_validate(payload)
    payload = sample()
    del payload["runtime"]["frida_attached"]
    with pytest.raises(ValidationError):
        RuntimeObservation.model_validate(payload)
    payload = sample()
    payload["runtime"]["frida_attached"] = None
    payload["process"]["identity_verified"] = False
    observation = RuntimeObservation.model_validate(payload)
    assert observation.runtime.frida_attached is None


def test_observation_schema_rejects_missing_capabilities():
    payload = sample()
    del payload["capabilities"]
    schema = json.loads(SCHEMA_PATH.read_text())
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.Draft202012Validator(schema).validate(payload)


def test_observation_rejects_extra_fields_and_bad_identifiers():
    payload = sample()
    payload["unexpected"] = True
    with pytest.raises(ValidationError):
        RuntimeObservation.model_validate(payload)
    payload = sample()
    payload["session_id"] = "SESSION_0001"
    with pytest.raises(ValidationError):
        RuntimeObservation.model_validate(payload)


def test_observation_rejects_naive_timestamp_and_invalid_pid():
    payload = sample()
    payload["timestamp"] = "2026-12-02T10:00:00"
    with pytest.raises(ValidationError):
        RuntimeObservation.model_validate(payload)
    payload = sample()
    payload["process"]["pid"] = 0
    with pytest.raises(ValidationError):
        RuntimeObservation.model_validate(payload)


def test_observation_allows_structured_partial_collection_errors():
    payload = sample()
    payload["runtime"]["frida_attached"] = False
    payload["collection_errors"] = [{
        "error_code": "FRIDA_SERVER_UNAVAILABLE",
        "error_message": "not reachable",
        "retryable": True,
        "context": {"device_serial": "emulator-5554"},
    }]
    observation = RuntimeObservation.model_validate(payload)
    jsonschema.Draft202012Validator(json.loads(SCHEMA_PATH.read_text())).validate(
        observation.model_dump(mode="json")
    )

from __future__ import annotations

import json
import uuid
from pathlib import Path

import jsonschema
import pytest
from pydantic import ValidationError

from android_runtime.scripts.models import (
    FridaScriptContract,
    ScriptCapability,
    compute_script_hash,
)
from android_runtime.tasks.models import RuntimeTask, TaskTarget, TaskType
from scripts.export_contracts import _runtime_task_schema

PROJECT = Path(__file__).resolve().parents[2]
TASK_SCHEMA = json.loads((PROJECT / "contracts/runtime_task.schema.json").read_text())
SCRIPT_SCHEMA = json.loads((PROJECT / "contracts/frida_script.schema.json").read_text())
SESSION_ID = "SES_" + "1" * 32


def target(**updates):
    values = {
        "device_serial": "emulator-5554",
        "package_name": "com.example.app",
        "process_name": "com.example.app",
        "pid": 1234,
        "process_identity": "pi.v1.testidentity",
    }
    values.update(updates)
    return TaskTarget(**values)


def script_parameters(**updates):
    source = 'Java.perform(() => { send({type: "hook_event", value: 42}); });'
    values = {
        "script_version": 1,
        "source": source,
        "purpose": "Observe one authorized Java method",
        "capabilities": ["JAVA_HOOK"],
        "expected_observations": ["hook_event"],
        "metadata": {},
    }
    values.update(updates)
    return values


def make_task(task_type=TaskType.DEVICE_INFO, parameters=None, **updates):
    values = {
        "task_type": task_type,
        "session_id": SESSION_ID,
        "target": target(),
        "parameters": parameters or {},
        "timeout": 30,
        "metadata": {"purpose": "authorized-test"},
    }
    values.update(updates)
    return RuntimeTask(**values)


def make_script_contract(**updates):
    parameters = script_parameters()
    values = {
        **parameters,
        "script_id": f"SCR_{uuid.uuid4().hex}",
        "task_id": f"TASK_{uuid.uuid4().hex}",
        "session_id": SESSION_ID,
        "target": target(),
        "script_hash": compute_script_hash(parameters["source"]),
        "timeout": 10,
    }
    values.update(updates)
    return FridaScriptContract(**values)


@pytest.mark.parametrize("task_type", [
    TaskType.DEVICE_INFO,
    TaskType.APP_PROCESS_LIST,
    TaskType.APP_PROCESS_INFO,
    TaskType.RUNTIME_OBSERVATION,
    TaskType.APP_RUNTIME_ATTACH,
    TaskType.APP_RUNTIME_DETACH,
    TaskType.INTENT_SURFACE_DISCOVERY,
    TaskType.INTENT_RUNTIME_OBSERVATION,
])
def test_all_ordinary_task_contracts_match_json_schema(task_type):
    task = make_task(task_type)
    jsonschema.Draft202012Validator(TASK_SCHEMA).validate(task.model_dump(mode="json"))


def test_candidate_analysis_task_contract_matches_json_schema():
    task = make_task(TaskType.INTENT_CANDIDATE_ANALYSIS, {
        "surface_task_ids": ["TASK_" + "a" * 32],
        "observation_task_ids": ["TASK_" + "b" * 32],
        "max_candidates": 16,
    })
    jsonschema.Draft202012Validator(TASK_SCHEMA).validate(task.model_dump(mode="json"))


def test_dynamic_script_task_and_script_contract_match_schemas():
    task = make_task(TaskType.FRIDA_SCRIPT_EXECUTE, script_parameters())
    jsonschema.Draft202012Validator(TASK_SCHEMA).validate(task.model_dump(mode="json"))
    contract = make_script_contract()
    jsonschema.Draft202012Validator(SCRIPT_SCHEMA).validate(contract.model_dump(mode="json"))
    assert contract.script_hash == compute_script_hash(contract.source)


def test_script_stop_task_contract():
    task = make_task(TaskType.FRIDA_SCRIPT_STOP, {"execution_id": f"EXE_{uuid.uuid4().hex}"})
    jsonschema.Draft202012Validator(TASK_SCHEMA).validate(task.model_dump(mode="json"))


def test_task_schema_export_matches_registry_generation():
    exported = json.loads((PROJECT / "contracts/runtime_task.schema.json").read_text())
    assert {key: value for key, value in exported.items() if key not in {"$schema", "$id"}} == _runtime_task_schema()


def test_script_schema_export_matches_pydantic():
    exported = json.loads((PROJECT / "contracts/frida_script.schema.json").read_text())
    assert {key: value for key, value in exported.items() if key not in {"$schema", "$id"}} == FridaScriptContract.model_json_schema()


def test_missing_task_fields_and_unknown_type_are_rejected():
    with pytest.raises(ValidationError):
        RuntimeTask(task_type=TaskType.DEVICE_INFO, target=target(), parameters={})
    with pytest.raises(ValidationError):
        make_task("UNKNOWN_TASK_TYPE")


def test_unknown_task_parameter_is_rejected_by_model_and_json_schema():
    with pytest.raises(ValidationError):
        make_task(TaskType.DEVICE_INFO, {"unexpected": True})
    task = make_task(TaskType.DEVICE_INFO)
    payload = task.model_dump(mode="json")
    payload["parameters"] = {"unexpected": True}
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.Draft202012Validator(TASK_SCHEMA).validate(payload)


@pytest.mark.parametrize("timeout", [0, 0.1, -1, 301, float("inf")])
def test_invalid_task_timeout(timeout):
    with pytest.raises(ValidationError):
        make_task(timeout=timeout)


def test_invalid_task_target_and_extra_target_fields():
    with pytest.raises(ValidationError):
        make_task(target=target(device_serial="bad serial"))
    with pytest.raises(ValidationError):
        TaskTarget(
            device_serial="emulator-5554",
            package_name="com.example.app",
            process_name="com.example.app",
            pid=1234,
            unknown="value",
        )


def test_empty_and_oversized_script_sources_are_rejected():
    with pytest.raises(ValidationError):
        make_task(TaskType.FRIDA_SCRIPT_EXECUTE, script_parameters(source="   "))
    with pytest.raises(ValidationError):
        make_task(TaskType.FRIDA_SCRIPT_EXECUTE, script_parameters(source="a" * 131_073))


def test_script_hash_mismatch_is_rejected():
    payload = make_script_contract().model_dump(mode="json")
    payload["script_hash"] = "0" * 64
    with pytest.raises(ValidationError):
        FridaScriptContract.model_validate(payload)


def test_capabilities_are_optional_arbitrary_audit_labels():
    task = make_task(TaskType.FRIDA_SCRIPT_EXECUTE, script_parameters(capabilities=[]))
    assert task.parameters["capabilities"] == []
    custom = make_task(TaskType.FRIDA_SCRIPT_EXECUTE, script_parameters(capabilities=["ARBITRARY_DEVICE_CONTROL"]))
    assert custom.parameters["capabilities"] == ["ARBITRARY_DEVICE_CONTROL"]

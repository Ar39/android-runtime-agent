from __future__ import annotations

import shutil
import uuid
from unittest.mock import Mock

import pytest

from android_runtime.errors import RuntimeEngineError, not_found
from android_runtime.models import FridaAttachmentStatus, FridaSessionState, SessionState
from android_runtime.scripts.models import ScriptCapability
from android_runtime.scripts.validator import ScriptValidator
from android_runtime.tasks.models import RuntimeTask, TaskType
from android_runtime.tasks.validator import TaskValidator
from tests.fakes.frida import IDENTITY, make_contract, make_session, make_target

ATTACHMENT_ID = "FRS_" + "a" * 32


@pytest.fixture
def validator_harness():
    session = make_session(ATTACHMENT_ID)
    sessions = Mock()
    sessions.get_session.return_value = session
    devices = Mock()
    devices.get_frida_session_status.return_value = FridaAttachmentStatus(
        attachment_id=ATTACHMENT_ID,
        device_serial=session.device_serial,
        pid=session.pid,
        status=FridaSessionState.ATTACHED,
    )
    return TaskValidator(sessions, devices), sessions, devices, session


def script_task(session, **target_updates):
    contract = make_contract(session)
    target = contract.target.model_copy(update=target_updates)
    return RuntimeTask(
        task_type=TaskType.FRIDA_SCRIPT_EXECUTE,
        session_id=session.session_id,
        target=target,
        parameters={
            "script_version": 1,
            "source": contract.source,
            "purpose": contract.purpose,
            "capabilities": list(contract.capabilities),
            "expected_observations": [],
            "metadata": {},
        },
        timeout=10,
    )


def test_target_and_script_validation_success(validator_harness):
    validator, _, _, session = validator_harness
    validated = validator.validate(script_task(session))
    assert validated.script_contract is not None
    assert validated.script_contract.target.process_identity == IDENTITY
    result = ScriptValidator().validate(validated.script_contract)
    assert result.accepted is True
    assert result.syntax_method == "NODE_AND_FRIDA_COMPILE"
    assert result.sandbox_guarantee == "NOT_GUARANTEED"


@pytest.mark.parametrize("package", ["com.insecureshop", "com.other.installed.app"])
def test_installed_app_dynamic_script_source_is_not_blocked(validator_harness, package):
    validator, _, _, session = validator_harness
    session.package_name = package
    session.process_name = package
    validated = validator.validate(script_task(session))
    assert validated.session.package_name == package
    assert validated.script_contract is not None
    assert validated.script_contract.source == script_task(session).parameters["source"]


def test_session_not_found(validator_harness):
    validator, sessions, _, session = validator_harness
    sessions.get_session.side_effect = not_found("SESSION_NOT_FOUND", "missing")
    with pytest.raises(RuntimeEngineError) as caught:
        validator.validate(script_task(session))
    assert caught.value.error_code == "SESSION_NOT_FOUND"


def test_session_state_does_not_allow_script(validator_harness):
    validator, _, _, session = validator_harness
    session.status = SessionState.FRIDA_READY
    with pytest.raises(RuntimeEngineError) as caught:
        validator.validate(script_task(session))
    assert caught.value.error_code == "SESSION_NOT_ATTACHED"


@pytest.mark.parametrize(("field", "value", "code"), [
    ("device_serial", "emulator-5556", "TARGET_DEVICE_MISMATCH"),
    ("package_name", "com.other.app", "TARGET_PACKAGE_MISMATCH"),
    ("process_name", "com.example.app:remote", "TARGET_PROCESS_MISMATCH"),
    ("pid", 9999, "TARGET_PID_MISMATCH"),
    ("process_identity", "pi.v1.other", "PROCESS_IDENTITY_MISMATCH"),
])
def test_task_target_mismatches(validator_harness, field, value, code):
    validator, _, _, session = validator_harness
    with pytest.raises(RuntimeEngineError) as caught:
        validator.validate(script_task(session, **{field: value}))
    assert caught.value.error_code == code


def test_frida_attachment_must_belong_to_session(validator_harness):
    validator, _, devices, session = validator_harness
    devices.get_frida_session_status.return_value = FridaAttachmentStatus(
        attachment_id=ATTACHMENT_ID,
        device_serial=session.device_serial,
        pid=session.pid,
        status=FridaSessionState.DISCONNECTED,
    )
    with pytest.raises(RuntimeEngineError) as caught:
        validator.validate(script_task(session))
    assert caught.value.error_code == "FRIDA_ATTACHMENT_MISMATCH"


def test_dynamic_script_requires_start_time_identity(validator_harness):
    validator, _, _, session = validator_harness
    session.process_identity = None
    with pytest.raises(RuntimeEngineError) as caught:
        validator.validate(script_task(session))
    assert caught.value.error_code == "PROCESS_IDENTITY_UNAVAILABLE"


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js syntax parser is unavailable")
def test_script_syntax_error_is_rejected():
    contract = make_contract(make_session(ATTACHMENT_ID), source="Java.perform(() => {")
    result = ScriptValidator().validate(contract)
    assert result.accepted is False
    assert any(check.name == "JAVASCRIPT_SYNTAX" and check.status == "FAIL" for check in result.checks)


@pytest.mark.parametrize("source", [
    "eval('40 + 2');",
    "new Function('return 42;')();",
    "const getpid = new NativeFunction(Module.getGlobalExportByName('getpid'), 'int', []);",
    "const callback = new NativeCallback(function () {}, 'void', []);",
    "Interceptor.replace(ptr('0x1234'), ptr('0x5678'));",
    "Interceptor.detachAll();",
    "const value = Memory.alloc(16); value.writeU64(42); value.readU64();",
    "Memory.protect(ptr('0x1000'), 4096, 'rw-');",
    "const file = new File('/data/local/tmp/probe', 'w'); file.close();",
    "Socket.connect({host: '127.0.0.1', port: 9});",
    "Stalker.flush();",
    "while (true) { send({loop: true}); }",
])
def test_script_policy_allows_dynamic_frida_testing_apis(source):
    contract = make_contract(
        make_session(ATTACHMENT_ID), source=source,
        capabilities=[ScriptCapability.JAVA_HOOK, ScriptCapability.NATIVE_HOOK,
                      ScriptCapability.MEMORY_INSPECTION],
    )
    result = ScriptValidator().validate(contract)
    assert result.accepted is True, result.checks
    assert any(check.name == "EXPLICIT_POLICY" and check.status == "PASS" for check in result.checks)


def test_policy_undeclared_java_capability_is_warning_not_rejection():
    contract = make_contract(
        make_session(ATTACHMENT_ID),
        source="Java.perform(() => { send({ok: true}); });",
        capabilities=[ScriptCapability.METHOD_TRACE],
    )
    result = ScriptValidator().validate(contract)
    assert result.accepted is True
    assert any(check.name == "UNDECLARED_JAVA_HOOK" and check.status == "WARN" for check in result.checks)


@pytest.mark.parametrize("source", [
    "Java.perform(() => { send({ok: true}); });",
    "const getpid = new NativeFunction(Module.getGlobalExportByName('getpid'), 'int', []);",
    "const value = Memory.alloc(16); value.writeByteArray([42]);",
    "Interceptor.attach(Module.getGlobalExportByName('getpid'), { onEnter(args) { send({ok: true}); } });",
    "Java.perform(() => { const p = new NativeFunction(Module.getGlobalExportByName('getpid'), 'int', []); Memory.alloc(8).writeByteArray([1]); send({ok: p()}); });",
])
def test_dynamic_script_executes_with_no_capability_labels(source):
    contract = make_contract(make_session(ATTACHMENT_ID), source=source, capabilities=[])
    result = ScriptValidator().validate(contract)
    assert result.accepted is True, result.checks
    assert all(check.status != "FAIL" for check in result.checks)
    assert any(check.name == "CAPABILITY_LABELS" and check.status == "WARN" for check in result.checks)


def test_native_observation_hook_is_allowed_with_declared_capability():
    source = "Interceptor.attach(Module.getGlobalExportByName('getpid'), { onEnter(args) { send({type: 'native'}); } });"
    contract = make_contract(
        make_session(ATTACHMENT_ID),
        source=source,
        capabilities=[ScriptCapability.NATIVE_HOOK],
    )
    result = ScriptValidator().validate(contract)
    assert result.accepted is True

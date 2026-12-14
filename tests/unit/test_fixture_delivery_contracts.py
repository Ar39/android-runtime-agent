import json
from unittest.mock import Mock

import jsonschema
import pytest
from pydantic import ValidationError

from android_runtime.active.models import ActiveValidationPrepareRequest, IntentBinding
from android_runtime.intents.fixture import EXPLICIT, LINK, PACKAGE, URI
from hermes.plugin.android_runtime import tools
from hermes.plugin.android_runtime.schemas import TOOL_SCHEMAS

CAP = "INTENT_DELIVERY_PROBE"


@pytest.mark.parametrize("change", [
    {"data_uri": "https://local.invalid/echo"}, {"data_uri": "fixture://external.invalid/echo"},
    {"data_uri": URI + "?value=1"}, {"data_uri": URI + "#redirect"}, {"data_uri": None},
    {"component": "other.package.Activity"}, {"component": EXPLICIT}, {"component": None},
    {"intent_type": "IMPLICIT"}, {"action": "android.intent.action.SEND"}, {"action": "A" * 4096},
    {"action": "VIEW; echo"}, {"categories": []}, {"mime_type": "text/html"}, {"extras": {}},
])
def test_closed_route(change):
    data = dict(dispatch_id="DSP_" + "a" * 32, target_id="b" * 64, input_hash="c" * 64,
                candidate_id="CAND_" + "a" * 24, plan_id="IVP_" + "a" * 24, device_id="test", process_id=1,
                component=LINK, data_uri=URI, intent_type="DEEP_LINK")
    assert IntentBinding(**data).component == LINK
    with pytest.raises(ValidationError):
        IntentBinding.model_validate({**data, **change})


def test_hermes_fixture(monkeypatch):
    client = Mock()
    client.request.return_value = {"validation": {}}
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    args = {"validation_type": CAP, "analysis_task_id": "TASK_" + "a" * 32,
            "candidate_id": "CAND_" + "b" * 24, "validation_plan_id": "IVP_" + "c" * 24}
    schema = TOOL_SCHEMAS["android_prepare_active_validation"]["parameters"]
    jsonschema.validate(args, schema)
    request = ActiveValidationPrepareRequest(**args)
    assert request.execution_policy.allowed_capabilities == [CAP] and request.requested_actions[0].action == CAP
    assert json.loads(tools.android_prepare_active_validation(args)) == {"validation": {}}
    assert client.request.call_args.args[2] == args
    args["requested_actions"] = [{"action": CAP, "payload": {"uri": URI}}]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(args, schema)
    with pytest.raises(ValidationError):
        ActiveValidationPrepareRequest(**args)
    assert json.loads(tools.android_prepare_active_validation(args))["error_code"] == "INVALID_TOOL_ARGUMENTS"
    assert client.request.call_count == 1


def test_hermes_raw_script_denied_before_http(monkeypatch):
    client = Mock()
    monkeypatch.setattr(tools, "_get_client", lambda: client)
    args = {"session_id": "SES_" + "a" * 32, "script_version": 1, "capabilities": ["JAVA_HOOK"],
            "source": "send({});", "purpose": "custom", "target": {"package_name": PACKAGE,
            "process_name": PACKAGE, "pid": 42, "device_serial": "emulator-5554"}}
    assert json.loads(tools.android_execute_frida_script(args))["error_code"] == "ACTIVE_FIXTURE_SCRIPT_BLOCKED"
    client.request.assert_not_called()

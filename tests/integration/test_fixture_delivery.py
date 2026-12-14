from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import json
import re
from uuid import uuid4
from threading import Event

import pytest

from android_runtime.active.store import ActiveValidationStore
from android_runtime.active.engine import ActiveValidationEngine
from android_runtime.intents.fixture import EXPLICIT, LINK, PACKAGE, URI
from android_runtime.models import FridaScriptRuntimeStatus, ProcessInfo, utc_now
from android_runtime.scripts.models import compute_script_hash
from scripts.fixture_live import Blocked, live_evidence
from tests.integration.test_active_validation_api import (
    authorize_validation, issue_operator_token, wait_validation,
)
from tests.integration.test_runtime_api import (
    ATTACHMENT_ID, INTENT_DUMP, PID, SERIAL, client, configure_intent_observation_script_mock,
    orchestration_selectors, runtime, submit_observation_for_candidate, submit_surface_for_candidate,
    submit_task, wait_for_task,
)

BASE = "/api/v1/active-validations"
CAP = "INTENT_DELIVERY_PROBE"
STAGES = ["RECEIVED", "PROCESSING", "HANDLED"]


@pytest.fixture
def fixture_case(request, client, runtime, monkeypatch):
    service, _, adb, frida = runtime
    monkeypatch.setattr("android_runtime.active.delivery.build_metadata", lambda: {"sha256": "b" * 64})
    adb.fixture_apk_hash.return_value = "b" * 64
    component = getattr(request, "param", EXPLICIT)
    linked = component == LINK
    dump = INTENT_DUMP.replace("com.example.app", PACKAGE).replace("DeepActivity", component.split(".")[-1])
    dump = dump.replace("https", "fixture").replace("example.test", "local.invalid").replace('PathPrefix: "/open"', 'Path: "/echo"')
    if not linked:
        dump = "\n".join(line for line in dump.splitlines() if not line.strip().startswith(("Scheme:", "Host:", "Path:")))
    adb.dump_package.return_value = dump
    adb.list_installed_packages.return_value = [PACKAGE]
    process = ProcessInfo(pid=PID, name=PACKAGE, uid=10001)
    adb.list_running_processes.return_value = [process]
    adb.list_running_processes_with_uid.return_value = [process]
    frida.enumerate_processes.return_value = [process]
    frida.attach_process.return_value.process_name = PACKAGE
    session = client.post("/api/v1/sessions", json={"device_serial": SERIAL, "package_name": PACKAGE, "pid": PID}).json()
    surface = submit_surface_for_candidate(client, session)
    assert client.post(f"/api/v1/sessions/{session['session_id']}/attach").is_success
    scripts = configure_intent_observation_script_mock(frida, event_type="ACTIVITY_INTENT_RECEIVED")
    create = frida.create_script.side_effect
    load = frida.load_script.side_effect
    sent = []
    options = {"stages": STAGES, "complete": True}
    options["emitted"] = Event()

    def compile_fixture(attachment, execution, source, handler):
        def observe(message):
            payload = message["payload"]
            if payload["type"] == "intent_observation":
                payload.update(package_name=PACKAGE, intent_target_package=PACKAGE, target_component=component,
                               mime_type=None, hook_name="Activity.onCreate", data_uri={
                                   "uri": URI if linked else None, "scheme": "fixture" if linked else None,
                                   "host": "local.invalid" if linked else None, "path": "/echo" if linked else None,
                               })
            handler(message)

        result = create(attachment, execution, source, observe)
        match = re.search(r"^const binding = (.+);$", source, re.MULTILINE)
        if match:
            scripts[execution].update(binding=json.loads(match[1]), handler=handler)
            if options.get("before_load"):
                options["before_load"]()
        return result

    def run_fixture(execution):
        state = scripts[execution]
        if "binding" not in state:
            return load(execution)
        state["loaded"] = True
        binding = state["binding"]
        sent.append(binding)
        if options.get("fail"):
            raise RuntimeError("Fixture unavailable")

        def send(kind, **extra):
            state["handler"]({"type": "send", "payload": {"type": kind, "binding": binding, **extra}})

        if options.get("foreign"):
            binding[options["foreign"]] = "other"
        send("fixture_sent")
        event_id = str(uuid4())
        for index, stage in enumerate(options["stages"]):
            event = {"stage": stage, "dispatch_id": binding["dispatch_id"],
                 "component": component, "package_name": PACKAGE, "action": binding["action"],
                 "data_uri": binding["data_uri"], "category": binding["categories"][0], "pid": PID,
                 "fixture_event_id": event_id, "process_name": PACKAGE, "extras_summary": "dispatch_id:String",
                 "dispatch_time_ms": 1000, "activity_started_at": 1001, "event_time_ms": 1002 + index,
                 "component_specified": not linked, "resolved_component": LINK if linked else None, "mime_type": None}
            if stage == "HANDLED":
                event["receipt_hash"] = "a" * 64
                event.update(options.get("alter", {}))
            send("fixture_callback", event=event)
        if options["complete"]:
            send("runtime_task_complete")
        options["emitted"].set()
        return FridaScriptRuntimeStatus(execution_id=execution, attachment_id=ATTACHMENT_ID, loaded=True, destroyed=False)

    frida.create_script.side_effect = compile_fixture
    frida.load_script.side_effect = run_fixture
    observation, _ = submit_observation_for_candidate(client, session, surface["task_id"])
    job = submit_task(client, session, "INTENT_CANDIDATE_ANALYSIS", {
        "surface_task_ids": [surface["task_id"]], "observation_task_ids": [observation["task_id"]],
    })
    analysis = wait_for_task(client, job.json()["task_id"])
    assert analysis["status"] == "SUCCEEDED", analysis.get("errors")
    plan = analysis["result"]["validation_plans"][0]
    assert plan["status"] == "READY", (plan["blocked_reasons"], analysis["result"]["candidates"][0])
    body = dict(orchestration_selectors(analysis), validation_type=CAP)
    return body, sent, options, session


def prepare(client, body, authorized=True):
    response = client.post(BASE + "/prepare", json=body)
    assert response.status_code == 201, response.text
    result = response.json()
    assert result["execution"]["intent"]["dispatch_status"] == "PREPARED"
    validation = result["validation"]["validation_id"]
    if authorized:
        response = authorize_validation(client, validation, capabilities=[CAP], seconds=60)
        assert response.is_success, response.text
        assert response.json()["execution"]["intent"]["dispatch_status"] == "AUTHORIZED"
    return validation


def submit(client, validation):
    return client.post(f"{BASE}/{validation}/submit")


@pytest.mark.parametrize("fixture_case", [EXPLICIT, LINK], indirect=True)
@pytest.mark.parametrize("count", range(4))
def test_fixture_delivery(client, fixture_case, count):
    body, sent, options, session = fixture_case
    options["stages"] = STAGES[:count]
    validation = prepare(client, body)
    assert submit(client, validation).is_success
    result = wait_validation(client, validation)
    execution = result["execution"]
    report = execution["intent"]
    assert execution["execution_status"] == "COMPLETED", (execution, result["runtime_result"]["errors"])
    assert execution["security_outcome"] == "NOT_EVALUATED" and not execution["business_outcome_verified"]
    assert report["dispatch_status"] == "SENT"
    assert report["observation_status"] == (["INSUFFICIENT_EVIDENCE"] + STAGES)[count]
    assert execution["evidence_chain_status"] == ("COMPLETE" if count == 3 else "INSUFFICIENT_EVIDENCE")
    assert report["resolver_required"] == (report["component"] == LINK)
    assert report["candidate_id"] == body["candidate_id"] and report["plan_id"] == body["validation_plan_id"]
    assert len(report["events"]) == count and len(execution["observation_refs"]) == count + 2
    assert all(ref in execution["evidence_refs"] for ref in execution["observation_refs"])
    assert submit(client, validation).json()["execution"]["execution_id"] == execution["execution_id"]
    assert len(sent) == 1 and sent[0]["dispatch_id"] == report["dispatch_id"]
    assert sent[0]["session_id"] == session["session_id"] and sent[0]["validation_id"] == validation


def assert_no_delivery(client, validation, sent, status):
    state = client.get(f"{BASE}/{validation}").json()["execution"]
    assert not sent and not state["observation_refs"] and not state["intent"]["events"]
    assert not state["intent"]["dispatched_at"] and state["intent"]["dispatch_status"] == status


def test_fixture_simulation_never_live(client, fixture_case, runtime):
    body, sent, _, session = fixture_case
    validation = prepare(client, body)
    assert submit(client, validation).is_success
    wait_validation(client, validation)
    service = runtime[0]
    response = service.active_validation.get_status(validation)
    assert response.execution.intent.observation_status == "HANDLED" and len(sent) == 1
    with pytest.raises(Blocked, match="Simulated adapters"):
        live_evidence(service, service.sessions.get_session(session["session_id"]), response.validation, response, EXPLICIT)


def test_fixture_ttl_limit(client, fixture_case):
    body, sent, _, _ = fixture_case
    validation = prepare(client, body, authorized=False)
    response, token = issue_operator_token(client, validation, utc_now() + timedelta(seconds=610))
    assert token is None
    assert response.json()["error_code"] == "ACTIVE_AUTHORIZATION_TTL_EXCEEDED"
    assert_no_delivery(client, validation, sent, "PREPARED")


@pytest.mark.parametrize("case", ["archive", "source", "script_hash", "complete"])
def test_incomplete_archive_never_handled(client, fixture_case, runtime, monkeypatch, case):
    body, sent, _, _ = fixture_case
    validation = prepare(client, body)
    assert submit(client, validation).is_success
    execution = wait_validation(client, validation)["execution"]
    assert execution["intent"]["observation_status"] == "HANDLED"
    service = runtime[0]
    if case in {"archive", "source"}:
        method = "read_source" if case == "source" else "read_execution_source"
        monkeypatch.setattr(service.script_evidence, method, lambda _: "changed")
    else:
        evidence = service.tasks.get_script_evidence(execution["execution_id"])
        if case == "script_hash":
            evidence.script_hash = "0" * 64
        else:
            evidence.frida_messages[-1].timestamp = utc_now() + timedelta(minutes=1)
        monkeypatch.setattr(service.tasks, "get_script_evidence", lambda _: evidence)
    result = service.active_validation.get_status(validation).execution
    assert len(sent) == 1 and result.execution_status == "FAILED" and result.failure_reason
    assert result.evidence_chain_status == "INSUFFICIENT_EVIDENCE"
    assert result.intent.observation_status != "HANDLED" and not result.intent.receipt_hash


@pytest.mark.parametrize("fixture_case", [LINK], indirect=True)
@pytest.mark.parametrize("alter", [
    {"fixture_event_id": "ce68bd78-4613-41c2-a3e3-63033cb98d3d"}, {"fixture_event_id": None},
    {"event_time_ms": 1002}, {"event_time_ms": 8000}, {"dispatch_time_ms": 999},
    {"receipt_hash": None}, {"resolved_component": EXPLICIT}, {"component_specified": True},
    {"process_name": "other"}, {"stage": "FAILED"}, {"extras_summary": "unexpected"},
])
def test_invalid_fixture_completion(client, fixture_case, alter):
    body, sent, options, _ = fixture_case
    options["alter"] = alter
    validation = prepare(client, body)
    assert submit(client, validation).is_success
    result = wait_validation(client, validation)["execution"]
    assert len(sent) == 1 and result["execution_status"] == "FAILED" and result["failure_reason"]
    assert result["intent"]["observation_status"] == "PROCESSING" and not result["intent"]["receipt_hash"]
    assert result["evidence_chain_status"] == "INSUFFICIENT_EVIDENCE"


@pytest.mark.parametrize("change", [
    {"validation_type": "UNREGISTERED"}, {"validation_plan_id": "IVP_" + "a" * 24},
    {"execution_policy": {"allowed_capabilities": ["RUNTIME_PROBE"]}},
    {"execution_policy": {"max_actions": 2}}, {"execution_policy": {"max_execution_time": 6}},
    {"execution_policy": {"requires_user_approval": False}}, {"execution_policy": {"max_retries": 1}},
    {"requested_actions": [{"action": "RUNTIME_PROBE"}]},
    *[{"requested_actions": [{"action": CAP, "payload": payload}]} for payload in (
        {"component": "other.package.Activity"}, {"intent_type": "IMPLICIT"}, {"input": "X" * 4097},
        {"uri": "https://local.invalid/echo"}, {"uri": "fixture://other.invalid/echo"},
        {"action": "VIEW; echo hello"}, {"mime_type": "text/plain"},
    )],
])
def test_prepare_denied(client, fixture_case, runtime, change):
    body, sent, _, _ = fixture_case
    response = client.post(BASE + "/prepare", json={**body, **change})
    assert response.status_code in {403, 404, 422} and response.json()["error_code"]
    assert not sent and not runtime[0].active_validation.store._records
    assert len(runtime[0].tasks._results) == 3


@pytest.mark.parametrize("case", ["missing", "forged", "reference", "expired", "validation", "device_id",
                                  "target_package", "session_id", "candidate_id", "validation_plan_id",
                                  "capability", "replay", "restart", "target", "route"])
def test_console_context(client, fixture_case, runtime, case):
    body, sent, _, _ = fixture_case
    service = runtime[0]
    engine = service.active_validation
    validation = prepare(client, body, authorized=False)
    expiry = utc_now() + timedelta(seconds=60)
    view, token = issue_operator_token(client, validation, expiry)
    assert view.json()["intent"]["component"] == EXPLICIT
    auth = dict(level="ACTIVE_VALIDATION", allowed_capabilities=[CAP], approval_token=token, expires_at=expiry.isoformat())
    expected = "PREPARED"
    if case == "missing":
        response = submit(client, validation)
    else:
        if case == "validation":
            validation = prepare(client, body, authorized=False)
        elif case == "forged":
            auth["approval_token"] = "X" * 43
        elif case == "reference":
            auth.update(confirmation="EXPLICIT_HUMAN_APPROVAL", approval_reference="self")
        elif case == "capability":
            auth["allowed_capabilities"] = ["RUNTIME_PROBE"]
        elif case == "expired":
            engine._clock = lambda: expiry + timedelta(seconds=1)
        elif case in ("replay", "restart"):
            assert client.post(f"{BASE}/{validation}/authorize", json=auth).is_success
            expected = "AUTHORIZED"
        else:
            record = engine.store.get(validation)
            if case == "target":
                record.target.pid += 1
            elif case == "route":
                record.intent.dispatch_id = "DSP_" + "9" * 32
            else:
                setattr(record, case, {"device_id": "other-device", "target_package": "other.app",
                        "session_id": "SES_" + "b" * 32, "candidate_id": "CAND_" + "b" * 24,
                        "validation_plan_id": "IVP_" + "b" * 24}[case])
            engine.store.save(record)
        if case == "restart":
            directory = engine.store.state_dir
            service.active_validation = ActiveValidationEngine(service.tasks, service.intent_orchestrator,
                                                               str(directory), store=ActiveValidationStore(directory))
            response = submit(client, validation)
            expected = "BLOCKED"
        else:
            response = client.post(f"{BASE}/{validation}/authorize", json=auth)
    assert response.status_code in {403, 409, 422} and response.json()["error_code"], response.text
    assert_no_delivery(client, validation, sent, expected)
    assert len(service.tasks._results) == 3


@pytest.mark.parametrize("case", ["detached", "package", "process", "device", "cancelled", "expired"])
def test_submit_binding(client, fixture_case, runtime, case):
    body, sent, _, session = fixture_case
    service, _, adb, _ = runtime
    validation = prepare(client, body)
    expected = "BLOCKED"
    if case == "detached":
        service.sessions.detach_session(session["session_id"])
    elif case == "package":
        service.sessions._sessions[session["session_id"]].package_name = "other.package"
    elif case == "process":
        adb.get_process_start_time_ticks.return_value += 1
    elif case == "device":
        adb.get_device_state.return_value = "offline"
    elif case == "expired":
        service.active_validation._clock = lambda: utc_now() + timedelta(minutes=3)
        expected = "BLOCKED"
    else:
        assert client.post(f"{BASE}/{validation}/cancel").is_success
        expected = "CANCELLED"
    response = submit(client, validation)
    assert not response.is_success and response.json()["error_code"]
    assert_no_delivery(client, validation, sent, expected)


@pytest.mark.parametrize("case", ["package", "process", "device", "expiry", "grant", "apk"])
def test_final_guard(client, fixture_case, runtime, case):
    body, sent, options, session = fixture_case
    service, _, adb, _ = runtime
    validation = prepare(client, body)

    def change():
        if case == "apk":
            adb.fixture_apk_hash.return_value = "c" * 64
        elif case == "process":
            adb.get_process_start_time_ticks.return_value += 1
        elif case == "package":
            service.sessions._sessions[session["session_id"]].package_name = "other.app"
        elif case == "device":
            adb.get_device_state.return_value = "offline"
        elif case == "expiry":
            service.active_validation._clock = lambda: utc_now() + timedelta(minutes=3)
        else:
            service.active_validation.store._grants_by_authorization_id.clear()

    options["before_load"] = change
    assert submit(client, validation).is_success
    result = wait_validation(client, validation)["execution"]
    assert result["execution_status"] == "FAILED" and result["failure_reason"]
    assert_no_delivery(client, validation, sent, "BLOCKED")


@pytest.mark.parametrize("field", ["validation_id", "task_id", "session_id", "dispatch_id", "target_id", "input_hash",
                                  "candidate_id", "plan_id", "package_name", "device_id", "process_id"])
def test_foreign_evidence(client, fixture_case, field):
    body, sent, options, _ = fixture_case
    options["foreign"] = field
    validation = prepare(client, body)
    assert submit(client, validation).is_success
    result = wait_validation(client, validation)["execution"]
    assert len(sent) == 1 and result["execution_status"] == "FAILED" and result["failure_reason"]
    assert not result["observation_refs"] and not result["intent"]["events"]
    assert result["intent"]["observation_status"] == "INSUFFICIENT_EVIDENCE"


@pytest.mark.parametrize("case", ["cancel", "timeout", "exception", "skipped_stage"])
def test_partial_delivery(client, fixture_case, case):
    body, sent, options, _ = fixture_case
    options.update(stages=[], complete=False)
    if case == "timeout":
        body["execution_policy"] = {"max_execution_time": 1.5}
    if case == "exception":
        options["fail"] = True
    if case == "skipped_stage":
        options.update(stages=["HANDLED"], complete=True)
    validation = prepare(client, body)
    assert submit(client, validation).is_success
    if case == "cancel":
        assert options["emitted"].wait(3)
        assert client.post(f"{BASE}/{validation}/cancel").is_success
    result = wait_validation(client, validation)["execution"]
    assert len(sent) == 1 and result["failure_reason"]
    assert result["execution_status"] == ("CANCELLED" if case == "cancel" else "FAILED")
    if case == "timeout":
        assert result["task_status"] == "TIMED_OUT"
    if case == "exception":
        assert not result["observation_refs"] and result["intent"]["dispatch_status"] == "FAILED"
    else:
        assert result["intent"]["dispatch_status"] == "SENT" and result["observation_refs"]
    assert result["intent"]["observation_status"] == "INSUFFICIENT_EVIDENCE"


def test_raw_routes_blocked(client, fixture_case, runtime):
    body, sent, _, session = fixture_case
    engine = runtime[0].active_validation
    validation = prepare(client, body)
    task = engine._build_task(engine.store.get(validation))
    direct = client.post("/api/v1/tasks", json=task.model_dump(mode="json"))
    assert direct.status_code == 403 and direct.json()["error_code"] == "ACTIVE_SUBMIT_REQUIRED"
    raw = submit_task(client, session, "FRIDA_SCRIPT_EXECUTE", task.parameters)
    result = wait_for_task(client, raw.json()["task_id"])
    assert result["status"] == "FAILED" and result["errors"][-1]["error_code"] == "ACTIVE_FIXTURE_SCRIPT_BLOCKED"
    assert_no_delivery(client, validation, sent, "AUTHORIZED")


def test_concurrent_submission(client, fixture_case):
    body, sent, _, _ = fixture_case
    validation = prepare(client, body)
    with ThreadPoolExecutor(max_workers=3) as pool:
        responses = list(pool.map(lambda _: submit(client, validation), range(3)))
    assert len({item.json()["execution"]["execution_id"] for item in responses}) == 1
    assert wait_validation(client, validation)["execution"]["intent"]["dispatch_status"] == "SENT"
    assert len(sent) == 1


def test_cancel_queued(client, fixture_case, runtime):
    body, sent, _, session = fixture_case
    validation = prepare(client, body)
    with runtime[0].tasks._session_operation(session["session_id"]):
        assert submit(client, validation).is_success
        result = client.post(f"{BASE}/{validation}/cancel").json()
        assert result["execution"]["failure_reason"]
    assert_no_delivery(client, validation, sent, "CANCELLED")


def test_changed_raw_message(client, fixture_case, runtime, monkeypatch):
    body, sent, _, _ = fixture_case
    validation = prepare(client, body)
    assert submit(client, validation).is_success
    execution = wait_validation(client, validation)["execution"]
    tasks = runtime[0].tasks
    evidence = tasks.get_script_evidence(execution["execution_id"])
    evidence.frida_messages[1].payload["event"]["dispatch_id"] = "unrelated"
    monkeypatch.setattr(tasks, "get_script_evidence", lambda _: evidence)
    result = client.get(f"{BASE}/{validation}").json()["execution"]
    assert len(sent) == 1 and result["execution_status"] == "FAILED" and result["failure_reason"]
    assert result["intent"]["dispatch_status"] == "SENT" and not result["intent"]["events"]
    assert len(result["observation_refs"]) == 1


@pytest.mark.parametrize("fixture_case", [LINK], indirect=True)
@pytest.mark.parametrize("case", ["component", "host", "scheme", "ambiguous", "plan", "uri", "action", "exported"])
def test_non_registry_candidate(client, fixture_case, runtime, monkeypatch, case):
    body, sent, _, _ = fixture_case
    service = runtime[0]
    context, candidate, plan = service.intent_orchestrator.load_candidate_plan(
        body["analysis_task_id"], body["candidate_id"], body["validation_plan_id"])
    if case == "component":
        candidate.component_name = "other.package.Activity"
    elif case == "host":
        candidate.hosts = ["other.invalid"]
    elif case == "scheme":
        candidate.schemes = ["https"]
    elif case == "ambiguous":
        candidate.route_ids.append("DLR_" + "f" * 24)
    elif case == "plan":
        plan.candidate_id = "CAND_" + "a" * 24
    elif case == "uri":
        plan.test_inputs[-1].data_uri.uri = URI + "?arg=unexpected"
    elif case == "action":
        plan.test_inputs[-1].action = "android.intent.action.SEND"
    else:
        candidate.exported_status = True
    monkeypatch.setattr(service.intent_orchestrator, "load_candidate_plan", lambda *_: (context, candidate, plan))
    response = client.post(BASE + "/prepare", json=body)
    assert response.status_code == 403 and response.json()["error_code"] == "ACTIVE_INTENT_BLOCKED"
    assert not sent and not service.active_validation.store._records and len(service.tasks._results) == 3


def test_artifact_replacement_before_approval(client, fixture_case, runtime):
    body, sent, _, _ = fixture_case
    validation = prepare(client, body, authorized=False)
    store = runtime[0].active_validation.store
    record = store.get(validation)
    replacement = "send({});"
    record.script_artifact = record.script_artifact.model_copy(update={
        "source": replacement, "script_hash": compute_script_hash(replacement)})
    store.save(record)
    response, token = issue_operator_token(client, validation, utc_now() + timedelta(seconds=45))
    assert not token and response.json()["error_code"] == "ACTIVE_SCRIPT_BINDING_MISMATCH"
    assert_no_delivery(client, validation, sent, "PREPARED")


def test_detached_at_prepare(client, fixture_case, runtime):
    body, sent, _, session = fixture_case
    runtime[0].sessions.detach_session(session["session_id"])
    response = client.post(BASE + "/prepare", json=body)
    assert response.status_code == 409 and response.json()["error_code"] == "SESSION_NOT_ATTACHED"
    assert not sent and not runtime[0].active_validation.store._records and len(runtime[0].tasks._results) == 3

"""In-process QA for two private fixture activities. No caller-defined Intent data."""

import hashlib
import re

from ..errors import RuntimeEngineError
from ..intents.candidate_models import IntentSecurityCandidate, IntentValidationPlan
from ..intents.fixture import PACKAGE, SCOPE, URI, build_metadata, fixture_kind
from ..intents.models import IntentObservationPayload
from ..scripts.models import ScriptCapability, ScriptEvidence
from ..tasks.models import TaskResult, TaskTarget
from .approval import canonical_json
from .models import ActiveValidation, IntentBinding, IntentDispatchObservation


def _target_id(target: TaskTarget) -> str:
    return hashlib.sha256(canonical_json(target.model_dump(mode="json")).encode()).hexdigest()


def binding(target: TaskTarget, candidate: IntentSecurityCandidate, plan: IntentValidationPlan,
            dispatch_id: str, installed_hash: str) -> IntentBinding:
    kind = fixture_kind(candidate, plan.test_inputs)
    if (not kind or SCOPE not in plan.safety_constraints or plan.candidate_id != candidate.candidate_id
            or {"NO_ACTIVE_INTENT_DISPATCH", "NO_COMPONENT_START"}.intersection(plan.safety_constraints)
            or target.package_name != PACKAGE or target.process_name != PACKAGE):
        raise RuntimeEngineError("ACTIVE_INTENT_BLOCKED", "Only matched private fixture routes are supported", http_status=403)
    if build_metadata()["sha256"] != installed_hash:
        raise RuntimeEngineError("ACTIVE_FIXTURE_APK_MISMATCH", "Installed APK differs from the local build", http_status=403)
    inputs = [candidate.model_dump(mode="json"), plan.model_dump(mode="json")]
    return IntentBinding(
        candidate_id=candidate.candidate_id, plan_id=plan.plan_id, device_id=target.device_serial, process_id=target.pid,
        dispatch_id=dispatch_id,
        target_id=_target_id(target),
        input_hash=hashlib.sha256(canonical_json(inputs).encode()).hexdigest(),
        component=candidate.component_name, data_uri=URI if kind == "DEEP_LINK" else None, intent_type=kind,
        resolver_required=kind == "DEEP_LINK",
        apk_sha256=installed_hash,
    )


def envelope(intent: IntentBinding, validation_id: str, task_id: str, session_id: str) -> dict:
    return {"validation_id": validation_id, "task_id": task_id, "session_id": session_id,
            **intent.model_dump(mode="json")}


def source(intent: IntentBinding, validation_id: str, task_id: str, session_id: str) -> str:
    document = canonical_json(envelope(intent, validation_id, task_id, session_id))
    return "'use strict';\nconst binding = " + document + ";\n" + r"""Java.performNow(function () {
  const app = Java.use('android.app.ActivityThread').currentApplication();
  if (!app || String(app.getPackageName()) !== 'org.example.runtimefixture' || Process.id !== binding.process_id) throw Error('Wrong fixture');
  const fixture = Java.ClassFactory.get(app.getClassLoader()).use('org.example.runtimefixture.SelfTest');
  const id = binding.dispatch_id;
  fixture.runOnceV3(id, binding.resolver_required);
  send({type:'fixture_sent', binding:binding});
  let count = 0;
  const timer = setInterval(function () {
    Java.performNow(function () {
      const events = JSON.parse(String(fixture.drain(id)));
      for (const event of events) send({type:'fixture_callback', binding:binding, event:event});
      if (++count >= 20 || events.some(event => event.stage === 'HANDLED')) {
        clearInterval(timer);
        send({type:'runtime_task_complete', binding:binding});
      }
    });
  }, 50);
});"""


def summary(record: ActiveValidation) -> IntentDispatchObservation:
    states = {"PENDING_AUTHORIZATION": "PREPARED", "AUTHORIZED": "AUTHORIZED", "READY": "SUBMITTED",
              "RUNNING": "SUBMITTED", "CANCELLED": "CANCELLED", "FAILED": "FAILED"}
    return IntentDispatchObservation(
        **record.intent.model_dump(), dispatch_status=states.get(record.status.value, "BLOCKED"),
    )


def _accept_callback(report: IntentDispatchObservation, event: dict, stage: str) -> bool:
    if not isinstance(event, dict) or report.resolver_required != (report.intent_type == "DEEP_LINK"):
        return False
    event_id = event.get("fixture_event_id")
    if not isinstance(event_id, str) or not re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}", event_id):
        return False
    sent, started, current = (event.get(key) for key in ("dispatch_time_ms", "activity_started_at", "event_time_ms"))
    if not all(type(value) is int for value in (sent, started, current)) or not 0 < sent <= started <= current <= sent + 5000:
        return False
    if report.fixture_event_id and (
        (event_id, sent, started) != (report.fixture_event_id, report.device_dispatch_ms, report.activity_started_ms)
        or current < (report.processing_ms or report.received_ms)
    ):
        return False
    resolved = report.component if report.resolver_required else None
    expected = {"stage": stage, "dispatch_id": report.dispatch_id, "component": report.component,
                "action": report.action, "data_uri": report.data_uri, "package_name": PACKAGE,
                "category": report.categories[0], "pid": report.process_id, "process_name": PACKAGE,
                "fixture_event_id": event_id, "activity_started_at": started, "dispatch_time_ms": sent,
                "event_time_ms": current, "resolved_component": resolved, "component_specified": not report.resolver_required,
                "mime_type": None, "extras_summary": "dispatch_id:String"}
    if stage == "HANDLED":
        digest = event.get("receipt_hash")
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            return False
        expected["receipt_hash"] = digest
    if event != expected or type(event["component_specified"]) is not bool or type(event["pid"]) is not int:
        return False
    report.fixture_event_id = event_id
    report.resolved_component = resolved
    report.device_dispatch_ms = sent
    report.activity_started_ms = started
    if stage == "RECEIVED":
        report.received_ms = current
    elif stage == "PROCESSING":
        report.processing_ms = current
    else:
        report.handled_ms = current
        report.receipt_hash = digest
    return True


def read_events(record: ActiveValidation, result: TaskResult, evidence: ScriptEvidence,
                report: IntentDispatchObservation, refs: list[str]) -> bool:
    expected = envelope(record.intent, record.validation_id, record.runtime_task_id, record.session_id)
    if (report.candidate_id != record.candidate_id or report.plan_id != record.validation_plan_id
            or report.device_id != record.device_id or report.process_id != record.target.pid
            or report.package_name != record.target_package or not record.authorization
            or record.authorization.intent != record.intent
            or report.target_id != _target_id(record.target)
            or evidence.script_id != record.script_artifact.script_id or evidence.script_version != 1
            or result.result.get("script_hash") != evidence.script_hash
            or result.result.get("script_id") != evidence.script_id
            or evidence.capabilities != [ScriptCapability.JAVA_HOOK]
            or not evidence.execution_source_hash or evidence.execution_source_hash != result.result.get("execution_source_hash")
            or evidence.message_count != len(evidence.frida_messages) or evidence.dropped_message_count
            or len(evidence.frida_messages) != len(result.observations)):
        return False
    stages = ("RECEIVED", "PROCESSING", "HANDLED")
    complete = False
    for index, (message, observation) in enumerate(zip(evidence.frida_messages, result.observations), 1):
        ref = f"script://{evidence.execution_id}/message/{index}"
        payload = message.payload
        if (complete or message.sequence != index or message.evidence_ref != ref or message.message_type != "send"
                or not message.timestamp.tzinfo or not result.started_at or not result.started_at.tzinfo
                or message.timestamp < result.started_at or (report.observed_at and message.timestamp < report.observed_at)
                or (report.dispatched_at and message.timestamp < report.dispatched_at)
                or (result.completed_at and (not result.completed_at.tzinfo or message.timestamp > result.completed_at))
                or ref not in evidence.observation_refs or ref not in result.evidence_refs
                or observation.evidence_ref != ref or observation.source != f"frida://{evidence.execution_id}"
                or observation.target != record.target or observation.observation_type != "FRIDA_MESSAGE"
                or observation.data != {"message_type": "send", "payload": payload}
                or not isinstance(payload, dict) or payload.get("binding") != expected):
            return False
        if index == 1 and payload == {"type": "fixture_sent", "binding": expected}:
            report.dispatch_status = "SENT"
            report.dispatched_at = message.timestamp
        elif index > 1 and payload == {"type": "runtime_task_complete", "binding": expected}:
            complete = True
        elif 2 <= index <= 4 and payload.get("type") == "fixture_callback" and set(payload) == {"type", "binding", "event"}:
            stage = stages[index - 2]
            event = payload.get("event")
            if not _accept_callback(report, event, stage):
                return False
            normalized = IntentObservationPayload(
                task_id=record.runtime_task_id, session_id=record.session_id, package_name=PACKAGE,
                event_type="ACTIVITY_INTENT_RECEIVED", delivery_stage="RECEIVED" if index == 2 else "PROCESSING",
                target_component=event["component"], intent_target_package=event["package_name"],
                action=event["action"], categories=[event["category"]], timestamp=message.timestamp,
                data_uri={"uri": report.data_uri, "scheme": "fixture", "host": "local.invalid", "path": "/echo"}
                if report.data_uri else None, extras={"status": "COMPLETE", "total_count": 1,
                    "items": [{"name": "dispatch_id", "value_type": "String", "value_available": True,
                               "value": report.dispatch_id}]}, observation_source="fixture_activity",
                hook_name="onCreate", runtime_behavior=stage, callback_completed=stage == "HANDLED",
                evidence_refs=[ref], confidence="MEDIUM",
            )
            report.events.append(normalized)
            report.observed_at = message.timestamp
            report.observation_source = normalized.observation_source
            report.observation_status = stage
        else:
            return False
        refs.append(ref)
    return complete and report.dispatched_at is not None

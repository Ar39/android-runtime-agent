"""Authorization, execution governance, and Evidence binding for Active Validation."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
import hashlib
import json
import re
import threading
import uuid
from typing import Any

from pydantic import SecretStr

from ..errors import RuntimeEngineError
from ..intents.candidate_models import IntentValidationPlanStatus
from ..installed_apps import DEFAULT_INSECURESHOP_PACKAGE
from ..intents.orchestration import IntentTaskOrchestrator
from ..intents.discovery import parse_package_dump
from ..models import RuntimeSession, utc_now
from ..scripts.models import (
    FridaScriptInput,
    ScriptCapability,
    ScriptExecutionStatus,
    compute_script_hash,
)
from ..tasks.manager import TaskManager
from ..webview.models import WebViewTestInput
from ..webview.planner import PlannedNavigationTest, WebViewNavigationPlanner
from ..tasks.models import RuntimeTask, TaskResult, TaskStatus, TaskType
from . import delivery
from .approval import approval_token_digest
from .models import (
    MAX_ACTIVE_VALIDATION_TTL_SECONDS,
    ActiveApprovalRequest,
    ActiveApprovalRequestView,
    ActiveAuthorization,
    ActiveAuthorizationRequest,
    ActiveCapability,
    ActiveExecutionPolicy,
    ActiveExecutionPolicy,
    ActiveExecutionResult,
    ActiveScriptArtifact,
    ActiveValidation,
    ActiveValidationAction,
    ActiveValidationPrepareRequest,
    ActiveValidationResponse,
    ActiveValidationStatus,
    ActiveValidationProbeObservation,
    ActiveValidationType,
    AuthorizationLevel,
    EvidenceChainStatus,
    ScriptArtifactStatus,
)
from .store import ActiveValidationStore

_MESSAGE_RE = re.compile(r"^script://(EXE_[a-f0-9]{32})/message/(\d+)$")
_APPROVAL_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_TERMINAL_TASKS = {
    TaskStatus.SUCCEEDED,
    TaskStatus.FAILED,
    TaskStatus.TIMED_OUT,
    TaskStatus.CANCELLED,
    TaskStatus.STOP_UNCONFIRMED,
}


def _error(
    code: str,
    message: str,
    *,
    status: int = 409,
    context: dict[str, Any] | None = None,
) -> RuntimeEngineError:
    return RuntimeEngineError(code, message, context=context, http_status=status)


def _semantic_task(task: RuntimeTask) -> dict[str, Any]:
    value = task.model_dump(mode="json")
    value.pop("created_at", None)
    return value


def _runtime_task_id(validation_id: str) -> str:
    digest = hashlib.sha256(f"active-validation:{validation_id}".encode("utf-8")).hexdigest()
    return f"TASK_{digest[:32]}"


def _artifact_ids(validation_id: str, script_hash: str) -> tuple[str, str]:
    digest = hashlib.sha256(f"{validation_id}:{script_hash}".encode("utf-8")).hexdigest()
    return f"ASA_{digest[:32]}", f"SCR_{digest[32:64]}"


def _message_execution(ref: str | None) -> str | None:
    if not ref:
        return None
    match = _MESSAGE_RE.fullmatch(ref)
    return match.group(1) if match else None


class ActiveValidationEngine:
    """Python-owned authorization and execution control over the existing TaskManager."""

    def __init__(
        self,
        tasks: TaskManager,
        intents: IntentTaskOrchestrator,
        state_dir: str,
        *,
        store: ActiveValidationStore | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.tasks = tasks
        self.intents = intents
        self.store = store or ActiveValidationStore(state_dir)
        self._clock = clock
        self._lifecycle = threading.RLock()
        self.store.set_approval_context_guard(self._validate_approval_context)

    def _now(self) -> datetime:
        return self._clock() if self._clock is not None else utc_now()

    @staticmethod
    def _validate_policy_values(
        policy: ActiveExecutionPolicy,
        actions: list[ActiveValidationAction],
        validation_type: ActiveValidationType,
        allowed_capabilities: list[ActiveCapability],
    ) -> None:
        registered = ActiveCapability(validation_type.value)
        if policy.allowed_capabilities != [registered]:
            raise _error(
                "ACTIVE_CAPABILITY_UNSUPPORTED",
                "Execution policy must select exactly the registered probe",
                status=422,
            )
        if allowed_capabilities != [registered]:
            raise _error(
                "ACTIVE_CAPABILITY_UNSUPPORTED",
                "Validation allowed_capabilities exceed the registered executor Capability",
                status=422,
            )
        if len(actions) != 1 or actions[0].action.value != validation_type.value:
            raise _error(
                "ACTIVE_ACTION_UNSUPPORTED",
                "Exactly one matching action is required",
                status=422,
            )
        if registered in {ActiveCapability.INTENT_DELIVERY_PROBE, ActiveCapability.WEBVIEW_FILE_ACCESS_VALIDATION} and (
            policy.max_actions != 1 or policy.max_execution_time > 5 or actions[0].payload
        ):
            raise _error("ACTIVE_INTENT_POLICY_BLOCKED", "One discovered installed-app action, no caller input, maximum five seconds", status=403)
        if registered == ActiveCapability.WEBVIEW_NAVIGATION_VALIDATION and (
            policy.max_actions != 1 or policy.max_execution_time > 12 or actions[0].payload
        ):
            raise _error("ACTIVE_NAVIGATION_POLICY_BLOCKED", "One navigation action, no caller action payload, maximum twelve seconds", status=403)
        if len(actions) > policy.max_actions:
            raise _error(
                "ACTIVE_ACTION_LIMIT_EXCEEDED",
                "requested_actions exceed execution_policy.max_actions",
                status=422,
                context={"max_actions": policy.max_actions, "requested_actions": len(actions)},
            )
        if policy.max_retries != 0:
            raise _error(
                "ACTIVE_RETRIES_UNSUPPORTED",
                "Automatic retries are disabled in Phase 3D-1",
                status=422,
            )
        if policy.network_access or policy.file_access:
            raise _error(
                "ACTIVE_POLICY_REJECTED",
                "Network and file access are not available to the Phase 3D-1 probe",
                status=422,
            )
        if not policy.process_access or not policy.requires_user_approval:
            raise _error(
                "ACTIVE_POLICY_REJECTED",
                "A bound process and explicit user approval are required",
                status=422,
            )
        for action in actions:
            try:
                size = len(json.dumps(action.payload, separators=(",", ":")).encode("utf-8"))
            except (TypeError, ValueError) as exc:
                raise _error(
                    "ACTIVE_PAYLOAD_INVALID",
                    "Action payload is not bounded JSON data",
                    status=422,
                ) from exc
            if size > policy.max_payload_size:
                raise _error(
                    "ACTIVE_PAYLOAD_LIMIT_EXCEEDED",
                    "Action payload exceeds execution_policy.max_payload_size",
                    status=422,
                    context={"payload_bytes": size, "max_payload_size": policy.max_payload_size},
                )

    @staticmethod
    def _validate_script_size(record: ActiveValidation) -> None:
        size = len(record.script_artifact.source.encode("utf-8"))
        if size > record.execution_policy.max_script_size:
            raise _error(
                "ACTIVE_SCRIPT_SIZE_EXCEEDED",
                "Registered Script exceeds execution_policy.max_script_size",
                status=422,
                context={"script_bytes": size, "max_script_size": record.execution_policy.max_script_size},
            )

    def _intent_binding(self, target, candidate, plan, dispatch_id):
        if (target.package_name != DEFAULT_INSECURESHOP_PACKAGE
                or target.process_name != target.package_name):
            raise _error(
                "ACTIVE_INTENT_BLOCKED",
                "Phase 3D-3 supports only the discovered InsecureShop main process",
                status=403,
            )
        installed = self.tasks.devices.adb.installed_apk_hash(target.device_serial, target.package_name)
        result = delivery.binding(target, candidate, plan, dispatch_id, installed)
        dump = self.tasks.devices.adb.dump_package(target.device_serial, target.package_name)
        fresh = parse_package_dump(target.package_name, dump)
        component = next((item for item in fresh.components if item.component_id == candidate.component_id), None)
        fresh_routes = {item.route_id for item in fresh.deep_links if item.component_id == candidate.component_id}
        if component is None or any(route_id not in fresh_routes for route_id in candidate.route_ids):
            raise _error(
                "ACTIVE_INTENT_BINDING_MISMATCH",
                "The Activity or Deep Link is absent from fresh Package Manager discovery",
                status=403,
            )
        return result

    def _webview_navigation_binding(self, record: ActiveValidation) -> None:
        definition = self._definition_or_none(record.analysis_task_id)
        result = self.tasks.get_task(record.analysis_task_id)
        if definition is None or definition.task_type != TaskType.FRIDA_SCRIPT_EXECUTE:
            raise _error("ACTIVE_NAVIGATION_ANALYSIS_INVALID", "WebView Navigation requires a Frida WebView Discovery Runtime Task", status=403)
        if definition.session_id != record.session_id or definition.target != record.target:
            raise _error("ACTIVE_NAVIGATION_TARGET_MISMATCH", "WebView Discovery Task is not bound to the Active Validation Target", status=403)
        if result.status != TaskStatus.SUCCEEDED:
            raise _error("ACTIVE_NAVIGATION_ANALYSIS_INCOMPLETE", "WebView Discovery Task did not complete successfully", status=403)
        instances = [item for item in result.observations if item.data.get("payload", item.data).get("type") == "webview_instance"]
        if not instances:
            raise _error("ACTIVE_NAVIGATION_WEBVIEW_NOT_OBSERVED", "The bound WebView Discovery Task contains no WebView instance Observation", status=403)
        selected = record.script_artifact.metadata.get("webview_instance_id")
        if selected is not None and not any(
            str(item.data.get("payload", item.data).get(
                "webview_instance_id", item.data.get("payload", item.data).get("instance_id")
            )) == str(selected)
            for item in instances
        ):
            raise _error("ACTIVE_NAVIGATION_INSTANCE_MISMATCH", "The selected WebView instance is absent from the bound Discovery Task", status=403)

    def _candidate_binding(self, record: ActiveValidation) -> None:
        if record.validation_type == ActiveValidationType.WEBVIEW_NAVIGATION_VALIDATION:
            self._webview_navigation_binding(record)
            if record.intent:
                raise _error("ACTIVE_INTENT_BINDING_MISMATCH", "WebView Navigation Validation cannot carry an Intent binding", status=403)
            return
        context, candidate, plan = self.intents.load_candidate_plan(
            record.analysis_task_id,
            record.candidate_id,
            record.validation_plan_id,
        )
        if (
            plan is None
            or plan.status != IntentValidationPlanStatus.READY
            or candidate.package_name != record.target_package
            or context.definition.session_id != record.session_id
            or context.definition.target != record.target
            or context.analysis.target != record.target
            or context.analysis.session_id != record.session_id
        ):
            raise _error(
                "ACTIVE_PLAN_BINDING_MISMATCH",
                "Candidate or Validation Plan is not READY and bound to the Active Validation Target",
            )
        if record.validation_type in {ActiveValidationType.INTENT_DELIVERY_PROBE,
                                      ActiveValidationType.WEBVIEW_FILE_ACCESS_VALIDATION}:
            if not record.intent or self._intent_binding(record.target, candidate, plan, record.intent.dispatch_id) != record.intent:
                raise _error("ACTIVE_INTENT_BINDING_MISMATCH", "The discovered Candidate, Plan, route, or installed APK changed", status=403)
            if (record.target_process != record.target.process_name or record.device_id != record.target.device_serial
                    or record.runtime_task_id != _runtime_task_id(record.validation_id)):
                raise _error("ACTIVE_TARGET_MISMATCH", "The registered installed-app Target changed", status=403)
            if ((record.validation_type == ActiveValidationType.WEBVIEW_FILE_ACCESS_VALIDATION)
                    != (record.file_access_fixture is not None)):
                raise _error("ACTIVE_INTENT_BINDING_MISMATCH", "The fixed File Access Fixture Binding is missing or unexpected", status=403)
        elif record.intent:
            raise _error("ACTIVE_INTENT_BINDING_MISMATCH", "Runtime probes cannot carry Intent bindings", status=403)

    def _require_authorization(self, record: ActiveValidation) -> ActiveAuthorization:
        authorization = record.authorization
        if authorization is None:
            raise _error(
                "ACTIVE_AUTHORIZATION_REQUIRED",
                "Active Validation cannot execute without an explicit authorization record",
                status=403,
            )
        if authorization.level == AuthorizationLevel.DESTRUCTIVE_ACTION:
            raise _error(
                "ACTIVE_DESTRUCTIVE_FORBIDDEN",
                "Destructive actions are permanently outside the Phase 3D-1 executor",
                status=403,
            )
        if authorization.level != AuthorizationLevel.ACTIVE_VALIDATION:
            raise _error(
                "ACTIVE_AUTHORIZATION_LEVEL_INSUFFICIENT",
                "RUNTIME_PROBE requires ACTIVE_VALIDATION authorization",
                status=403,
            )
        if authorization.confirmation != "EXPLICIT_HUMAN_APPROVAL" or not authorization.approval_reference.strip():
            raise _error(
                "ACTIVE_AUTHORIZATION_CONFIRMATION_INVALID",
                "Authorization does not contain an explicit, bounded human approval record",
                status=403,
            )
        expected = (
            authorization.validation_id == record.validation_id,
            authorization.target_package == record.target_package,
            authorization.target_process == record.target_process,
            authorization.device_id == record.device_id,
            authorization.session_id == record.session_id,
            authorization.process_identity == record.target.process_identity,
            authorization.candidate_id == record.candidate_id,
            authorization.validation_plan_id == record.validation_plan_id,
            authorization.intent == record.intent,
        )
        if not all(expected):
            raise _error(
                "ACTIVE_AUTHORIZATION_BINDING_MISMATCH",
                "Authorization is bound to a different Target, Session, Candidate, or Validation Plan",
                status=403,
            )
        if set(authorization.allowed_capabilities) != set(record.allowed_capabilities):
            raise _error(
                "ACTIVE_CAPABILITY_NOT_AUTHORIZED",
                "Authorization Capabilities differ from the Validation execution policy",
                status=403,
            )
        if authorization.expires_at.tzinfo is None or authorization.expires_at.utcoffset() is None:
            raise _error(
                "ACTIVE_AUTHORIZATION_EXPIRY_INVALID",
                "Authorization expiry must include an explicit timezone",
                status=422,
            )
        if authorization.created_at.tzinfo is None or authorization.created_at.utcoffset() is None:
            raise _error(
                "ACTIVE_AUTHORIZATION_ISSUED_AT_INVALID",
                "Authorization issuance time must include an explicit timezone",
                status=422,
            )
        now = self._now()
        if authorization.created_at > now:
            raise _error(
                "ACTIVE_AUTHORIZATION_ISSUED_AT_INVALID",
                "Authorization issuance time cannot be in the future",
                status=403,
            )
        remaining = (authorization.expires_at - now).total_seconds()
        if record.status == ActiveValidationStatus.EXPIRED or remaining <= 0:
            record.status = ActiveValidationStatus.EXPIRED
            record.failure_reason = "Active Validation authorization expired"
            record.finished_at = record.finished_at or now
            record.updated_at = now
            self.store.save(record)
            raise _error(
                "ACTIVE_AUTHORIZATION_EXPIRED",
                "Active Validation authorization has expired",
                status=403,
                context={"validation_id": record.validation_id},
            )
        original_ttl = (authorization.expires_at - authorization.created_at).total_seconds()
        if original_ttl <= 0:
            raise _error(
                "ACTIVE_AUTHORIZATION_WINDOW_INVALID",
                "Authorization expiry must follow its issuance time",
                status=403,
            )
        if original_ttl > MAX_ACTIVE_VALIDATION_TTL_SECONDS:
            raise _error(
                "ACTIVE_AUTHORIZATION_TTL_EXCEEDED",
                f"Authorization TTL cannot exceed {MAX_ACTIVE_VALIDATION_TTL_SECONDS} seconds",
                status=403,
            )
        if remaining <= 0.1:
            raise _error(
                "ACTIVE_AUTHORIZATION_WINDOW_TOO_SHORT",
                "The remaining authorization window is too short for a governed Runtime Task",
                status=403,
            )
        self.store.verify_consumed_grant(record, now)
        return authorization

    @staticmethod
    def _probe_source(record_id: str, task_id: str, session_id: str, action: ActiveValidationAction) -> str:
        probe = {
            "type": "active_validation_probe",
            "validation_id": record_id,
            "task_id": task_id,
            "session_id": session_id,
            "action": action.action.value,
            "parameters": action.payload,
            "active_dispatch": False,
            "app_state_mutation": False,
        }
        complete = {"type": "runtime_task_complete", "validation_id": record_id}
        return (
            "'use strict';\n"
            f"send({json.dumps(probe, separators=(',', ':'))});\n"
            f"send({json.dumps(complete, separators=(',', ':'))});"
        )

    def navigation_observations(self, validation_id: str | ActiveValidation) -> list:
        record = validation_id if isinstance(validation_id, ActiveValidation) else self.store.get(validation_id)
        result = self.tasks.get_task(record.analysis_task_id)
        return list(result.observations)

    def _navigation_validation_plan_for_task(self, analysis_task_id: str, test_input: WebViewTestInput) -> PlannedNavigationTest:
        result = self.tasks.get_task(analysis_task_id)
        plan = WebViewNavigationPlanner().plan(list(result.observations), test_input)
        if plan.planned is None:
            raise _error(
                "ACTIVE_NAVIGATION_PLAN_UNAVAILABLE",
                plan.reason,
                status=409,
                context={"analysis_task_id": analysis_task_id},
            )
        return plan.planned

    def _navigation_validation_source(
        self,
        record: ActiveValidation,
        test_input: WebViewTestInput,
    ) -> str:
        instances = self.navigation_observations(record)
        plan = WebViewNavigationPlanner().plan(instances, test_input)
        if plan.planned is None:
            raise _error(
                "ACTIVE_NAVIGATION_PLAN_UNAVAILABLE",
                plan.reason,
                status=409,
                context={"validation_id": record.validation_id},
            )
        return plan.planned.script.source

    def prepare_navigation_validation(self, test_input: WebViewTestInput) -> ActiveValidationResponse:
        analysis_task_id = test_input.metadata.get("navigation_analysis_task_id")
        if not isinstance(analysis_task_id, str):
            raise _error(
                "ACTIVE_NAVIGATION_ANALYSIS_TASK_REQUIRED",
                "Active Navigation Validation requires the preceding WebView discovery Task ID",
                status=422,
            )
        validation_id = f"VAL_{uuid.uuid4().hex}"
        task_id = _runtime_task_id(validation_id)
        context_task = self._definition_or_none(analysis_task_id)
        if context_task is None:
            raise _error("ACTIVE_NAVIGATION_ANALYSIS_TASK_NOT_FOUND", "The preceding WebView discovery Task does not exist", status=404)
        if context_task.session_id != test_input.session_id:
            raise _error(
                "ACTIVE_NAVIGATION_ANALYSIS_SESSION_MISMATCH",
                "WebView Discovery Task Session does not match the WebViewTestInput Session; "
                "Navigation Validation Preparation was rejected",
                context={
                    "analysis_task_id": analysis_task_id,
                    "discovery_session_id": context_task.session_id,
                    "input_session_id": test_input.session_id,
                },
            )
        if context_task.target != test_input.task_target():
            raise _error(
                "ACTIVE_NAVIGATION_ANALYSIS_TARGET_MISMATCH",
                "WebView Discovery Task Target does not match the WebViewTestInput TaskTarget; "
                "Navigation Validation Preparation was rejected",
                context={
                    "analysis_task_id": analysis_task_id,
                    "discovery_target": context_task.target.model_dump(mode="json"),
                    "input_target": test_input.task_target().model_dump(mode="json"),
                },
            )
        session = self.tasks.sessions.get_session(context_task.session_id, refresh=False)
        target = context_task.target
        navigation_plan = self._navigation_validation_plan_for_task(analysis_task_id, test_input)
        source = navigation_plan.script.source.strip()
        policy = ActiveExecutionPolicy(
            allowed_capabilities=[ActiveCapability.WEBVIEW_NAVIGATION_VALIDATION],
            max_execution_time=12.0,
            max_script_size=131072,
        )
        script_hash = compute_script_hash(source)
        artifact_id, script_id = _artifact_ids(validation_id, script_hash)
        artifact = ActiveScriptArtifact(
            artifact_id=artifact_id,
            script_id=script_id,
            validation_id=validation_id,
            candidate_id=None,
            validation_plan_id=None,
            session_id=session.session_id,
            target=target,
            capabilities=[ActiveCapability.WEBVIEW_NAVIGATION_VALIDATION],
            source=source,
            script_hash=script_hash,
            purpose="Exercise observed WebView navigation entry points with explicitly authorized harness input",
            expected_observations=[
                "webview_navigation_test_started", "webview_url_load",
                "webview_navigation_callback", "webview_external_navigation",
                "webview_navigation_hook_installation",
            ],
            metadata={
                "active_validation_id": validation_id,
                "analysis_task_id": analysis_task_id,
                "candidate_id": None,
                "validation_plan_id": None,
                "active_dispatch": False,
                "active_navigation": True,
                "navigation_test_url": test_input.metadata.get("navigation_test_url"),
                "webview_instance_id": navigation_plan.webview_instance_id,
            },
        )
        record = ActiveValidation(
            validation_id=validation_id,
            analysis_task_id=analysis_task_id,
            candidate_id=None,
            validation_plan_id=None,
            target_package=target.package_name,
            target_process=target.process_name,
            device_id=target.device_serial,
            session_id=session.session_id,
            target=target,
            validation_type=ActiveValidationType.WEBVIEW_NAVIGATION_VALIDATION,
            execution_policy=policy,
            requested_actions=[ActiveValidationAction(action=ActiveCapability.WEBVIEW_NAVIGATION_VALIDATION)],
            allowed_capabilities=[ActiveCapability.WEBVIEW_NAVIGATION_VALIDATION],
            script_artifact=artifact,
            runtime_task_id=task_id,
        )
        self._validate_script_size(record)
        self._validate_approval_context(record)
        self.store.add(record)
        return self._response(record, None)

    def prepare(self, request: ActiveValidationPrepareRequest) -> ActiveValidationResponse:
        context, candidate, plan = self.intents.load_candidate_plan(
            request.analysis_task_id,
            request.candidate_id,
            request.validation_plan_id,
        )
        target = context.definition.target
        if (
            plan is None
            or plan.status != IntentValidationPlanStatus.READY
            or candidate.package_name != target.package_name
        ):
            raise _error(
                "ACTIVE_PLAN_BINDING_MISMATCH",
                "Active Validation requires a READY Plan and Candidate bound to the persisted analysis Target",
            )
        if not target.process_identity:
            raise _error(
                "ACTIVE_TARGET_IDENTITY_UNAVAILABLE",
                "Active Validation requires a persisted start-time process identity",
            )
        self._validate_policy_values(
            request.execution_policy,
            request.requested_actions,
            request.validation_type,
            list(request.execution_policy.allowed_capabilities),
        )
        validation_id = f"VAL_{uuid.uuid4().hex}"
        task_id = _runtime_task_id(validation_id)
        intent = None
        if request.validation_type in {ActiveValidationType.INTENT_DELIVERY_PROBE,
                                       ActiveValidationType.WEBVIEW_FILE_ACCESS_VALIDATION}:
            intent = self._intent_binding(target, candidate, plan, f"DSP_{uuid.uuid4().hex}")
        if intent:
            source = delivery.source(intent, validation_id, task_id, context.definition.session_id,
                                     file_access_fixture=request.file_access_fixture)
        else:
            source = self._probe_source(validation_id, task_id, context.definition.session_id, request.requested_actions[0]).strip()
        script_hash = compute_script_hash(source)
        artifact_id, script_id = _artifact_ids(validation_id, script_hash)
        artifact = ActiveScriptArtifact(
            artifact_id=artifact_id,
            script_id=script_id,
            validation_id=validation_id,
            candidate_id=request.candidate_id,
            validation_plan_id=request.validation_plan_id,
            session_id=context.definition.session_id,
            target=target,
            capabilities=list(request.execution_policy.allowed_capabilities),
            source=source,
            script_hash=script_hash,
            purpose=("One governed WebView Canary File Access Boundary validation"
                     if request.file_access_fixture is not None else
                     "One governed installed-app Intent delivery with Activity/WebView observation" if intent else
                     "Emit one governed runtime probe without Intent dispatch or app state mutation"),
            expected_observations=["hooks_installed", "resolver_result", "intent_sent", "activity_received", "webview_invocation"] if intent else ["active_validation_probe"],
            metadata={
                "active_validation_id": validation_id,
                "analysis_task_id": request.analysis_task_id,
                "candidate_id": request.candidate_id,
                "validation_plan_id": request.validation_plan_id,
                "active_dispatch": intent is not None,
            },
        )
        record = ActiveValidation(
            intent=intent,
            file_access_fixture=request.file_access_fixture,
            validation_id=validation_id,
            analysis_task_id=request.analysis_task_id,
            candidate_id=request.candidate_id,
            validation_plan_id=request.validation_plan_id,
            target_package=target.package_name,
            target_process=target.process_name,
            device_id=target.device_serial,
            session_id=context.definition.session_id,
            target=target,
            validation_type=request.validation_type,
            execution_policy=request.execution_policy,
            requested_actions=request.requested_actions,
            allowed_capabilities=list(request.execution_policy.allowed_capabilities),
            script_artifact=artifact,
            runtime_task_id=task_id,
        )
        self._validate_script_size(record)
        if intent:
            self._validate_approval_context(record)
        self.store.add(record)
        return self._response(record, None)

    def _validate_approval_context(self, record: ActiveValidation) -> None:
        self._candidate_binding(record)
        self._require_registered_artifact(record)
        if record.intent:
            self.tasks.validator.validate_attached_target(record.session_id, record.target)

    def request_approval(
        self,
        validation_id: str,
        request: ActiveApprovalRequest,
    ) -> ActiveApprovalRequestView:
        record = self.store.get(validation_id)
        self._validate_approval_context(record)
        return self.store.create_approval_request(validation_id, request.expires_at, self._now())

    def authorize(
        self,
        validation_id: str,
        request: ActiveAuthorizationRequest,
    ) -> ActiveValidationResponse:
        record = self.store.get(validation_id)
        if record.status != ActiveValidationStatus.PENDING_AUTHORIZATION:
            raise _error(
                "ACTIVE_AUTHORIZATION_STATE_INVALID",
                "Only a PENDING_AUTHORIZATION Validation can accept its single authorization record",
            )
        if request.level == AuthorizationLevel.DESTRUCTIVE_ACTION:
            raise _error(
                "ACTIVE_DESTRUCTIVE_FORBIDDEN",
                "Destructive actions are permanently outside Phase 3D-1",
                status=403,
            )
        if request.level != AuthorizationLevel.ACTIVE_VALIDATION:
            raise _error(
                "ACTIVE_AUTHORIZATION_LEVEL_INSUFFICIENT",
                "READ_ONLY or PASSIVE_OBSERVATION cannot authorize RUNTIME_PROBE",
                status=403,
            )
        if set(request.allowed_capabilities) != set(record.allowed_capabilities):
            raise _error(
                "ACTIVE_CAPABILITY_NOT_AUTHORIZED",
                "Authorization must exactly match the Validation Capability set",
                status=403,
            )
        if record.intent and (request.approval_reference is not None or request.confirmation is not None):
            raise _error("ACTIVE_APPROVAL_ASSERTION_FORBIDDEN", "Only the trusted console token is accepted", status=403)
        secret = getattr(request, "approval_token", None)
        if not isinstance(secret, SecretStr):
            raise _error(
                "ACTIVE_APPROVAL_TOKEN_INVALID",
                "A trusted Operator Approval Token is required",
                status=403,
            )
        raw_token = secret.get_secret_value()
        if not _APPROVAL_TOKEN_RE.fullmatch(raw_token):
            raise _error("ACTIVE_APPROVAL_TOKEN_INVALID", "Operator Approval Token has an invalid format", status=422)
        record = self.store.consume_approval_and_authorize(
            validation_id,
            approval_token_digest(raw_token),
            level=request.level,
            allowed_capabilities=request.allowed_capabilities,
            expires_at=request.expires_at,
            now=self._now(),
        )
        return self._response(record, None)

    def _require_registered_artifact(self, record: ActiveValidation) -> None:
        artifact = record.script_artifact
        if artifact.status != ScriptArtifactStatus.REGISTERED:
            raise _error("ACTIVE_SCRIPT_NOT_REGISTERED", "The Active Validation Script Artifact is not registered")
        if compute_script_hash(artifact.source) != artifact.script_hash:
            raise _error("ACTIVE_SCRIPT_HASH_MISMATCH", "Registered Script source does not match its Script Hash")
        if (
            artifact.validation_id != record.validation_id
            or artifact.candidate_id != record.candidate_id
            or artifact.validation_plan_id != record.validation_plan_id
            or artifact.session_id != record.session_id
            or artifact.target != record.target
            or set(artifact.capabilities) != set(record.allowed_capabilities)
        ):
            raise _error("ACTIVE_SCRIPT_BINDING_MISMATCH", "Script Artifact is bound to another Validation or Target")
        if artifact.execution_id != record.execution_id:
            raise _error(
                "ACTIVE_EXECUTION_BINDING_MISMATCH",
                "Script Artifact Execution ID differs from the Active Validation binding",
            )
        self._validate_policy_values(
            record.execution_policy,
            record.requested_actions,
            record.validation_type,
            record.allowed_capabilities,
        )
        self._validate_script_size(record)
        if record.intent:
            expected_source = delivery.source(record.intent, record.validation_id, record.runtime_task_id, record.session_id,
                                              file_access_fixture=record.file_access_fixture)
        elif record.validation_type == ActiveValidationType.WEBVIEW_NAVIGATION_VALIDATION:
            expected_source = artifact.source
        else:
            expected_source = self._probe_source(record.validation_id, record.runtime_task_id, record.session_id,
                                                 record.requested_actions[0])
        if (artifact.source != expected_source
                or (artifact.artifact_id, artifact.script_id) != _artifact_ids(record.validation_id, artifact.script_hash)
                or (record.execution_timeout is not None and record.execution_timeout > record.execution_policy.max_execution_time)):
            raise _error("ACTIVE_SCRIPT_BINDING_MISMATCH", "Invalid registered artifact or execution window", status=403)

    def _build_task(self, record: ActiveValidation) -> RuntimeTask:
        self._require_registered_artifact(record)
        artifact = record.script_artifact
        if record.execution_timeout is None:
            raise _error("ACTIVE_AUTHORIZATION_REQUIRED", "Execution timeout requires valid authorization", status=403)
        metadata = {
            "active_validation_id": record.validation_id,
            "analysis_task_id": record.analysis_task_id,
            "candidate_id": record.candidate_id,
            "validation_plan_id": record.validation_plan_id,
            "script_artifact_id": artifact.artifact_id,
            "script_hash": artifact.script_hash,
            "capability": record.validation_type.value,
        }
        if record.file_access_fixture is not None:
            metadata["controlled_file_access_fixture"] = True
            metadata["active_delivery_binding"] = delivery.envelope(
                record.intent, record.validation_id, record.runtime_task_id, record.session_id,
                file_access_fixture=record.file_access_fixture,
            )
        parameters = FridaScriptInput(
            script_id=artifact.script_id,
            script_version=1,
            source=artifact.source,
            purpose=artifact.purpose,
            capabilities=(
                [ScriptCapability.JAVA_HOOK] if record.intent else
                [ScriptCapability.JAVA_HOOK, ScriptCapability.RUNTIME_PROBE]
                if record.validation_type == ActiveValidationType.WEBVIEW_NAVIGATION_VALIDATION
                else [ScriptCapability.RUNTIME_PROBE]
            ),
            expected_observations=list(artifact.expected_observations),
            metadata=metadata,
        )
        return RuntimeTask(
            task_id=record.runtime_task_id,
            task_type=TaskType.FRIDA_SCRIPT_EXECUTE,
            session_id=record.session_id,
            target=record.target,
            parameters=parameters.model_dump(mode="json"),
            timeout=record.execution_timeout,
            metadata=metadata,
        )

    def validate_execution_task(
        self,
        task: RuntimeTask,
        parameters: FridaScriptInput,
        session: RuntimeSession,
    ) -> None:
        """Second authorization check inside TaskValidator immediately before execution."""
        validation_id = task.metadata.get("active_validation_id")
        if not isinstance(validation_id, str):
            raise _error("ACTIVE_VALIDATION_ID_INVALID", "The Active Validation Task marker is invalid", status=422)
        record = self.store.get(validation_id)
        authorization = self._require_authorization(record)
        remaining = (authorization.expires_at - self._now()).total_seconds()
        if task.timeout > remaining:
            raise _error(
                "ACTIVE_AUTHORIZATION_WINDOW_TOO_SHORT",
                "The remaining authorization window cannot cover the complete Runtime Task timeout",
                status=403,
                context={"task_timeout": task.timeout, "remaining_seconds": max(0.0, remaining)},
            )
        if record.status not in {
            ActiveValidationStatus.AUTHORIZED,
            ActiveValidationStatus.READY,
            ActiveValidationStatus.RUNNING,
        }:
            raise _error("ACTIVE_VALIDATION_STATE_INVALID", "The Active Validation state does not permit execution")
        self._candidate_binding(record)
        expected_session = (
            session.session_id == record.session_id,
            session.device_serial == record.device_id,
            session.package_name == record.target_package,
            session.process_name == record.target_process,
            session.pid == record.target.pid,
            session.process_identity == record.target.process_identity,
        )
        if not all(expected_session) or task.target != record.target:
            raise _error(
                "ACTIVE_TARGET_MISMATCH",
                "Fresh Session or process identity differs from the authorized Active Validation Target",
            )
        expected = self._build_task(record)
        if _semantic_task(task) != _semantic_task(expected) or parameters != FridaScriptInput.model_validate(expected.parameters):
            raise _error(
                "ACTIVE_TASK_BINDING_MISMATCH",
                "Runtime Task parameters, Script, or policy differ from the registered Validation Artifact",
            )
        if record.intent and (record.cancellation_requested or task.timeout > (authorization.expires_at - self._now()).total_seconds()):
            raise _error("ACTIVE_INTENT_BLOCKED", "Cancellation or insufficient authorization window", status=403)

    def _task_or_none(self, task_id: str) -> TaskResult | None:
        try:
            return self.tasks.get_task(task_id)
        except RuntimeEngineError as exc:
            if exc.error_code == "TASK_NOT_FOUND":
                return None
            raise

    def _definition_or_none(self, task_id: str) -> RuntimeTask | None:
        try:
            return self.tasks.get_task_definition(task_id)
        except RuntimeEngineError as exc:
            if exc.error_code == "TASK_NOT_FOUND":
                return None
            raise

    def submit(self, validation_id: str) -> ActiveValidationResponse:
        with self._lifecycle:
            record = self.store.get(validation_id)
            try:
                return self._submit(record)
            except RuntimeEngineError as exc:
                if (record.intent and record.status == ActiveValidationStatus.AUTHORIZED
                        and self._definition_or_none(record.runtime_task_id) is None):
                    record.status = ActiveValidationStatus.REJECTED
                    record.updated_at = record.finished_at = self._now()
                    record.failure_reason = f"{exc.error_code}: {exc.detail.error_message}"[:1000]
                    self.store.save(record)
                raise

    def _submit(self, record: ActiveValidation) -> ActiveValidationResponse:
        self._require_authorization(record)
        self._candidate_binding(record)
        task = self._build_task(record)
        existing_definition = self._definition_or_none(task.task_id)
        if existing_definition is not None:
            if _semantic_task(existing_definition) != _semantic_task(task):
                raise _error(
                    "TASK_ID_PAYLOAD_MISMATCH",
                    "The deterministic Active Validation Task ID belongs to different content",
                )
            return self._refresh(record, self._task_or_none(task.task_id))
        if record.status not in {ActiveValidationStatus.AUTHORIZED, ActiveValidationStatus.READY}:
            raise _error("ACTIVE_VALIDATION_STATE_INVALID", "The Validation cannot create a new execution in its current state")
        # Fresh preflight; the TaskManager worker repeats this same validation.
        self.tasks.validator.validate(task)
        record.status = ActiveValidationStatus.READY
        record.updated_at = self._now()
        self.store.save(record)
        result, _created = self.tasks.submit_task_idempotent(task)
        if record.execution_id and record.execution_id != result.script_execution_id:
            raise _error("ACTIVE_EXECUTION_ID_MISMATCH", "The Runtime Task returned a different Execution ID")
        record.execution_id = result.script_execution_id
        record.script_artifact.execution_id = result.script_execution_id
        record.started_at = result.started_at
        record.status = ActiveValidationStatus.RUNNING
        record.operation_may_still_be_running = result.operation_may_still_be_running
        record.updated_at = self._now()
        self.store.save(record)
        return self._refresh(record, result)

    def _base_refs(self, record: ActiveValidation) -> list[str]:
        refs = [
            f"task://{record.analysis_task_id}/result",
            f"validation://{record.validation_id}/plan",
            f"validation://{record.validation_id}/script/{record.script_artifact.script_hash}",
        ]
        if record.authorization:
            refs.append(f"validation://{record.validation_id}/authorization/{record.authorization.authorization_id}")
        return refs

    def _evaluate(self, record: ActiveValidation, result: TaskResult | None) -> ActiveExecutionResult:
        intent = delivery.summary(record) if record.intent else None
        refs = self._base_refs(record)
        observation_refs: list[str] = []
        limitations: list[str] = []
        if result is None:
            return ActiveExecutionResult(
                intent=intent,
                validation_id=record.validation_id,
                task_id=record.runtime_task_id,
                execution_id=record.execution_id,
                script_hash=record.script_artifact.script_hash,
                target_package=record.target_package,
                device_id=record.device_id,
                session_id=record.session_id,
                started_at=record.started_at,
                finished_at=record.finished_at,
                execution_status=record.status,
                evidence_chain_status=EvidenceChainStatus.INSUFFICIENT_EVIDENCE,
                evidence_refs=refs,
                observation_refs=[],
                failure_reason=record.failure_reason,
                limitations=limitations,
                operation_may_still_be_running=record.operation_may_still_be_running,
            )
        execution_id = result.script_execution_id
        task_status = result.status
        script_status: ScriptExecutionStatus | None = None
        raw_script_status = result.result.get("script_status") or result.result.get("status")
        try:
            script_status = ScriptExecutionStatus(raw_script_status) if raw_script_status else None
        except ValueError:
            limitations.append("Runtime Task returned an unknown Script status")
        evidence_valid = True
        task_identity_valid = (
            result.task_id == record.runtime_task_id
            and result.task_type == TaskType.FRIDA_SCRIPT_EXECUTE
        )
        evidence_valid = evidence_valid and task_identity_valid
        if not task_identity_valid:
            limitations.append("Runtime Task identity differs from the Active Validation binding")
        if record.execution_id and record.execution_id != execution_id:
            evidence_valid = False
            limitations.append("Runtime Task Execution ID differs from the Active Validation binding")
        if record.script_artifact.execution_id and record.script_artifact.execution_id != execution_id:
            evidence_valid = False
            limitations.append("Script Artifact Execution ID differs from the Active Validation binding")
        if not execution_id:
            evidence_valid = False
            limitations.append("Runtime Task has no Script Execution ID")
        canonical_task_ref = f"task://{record.runtime_task_id}/result"
        if task_identity_valid and canonical_task_ref in result.evidence_refs:
            refs.append(canonical_task_ref)
        else:
            evidence_valid = False
            limitations.append("Canonical Runtime Task Evidence is missing")
        script_identity_valid = False
        evidence = None
        if execution_id:
            try:
                evidence = self.tasks.get_script_evidence(execution_id)
            except RuntimeEngineError:
                evidence_valid = False
                limitations.append("Governed Script Evidence is unavailable")
            else:
                script_status = evidence.execution_status
                script_identity_valid = (
                    evidence.execution_id == execution_id
                    and evidence.task_id == record.runtime_task_id
                    and evidence.session_id == record.session_id
                    and evidence.device_serial == record.device_id
                    and evidence.package_name == record.target_package
                    and evidence.process_name == record.target_process
                    and evidence.pid == record.target.pid
                    and evidence.process_identity == record.target.process_identity
                    and evidence.script_hash == record.script_artifact.script_hash
                    and evidence.validation_result.accepted
                )
                if not script_identity_valid:
                    evidence_valid = False
                    limitations.append("Script Evidence identity or Script Hash does not match the Validation")
        script_ref = f"script://{execution_id}/evidence" if execution_id else None
        if script_identity_valid and script_ref in result.evidence_refs:
            refs.append(script_ref)
        elif task_status == TaskStatus.SUCCEEDED:
            evidence_valid = False
            limitations.append("Canonical Script Evidence ref is missing or belongs to another execution")
        matching_observations = 0
        if intent:
            if task_status == TaskStatus.TIMED_OUT:
                intent.dispatch_status = "TIMEOUT"
            elif task_status == TaskStatus.CANCELLED:
                intent.dispatch_status = "CANCELLED"
            elif task_status in {TaskStatus.FAILED, TaskStatus.STOP_UNCONFIRMED}:
                blocked = evidence and evidence.error and evidence.error.error_code == "ACTIVE_RECHECK_BLOCKED"
                intent.dispatch_status = "BLOCKED" if blocked or result.errors else "FAILED"
            else:
                intent.dispatch_status = "SUBMITTED"
            if evidence_valid and script_identity_valid:
                try:
                    archived = self.tasks.evidence.read_source(execution_id)
                    composed = self.tasks.evidence.read_execution_source(execution_id)
                    evidence_valid = (archived == record.script_artifact.source
                                      and compute_script_hash(composed) == evidence.execution_source_hash
                                      and composed.endswith(archived))
                except (RuntimeEngineError, UnicodeError):
                    evidence_valid = False
                if not evidence_valid:
                    limitations.append("Installed-app Artifact archive missing or inconsistent")
            if (evidence_valid and script_identity_valid and script_ref in result.evidence_refs
                    and evidence.script_hash == compute_script_hash(delivery.source(
                        record.intent, record.validation_id, record.runtime_task_id, record.session_id,
                        file_access_fixture=record.file_access_fixture))):
                matching_observations = int(delivery.read_events(record, result, evidence, intent, observation_refs))
                refs.extend(observation_refs)
            if not matching_observations and task_status == TaskStatus.SUCCEEDED:
                limitations.append("Incomplete or inconsistent installed-app runtime Evidence")
                if not intent.dispatched_at:
                    intent.dispatch_status = "FAILED"
            elif (task_status == TaskStatus.SUCCEEDED and not intent.dispatched_at
                    and intent.dispatch_status not in {"BLOCKED", "FAILED"}):
                intent.dispatch_status = "FAILED"
                limitations.append("The governed trace completed without Intent delivery")
            if not intent.events and intent.dispatched_at:
                limitations.append("Submission alone does not prove receipt or handling")
        elif (record.validation_type == ActiveValidationType.WEBVIEW_NAVIGATION_VALIDATION
              and evidence is not None and script_identity_valid):
            canonical_observation_refs = set(evidence.observation_refs)
            selected_instance = record.script_artifact.metadata.get("webview_instance_id")
            instance_result_valid = False
            invocation_observations = 0
            attempted_invocations: set[tuple[str, str]] = set()
            hook_invocations: set[tuple[str, str]] = set()
            returned_invocations: set[tuple[str, str]] = set()
            failed_invocations: set[tuple[str, str]] = set()
            attempted_evidence: list[tuple[str, str]] = []
            hook_evidence: list[tuple[str, str, str]] = []
            hook_entry_invocations: set[tuple[str, str]] = set()
            hook_return_invocations: set[tuple[str, str]] = set()
            returned_evidence: list[tuple[str, str]] = []
            failed_evidence: list[tuple[str, str]] = []
            invocation_methods: set[str] = set()
            for observation in result.observations:
                value = observation.data.get("payload", observation.data)
                if not isinstance(value, dict):
                    continue
                observation_type = value.get("type")
                if observation_type == "webview_navigation_test_instance_result":
                    if (
                        value.get("instance_found") is True
                        and value.get("webview_instance_id") is not None
                        and str(value.get("webview_instance_id")) == str(selected_instance)
                        and observation.target == record.target
                        and observation.source == f"frida://{execution_id}"
                        and _message_execution(observation.evidence_ref) == execution_id
                        and observation.evidence_ref in canonical_observation_refs
                    ):
                        instance_result_valid = True
                    continue
                if observation_type == "webview_navigation_test_result":
                    method_valid = value.get("method") in {"loadUrl", "postUrl", "loadDataWithBaseURL"}
                    navigation_id_valid = (
                        isinstance(value.get("navigation_id"), str)
                        and bool(value.get("navigation_id").strip())
                    )
                    observation_context_valid = (
                        method_valid
                        and str(value.get("webview_instance_id")) == str(selected_instance)
                        and observation.target == record.target
                        and observation.source == f"frida://{execution_id}"
                        and _message_execution(observation.evidence_ref) == execution_id
                        and observation.evidence_ref in canonical_observation_refs
                    )
                    if value.get("status") == "METHOD_ATTEMPTED":
                        if not (navigation_id_valid and observation_context_valid):
                            evidence_valid = False
                            limitations.append("A Navigation METHOD_ATTEMPTED Observation has invalid Invocation identity or Evidence provenance")
                        else:
                            attempted_evidence.append((str(value.get("method")), str(value.get("navigation_id"))))
                            attempted_invocations.add((str(value.get("method")), str(value.get("navigation_id"))))
                        continue
                    if value.get("status") == "METHOD_RETURNED":
                        if not (navigation_id_valid and observation_context_valid):
                            evidence_valid = False
                            limitations.append("A Navigation METHOD_RETURNED Observation has invalid Invocation identity or Evidence provenance")
                            continue
                        corresponding_attempt = next((
                            item for item in result.observations
                            if (
                                item.data.get("payload", item.data).get("type") == "webview_navigation_test_result"
                                and item.data.get("payload", item.data).get("status") == "METHOD_ATTEMPTED"
                                and item.data.get("payload", item.data).get("method") == value.get("method")
                                and item.data.get("payload", item.data).get("navigation_id") == value.get("navigation_id")
                                and item.target == observation.target
                                and item.source == observation.source
                            )
                        ), None)
                        if corresponding_attempt is None:
                            evidence_valid = False
                            limitations.append("A Navigation METHOD_RETURNED Observation is not bound to a matching METHOD_ATTEMPTED")
                            continue
                        returned_evidence.append((str(value.get("method")), str(value.get("navigation_id"))))
                        returned_invocations.add((str(value.get("method")), str(value.get("navigation_id"))))
                        invocation_methods.add(str(value.get("method")))
                        continue
                    if value.get("status") == "METHOD_FAILED":
                        if method_valid:
                            evidence_valid = False
                            failed_evidence.append((str(value.get("method")), str(value.get("navigation_id"))))
                            failed_invocations.add((str(value.get("method")), str(value.get("navigation_id"))))
                            limitations.append(
                                f"Navigation API {value.get('method')} failed: {value.get('error') or 'unknown error'}"
                            )
                        continue
                    continue
                if observation_type != "webview_url_load":
                    continue
                message_ref = observation.evidence_ref
                valid_observation = (
                    observation.target == record.target
                    and observation.source == f"frida://{execution_id}"
                    and _message_execution(message_ref) == execution_id
                    and message_ref in canonical_observation_refs
                    and value.get("webview_instance_id") is not None
                    and str(value.get("webview_instance_id")) == str(selected_instance)
                    and value.get("navigation_id")
                    and value.get("method") in {"loadUrl", "postUrl", "loadDataWithBaseURL"}
                )
                if not valid_observation:
                    evidence_valid = False
                    limitations.append("A Navigation Invocation Observation has incomplete Task/Execution/Instance Evidence provenance")
                    continue
                invocation_observations += 1
                hook_phase = value.get("hook_phase")
                if hook_phase not in {"HOOK_ENTRY", "HOOK_RETURN"}:
                    evidence_valid = False
                    limitations.append("A Navigation Hook Invocation Observation has an invalid hook_phase")
                    continue
                hook_key = (str(value.get("method")), str(value.get("navigation_id")), str(hook_phase))
                if hook_key in hook_evidence:
                    evidence_valid = False
                    limitations.append("Duplicate Navigation Hook Invocation phase Evidence was observed")
                    continue
                hook_evidence.append(hook_key)
                if hook_phase == "HOOK_ENTRY":
                    hook_entry_invocations.add((str(value.get("method")), str(value.get("navigation_id"))))
                else:
                    hook_return_invocations.add((str(value.get("method")), str(value.get("navigation_id"))))
                hook_invocations.add((str(value.get("method")), str(value.get("navigation_id"))))
                matching_observations += 1
                if message_ref and message_ref not in observation_refs:
                    observation_refs.append(message_ref)
                    refs.append(message_ref)
            if task_status == TaskStatus.SUCCEEDED:
                if not instance_result_valid:
                    evidence_valid = False
                    limitations.append("The selected WebView Instance was not confirmed by the Navigation Test")
                if invocation_observations == 0:
                    evidence_valid = False
                    limitations.append("No Navigation API Invocation Observation was produced for the selected WebView Instance")
                if not invocation_methods:
                    evidence_valid = False
                    limitations.append("No Navigation API method returned successfully for the selected WebView Instance")
                if len(attempted_evidence) != len(set(attempted_evidence)):
                    evidence_valid = False
                    limitations.append("Duplicate Navigation METHOD_ATTEMPTED Invocation Evidence was observed")
                if len(hook_evidence) != len(set(hook_evidence)):
                    evidence_valid = False
                    limitations.append("Duplicate Navigation Hook Invocation Evidence was observed")
                if len(returned_evidence) != len(set(returned_evidence)):
                    evidence_valid = False
                    limitations.append("Duplicate Navigation METHOD_RETURNED Invocation Evidence was observed")
                if len(failed_evidence) != len(set(failed_evidence)):
                    evidence_valid = False
                    limitations.append("Duplicate Navigation METHOD_FAILED Invocation Evidence was observed")
                if attempted_invocations != returned_invocations:
                    evidence_valid = False
                    limitations.append("Navigation METHOD_ATTEMPTED and METHOD_RETURNED Invocations do not match")
                if hook_entry_invocations != returned_invocations:
                    evidence_valid = False
                    limitations.append("Navigation Hook ENTRY and METHOD_RETURNED Invocations do not match")
                if hook_return_invocations != returned_invocations:
                    evidence_valid = False
                    limitations.append("Navigation Hook RETURN and METHOD_RETURNED Invocations do not match")
                if hook_invocations != returned_invocations:
                    evidence_valid = False
                    limitations.append("Navigation Hook and METHOD_RETURNED Invocations do not match")
                if not failed_invocations.isdisjoint(returned_invocations):
                    evidence_valid = False
                    limitations.append("Navigation Invocations contain conflicting METHOD_RETURNED and METHOD_FAILED evidence")
                if evidence_valid:
                    limitations.append(
                        "Navigation API Invocations that returned successfully: "
                        + ", ".join(method + "/" + navigation_id for method, navigation_id in sorted(returned_invocations))
                    )
                if invocation_observations:
                    limitations.append("Navigation API Invocation Evidence proves execution, not a security outcome")
                limitations.append("Navigation Script completion proves execution, not a security outcome")
        elif evidence is not None and script_identity_valid:
            canonical_observation_refs = set(evidence.observation_refs)
            for observation in result.observations:
                value = observation.data.get("payload", observation.data)
                if not isinstance(value, dict) or value.get("type") != "active_validation_probe":
                    continue
                try:
                    probe = ActiveValidationProbeObservation.model_validate(value)
                except Exception:
                    evidence_valid = False
                    limitations.append("An Active Validation probe Observation failed strict validation")
                    continue
                message_ref = observation.evidence_ref
                valid_observation = (
                    probe.validation_id == record.validation_id
                    and probe.task_id == record.runtime_task_id
                    and probe.session_id == record.session_id
                    and probe.action == ActiveCapability.RUNTIME_PROBE
                    and probe.parameters == record.requested_actions[0].payload
                    and observation.target == record.target
                    and observation.source == f"frida://{execution_id}"
                    and _message_execution(message_ref) == execution_id
                    and message_ref in canonical_observation_refs
                )
                if not valid_observation:
                    evidence_valid = False
                    limitations.append("An Active Validation Observation has incomplete Task/Execution Evidence provenance")
                    continue
                matching_observations += 1
                if message_ref and message_ref not in observation_refs:
                    observation_refs.append(message_ref)
                    refs.append(message_ref)
        if (task_status == TaskStatus.SUCCEEDED and matching_observations != 1
                and record.validation_type != ActiveValidationType.WEBVIEW_NAVIGATION_VALIDATION):
            evidence_valid = False
            limitations.append("Exactly one bound Active Validation completion/probe Observation is required")
        if task_status == TaskStatus.SUCCEEDED and script_status != ScriptExecutionStatus.SCRIPT_COMPLETED:
            evidence_valid = False
            limitations.append("The governed Script did not complete")
        if task_status == TaskStatus.SUCCEEDED:
            status = ActiveValidationStatus.COMPLETED if evidence_valid else ActiveValidationStatus.FAILED
            evidence_status = EvidenceChainStatus.COMPLETE if evidence_valid else EvidenceChainStatus.INSUFFICIENT_EVIDENCE
            if intent and intent.dispatched_at and intent.observation_status == "INSUFFICIENT_EVIDENCE":
                evidence_status = EvidenceChainStatus.INSUFFICIENT_EVIDENCE
            failure_reason = None if evidence_valid else "Active Validation Evidence chain is incomplete"
        elif task_status == TaskStatus.CANCELLED:
            status = ActiveValidationStatus.CANCELLED
            evidence_status = (
                EvidenceChainStatus.NEEDS_REVIEW
                if observation_refs or script_identity_valid
                else EvidenceChainStatus.INSUFFICIENT_EVIDENCE
            )
            failure_reason = "Active Validation was cancelled; partial Evidence is not a successful validation"
        elif task_status in {TaskStatus.FAILED, TaskStatus.TIMED_OUT, TaskStatus.STOP_UNCONFIRMED}:
            status = ActiveValidationStatus.FAILED
            evidence_status = (
                EvidenceChainStatus.NEEDS_REVIEW
                if observation_refs or script_identity_valid
                else EvidenceChainStatus.INSUFFICIENT_EVIDENCE
            )
            failure_reason = result.errors[-1].error_message if result.errors else f"Runtime Task ended in {task_status.value}"
            if intent and script_identity_valid and evidence.error:
                failure_reason = evidence.error.error_message
        elif task_status in {TaskStatus.PENDING, TaskStatus.VALIDATING}:
            status = ActiveValidationStatus.READY
            evidence_status = EvidenceChainStatus.INSUFFICIENT_EVIDENCE
            failure_reason = None
        else:
            status = ActiveValidationStatus.RUNNING
            evidence_status = EvidenceChainStatus.INSUFFICIENT_EVIDENCE
            failure_reason = None
        if record.cancellation_requested and status == ActiveValidationStatus.RUNNING:
            limitations.append("Cancellation was requested; final Runtime Task state is still pending")
        return ActiveExecutionResult(
            intent=intent,
            validation_id=record.validation_id,
            task_id=result.task_id,
            execution_id=execution_id,
            script_hash=record.script_artifact.script_hash,
            target_package=record.target_package,
            device_id=record.device_id,
            session_id=record.session_id,
            started_at=result.started_at,
            finished_at=result.completed_at,
            execution_status=status,
            task_status=task_status,
            script_status=script_status,
            evidence_chain_status=evidence_status,
            evidence_refs=list(dict.fromkeys(refs)),
            observation_refs=observation_refs,
            failure_reason=failure_reason,
            limitations=list(dict.fromkeys(limitations)),
            operation_may_still_be_running=result.operation_may_still_be_running,
        )

    def _response(self, record: ActiveValidation, result: TaskResult | None) -> ActiveValidationResponse:
        execution = self._evaluate(record, result)
        return ActiveValidationResponse(validation=record, execution=execution, runtime_result=result)

    def _refresh_once(self, record: ActiveValidation, result: TaskResult | None) -> ActiveValidationResponse:
        if result is None:
            if (
                record.status in {ActiveValidationStatus.PENDING_AUTHORIZATION, ActiveValidationStatus.AUTHORIZED}
                and record.authorization
                and record.authorization.expires_at <= self._now()
            ):
                record.status = ActiveValidationStatus.EXPIRED
                record.failure_reason = "Active Validation authorization expired before execution"
                record.finished_at = record.finished_at or self._now()
            elif record.status in {ActiveValidationStatus.READY, ActiveValidationStatus.RUNNING, ActiveValidationStatus.COMPLETED}:
                record.status = ActiveValidationStatus.FAILED
                record.failure_reason = "The bound Runtime Task is unavailable; execution cannot be claimed"
        execution = self._evaluate(record, result)
        record.status = execution.execution_status
        record.execution_id = record.execution_id or execution.execution_id
        if execution.execution_id and record.script_artifact.execution_id is None:
            record.script_artifact.execution_id = execution.execution_id
        record.started_at = execution.started_at
        record.finished_at = execution.finished_at
        record.evidence_refs = execution.evidence_refs
        record.observation_refs = execution.observation_refs
        record.failure_reason = execution.failure_reason
        record.limitations = execution.limitations
        record.operation_may_still_be_running = execution.operation_may_still_be_running
        record.updated_at = self._now()
        self.store.save(record)
        return ActiveValidationResponse(validation=record, execution=execution, runtime_result=result)

    def _refresh(self, record: ActiveValidation, result: TaskResult | None) -> ActiveValidationResponse:
        for attempt in range(2):
            try:
                return self._refresh_once(record, result)
            except RuntimeEngineError as exc:
                if exc.error_code != "ACTIVE_AUTHORIZATION_IMMUTABLE" or attempt == 1:
                    raise
                record = self.store.get(record.validation_id)
        raise AssertionError("unreachable")

    def get_status(self, validation_id: str) -> ActiveValidationResponse:
        with self._lifecycle:
            record = self.store.get(validation_id)
            return self._refresh(record, self._task_or_none(record.runtime_task_id))

    def cancel(self, validation_id: str) -> ActiveValidationResponse:
        with self._lifecycle:
            return self._cancel(validation_id)

    def _cancel(self, validation_id: str) -> ActiveValidationResponse:
        for attempt in range(2):
            record = self.store.get(validation_id)
            try:
                result = self._task_or_none(record.runtime_task_id)
                if result is not None and result.status not in _TERMINAL_TASKS:
                    result = self.tasks.cancel_task(result.task_id)
                    record.cancellation_requested = True
                    record.updated_at = self._now()
                    self.store.save(record)
                elif result is None and record.status not in {
                    ActiveValidationStatus.COMPLETED,
                    ActiveValidationStatus.FAILED,
                    ActiveValidationStatus.CANCELLED,
                    ActiveValidationStatus.REJECTED,
                    ActiveValidationStatus.EXPIRED,
                }:
                    record.status = ActiveValidationStatus.CANCELLED
                    record.cancellation_requested = True
                    record.finished_at = self._now()
                    record.failure_reason = "Active Validation was cancelled before Runtime Task submission"
                    record.updated_at = self._now()
                    self.store.save(record)
                return self._refresh(record, result)
            except RuntimeEngineError as exc:
                if exc.error_code != "ACTIVE_AUTHORIZATION_IMMUTABLE" or attempt == 1:
                    raise
        raise AssertionError("unreachable")

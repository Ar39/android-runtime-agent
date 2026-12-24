"""Governed InsecureShop preflight, discovery and real-device Live Runner.

No APK is downloaded.  Installation is a separate, explicit local-APK operation.
Active Intent delivery always requires a fresh Runtime Session and controlling-TTY
Operator Approval; this command never converts simulated output to DEVICE_LIVE.
"""

from __future__ import annotations

import argparse
from datetime import timedelta
from getpass import getpass
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

from android_runtime import __version__
from android_runtime.active.models import ActiveApprovalRequest, ActiveAuthorizationRequest, ActiveValidationPrepareRequest
from android_runtime.active.operator import TrustedOperatorConsole
from android_runtime.adapters.adb_adapter import ADBAdapter
from android_runtime.adapters.frida_adapter import FridaAdapter
from android_runtime.config import RuntimeConfig
from android_runtime.errors import RuntimeEngineError
from android_runtime.installed_apps import DEFAULT_INSECURESHOP_PACKAGE, InstalledAppTarget, discover_installed_app
from android_runtime.models import utc_now
from android_runtime.service import RuntimeService
from android_runtime.tasks.models import RuntimeTask, TaskTarget


class Blocked(Exception):
    pass


def select_device(devices, serial):
    ready = [item.serial for item in devices if item.state == "device" and (not serial or item.serial == serial)]
    if len(ready) != 1:
        raise Blocked("Specify --serial for exactly one ready device; missing, ambiguous, offline and unauthorized targets are BLOCKED")
    if not serial and len(devices) != 1:
        raise Blocked("Exactly one connected device is required unless --serial is explicit")
    return ready[0]


def service_at(directory: Path) -> RuntimeService:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    config = RuntimeConfig()
    config.sessions.state_file = str(directory / "sessions.json")
    config.tasks.state_dir = str(directory / "tasks")
    return RuntimeService(config)


def discover(service: RuntimeService, serial: str | None, package: str) -> InstalledAppTarget:
    serial = select_device(service.adb.list_devices(), serial)
    target = discover_installed_app(service.adb, serial, package)
    if target.android_sdk is None:
        raise Blocked("Android SDK version is UNKNOWN")
    if target.min_sdk is not None and target.android_sdk < target.min_sdk:
        raise Blocked(f"Android SDK {target.android_sdk} is below the APK minSdk {target.min_sdk}")
    return target


def frida_preflight(service: RuntimeService, serial: str) -> dict:
    status = service.frida.get_device_frida_version(serial)
    result = {
        "client_version": status.client_version,
        "server_version": status.server_version,
        "client_available": status.client_available,
        "server_reachable": status.server_reachable,
        "compatible": status.compatible,
    }
    return result


def require_frida(result: dict, *, allow_unknown_for_attach: bool = False) -> None:
    if not result["client_available"] or not result["server_reachable"] or result["compatible"] is False:
        raise Blocked("Frida Client/Server is unavailable, disconnected, or explicitly incompatible")
    if result["compatible"] is None and not allow_unknown_for_attach:
        raise Blocked("Frida compatibility is UNKNOWN; a real attach/Hook diagnostic is required before DEVICE_LIVE")


def main_process(target: InstalledAppTarget):
    processes = [item for item in target.processes if item.name == target.package_name]
    if len(processes) != 1:
        raise Blocked("Start InsecureShop manually and keep its main process running; no process was launched by preflight")
    return processes[0]


def prerequisite(service, session, target, kind, **parameters):
    task = RuntimeTask(task_type=kind, session_id=session.session_id, target=target, parameters=parameters, timeout=30)
    service.tasks.submit_task(task)
    result = service.tasks.wait_task(task.task_id, timeout=35)
    if result is None:
        service.tasks.cancel_task(task.task_id)
        raise Blocked(f"{kind} timed out")
    if result.status != "SUCCEEDED":
        reason = result.errors[-1].error_code if result.errors else result.status.value
        raise Blocked(f"{kind}: {reason}")
    return result


def analysis_for(service: RuntimeService, serial: str, target: InstalledAppTarget):
    process = main_process(target)
    session = service.sessions.create_session(serial, target.package_name, process.pid)
    session = service.sessions.attach_session(session.session_id)
    task_target = TaskTarget(**{key: getattr(session, key) for key in TaskTarget.model_fields})
    surface = prerequisite(service, session, task_target, "INTENT_SURFACE_DISCOVERY", component_types=["ACTIVITY"])
    analysis = prerequisite(
        service, session, task_target, "INTENT_CANDIDATE_ANALYSIS", surface_task_ids=[surface.task_id])
    return session, task_target, surface, analysis


def eligible_candidates(analysis) -> list[dict]:
    plans = {item["candidate_id"]: item for item in analysis.result["validation_plans"]}
    result = []
    for candidate in analysis.result["candidates"]:
        plan = plans.get(candidate["candidate_id"])
        if plan and plan["status"] == "READY":
            result.append({"candidate": candidate, "plan": plan})
    return result


def authorize(engine, console, validation_id):
    expiry = utc_now() + timedelta(minutes=5)
    view = engine.request_approval(validation_id, ActiveApprovalRequest(expires_at=expiry))
    console.approve(view.approval_request_id)
    return engine.authorize(validation_id, ActiveAuthorizationRequest(
        level="ACTIVE_VALIDATION",
        allowed_capabilities=["INTENT_DELIVERY_PROBE"],
        expires_at=expiry,
        approval_token=getpass("Enter the one-time token from the operator TTY: "),
    )).validation


def evaluate_live_capabilities(execution, intent, *, binding_valid: bool, binding_errors: list[str]) -> dict:
    """Evaluate two capabilities independently from already governed Evidence."""
    limitations: list[str] = []
    blocked_reasons = list(binding_errors)
    complete_live = (
        execution.execution_status == "COMPLETED"
        and execution.evidence_chain_status == "COMPLETE"
        and execution.task_status == "SUCCEEDED"
        and execution.script_status == "SCRIPT_COMPLETED"
        and not execution.operation_may_still_be_running
    )
    delivery_observed = (
        intent.dispatch_status == "SENT"
        and intent.received_at is not None
        and intent.observation_status == "RECEIVED"
    )
    intent_pass = binding_valid and complete_live and delivery_observed
    if intent_pass:
        intent_status = "PASS"
        intent_reason = "Governed Intent Dispatch and target Activity RECEIVED Evidence are complete"
    else:
        intent_status = "BLOCKED" if not binding_valid or intent.dispatch_status in {"BLOCKED", "TIMEOUT", "CANCELLED"} else "FAIL"
        intent_reason = execution.failure_reason or "Intent Dispatch/Activity RECEIVED Evidence is incomplete"
        if not binding_valid:
            blocked_reasons.append("Intent Delivery identity, authorization, or provenance binding is invalid")

    webview_events = []
    for item in intent.runtime_events:
        if item.hook_status != "INVOKED" or not ("WebView" in item.hook_name or item.webview_instance_id):
            continue
        if (item.dispatch_id != intent.dispatch_id or item.event_timestamp is None
                or intent.dispatch_started_at is None or intent.dispatch_monotonic_ms is None):
            continue
        if item.event_timestamp < intent.dispatch_started_at:
            continue
        if (item.event_monotonic_ms is not None and intent.dispatch_monotonic_ms is not None
                and item.event_monotonic_ms < intent.dispatch_monotonic_ms):
            continue
        webview_events.append(item)
    target_events = [
        item for item in webview_events
        if item.attribution == "TARGET_ACTIVITY_OBSERVED"
        and item.activity_class == intent.component
        and item.activity_instance_id is not None
        and item.event_monotonic_ms is not None
    ]
    process_events = [item for item in webview_events if item.attribution == "PROCESS_LEVEL_OBSERVATION"]
    ambiguous_events = [item for item in webview_events if item.attribution == "AMBIGUOUS_ATTRIBUTION"]
    unattributed_events = [item for item in webview_events if item.attribution == "UNATTRIBUTED"]
    hooks_installed = any(
        name.startswith("WebView") and status == "INSTALLED"
        for name, status in intent.hook_statuses.items()
    )
    if process_events:
        limitations.append("Process-level WebView events do not prove target Activity or Deep Link triggering")
    if ambiguous_events or unattributed_events:
        limitations.append("Ambiguous or unattributed WebView events are excluded from target Activity success")
    if not hooks_installed:
        webview_status = "BLOCKED"
        webview_reason = "No WebView Hook was successfully installed"
        blocked_reasons.append(webview_reason)
    elif not binding_valid or not complete_live or intent.dispatch_status != "SENT":
        webview_status = "BLOCKED"
        webview_reason = "WebView Observation lacks a complete governed Dispatch/Evidence boundary"
        blocked_reasons.append(webview_reason)
    elif not target_events:
        webview_status = "FAIL"
        webview_reason = "No post-Dispatch WebView invocation has TARGET_ACTIVITY_OBSERVED attribution"
    else:
        webview_status = "PASS"
        webview_reason = "At least one post-Dispatch WebView invocation is bound to the receiving Activity instance"

    overall_status = "DEVICE_LIVE" if intent_pass else ("BLOCKED" if intent_status == "BLOCKED" else "FAILED")
    return {
        "overall_status": overall_status,
        "intent_delivery_live": {
            "status": intent_status,
            "reason": intent_reason,
            "dispatch_id": intent.dispatch_id,
            "activity_received": intent.received_at is not None,
        },
        "webview_runtime_observation_live": {
            "status": webview_status,
            "reason": webview_reason,
            "dispatch_id": intent.dispatch_id,
            "observed_event_count": len(webview_events),
            "target_activity_event_count": len(target_events),
            "process_level_event_count": len(process_events),
            "ambiguous_event_count": len(ambiguous_events),
            "unattributed_event_count": len(unattributed_events),
            "excluded_pre_dispatch_event_count": intent.webview_excluded_event_count,
            "hook_installed": hooks_installed,
        },
        "limitations": limitations,
        "blocked_reasons": list(dict.fromkeys(blocked_reasons)),
    }


def live_response(service, session, record, response, target: InstalledAppTarget) -> dict:
    execution = response.execution
    intent = execution.intent
    if type(service.adb) is not ADBAdapter or type(service.frida) is not FridaAdapter:
        raise Blocked("Simulated adapters cannot produce DEVICE_LIVE Evidence")
    if intent is None:
        raise Blocked("INSUFFICIENT_EVIDENCE: the Validation has no Intent Delivery result")
    binding_errors: list[str] = []
    checks = {
        "Trusted Operator Approval is missing": record.authorization
            and record.authorization.approval_provenance == "TRUSTED_OPERATOR_CONSOLE",
        "APK identity differs from Target Discovery": intent.apk_sha256 == target.apk_sha256,
        "Validation ID binding differs": execution.validation_id == record.validation_id,
        "Session binding differs": execution.session_id == session.session_id,
        "Task binding differs": execution.task_id == record.runtime_task_id,
        "Script Artifact binding differs": execution.script_hash == record.script_artifact.script_hash,
        "Candidate binding differs": execution.intent.candidate_id == record.candidate_id,
        "Plan binding differs": execution.intent.plan_id == record.validation_plan_id,
        "Device binding differs": execution.device_id == target.device_serial,
        "Package binding differs": execution.target_package == target.package_name,
        "Dispatch binding differs": record.intent is not None and intent.dispatch_id == record.intent.dispatch_id,
        "Approval Intent binding differs": record.authorization is not None and record.authorization.intent == record.intent,
    }
    for reason, valid in checks.items():
        if not valid:
            binding_errors.append(reason)
    binding_valid = not binding_errors
    current = discover_installed_app(service.adb, target.device_serial, target.package_name)
    if current.apk_sha256 != target.apk_sha256:
        raise Blocked("APK changed during Live Validation; discard the previous Candidate/Plan/Approval chain")
    capabilities = evaluate_live_capabilities(
        execution, intent, binding_valid=binding_valid, binding_errors=binding_errors)
    return {
        # v1 status retained as an alias of overall_status; v2 consumers must
        # use the independent capability results below.
        "status": capabilities["overall_status"],
        **capabilities,
        "validation_id": record.validation_id,
        "task_id": record.runtime_task_id,
        "execution_id": execution.execution_id,
        "candidate_id": record.candidate_id,
        "plan_id": record.validation_plan_id,
        "activity": intent.component,
        "intent_type": intent.intent_type,
        "action": intent.action,
        "categories": list(intent.categories),
        "uri": intent.data_uri,
        "dispatch_id": intent.dispatch_id,
        "dispatch_started_at": intent.dispatch_started_at.isoformat() if intent.dispatch_started_at else None,
        "dispatch_monotonic_ms": intent.dispatch_monotonic_ms,
        "dispatch_status": intent.dispatch_status,
        "resolver_status": intent.resolver_status,
        "resolver_candidates": intent.resolver_candidates,
        "resolved_activity": intent.resolved_component,
        "activity_received": intent.received_at is not None,
        "received_at": intent.received_at.isoformat() if intent.received_at else None,
        "observation_status": intent.observation_status,
        "hook_statuses": intent.hook_statuses,
        "webview_observations": [item.model_dump(mode="json") for item in intent.runtime_events if item.webview_instance_id or "WebView" in item.hook_name],
        "runtime_events": [item.model_dump(mode="json") for item in intent.runtime_events],
        "findings": [item.model_dump(mode="json") for item in intent.findings],
        "evidence_chain_status": execution.evidence_chain_status.value,
        "evidence_refs": execution.evidence_refs,
        "observation_refs": execution.observation_refs,
        "failure_reason": execution.failure_reason,
        "security_outcome": "NOT_EVALUATED",
        "business_outcome_verified": False,
    }


def run_live(service, report, serial, package, candidate_id, activity=None, intent_type=None):
    if not sys.stdin.isatty():
        raise Blocked("A real controlling TTY is required for Operator Approval")
    target = discover(service, serial, package)
    report["target"] = target.model_dump(mode="json")
    report["frida"] = frida_preflight(service, target.device_serial)
    # UNKNOWN is not success: permit only the real attach/Hook diagnostic path.
    # The normal preflight command remains BLOCKED until compatibility is proven.
    require_frida(report["frida"], allow_unknown_for_attach=True)
    if not target.launchable_activities:
        raise Blocked("No launchable Activity was found; application launchability is BLOCKED")
    session, task_target, surface, analysis = analysis_for(service, target.device_serial, target)
    report["frida"].update(
        attach_verified=True,
        attach_session_id=session.session_id,
        compatibility_diagnostic="Real attach passed; Hook compatibility is proven only by governed Artifact Evidence",
    )
    eligible = eligible_candidates(analysis)
    report["surface_task_id"] = surface.task_id
    report["analysis_task_id"] = analysis.task_id
    report["discovered_candidates"] = analysis.result["candidates"]
    report["validation_plans"] = analysis.result["validation_plans"]
    if candidate_id:
        eligible = [item for item in eligible if item["candidate"]["candidate_id"] == candidate_id]
    if activity:
        eligible = [item for item in eligible if item["candidate"]["component_name"] == activity]
    if intent_type:
        linked = intent_type == "DEEP_LINK"
        eligible = [item for item in eligible if bool(item["candidate"]["route_ids"]) == linked]
    if len(eligible) != 1:
        raise Blocked("Select exactly one READY Candidate with --activity and optionally --intent-type; run candidates first")
    selected = eligible[0]
    engine = service.active_validation
    prepared = engine.prepare(ActiveValidationPrepareRequest(
        analysis_task_id=analysis.task_id,
        candidate_id=selected["candidate"]["candidate_id"],
        validation_plan_id=selected["plan"]["plan_id"],
        validation_type="INTENT_DELIVERY_PROBE",
    ))
    record = prepared.validation
    if not record.intent or record.intent.apk_sha256 != target.apk_sha256 or record.target != task_target:
        raise Blocked("Target/APK binding changed after Candidate preparation")
    console = TrustedOperatorConsole.from_controlling_tty(engine.store)
    try:
        console.attach()
        record = authorize(engine, console, record.validation_id)
        engine.submit(record.validation_id)
        if service.tasks.wait_task(record.runtime_task_id, timeout=15) is None:
            engine.cancel(record.validation_id)
            raise Blocked("Active Validation worker timed out")
        response = engine.get_status(record.validation_id)
        report["tests"].append(live_response(service, session, record, response, target))
    finally:
        console.close()


def install_local(service, serial, package, apk: Path, expected_hash: str, approved: bool):
    if not approved:
        raise Blocked("Installation requires --approve-install; no silent installation is supported")
    if not apk.is_file():
        raise Blocked("The explicit local APK does not exist")
    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    if digest != expected_hash.lower():
        raise Blocked("Local APK SHA-256 differs from --sha256")
    serial = select_device(service.adb.list_devices(), serial)
    if package in service.adb.list_installed_packages(serial):
        raise Blocked("InsecureShop is already installed; automatic replacement or version overwrite is forbidden")
    device = service.adb.get_device_info(serial)
    aapt = shutil.which("aapt")
    if not aapt:
        raise Blocked("aapt is required for local APK minSdk/package preflight; install is not attempted")
    badging = subprocess.run([aapt, "dump", "badging", str(apk)], check=True, capture_output=True, text=True, timeout=20).stdout
    match = re.search(r"^package: name='([^']+)'", badging)
    sdk = re.search(r"^sdkVersion:'(\d+)'", badging, re.MULTILINE)
    if not match or match.group(1) != package:
        raise Blocked("Local APK package differs from the requested InsecureShop package")
    if not device.sdk or (sdk and device.sdk < int(sdk.group(1))):
        raise Blocked("Device Android SDK is unavailable or incompatible with the local APK")
    command = [service.adb.executable, "-s", serial, "install", str(apk)]
    completed = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    if completed.returncode != 0:
        raise Blocked("Explicit ADB install failed: " + (completed.stderr or completed.stdout).strip()[:500])
    # Installation never flows into Active Validation in this invocation.
    target = discover_installed_app(service.adb, serial, package)
    if target.apk_sha256 != digest:
        raise Blocked("Installed APK digest differs from the explicitly selected local APK")
    return target


def base_report(mode, package):
    return {
        "schema_version": 2,
        "mode": mode,
        "timestamp": utc_now().isoformat(),
        "runtime_version": __version__,
        "source": "DEVICE_PREFLIGHT",
        "status": "BLOCKED",
        "overall_status": "BLOCKED",
        "intent_delivery_live": {"status": "NOT_RUN", "reason": "No governed Live execution has completed"},
        "webview_runtime_observation_live": {
            "status": "NOT_RUN", "observed_event_count": 0,
            "target_activity_event_count": 0, "process_level_event_count": 0,
        },
        "limitations": [],
        "blocked_reasons": [],
        "package_name": package,
        "target": None,
        "frida": None,
        "tests": [],
        "not_run": [],
        "security_outcome": "NOT_EVALUATED",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("preflight", "discover", "candidates", "install", "run", "status", "cancel"), nargs="?", default="preflight")
    parser.add_argument("--serial")
    parser.add_argument("--package", default=DEFAULT_INSECURESHOP_PACKAGE)
    parser.add_argument("--candidate-id")
    parser.add_argument("--activity")
    parser.add_argument("--intent-type", choices=("EXPLICIT_ACTIVITY", "DEEP_LINK"))
    parser.add_argument("--validation-id")
    parser.add_argument("--apk", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--approve-install", action="store_true")
    parser.add_argument("--state-dir", type=Path, default=Path("artifacts/insecureshop-live"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = base_report(args.mode, args.package)
    service = service_at(args.state_dir)
    try:
        if args.mode == "install":
            if not args.apk or not args.sha256:
                raise Blocked("install requires explicit --apk and --sha256")
            target = install_local(service, args.serial, args.package, args.apk, args.sha256, args.approve_install)
            report["target"] = target.model_dump(mode="json")
            report["status"] = report["overall_status"] = "DEVICE_PREFLIGHT"
            report["not_run"].append({"item": "ACTIVE_VALIDATION", "reason": "Installation is separate; rerun discovery and explicitly select a new Candidate"})
        elif args.mode in {"preflight", "discover", "candidates"}:
            target = discover(service, args.serial, args.package)
            report["target"] = target.model_dump(mode="json")
            if args.mode == "preflight":
                report["frida"] = frida_preflight(service, target.device_serial)
                require_frida(report["frida"])
                if not target.launchable_activities:
                    raise Blocked("No launchable Activity was found")
            if args.mode == "candidates":
                report["candidates"] = [
                    {"activity": item.component_name, "exported": item.exported,
                     "permission": item.required_permission,
                     "intent_filters": [value.model_dump(mode="json") for value in item.intent_filters]}
                    for item in target.declared_activities
                ]
            report["status"] = report["overall_status"] = "DEVICE_PREFLIGHT"
            report["not_run"].append({"item": "ACTIVE_VALIDATION", "reason": "Read-only discovery/preflight command"})
        elif args.mode == "run":
            run_live(service, report, args.serial, args.package, args.candidate_id, args.activity, args.intent_type)
            result = report["tests"][0]
            for key in ("overall_status", "intent_delivery_live", "webview_runtime_observation_live", "limitations", "blocked_reasons"):
                report[key] = result[key]
            report["source"] = "DEVICE_LIVE" if result["overall_status"] == "DEVICE_LIVE" else "DEVICE_PREFLIGHT"
            report["status"] = result["overall_status"]
        elif args.mode == "status":
            if not args.validation_id:
                raise Blocked("status requires --validation-id")
            response = service.active_validation.get_status(args.validation_id)
            report["validation"] = response.model_dump(mode="json")
            report["source"] = "DEVICE_PREFLIGHT"
            report["status"] = report["overall_status"] = response.execution.execution_status.value
        else:
            if not args.validation_id:
                raise Blocked("cancel requires --validation-id")
            response = service.active_validation.cancel(args.validation_id)
            report["validation"] = response.model_dump(mode="json")
            report["status"] = report["overall_status"] = response.execution.execution_status.value
    except (Blocked, RuntimeEngineError, OSError, subprocess.SubprocessError, ValueError, EOFError, KeyboardInterrupt) as exc:
        report["status"] = report["overall_status"] = "BLOCKED"
        report["reason"] = str(exc) if isinstance(exc, Blocked) else getattr(exc, "error_code", type(exc).__name__)
        report["blocked_reasons"].append(report["reason"])
        if report["intent_delivery_live"]["status"] == "NOT_RUN":
            report["intent_delivery_live"]["status"] = "BLOCKED"
        if report["webview_runtime_observation_live"]["status"] == "NOT_RUN":
            report["webview_runtime_observation_live"]["status"] = "BLOCKED"
        if isinstance(exc, RuntimeEngineError):
            report["error"] = exc.to_dict()
        report["not_run"].append({"item": "DEVICE_LIVE", "reason": report["reason"]})
    finally:
        service.shutdown()
        output = json.dumps(report, indent=2, ensure_ascii=False)
        destination = args.output or args.state_dir / f"{args.mode}-result.json"
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        destination.write_text(output + "\n", encoding="utf-8")
        print(output)
    if report["status"] == "BLOCKED" or (args.mode == "run" and report["status"] != "DEVICE_LIVE"):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

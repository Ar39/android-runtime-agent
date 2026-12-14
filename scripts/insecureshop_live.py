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


def require_frida(result: dict) -> None:
    if not result["client_available"] or not result["server_reachable"] or result["compatible"] is not True:
        raise Blocked("Frida Client/Server is unavailable, disconnected, or version compatibility is UNKNOWN/false")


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


def live_response(service, session, record, response, target: InstalledAppTarget) -> dict:
    execution = response.execution
    intent = execution.intent
    if type(service.adb) is not ADBAdapter or type(service.frida) is not FridaAdapter:
        raise Blocked("Simulated adapters cannot produce DEVICE_LIVE Evidence")
    if (not intent or not record.authorization
            or record.authorization.approval_provenance != "TRUSTED_OPERATOR_CONSOLE"
            or intent.apk_sha256 != target.apk_sha256
            or execution.validation_id != record.validation_id
            or execution.session_id != session.session_id
            or execution.task_id != record.runtime_task_id
            or execution.script_hash != record.script_artifact.script_hash):
        raise Blocked("INSUFFICIENT_EVIDENCE: Validation/Target/Session/APK binding is inconsistent")
    current = discover_installed_app(service.adb, target.device_serial, target.package_name)
    if current.apk_sha256 != target.apk_sha256:
        raise Blocked("APK changed during Live Validation; discard the previous Candidate/Plan/Approval chain")
    complete_live = (
        execution.execution_status == "COMPLETED"
        and execution.evidence_chain_status == "COMPLETE"
        and execution.task_status == "SUCCEEDED"
        and execution.script_status == "SCRIPT_COMPLETED"
        and not execution.operation_may_still_be_running
    )
    status = "DEVICE_LIVE" if complete_live and intent.dispatch_status == "SENT" and intent.received_at else "BLOCKED"
    if complete_live and intent.dispatch_status == "SENT" and not intent.received_at:
        status = "INSUFFICIENT_EVIDENCE"
    if intent.dispatch_status in {"BLOCKED", "FAILED", "TIMEOUT", "CANCELLED"}:
        status = "BLOCKED"
    return {
        "status": status,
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
        "dispatch_status": intent.dispatch_status,
        "resolver_status": intent.resolver_status,
        "resolver_candidates": intent.resolver_candidates,
        "resolved_activity": intent.resolved_component,
        "activity_received": intent.received_at is not None,
        "received_at": intent.received_at.isoformat() if intent.received_at else None,
        "observation_status": intent.observation_status,
        "hook_statuses": intent.hook_statuses,
        "webview_observations": [item.model_dump(mode="json") for item in intent.runtime_events if item.webview_instance or "WebView" in item.hook_name],
        "runtime_events": [item.model_dump(mode="json") for item in intent.runtime_events],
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
    require_frida(report["frida"])
    if not target.launchable_activities:
        raise Blocked("No launchable Activity was found; application launchability is BLOCKED")
    session, task_target, surface, analysis = analysis_for(service, target.device_serial, target)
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
        "schema_version": 1,
        "mode": mode,
        "timestamp": utc_now().isoformat(),
        "runtime_version": __version__,
        "source": "DEVICE_PREFLIGHT",
        "status": "BLOCKED",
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
            report["status"] = "DEVICE_PREFLIGHT"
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
            report["status"] = "DEVICE_PREFLIGHT"
            report["not_run"].append({"item": "ACTIVE_VALIDATION", "reason": "Read-only discovery/preflight command"})
        elif args.mode == "run":
            run_live(service, report, args.serial, args.package, args.candidate_id, args.activity, args.intent_type)
            report["source"] = "DEVICE_LIVE"
            report["status"] = "DEVICE_LIVE" if report["tests"] and report["tests"][0]["status"] == "DEVICE_LIVE" else report["tests"][0]["status"]
        elif args.mode == "status":
            if not args.validation_id:
                raise Blocked("status requires --validation-id")
            response = service.active_validation.get_status(args.validation_id)
            report["validation"] = response.model_dump(mode="json")
            report["source"] = "DEVICE_PREFLIGHT"
            report["status"] = response.execution.execution_status.value
        else:
            if not args.validation_id:
                raise Blocked("cancel requires --validation-id")
            response = service.active_validation.cancel(args.validation_id)
            report["validation"] = response.model_dump(mode="json")
            report["status"] = response.execution.execution_status.value
    except (Blocked, RuntimeEngineError, OSError, subprocess.SubprocessError, ValueError, EOFError, KeyboardInterrupt) as exc:
        report["status"] = "BLOCKED"
        report["reason"] = str(exc) if isinstance(exc, Blocked) else getattr(exc, "error_code", type(exc).__name__)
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

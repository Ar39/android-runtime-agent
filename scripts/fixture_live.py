"""Private Android fixture QA. Preflight is read-only; no shell or script inputs."""

import argparse
from datetime import timedelta
from getpass import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from uuid import uuid4

from android_runtime import __version__
from android_runtime.active.models import ActiveApprovalRequest, ActiveAuthorizationRequest, ActiveValidationPrepareRequest
from android_runtime.active.operator import TrustedOperatorConsole
from android_runtime.adapters.adb_adapter import ADBAdapter
from android_runtime.adapters.frida_adapter import FridaAdapter
from android_runtime.config import RuntimeConfig
from android_runtime.errors import RuntimeEngineError
from android_runtime.intents.fixture import APK, EXPLICIT, LINK, PACKAGE, build_metadata
from android_runtime.models import utc_now
from android_runtime.service import RuntimeService
from android_runtime.tasks.models import RuntimeTask, TaskTarget


class Blocked(Exception):
    pass


def select_device(devices, serial):
    if not serial and len(devices) != 1:
        raise Blocked("Specify --serial for exactly one connected device")
    ready = [item.serial for item in devices if item.state == "device" and (not serial or item.serial == serial)]
    if len(ready) != 1:
        raise Blocked("Selected device is missing, ambiguous, offline or unauthorized")
    return ready[0]


def sdk_tools():
    root = Path(os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or Path.home() / "Library/Android/sdk")
    tools = root / "build-tools/34.0.0"
    if not all(path.is_file() for path in (root / "platforms/android-34/android.jar", tools / "aapt", tools / "apksigner")):
        raise Blocked("Android SDK platform 34 / build-tools 34.0.0 not found")
    return tools


def verify_apk(tools):
    metadata = build_metadata()
    subprocess.run([tools / "apksigner", "verify", APK], timeout=25, check=True, capture_output=True)
    output = subprocess.run([tools / "aapt", "dump", "badging", APK], timeout=15, check=True,
                            text=True, capture_output=True).stdout
    if (not output.startswith(f"package: name='{PACKAGE}' versionCode='3' versionName='3.0'")
            or f"launchable-activity: name='{PACKAGE}.SelfTest'" not in output
            or re.search(r"^uses-permission", output, re.MULTILINE)):
        raise Blocked("Unexpected APK identity, launcher or permissions")
    return metadata


def preflight(service, report, serial, install_hash=None):
    adb = service.adb
    serial = select_device(adb.list_devices(), serial)
    device = adb.get_device_info(serial)
    status = service.frida.get_device_frida_version(serial)
    installed = PACKAGE in adb.list_installed_packages(serial)
    report.update(device_serial=serial, model=device.model, android_version=device.android_version, sdk=device.sdk,
                  installed=installed, frida_client=status.client_version, frida_server=status.server_version,
                  server_reachable=status.server_reachable, compatible=status.compatible)
    reasons = []
    if device.state != "device" or not device.sdk or device.sdk < 23 or not device.android_version:
        reasons.append("Device SDK unavailable or unsupported")
    if not status.server_reachable or not status.client_available or status.compatible is False:
        reasons.append("Frida unavailable or incompatible")
    try:
        tools = sdk_tools()
        report["build"] = verify_apk(tools)
        report["apk_sha256"] = report["build"]["sha256"]
    except (Blocked, RuntimeEngineError) as exc:
        reasons.append(str(exc) if isinstance(exc, Blocked) else exc.error_code)
    if install_hash is not None:
        if reasons or installed or install_hash != report["apk_sha256"]:
            raise Blocked("Install refused: existing package, unavailable prerequisites or wrong APK SHA-256")
        print(json.dumps(report, indent=2), file=sys.stderr, flush=True)
        subprocess.run([adb.executable, "-s", serial, "install", "-R", str(APK)], check=True,
                       capture_output=True, timeout=90, stdin=subprocess.DEVNULL)
        installed = PACKAGE in adb.list_installed_packages(serial)
        report["installed"] = installed
    if not installed:
        reasons.append("Fixture package not installed")
    else:
        report["installed_sha256"] = adb.fixture_apk_hash(serial)
        dump = adb.dump_package(serial, PACKAGE, all_components=False, detailed_filters=False)
        version = re.search(r"(?m)^\s*versionName=(\S+)", dump)
        report["fixture_version"] = version.group(1) if version else None
        if (report["installed_sha256"] != report["apk_sha256"] or report["fixture_version"] != "3.0"
                or not re.search(r"(?m)^\s*versionCode=3\b", dump)):
            reasons.append("Installed APK identity mismatch")
        if not reasons and install_hash is None:
            app = service.inspector.resolve_target(serial, PACKAGE)
            report.update(process_name=app.process_name, pid=app.pid, process_identity=app.process_identity)
            if app.process_name != PACKAGE or not app.process_identity or not app.foreground:
                reasons.append("Open the fixture SelfTest in foreground; verified process required")
    if reasons:
        raise Blocked("; ".join(reasons))
    return serial


def prerequisite(service, session, target, kind, **parameters):
    task = RuntimeTask(task_type=kind, session_id=session.session_id, target=target, parameters=parameters)
    service.tasks.submit_task(task)
    result = service.tasks.wait_task(task.task_id)
    if result is None:
        service.tasks.cancel_task(task.task_id)
        raise Blocked(f"{kind} timed out")
    if result.status != "SUCCEEDED":
        reason = result.errors[-1].error_code if result.errors else result.status.value
        raise Blocked(f"{kind}: {reason}")
    return result


def prepare(service, session, target, component):
    surface = prerequisite(service, session, target, "INTENT_SURFACE_DISCOVERY", component_types=["ACTIVITY"])
    print(f"During the next 15s tap the {'Link' if component == LINK else 'Explicit'} observation sample once.",
          file=sys.stderr, flush=True)
    observation = prerequisite(service, session, target, "INTENT_RUNTIME_OBSERVATION", surface_task_id=surface.task_id,
                               capture_values=True, include_current_state=False, include_service=False,
                               include_broadcast=False, observation_window_seconds=15)
    analysis = prerequisite(service, session, target, "INTENT_CANDIDATE_ANALYSIS",
                            surface_task_ids=[surface.task_id], observation_task_ids=[observation.task_id])
    eligible = [plan for candidate in analysis.result["candidates"] for plan in analysis.result["validation_plans"]
                if candidate["component_name"] == component and plan["candidate_id"] == candidate["candidate_id"]
                and plan["status"] == "READY"]
    if len(eligible) != 1:
        raise Blocked(f"No unique READY fixture plan: {analysis.task_id}")
    plan = eligible[0]
    return service.active_validation.prepare(ActiveValidationPrepareRequest(
        analysis_task_id=analysis.task_id, candidate_id=plan["candidate_id"], validation_plan_id=plan["plan_id"],
        validation_type="INTENT_DELIVERY_PROBE")).validation


def authorize(engine, console, validation_id):
    expiry = utc_now() + timedelta(minutes=5)
    view = engine.request_approval(validation_id, ActiveApprovalRequest(expires_at=expiry))
    console.approve(view.approval_request_id)
    return engine.authorize(validation_id, ActiveAuthorizationRequest(
        level="ACTIVE_VALIDATION", allowed_capabilities=["INTENT_DELIVERY_PROBE"], expires_at=expiry,
        approval_token=getpass("Enter the one-time token from the operator TTY: "))).validation


def verify_receipt(intent, code):
    if not re.fullmatch(r"[0-9a-f]{12}", code) or not intent.receipt_hash or not intent.fixture_event_id:
        raise Blocked("Missing fixture receipt")
    digest = hashlib.sha256(f"{intent.dispatch_id}:{intent.fixture_event_id}:{code}".encode()).hexdigest()
    if not hmac.compare_digest(digest, intent.receipt_hash):
        raise Blocked("Phone receipt does not match this dispatch and fixture event")


def live_evidence(service, session, record, response, component):
    execution = response.execution
    intent = execution.intent
    if (type(service.adb) is not ADBAdapter or type(service.frida) is not FridaAdapter
            or service.devices.frida is not service.frida or service.devices.adb is not service.adb):
        raise Blocked("Simulated adapters cannot produce live evidence")
    if (not intent or not record.authorization or record.authorization.approval_provenance != "TRUSTED_OPERATOR_CONSOLE"
            or execution.execution_status != "COMPLETED" or execution.task_status != "SUCCEEDED"
            or execution.script_status != "SCRIPT_COMPLETED" or execution.evidence_chain_status != "COMPLETE"
            or execution.operation_may_still_be_running or intent.observation_status != "HANDLED"
            or intent.dispatch_status != "SENT" or len(intent.events) != 3 or not intent.handled_ms
            or execution.validation_id != record.validation_id or execution.execution_id != record.execution_id
            or execution.task_id != record.runtime_task_id or execution.session_id != session.session_id
            or execution.script_hash != record.script_artifact.script_hash or not record.intent
            or any(getattr(intent, key) != value for key, value in record.intent.model_dump().items())
            or component != intent.component or intent.resolver_required != (component == LINK)
            or intent.resolved_component != (LINK if component == LINK else None)):
        raise Blocked("INSUFFICIENT_EVIDENCE: missing or inconsistent governed completion")
    current = service.tasks.validator.validate_attached_target(session.session_id, record.target)
    handle = service.devices.get_script_runtime_status(execution.execution_id)
    raw = service.script_evidence.get_evidence(execution.execution_id)
    archived = service.script_evidence.read_execution_source(execution.execution_id)
    if (current.frida_attachment_id != session.frida_attachment_id or handle.attachment_id != session.frida_attachment_id
            or not handle.destroyed or handle.execution_id != execution.execution_id
            or service.adb.fixture_apk_hash(current.device_serial) != intent.apk_sha256
            or raw.script_hash != execution.script_hash or raw.execution_id != execution.execution_id
            or raw.execution_source_hash != hashlib.sha256(archived.encode()).hexdigest()
            or service.script_evidence.read_source(execution.execution_id) != record.script_artifact.source
            or not execution.started_at or not execution.finished_at or not intent.dispatched_at or not intent.observed_at
            or not execution.started_at <= intent.dispatched_at <= intent.observed_at <= execution.finished_at):
        raise Blocked("Live attachment or archived artifact mismatch")
    verify_receipt(intent, getpass("Enter the 12-character HANDLED receipt shown on the phone: ").strip())
    return dict(validation_id=record.validation_id, task_id=execution.task_id, execution_id=execution.execution_id,
                dispatch_id=intent.dispatch_id, target_id=intent.target_id, **record.target.model_dump(),
                session_id=session.session_id, attachment_id=handle.attachment_id, apk_sha256=intent.apk_sha256,
                candidate_id=record.candidate_id, validation_plan_id=record.validation_plan_id,
                script_artifact_id=record.script_artifact.artifact_id, script_hash=execution.script_hash,
                execution_source_hash=raw.execution_source_hash, intent_type="IMPLICIT" if component == LINK else "EXPLICIT",
                action=intent.action, categories=intent.categories, data_uri=intent.data_uri, expected_component=component,
                resolved_component=intent.resolved_component, component_specified=not intent.resolver_required,
                dispatch_timestamp=intent.device_dispatch_ms, receive_timestamp=intent.received_ms,
                handling_timestamp=intent.handled_ms, processing_timestamp=intent.processing_ms, device_time_unit="unix_ms",
                delivery_status=intent.observation_status, fixture_event_id=intent.fixture_event_id,
                evidence_timestamp=utc_now().isoformat(), evidence_source="FIXTURE_OBSERVED", collection="worker+phone_receipt",
                integrity_status="VERIFIED", evidence_refs=execution.evidence_refs, security_outcome="NOT_EVALUATED",
                business_outcome_verified=False)


def run_tests(service, report, serial):
    if not sys.stdin.isatty():
        raise Blocked("Real operator controlling TTY required")
    engine = service.active_validation
    session = service.sessions.create_session(serial, PACKAGE, report["pid"])
    target = TaskTarget(**{key: getattr(session, key) for key in TaskTarget.model_fields})
    if target.process_identity != report["process_identity"] or target.process_name != PACKAGE:
        raise Blocked("Process changed since preflight")
    session = service.sessions.attach_session(session.session_id)
    console = TrustedOperatorConsole.from_controlling_tty(engine.store)
    try:
        console.attach()
        for name, component in (("test_a", EXPLICIT), ("test_b", LINK)):
            item = report[name]
            item.update(status="BLOCKED", reason="No verified completion")
            record = prepare(service, session, target, component)
            item.update(validation_id=record.validation_id, task_id=record.runtime_task_id)
            if record.intent.apk_sha256 != report["apk_sha256"] or record.target != target:
                raise Blocked("Build or target changed after preflight")
            authorize(engine, console, record.validation_id)
            record = engine.submit(record.validation_id).validation
            if not service.tasks.wait_task(record.runtime_task_id, timeout=15):
                engine.cancel(record.validation_id)
                raise Blocked("Worker timeout")
            response = engine.get_status(record.validation_id)
            item.update(execution_id=response.execution.execution_id, evidence_refs=response.execution.evidence_refs,
                        delivery_status=response.execution.intent.observation_status,
                        dispatch_status=response.execution.intent.dispatch_status)
            if response.execution.failure_reason:
                item["status"] = "FAIL"
                raise Blocked(response.execution.failure_reason)
            evidence = live_evidence(service, session, record, response, component)
            if name == "test_b" and report["test_a"]["evidence"]["fixture_event_id"] == evidence["fixture_event_id"]:
                raise Blocked("Replayed fixture event")
            item.update(status="PASS", evidence=evidence, reason=None)
    finally:
        console.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("preflight", "install", "run"), nargs="?", default="preflight")
    parser.add_argument("--serial")
    parser.add_argument("--sha256")
    args = parser.parse_args()
    if args.mode != "preflight" and not args.serial:
        parser.error("--serial required for install/run")
    if (args.mode == "install") != bool(args.sha256):
        parser.error("--sha256 required only for install")
    directory = Path("artifacts/fixture-live") / uuid4().hex
    directory.mkdir(mode=0o700, parents=True)
    report = dict(source="DEVICE_LIVE", mode=args.mode, timestamp=utc_now().isoformat(), runtime_version=__version__,
                  package_name=PACKAGE, fixture_version=None, process_name=None, pid=None, apk_sha256=None,
                  preflight="BLOCKED", test_a={"status": "NOT_RUN"}, test_b={"status": "NOT_RUN"},
                  status="BLOCKED", archive=str(directory))
    config = RuntimeConfig()
    config.sessions.state_file = str(directory / "sessions.json")
    config.tasks.state_dir = str(directory / "tasks")
    service = RuntimeService(config)
    try:
        serial = preflight(service, report, args.serial, args.sha256)
        report["preflight"] = "PASS"
        if args.mode == "run":
            print(json.dumps(report, indent=2), file=sys.stderr, flush=True)
            run_tests(service, report, serial)
        report["status"] = "PASS" if args.mode == "run" else "NOT_RUN"
    except (Blocked, RuntimeEngineError, OSError, subprocess.SubprocessError, ValueError, EOFError, KeyboardInterrupt) as exc:
        reason = str(exc) if isinstance(exc, Blocked) else getattr(exc, "error_code", type(exc).__name__)
        report["reason"] = reason
        if args.mode == "run":
            current = report["test_b"] if report["test_a"]["status"] == "PASS" else report["test_a"]
            current.update(status="FAIL" if current["status"] == "FAIL" else "BLOCKED", reason=reason)
            report["status"] = current["status"]
            if current is report["test_a"]:
                report["test_b"]["reason"] = "Requires Test A PASS in this session"
    finally:
        service.shutdown()
        output = json.dumps(report, indent=2, ensure_ascii=False)
        (directory / "result.json").write_text(output + "\n", encoding="utf-8")
        print(output)
    return 0 if report["status"] in {"PASS", "NOT_RUN"} else 2


if __name__ == "__main__":
    sys.exit(main())

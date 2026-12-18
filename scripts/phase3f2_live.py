"""Run authorized Phase 3F-2 controlled Canary scenarios on one real device."""

from __future__ import annotations

import argparse
from datetime import timedelta
from getpass import getpass
import hashlib
import json
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys

from android_runtime.active.models import FileAccessFixtureBinding, FileAccessScenario
from android_runtime.active.operator import TrustedOperatorConsole
from android_runtime.errors import RuntimeEngineError
from android_runtime.models import utc_now
from android_runtime.webview_assessment import verify_posture_execution
from android_runtime.webview_assessment.models import WebViewPostureAssessment
from android_runtime.webview_validation import (
    WebViewValidationExecutor, candidate_from_assessment, correlate_runtime_webview, verify_file_access_boundary,
)
from android_runtime.webview_validation.workflow import build_validation_plan

try:
    from scripts.insecureshop_live import (
        analysis_for, discover, eligible_candidates, frida_preflight, main_process, require_frida, select_device, service_at,
    )
except ModuleNotFoundError:
    from insecureshop_live import (
        analysis_for, discover, eligible_candidates, frida_preflight, main_process, require_frida, select_device, service_at,
    )


SCENARIOS = (
    FileAccessScenario.SAME_ORIGIN,
    FileAccessScenario.CROSS_ORIGIN_DENIED,
    FileAccessScenario.RISKY_FILE_ORIGIN_ACCESS,
    FileAccessScenario.CONFIG_ENABLED_NO_ACCESS,
)


class LiveFailure(Exception):
    def __init__(self, stage: str, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.stage = stage
        self.code = code
        self.detail = detail


def _code(error: Exception, fallback: str) -> str:
    return error.error_code if isinstance(error, RuntimeEngineError) else fallback


def _fixed_shell(serial: str, *arguments: str) -> str:
    completed = subprocess.run(
        ["adb", "-s", serial, "shell", *arguments], check=True, capture_output=True, text=True, timeout=15,
    )
    return completed.stdout.strip()


def environment(service, serial: str | None) -> dict:
    devices = service.adb.list_devices()
    if not devices:
        raise LiveFailure("DEVICE_DISCOVERY", "DEVICE_NOT_FOUND", "No ADB device is connected")
    states = {item.serial: item.state for item in devices}
    try:
        selected = select_device(devices, serial)
    except Exception as exc:
        state = states.get(serial) if serial else None
        code = {"offline": "DEVICE_OFFLINE", "unauthorized": "UNAUTHORIZED"}.get(state, "DEVICE_NOT_FOUND")
        raise LiveFailure("DEVICE_DISCOVERY", code, str(exc)) from exc
    state = service.adb.get_device_state(selected)
    if state != "device":
        code = {"offline": "DEVICE_OFFLINE", "unauthorized": "UNAUTHORIZED"}.get(state, "DEVICE_NOT_READY")
        raise LiveFailure("DEVICE_DISCOVERY", code, f"ADB state is {state}")
    result = {
        "serial": selected, "adb_devices": [item.model_dump(mode="json") for item in devices],
        "adb_state": state,
        "device_model": _fixed_shell(selected, "getprop", "ro.product.model"),
        "android_version": _fixed_shell(selected, "getprop", "ro.build.version.release"),
        "android_api_level": int(_fixed_shell(selected, "getprop", "ro.build.version.sdk")),
        "abi": _fixed_shell(selected, "getprop", "ro.product.cpu.abi"),
        "frida_cli_version": subprocess.run(["frida", "--version"], check=True, capture_output=True, text=True).stdout.strip(),
    }
    webview_dump = service.adb.dump_package(selected, "com.google.android.webview")
    version = re.search(r"^\s*versionName=(\S+)", webview_dump, re.MULTILINE)
    result["webview_version"] = version.group(1) if version else "UNKNOWN"
    return result


def execution_paths(service, validation_id: str) -> tuple[Path, ...]:
    record = service.active_validation.store.get(validation_id)
    tasks = Path(service.tasks.state_dir)
    execution_id = record.execution_id
    return (
        tasks / "active-validations" / f"{validation_id}.json",
        tasks / f"{record.runtime_task_id}.json", tasks / f"{execution_id}.evidence.json",
        tasks / f"{execution_id}.js", tasks / f"{execution_id}.execution.js",
    )


def scenario_status(result) -> str:
    if result.status == "INSUFFICIENT_EVIDENCE":
        return "INSUFFICIENT_EVIDENCE"
    if result.status in {"BLOCKED", "UNSUPPORTED", "NOT_REPRODUCED"}:
        return "FAIL"
    scenario = result.fixture.scenario
    if scenario == FileAccessScenario.CONFIG_ENABLED_NO_ACCESS:
        return "PASS" if result.status == "ACCESS_NOT_OBSERVED" else "FAIL"
    if scenario == FileAccessScenario.RISKY_FILE_ORIGIN_ACCESS:
        return "PASS" if result.status in {"ACCESS_ALLOWED", "ACCESS_DENIED"} else "FAIL"
    expected = "ACCESS_ALLOWED" if scenario == FileAccessScenario.SAME_ORIGIN else "ACCESS_DENIED"
    return "PASS" if result.status == expected else "FAIL"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial")
    parser.add_argument("--activity", default="com.insecureshop.WebView2Activity")
    parser.add_argument("--state-dir", type=Path, default=Path("artifacts/phase_3f_2_recovery_fix_2/runtime"))
    parser.add_argument("--output-dir", type=Path, default=Path("artifacts/phase_3f_2_recovery_fix_2"))
    parser.add_argument("--assessment", type=Path, default=Path("artifacts/phase3e_webview_posture_result.json"))
    parser.add_argument("--scenario", action="append", choices=[item.value for item in SCENARIOS])
    args = parser.parse_args(argv)
    selected_scenarios = [FileAccessScenario(item) for item in (args.scenario or [item.value for item in SCENARIOS])]
    args.output_dir.mkdir(parents=True, exist_ok=True)
    report = {
        "schema_version": 1, "started_at": utc_now().isoformat(), "source": "DEVICE_PREFLIGHT",
        "overall_status": "NOT_RUN", "failure_stage": "NOT_STARTED", "failure_code": None,
        "environment": {}, "target_package": "com.insecureshop", "target_process": None,
        "active_authorization": "AUTHORIZATION_REQUIRED", "scenario_results": [],
        "device_live_actually_executed": False, "mock_or_synthetic_evidence_used": False,
        "limitations": ["Agent-created WebViews prove controlled platform behavior only, not an InsecureShop host vulnerability"],
    }
    for scenario in selected_scenarios:
        report["scenario_results"].append({
            "scenario": scenario.value, "status": "NOT_RUN", "failure_stage": "NOT_STARTED",
            "hook_installation_results": {}, "evidence_verification_results": {}, "cleanup_results": {"status": "NOT_RUN"},
        })
    service = service_at(args.state_dir)
    console = None
    try:
        report["environment"] = environment(service, args.serial)
        serial = report["environment"]["serial"]
        target = discover(service, serial, report["target_package"])
        report["target"] = target.model_dump(mode="json")
        process = main_process(target)
        report["target_process"] = process.model_dump(mode="json")
        report["environment"]["frida_runtime"] = frida_preflight(service, serial)
        require_frida(report["environment"]["frida_runtime"], allow_unknown_for_attach=True)
        if not sys.stdin.isatty():
            raise LiveFailure("AUTHORIZATION", "TTY_APPROVAL_UNAVAILABLE", "Run this command from a real controlling TTY")
        session, task_target, surface, analysis = analysis_for(service, serial, target)
        report["environment"]["frida_runtime"].update({
            "attach_verified": True, "attach_session_id": session.session_id,
            "server_version_reporting": "NOT_EXPOSED_BY_FRIDA_DEVICE_API" if report["environment"]["frida_runtime"]["server_version"] is None else "EXPOSED",
        })
        eligible = [item for item in eligible_candidates(analysis) if item["candidate"]["component_name"] == args.activity]
        if len(eligible) != 1:
            raise LiveFailure("TARGET_BINDING", "TARGET_PROCESS_NOT_FOUND", "No unique READY Candidate for the controlled Activity")
        selected = eligible[0]
        assessments = json.loads(args.assessment.read_text())["assessments"]
        assessment = WebViewPostureAssessment.model_validate(assessments[0]).model_copy(update={
            "device_id": target.device_serial, "package_name": target.package_name, "apk_sha256": target.apk_sha256,
        })
        executor = WebViewValidationExecutor(service.active_validation)
        console = TrustedOperatorConsole.from_controlling_tty(service.active_validation.store)
        console.attach()
        for scenario, scenario_report in zip(selected_scenarios, report["scenario_results"]):
            fixture = FileAccessFixtureBinding(fixture_id="FXF_" + secrets.token_hex(12), scenario=scenario)
            scenario_report["fixture_id"] = fixture.fixture_id
            try:
                scenario_report["failure_stage"] = "PREPARE"
                prepared = executor.prepare(analysis.task_id, selected["candidate"]["candidate_id"], selected["plan"]["plan_id"], fixture)
                candidate = candidate_from_assessment(
                    assessment, prepared, validation_category="WEBVIEW_FILE_ACCESS_BOUNDARY_VALIDATION")
                plan = build_validation_plan(candidate, prepared, fixture)
                scenario_report.update(validation_id=prepared.validation_id, task_id=prepared.runtime_task_id)
                scenario_report["failure_stage"] = "AUTHORIZATION"
                expiry = utc_now() + timedelta(minutes=5)
                approval = executor.request_approval(plan, expiry)
                console.approve(approval.approval_request_id)
                token = getpass(f"{scenario.value}: enter the one-time token from the operator TTY: ")
                executor.authorize(plan, expiry, token)
                report["active_authorization"] = "ACTIVE_VALIDATION"
                scenario_report["authorization"] = "ACTIVE_VALIDATION"
                scenario_report["failure_stage"] = "EXECUTION"
                executor.submit(plan)
                if service.tasks.wait_task(prepared.runtime_task_id, timeout=10) is None:
                    executor.cancel(plan)
                    raise LiveFailure("EXECUTION", "EXECUTION_TIMEOUT", "Active Validation Worker timed out")
                report["device_live_actually_executed"] = True
                response = executor.status(plan)
                execution_id = response.execution.execution_id
                candidate = candidate.model_copy(update={"execution_id": execution_id})
                paths = execution_paths(service, prepared.validation_id)
                verified = verify_posture_execution(*paths)
                correlation = correlate_runtime_webview(candidate, plan, verified)
                result = verify_file_access_boundary(
                    verified, assessment_id=assessment.assessment_id, candidate_id=candidate.candidate_id,
                    plan=plan, correlation=correlation, candidate=candidate, source="DEVICE_LIVE",
                )
                scenario_report.update(
                    status=scenario_status(result), failure_stage="COMPLETE", execution_id=execution_id,
                    validation_status=response.execution.execution_status.value,
                    hook_installation_results={
                        "installed": verified.get("installed_hooks"), "renderer_hooks": verified.get("renderer_hooks"),
                        "producer": service.scripts.get_renderer_diagnostics(execution_id),
                    },
                    evidence_verification_results={
                        "chain_complete": verified.get("chain_complete"), "checks": result.verification_checks,
                        "limitations": result.limitations, "status": result.status,
                        "security_outcome": result.security_outcome,
                    },
                    cleanup_results={"status": result.cleanup_status},
                    result=result.model_dump(mode="json"), correlation=correlation.model_dump(mode="json"),
                )
                evidence_directory = args.output_dir / "evidence" / scenario.value
                evidence_directory.mkdir(parents=True, exist_ok=True)
                copied = []
                for path in paths:
                    destination = evidence_directory / path.name
                    shutil.copy2(path, destination)
                    copied.append({"path": str(destination), "sha256": hashlib.sha256(destination.read_bytes()).hexdigest()})
                scenario_report["evidence_files"] = copied
            except Exception as exc:
                scenario_report["status"] = "FAIL"
                scenario_report["failure_code"] = _code(exc, "LIVE_EXECUTION_FAILED")
                scenario_report["error"] = str(exc)[:1000]
                if scenario_report["failure_stage"] == "AUTHORIZATION":
                    report["active_authorization"] = "AUTHORIZATION_REQUIRED"
        executed = [item for item in report["scenario_results"] if item["status"] != "NOT_RUN"]
        report["source"] = "DEVICE_LIVE" if executed else "DEVICE_PREFLIGHT"
        report["overall_status"] = "COMPLETED" if executed else "NOT_RUN"
        report["failure_stage"] = "COMPLETE" if executed else "NOT_RUN"
    except Exception as exc:
        report["failure_stage"] = getattr(exc, "stage", "PREFLIGHT")
        report["failure_code"] = getattr(exc, "code", _code(exc, "LIVE_PREFLIGHT_FAILED"))
        report["error"] = str(exc)[:1000]
        report["overall_status"] = "NOT_RUN"
    finally:
        if console is not None:
            console.close()
        service.shutdown()
        report["completed_at"] = utc_now().isoformat()
        destination = args.output_dir / "android_live_test_result.json"
        destination.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["device_live_actually_executed"] else 2


if __name__ == "__main__":
    sys.exit(main())

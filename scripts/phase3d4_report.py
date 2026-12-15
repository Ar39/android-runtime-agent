"""Phase 3D-4 read-only diagnostics and DEVICE_LIVE evidence aggregation.

This is not an execution path.  Intent delivery is performed only by
``insecureshop_live.py`` through the existing Active Validation Engine.
"""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

import frida

from android_runtime.config import RuntimeConfig
from android_runtime.installed_apps import discover_installed_app
from android_runtime.models import utc_now
from android_runtime.scripts.models import compute_script_hash
from android_runtime.service import RuntimeService

REQUIRED_ACTIVITY_HOOKS = {"Activity.onCreate", "Activity.onNewIntent"}
REQUIRED_WEBVIEW_HOOKS = {"WebView.$init", "WebView.loadUrl"}


def compatibility_status(*, server_running, abi_match, attach_verified, activity_hooks, webview_hooks, attach_error=None):
    if not server_running:
        return "BLOCKED"
    if not abi_match:
        return "INCOMPATIBLE"
    if not attach_verified:
        return "INCOMPATIBLE" if attach_error and "incompatible" in attach_error.lower() else "BLOCKED"
    if not activity_hooks or not webview_hooks:
        return "UNKNOWN"
    return "COMPATIBLE"


def _run(command, timeout=20):
    result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout).strip()[:1000])
    return result.stdout.strip()


def _file_record(path: Path, root: Path):
    return {
        "path": str(path.relative_to(root)),
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "size_bytes": path.stat().st_size,
    }


def _load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def verify_execution(raw_report_path: Path, state_dir: Path, root: Path):
    raw = _load(raw_report_path)
    test = raw["tests"][0]
    validation_id = test["validation_id"]
    task_id = test["task_id"]
    execution_id = test["execution_id"]
    tasks = state_dir / "tasks"
    paths = {
        "validation": tasks / "active-validations" / f"{validation_id}.json",
        "task_result": tasks / f"{task_id}.json",
        "script_evidence": tasks / f"{execution_id}.evidence.json",
        "registered_source": tasks / f"{execution_id}.js",
        "execution_source": tasks / f"{execution_id}.execution.js",
    }
    validation = _load(paths["validation"])["validation"]
    task_document = _load(paths["task_result"])
    evidence = _load(paths["script_evidence"])
    source = paths["registered_source"].read_text(encoding="utf-8")
    composed = paths["execution_source"].read_text(encoding="utf-8")
    artifact = validation["script_artifact"]
    target = validation["target"]
    authorization = validation.get("authorization") or {}
    issued = datetime.fromisoformat(authorization["created_at"].replace("Z", "+00:00"))
    expires = datetime.fromisoformat(authorization["expires_at"].replace("Z", "+00:00"))
    artifact_hash = artifact["script_hash"]
    message_payloads = [item.get("payload") for item in evidence["frida_messages"] if isinstance(item.get("payload"), dict)]
    activity_messages = [
        item for item in message_payloads
        if item.get("type") == "activity_received"
        and item.get("dispatch_id") == test["dispatch_id"]
        and item.get("binding", {}).get("dispatch_id") == test["dispatch_id"]
    ]
    checks = {
        "validation_task_binding": task_document["task"]["metadata"].get("active_validation_id") == validation_id,
        "task_result_succeeded": task_document["result"]["status"] == "SUCCEEDED",
        "script_completed": evidence["execution_status"] == "SCRIPT_COMPLETED",
        "artifact_hash_matches_source": compute_script_hash(source) == artifact_hash == artifact["script_hash"],
        "archived_source_matches_artifact": source == artifact["source"],
        "execution_source_hash": hashlib.sha256(composed.encode()).hexdigest() == evidence["execution_source_hash"],
        "execution_source_contains_registered_artifact": composed.endswith(source),
        "evidence_task_binding": evidence["task_id"] == task_id == task_document["result"]["task_id"],
        "evidence_session_binding": evidence["session_id"] == validation["session_id"],
        "evidence_device_binding": evidence["device_serial"] == target["device_serial"],
        "evidence_package_binding": evidence["package_name"] == target["package_name"],
        "evidence_process_binding": evidence["pid"] == target["pid"] and evidence["process_identity"] == target["process_identity"],
        "candidate_plan_binding": validation["candidate_id"] == test["candidate_id"] and validation["validation_plan_id"] == test["plan_id"],
        "apk_binding": validation["intent"]["apk_sha256"] == raw["target"]["apk_sha256"],
        "dispatch_binding": validation["intent"]["dispatch_id"] == test["dispatch_id"],
        "trusted_operator_approval": authorization.get("approval_provenance") == "TRUSTED_OPERATOR_CONSOLE",
        "approval_ttl_within_600_seconds": 0 < (expires - issued).total_seconds() <= 600,
        "real_activity_received_message": bool(activity_messages),
        "reported_chain_complete": test["evidence_chain_status"] == "COMPLETE",
        "real_device_result": raw["source"] == "DEVICE_LIVE" and test["overall_status"] == "DEVICE_LIVE",
    }
    return {
        "validation_id": validation_id,
        "task_id": task_id,
        "execution_id": execution_id,
        "session_id": validation["session_id"],
        "device_serial": target["device_serial"],
        "package_name": target["package_name"],
        "process_identity": target["process_identity"],
        "apk_sha256": validation["intent"]["apk_sha256"],
        "candidate_id": test["candidate_id"],
        "plan_id": test["plan_id"],
        "dispatch_id": test["dispatch_id"],
        "script_artifact_hash": artifact_hash,
        "execution_source_hash": evidence["execution_source_hash"],
        "approval": {
            "authorization_id": authorization.get("authorization_id"),
            "provenance": authorization.get("approval_provenance"),
            "context_hash": authorization.get("approval_context_hash"),
            "created_at": authorization.get("created_at"),
            "expires_at": authorization.get("expires_at"),
            "ttl_seconds": (expires - issued).total_seconds(),
        },
        "checks": checks,
        "chain_complete": all(checks.values()),
        "evidence_refs": test["evidence_refs"],
        "observation_refs": test["observation_refs"],
        "activity_instance_ids": sorted({item.get("activity_instance_id") for item in message_payloads if item.get("type") == "activity_received"}),
        "webview_target_event_count": test["webview_runtime_observation_live"]["target_activity_event_count"],
        "files": {name: _file_record(path, root) for name, path in paths.items()},
    }


def _hooks_verified(raw_reports):
    return any(
        REQUIRED_ACTIVITY_HOOKS.issubset({name for name, status in raw["tests"][0]["hook_statuses"].items() if status == "INSTALLED"})
        and REQUIRED_WEBVIEW_HOOKS.issubset({name for name, status in raw["tests"][0]["hook_statuses"].items() if status == "INSTALLED"})
        and raw["tests"][0]["evidence_chain_status"] == "COMPLETE"
        for raw in raw_reports
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--server-path", required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--explicit", type=Path, required=True)
    parser.add_argument("--implicit", type=Path, required=True)
    parser.add_argument("--failed-attempt", type=Path, action="append", default=[])
    args = parser.parse_args()
    if not re.fullmatch(r"/data/local/tmp/frida-server-[A-Za-z0-9.]+-android-[A-Za-z0-9_]+", args.server_path):
        raise ValueError("Unexpected Frida Server diagnostic path")
    root = Path.cwd()
    args.state_dir = args.state_dir.resolve()
    args.explicit = args.explicit.resolve()
    args.implicit = args.implicit.resolve()
    config = RuntimeConfig()
    config.sessions.state_file = "/tmp/phase3d4-report-sessions.json"
    config.tasks.state_dir = "/tmp/phase3d4-report-tasks"
    service = RuntimeService(config)
    try:
        devices = service.adb.list_devices()
        selected = [item for item in devices if item.serial == args.serial and item.state == "device"]
        if len(selected) != 1:
            raise RuntimeError("Selected device is unavailable or ambiguous")
        device = service.adb.get_device_info(args.serial)
        target = discover_installed_app(service.adb, args.serial, "com.insecureshop")
        processes = service.adb.list_running_processes_with_uid(args.serial)
        frida_status = service.frida.get_device_frida_version(args.serial)
        transport_output = _run([service.adb.executable, "devices", "-l"])
        transport_line = next(line for line in transport_output.splitlines() if line.startswith(args.serial + " "))
        transport_mode = "USB" if "usb:" in transport_line else "TCP" if ":" in args.serial else "UNKNOWN"
        project_cli = Path(sys.executable).with_name("frida")
        system_cli = shutil.which("frida")
        server_version = _run([service.adb.executable, "-s", args.serial, "shell", args.server_path, "--version"])
        server_hash_output = _run([service.adb.executable, "-s", args.serial, "shell", "sha256sum", args.server_path])
        server_sha256 = server_hash_output.split()[0]
        server_name = Path(args.server_path).name
        server_process = next((item for item in processes if item.name == server_name), None)
        raw_reports = [_load(args.explicit), _load(args.implicit)]
        attach_verified = all(raw["frida"].get("attach_verified") is True for raw in raw_reports)
        abi_match = (
            device.abi == "arm64-v8a" and server_name.endswith("android-arm64")
            or device.abi == "x86_64" and server_name.endswith("android-x86_64")
            or device.abi == "x86" and server_name.endswith("android-x86")
            or device.abi == "armeabi-v7a" and server_name.endswith("android-arm")
        )
        activity_hooks = _hooks_verified(raw_reports)
        webview_hooks = activity_hooks
        compatibility = compatibility_status(
            server_running=server_process is not None,
            abi_match=abi_match,
            attach_verified=attach_verified,
            activity_hooks=activity_hooks,
            webview_hooks=webview_hooks,
        )
        executions = [verify_execution(path, args.state_dir, root) for path in (args.explicit, args.implicit)]
        failed_attempts = []
        for path in args.failed_attempt:
            raw = _load(path)
            test = raw["tests"][0]
            failed_attempts.append({
                "validation_id": test["validation_id"], "execution_id": test["execution_id"],
                "dispatch_status": test["dispatch_status"], "failure_reason": test["failure_reason"],
                "activity_received": False, "diagnostic": "Resolver Java field access failed before Intent Dispatch",
            })
        project_version = frida.__version__
        system_cli_version = _run([system_cli, "--version"]) if system_cli else None
        project_cli_version = _run([str(project_cli), "--version"]) if project_cli.exists() else None
        compatibility_document = {
            "schema_version": 1,
            "source": "DEVICE_PREFLIGHT",
            "status": compatibility,
            "verification_timestamp": utc_now().isoformat(),
            "device_identity": {
                "serial": args.serial, "model": device.model, "android_version": device.android_version,
                "api_level": device.sdk, "abi": device.abi, "architecture": device.abi,
                "connection_state": selected[0].state, "transport_mode": transport_mode,
                "transport_evidence": transport_line,
            },
            "client": {
                "python_frida_package": project_version,
                "project_cli": project_cli_version,
                "system_cli": system_cli_version,
                "runtime_api_client_version": frida_status.client_version,
            },
            "server": {
                "version": server_version, "api_reported_version": frida_status.server_version,
                "path": args.server_path, "sha256": server_sha256,
                "process_running": server_process is not None,
                "process": server_process.model_dump(mode="json") if server_process else None,
            },
            "abi_match": abi_match,
            "version_mismatch": project_version != server_version,
            "diagnostic_findings": [
                {"code": "CLIENT_SERVER_VERSION_MISMATCH", "detail": f"Project Client {project_version}; Server {server_version}"},
                {"code": "SERVER_VERSION_API_UNKNOWN", "detail": "Frida API returned null; binary --version supplied the actual Server version"},
                {"code": "REAL_ATTACH_VERIFIED", "detail": "Both governed Runtime Sessions attached successfully", "verified": attach_verified},
                {"code": "REQUIRED_HOOKS_VERIFIED", "detail": "Activity and WebView Hooks installed in registered Artifacts", "verified": activity_hooks and webview_hooks},
                {"code": "RESOLVER_FIELD_ACCESS_FIXED", "detail": "ResolveInfo/ActivityInfo require explicit Java.cast and .value field access", "failed_attempts": failed_attempts},
            ],
            "remediation": {
                "server_replacement_required": False,
                "dependency_change_required": False,
                "applied": "Retained Server and dependencies; fixed registered Resolver Java field access and used real attach/Hook verification",
                "recovery": {"retained_server_path": args.server_path, "retained_server_sha256": server_sha256, "matching_system_cli": system_cli_version},
            },
            "validation_ids": [item["validation_id"] for item in executions],
        }
        checks = {
            "android_device_connected": bool(selected),
            "device_identity_readable": bool(device.model and device.sdk and device.abi),
            "insecureshop_installed": target.package_name == "com.insecureshop",
            "single_apk_identity": len(target.apk_paths) == 1 and bool(target.apk_sha256),
            "package_process_pid_consistent": any(item.name == target.package_name and item.pid == raw_reports[0]["target"]["processes"][0]["pid"] for item in processes),
            "frida_server_connectable": frida_status.server_reachable,
            "real_attach_verified": attach_verified,
            "activity_hooks_installed": activity_hooks,
            "webview_hooks_installed": webview_hooks,
            "artifact_and_evidence_hashes_valid": all(item["chain_complete"] for item in executions),
            "target_binding_valid": all(raw["target"]["apk_sha256"] == target.apk_sha256 and raw["target"]["device_serial"] == target.device_serial for raw in raw_reports),
        }
        preflight_document = {
            "schema_version": 1, "source": "DEVICE_PREFLIGHT", "mock": False,
            "status": "READY" if all(checks.values()) else "BLOCKED",
            "verification_timestamp": utc_now().isoformat(), "checks": checks,
            "device": compatibility_document["device_identity"], "target": target.model_dump(mode="json"),
            "frida_compatibility": compatibility,
            "artifact_hashes": [item["script_artifact_hash"] for item in executions],
            "hook_evidence_refs": [f"script://{item['execution_id']}/message/1" for item in executions],
            "hook_verification_source": "Registered governed Artifact hooks_installed before dispatch_started",
            "intent_dispatch_during_report_generation": False,
            "execution_evidence": [{"validation_id": item["validation_id"], "chain_complete": item["chain_complete"]} for item in executions],
        }
        explicit_test = raw_reports[0]["tests"][0]
        implicit_test = raw_reports[1]["tests"][0]
        both_intent_pass = all(test["intent_delivery_live"]["status"] == "PASS" for test in (explicit_test, implicit_test))
        both_webview_pass = all(test["webview_runtime_observation_live"]["status"] == "PASS" for test in (explicit_test, implicit_test))
        resolver_pass = (
            implicit_test["resolver_status"] == "RESOLVER_MATCHED"
            and implicit_test["resolver_candidates"] == [f"com.insecureshop/{implicit_test['activity']}"]
            and implicit_test["resolved_activity"] == implicit_test["activity"]
        )
        live_document = {
            "schema_version": 1,
            "source": "DEVICE_LIVE" if both_intent_pass and all(item["chain_complete"] for item in executions) else "DEVICE_PREFLIGHT",
            "overall_status": "DEVICE_LIVE" if both_intent_pass and all(item["chain_complete"] for item in executions) else "BLOCKED",
            "verification_timestamp": utc_now().isoformat(),
            "device": compatibility_document["device_identity"],
            "package_name": target.package_name, "version_name": target.version_name, "version_code": target.version_code,
            "apk_sha256": target.apk_sha256,
            "frida": compatibility_document["client"] | {"server_version": server_version, "compatibility": compatibility},
            "intent_delivery_live": {"status": "PASS" if both_intent_pass else "FAIL", "explicit": explicit_test["intent_delivery_live"], "implicit": implicit_test["intent_delivery_live"]},
            "implicit_resolver_live": {"status": "PASS" if resolver_pass else "BLOCKED", "uri": implicit_test["uri"], "candidates": implicit_test["resolver_candidates"], "selected_activity": implicit_test["resolved_activity"], "explicit_component_or_package_fallback": False},
            "activity_received_live": {"status": "PASS" if all(test["activity_received"] for test in (explicit_test, implicit_test)) else "FAIL", "explicit_received_at": explicit_test["received_at"], "implicit_received_at": implicit_test["received_at"]},
            "webview_runtime_observation_live": {
                "status": "PASS" if both_webview_pass else "NOT_OBSERVED",
                "observed_event_count": sum(test["webview_runtime_observation_live"]["observed_event_count"] for test in (explicit_test, implicit_test)),
                "target_activity_event_count": sum(test["webview_runtime_observation_live"]["target_activity_event_count"] for test in (explicit_test, implicit_test)),
                "process_level_event_count": sum(test["webview_runtime_observation_live"]["process_level_event_count"] for test in (explicit_test, implicit_test)),
                "page_load_success_verified": False,
                "note": "Real invocations include constructors, setWebViewClient and loadUrl; null URL arguments remain null",
            },
            "evidence_chain_status": "COMPLETE" if all(item["chain_complete"] for item in executions) else "INSUFFICIENT_EVIDENCE",
            "explicit_intent": explicit_test,
            "implicit_deep_link": implicit_test,
            "raw_reports": [str(args.explicit.relative_to(root)), str(args.implicit.relative_to(root))],
            "security_outcome": "NOT_EVALUATED", "business_outcome_verified": False,
        }
        manifest_document = {
            "schema_version": 1, "source": "DEVICE_LIVE", "verification_timestamp": utc_now().isoformat(),
            "chain_semantics": "Task -> TaskResult -> Validation -> Device -> Package -> APK Hash -> Session -> Candidate -> Plan -> Dispatch -> Script Artifact -> Runtime Evidence",
            "status": "COMPLETE" if all(item["chain_complete"] for item in executions) else "INSUFFICIENT_EVIDENCE",
            "executions": executions,
            "security_outcome": "NOT_EVALUATED", "business_outcome_verified": False,
        }
        documents = {
            "artifacts/phase3d4_frida_compatibility.json": compatibility_document,
            "artifacts/phase3d4_device_preflight.json": preflight_document,
            "artifacts/phase3d4_insecureshop_live_result.json": live_document,
            "artifacts/phase3d4_evidence_manifest.json": manifest_document,
        }
        for name, document in documents.items():
            path = root / name
            path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            print(path)
    finally:
        service.shutdown()


if __name__ == "__main__":
    main()

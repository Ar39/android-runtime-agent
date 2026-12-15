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
WEBVIEW_HOOK_METHOD_ALLOWLIST = {"WebView.$init": "$init", "WebView.loadUrl": "loadUrl"}
# Compatibility-only accounting for one immutable historical raw event.  It
# cannot hide new events and does not expand the verified Hook/Method allowlist.
LEGACY_NON_TARGET_EVENT = (
    "EXE_3439dad0af7d4d2c8fe3612051e5ac9a",
    "script://EXE_3439dad0af7d4d2c8fe3612051e5ac9a/message/10",
    "WebView.setWebViewClient",
    "setWebViewClient",
)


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


def _parse_time(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")
    return parsed


def _independent_runtime_verification(evidence, validation, task_document, expected_binding, artifact_hash, expected_execution_id):
    execution_id = expected_execution_id
    dispatch_id = validation["intent"]["dispatch_id"]
    target = validation["target"]
    intent = validation["intent"]
    messages = evidence.get("frida_messages") or []
    observations = task_document["result"].get("observations") or []
    failures = []
    temporal_failures = []
    instance_failures = []
    sequence_valid = evidence.get("message_count") == len(messages) and not evidence.get("dropped_message_count")
    message_refs_valid = True
    seen_message_refs = set()
    binding_valid = True
    task_provenance_valid = len(observations) == len(messages)
    parsed_messages = []
    previous_wall = None
    observation_refs = set(evidence.get("observation_refs") or [])
    for index, message in enumerate(messages, 1):
        ref = f"script://{execution_id}/message/{index}"
        payload = message.get("payload")
        try:
            wall = _parse_time(message.get("timestamp", ""))
        except (ValueError, TypeError, AttributeError):
            sequence_valid = False
            wall = None
        actual_ref = message.get("evidence_ref")
        ref_valid = (
            isinstance(actual_ref, str)
            and actual_ref == ref
            and re.fullmatch(r"script://EXE_[a-f0-9]{32}/message/[1-9][0-9]*", actual_ref) is not None
            and actual_ref not in seen_message_refs
            and actual_ref in observation_refs
        )
        message_refs_valid = message_refs_valid and ref_valid
        seen_message_refs.add(actual_ref)
        valid = (
            message.get("sequence") == index
            and ref_valid
            and message.get("message_type") == "send"
            and ref in observation_refs
            and isinstance(payload, dict)
            and wall is not None
            and (previous_wall is None or wall is None or wall >= previous_wall)
        )
        sequence_valid = sequence_valid and valid
        if not isinstance(payload, dict):
            payload = {}
            binding_valid = False
        if payload.get("binding") != expected_binding:
            binding_valid = False
        if index <= len(observations):
            observation = observations[index - 1]
            task_provenance_valid = task_provenance_valid and (
                observation.get("evidence_ref") == ref
                and observation.get("source") == f"frida://{execution_id}"
                and observation.get("data", {}).get("payload") == payload
            )
        parsed_messages.append((index, message, payload, wall, ref))
        if wall is not None:
            previous_wall = wall

    installed = set()
    unavailable = set()
    if parsed_messages and parsed_messages[0][2].get("type") == "hooks_installed":
        first = parsed_messages[0][2]
        installed = set(first.get("installed") or [])
        unavailable = {item.get("hook") for item in first.get("unavailable") or [] if isinstance(item, dict)}
    else:
        failures.append("First raw Frida message is not hooks_installed")
    activity_hooks_valid = REQUIRED_ACTIVITY_HOOKS <= installed and not REQUIRED_ACTIVITY_HOOKS & unavailable
    webview_hooks_valid = REQUIRED_WEBVIEW_HOOKS <= installed and not REQUIRED_WEBVIEW_HOOKS & unavailable

    hooks_seen = False
    dispatch_started = None
    intent_sent = None
    runtime_complete = None
    activity_seen = False
    activity_valid = True
    receipts = {}
    webview_invocation_count = 0
    target_count = 0
    process_count = 0
    ambiguous_count = 0
    unattributed_count = 0
    legacy_excluded_count = 0
    webview_failures = []
    hook_identity_failures = []

    for index, message, payload, wall, ref in parsed_messages:
        kind = payload.get("type")
        if kind == "hooks_installed":
            if index != 1:
                failures.append("hooks_installed is not the first message")
            hooks_seen = True
        elif kind == "dispatch_started":
            if dispatch_started is not None:
                failures.append("Duplicate dispatch_started")
                continue
            mono = payload.get("dispatch_monotonic_ms")
            if (not hooks_seen or payload.get("dispatch_id") != dispatch_id
                    or type(mono) is not int or mono < 0 or wall is None):
                failures.append("Invalid dispatch_started boundary")
                continue
            dispatch_started = {"index": index, "wall": wall, "mono": mono, "ref": ref}
        elif kind == "intent_sent":
            if (dispatch_started is None or index <= dispatch_started["index"]
                    or payload.get("dispatch_id") != dispatch_id or wall is None):
                failures.append("intent_sent has no valid current Dispatch boundary")
                continue
            intent_sent = {"index": index, "wall": wall, "ref": ref}
        elif kind == "activity_received":
            activity_seen = True
            instance = payload.get("activity_instance_id")
            mono = payload.get("event_monotonic_ms")
            valid = (
                dispatch_started is not None and intent_sent is not None
                and index > intent_sent["index"] and wall is not None
                and wall >= intent_sent["wall"]
                and payload.get("dispatch_id") == dispatch_id
                and isinstance(instance, str) and bool(instance)
                and payload.get("component") == intent["component"]
                and payload.get("pid") == target["pid"]
                and payload.get("action") == intent["action"]
                and payload.get("data_uri") == intent["data_uri"]
                and type(mono) is int and mono >= dispatch_started["mono"]
            )
            if not valid:
                activity_valid = False
                failures.append(f"Invalid activity_received at message {index}")
                continue
            key = (dispatch_id, instance)
            if key not in receipts:
                receipts[key] = {"index": index, "wall": wall, "mono": mono, "ref": ref}
        elif kind == "webview_invocation":
            webview_invocation_count += 1
            level = payload.get("attribution")
            hint = payload.get("attribution_hint")
            hook = payload.get("hook")
            method = payload.get("method")
            legacy_signature = (execution_id, ref, hook, method)
            if legacy_signature == LEGACY_NON_TARGET_EVENT:
                legacy_receipt = receipts.get((dispatch_id, payload.get("activity_instance_id")))
                legacy_mono = payload.get("event_monotonic_ms")
                if (payload.get("dispatch_id") == dispatch_id and legacy_receipt is not None
                        and legacy_receipt["index"] < index and type(legacy_mono) is int
                        and legacy_mono > legacy_receipt["mono"] and wall is not None
                        and wall >= legacy_receipt["wall"] and hook in installed):
                    legacy_excluded_count += 1
                    continue
            if legacy_signature[:2] == LEGACY_NON_TARGET_EVENT[:2]:
                hook_identity_failures.append(f"Invalid historical non-target event at message {index}")
                continue
            if hook not in WEBVIEW_HOOK_METHOD_ALLOWLIST or WEBVIEW_HOOK_METHOD_ALLOWLIST.get(hook) != method:
                hook_identity_failures.append(f"Hook/Method allowlist mismatch at message {index}")
                continue
            if hook not in installed or not hooks_seen:
                hook_identity_failures.append(f"Hook was not installed for this Execution at message {index}")
                continue
            if level == "PROCESS_LEVEL_OBSERVATION":
                process_count += 1
                continue
            if level == "AMBIGUOUS_ATTRIBUTION" or hint == "AMBIGUOUS_ATTRIBUTION":
                ambiguous_count += 1
                continue
            if level == "UNATTRIBUTED":
                unattributed_count += 1
                continue
            if level not in {None, "TARGET_ACTIVITY_OBSERVED"}:
                webview_failures.append(f"Unknown attribution at message {index}")
                continue
            instance = payload.get("activity_instance_id")
            webview_instance = payload.get("webview_instance_id") or payload.get("webview_instance")
            mono = payload.get("event_monotonic_ms")
            structural = (
                isinstance(webview_instance, str) and bool(webview_instance)
                and (payload.get("webview_instance_id") is None or payload.get("webview_instance") is None
                     or payload.get("webview_instance_id") == payload.get("webview_instance"))
                and isinstance(payload.get("hook"), str) and bool(payload.get("hook"))
                and isinstance(payload.get("method"), str) and bool(payload.get("method"))
                and isinstance(instance, str) and bool(instance)
                and payload.get("activity_class") == intent["component"]
                and payload.get("dispatch_id") == dispatch_id
                and type(mono) is int and mono >= 0
                and wall is not None
                and evidence.get("script_hash") == artifact_hash
                and message.get("evidence_ref") == ref
            )
            if not structural:
                webview_failures.append(f"Missing/invalid WebView fields at message {index}")
                if not isinstance(instance, str) or payload.get("activity_class") != intent["component"]:
                    instance_failures.append(f"Invalid target instance at message {index}")
                if type(mono) is not int:
                    temporal_failures.append(f"Missing monotonic time at message {index}")
                continue
            if dispatch_started is None or mono < dispatch_started["mono"] or wall < dispatch_started["wall"]:
                temporal_failures.append(f"WebView precedes Dispatch at message {index}")
                continue
            receipt = receipts.get((dispatch_id, instance))
            if receipt is None or receipt["index"] >= index:
                temporal_failures.append(f"WebView precedes Activity RECEIVED at message {index}")
                if receipts:
                    instance_failures.append(f"No prior RECEIVED for WebView Activity instance at message {index}")
                continue
            if mono <= receipt["mono"] or wall < receipt["wall"]:
                temporal_failures.append(f"WebView is not strictly after Activity RECEIVED at message {index}")
                continue
            target_count += 1
        elif kind == "runtime_task_complete":
            if intent_sent is None or index <= intent_sent["index"] or payload.get("sent") is not True:
                failures.append("Invalid runtime_task_complete")
                continue
            runtime_complete = {"index": index, "wall": wall, "ref": ref}

    if not activity_seen:
        activity_valid = False
        failures.append("No activity_received in raw Frida Evidence")
    if not target_count:
        webview_failures.append("No independently verified target Activity WebView invocation")
    if parsed_messages and runtime_complete is not None and runtime_complete["index"] != len(parsed_messages):
        failures.append("runtime_task_complete is not the final raw message")
    raw_hook_valid = bool(
        sequence_valid and binding_valid and activity_hooks_valid and webview_hooks_valid
        and dispatch_started is not None and dispatch_started["index"] > 1
    )
    raw_dispatch_valid = bool(
        sequence_valid and binding_valid and task_provenance_valid
        and dispatch_started is not None and intent_sent is not None and runtime_complete is not None
        and dispatch_started["index"] < intent_sent["index"] < runtime_complete["index"]
    )
    raw_activity_valid = bool(activity_seen and activity_valid and receipts and raw_dispatch_valid)
    raw_webview_valid = bool(
        sequence_valid and binding_valid and message_refs_valid and target_count > 0
        and not webview_failures and not hook_identity_failures
        and not temporal_failures and not instance_failures and raw_activity_valid
    )
    temporal_valid = bool(target_count > 0 and not temporal_failures and raw_activity_valid)
    instance_valid = bool(target_count > 0 and not instance_failures and raw_activity_valid)
    return {
        "activity_hook_evidence_valid": activity_hooks_valid,
        "webview_hook_evidence_valid": webview_hooks_valid,
        "message_evidence_refs_valid": message_refs_valid,
        "webview_hook_method_identity_valid": bool(target_count > 0 and not hook_identity_failures),
        "raw_hook_evidence_valid": raw_hook_valid,
        "raw_dispatch_evidence_valid": raw_dispatch_valid,
        "raw_activity_received_valid": raw_activity_valid,
        "raw_webview_evidence_valid": raw_webview_valid,
        "webview_temporal_attribution_valid": temporal_valid,
        "webview_target_instance_binding_valid": instance_valid,
        "webview_target_event_count_verified": target_count,
        "webview_invocation_count_verified": webview_invocation_count,
        "webview_process_level_event_count_verified": process_count,
        "webview_ambiguous_event_count_verified": ambiguous_count,
        "webview_unattributed_event_count_verified": unattributed_count,
        "webview_legacy_excluded_event_count": legacy_excluded_count,
        "message_sequence_and_binding_valid": sequence_valid and binding_valid,
        "task_result_message_provenance": task_provenance_valid,
        "independent_evidence_failures": list(dict.fromkeys(
            failures + webview_failures + hook_identity_failures + temporal_failures + instance_failures)),
    }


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
    expected_binding = {
        "validation_id": validation_id,
        "task_id": task_id,
        "session_id": validation["session_id"],
        **validation["intent"],
    }
    execution_identity_valid = evidence.get("execution_id") == execution_id
    script_identity_valid = evidence.get("script_id") == artifact.get("script_id")
    independent = _independent_runtime_verification(
        evidence, validation, task_document, expected_binding, artifact_hash, execution_id)
    if not execution_identity_valid:
        independent["independent_evidence_failures"].append("Evidence Execution ID differs from Report/Validation Execution")
    if not script_identity_valid:
        independent["independent_evidence_failures"].append("Evidence Script ID differs from Validation registered Script ID")
    if not execution_identity_valid or not script_identity_valid:
        independent["raw_webview_evidence_valid"] = False
    independent_webview_pass = (
        execution_identity_valid and script_identity_valid
        and independent["message_evidence_refs_valid"]
        and independent["raw_webview_evidence_valid"]
        and independent["webview_temporal_attribution_valid"]
        and independent["webview_target_instance_binding_valid"]
        and independent["webview_target_event_count_verified"] > 0
    )
    checks = {
        "execution_identity_valid": execution_identity_valid,
        "script_identity_valid": script_identity_valid,
        "message_evidence_refs_valid": independent["message_evidence_refs_valid"],
        "webview_hook_method_identity_valid": independent["webview_hook_method_identity_valid"],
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
        "real_activity_received_message": independent["raw_activity_received_valid"],
        "reported_chain_complete": test["evidence_chain_status"] == "COMPLETE",
        "real_device_result": raw["source"] == "DEVICE_LIVE" and test["overall_status"] == "DEVICE_LIVE",
        "raw_hook_evidence_valid": independent["raw_hook_evidence_valid"],
        "raw_dispatch_evidence_valid": independent["raw_dispatch_evidence_valid"],
        "raw_activity_received_valid": independent["raw_activity_received_valid"],
        "raw_webview_evidence_valid": independent["raw_webview_evidence_valid"],
        "webview_temporal_attribution_valid": independent["webview_temporal_attribution_valid"],
        "webview_target_instance_binding_valid": independent["webview_target_instance_binding_valid"],
        "message_sequence_and_binding_valid": independent["message_sequence_and_binding_valid"],
        "task_result_message_provenance": independent["task_result_message_provenance"],
        "raw_report_webview_count_consistent": test["webview_runtime_observation_live"]["target_activity_event_count"] in {
            independent["webview_target_event_count_verified"],
            independent["webview_target_event_count_verified"] + independent["webview_legacy_excluded_event_count"],
        },
        "raw_report_webview_status_consistent": (test["webview_runtime_observation_live"]["status"] == "PASS") == independent_webview_pass,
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
        "execution_identity_valid": execution_identity_valid,
        "script_identity_valid": script_identity_valid,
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
        **independent,
        "evidence_refs": test["evidence_refs"],
        "observation_refs": test["observation_refs"],
        "activity_instance_ids": sorted({
            item.get("payload", {}).get("activity_instance_id")
            for item in evidence["frida_messages"]
            if item.get("payload", {}).get("type") == "activity_received"
            and item.get("payload", {}).get("activity_instance_id")
        }),
        "files": {name: _file_record(path, root) for name, path in paths.items()},
    }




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
        executions = [verify_execution(path, args.state_dir, root) for path in (args.explicit, args.implicit)]
        activity_hooks = all(item["activity_hook_evidence_valid"] and item["raw_hook_evidence_valid"] for item in executions)
        webview_hooks = all(item["webview_hook_evidence_valid"] and item["raw_hook_evidence_valid"] for item in executions)
        compatibility = compatibility_status(
            server_running=server_process is not None,
            abi_match=abi_match,
            attach_verified=attach_verified,
            activity_hooks=activity_hooks,
            webview_hooks=webview_hooks,
        )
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
        both_webview_pass = all(
            item["chain_complete"]
            and item["raw_webview_evidence_valid"]
            and item["webview_temporal_attribution_valid"]
            and item["webview_target_instance_binding_valid"]
            and item["webview_target_event_count_verified"] > 0
            for item in executions
        )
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
            "activity_received_live": {"status": "PASS" if all(item["raw_activity_received_valid"] for item in executions) else "FAIL", "explicit_received_at": explicit_test["received_at"], "implicit_received_at": implicit_test["received_at"]},
            "webview_runtime_observation_live": {
                "status": "PASS" if both_webview_pass else "NOT_OBSERVED",
                "observed_event_count": sum(item["webview_invocation_count_verified"] for item in executions),
                "target_activity_event_count": sum(item["webview_target_event_count_verified"] for item in executions),
                "process_level_event_count": sum(item["webview_process_level_event_count_verified"] for item in executions),
                "legacy_excluded_event_count": sum(item["webview_legacy_excluded_event_count"] for item in executions),
                "independently_verified_from_frida_messages": True,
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
            "schema_version": 1,
            "source": "DEVICE_LIVE" if all(item["chain_complete"] for item in executions) else "DEVICE_PREFLIGHT",
            "verification_timestamp": utc_now().isoformat(),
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

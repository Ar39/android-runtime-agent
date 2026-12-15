"""Offline Phase 3E assessment and manifest generation from governed raw Evidence."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from android_runtime.models import utc_now
from android_runtime.webview_assessment import assess_execution, verify_posture_execution
from android_runtime.webview_assessment.models import verified_identity_errors


def report_identity_binding_valid(raw: dict, verified: dict) -> bool:
    try:
        tests = raw.get("tests")
        identity = verified.get("identity")
        if not isinstance(tests, list) or len(tests) != 1 or not isinstance(tests[0], dict) or not isinstance(identity, dict):
            return False
        test = tests[0]
        target = raw.get("target") or {}
        required = {
            "execution_id": test.get("execution_id"), "task_id": test.get("task_id"),
            "validation_id": test.get("validation_id"), "dispatch_id": test.get("dispatch_id"),
            "candidate_id": test.get("candidate_id"), "plan_id": test.get("plan_id"),
            "device_id": target.get("device_serial"), "package_name": target.get("package_name"),
            "apk_sha256": target.get("apk_sha256"),
        }
        return all(isinstance(value, str) and value and identity.get(key) == value for key, value in required.items())
    except Exception:
        return False


def assessment_device_live_eligible(raw: dict, verified: dict) -> bool:
    """Cross-check caller status against independently reconstructed identity/Evidence."""
    try:
        if not isinstance(raw, dict) or not isinstance(verified, dict) or verified.get("chain_complete") is not True:
            return False
        tests = raw.get("tests")
        if not isinstance(tests, list) or len(tests) != 1 or not isinstance(tests[0], dict):
            return False
        test = tests[0]
        intent_live = test.get("intent_delivery_live") or {}
        checks = verified.get("checks") or {}
        if not report_identity_binding_valid(raw, verified):
            return False
        return bool(
            raw.get("source") == "DEVICE_LIVE"
            and raw.get("overall_status") == "DEVICE_LIVE"
            and test.get("evidence_chain_status") == "COMPLETE"
            and intent_live.get("status") == "PASS"
            and intent_live.get("activity_received") is True
            and test.get("dispatch_status") == "SENT"
            and checks.get("verified_identity_complete") is True
            and checks.get("task_result_succeeded") is True
            and checks.get("script_completed") is True
            and checks.get("raw_dispatch_evidence_valid") is True
            and checks.get("raw_activity_received_valid") is True
        )
    except Exception:
        return False



def execution_target_identity(identity: dict) -> dict | None:
    try:
        result = {key: identity[key] for key in ("device_id", "package_name", "apk_sha256")}
    except (KeyError, TypeError):
        return None
    if any(not isinstance(value, str) or not value for value in result.values()):
        return None
    if len(result["apk_sha256"]) != 64 or any(char not in "0123456789abcdef" for char in result["apk_sha256"]):
        return None
    return result


def aggregate_device_live_executions(executions: list[dict]) -> bool:
    return consistent_execution_target(executions) is not None


def classify_execution_targets(executions: list[dict]) -> str:
    if not isinstance(executions, list) or not executions:
        return "TARGET_IDENTITY_UNRESOLVED"
    targets = []
    for item in executions:
        verified = execution_target_identity(item.get("verified_target_identity") or {})
        raw = execution_target_identity(item.get("raw_target_identity") or {})
        if (verified is None or raw is None or verified != raw
                or item.get("verified_identity_complete") is not True):
            return "TARGET_IDENTITY_UNRESOLVED"
        targets.append(verified)
    unique = {(item["device_id"], item["package_name"], item["apk_sha256"]) for item in targets}
    return "MULTIPLE_TARGETS" if len(unique) > 1 else "SINGLE_TARGET"

def consistent_execution_target(executions: list[dict]) -> dict | None:
    if not isinstance(executions, list) or not executions:
        return None
    try:
        assessment_ids = [item["assessment_id"] for item in executions]
        execution_ids = [item["execution_id"] for item in executions]
        if any(not isinstance(value, str) or not value for value in assessment_ids + execution_ids):
            return None
        if len(set(assessment_ids)) != len(assessment_ids) or len(set(execution_ids)) != len(execution_ids):
            return None
        targets = []
        for item in executions:
            if item.get("device_live_eligible") is not True or item.get("verified_identity_complete") is not True:
                return None
            verified_target = execution_target_identity(item.get("verified_target_identity") or {})
            raw_target = execution_target_identity(item.get("raw_target_identity") or {})
            if verified_target is None or raw_target is None or verified_target != raw_target:
                return None
            targets.append(verified_target)
        if any(target != targets[0] for target in targets[1:]):
            return None
        return targets[0]
    except (KeyError, TypeError):
        return None


def _paths(raw_path, state_dir):
    raw = json.loads(Path(raw_path).read_text())
    test = raw["tests"][0]
    tasks = state_dir / "tasks"
    execution_id, task_id, validation_id = test["execution_id"], test["task_id"], test["validation_id"]
    return raw, (
        tasks / "active-validations" / f"{validation_id}.json", tasks / f"{task_id}.json",
        tasks / f"{execution_id}.evidence.json", tasks / f"{execution_id}.js", tasks / f"{execution_id}.execution.js",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--explicit", type=Path, required=True)
    parser.add_argument("--implicit", type=Path, required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("artifacts"))
    args = parser.parse_args()
    root = Path.cwd()
    raw_reports = []
    assessments = []
    verified_executions = []
    for name, raw_path in (("EXPLICIT", args.explicit), ("IMPLICIT", args.implicit)):
        raw, paths = _paths(raw_path, args.state_dir)
        verified = verify_posture_execution(*paths)
        live = assessment_device_live_eligible(raw, verified)
        raw_test = raw["tests"][0]
        binding_valid = report_identity_binding_valid(raw, verified)
        verified["identity_binding_valid"] = binding_valid
        if verified_identity_errors(verified.get("identity")) or not binding_valid:
            verified["execution_correlation"] = {
                key: raw_test.get(key) for key in (
                    "task_id", "execution_id", "validation_id", "dispatch_id", "candidate_id", "plan_id")
            }
        assessment = assess_execution(verified, source="DEVICE_LIVE" if live else "SIMULATED")
        raw_reports.append({"kind": name, "raw": raw})
        assessments.append(assessment)
        raw_target = raw["target"]
        verified_executions.append({
            "kind": name, "verified": verified, "assessment_id": assessment.assessment_id,
            "device_live_eligible": live, "execution_id": raw_test["execution_id"],
            "verified_execution_id": verified["identity"].get("execution_id") if isinstance(verified.get("identity"), dict) else None,
            "verified_target_identity": execution_target_identity(verified.get("identity") or {}),
            "verified_identity_complete": not verified_identity_errors(verified.get("identity")) and binding_valid,
            "raw_target_identity": execution_target_identity({
                "device_id": raw_target.get("device_serial"), "package_name": raw_target.get("package_name"),
                "apk_sha256": raw_target.get("apk_sha256")}),
        })
    all_observations = [item for assessment in assessments for item in assessment.observations]
    all_findings = [item for assessment in assessments for item in assessment.findings]
    instances = [item for assessment in assessments for item in assessment.instances]
    # Aggregate only the already verified per-execution decisions.
    target_classification = classify_execution_targets(verified_executions)
    aggregate_target = consistent_execution_target(verified_executions)
    device_live = (target_classification == "SINGLE_TARGET"
                   and aggregate_device_live_executions(verified_executions) and aggregate_target is not None)
    if device_live:
        result_source = "DEVICE_LIVE"
    elif any(item["raw"]["source"] == "SIMULATED" for item in raw_reports):
        result_source = "SIMULATED"
    else:
        result_source = "BLOCKED"
    if assessments and all(item.assessment_status == "COMPLETE" for item in assessments):
        assessment_status = "COMPLETE"
    elif all(item.assessment_status == "BLOCKED" for item in assessments):
        assessment_status = "BLOCKED"
    else:
        assessment_status = "PARTIAL"
    # Descriptive metadata is read only after identity validation; authoritative
    # Target identity always comes from the consistent verified aggregate.
    target = None
    if target_classification == "SINGLE_TARGET" and aggregate_target is not None:
        target = dict(raw_reports[0]["raw"]["target"])
        target.update(device_serial=aggregate_target["device_id"], package_name=aggregate_target["package_name"],
                      apk_sha256=aggregate_target["apk_sha256"])
    execution_targets = {
        item["kind"]: (execution_target_identity(item.get("verified_target_identity") or {})
                       if item.get("verified_identity_complete") is True else None)
        for item in verified_executions}
    execution_target_verification = {}
    for item in verified_executions:
        identity = execution_targets[item["kind"]]
        execution_target_verification[item["kind"]] = (
            {"status": "VERIFIED", "target_identity": identity, "reason": None}
            if identity is not None and item.get("verified_identity_complete") is True else
            {"status": "UNRESOLVED", "target_identity": None,
             "reason": "Independent Verified Target Identity is missing, invalid, or incomplete"})
    result = {
        "schema_version": 1, "capability": "WEBVIEW_SECURITY_POSTURE_ASSESSMENT",
        "source": result_source, "device_live_completed": device_live,
        "assessment_status": assessment_status, "target_classification": target_classification,
        "target_identity": aggregate_target if target_classification == "SINGLE_TARGET" else None,
        "execution_targets": execution_targets, "execution_target_verification": execution_target_verification,
        "generated_at": utc_now().isoformat(),
        "target_classification": target_classification,
        "target_identity": aggregate_target if target_classification == "SINGLE_TARGET" else None,
        "execution_targets": execution_targets,
        "execution_target_verification": execution_target_verification,
        "device": ({"serial": target["device_serial"], "android_version": target["android_version"],
                    "android_sdk": target["android_sdk"]} if target is not None else None),
        "package_name": target["package_name"] if target is not None else None,
        "version_name": target["version_name"] if target is not None else None,
        "version_code": target["version_code"] if target is not None else None,
        "apk_sha256": target["apk_sha256"] if target is not None else None,
        "webview_instance_count": len(instances),
        "assessments": [item.model_dump(mode="json") for item in assessments],
        "execution_device_live_eligibility": {item["kind"]: item["device_live_eligible"] for item in verified_executions},
        "settings": [
            {"webview_instance_id": item.webview_instance_id, "activity_instance_id": item.activity_instance_id,
             "property": item.property, "observed_value": item.observed_value, "collection_status": item.collection_status,
             "source_method": item.source_method, "error": item.error, "timestamp": item.timestamp.isoformat(), "evidence_ref": item.evidence_ref}
            for item in all_observations if item.observation_type == "SETTING"
        ],
        "debugging": [
            {"observed_value": item.observed_value, "collection_status": item.collection_status,
             "scope": item.scope, "source_method": item.source_method, "error": item.error, "evidence_ref": item.evidence_ref}
            for item in all_observations if item.observation_type == "DEBUGGING"
        ],
        "javascript_interfaces": [item.model_dump(mode="json") for item in all_observations if item.observation_type == "INTERFACE"],
        "navigation_context": [item.model_dump(mode="json") for item in all_observations if item.observation_type == "NAVIGATION"],
        "findings": [item.model_dump(mode="json") for item in all_findings],
        "limitations": list(dict.fromkeys(item for assessment in assessments for item in assessment.limitations)),
        "evidence_refs": list(dict.fromkeys(item.evidence_ref for item in all_observations)),
        "raw_reports": [str(args.explicit), str(args.implicit)],
        "security_outcome": "NOT_EVALUATED", "business_outcome_verified": False, "vulnerability_verified": False,
    }
    manifest = {
        "schema_version": 1, "source": result_source,
        "status": "COMPLETE" if all(item["verified"]["chain_complete"] for item in verified_executions) else "INSUFFICIENT_EVIDENCE",
        "assessment_status": assessment_status, "target_classification": target_classification,
        "target_identity": aggregate_target if target_classification == "SINGLE_TARGET" else None,
        "execution_targets": execution_targets, "execution_target_verification": execution_target_verification,
        "generated_at": utc_now().isoformat(),
        "chain_semantics": "Task -> TaskResult -> Validation -> Device -> Package -> APK Hash -> Session -> Candidate -> Plan -> Dispatch -> Script Artifact -> Runtime Evidence -> Assessment",
        "executions": [
            {"kind": item["kind"], "assessment_id": item["assessment_id"], **item["verified"]}
            for item in verified_executions
        ],
        "security_outcome": "NOT_EVALUATED", "business_outcome_verified": False,
    }
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "phase3e_webview_posture_result.json").write_text(json.dumps(result, indent=2, default=str) + "\n")
    (args.output_dir / "phase3e_evidence_manifest.json").write_text(json.dumps(manifest, indent=2, default=str) + "\n")
    lines = [
        "# Phase 3E WebView Security Posture Assessment", "",
        f"- Source: **{result['source']}**", f"- Assessment: **{assessment_status}**",
        f"- Target Classification: **{target_classification}**",
        *( [f"- Device: {target['device_serial']} / Android {target['android_version']} (API {target['android_sdk']})",
            f"- Package: {target['package_name']} {target['version_name']} ({target['version_code']})",
            f"- APK SHA-256: `{target['apk_sha256']}`"] if target is not None else
           ["- No unified top-level Target is emitted; see per-Execution Target identities."] ),
        f"- WebView instances: **{len(instances)}**", "",
        *([f"- Execution {kind}: device={identity['device_id']}, package={identity['package_name']}, apk={identity['apk_sha256']}"
           if identity is not None else
           f"- Execution {kind}: UNRESOLVED — {execution_target_verification[kind]['reason']}"
           for kind, identity in execution_targets.items()] if target is None else []),
        "## Actual WebSettings", "", "| WebView | Activity | Property | Value | Status | Evidence |", "|---|---|---|---|---|---|",
    ]
    for item in result["settings"]:
        lines.append(f"| {item['webview_instance_id']} | {item['activity_instance_id']} | {item['property']} | `{item['observed_value']}` | {item['collection_status']} | `{item['evidence_ref']}` |")
    lines += ["", "## Debugging", ""]
    for item in result["debugging"]:
        lines.append(f"- `{item['observed_value']}` / {item['collection_status']} / {item['scope']} — `{item['evidence_ref']}`")
    lines += ["", "## JavaScript Interface Inventory", ""]
    if not result["javascript_interfaces"]:
        lines.append("No registration or removal event was observed; this is not proof that no interface exists outside the observation window.")
    for item in result["javascript_interfaces"]:
        lines.append(f"- {item['interface_event']}: {item['interface_class']} / {item['interface_name']} — `{item['evidence_ref']}`")
    lines += ["", "## Navigation Context", ""]
    if not result["navigation_context"]:
        lines.append("No loadUrl/loadData navigation argument was observed.")
    for item in result["navigation_context"]:
        lines.append(f"- URL `{item['observed_value']}`; scheme={item['url_scheme']}; host={item['url_host']}; parse={item['url_parse_status']} — `{item['evidence_ref']}`")
    lines += ["", "## Findings", ""]
    for item in all_findings:
        lines.append(f"- **{item.severity} {item.rule_id}** — {item.description} Evidence: `{item.evidence_refs}`. {item.limitations[0]}")
    lines += ["", "## Limitations", ""] + [f"- {item}" for item in result["limitations"]]
    lines += ["", "No configuration finding is a verified vulnerability. No page-load success, JavaScript execution, Bridge invocation or business impact was inferred.", ""]
    (args.output_dir / "phase3e_assessment_report.md").write_text("\n".join(lines))


if __name__ == "__main__":
    main()

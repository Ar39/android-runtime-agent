"""Governed Phase 3F-1 Bridge Registration vertical slice on InsecureShop."""

from __future__ import annotations

import argparse
from datetime import timedelta
from getpass import getpass
import json
from pathlib import Path

from android_runtime.active.operator import TrustedOperatorConsole
from android_runtime.config import RuntimeConfig
from android_runtime.service import RuntimeService
from android_runtime.webview_assessment import verify_posture_execution
from android_runtime.webview_assessment.models import WebViewPostureAssessment
from android_runtime.models import utc_now
from android_runtime.webview_validation import (
    WebViewValidationExecutor, candidate_from_assessment, correlate_runtime_webview, verify_bridge_registration,
)
from android_runtime.webview_validation.registry import capability_registry
from android_runtime.webview_validation.workflow import build_validation_plan
try:
    from scripts.insecureshop_live import analysis_for, discover, eligible_candidates, frida_preflight, require_frida
    from scripts.phase3e_report import assessment_device_live_eligible
except ModuleNotFoundError:  # Direct execution puts scripts/ itself on sys.path.
    from insecureshop_live import analysis_for, discover, eligible_candidates, frida_preflight, require_frida
    from phase3e_report import assessment_device_live_eligible


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--activity", required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--assessment", type=Path, default=Path("artifacts/phase3e_webview_posture_result.json"))
    parser.add_argument("--assessment-index", type=int, default=0)
    parser.add_argument("--source-webview-instance-id")
    parser.add_argument("--source-activity-instance-id")
    parser.add_argument("--output-dir", type=Path, default=Path("artifacts"))
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    config = RuntimeConfig()
    config.sessions.state_file = str(args.state_dir / "sessions.json")
    config.tasks.state_dir = str(args.state_dir / "tasks")
    service = RuntimeService(config)
    try:
        target = discover(service, args.serial, "com.insecureshop")
        frida = frida_preflight(service, target.device_serial)
        require_frida(frida, allow_unknown_for_attach=True)
        session, task_target, surface, analysis = analysis_for(service, target.device_serial, target)
        eligible = [item for item in eligible_candidates(analysis)
                    if item["candidate"]["component_name"] == args.activity]
        if len(eligible) != 1:
            raise RuntimeError("No unique discovered Runtime Candidate for the requested Activity")
        selected = eligible[0]
        executor = WebViewValidationExecutor(service.active_validation)
        prepared = executor.prepare(analysis.task_id, selected["candidate"]["candidate_id"], selected["plan"]["plan_id"])
        assessment_doc = json.loads(args.assessment.read_text())
        assessment = WebViewPostureAssessment.model_validate(assessment_doc["assessments"][args.assessment_index])
        candidate = candidate_from_assessment(
            assessment, prepared, args.source_webview_instance_id, args.source_activity_instance_id)
        plan = build_validation_plan(candidate, prepared)
        console = TrustedOperatorConsole.from_controlling_tty(service.active_validation.store)
        try:
            console.attach()
            view = executor.request_approval(plan, utc_now() + timedelta(seconds=600))
            console.approve(view.approval_request_id)
            token = getpass("Enter the one-time token from the operator TTY: ")
            executor.authorize(plan, view.expires_at, token)
            executor.submit(plan)
            if service.tasks.wait_task(prepared.runtime_task_id, timeout=15) is None:
                executor.cancel(plan)
                raise RuntimeError("Bridge validation Worker timed out")
            response = executor.status(plan)
        finally:
            console.close()
        execution_id = response.execution.execution_id
        # The source Candidate predates submission. Its final verification identity is the
        # actual current Runtime Execution; source instance IDs remain Assessment provenance.
        candidate = candidate.model_copy(update={"execution_id": execution_id})
        tasks = args.state_dir / "tasks"
        paths = (tasks / "active-validations" / f"{prepared.validation_id}.json", tasks / f"{prepared.runtime_task_id}.json",
                 tasks / f"{execution_id}.evidence.json", tasks / f"{execution_id}.js", tasks / f"{execution_id}.execution.js")
        verified = verify_posture_execution(*paths)
        intent_live_status = ("PASS" if response.execution.execution_status.value == "COMPLETED"
                              and response.execution.intent.received_at else "FAIL")
        raw = {"source": "DEVICE_LIVE",
               "overall_status": "DEVICE_LIVE" if intent_live_status == "PASS" else "BLOCKED",
               "target": target.model_dump(mode="json"), "tests": [{
                   "execution_id": execution_id, "task_id": prepared.runtime_task_id, "validation_id": prepared.validation_id,
                   "dispatch_id": prepared.intent.dispatch_id, "candidate_id": prepared.candidate_id,
                   "plan_id": prepared.validation_plan_id, "evidence_chain_status": response.execution.evidence_chain_status.value,
                   "dispatch_status": response.execution.intent.dispatch_status,
                   "intent_delivery_live": response.execution.intent.model_dump(mode="json") | {
                       "status": intent_live_status,
                       "activity_received": response.execution.intent.received_at is not None},
               }]}
        live = assessment_device_live_eligible(raw, verified)
        correlation = correlate_runtime_webview(candidate, plan, verified)
        result = verify_bridge_registration(verified, assessment_id=assessment.assessment_id,
                                            candidate_id=candidate.candidate_id, plan=plan,
                                            source="DEVICE_LIVE" if live else "DEVICE_PREFLIGHT",
                                            correlation=correlation, candidate=candidate)
        execution_report = {
            "source": "DEVICE_LIVE" if live else "DEVICE_PREFLIGHT",
            "device_live_completed": live, "target": target.model_dump(mode="json"), "frida": frida,
            "session": response.validation.model_dump(mode="json"), "task_result": response.runtime_result.model_dump(mode="json") if response.runtime_result else None,
            "validation_result": result.status,
            "webview_identity_correlation": correlation.model_dump(mode="json"),
            "webview_bridge_registration_live": result.status,
            "webview_validation_evidence_verified": "COMPLETE" if result.verification_checks["raw_evidence_chain_complete"] else "INSUFFICIENT_EVIDENCE",
            "security_outcome": "NOT_EVALUATED", "vulnerability_verified": False,
        }
        result_document = {
            "schema_version": 1, "capability": plan.validation_capability,
            "candidate": candidate.model_dump(mode="json"), "validation_plan": plan.model_dump(mode="json"),
            "result": result.model_dump(mode="json"),
            "runtime_webview_correlation": correlation.model_dump(mode="json"),
        }
        manifest = {
            "schema_version": 1, "status": "COMPLETE" if verified["chain_complete"] else "INSUFFICIENT_EVIDENCE",
            "assessment_id": assessment.assessment_id, "candidate_id": candidate.candidate_id,
            "plan_id": plan.plan_id, "validation_status": result.status,
            "verification_checks": result.verification_checks, **verified,
        }
        registry = {"schema_version": 1, "capabilities": [item.model_dump(mode="json") for item in capability_registry()]}
        artifact_metadata = {
            "artifact": plan.registered_script_artifact.model_dump(mode="json"),
            "source_path": str(paths[3]), "execution_source_path": str(paths[4]),
            "evidence_path": str(paths[2]), "required_hooks": ["WebView.addJavascriptInterface", "WebView.removeJavascriptInterface"],
            "forbidden_actions": ["JAVASCRIPT_EXECUTION", "BRIDGE_METHOD_INVOCATION", "ARBITRARY_JAVA_OR_FRIDA"],
        }
        documents = {
            "phase3f1_webview_validation_result.json": result_document,
            "phase3f1_evidence_manifest.json": manifest,
            "phase3f1_capability_registry.json": registry,
            "phase3f1_script_artifact_metadata.json": artifact_metadata,
            "phase3f1_device_live_execution.json": execution_report,
        }
        for name, document in documents.items():
            (args.output_dir / name).write_text(json.dumps(document, indent=2, default=str) + "\n")
        lines = [
            "# Phase 3F-1 WebView Bridge Registration Validation", "",
            f"- Target: {target.package_name} / {target.apk_sha256}",
            f"- Capability: {plan.validation_capability}", f"- Candidate: {candidate.candidate_id}",
            f"- Plan: {plan.plan_id}", f"- Validation: {prepared.validation_id}", f"- Execution: {execution_id}",
            f"- Source: {result.source}", f"- Bridge Registration Live: **{result.status}**",
            f"- Evidence Verification: **{manifest['status']}**", "",
            "## Interface Observations", "",
        ]
        events = [item for item in result.observations if item.observation_type == "INTERFACE"]
        if not events:
            lines.append("No registration or removal event was observed. Result is NOT_REPRODUCED, not a vulnerability verdict.")
        for event in events:
            lines.append(f"- {event.interface_event}: {event.interface_class} / {event.interface_name} — `{event.evidence_ref}`")
        lines += ["", "## Limitations", ""] + [f"- {item}" for item in result.limitations]
        lines += ["", "No JavaScript, Bridge method invocation, arbitrary Java/Frida or business-data modification was performed.", ""]
        (args.output_dir / "phase3f1_webview_validation_report.md").write_text("\n".join(lines))
        print(json.dumps(result_document, indent=2, default=str))
    finally:
        service.shutdown()


if __name__ == "__main__":
    main()

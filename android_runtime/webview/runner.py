"""WebView test orchestration through the existing Runtime Task execution path."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from ..core.session_manager import SessionManager
from ..errors import RuntimeEngineError, conflict
from ..models import SessionState, utc_now
from ..tasks.manager import TaskManager
from ..tasks.models import RuntimeTask, TaskStatus, TaskType
from .analysis import FindingValidator
from .models import (
    ExecutedWebViewTest,
    SkippedWebViewTest,
    WebViewExecutionSummary,
    WebViewTestInput,
    WebViewTestPlan,
    WebViewTestReport,
    WebViewTestScope,
    new_test_run_id,
)
from .planner import WebViewNavigationPlanner
from .script_generator import WebViewScriptGenerator


class WebViewTestRunner:
    def __init__(
        self,
        tasks: TaskManager,
        sessions: SessionManager,
        state_dir: str | Path,
        *,
        generator: WebViewScriptGenerator | None = None,
        finding_validator: FindingValidator | None = None,
        navigation_planner: WebViewNavigationPlanner | None = None,
        active_validation=None,
    ) -> None:
        self.tasks = tasks
        self.sessions = sessions
        self.state_dir = Path(state_dir) / "webview"
        self.generator = generator or WebViewScriptGenerator()
        self.finding_validator = finding_validator or FindingValidator()
        self.navigation_planner = navigation_planner or WebViewNavigationPlanner()
        self.active_validation = active_validation

    def _validate_target(self, test_input: WebViewTestInput):
        session = self.sessions.get_session(test_input.session_id)
        expected = (
            session.device_serial,
            session.package_name,
            session.process_name,
            session.pid,
            session.process_identity,
        )
        actual = (
            test_input.device_serial,
            test_input.package_name,
            test_input.process_name,
            test_input.pid,
            test_input.process_identity,
        )
        if expected != actual:
            raise conflict(
                "WEBVIEW_TARGET_MISMATCH",
                "WebView test target differs from the Session start-time identity",
                {
                    "session_id": session.session_id,
                    "expected": {
                        "device_serial": expected[0],
                        "package_name": expected[1],
                        "process_name": expected[2],
                        "pid": expected[3],
                        "process_identity": expected[4],
                    },
                    "actual": test_input.task_target().model_dump(),
                },
            )
        for custom in test_input.custom_scripts:
            if "$new" in custom.source and not test_input.test_constraints.allow_runtime_fixture:
                raise conflict(
                    "WEBVIEW_FIXTURE_NOT_ALLOWED",
                    "Runtime object creation is disabled unless allow_runtime_fixture is explicitly enabled for a controlled test environment",
                    {"session_id": session.session_id},
                )
            if not test_input.test_constraints.allow_network and self._contains_network_load(custom.source):
                raise conflict(
                    "WEBVIEW_NETWORK_NOT_ALLOWED",
                    "Custom Script appears to initiate an HTTP(S) page load while network access is disabled",
                    {"session_id": session.session_id},
                )
        return session

    @staticmethod
    def _contains_network_load(source: str) -> bool:
        lowered = source.lower()
        return ".loadurl(" in lowered and ("http://" in lowered or "https://" in lowered)

    @staticmethod
    def _active_navigation_binding_reason(validation, test_input, discovery_observations) -> str | None:
        reasons = []
        if validation.session_id != test_input.session_id:
            reasons.append("Active Validation Session does not match the WebView test Session")
        expected_target = test_input.task_target()
        target_fields = ("device_serial", "package_name", "process_name", "pid", "process_identity")
        mismatched_fields = [
            name for name in target_fields
            if getattr(validation.target, name) != getattr(expected_target, name)
        ]
        if mismatched_fields:
            reasons.append(
                "Active Validation TaskTarget differs for " + ", ".join(mismatched_fields)
            )
        selected = validation.script_artifact.metadata.get("webview_instance_id")
        if selected is None:
            reasons.append("Active Validation does not bind a WebView instance ID")
        else:
            discovered_ids = set()
            for observation in discovery_observations:
                payload = observation.data.get("payload", observation.data)
                if payload.get("type") != "webview_instance":
                    continue
                instance_id = payload.get("webview_instance_id") or payload.get("instance_id")
                if instance_id is not None:
                    discovered_ids.add(str(instance_id))
            if str(selected) not in discovered_ids:
                reasons.append(
                    f"Active Validation WebView instance {selected} is absent from the current Discovery result"
                )
        approved_url = validation.script_artifact.metadata.get("navigation_test_url")
        current_url = test_input.metadata.get("navigation_test_url")
        if not isinstance(approved_url, str) or not approved_url.strip():
            reasons.append("Active Validation does not bind a valid Navigation URL")
        elif not isinstance(current_url, str) or not current_url.strip():
            reasons.append("The current WebView test does not provide a valid Navigation URL")
        elif approved_url != current_url:
            reasons.append("Active Validation Navigation URL does not match the current WebView test URL")
        else:
            constraint_reason = WebViewNavigationPlanner._constraint_reason(
                current_url, test_input.test_constraints
            )
            if constraint_reason is not None:
                reasons.append(
                    "Active Validation Navigation URL violates the current test constraints: "
                    + constraint_reason
                )
        return "; ".join(reasons) if reasons else None

    def _execute_task(
        self,
        *,
        test_name: str,
        parameters: dict,
        timeout: float,
        test_input: WebViewTestInput,
        test_run_id: str,
        executed: list[ExecutedWebViewTest],
        observations: list,
        evidence_refs: list[str],
        skipped: list[SkippedWebViewTest],
        limitations: list[str],
    ):
        task = RuntimeTask(
            task_type=TaskType.FRIDA_SCRIPT_EXECUTE,
            session_id=test_input.session_id,
            target=test_input.task_target(),
            parameters=parameters,
            timeout=timeout,
            metadata={"test_run_id": test_run_id, "test_name": test_name},
        )
        submitted = self.tasks.submit_task(task)
        result = self.tasks.wait_task(task.task_id, timeout=timeout + 10)
        execution_id = submitted.script_execution_id
        if result is None:
            executed.append(ExecutedWebViewTest(
                test_name=test_name,
                task_id=task.task_id,
                execution_id=execution_id,
                task_status=TaskStatus.TIMED_OUT,
                evidence_ref=f"script://{execution_id}/evidence",
            ))
            skipped.append(SkippedWebViewTest(
                test_name=test_name,
                reason="Task status query exceeded its deadline; underlying work may still be running",
                status="BLOCKED",
            ))
            limitations.append(f"{test_name}: Task result was not confirmed within the wait deadline")
            return None
        script_status = result.result.get("script_status")
        executed.append(ExecutedWebViewTest(
            test_name=test_name,
            task_id=task.task_id,
            execution_id=execution_id,
            task_status=result.status,
            script_status=script_status,
            evidence_ref=f"script://{execution_id}/evidence",
        ))
        observations.extend(result.observations)
        evidence_refs.extend(result.evidence_refs)
        evidence_refs.append(f"script://{execution_id}/evidence")
        if result.status != TaskStatus.SUCCEEDED:
            skipped.append(SkippedWebViewTest(
                test_name=test_name,
                reason=f"Task completed as {result.status.value}; results are partial evidence only",
                status="BLOCKED",
            ))
            limitations.append(f"{test_name}: {result.status.value}; findings are not inferred from Task success alone")
        return result

    def run(self, test_input: WebViewTestInput) -> WebViewTestReport:
        started_at = utc_now()
        test_run_id = new_test_run_id()
        session = self._validate_target(test_input)
        attached_by_runner = False
        if session.status != SessionState.ATTACHED:
            session = self.sessions.attach_session(session.session_id)
            attached_by_runner = True
        active_navigation_requested = (
            WebViewTestScope.NAVIGATION in test_input.test_scope
            and isinstance(test_input.metadata.get("navigation_test_url"), str)
            and bool(test_input.metadata["navigation_test_url"].strip())
        )
        planned_names = ["WEBVIEW_RUNTIME_DISCOVERY"] + (
            ["WEBVIEW_NAVIGATION_ACTIVE_TEST"] if active_navigation_requested else []
        ) + [
            f"CUSTOM_SCRIPT_{index + 1}" for index in range(len(test_input.custom_scripts))
        ]
        plan = WebViewTestPlan(
            test_run_id=test_run_id,
            target=test_input.task_target(),
            planned_tests=planned_names,
        )
        executed: list[ExecutedWebViewTest] = []
        observations = []
        evidence_refs: list[str] = []
        skipped: list[SkippedWebViewTest] = []
        limitations: list[str] = []
        if test_input.metadata.get("controlled_fixture"):
            limitations.append("Controlled runtime fixture: Observations prove the WebView test harness, not natural host App behavior or a host vulnerability")
        try:
            generated = self.generator.build(
                test_input.test_scope,
                controlled_fixture=bool(test_input.metadata.get("controlled_fixture")),
            )
            first_result = self._execute_task(
                test_name="WEBVIEW_RUNTIME_DISCOVERY",
                parameters={
                    "script_version": 1,
                    "source": generated.source,
                    "purpose": generated.purpose,
                    "capabilities": [item.value for item in generated.capabilities],
                    "expected_observations": generated.expected_observations,
                    "metadata": {"webview_builtin_discovery": True},
                },
                timeout=test_input.test_constraints.max_script_timeout,
                test_input=test_input,
                test_run_id=test_run_id,
                executed=executed,
                observations=observations,
                evidence_refs=evidence_refs,
                skipped=skipped,
                limitations=limitations,
            )
            if active_navigation_requested:
                validation_id = test_input.metadata.get("active_validation_id")
                if not isinstance(validation_id, str):
                    skipped.append(SkippedWebViewTest(
                        test_name="WEBVIEW_NAVIGATION_ACTIVE_TEST",
                        reason="Active Navigation requires a separately authorized WEBVIEW_NAVIGATION_VALIDATION",
                        status="BLOCKED",
                    ))
                    limitations.append("WEBVIEW_NAVIGATION_ACTIVE_TEST: authorization is required before any active navigation method call")
                elif first_result is None or first_result.status != TaskStatus.SUCCEEDED:
                    skipped.append(SkippedWebViewTest(
                        test_name="WEBVIEW_NAVIGATION_ACTIVE_TEST",
                        reason="The preceding WebView discovery Task did not succeed",
                        status="BLOCKED",
                    ))
                else:
                    response = self.active_validation.get_status(validation_id)
                    if response.validation.validation_type != "WEBVIEW_NAVIGATION_VALIDATION":
                        skipped.append(SkippedWebViewTest(
                            test_name="WEBVIEW_NAVIGATION_ACTIVE_TEST",
                            reason="The supplied Active Validation is not a WEBVIEW_NAVIGATION_VALIDATION",
                            status="BLOCKED",
                        ))
                    elif response.validation.status not in {"AUTHORIZED", "READY", "RUNNING", "COMPLETED"}:
                        skipped.append(SkippedWebViewTest(
                            test_name="WEBVIEW_NAVIGATION_ACTIVE_TEST",
                            reason=f"Active Validation status is {response.validation.status.value}",
                            status="BLOCKED",
                        ))
                    elif (binding_reason := self._active_navigation_binding_reason(
                        response.validation, test_input, first_result.observations
                    )) is not None:
                        skipped.append(SkippedWebViewTest(
                            test_name="WEBVIEW_NAVIGATION_ACTIVE_TEST",
                            reason=binding_reason,
                            status="BLOCKED",
                        ))
                        limitations.append(
                            f"WEBVIEW_NAVIGATION_ACTIVE_TEST: submission blocked; {binding_reason}"
                        )
                    else:
                        active_response = self.active_validation.submit(validation_id)
                        task_id = active_response.runtime_result.task_id
                        active_timeout = self.tasks.get_task_definition(task_id).timeout + 10
                        active_result = self.tasks.wait_task(task_id, timeout=active_timeout)
                        if active_result is None:
                            active_result = self.tasks.get_task(task_id)
                        nonterminal = {
                            TaskStatus.PENDING, TaskStatus.VALIDATING,
                            TaskStatus.RUNNING, TaskStatus.CANCEL_REQUESTED,
                        }
                        execution_id = active_response.execution.execution_id
                        executed.append(ExecutedWebViewTest(
                            test_name="WEBVIEW_NAVIGATION_ACTIVE_TEST",
                            task_id=active_response.runtime_result.task_id,
                            execution_id=execution_id,
                            task_status=active_result.status,
                            script_status=active_result.result.get("script_status"),
                            evidence_ref=f"script://{execution_id}/evidence",
                        ))
                        evidence_refs.extend(active_result.evidence_refs)
                        evidence_refs.append(f"script://{execution_id}/evidence")
                        if active_result.status in nonterminal:
                            skipped.append(SkippedWebViewTest(
                                test_name="WEBVIEW_NAVIGATION_ACTIVE_TEST",
                                reason=(
                                    "Active Navigation Runtime Task did not reach a terminal state within its wait deadline; "
                                    "partial Observations are not used for a complete report"
                                ),
                                status="BLOCKED",
                            ))
                            limitations.append(
                                "WEBVIEW_NAVIGATION_ACTIVE_TEST: execution incomplete; task remained non-terminal"
                            )
                        else:
                            observations.extend(active_result.observations)
                            if active_result.status != TaskStatus.SUCCEEDED:
                                skipped.append(SkippedWebViewTest(
                                    test_name="WEBVIEW_NAVIGATION_ACTIVE_TEST",
                                    reason=f"Task completed as {active_result.status.value}; results are partial evidence only",
                                    status="BLOCKED",
                                ))
                                limitations.append(f"WEBVIEW_NAVIGATION_ACTIVE_TEST: {active_result.status.value}")
            for index, custom in enumerate(test_input.custom_scripts):
                self._execute_task(
                    test_name=f"CUSTOM_SCRIPT_{index + 1}",
                    parameters={
                        "script_id": custom.script_id,
                        "script_version": custom.script_version,
                        "source": custom.source,
                        "purpose": custom.purpose,
                        "capabilities": list(custom.capabilities),
                        "expected_observations": custom.expected_observations,
                        "metadata": custom.metadata,
                    },
                    timeout=custom.timeout or test_input.test_constraints.max_script_timeout,
                    test_input=test_input,
                    test_run_id=test_run_id,
                    executed=executed,
                    observations=observations,
                    evidence_refs=evidence_refs,
                    skipped=skipped,
                    limitations=limitations,
                )

            if any(item.task_status == TaskStatus.SUCCEEDED for item in executed):
                analysis = self.finding_validator.analyze(observations)
                skipped.extend(analysis.skipped_tests)
                limitations.extend(analysis.limitations)
                findings = analysis.findings[: test_input.test_constraints.max_findings]
            else:
                findings = []
            if attached_by_runner:
                try:
                    self.sessions.detach_session(session.session_id)
                except RuntimeEngineError as exc:
                    limitations.append(f"Runner Detach failed: {exc.detail.error_message}")
        except Exception:
            if attached_by_runner:
                try:
                    self.sessions.detach_session(session.session_id)
                except RuntimeEngineError:
                    pass
            raise

        completed_at = utc_now()
        failed_count = sum(
            item.task_status in {TaskStatus.FAILED, TaskStatus.TIMED_OUT, TaskStatus.STOP_UNCONFIRMED}
            for item in executed
        )
        succeeded_count = sum(item.task_status == TaskStatus.SUCCEEDED for item in executed)
        retention = self._prepare_observation_retention(observations, findings, test_run_id)
        if retention["observation_artifact_ref"]:
            evidence_refs.append(retention["observation_artifact_ref"])
        report = WebViewTestReport(
            test_plan=plan,
            executed_tests=executed,
            **retention,
            findings=findings,
            evidence_refs=list(dict.fromkeys(evidence_refs)),
            skipped_tests=skipped,
            limitations=list(dict.fromkeys(limitations)),
            execution_summary=WebViewExecutionSummary(
                total_tests=len(executed),
                succeeded=succeeded_count,
                failed=failed_count,
                skipped=len(skipped),
                findings_count=len(findings),
                started_at=started_at,
                completed_at=completed_at,
            ),
        )
        self._save(report, observations)
        return report

    @staticmethod
    def _prepare_observation_retention(observations: list, findings: list, test_run_id: str) -> dict:
        total = len(observations)
        referenced_ids = {
            observation_ref
            for finding in findings
            for observation_ref in finding.observation_refs
        }
        actual_ids = {observation.observation_id for observation in observations}
        missing = sorted(referenced_ids - actual_ids)
        if missing:
            raise RuntimeEngineError(
                "WEBVIEW_EVIDENCE_INTEGRITY_ERROR",
                "A Finding references an Observation that is not present in the collected Observation set",
                context={"missing_observation_refs": missing},
                http_status=500,
            )
        if total <= 128:
            return {
                "observations": observations,
                "observations_total": total,
                "observations_retained": total,
                "observations_truncated": 0,
                "truncation_reason": None,
                "observation_artifact_ref": None,
                "integrity_warning": None,
            }
        required = [item for item in observations if item.observation_id in referenced_ids]
        extras = [item for item in observations if item.observation_id not in referenced_ids]
        retained = required + extras[: max(0, 128 - len(required))]
        truncated = total - len(retained)
        if truncated == 0:
            return {
                "observations": retained,
                "observations_total": total,
                "observations_retained": len(retained),
                "observations_truncated": 0,
                "truncation_reason": None,
                "observation_artifact_ref": None,
                "integrity_warning": None,
            }
        return {
            "observations": retained,
            "observations_total": total,
            "observations_retained": len(retained),
            "observations_truncated": truncated,
            "truncation_reason": "Inline report retains up to 128 total Observations when possible; all Finding-referenced Observations are preserved and a full Observation Artifact is persisted",
            "observation_artifact_ref": f"webview://{test_run_id}/observations",
            "integrity_warning": f"{truncated} unreferenced Observations were omitted only from the inline report; no Finding-referenced Observation was dropped",
        }

    @staticmethod
    def _validate_report_references(report: WebViewTestReport) -> None:
        retained_ids = {item.observation_id for item in report.observations}
        missing = sorted({
            observation_ref
            for finding in report.findings
            for observation_ref in finding.observation_refs
        } - retained_ids)
        if missing:
            raise RuntimeEngineError(
                "WEBVIEW_EVIDENCE_INTEGRITY_ERROR",
                "A Finding references an Observation missing from the serialized report",
                context={"missing_observation_refs": missing},
                http_status=500,
            )

    def _save(self, report: WebViewTestReport, all_observations: list) -> None:
        self._validate_report_references(report)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        path = self.state_dir / f"{report.test_plan.test_run_id}.json"
        if report.observation_artifact_ref:
            artifact_path = self.state_dir / f"{report.test_plan.test_run_id}.observations.json"
            self._atomic_write(
                artifact_path,
                json.dumps({
                    "observations_total": len(all_observations),
                    "observations": [item.model_dump(mode="json") for item in all_observations],
                }, indent=2),
            )
        self._atomic_write(path, report.model_dump_json(indent=2))

    def _atomic_write(self, path: Path, content: str) -> None:
        try:
            descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=self.state_dir)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                descriptor = None
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, path)
            temporary = None
        except OSError as exc:
            raise RuntimeEngineError(
                "WEBVIEW_REPORT_PERSISTENCE_FAILED",
                "Unable to persist WebView test report",
                retryable=True,
                context={"test_run_id": report.test_plan.test_run_id, "reason": str(exc)},
                http_status=500,
            ) from exc
        finally:
            if descriptor is not None:
                os.close(descriptor)
            if temporary is not None and os.path.exists(temporary):
                try:
                    os.unlink(temporary)
                except OSError:
                    pass

    def get_report(self, test_run_id: str) -> WebViewTestReport:
        path = self.state_dir / f"{test_run_id}.json"
        try:
            report = WebViewTestReport.model_validate_json(path.read_text(encoding="utf-8"))
            self._validate_report_references(report)
            return report
        except FileNotFoundError as exc:
            raise RuntimeEngineError(
                "WEBVIEW_REPORT_NOT_FOUND",
                "WebView test report does not exist",
                context={"test_run_id": test_run_id},
                http_status=404,
            ) from exc
        except (OSError, ValueError) as exc:
            raise RuntimeEngineError(
                "WEBVIEW_REPORT_INVALID",
                "WebView test report could not be read or validated",
                context={"test_run_id": test_run_id, "reason": str(exc)},
                http_status=500,
            ) from exc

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
    new_test_run_id,
)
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
    ) -> None:
        self.tasks = tasks
        self.sessions = sessions
        self.state_dir = Path(state_dir) / "webview"
        self.generator = generator or WebViewScriptGenerator()
        self.finding_validator = finding_validator or FindingValidator()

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

    def run(self, test_input: WebViewTestInput) -> WebViewTestReport:
        started_at = utc_now()
        test_run_id = new_test_run_id()
        session = self._validate_target(test_input)
        attached_by_runner = False
        if session.status != SessionState.ATTACHED:
            session = self.sessions.attach_session(session.session_id)
            attached_by_runner = True
        planned_names = ["WEBVIEW_RUNTIME_DISCOVERY"] + [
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
            tasks_to_run = [(
                "WEBVIEW_RUNTIME_DISCOVERY",
                {
                    "script_version": 1,
                    "source": generated.source,
                    "purpose": generated.purpose,
                    "capabilities": [item.value for item in generated.capabilities],
                    "expected_observations": generated.expected_observations,
                    "metadata": {"webview_builtin_discovery": True},
                },
                test_input.test_constraints.max_script_timeout,
            )]
            for index, custom in enumerate(test_input.custom_scripts):
                tasks_to_run.append((
                    f"CUSTOM_SCRIPT_{index + 1}",
                    {
                        "script_id": custom.script_id,
                        "script_version": custom.script_version,
                        "source": custom.source,
                        "purpose": custom.purpose,
                        "capabilities": [item.value for item in custom.capabilities],
                        "expected_observations": custom.expected_observations,
                        "metadata": custom.metadata,
                    },
                    custom.timeout or test_input.test_constraints.max_script_timeout,
                ))

            for test_name, parameters, timeout in tasks_to_run:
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
                    continue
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
        report = WebViewTestReport(
            test_plan=plan,
            executed_tests=executed,
            observations=observations[:128],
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
        self._save(report)
        return report

    def _save(self, report: WebViewTestReport) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        path = self.state_dir / f"{report.test_plan.test_run_id}.json"
        descriptor: int | None = None
        temporary: str | None = None
        try:
            descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=self.state_dir)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                descriptor = None
                handle.write(report.model_dump_json(indent=2))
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
            return WebViewTestReport.model_validate_json(path.read_text(encoding="utf-8"))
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

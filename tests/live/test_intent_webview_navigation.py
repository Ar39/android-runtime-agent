from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from getpass import getpass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from android_runtime.active.models import (
    ActiveApprovalRequest,
    ActiveAuthorizationRequest,
    ActiveCapability,
    ActiveValidationPrepareRequest,
    ActiveValidationStatus,
)
from android_runtime.active.operator import TrustedOperatorConsole
from android_runtime.config import load_config
from android_runtime.models import SessionState
from android_runtime.service import RuntimeService
from android_runtime.tasks.models import RuntimeTask, TaskStatus, TaskTarget, TaskType

SERIAL = os.getenv("ANDROID_RUNTIME_LIVE_SERIAL")
PACKAGE = os.getenv("ANDROID_RUNTIME_LIVE_PACKAGE")
ACTIVITY = os.getenv("ANDROID_RUNTIME_LIVE_ACTIVITY")
ACTION = os.getenv("ANDROID_RUNTIME_LIVE_ACTION")
URL_EXTRA = os.getenv("ANDROID_RUNTIME_LIVE_URL_EXTRA", "url")
PID = int(os.getenv("ANDROID_RUNTIME_LIVE_PID")) if os.getenv("ANDROID_RUNTIME_LIVE_PID") else None

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        not all((SERIAL, PACKAGE, ACTIVITY, ACTION)),
        reason="NOT RUN: explicit device, package, Activity, and Intent action are required",
    ),
]


def target_for(session) -> TaskTarget:
    return TaskTarget(
        device_serial=session.device_serial,
        package_name=session.package_name,
        process_name=session.process_name,
        pid=session.pid,
        process_identity=session.process_identity,
    )


def wait_monitor_ready(service, task_id: str, timeout: float = 12.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = service.tasks.get_task(task_id)
        for observation in result.observations:
            payload = observation.data.get("payload", observation.data)
            if payload.get("type") == "intent_monitor_ready":
                assert payload.get("ready") is True, payload
                return payload
        assert result.status not in {
            TaskStatus.FAILED, TaskStatus.TIMED_OUT, TaskStatus.CANCELLED, TaskStatus.STOP_UNCONFIRMED,
        }, result.model_dump(mode="json")
        time.sleep(0.05)
    raise AssertionError("Intent Observation did not become ready")


def test_live_external_intent_extra_generates_webview_finding(tmp_path):
    assert SERIAL and PACKAGE and ACTIVITY and ACTION
    config = load_config()
    config.sessions.state_file = str(tmp_path / "sessions.json")
    config.tasks.state_dir = str(tmp_path / "tasks")
    config.tasks.session_poll_seconds = 0.1
    service = RuntimeService(config)
    requests = []

    class CanaryHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append({"path": self.path, "headers": dict(self.headers), "timestamp": datetime.now(timezone.utc).isoformat()})
            body = b"android-runtime-canary\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), CanaryHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    canary_url = f"http://127.0.0.1:{port}/canary"
    console = None
    attached = None
    artifact = {
        "source": "DEVICE_LIVE", "device_serial": SERIAL, "package_name": PACKAGE,
        "activity": ACTIVITY, "action": ACTION, "canary_url": canary_url,
    }
    try:
        reverse = subprocess.run(
            ["adb", "-s", SERIAL, "reverse", f"tcp:{port}", f"tcp:{port}"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        assert reverse.returncode == 0, reverse.stderr
        target = service.inspector.resolve_target(SERIAL, PACKAGE, PID)
        session = service.sessions.create_session(SERIAL, PACKAGE, target.pid)
        attached = service.sessions.attach_session(session.session_id)
        assert attached.status == SessionState.ATTACHED
        artifact["session_id"] = attached.session_id
        artifact["pid"] = attached.pid

        surface = RuntimeTask(
            task_type=TaskType.INTENT_SURFACE_DISCOVERY,
            session_id=attached.session_id,
            target=target_for(attached),
            parameters={"include_deep_links": True, "max_components": 256, "max_routes": 256},
            timeout=20,
        )
        service.tasks.submit_task(surface)
        assert service.tasks.wait_task(surface.task_id, timeout=30).status == TaskStatus.SUCCEEDED

        observation = RuntimeTask(
            task_type=TaskType.INTENT_RUNTIME_OBSERVATION,
            session_id=attached.session_id,
            target=target_for(attached),
            parameters={
                "surface_task_id": surface.task_id,
                "observation_window_seconds": 8.0,
                "include_current_state": False,
                "capture_values": True,
            },
            timeout=15,
        )
        service.tasks.submit_task(observation)
        artifact["observation_task_id"] = observation.task_id
        artifact["monitor_ready"] = wait_monitor_ready(service, observation.task_id)
        launch = subprocess.run(
            [
                "adb", "-s", SERIAL, "shell", "am", "start", "-W",
                "-a", ACTION, "-c", "android.intent.category.DEFAULT",
                "-n", f"{PACKAGE}/{ACTIVITY}", "--es", URL_EXTRA, canary_url,
            ],
            capture_output=True, text=True, timeout=15, check=False,
        )
        artifact["passive_launch"] = {
            "returncode": launch.returncode, "stdout": launch.stdout.strip(), "stderr": launch.stderr.strip(),
        }
        assert launch.returncode == 0, launch.stderr
        observed = service.tasks.wait_task(observation.task_id, timeout=25)
        assert observed.status == TaskStatus.SUCCEEDED, observed.model_dump(mode="json")
        artifact["passive_observations"] = [item.model_dump(mode="json") for item in observed.observations]
        assert any(
            item.data.get("payload", item.data).get("type") == "intent_observation"
            and any(
                extra.get("value") == canary_url
                for extra in item.data.get("payload", item.data).get("extras", {}).get("items", [])
            )
            for item in observed.observations
        ), "The external URL Extra was not captured by passive Intent Observation"

        analysis = RuntimeTask(
            task_type=TaskType.INTENT_CANDIDATE_ANALYSIS,
            session_id=attached.session_id,
            target=target_for(attached),
            parameters={
                "surface_task_ids": [surface.task_id],
                "observation_task_ids": [observation.task_id],
            },
            timeout=20,
        )
        service.tasks.submit_task(analysis)
        analysis_result = service.tasks.wait_task(analysis.task_id, timeout=30)
        assert analysis_result.status == TaskStatus.SUCCEEDED, analysis_result.model_dump(mode="json")
        artifact["analysis_task_id"] = analysis.task_id
        candidates = [
            item for item in analysis_result.result["candidates"]
            if item.get("component_name") == ACTIVITY
        ]
        assert len(candidates) == 1, analysis_result.result["candidates"]
        candidate = candidates[0]
        plans = [
            item for item in analysis_result.result["validation_plans"]
            if item.get("candidate_id") == candidate["candidate_id"] and item.get("status") == "READY"
        ]
        assert len(plans) == 1, analysis_result.result["validation_plans"]
        plan = plans[0]

        prepared = service.active_validation.prepare(ActiveValidationPrepareRequest(
            analysis_task_id=analysis.task_id,
            candidate_id=candidate["candidate_id"],
            validation_plan_id=plan["plan_id"],
            validation_type="INTENT_DELIVERY_PROBE",
        ))
        validation_id = prepared.validation.validation_id
        artifact["validation_id"] = validation_id
        assert prepared.validation.intent.string_extras.get(URL_EXTRA) == canary_url
        console = TrustedOperatorConsole.from_controlling_tty(service.active_validation.store)
        console.attach()
        expiry = datetime.now(timezone.utc) + timedelta(seconds=300)
        approval = service.active_validation.request_approval(
            validation_id, ActiveApprovalRequest(expires_at=expiry),
        )
        console.approve(approval.approval_request_id)
        token = getpass("Enter the one-time token printed by the trusted Operator TTY: ")
        service.active_validation.authorize(validation_id, ActiveAuthorizationRequest(
            level="ACTIVE_VALIDATION",
            allowed_capabilities=[ActiveCapability.INTENT_DELIVERY_PROBE],
            expires_at=expiry,
            approval_token=token,
        ))
        foreground = subprocess.run(
            ["adb", "-s", SERIAL, "shell", "monkey", "-p", PACKAGE, "-c", "android.intent.category.LAUNCHER", "1"],
            capture_output=True, text=True, timeout=15, check=False,
        )
        artifact["active_foreground_launch"] = {
            "returncode": foreground.returncode,
            "stdout": foreground.stdout.strip(),
            "stderr": foreground.stderr.strip(),
        }
        assert foreground.returncode == 0, foreground.stderr
        time.sleep(0.5)
        submitted = service.active_validation.submit(validation_id)
        task_id = submitted.runtime_result.task_id
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            task_result = service.tasks.get_task(task_id)
            if task_result.status in {
                TaskStatus.SUCCEEDED, TaskStatus.FAILED, TaskStatus.TIMED_OUT,
                TaskStatus.CANCELLED, TaskStatus.STOP_UNCONFIRMED,
            }:
                break
            time.sleep(0.1)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            response = service.active_validation.get_status(validation_id)
            if response.validation.status in {
                ActiveValidationStatus.COMPLETED, ActiveValidationStatus.FAILED,
                ActiveValidationStatus.CANCELLED, ActiveValidationStatus.EXPIRED,
            }:
                break
            time.sleep(0.1)
        artifact["active_validation"] = response.model_dump(mode="json")
        artifact["active_observations"] = [item.model_dump(mode="json") for item in task_result.observations]
        findings = [
            item for item in response.execution.intent.findings
            if item.title == "External Intent Controls WebView Navigation"
        ]
        confirmed = [item for item in findings if item.validation_status.value == "CONFIRMED"]
        assert confirmed, response.model_dump(mode="json")
        finding = confirmed[0]
        assert finding.data_flow["input_url"] == canary_url
        assert finding.data_flow["final_url"] == canary_url
        assert finding.data_flow["input_url_source"] == f"EXTRA:{URL_EXTRA}"
        artifact["finding"] = finding.model_dump(mode="json")
        artifact["canary_requests"] = list(requests)
        assert any(item["path"] == "/canary" for item in requests)
        artifact["status"] = "PASS"
    except Exception as exc:
        artifact["status"] = "FAIL"
        artifact["error"] = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        artifact["canary_requests"] = list(requests)
        output = Path("artifacts/intent_webview_navigation_live.json")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(artifact, indent=2) + "\n")
        if console is not None:
            console.close()
        if attached is not None:
            try:
                service.sessions.detach_session(attached.session_id)
            except Exception:
                pass
        service.shutdown()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        subprocess.run(
            ["adb", "-s", SERIAL, "reverse", "--remove", f"tcp:{port}"],
            capture_output=True, text=True, timeout=10, check=False,
        )

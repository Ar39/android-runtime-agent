from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from android_runtime.config import load_config
from android_runtime.errors import sanitize_text
from android_runtime.models import SessionState
from android_runtime.scripts.models import ScriptExecutionStatus
from android_runtime.service import RuntimeService
from android_runtime.tasks.models import RuntimeTask, TaskStatus, TaskTarget, TaskType

SERIAL = os.getenv("ANDROID_RUNTIME_LIVE_SERIAL")
PACKAGE = os.getenv("ANDROID_RUNTIME_LIVE_PACKAGE", "com.google.android.apps.nexuslauncher")
PID = int(os.getenv("ANDROID_RUNTIME_LIVE_PID")) if os.getenv("ANDROID_RUNTIME_LIVE_PID") else None

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        not SERIAL,
        reason="NOT RUN: an explicit authorized Android device is required for passive Intent observation",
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


_UI_KEYEVENT_ALLOWLIST = frozenset({
    "KEYCODE_ALL_APPS",
    "KEYCODE_BACK",
    "KEYCODE_DPAD_CENTER",
    "KEYCODE_DPAD_DOWN",
    "KEYCODE_DPAD_UP",
    "KEYCODE_ENTER",
    "KEYCODE_HOME",
})
_DELIVERY_STAGES = {"SENT", "RECEIVED", "PROCESSING"}
_TERMINAL_STATUSES = {
    TaskStatus.SUCCEEDED,
    TaskStatus.FAILED,
    TaskStatus.TIMED_OUT,
    TaskStatus.CANCELLED,
    TaskStatus.STOP_UNCONFIRMED,
}


def requested_ui_keyevents() -> list[str]:
    raw = os.getenv("ANDROID_RUNTIME_LIVE_UI_KEYEVENTS", "")
    if not raw:
        return []
    keyevents = [item.strip() for item in raw.split(",") if item.strip()]
    if not 1 <= len(keyevents) <= 4 or any(item not in _UI_KEYEVENT_ALLOWLIST for item in keyevents):
        raise ValueError(
            "ANDROID_RUNTIME_LIVE_UI_KEYEVENTS must contain one to four allowlisted UI keyevent names"
        )
    return keyevents


def requested_ui_tap() -> tuple[int, int] | None:
    raw = os.getenv("ANDROID_RUNTIME_LIVE_UI_TAP", "")
    if not raw:
        return None
    try:
        parts = [int(item.strip()) for item in raw.split(",")]
    except ValueError as exc:
        raise ValueError("ANDROID_RUNTIME_LIVE_UI_TAP must be x,y integer coordinates") from exc
    if len(parts) != 2 or any(item < 0 or item > 10000 for item in parts):
        raise ValueError("ANDROID_RUNTIME_LIVE_UI_TAP must contain bounded x,y integer coordinates")
    return parts[0], parts[1]


def wait_for_monitor_ready(service, task_id: str, timeout: float = 12.0):
    deadline = time.monotonic() + timeout
    latest = None
    while time.monotonic() < deadline:
        latest = service.tasks.get_task(task_id)
        for observation in latest.observations:
            payload = observation.data.get("payload", observation.data)
            if payload.get("type") == "intent_monitor_ready":
                return latest, payload
        if latest.status in _TERMINAL_STATUSES:
            return latest, None
        time.sleep(0.05)
    return latest, None


def submit_surface_task(service, session) -> RuntimeTask:
    task = RuntimeTask(
        task_type=TaskType.INTENT_SURFACE_DISCOVERY,
        session_id=session.session_id,
        target=target_for(session),
        parameters={"include_deep_links": True, "max_components": 256, "max_routes": 256},
        timeout=20,
    )
    service.tasks.submit_task(task)
    return task


def test_live_intent_observation_is_passive_and_evidence_linked(tmp_path):
    """Observe an existing Activity Intent; never dispatch or mutate an Intent."""
    assert SERIAL and PACKAGE
    config = load_config()
    config.sessions.state_file = str(tmp_path / "sessions.json")
    config.tasks.state_dir = str(tmp_path / "tasks")
    config.tasks.session_poll_seconds = 0.1
    service = RuntimeService(config)
    artifact_path = Path(os.getenv(
        "ANDROID_RUNTIME_LIVE_INTENT_OBSERVATION_EVIDENCE",
        "artifacts/phase3b_intent_observation_live.json",
    ))
    artifact: dict = {
        "test_type": "LIVE_INTENT_OBSERVATION",
        "requested_device_serial": SERIAL,
        "requested_package_name": PACKAGE,
        "requested_pid": PID,
        "status": "NOT RUN",
        "active_dispatch": False,
    }
    session = None
    attachment_id = None
    closed = False
    skip_reason = None
    try:
        target = service.inspector.resolve_target(SERIAL, PACKAGE, PID)
        artifact["target"] = target.model_dump(mode="json")
        session = service.sessions.create_session(SERIAL, PACKAGE, target.pid)
        artifact["session_created"] = session.model_dump(mode="json")
        artifact["status"] = "RUNNING"

        surface_task = RuntimeTask(
            task_type=TaskType.INTENT_SURFACE_DISCOVERY,
            session_id=session.session_id,
            target=target_for(session),
            parameters={"include_deep_links": True, "max_components": 256, "max_routes": 256},
            timeout=20,
        )
        service.tasks.submit_task(surface_task)
        surface_result = service.tasks.wait_task(surface_task.task_id, timeout=30)
        assert surface_result is not None
        artifact["surface_result"] = surface_result.model_dump(mode="json")
        assert surface_result.status == TaskStatus.SUCCEEDED, surface_result.model_dump(mode="json")

        attached = service.sessions.attach_session(session.session_id)
        attachment_id = attached.frida_attachment_id
        artifact["attached"] = attached.model_dump(mode="json")
        assert attached.status == SessionState.ATTACHED
        assert attachment_id

        observation_task = RuntimeTask(
            task_type=TaskType.INTENT_RUNTIME_OBSERVATION,
            session_id=attached.session_id,
            target=target_for(attached),
            parameters={
                "surface_task_id": surface_task.task_id,
                "observation_window_seconds": 2.0,
                "include_current_state": True,
                "capture_values": False,
            },
            timeout=15,
        )
        service.tasks.submit_task(observation_task)
        result = service.tasks.wait_task(observation_task.task_id, timeout=25)
        assert result is not None
        artifact["observation_result"] = result.model_dump(mode="json")
        assert result.status == TaskStatus.SUCCEEDED, result.model_dump(mode="json")

        assert result.script_execution_id
        evidence = service.tasks.get_script_evidence(result.script_execution_id)
        artifact["script_evidence"] = evidence.model_dump(mode="json")
        assert evidence.execution_status == ScriptExecutionStatus.SCRIPT_COMPLETED
        assert evidence.task_id == observation_task.task_id
        assert evidence.session_id == attached.session_id
        assert evidence.process_identity == attached.process_identity

        payloads = [item.data.get("payload", item.data) for item in result.observations]
        ready = next((item for item in payloads if item.get("type") == "intent_monitor_ready"), None)
        assert ready is not None, "The governed Observation Script did not report Hook installation"
        events = [item for item in payloads if item.get("type") == "intent_observation"]
        current_observation = next(
            (
                observation for observation in result.observations
                if observation.data.get("payload", observation.data).get("type") == "intent_observation"
                and observation.data.get("payload", observation.data).get("delivery_stage") == "CURRENT_STATE"
            ),
            None,
        )
        current = (
            current_observation.data.get("payload", current_observation.data)
            if current_observation is not None else None
        )
        if ready.get("ready") is not True:
            skip_reason = "UNSUPPORTED: one or more passive Intent Hooks were unavailable on this device"
        elif current is None:
            skip_reason = "SKIPPED: no current Activity Intent was observable; no Intent was dispatched to create one"
        else:
            assert current["task_id"] == observation_task.task_id
            assert current["session_id"] == attached.session_id
            assert current["package_name"] == PACKAGE
            assert current["observation_source"] == "activity_mIntent_field"
            assert current["runtime_behavior"] == "CURRENT_STATE_SNAPSHOT"
            assert current["delivery_stage"] == "CURRENT_STATE"
            assert result.result["observation_count"] == len(events)
            correlations = result.result["correlations"]
            assert len(correlations) == len(events)
            assert current_observation is not None
            correlation = next(
                item for item in correlations
                if item["observation_id"] == current_observation.observation_id
            )
            assert correlation["delivery_verified"] is False
            assert correlation["business_outcome_verified"] is False
            assert f"task://{observation_task.task_id}/result" in correlation["evidence_refs"]
            assert any(ref.startswith("script://") for ref in correlation["evidence_refs"])
            for observation in result.observations:
                assert observation.target == target_for(attached)
            artifact["status"] = "PASS"
    except Exception as exc:
        artifact["status"] = "FAILED"
        artifact["error"] = sanitize_text(f"{type(exc).__name__}: {exc}")
        raise
    finally:
        if session is not None and not closed:
            try:
                detached = service.sessions.detach_session(session.session_id)
                closed = detached.status == SessionState.CLOSED
                artifact["detached"] = detached.model_dump(mode="json")
                if attachment_id:
                    attachment = service.frida.get_session_status(attachment_id)
                    artifact["attachment_after_detach"] = attachment.model_dump(mode="json")
            except Exception as cleanup_error:
                artifact["cleanup_error"] = sanitize_text(
                    f"{type(cleanup_error).__name__}: {cleanup_error}"
                )
        service.shutdown()
        if skip_reason:
            artifact["status"] = "SKIPPED"
            artifact["skip_reason"] = skip_reason
        artifact_path.parent.mkdir(parents=True, exist_ok=True)
        artifact_path.write_text(json.dumps(artifact, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"LIVE_INTENT_OBSERVATION_EVIDENCE={artifact_path.resolve()} status={artifact['status']}")
    assert closed, "The explicitly bound Live Session did not reach CLOSED during cleanup"
    if attachment_id:
        assert artifact.get("attachment_after_detach", {}).get("status") == "CLOSED", (
            "The Frida attachment did not reach CLOSED during cleanup"
        )
    if skip_reason:
        pytest.skip(skip_reason)


def test_live_intent_observation_captures_normal_ui_delivery(tmp_path):
    """Use ordinary UI navigation outside the passive Script to seek a delivery event."""
    keyevents = requested_ui_keyevents()
    tap = requested_ui_tap()
    if keyevents and tap is not None:
        raise ValueError("Configure only one of ANDROID_RUNTIME_LIVE_UI_KEYEVENTS and ANDROID_RUNTIME_LIVE_UI_TAP")
    if not keyevents and tap is None:
        pytest.skip(
            "SKIPPED: set ANDROID_RUNTIME_LIVE_UI_KEYEVENTS or ANDROID_RUNTIME_LIVE_UI_TAP for authorized normal UI navigation"
        )
    assert SERIAL and PACKAGE
    config = load_config()
    config.sessions.state_file = str(tmp_path / "sessions.json")
    config.tasks.state_dir = str(tmp_path / "tasks")
    config.tasks.session_poll_seconds = 0.1
    service = RuntimeService(config)
    artifact_path = Path(os.getenv(
        "ANDROID_RUNTIME_LIVE_INTENT_DELIVERY_EVIDENCE",
        "artifacts/phase3b_intent_delivery_live.json",
    ))
    artifact: dict = {
        "test_type": "LIVE_INTENT_DELIVERY_OBSERVATION",
        "requested_device_serial": SERIAL,
        "requested_package_name": PACKAGE,
        "requested_pid": PID,
        "ui_keyevents": keyevents,
        "ui_tap": tap,
        "active_dispatch": False,
        "status": "NOT RUN",
    }
    session = None
    attachment_id = None
    closed = False
    skip_reason = None
    try:
        target = service.inspector.resolve_target(SERIAL, PACKAGE, PID)
        artifact["target"] = target.model_dump(mode="json")
        session = service.sessions.create_session(SERIAL, PACKAGE, target.pid)
        artifact["session_created"] = session.model_dump(mode="json")
        artifact["status"] = "RUNNING"

        surface_task = submit_surface_task(service, session)
        surface_result = service.tasks.wait_task(surface_task.task_id, timeout=30)
        assert surface_result is not None
        artifact["surface_result"] = surface_result.model_dump(mode="json")
        assert surface_result.status == TaskStatus.SUCCEEDED, surface_result.model_dump(mode="json")

        attached = service.sessions.attach_session(session.session_id)
        attachment_id = attached.frida_attachment_id
        artifact["attached"] = attached.model_dump(mode="json")
        assert attached.status == SessionState.ATTACHED
        assert attachment_id

        observation_task = RuntimeTask(
            task_type=TaskType.INTENT_RUNTIME_OBSERVATION,
            session_id=attached.session_id,
            target=target_for(attached),
            parameters={
                "surface_task_id": surface_task.task_id,
                "observation_window_seconds": 6.0,
                "include_current_state": True,
                "capture_values": False,
            },
            timeout=15,
        )
        service.tasks.submit_task(observation_task)
        ready_result, ready = wait_for_monitor_ready(service, observation_task.task_id)
        assert ready_result is not None
        artifact["ready_result"] = ready_result.model_dump(mode="json")
        assert ready is not None, (
            "The Observation Task did not publish intent_monitor_ready before its delivery window"
        )
        artifact["monitor_ready"] = ready
        if ready.get("ready") is not True:
            skip_reason = "UNSUPPORTED: one or more passive Intent Hooks were unavailable on this device"
        else:
            try:
                if tap is not None:
                    # A single ordinary touch on an explicitly selected UI
                    # control, never an Intent dispatch API.
                    service.adb._run(
                        ["shell", "input", "tap", str(tap[0]), str(tap[1])],
                        serial=SERIAL,
                        timeout_seconds=5,
                    )
                    artifact.setdefault("ui_actions", []).append(f"tap:{tap[0]},{tap[1]}")
                    time.sleep(0.4)
                for keyevent in keyevents:
                    # This is normal UI input outside Frida. It is not an
                    # Intent dispatch API and is restricted to the allowlist.
                    service.adb._run(
                        ["shell", "input", "keyevent", keyevent],
                        serial=SERIAL,
                        timeout_seconds=5,
                    )
                    artifact.setdefault("ui_actions", []).append(keyevent)
                    time.sleep(0.4)
            except Exception as exc:
                skip_reason = f"SKIPPED: normal UI interaction was unavailable: {type(exc).__name__}"
                artifact["ui_error"] = sanitize_text(f"{type(exc).__name__}: {exc}")

        result = service.tasks.wait_task(observation_task.task_id, timeout=25)
        assert result is not None
        artifact["observation_result"] = result.model_dump(mode="json")
        if not skip_reason:
            assert result.status == TaskStatus.SUCCEEDED, result.model_dump(mode="json")
        if result.script_execution_id and result.status == TaskStatus.SUCCEEDED:
            evidence = service.tasks.get_script_evidence(result.script_execution_id)
            artifact["script_evidence"] = evidence.model_dump(mode="json")
        if not skip_reason:
            assert result.script_execution_id
            assert evidence.execution_status == ScriptExecutionStatus.SCRIPT_COMPLETED
            assert evidence.task_id == observation_task.task_id
            assert evidence.session_id == attached.session_id
            assert evidence.process_identity == attached.process_identity
            delivery_observation = next(
                (
                    observation for observation in result.observations
                    if observation.data.get("payload", observation.data).get("type") == "intent_observation"
                    and observation.data.get("payload", observation.data).get("delivery_stage") in _DELIVERY_STAGES
                ),
                None,
            )
            if delivery_observation is None:
                skip_reason = "SKIPPED: the authorized UI navigation produced no observable SENT/RECEIVED/PROCESSING event"
            else:
                delivery = delivery_observation.data.get("payload", delivery_observation.data)
                assert delivery["delivery_stage"] in _DELIVERY_STAGES
                assert delivery["delivery_stage"] != "CURRENT_STATE"
                assert delivery["event_type"] != "ACTIVITY_CURRENT_INTENT"
                assert delivery["package_name"] == PACKAGE
                assert delivery["task_id"] == observation_task.task_id
                assert delivery["session_id"] == attached.session_id
                assert delivery.get("target_component") or delivery.get("source_component")
                assert delivery_observation.evidence_ref
                correlation = next(
                    item for item in result.result["correlations"]
                    if item["observation_id"] == delivery_observation.observation_id
                )
                assert delivery_observation.evidence_ref in correlation["evidence_refs"]
                assert f"task://{observation_task.task_id}/result" in correlation["evidence_refs"]
                assert any(
                    message.evidence_ref == delivery_observation.evidence_ref
                    for message in evidence.frida_messages
                )
                for observation in result.observations:
                    assert observation.target == target_for(attached)
                artifact["delivery"] = {
                    "stage": delivery["delivery_stage"],
                    "event_type": delivery["event_type"],
                    "target_component": delivery.get("target_component"),
                    "source_component": delivery.get("source_component"),
                    "observation_id": delivery_observation.observation_id,
                    "evidence_ref": delivery_observation.evidence_ref,
                }
                artifact["status"] = "PASS"
    except Exception as exc:
        artifact["status"] = "FAILED"
        artifact["error"] = sanitize_text(f"{type(exc).__name__}: {exc}")
        raise
    finally:
        if session is not None and not closed:
            try:
                detached = service.sessions.detach_session(session.session_id)
                closed = detached.status == SessionState.CLOSED
                artifact["detached"] = detached.model_dump(mode="json")
                if attachment_id:
                    attachment = service.frida.get_session_status(attachment_id)
                    artifact["attachment_after_detach"] = attachment.model_dump(mode="json")
            except Exception as cleanup_error:
                artifact["cleanup_error"] = sanitize_text(
                    f"{type(cleanup_error).__name__}: {cleanup_error}"
                )
        service.shutdown()
        if skip_reason:
            artifact["status"] = "SKIPPED"
            artifact["skip_reason"] = skip_reason
        artifact_path.parent.mkdir(parents=True, exist_ok=True)
        artifact_path.write_text(json.dumps(artifact, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"LIVE_INTENT_DELIVERY_EVIDENCE={artifact_path.resolve()} status={artifact['status']}")
    assert closed, "The explicitly bound Live Session did not reach CLOSED during cleanup"
    if attachment_id:
        assert artifact.get("attachment_after_detach", {}).get("status") == "CLOSED", (
            "The Frida attachment did not reach CLOSED during cleanup"
        )
    if skip_reason:
        pytest.skip(skip_reason)

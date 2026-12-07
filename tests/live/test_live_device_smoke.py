from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from android_runtime.config import load_config
from android_runtime.errors import sanitize_text
from android_runtime.models import SessionState
from android_runtime.service import RuntimeService

SERIAL = os.getenv("ANDROID_RUNTIME_LIVE_SERIAL")
PACKAGE = os.getenv("ANDROID_RUNTIME_LIVE_PACKAGE")
PID = int(os.getenv("ANDROID_RUNTIME_LIVE_PID")) if os.getenv("ANDROID_RUNTIME_LIVE_PID") else None

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        not SERIAL or not PACKAGE,
        reason="SKIPPED: set ANDROID_RUNTIME_LIVE_SERIAL and ANDROID_RUNTIME_LIVE_PACKAGE for a real authorized device/app",
    ),
]


def test_live_device_runtime_smoke(tmp_path):
    """Real-device evidence only; this test never substitutes mocks."""
    assert SERIAL is not None and PACKAGE is not None
    evidence_path = Path(os.getenv(
        "ANDROID_RUNTIME_LIVE_EVIDENCE", "artifacts/live_smoke_evidence.json"
    ))
    config = load_config()
    config.sessions.state_file = str(tmp_path / "live_sessions.json")
    service = RuntimeService(config)
    evidence: dict = {
        "test_type": "LIVE_DEVICE",
        "requested_device_serial": SERIAL,
        "requested_package_name": PACKAGE,
        "requested_pid": PID,
        "status": "FAILED",
        "steps": {},
    }
    session = None
    attachment_id = None
    try:
        devices = service.devices.list_devices()
        evidence["steps"]["1_devices"] = devices.model_dump(mode="json")
        selected = next((device for device in devices.devices if device.serial == SERIAL), None)
        assert selected is not None, f"Explicit device {SERIAL} is not connected"
        assert selected.state == "device", f"Device state is {selected.state}, not ready"

        info = service.devices.get_device_info(SERIAL)
        evidence["steps"]["2_device_info"] = info.model_dump(mode="json")
        assert info.android_version

        target = service.inspector.resolve_target(SERIAL, PACKAGE, PID)
        evidence["steps"]["3_target_app"] = target.model_dump(mode="json")
        assert target.package_name == PACKAGE
        assert target.pid == (PID if PID is not None else target.pid)

        session = service.sessions.create_session(SERIAL, PACKAGE, target.pid)
        evidence["steps"]["4_session_created"] = session.model_dump(mode="json")
        assert session.device_serial == SERIAL
        assert session.package_name == PACKAGE
        assert session.pid == target.pid

        frida_status = service.devices.get_frida_status(SERIAL)
        evidence["steps"]["5_frida_status"] = frida_status.model_dump(mode="json")
        assert frida_status.server_reachable, "Frida Server is not reachable"
        assert frida_status.compatible is not False, "Frida Client/Server are incompatible"

        attached = service.sessions.attach_session(session.session_id)
        attachment_id = attached.frida_attachment_id
        evidence["steps"]["6_attached"] = attached.model_dump(mode="json")
        assert attached.status == SessionState.ATTACHED
        assert attachment_id

        current = service.sessions.get_session(session.session_id)
        evidence["steps"]["7_session_status"] = current.model_dump(mode="json")
        assert current.status == SessionState.ATTACHED

        observation = service.sessions.get_observation(session.session_id)
        evidence["steps"]["8_observation"] = observation.model_dump(mode="json")
        assert observation.runtime.frida_attached is True
        assert observation.process.identity_verified is True
        assert observation.application.package_name == PACKAGE
        assert observation.process.pid == target.pid

        detached = service.sessions.detach_session(session.session_id)
        evidence["steps"]["9_detached"] = detached.model_dump(mode="json")
        assert detached.status == SessionState.CLOSED
        assert detached.frida_attachment_id is None

        frida_attachment = service.frida.get_session_status(attachment_id)
        stored = service.frida._attachments.get(attachment_id)
        evidence["steps"]["10_resource_cleanup"] = {
            "frida_status": frida_attachment.model_dump(mode="json"),
            "live_session_reference_released": stored is None or stored.session is None,
            "live_device_reference_released": stored is None or stored.device is None,
        }
        assert frida_attachment.status.value == "CLOSED"
        assert stored is None or (stored.session is None and stored.device is None)
        evidence["status"] = "PASS"
    except Exception as exc:
        evidence["error"] = sanitize_text(f"{type(exc).__name__}: {exc}")
        raise
    finally:
        if session is not None and evidence["status"] != "PASS":
            try:
                cleanup = service.sessions.detach_session(session.session_id)
                evidence["failure_cleanup"] = cleanup.model_dump(mode="json")
            except Exception as cleanup_error:
                evidence["failure_cleanup_error"] = sanitize_text(cleanup_error)
        service.shutdown()
        evidence_path.parent.mkdir(parents=True, exist_ok=True)
        evidence_path.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"LIVE_EVIDENCE={evidence_path.resolve()} status={evidence['status']}")

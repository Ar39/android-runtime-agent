import hashlib
import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from android_runtime.installed_apps import DEFAULT_INSECURESHOP_PACKAGE as PACKAGE
from android_runtime.models import DeviceSummary
from scripts import insecureshop_live as live


@pytest.mark.parametrize("serial", [None, "missing", "offline"])
def test_unique_device_required(serial):
    devices = [DeviceSummary(serial="phone", state="device"), DeviceSummary(serial="offline", state="offline")]
    if serial is None:
        with pytest.raises(live.Blocked):
            live.select_device(devices, serial)
    elif serial == "missing":
        with pytest.raises(live.Blocked):
            live.select_device(devices, serial)
    else:
        with pytest.raises(live.Blocked):
            live.select_device(devices, serial)
    assert live.select_device(devices, "phone") == "phone"


def test_install_refuses_silent_existing_or_wrong_apk(tmp_path):
    service = Mock()
    service.adb.list_devices.return_value = [DeviceSummary(serial="phone", state="device")]
    apk = tmp_path / "local.apk"
    apk.write_bytes(b"test-apk")
    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    with pytest.raises(live.Blocked, match="approve-install"):
        live.install_local(service, "phone", PACKAGE, apk, digest, False)
    with pytest.raises(live.Blocked, match="SHA-256"):
        live.install_local(service, "phone", PACKAGE, apk, "0" * 64, True)
    service.adb.list_installed_packages.return_value = [PACKAGE]
    with pytest.raises(live.Blocked, match="already installed"):
        live.install_local(service, "phone", PACKAGE, apk, digest, True)
    service.adb.install.assert_not_called() if hasattr(service.adb, "install") else None


def test_live_rejects_simulated_adapters():
    service = Mock()
    record = Mock()
    response = Mock()
    with pytest.raises(live.Blocked, match="Simulated adapters"):
        live.live_response(service, Mock(), record, response, Mock())


def test_report_distinguishes_preflight_and_not_run():
    report = live.base_report("preflight", PACKAGE)
    assert report["source"] == "DEVICE_PREFLIGHT" and report["status"] == "BLOCKED"
    assert report["security_outcome"] == "NOT_EVALUATED" and report["tests"] == []
    assert "SIMULATED" not in json.dumps(report)

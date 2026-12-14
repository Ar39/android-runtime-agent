import hashlib
import json
from types import SimpleNamespace
from unittest.mock import Mock
import xml.etree.ElementTree as ElementTree

import pytest

from android_runtime.adapters.adb_adapter import ADBAdapter
from android_runtime.errors import RuntimeEngineError
from android_runtime.intents import fixture
from android_runtime.models import DeviceSummary
from scripts import fixture_live as live


def test_private_manifest():
    root = ElementTree.parse(fixture.BUILD.parents[3] / "AndroidManifest.xml").getroot()
    assert not root.findall("uses-permission")
    prefix = "{http://schemas.android.com/apk/res/android}"
    name = prefix + "name"
    activities = {item.attrib[name]: item for item in root.findall("application/activity")}
    assert set(activities) == {".SelfTest", ".EchoActivity", ".LinkActivity"}
    for component, activity in activities.items():
        assert activity.get(prefix + "exported") == ("true" if component == ".SelfTest" else "false")
        if component == ".SelfTest":
            continue
        filters = activity.findall("intent-filter")
        assert len(filters) == 1
        assert [item.get(name) for item in filters[0].findall("action")] == [fixture.ACTION]
        assert [item.get(name) for item in filters[0].findall("category")] == [fixture.CATEGORY]
        expected = [{prefix + "scheme": "fixture", prefix + "host": "local.invalid", prefix + "path": "/echo"}]
        assert [item.attrib for item in filters[0].findall("data")] == (expected if component == ".LinkActivity" else [])


def test_build_digest(tmp_path, monkeypatch):
    apk = tmp_path / fixture.APK.name
    monkeypatch.setattr(fixture, "BUILD", tmp_path)
    monkeypatch.setattr(fixture, "APK", apk)
    with pytest.raises(RuntimeEngineError, match="Build the private fixture"):
        fixture.build_metadata()
    apk.write_bytes(b"test-only")
    data = dict(package_name=fixture.PACKAGE, version="3.0", version_code=3, variant="debug", apk=apk.name,
                sha256=hashlib.sha256(apk.read_bytes()).hexdigest(), compile_sdk=34, target_sdk=34, min_sdk=23,
                build_tools="34.0.0", agp="8.3.2", java="21", gradle="8.5")
    (tmp_path / "fixture.json").write_text(json.dumps(data))
    assert fixture.build_metadata() == data
    apk.write_bytes(b"changed")
    with pytest.raises(RuntimeEngineError, match="digest mismatch"):
        fixture.build_metadata()


@pytest.mark.parametrize("serial", [None, "missing", "offline"])
def test_unique_device(serial):
    devices = [DeviceSummary(serial="phone", state="device"), DeviceSummary(serial="offline", state="offline")]
    with pytest.raises(live.Blocked):
        live.select_device(devices, serial)
    assert live.select_device(devices, "phone") == "phone"


@pytest.mark.parametrize("path", ["/data/app/other.app-abc/base.apk", "/data/app/org.example.runtimefixture-abc/other.apk",
                                  "/data/app/org.example.runtimefixture-abc/base.apk\npackage:other", "/not-an-apk"])
def test_reject_nonfixture_path(monkeypatch, path):
    adb = ADBAdapter()
    run = Mock(return_value=SimpleNamespace(stdout="package:" + path))
    monkeypatch.setattr(adb, "_run", run)
    with pytest.raises(RuntimeEngineError):
        adb.fixture_apk_hash("phone")
    assert run.call_count == 1


def test_installed_digest(monkeypatch):
    adb = ADBAdapter()
    path = f"/data/app/~~Abc-==/{fixture.PACKAGE}-vABCDEFG_==/base.apk"
    run = Mock(side_effect=[SimpleNamespace(stdout=f"package:{path}\n"), SimpleNamespace(stdout="e" * 64 + "  " + path)])
    monkeypatch.setattr(adb, "_run", run)
    assert adb.fixture_apk_hash("phone") == "e" * 64
    run.assert_called_with(["shell", "sha256sum", path], serial="phone")


@pytest.mark.parametrize("fault", ["installed", "digest", "frida", "sdk"])
def test_install_rejected(monkeypatch, fault):
    service = Mock()
    service.adb.list_devices.return_value = [DeviceSummary(serial="phone", state="device")]
    service.adb.get_device_info.return_value = SimpleNamespace(sdk=22 if fault == "sdk" else 33, state="device",
                                                               android_version="13", model="phone")
    service.frida.get_device_frida_version.return_value.server_reachable = fault != "frida"
    service.adb.list_installed_packages.return_value = [fixture.PACKAGE] if fault == "installed" else []
    monkeypatch.setattr(live, "sdk_tools", lambda: None)
    monkeypatch.setattr(live, "verify_apk", lambda tools: {"sha256": "e" * 64})
    run = Mock()
    monkeypatch.setattr(live.subprocess, "run", run)
    with pytest.raises(live.Blocked, match="Install refused"):
        live.preflight(service, {}, "phone", "a" * 64 if fault == "digest" else "e" * 64)
    run.assert_not_called()


def test_receipt_is_per_dispatch_and_event():
    code = "012345abcdef"
    digest = hashlib.sha256(f"dispatch:event:{code}".encode()).hexdigest()
    intent = SimpleNamespace(dispatch_id="dispatch", fixture_event_id="event", receipt_hash=digest)
    live.verify_receipt(intent, code)
    for field in ("dispatch_id", "fixture_event_id", "receipt_hash"):
        changed = SimpleNamespace(**{**vars(intent), field: "other"})
        with pytest.raises(live.Blocked):
            live.verify_receipt(changed, code)
    with pytest.raises(live.Blocked):
        live.verify_receipt(intent, "")

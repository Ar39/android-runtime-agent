from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from android_runtime.adapters.adb_adapter import ADBAdapter
from android_runtime.errors import RuntimeEngineError
from android_runtime.installed_apps import (
    InstalledTargetBinding, discover_installed_app, launchable_activities,
    parse_installed_package_metadata, require_current_target,
)
from android_runtime.models import DeviceInfo, ProcessInfo
from tests.integration.test_insecureshop_delivery import DUMP, PACKAGE


def test_installed_target_discovery_from_device_pm_and_apk():
    adb = Mock()
    adb.get_device_info.return_value = DeviceInfo(
        serial="phone", state="device", android_version="14", sdk=34)
    adb.list_installed_packages.return_value = [PACKAGE]
    adb.installed_apk_identity.return_value = {
        "path": "/data/app/actual/base.apk",
        "paths": ["/data/app/actual/base.apk"],
        "sha256": "a" * 64,
    }
    adb.dump_package.return_value = DUMP
    adb.list_running_processes_with_uid.return_value = [ProcessInfo(pid=42, uid=10123, name=PACKAGE)]
    target = discover_installed_app(adb, "phone")
    assert target.status == "READY" and target.source == "DEVICE_PREFLIGHT"
    assert target.version_name == "4.2-device" and target.version_code == 42
    assert target.apk_sha256 == "a" * 64 and target.apk_path.endswith("base.apk")
    assert target.target_binding == InstalledTargetBinding(
        device_serial="phone", package_name=PACKAGE, apk_sha256="a" * 64)
    assert [item.component_name for item in target.declared_activities] == [
        PACKAGE + ".DiscoveredLinkActivity", PACKAGE + ".ExplicitActivity", PACKAGE + ".NoFilterActivity"]
    assert [item.exported for item in target.declared_activities] == [True, True, None]
    assert target.requested_permissions == ["android.permission.INTERNET"]
    assert target.processes[0].pid == 42
    assert target.discovery.deep_links[0].scheme == "actualscheme"
    assert target.discovery.runtime_verified is False
    assert target.manifest_evidence_ref and target.target_evidence_ref


def test_not_installed_is_blocked_with_install_guidance():
    adb = Mock()
    adb.get_device_info.return_value = DeviceInfo(serial="phone", state="device", sdk=34)
    adb.list_installed_packages.return_value = []
    with pytest.raises(RuntimeEngineError) as caught:
        discover_installed_app(adb, "phone")
    assert caught.value.error_code == "INSTALLED_APP_NOT_FOUND"
    assert caught.value.detail.context["status"] == "BLOCKED"
    assert "trusted local APK explicitly" in caught.value.detail.error_message
    adb.installed_apk_identity.assert_not_called()


def test_version_permission_and_launcher_fields_remain_unknown_when_absent():
    metadata = parse_installed_package_metadata(PACKAGE, f"Package [{PACKAGE}]:\n    activities:\n")
    assert metadata["version_name"] is None and metadata["version_code"] is None
    assert metadata["requested_permissions"] == [] and metadata["declared_permissions"] == []
    discovery = SimpleNamespace(components=[])
    assert launchable_activities(discovery) == []


def test_installed_apk_hash_uses_actual_device_base_apk(monkeypatch):
    adb = ADBAdapter()
    path = "/data/app/~~id/com.insecureshop-token/base.apk"
    run = Mock(side_effect=[
        SimpleNamespace(stdout=f"package:{path}\n"),
        SimpleNamespace(stdout="e" * 64 + "  " + path + "\n"),
        SimpleNamespace(stdout=f"package:{path}\n"),
    ])
    monkeypatch.setattr(adb, "_run", run)
    assert adb.installed_apk_hash("phone", PACKAGE) == "e" * 64
    assert run.call_args_list[0].args[0] == ["shell", "pm", "path", PACKAGE]
    assert run.call_args_list[1].args[0] == ["shell", "sha256sum", path]
    assert run.call_count == 3


@pytest.mark.parametrize("path", [
    "relative/base.apk", "/data/app/base.apk\npackage:/other/base.apk", "/not-an-apk",
])
def test_apk_path_or_multiple_base_is_fail_closed(monkeypatch, path):
    adb = ADBAdapter()
    monkeypatch.setattr(adb, "_run", Mock(return_value=SimpleNamespace(stdout="package:" + path)))
    with pytest.raises(RuntimeEngineError):
        adb.installed_apk_identity("phone", PACKAGE)


def test_apk_change_invalidates_target_binding():
    binding = InstalledTargetBinding(device_serial="phone", package_name=PACKAGE, apk_sha256="a" * 64)
    adb = Mock()
    adb.installed_apk_identity.return_value = {"path": "/base.apk", "paths": ["/base.apk"], "sha256": "b" * 64}
    with pytest.raises(RuntimeEngineError) as caught:
        require_current_target(adb, binding)
    assert caught.value.error_code == "ACTIVE_APK_HASH_MISMATCH"
    adb.installed_apk_identity.return_value["sha256"] = "a" * 64
    require_current_target(adb, binding)


def test_duplicate_pm_path_rows_are_deduplicated_before_layout_validation(monkeypatch):
    adb = ADBAdapter()
    path = "/data/app/single/base.apk"
    run = Mock(side_effect=[
        SimpleNamespace(stdout=f"package:{path}\npackage:{path}\n"),
        SimpleNamespace(stdout="d" * 64 + "  " + path),
        SimpleNamespace(stdout=f"package:{path}\n"),
    ])
    monkeypatch.setattr(adb, "_run", run)
    identity = adb.installed_apk_identity("phone", PACKAGE)
    assert identity["paths"] == [path] and identity["sha256"] == "d" * 64


def test_multiple_apk_paths_fail_before_hashing(monkeypatch):
    adb = ADBAdapter()
    paths = ["/data/app/pkg/base.apk", "/data/app/pkg/split_config.arm64_v8a.apk"]
    run = Mock(return_value=SimpleNamespace(stdout="".join(f"package:{path}\n" for path in paths)))
    monkeypatch.setattr(adb, "_run", run)
    with pytest.raises(RuntimeEngineError) as caught:
        adb.installed_apk_identity("phone", PACKAGE)
    assert caught.value.error_code == "UNSUPPORTED_TARGET_PACKAGE_LAYOUT"
    assert caught.value.detail.context["apk_path_count"] == 2
    assert run.call_count == 1
    assert all(call.args[0][:2] != ["shell", "sha256sum"] for call in run.call_args_list)


def test_empty_pm_path_is_explicitly_not_found(monkeypatch):
    adb = ADBAdapter()
    monkeypatch.setattr(adb, "_run", Mock(return_value=SimpleNamespace(stdout="")))
    with pytest.raises(RuntimeEngineError) as caught:
        adb.installed_apk_identity("phone", PACKAGE)
    assert caught.value.error_code == "INSTALLED_APP_NOT_FOUND"

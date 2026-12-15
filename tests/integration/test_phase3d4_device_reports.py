"""Read-only replay of recorded DEVICE_LIVE reports; does not rerun a device."""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    return json.loads((ROOT / "artifacts" / name).read_text())


def test_phase3d4_frida_compatibility_is_supported_by_real_attach_and_hooks():
    report = load("phase3d4_frida_compatibility.json")
    assert report["status"] == "COMPATIBLE"
    assert report["client"]["python_frida_package"] == "17.31.0"
    assert report["server"]["version"] == "17.15.1"
    assert report["server"]["process_running"] is True
    assert report["version_mismatch"] is True and report["abi_match"] is True
    assert report["remediation"]["server_replacement_required"] is False
    assert report["remediation"]["dependency_change_required"] is False
    findings = {item["code"] for item in report["diagnostic_findings"]}
    assert {"REAL_ATTACH_VERIFIED", "REQUIRED_HOOKS_VERIFIED", "RESOLVER_FIELD_ACCESS_FIXED"} <= findings


def test_phase3d4_device_preflight_is_real_ready_and_hash_verified():
    report = load("phase3d4_device_preflight.json")
    assert report["source"] == "DEVICE_PREFLIGHT"
    assert report["status"] == "READY" and report["mock"] is False
    assert all(report["checks"].values())
    assert report["frida_compatibility"] == "COMPATIBLE"
    assert report["intent_dispatch_during_report_generation"] is False
    assert len(report["artifact_hashes"]) == 2
    assert all(ref.startswith("script://EXE_") for ref in report["hook_evidence_refs"])


def test_phase3d4_live_capabilities_and_on_disk_evidence_chain():
    live = load("phase3d4_insecureshop_live_result.json")
    manifest = load("phase3d4_evidence_manifest.json")
    assert live["source"] == live["overall_status"] == "DEVICE_LIVE"
    assert live["intent_delivery_live"]["status"] == "PASS"
    assert live["implicit_resolver_live"]["status"] == "PASS"
    assert live["implicit_resolver_live"]["explicit_component_or_package_fallback"] is False
    assert live["activity_received_live"]["status"] == "PASS"
    assert live["webview_runtime_observation_live"]["status"] == "PASS"
    assert live["webview_runtime_observation_live"]["target_activity_event_count"] == 10
    assert live["evidence_chain_status"] == "COMPLETE"
    assert manifest["status"] == "COMPLETE"
    for execution in manifest["executions"]:
        assert execution["chain_complete"] and all(execution["checks"].values())
        assert execution["approval"]["provenance"] == "TRUSTED_OPERATOR_CONSOLE"
        assert 0 < execution["approval"]["ttl_seconds"] <= 600
        for record in execution["files"].values():
            path = ROOT / record["path"]
            assert hashlib.sha256(path.read_bytes()).hexdigest() == record["sha256"]

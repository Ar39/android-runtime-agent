"""Read-only replay of Phase 3E DEVICE_LIVE reports; no device execution."""

import hashlib
import json
from pathlib import Path

import jsonschema

ROOT = Path(__file__).resolve().parents[2]


def test_phase3e_real_settings_findings_and_partial_debugging_are_traceable():
    result = json.loads((ROOT / "artifacts/phase3e_webview_posture_result.json").read_text())
    manifest = json.loads((ROOT / "artifacts/phase3e_evidence_manifest.json").read_text())
    assert result["source"] == "DEVICE_LIVE" and result["device_live_completed"] is True
    assert result["assessment_status"] == "PARTIAL" and result["webview_instance_count"] == 2
    assert result["target_classification"] == "SINGLE_TARGET"
    assert result["target_identity"] == {
        "device_id": result["device"]["serial"], "package_name": result["package_name"],
        "apk_sha256": result["apk_sha256"]}
    assert len(result["settings"]) == 16
    assert all(item["collection_status"] == "OBSERVED" for item in result["settings"])
    values = {(item["webview_instance_id"], item["property"]): item["observed_value"] for item in result["settings"]}
    for wid in {item["webview_instance_id"] for item in result["settings"]}:
        assert values[wid, "javaScriptEnabled"] is False
        assert values[wid, "allowFileAccess"] is True
        assert values[wid, "allowContentAccess"] is True
        assert values[wid, "allowFileAccessFromFileURLs"] is False
        assert values[wid, "allowUniversalAccessFromFileURLs"] is False
        assert values[wid, "mixedContentMode"] == 1
        assert values[wid, "safeBrowsingEnabled"] is True
        assert values[wid, "domStorageEnabled"] is False
    assert {item["collection_status"] for item in result["debugging"]} == {"UNSUPPORTED"}
    assert result["limitations"]
    rules = {(item["rule_id"], item["webview_instance_id"]) for item in result["findings"]}
    assert len(rules) == 4
    assert {rule for rule, _wid in rules} == {"WEBVIEW_FILE_ACCESS_ENABLED", "MIXED_CONTENT_COMPATIBILITY_MODE"}
    assert not result["javascript_interfaces"]
    assert len(result["navigation_context"]) == 1
    assert result["navigation_context"][0]["observed_value"] is None
    assert result["vulnerability_verified"] is False and result["security_outcome"] == "NOT_EVALUATED"
    assert manifest["status"] == "COMPLETE"
    for execution in manifest["executions"]:
        assert execution["chain_complete"] and all(execution["checks"].values())
        for record in execution["files"].values():
            path = Path(record["path"])
            assert hashlib.sha256(path.read_bytes()).hexdigest() == record["sha256"]


def test_phase3e_report_values_match_raw_getter_messages_and_schema():
    result = json.loads((ROOT / "artifacts/phase3e_webview_posture_result.json").read_text())
    schema = json.loads((ROOT / "contracts/webview_security_posture_assessment.schema.json").read_text())
    for assessment in result["assessments"]:
        jsonschema.validate(assessment, schema)
    reported = {(item["evidence_ref"], item["property"]): item["observed_value"] for item in result["settings"]}
    for raw_name in ("phase3e_explicit_result.json", "phase3e_implicit_result.json"):
        raw = json.loads((ROOT / "artifacts" / raw_name).read_text())
        execution_id = raw["tests"][0]["execution_id"]
        evidence = json.loads((ROOT / f"artifacts/phase3e-runtime/tasks/{execution_id}.evidence.json").read_text())
        for message in evidence["frida_messages"]:
            if message["payload"].get("type") == "webview_settings_observation":
                for prop in message["payload"]["properties"]:
                    assert reported[message["evidence_ref"], prop["property"]] == prop["observed_value"]


def test_manifest_summary_tampering_cannot_change_original_evidence_verification(tmp_path):
    from scripts.phase3e_report import _paths
    from android_runtime.webview_assessment import verify_posture_execution
    manifest_path = ROOT / "artifacts/phase3e_evidence_manifest.json"
    tampered = json.loads(manifest_path.read_text())
    tampered["status"] = "DEVICE_LIVE_COMPLETED"
    for execution in tampered["executions"]:
        execution["chain_complete"] = True
    (tmp_path / "manifest.json").write_text(json.dumps(tampered))
    for name in ("explicit", "implicit"):
        _raw, paths = _paths(ROOT / f"artifacts/phase3e_{name}_result.json", ROOT / "artifacts/phase3e-runtime")
        verified = verify_posture_execution(*paths)
        assert verified["chain_complete"] is True
        assert verified["identity"]["execution_id"] not in {None, ""}

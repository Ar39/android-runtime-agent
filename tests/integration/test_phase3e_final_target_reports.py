"""Final JSON/Markdown Target isolation tests using recorded Evidence inputs."""

from copy import deepcopy
import json
from pathlib import Path

import pytest

from scripts import phase3e_report as report

ROOT = Path(__file__).resolve().parents[2]
DEVICE_A = "9B071FFBA005TL"
DEVICE_B = "different-device"
PACKAGE_A = "com.insecureshop"
PACKAGE_B = "com.other.package"
APK_A = "a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd"
APK_B = "f" * 64


def raw_identity(raw):
    target = raw["target"]
    return {"device_id": target["device_serial"], "package_name": target["package_name"], "apk_sha256": target["apk_sha256"]}


def apply_identity(raw, identity):
    raw["target"].update(device_serial=identity["device_id"], package_name=identity["package_name"],
                         apk_sha256=identity["apk_sha256"])


def run_report(tmp_path, monkeypatch, *, identities=None, verified_identities=None, remove=None, reverse=False,
               verified_transform=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    originals = {
        "EXPLICIT": json.loads((ROOT / "artifacts/phase3e_explicit_result.json").read_text()),
        "IMPLICIT": json.loads((ROOT / "artifacts/phase3e_implicit_result.json").read_text()),
    }
    identities = identities or {}
    for kind, raw in originals.items():
        if kind in identities:
            apply_identity(raw, identities[kind])
        if remove and kind == remove[0]:
            field = remove[1]
            raw["target"].pop({"device_id": "device_serial", "package_name": "package_name",
                               "apk_sha256": "apk_sha256"}[field], None)
    paths = {}
    for kind, raw in originals.items():
        path = tmp_path / f"{kind}.json"
        path.write_text(json.dumps(raw))
        paths[kind] = path
    real_verify = report.verify_posture_execution

    def fake_verify(*paths):
        verified = deepcopy(real_verify(*paths))
        execution_id = verified["identity"]["execution_id"]
        kind = next(kind for kind, raw in originals.items() if raw["tests"][0]["execution_id"] == execution_id)
        desired = (verified_identities or {}).get(kind)
        if desired is None:
            try:
                desired = raw_identity(originals[kind])
            except KeyError:
                desired = {key: verified["identity"][key] for key in ("device_id", "package_name", "apk_sha256")}
        verified["identity"].update(desired)
        if verified_transform is not None:
            verified = verified_transform(verified, kind)
        return verified

    monkeypatch.setattr(report, "verify_posture_execution", fake_verify)
    output = tmp_path / "out"
    kinds = ["EXPLICIT", "IMPLICIT"]
    if reverse:
        kinds.reverse()
    argv = ["phase3e_report.py", "--explicit", str(paths[kinds[0]]), "--implicit", str(paths[kinds[1]]),
            "--state-dir", "artifacts/phase3e-runtime", "--output-dir", str(output)]
    monkeypatch.setattr("sys.argv", argv)
    report.main()
    result = json.loads((output / "phase3e_webview_posture_result.json").read_text())
    markdown = (output / "phase3e_assessment_report.md").read_text()
    return result, markdown


def assert_no_unified_target(result, markdown, classification):
    assert result["target_classification"] == classification
    assert result["device_live_completed"] is False and result["source"] == "BLOCKED"
    assert result["target_identity"] is None and result["device"] is None
    assert result["package_name"] is None and result["apk_sha256"] is None
    assert f"Target Classification: **{classification}**" in markdown
    assert "No unified top-level Target is emitted" in markdown


def test_final_single_target_json_and_markdown_remain_consistent(tmp_path, monkeypatch):
    result, markdown = run_report(tmp_path, monkeypatch)
    assert result["target_classification"] == "SINGLE_TARGET"
    assert result["device_live_completed"] is True and result["target_identity"] == {
        "device_id": DEVICE_A, "package_name": PACKAGE_A, "apk_sha256": APK_A}
    assert "Target Classification: **SINGLE_TARGET**" in markdown
    assert DEVICE_A in markdown and PACKAGE_A in markdown and APK_A in markdown


def test_final_different_device_is_multiple_targets_and_preserves_each_execution(tmp_path, monkeypatch):
    result, markdown = run_report(tmp_path, monkeypatch, identities={
        "EXPLICIT": {"device_id": DEVICE_A, "package_name": PACKAGE_A, "apk_sha256": APK_A},
        "IMPLICIT": {"device_id": DEVICE_B, "package_name": PACKAGE_A, "apk_sha256": APK_A}})
    assert_no_unified_target(result, markdown, "MULTIPLE_TARGETS")
    assert result["execution_targets"]["EXPLICIT"]["device_id"] == DEVICE_A
    assert result["execution_targets"]["IMPLICIT"]["device_id"] == DEVICE_B
    assert DEVICE_A in markdown and DEVICE_B in markdown


def test_final_different_package_has_no_top_level_package(tmp_path, monkeypatch):
    result, markdown = run_report(tmp_path, monkeypatch, identities={
        "IMPLICIT": {"device_id": DEVICE_A, "package_name": PACKAGE_B, "apk_sha256": APK_A}})
    assert_no_unified_target(result, markdown, "MULTIPLE_TARGETS")
    assert result["execution_targets"]["IMPLICIT"]["package_name"] == PACKAGE_B


def test_final_different_apk_has_no_top_level_apk(tmp_path, monkeypatch):
    result, markdown = run_report(tmp_path, monkeypatch, identities={
        "IMPLICIT": {"device_id": DEVICE_A, "package_name": PACKAGE_A, "apk_sha256": APK_B}})
    assert_no_unified_target(result, markdown, "MULTIPLE_TARGETS")
    assert result["execution_targets"]["IMPLICIT"]["apk_sha256"] == APK_B


@pytest.mark.parametrize("field", ["device_id", "package_name", "apk_sha256"])
def test_final_missing_target_field_is_unresolved(tmp_path, monkeypatch, field):
    result, markdown = run_report(tmp_path, monkeypatch, remove=("IMPLICIT", field))
    assert_no_unified_target(result, markdown, "TARGET_IDENTITY_UNRESOLVED")


@pytest.mark.parametrize("field", ["device_id", "package_name", "apk_sha256"])
def test_final_raw_verified_target_mismatch_is_unresolved(tmp_path, monkeypatch, field):
    raw = deepcopy({"device_id": DEVICE_A, "package_name": PACKAGE_A, "apk_sha256": APK_A})
    raw[field] = "f" * 64 if field == "apk_sha256" else "different-raw-value"
    verified = {"device_id": DEVICE_A, "package_name": PACKAGE_A, "apk_sha256": APK_A}
    result, markdown = run_report(tmp_path, monkeypatch, identities={"IMPLICIT": raw},
                                  verified_identities={"IMPLICIT": verified})
    assert_no_unified_target(result, markdown, "TARGET_IDENTITY_UNRESOLVED")


def test_final_target_classification_does_not_depend_on_report_order(tmp_path, monkeypatch):
    identities = {
        "EXPLICIT": {"device_id": DEVICE_A, "package_name": PACKAGE_A, "apk_sha256": APK_A},
        "IMPLICIT": {"device_id": DEVICE_B, "package_name": PACKAGE_A, "apk_sha256": APK_A},
    }
    first, first_md = run_report(tmp_path / "a", monkeypatch, identities=identities)
    second, second_md = run_report(tmp_path / "b", monkeypatch, identities=identities, reverse=True)
    for result, markdown in ((first, first_md), (second, second_md)):
        assert_no_unified_target(result, markdown, "MULTIPLE_TARGETS")
    assert first["target_classification"] == second["target_classification"]
    assert first["target_identity"] == second["target_identity"] is None


def assert_unresolved_report_files(tmp_path, result, markdown, expected_kinds):
    output = tmp_path / "out"
    assert (output / "phase3e_webview_posture_result.json").is_file()
    manifest_path = output / "phase3e_evidence_manifest.json"
    assert manifest_path.is_file()
    manifest = json.loads(manifest_path.read_text())
    assert (output / "phase3e_assessment_report.md").is_file()
    assert_no_unified_target(result, markdown, "TARGET_IDENTITY_UNRESOLVED")
    for kind in expected_kinds:
        assert result["execution_target_verification"][kind]["status"] == "UNRESOLVED"
        assert result["execution_target_verification"][kind]["target_identity"] is None
        assert result["execution_targets"][kind] is None
        assert manifest["execution_target_verification"][kind]["status"] == "UNRESOLVED"
    assert manifest["target_classification"] == "TARGET_IDENTITY_UNRESOLVED"


def unresolved_transform(field):
    def transform(verified, kind):
        if field == "identity_none":
            for name in ("device_id", "package_name", "apk_sha256"):
                verified["identity"][name] = None
        elif field == "invalid_apk":
            verified["identity"]["apk_sha256"] = "not-a-sha256"
        else:
            verified["identity"].pop(field, None)
        return verified
    return transform


@pytest.mark.parametrize("field", ["device_id", "package_name", "apk_sha256"])
def test_final_missing_verified_target_field_still_generates_all_reports(tmp_path, monkeypatch, field):
    result, markdown = run_report(tmp_path, monkeypatch, verified_transform=unresolved_transform(field))
    assert_unresolved_report_files(tmp_path, result, markdown, ["EXPLICIT", "IMPLICIT"])


def test_final_invalid_verified_apk_format_still_generates_all_reports(tmp_path, monkeypatch):
    result, markdown = run_report(tmp_path, monkeypatch, verified_transform=unresolved_transform("invalid_apk"))
    assert_unresolved_report_files(tmp_path, result, markdown, ["EXPLICIT", "IMPLICIT"])


def test_final_none_verified_identity_is_not_backfilled_from_raw(tmp_path, monkeypatch):
    result, markdown = run_report(tmp_path, monkeypatch, verified_transform=unresolved_transform("identity_none"))
    assert_unresolved_report_files(tmp_path, result, markdown, ["EXPLICIT", "IMPLICIT"])
    assert DEVICE_A not in (result["device"] or {})
    assert result["package_name"] is None and result["apk_sha256"] is None


def test_final_one_invalid_and_one_valid_execution_does_not_complete_device_live(tmp_path, monkeypatch):
    def transform(verified, kind):
        if kind == "IMPLICIT":
            verified["identity"].pop("package_name")
        return verified
    result, markdown = run_report(tmp_path, monkeypatch, verified_transform=transform)
    assert result["execution_target_verification"]["EXPLICIT"]["status"] == "VERIFIED"
    assert_unresolved_report_files(tmp_path, result, markdown, ["IMPLICIT"])
    assert result["execution_device_live_eligibility"]["EXPLICIT"] is True
    assert result["execution_device_live_eligibility"]["IMPLICIT"] is False


def invalid_identity_transform(value, kinds=None):
    def transform(verified, kind):
        if kinds is None or kind in kinds:
            verified["identity"] = deepcopy(value)
        return verified
    return transform


@pytest.mark.parametrize("identity", [None, [], "invalid"])
def test_final_non_dict_verified_identity_generates_all_reports(tmp_path, monkeypatch, identity):
    result, markdown = run_report(tmp_path, monkeypatch, verified_transform=invalid_identity_transform(identity))
    assert_unresolved_report_files(tmp_path, result, markdown, ["EXPLICIT", "IMPLICIT"])
    for assessment in result["assessments"]:
        assert assessment["identity_status"] == "UNRESOLVED"
        assert assessment["assessment_status"] == "BLOCKED"
        assert assessment["device_id"] is None and assessment["package_name"] is None and assessment["apk_sha256"] is None
        assert assessment["independent_evidence_valid"] is False


def test_final_one_null_identity_and_one_valid_execution_is_overall_unresolved(tmp_path, monkeypatch):
    result, markdown = run_report(tmp_path, monkeypatch,
                                  verified_transform=invalid_identity_transform(None, {"IMPLICIT"}))
    assert result["execution_target_verification"]["EXPLICIT"]["status"] == "VERIFIED"
    assert_unresolved_report_files(tmp_path, result, markdown, ["IMPLICIT"])
    assert result["execution_device_live_eligibility"]["EXPLICIT"] is True
    assert result["execution_device_live_eligibility"]["IMPLICIT"] is False


def test_final_two_null_identities_still_generate_reports_without_raw_backfill(tmp_path, monkeypatch):
    result, markdown = run_report(tmp_path, monkeypatch, verified_transform=invalid_identity_transform(None))
    assert_unresolved_report_files(tmp_path, result, markdown, ["EXPLICIT", "IMPLICIT"])
    assert result["target_identity"] is None and result["package_name"] is None and result["apk_sha256"] is None


def test_final_null_identity_preserves_raw_execution_id_for_correlation_only(tmp_path, monkeypatch):
    result, markdown = run_report(tmp_path, monkeypatch, verified_transform=invalid_identity_transform(None))
    assert_unresolved_report_files(tmp_path, result, markdown, ["EXPLICIT", "IMPLICIT"])
    expected = {json.loads((ROOT / f"artifacts/phase3e_{name}_result.json").read_text())["tests"][0]["execution_id"]
                for name in ("explicit", "implicit")}
    assert {item["execution_id"] for item in result["assessments"]} == expected
    for item in result["assessments"]:
        assert item["device_id"] is None and item["package_name"] is None and item["apk_sha256"] is None


def completeness_transform(mode, kinds=None):
    def transform(verified, kind):
        if kinds is not None and kind not in kinds:
            return verified
        if mode == "empty":
            verified["identity"] = {}
        elif mode == "only_execution":
            verified["identity"] = {"execution_id": verified["identity"]["execution_id"]}
        elif mode == "chain_invalid":
            verified["chain_complete"] = False
        elif mode == "execution_mismatch":
            verified["identity"]["execution_id"] = "EXE_" + "f" * 32
        else:
            field, value = mode
            if value == "MISSING":
                verified["identity"].pop(field, None)
            else:
                verified["identity"][field] = value
        return verified
    return transform


@pytest.mark.parametrize("mode", ["empty", "only_execution"])
def test_final_empty_or_partial_identity_object_is_unresolved(tmp_path, monkeypatch, mode):
    result, markdown = run_report(tmp_path, monkeypatch, verified_transform=completeness_transform(mode))
    assert_unresolved_report_files(tmp_path, result, markdown, ["EXPLICIT", "IMPLICIT"])
    for assessment in result["assessments"]:
        assert assessment["identity_status"] == "UNRESOLVED"
        assert assessment["assessment_status"] == "BLOCKED"
        assert assessment["independent_evidence_valid"] is False


@pytest.mark.parametrize("field", ["session_id", "validation_id", "dispatch_id", "script_artifact_id", "script_hash"])
def test_final_missing_required_non_target_identity_field_is_unresolved(tmp_path, monkeypatch, field):
    result, markdown = run_report(tmp_path, monkeypatch,
                                  verified_transform=completeness_transform((field, "MISSING")))
    assert_unresolved_report_files(tmp_path, result, markdown, ["EXPLICIT", "IMPLICIT"])
    assert result["device_live_completed"] is False


@pytest.mark.parametrize("value", ["", None])
def test_final_empty_or_null_required_identity_value_is_unresolved(tmp_path, monkeypatch, value):
    result, markdown = run_report(tmp_path, monkeypatch,
                                  verified_transform=completeness_transform(("session_id", value)))
    assert_unresolved_report_files(tmp_path, result, markdown, ["EXPLICIT", "IMPLICIT"])


@pytest.mark.parametrize("value", ["abc", "g" * 64])
def test_final_apk_length_and_hex_format_are_strictly_validated(tmp_path, monkeypatch, value):
    result, markdown = run_report(tmp_path, monkeypatch,
                                  verified_transform=completeness_transform(("apk_sha256", value)))
    assert_unresolved_report_files(tmp_path, result, markdown, ["EXPLICIT", "IMPLICIT"])


def test_final_complete_identity_with_invalid_chain_is_blocked_not_unresolved_identity(tmp_path, monkeypatch):
    result, markdown = run_report(tmp_path, monkeypatch, verified_transform=completeness_transform("chain_invalid"))
    assert result["target_classification"] == "SINGLE_TARGET"
    assert result["device_live_completed"] is False and result["source"] == "BLOCKED"
    for assessment in result["assessments"]:
        assert assessment["identity_status"] == "VERIFIED"
        assert assessment["assessment_status"] == "BLOCKED"
        assert assessment["independent_evidence_valid"] is False
    assert (tmp_path / "out/phase3e_evidence_manifest.json").is_file()
    assert (tmp_path / "out/phase3e_assessment_report.md").is_file()


def test_final_execution_id_binding_mismatch_is_unresolved_not_verified(tmp_path, monkeypatch):
    result, markdown = run_report(tmp_path, monkeypatch, verified_transform=completeness_transform("execution_mismatch"))
    assert_unresolved_report_files(tmp_path, result, markdown, ["EXPLICIT", "IMPLICIT"])
    for assessment in result["assessments"]:
        assert assessment["identity_status"] == "UNRESOLVED"
        assert assessment["assessment_status"] == "BLOCKED"

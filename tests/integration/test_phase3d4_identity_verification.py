"""Hook/Method and Execution identity tamper tests; no device execution."""

import json

from tests.integration.test_phase3d4_independent_evidence import (
    evidence_document, make_case, save_evidence, sync_task_payloads, verify, webviews,
)


def test_legal_init_hook_and_method_remain_valid(tmp_path):
    case = make_case(tmp_path, "explicit")
    result = verify(case)
    assert result["chain_complete"] and result["webview_hook_method_identity_valid"]
    assert result["webview_target_event_count_verified"] == 4


def test_legal_load_url_hook_and_method_remain_valid(tmp_path):
    case = make_case(tmp_path, "implicit")
    result = verify(case)
    assert result["chain_complete"] and result["webview_hook_method_identity_valid"]
    assert result["webview_target_event_count_verified"] == 5
    assert result["webview_legacy_excluded_event_count"] == 1


def test_unknown_hook_fails_and_does_not_increase_verified_count(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    webviews(document)[0]["payload"]["hook"] = "WebView.unknownHook"
    save_evidence(case, document)
    sync_task_payloads(case)
    result = verify(case)
    assert not result["chain_complete"] and not result["raw_webview_evidence_valid"]
    assert not result["webview_hook_method_identity_valid"]
    assert result["webview_target_event_count_verified"] == 3


def test_known_hook_with_wrong_method_fails(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    webviews(document)[0]["payload"]["method"] = "loadUrl"
    save_evidence(case, document)
    sync_task_payloads(case)
    result = verify(case)
    assert not result["chain_complete"] and not result["webview_hook_method_identity_valid"]
    assert result["webview_target_event_count_verified"] == 3


def test_invocation_for_uninstalled_hook_fails(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    document["frida_messages"][0]["payload"]["installed"].remove("WebView.$init")
    save_evidence(case, document)
    sync_task_payloads(case)
    result = verify(case)
    assert not result["chain_complete"] and not result["raw_webview_evidence_valid"]
    assert result["webview_target_event_count_verified"] == 0


def test_hooks_installed_after_dispatch_fails(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    document["frida_messages"][0]["payload"], document["frida_messages"][1]["payload"] = (
        document["frida_messages"][1]["payload"], document["frida_messages"][0]["payload"])
    save_evidence(case, document)
    sync_task_payloads(case)
    result = verify(case)
    assert not result["chain_complete"] and not result["raw_hook_evidence_valid"]
    assert not result["raw_webview_evidence_valid"]


def test_hook_install_message_from_other_execution_fails(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    document["frida_messages"][0]["evidence_ref"] = "script://EXE_" + "f" * 32 + "/message/1"
    save_evidence(case, document)
    result = verify(case)
    assert not result["chain_complete"] and not result["message_evidence_refs_valid"]
    assert not result["raw_hook_evidence_valid"]


def test_evidence_execution_id_must_match_report(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    document["execution_id"] = "EXE_" + "f" * 32
    save_evidence(case, document)
    result = verify(case)
    assert not result["execution_identity_valid"] and not result["chain_complete"]
    assert not result["checks"]["execution_identity_valid"]
    assert not result["raw_webview_evidence_valid"]


def test_evidence_script_id_must_match_validation_artifact(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    document["script_id"] = "SCR_" + "f" * 32
    save_evidence(case, document)
    result = verify(case)
    assert not result["script_identity_valid"] and not result["chain_complete"]
    assert not result["checks"]["script_identity_valid"]
    assert not result["raw_webview_evidence_valid"]


def test_message_ref_to_other_execution_fails(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    webviews(document)[0]["evidence_ref"] = "script://EXE_" + "f" * 32 + "/message/5"
    save_evidence(case, document)
    result = verify(case)
    assert not result["chain_complete"] and not result["message_evidence_refs_valid"]
    assert not result["raw_webview_evidence_valid"]


def test_message_ref_sequence_must_match_actual_position(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    webviews(document)[0]["evidence_ref"] = f"script://{case['execution_id']}/message/99"
    save_evidence(case, document)
    result = verify(case)
    assert not result["chain_complete"] and not result["message_evidence_refs_valid"]


def test_duplicate_message_ref_fails(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    document["frida_messages"][1]["evidence_ref"] = document["frida_messages"][0]["evidence_ref"]
    save_evidence(case, document)
    result = verify(case)
    assert not result["chain_complete"] and not result["message_evidence_refs_valid"]


def test_missing_message_ref_fails_without_unhandled_exception(tmp_path):
    case = make_case(tmp_path)
    document = evidence_document(case)
    document["frida_messages"][0].pop("evidence_ref")
    save_evidence(case, document)
    result = verify(case)
    assert not result["chain_complete"] and not result["message_evidence_refs_valid"]


def test_legacy_exclusion_cannot_hide_a_new_non_allowlisted_event(tmp_path):
    case = make_case(tmp_path, "explicit")
    document = evidence_document(case)
    payload = webviews(document)[0]["payload"]
    payload["hook"] = "WebView.setWebViewClient"
    payload["method"] = "setWebViewClient"
    save_evidence(case, document)
    sync_task_payloads(case)
    result = verify(case)
    assert not result["chain_complete"] and not result["raw_webview_evidence_valid"]
    assert result["webview_target_event_count_verified"] == 3
    assert result["webview_legacy_excluded_event_count"] == 0

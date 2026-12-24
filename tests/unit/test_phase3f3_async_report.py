from scripts.phase3f3_async_report import mixed_content_state


def test_mixed_content_report_preserves_false_observation_and_separates_hook_success():
    state = mixed_content_state({
        "production_script_loaded": True,
        "webviewclient_enumeration_completed": True,
        "mixed_content_request_observed": False,
        "loaded_confirmed": False,
        "blocked_confirmed": False,
    })
    assert state == {
        "script_load_succeeded": True,
        "hook_enumeration_completed": True,
        "mixed_content_request_observed": False,
        "loaded_confirmed": False,
        "blocked_confirmed": False,
        "mixed_content_test_status": "NOT_RUN",
    }


def test_mixed_content_report_preserves_loaded_observation():
    state = mixed_content_state({
        "production_script_loaded": True,
        "webviewclient_enumeration_completed": True,
        "mixed_content_request_observed": True,
        "loaded_confirmed": True,
        "blocked_confirmed": False,
    })
    assert state["mixed_content_request_observed"] is True
    assert state["loaded_confirmed"] is True
    assert state["blocked_confirmed"] is False
    assert state["mixed_content_test_status"] == "COMPLETED"


def test_mixed_content_report_preserves_blocked_observation():
    state = mixed_content_state({
        "mixed_content_request_observed": True,
        "loaded_confirmed": False,
        "blocked_confirmed": True,
    })
    assert state["script_load_succeeded"] is False
    assert state["hook_enumeration_completed"] is False
    assert state["mixed_content_request_observed"] is True
    assert state["blocked_confirmed"] is True
    assert state["mixed_content_test_status"] == "COMPLETED"


def test_mixed_content_report_without_live_result_is_not_run_not_inverted():
    state = mixed_content_state(None)
    assert state["mixed_content_request_observed"] is False
    assert state["loaded_confirmed"] is False
    assert state["blocked_confirmed"] is False
    assert state["mixed_content_test_status"] == "NOT_RUN"

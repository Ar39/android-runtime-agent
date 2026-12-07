from __future__ import annotations

import pytest
from pydantic import ValidationError

from android_runtime.config import APIConfig, load_config
from android_runtime.errors import RuntimeEngineError, sanitize_text


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.10", "example.com", "::"])
def test_api_rejects_non_loopback_bind_addresses(host):
    with pytest.raises(ValidationError):
        APIConfig(host=host)


def test_api_accepts_explicit_loopback_addresses():
    assert APIConfig(host="127.0.0.1").host == "127.0.0.1"
    assert APIConfig(host="::1").host == "::1"
    assert APIConfig(host="localhost").host == "localhost"


def test_invalid_port_environment_is_structured(monkeypatch, tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text("api: {host: 127.0.0.1}\n")
    monkeypatch.setenv("ANDROID_RUNTIME_PORT", "not-a-port")
    with pytest.raises(RuntimeEngineError) as caught:
        load_config(config)
    assert caught.value.error_code == "INVALID_CONFIGURATION"


def test_error_context_is_recursively_redacted():
    error = RuntimeEngineError(
        "TEST_ERROR",
        "authorization=topsecret",
        context={
            "token": "token-value",
            "nested": {"password": "password-value", "detail": "api_key=another-secret"},
        },
    )
    payload = error.to_dict()
    assert payload["context"]["token"] == "[REDACTED]"
    assert payload["context"]["nested"]["password"] == "[REDACTED]"
    assert "another-secret" not in payload["context"]["nested"]["detail"]
    assert "topsecret" not in payload["error_message"]


def test_traceback_is_not_returned_in_error_text():
    text = sanitize_text("failure\nTraceback (most recent call last):\nsecret details")
    assert text == "failure"

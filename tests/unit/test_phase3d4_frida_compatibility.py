from scripts.phase3d4_report import compatibility_status


def test_frida_compatibility_requires_real_attach_and_hooks():
    assert compatibility_status(
        server_running=True, abi_match=True, attach_verified=True,
        activity_hooks=False, webview_hooks=False,
    ) == "UNKNOWN"
    assert compatibility_status(
        server_running=True, abi_match=True, attach_verified=True,
        activity_hooks=True, webview_hooks=True,
    ) == "COMPATIBLE"


def test_frida_compatibility_distinguishes_transport_abi_and_server_failures():
    assert compatibility_status(
        server_running=False, abi_match=True, attach_verified=False,
        activity_hooks=False, webview_hooks=False,
    ) == "BLOCKED"
    assert compatibility_status(
        server_running=True, abi_match=False, attach_verified=True,
        activity_hooks=True, webview_hooks=True,
    ) == "INCOMPATIBLE"
    assert compatibility_status(
        server_running=True, abi_match=True, attach_verified=False,
        activity_hooks=False, webview_hooks=False,
    ) == "BLOCKED"
    assert compatibility_status(
        server_running=True, abi_match=True, attach_verified=False,
        activity_hooks=False, webview_hooks=False, attach_error="incompatible protocol version",
    ) == "INCOMPATIBLE"

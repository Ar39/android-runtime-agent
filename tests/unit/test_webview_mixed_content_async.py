from __future__ import annotations

import re
from pathlib import Path

from android_runtime.webview.script_generator import WebViewScriptGenerator


def function_body(source: str, start_marker: str) -> str:
    start = source.index(start_marker)
    brace = source.index("{", start)
    depth = 0
    for index in range(brace, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[brace + 1:index]
    raise AssertionError("function body not found")


def test_async_choose_accumulates_matches_and_reports_from_on_complete():
    source = WebViewScriptGenerator().build().source if False else None
    source = WebViewScriptGenerator.__new__(WebViewScriptGenerator)
    # Call the static method without constructing instance state.
    source = WebViewScriptGenerator._mixed_content_section()
    on_match = function_body(source, "onMatch: function (client)")
    assert "hookMixedContentClientOverride(client)" in on_match
    on_complete = function_body(source, "onComplete: function ()")
    assert "mixedContentEnumerationCompleted = true" in on_complete
    assert "reportMixedContentHooks(null)" in on_complete
    # No report is emitted synchronously after Java.choose returns.
    choose_start = source.index('Java.choose("android.webkit.WebViewClient"')
    choose_end = source.index("});", source.index("onComplete: function ()", choose_start)) + 3
    synchronous_tail = source[choose_end:]
    assert "mixed_content_client_hooks_installed" not in synchronous_tail.split("} catch")[0]
    assert "mixedContentEnumerationCompleted = false" not in synchronous_tail.split("} catch")[0]


def test_async_match_errors_are_recorded_without_reporting_failure_for_normal_wait():
    source = WebViewScriptGenerator._mixed_content_section()
    on_match = function_body(source, "onMatch: function (client)")
    assert "matchError" in on_match
    assert "Java.choose.onMatch" in on_match
    assert "enumeration completion callback was not observed" not in source
    catch_tail = source[source.index("} catch (error) {"):]
    assert "reportMixedContentHooks(error)" in catch_tail

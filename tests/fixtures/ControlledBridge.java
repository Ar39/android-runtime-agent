package com.example.phase3a;

import android.webkit.JavascriptInterface;

/** Harmless live-test-only Bridge; it has no device or data side effects. */
public final class ControlledBridge {
    @JavascriptInterface
    public String phase3aPing(String value) {
        return "phase3a:" + value;
    }
}

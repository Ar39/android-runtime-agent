# Phase 3E WebView Security Posture Assessment

- Source: **DEVICE_LIVE**
- Assessment: **PARTIAL**
- Target Classification: **SINGLE_TARGET**
- Device: 9B071FFBA005TL / Android 13 (API 33)
- Package: com.insecureshop 1.0 (1)
- APK SHA-256: `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`
- WebView instances: **2**

## Actual WebSettings

| WebView | Activity | Property | Value | Status | Evidence |
|---|---|---|---|---|---|
| 90600643 | 8502 | javaScriptEnabled | `False` | OBSERVED | `script://EXE_bd54316a6ea54f5a873ba9e179241b43/message/6` |
| 90600643 | 8502 | allowFileAccess | `True` | OBSERVED | `script://EXE_bd54316a6ea54f5a873ba9e179241b43/message/6` |
| 90600643 | 8502 | allowContentAccess | `True` | OBSERVED | `script://EXE_bd54316a6ea54f5a873ba9e179241b43/message/6` |
| 90600643 | 8502 | allowFileAccessFromFileURLs | `False` | OBSERVED | `script://EXE_bd54316a6ea54f5a873ba9e179241b43/message/6` |
| 90600643 | 8502 | allowUniversalAccessFromFileURLs | `False` | OBSERVED | `script://EXE_bd54316a6ea54f5a873ba9e179241b43/message/6` |
| 90600643 | 8502 | mixedContentMode | `1` | OBSERVED | `script://EXE_bd54316a6ea54f5a873ba9e179241b43/message/6` |
| 90600643 | 8502 | safeBrowsingEnabled | `True` | OBSERVED | `script://EXE_bd54316a6ea54f5a873ba9e179241b43/message/6` |
| 90600643 | 8502 | domStorageEnabled | `False` | OBSERVED | `script://EXE_bd54316a6ea54f5a873ba9e179241b43/message/6` |
| 37898373 | 11693984 | javaScriptEnabled | `False` | OBSERVED | `script://EXE_c9f830e72a7e470594bc3af8a7ae05ed/message/7` |
| 37898373 | 11693984 | allowFileAccess | `True` | OBSERVED | `script://EXE_c9f830e72a7e470594bc3af8a7ae05ed/message/7` |
| 37898373 | 11693984 | allowContentAccess | `True` | OBSERVED | `script://EXE_c9f830e72a7e470594bc3af8a7ae05ed/message/7` |
| 37898373 | 11693984 | allowFileAccessFromFileURLs | `False` | OBSERVED | `script://EXE_c9f830e72a7e470594bc3af8a7ae05ed/message/7` |
| 37898373 | 11693984 | allowUniversalAccessFromFileURLs | `False` | OBSERVED | `script://EXE_c9f830e72a7e470594bc3af8a7ae05ed/message/7` |
| 37898373 | 11693984 | mixedContentMode | `1` | OBSERVED | `script://EXE_c9f830e72a7e470594bc3af8a7ae05ed/message/7` |
| 37898373 | 11693984 | safeBrowsingEnabled | `True` | OBSERVED | `script://EXE_c9f830e72a7e470594bc3af8a7ae05ed/message/7` |
| 37898373 | 11693984 | domStorageEnabled | `False` | OBSERVED | `script://EXE_c9f830e72a7e470594bc3af8a7ae05ed/message/7` |

## Debugging

- `None` / UNSUPPORTED / PROCESS_GLOBAL — `script://EXE_bd54316a6ea54f5a873ba9e179241b43/message/7`
- `None` / UNSUPPORTED / PROCESS_GLOBAL — `script://EXE_c9f830e72a7e470594bc3af8a7ae05ed/message/8`

## JavaScript Interface Inventory

No registration or removal event was observed; this is not proof that no interface exists outside the observation window.

## Navigation Context

- URL `None`; scheme=None; host=None; parse=UNAVAILABLE — `script://EXE_c9f830e72a7e470594bc3af8a7ae05ed/message/13`

## Findings

- **LOW WEBVIEW_FILE_ACCESS_ENABLED** — The WebView allows file access; this capability alone is not a vulnerability. Evidence: `['script://EXE_bd54316a6ea54f5a873ba9e179241b43/message/6']`. Configuration or registration evidence alone does not prove an exploitable vulnerability.
- **LOW MIXED_CONTENT_COMPATIBILITY_MODE** — Observed WebSettings mixedContentMode value is 1; no navigation success or exploitation was inferred. Evidence: `['script://EXE_bd54316a6ea54f5a873ba9e179241b43/message/6']`. Configuration or registration evidence alone does not prove an exploitable vulnerability.
- **LOW WEBVIEW_FILE_ACCESS_ENABLED** — The WebView allows file access; this capability alone is not a vulnerability. Evidence: `['script://EXE_c9f830e72a7e470594bc3af8a7ae05ed/message/7']`. Configuration or registration evidence alone does not prove an exploitable vulnerability.
- **LOW MIXED_CONTENT_COMPATIBILITY_MODE** — Observed WebSettings mixedContentMode value is 1; no navigation success or exploitation was inferred. Evidence: `['script://EXE_c9f830e72a7e470594bc3af8a7ae05ed/message/7']`. Configuration or registration evidence alone does not prove an exploitable vulnerability.

## Limitations

- webContentsDebuggingEnabled: UNSUPPORTED — Android exposes no public read-only Web contents debugging Getter

No configuration finding is a verified vulnerability. No page-load success, JavaScript execution, Bridge invocation or business impact was inferred.

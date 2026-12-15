# Phase 3F-1 — WebView Security Boundary Validation Framework

日期：2026-12-15
基线：`31893800b9c37d33e70d230cf429fa03af7d8ed2`

## 实现范围

新增轻量 `android_runtime/webview_validation/`：

- Candidate / Plan / Result / Target / Artifact Contracts。
- 固定 Capability Registry。
- 复用 ActiveValidationEngine 的薄执行适配器。
- Bridge Registration / Removal 独立生命周期 Verifier。
- Hermes prepare / authorize / submit / status / cancel 薄包装。

只实现 `WEBVIEW_BRIDGE_REGISTRATION_VALIDATION` Vertical Slice。以下能力仅注册、不可执行：

- WEBVIEW_FILE_ACCESS_BOUNDARY_VALIDATION
- WEBVIEW_MIXED_CONTENT_VALIDATION
- WEBVIEW_NAVIGATION_BOUNDARY_VALIDATION

未知能力和本阶段不可执行能力均由 Python 拒绝。没有新增 Runtime/Frida 执行入口。

## Candidate / Plan / Assessment 关联

Candidate 必须来自 `source=DEVICE_LIVE`、Identity VERIFIED 且独立 Evidence 有效的 Phase 3E Assessment。它保留源 Assessment、Execution、Activity/WebView instance、Navigation Context 和 Evidence Ref；本次 Runtime Candidate/Plan 与源 Evidence 分开记录。

Plan 绑定当前 Device、Package、APK、Session、Process Identity、Dispatch、Runtime Candidate/Plan、Registered Artifact ID 和 Script Hash。执行继续使用现有 Operator TTY、一次性 Token、600 秒 TTL 和 Worker Reauthorization。

## Bridge Evidence Verifier

Verifier 使用 Phase 3E 已独立验证的原始 Evidence，不信任 `verified/success/vulnerability_detected` 等脚本或 LLM 字段。

检查：

- Identity、Execution、Script、Target、Dispatch。
- add/removeJavascriptInterface 精确 Hook/Method 和安装状态。
- Activity Receipt、WebView Anchor、实例归属和严格 monotonic/wall 顺序。
- Registration 与 Removal 必须匹配同一 WebView、Activity、Dispatch 和 Interface Name。
- Removal 不得先于或等于 Registration。
- 重复/跨实例 Evidence Ref 拒绝。
- 后续事件不得追溯补全归属。

结果语义：注册+匹配移除可验证注册边界；仅注册为 NEED_MORE_EVIDENCE；无事件且证据完整为 NOT_REPRODUCED；证据/归属异常为 BLOCKED；Hook 不可用为 UNSUPPORTED。任何状态都不代表 Bridge 可利用漏洞。

## 真实设备尝试

目标：Pixel 4 XL / Android 13 / `com.insecureshop` / APK `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`。

实际过程：

1. 首次 Approval 在 Token 签发前过期，未执行 Worker/Intent。
2. 后续真实 Worker 尝试发生 5 秒 Task/Script 超时；一次存在 Activity/WebView 原始消息，但缺 runtime_task_complete。
3. 最新执行 `VAL_496958653338404b9775b719f66423d2` / `EXE_af1b23306e3d48019f4d08b1f4cb1ece` 在 5 秒截止时仅有 hooks/dispatch/intent_sent，没有 Activity RECEIVED 或完成消息。

因此最终结果：

- `DEVICE_LIVE_COMPLETED = false`
- `WEBVIEW_BRIDGE_REGISTRATION_LIVE = BLOCKED`
- `WEBVIEW_VALIDATION_EVIDENCE_VERIFIED = INSUFFICIENT_EVIDENCE`
- Validation Result = BLOCKED

不把不完整证据降级为 NOT_REPRODUCED，不伪造注册或完成事件。原始超时 Evidence 被保留供独立 Review。

## 报告

- `artifacts/phase3f1_webview_validation_result.json`
- `artifacts/phase3f1_evidence_manifest.json`
- `artifacts/phase3f1_webview_validation_report.md`
- `artifacts/phase3f1_capability_registry.json`
- `artifacts/phase3f1_script_artifact_metadata.json`
- `artifacts/phase3f1_device_live_execution.json`
- `artifacts/phase3f1_test_report.json`

## Hermes 与测试

新增五个工具只转发现有 Active Validation API，不接受自定义 Target、Script、JavaScript 或 Bridge 方法。Phase 3A–3E 的 Identity、Target、Lifecycle、Anchor、Manifest 和 Independent Evidence 回归均保留。

完整 pytest：`.venv/bin/pytest -q tests/unit tests/integration --tb=short`，**860 passed，0 failed，0 skipped**。Hermes Doctor 中 android_runtime 可用；既有 API/npm 警告未自动修复。设备超时属于当前 Live 限制，不影响模拟 Framework/Verifier 测试的真实结果分类。

## 限制

- 当前真实 Live 执行超时，Bridge Registration 没有完成 DEVICE_LIVE 验证。
- 另外三个 Capability 仅注册，未实现。
- 没有 Bridge 方法审计、JavaScript、文件访问、漏洞利用或业务影响验证。
- 不宣布架构或独立 Review 通过。

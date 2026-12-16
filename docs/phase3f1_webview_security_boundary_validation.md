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

完整 pytest：`.venv/bin/pytest -q tests/unit tests/integration --tb=short`，**878 passed，0 failed，0 skipped**。Hermes Doctor 中 android_runtime 可用；既有 API/npm 警告未自动修复。设备超时属于当前 Live 限制，不影响模拟 Framework/Verifier 测试的真实结果分类。

# Recovery Fix 2 — Mandatory Correlation, Multi-WebView Resolution & Test Report Integrity

日期：2026-12-16
基线：`4e2833140c24a16284aab676eb19ff7d35d3fa9d`

## 强制 Runtime Correlation

Bridge Verifier 不再默认 correlation=True。调用方必须提供 VERIFIED Correlation 和 Source Candidate，并核对 Source Assessment/Candidate、Source WebView/Activity、Current WebView/Activity、Execution 和 Dispatch。Current 实例必须存在于当前可信 Evidence，且具有匹配的 Activity Binding。单 WebView 且无 Correlation 同样 BLOCKED，不再存在入口绕过。

## 多 WebView 筛选

当前 Runtime Correlation 先检查 Execution/Target/Process，再按有效 Activity、Dispatch 和 WebView→Activity 归属筛选。只有筛选后唯一才 VERIFIED；多个匹配置为 NEED_MORE_EVIDENCE，无匹配置为 BLOCKED。Package/APK 只用于 Target Binding，不用于证明 WebView 相同。

Source Assessment 支持显式 `source_webview_instance_id` 与对应 Activity；多实例未指定时拒绝自动选择，指定不存在或 Activity 不匹配也拒绝。原始 Evidence Provenance 完整保留。

新增 23 个 Recovery 集成测试，覆盖 Correlation 缺失、Execution/Dispatch/Current/Source 错配、多实例唯一筛选、无匹配、多匹配、Process/Execution 错配和 Source 显式选择。

## 测试报告

新增 `scripts/phase3f1_test_report.py`，真实执行 Recovery 测试和项目完整 `pytest -q`，自动生成 UTC 时间、Commit、Branch、命令、退出码、通过/失败/跳过数及 Recovery 测试数量。原始 Phase 3F-1 与 Recovery Fix 1 的历史结果单独保留，不复制为本次结果。

## 设备状态

本轮新增设备执行因当前环境 `/dev/tty` 不可用而为 NOT_RUN；Operator Approval 被安全禁用，未绕过。上一轮真实超时 Evidence 未被修改，现有 Runtime Correlation/Identity 校验代码继续由离线原始 Evidence 验证。没有伪造 Bridge 事件或 DEVICE_LIVE 结果。

# Recovery Fix 3 — Independent Runtime WebView Uniqueness Verification

日期：2026-12-16
基线：`9585f15e719ac0ff7115bb1fd4f8491737884cb6`

最终 `verify_bridge_registration()` 不再只过滤调用方指定的实例，而是从完整 Runtime Evidence 的 `instances`、`activity_bindings`、`execution_context` 独立重算候选集合。Package/APK/Process/Execution/Dispatch 与当前 Plan/Target 必须一致，Activity class、instance、有效生命周期和 WebView 归属必须匹配。

独立匹配数严格为 1 才允许继续；0 个为 BLOCKED，多个为 NEED_MORE_EVIDENCE。Correlation 指定的 Current WebView/Activity 必须与独立唯一候选相同。调用方的 `status=VERIFIED` 或缩减后的 `matched_instance_ids` 不会参与候选计算。

新增 8 个最终 Verifier 回归场景：伪造 VERIFIED、多匹配、matched_instance_ids 不完整、不存在的 WebView、跨 Execution、跨 Dispatch、唯一合法候选及历史 Evidence 混入。均直接调用最终 `verify_bridge_registration()`，不是只测辅助函数。Bridge Lifecycle、Source 选择、Hook/Artifact/Identity 和 Navigation 可选策略未修改。

设备本轮为 NOT_RUN：当前环境无控制 TTY，不伪造 Device Live。测试报告新增 staged/unstaged diff hash 与 untracked files，并在主修复 Commit 上真实执行完整 pytest。

## 限制

- 当前真实 Live 执行超时，Bridge Registration 没有完成 DEVICE_LIVE 验证。
- 另外三个 Capability 仅注册，未实现。
- 没有 Bridge 方法审计、JavaScript、文件访问、漏洞利用或业务影响验证。
- 不宣布架构或独立 Review 通过。

# Recovery Fix — Evidence Binding, Runtime WebView Correlation & Bridge Lifecycle

日期：2026-12-16
基线：`34be9f68e2625d3ffec66c815ea4c3e5b47d63c1`

## P2-1：完整 Plan / Verified / Artifact 身份绑定

Phase 3E Verifier 现在额外输出 Execution Context 与 Activity Bindings，包含真实 Execution/Task、Device/Package/APK、Session/Process/Dispatch、Script Artifact/Hash、Capability、Approval 和 Activity class/lifecycle。

`verify_bridge_registration()` 不再通过 `model_copy` 给 Plan Artifact 补 Execution ID。现在分别验证：

- Candidate / Runtime Candidate / Runtime Plan / Validation ID。
- Device / Package / APK / Session / Process / Dispatch / Task / Execution ID。
- Artifact ID / Hash / Execution ID 与实际 Execution Context 一致。
- 实际 Script Artifact 与 Execution Source Hash 一致。
- ACTIVE_VALIDATION、Trusted Operator、INTENT_DELIVERY_PROBE 和 JAVA_HOOK 权限范围。
- 当前 WebView 与当前 Activity/Target/Dispatch 的关联。

任何字段不一致、缺失、跨 Execution 或伪造 Artifact Identity 都返回 BLOCKED，不产生 VERIFIED。结果中的 Artifact 仅在上述比对后，按真实 Execution Context 输出。

## P2-2：Source Assessment 与当前 Runtime Identity 分离

`source_webview_instance_id/source_activity_instance_id` 只用于 Provenance，不再当作当前 Phase 3F Runtime Identity。

Source Assessment 含多个 WebView 时禁止首元素选择。当前运行时由独立 Evidence 重新发现 Activity/WebView，并要求：

- 当前实例唯一，或明确报告 NEED_MORE_EVIDENCE。
- 当前 Activity class 与 Plan 一致。
- Device/Package/APK/Session/Process/Dispatch/Execution 与 Plan/Target 一致。
- 当前实例具有有效 Activity Receipt 和生命周期。

Source `90600643` 与本次真实当前 `150091536` 不同，但当前 Runtime Correlation 为 VERIFIED，证明跨执行身份可以正确重建而不是复用旧 ID。

Navigation Context 对 Bridge 注册归属不是必要条件，Plan 中 `navigation_context_required=false`。仅当真实 Navigation 存在时才附加上下文；不通过补造 URL 满足字段数量。

## P2-3：Bridge Lifecycle State Machine

Registration 按可信 monotonic 时间排序并维护活动状态：

- 重复活动 Registration 被拒绝。
- Removal 必须对应同实例、同名、同 Dispatch 的先前 Registration，且 monotonic 严格更晚。
- 成功 Removal 会移除活动 Registration，但保留全部审计 Observation。
- Removal 后可以重新 Registration；两轮 REGISTERED → REMOVED → REGISTERED → REMOVED 均可验证。
- 连续重复 Removal、跨实例/Activity/Dispatch/Execution、倒序或相等时间均 BLOCKED。

测试覆盖两轮合法生命周期、重复注册、无注册移除、重复移除、跨实例和乱序事件。

## 超时诊断与真实结果

当前预算保持 5 秒，不无限延长。真实最新执行：

- Validation：`VAL_58d613ba83284aff94e03d29f606defa`
- Execution：`EXE_560d273316724b0bb7a873f95e94dc15`
- Artifact SHA-256：`e96fba62dcaa99b3a249949e5c463a9b8b03b42f43c95eb3a5abc9c74e84bb32`

Hook 安装成功，Activity RECEIVED 与当前 WebView 均出现，但 Script/Task 在 5 秒截止时仍未产生 `runtime_task_complete`，TaskResult/Script 未完成。Bridge Validation 仍为 BLOCKED / INSUFFICIENT_EVIDENCE。

这是执行完成度不足，不是 Hook 安装失败或 Runtime WebView 关联失败。没有足够依据将问题简单归因于预算过短，因此没有修改 Timeout、Worker Reauthorization、Cancellation 或 Approval TTL。

## 新增测试

新增 Artifact/Target/Candidate/Validation 错配、跨 Execution、缺失字段、Source/Current 不同 ID、多实例、缺失 Runtime Identity、Dispatch/Activity/Target 错配、两轮注册移除和乱序生命周期测试。原 Phase 3D-4 Evidence Verification 回归保留。模拟测试不标为 DEVICE_LIVE。

# Phase 3E — WebView Security Posture Assessment

日期：2026-12-15
基线：`d2a724ef564ddd857391bcfac54e4482c1611fd9`

## 范围与授权模型

新增能力名：`WEBVIEW_SECURITY_POSTURE_ASSESSMENT`。没有新增第二套 Active Capability 或执行入口：WebView 仍由既有、受治理的 `INTENT_DELIVERY_PROBE` 创建，沿用 Operator TTY、一次性 Token、600 秒 TTL、Target/Candidate/Plan/Artifact Binding 和 Worker Reauthorization。Posture Assessment 是离线、只读的原始 Evidence 分析与规则计算。

仅测试 `com.insecureshop`。没有执行 Setter、JavaScript、Bridge 方法、HTML 注入、Intent Fuzzing、任意 Frida/Java/ADB 逻辑或业务数据修改。

## 实现

- Registered Script 在现有 WebView Hook 中对每个 WebView instance 调用一次 8 个只读 WebSettings Getter。
- `WebView.isWebContentsDebuggingEnabled` 作为 PROCESS_GLOBAL 配置采集，不伪装成 instance 配置。
- `addJavascriptInterface/removeJavascriptInterface` 仅记录注册/移除、Java class、接口名、instance、Dispatch 和时间；不调用接口方法。
- 既有 loadUrl/loadData/loadDataWithBaseURL 消息提供 Navigation Context；URL 分类在离线 Assessment 中完成。
- 新原始消息不计入 Phase 3D-4 WebView TARGET/PASS 数量。
- `android_runtime/webview_assessment/` 提供 Observation/Finding/Assessment Contract、规则引擎和 Independent Evidence Verifier。
- Verifier 直接读取 Validation、TaskResult、Script Evidence、Registered Source、Execution Source，重新核对 Execution/Script ID、Artifact/Execution Hash、Message Ref、Binding、Activity RECEIVED、WebView/Activity instance 和严格时间顺序。
- Assessment 只使用 Verifier 产出的 canonical Getter Observation，不信任脚本自报结论。

## 真实 DEVICE_LIVE

目标：Pixel 4 XL，Android 13 / API 33，Package `com.insecureshop` 1.0 (1)，APK SHA-256 `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`。

| 执行 | Validation | Execution | Assessment |
|---|---|---|---|
| Explicit WebView2Activity | `VAL_8b7ee2ecd8d24fb9b733efb38ad1b2a0` | `EXE_bd54316a6ea54f5a873ba9e179241b43` | `WPA_d7b8a95362821dbe28b0534b09025217` |
| Implicit WebViewActivity | `VAL_885aeab41d744a0d8318071704e6203d` | `EXE_c9f830e72a7e470594bc3af8a7ae05ed` | `WPA_2b9ed0677c0c9253ed4a82f407f2bfba` |

两次均通过真实 Active Validation Worker，Intent/Activity/WebView Evidence 完整。WebView instance 分别为 `90600643` / Activity `8502` 和 `37898373` / Activity `11693984`，没有混合配置。

## 实际配置

两个实例的 8 项 Settings Getter 均返回 OBSERVED，值一致：

| Property | Actual Value | Source |
|---|---|---|
| javaScriptEnabled | `false` | `getJavaScriptEnabled` |
| allowFileAccess | `true` | `getAllowFileAccess` |
| allowContentAccess | `true` | `getAllowContentAccess` |
| allowFileAccessFromFileURLs | `false` | `getAllowFileAccessFromFileURLs` |
| allowUniversalAccessFromFileURLs | `false` | `getAllowUniversalAccessFromFileURLs` |
| mixedContentMode | `1` / COMPATIBILITY_MODE | `getMixedContentMode` |
| safeBrowsingEnabled | `true` | `getSafeBrowsingEnabled` |
| domStorageEnabled | `false` | `getDomStorageEnabled` |

原始 Getter Evidence：

- Explicit：`script://EXE_bd54316a6ea54f5a873ba9e179241b43/message/6`
- Implicit：`script://EXE_c9f830e72a7e470594bc3af8a7ae05ed/message/7`

## Debugging 与 Assessment 完整性

- Explicit：PROCESS_GLOBAL Debugging Getter 为 `UNSUPPORTED`。
- 历史 Implicit 原始消息保留了早期 getter 调用的 ERROR；Recovery Fix 后的派生 Assessment 统一规范化为 UNSUPPORTED，原始 Evidence 不修改。

Android 公共 API 没有公开只读 Web contents debugging Getter，因此当前派生结果统一为 UNSUPPORTED。没有调用 Setter，也没有将缺失值解释为 false 或安全。两个 Assessment 均为 PARTIAL；Evidence Manifest 本身为 COMPLETE，表示原始链完整，不代表所有配置可用。

## Interface / Navigation

- 没有观察到 Interface 注册或移除事件；这不证明观察窗口外不存在接口。
- Implicit 观察到一次真实 `loadUrl(null)`，URL 保留 `null`，parse status 为 UNAVAILABLE；没有改写成 Deep Link URI。
- 没有从 `loadUrl` 推断页面加载成功。

## Findings

每个实例各有两项 LOW 配置观察：

- `WEBVIEW_FILE_ACCESS_ENABLED`
- `MIXED_CONTENT_COMPATIBILITY_MODE`

未生成 Universal File Access、File From File URLs、JavaScript Enabled、Safe Browsing Disabled、Debugging Enabled 或 Interface Registered Finding，因为对应真实条件未成立或没有注册事件。

所有 Finding 的 `vulnerability_verified=false`；`security_outcome=NOT_EVALUATED`，`business_outcome_verified=false`。

## 报告

- `artifacts/phase3e_webview_posture_result.json`
- `artifacts/phase3e_evidence_manifest.json`
- `artifacts/phase3e_assessment_report.md`
- `contracts/webview_security_posture_assessment.schema.json`

Evidence 链：

`Task → TaskResult → Validation → Device → Package → APK Hash → Session → Candidate → Plan → Dispatch → Script Artifact → Runtime Evidence → Assessment`

Manifest 中仓库内文件使用相对路径并保留 SHA-256，可独立复核。

## 测试分类与限制

- UNIT_TEST：Getter 状态、MixedContent、规则、多实例、Activity 隔离、Interface 注册/移除、URL 分类、缺失数据与无漏洞夸大。
- INTEGRATION_TEST：模拟 Active Worker 端到端、WebView instance 替换和异常 Getter 类型拒绝；模拟结果不标记 DEVICE_LIVE。
- DEVICE_LIVE：上述两次真实受治理执行。
- 报告回放测试只验证已记录 Evidence，不增加 DEVICE_LIVE 次数。

限制：Debugging API 在当前 Frida Java Bridge 中不可用/调用异常，故 Assessment PARTIAL；Interface 清单仅覆盖观察窗口；配置风险不等于可利用漏洞；未审计接口方法、页面加载成功或业务影响。

## Recovery Fix：Live Status & Evidence Anchor Integrity

### DEVICE_LIVE 状态统一

单项与顶层共用 `assessment_device_live_eligible`：必须同时满足 raw `source=DEVICE_LIVE`、`overall_status=DEVICE_LIVE`、基础 Intent Delivery PASS、Activity RECEIVED、Dispatch SENT、Reported Evidence Chain COMPLETE 和 Independent Verification `chain_complete=true`。顶层只通过 `aggregate_device_live_executions` 汇总已验证的单项 eligibility，不再另写一套条件。

新增负向测试覆盖 BLOCKED、PARTIAL、SIMULATED、单项验证失败、Intent Delivery 不完整和其他执行成功的组合；均不得提升为 DEVICE_LIVE_COMPLETED。原始两项执行重新验证后 eligibility 均为 true。

### WebView Invocation Anchor

Anchor 仅接受实际注册的精确 Hook/Method：

- `WebView.$init/$init`
- `WebView.loadUrl/loadUrl`
- `WebView.loadData/loadData`
- `WebView.loadDataWithBaseURL/loadDataWithBaseURL`
- `WebView.setWebViewClient/setWebViewClient`
- `WebViewClient.shouldOverrideUrlLoading/shouldOverrideUrlLoading`

对应 Hook 必须在原始 hooks_installed 中且不在 unavailable。Anchor 按 Dispatch + WebView instance + Activity instance 隔离，保存原始 monotonic/wall/index。Settings 和 Interface 必须严格晚于同实例 Anchor，并继续严格晚于 Activity RECEIVED；相等、倒退、缺失、跨实例、跨 Activity、跨 Dispatch 或未来事件均不能补链。

新增 12 个 Anchor 测试，覆盖未知 Hook、Method 不匹配、未安装 Hook、Settings 早于/等于 Anchor、其他 WebView 时间不能补链、跨 Activity/Dispatch、缺失和非法 monotonic。原始 Explicit/Implicit 均重新验证通过。

本次没有重新执行真实设备 Intent，没有修改历史原始 DEVICE_LIVE 文件；仅更新 Verifier、派生报告和测试。

## Recovery Fix 2：端到端身份与 Manifest 一致性

第一轮 Recovery 统一了 DEVICE_LIVE 条件、基础 Anchor 和 Debugging UNSUPPORTED。本轮继续发现并完成以下定向加固：

- Raw Report 的 Execution、Task、Validation、Dispatch、Candidate、Plan、Device、Package、APK 必须与 Independent Verified Identity 一致；不再只相信 raw 状态字段。
- Independent Verifier 新增 TaskResult SUCCEEDED、Script COMPLETED、Evidence Task Identity、原始 Dispatch/Intent Sent/Runtime Complete/Activity RECEIVED 检查。
- Activity RECEIVED 还必须匹配目标 action/data/PID/Activity Hook，并位于有效 Dispatch/Intent Sent 之后。
- observation_refs 必须完整且唯一；缺失、重复、跨 Execution、NaN/Infinity、销毁 Activity 和跨 Script Artifact 事件均 fail closed。
- 顶层聚合拒绝空列表、缺失/重复 Assessment ID、缺失/重复 Execution ID 和任何单项失败。不同测试种类仍使用各自真实 Execution，但每个 Assessment/Execution 必须唯一且身份一致。
- Assessment Contract 显式增加 `execution_id`，Schema 已更新；Raw、Manifest 和 Assessment 可端到端核对。
- 修改 Manifest 汇总字段不会参与原始 Evidence 的独立验证，也不能改变 DEVICE_LIVE 事实。

新增/扩展测试覆盖异常 Verifier、缺字段、Raw/Manifest 身份错配、缺失原始事件、重复 Assessment/Execution、跨 Execution/Script、Activity DESTROYED、observation_refs 重复/缺失、NaN/Infinity 和 Manifest 汇总篡改。

本轮使用现有 Pixel 4 XL 原始 Evidence 重验，Explicit/Implicit 均保持 `chain_complete=true` 和 DEVICE_LIVE eligibility=true；未重新执行设备 Intent，未修改原始设备文件。Assessment 仍因 Debugging UNSUPPORTED 为 PARTIAL，Manifest 为 COMPLETE。

## Recovery Fix 3：Target Isolation & Activity Lifecycle Integrity

### Target Identity 聚合

顶层聚合统一使用 `(device_id, package_name, apk_sha256)`。当前 Target 模型没有额外 Android User ID 安装实例字段，因此不虚构该维度。每个 Execution 的 Raw Target 与 Verified Target 必须完整且相同，所有 Explicit/Implicit Execution 的 Target 必须一致；缺失、非法或不同 Device/Package/APK 均不能生成 DEVICE_LIVE_COMPLETED。

顶层描述性 Target 只在一致性验证后使用，权威 `target_identity` 来自一致的 Verified Aggregate，不允许用第一份 Raw Report 覆盖其他 Execution。不同 Target 的独立结果可以保留，但顶层状态为 BLOCKED。

新增不同 Device/Package/APK、缺失字段、Raw/Verified 错配、两个有效但不同 Target，以及错误采用首个 Target 的负向测试；同 Target 正向聚合和真实 Evidence 重验均通过。

### Activity Lifecycle

Receipt 创建时即要求有效 Execution/Script/Ref/Binding、Dispatch、Activity instance、monotonic/wall 时间以及仓库现有有效生命周期状态。缺失、UNKNOWN、DESTROYED 或时间倒退的 Receipt 不进入有效集合。

销毁状态按 Dispatch + Activity instance 记录并撤销旧 Receipt；后续正常事件不能复活该实例。Invocation 必须严格晚于同实例 Receipt，且自身处于有效活动状态。新 Activity instance 必须有自己的 Receipt，不同 Dispatch 不能共享 Receipt。

新增 DESTROYED Receipt、缺失生命周期/时间、Invocation 早于或等于 Receipt、销毁后正常事件、旧 Receipt 复用、新实例继承、跨 Dispatch、生命周期冲突和顺序倒退测试。Recovery Fix 1/2 的 Hook、Anchor、Manifest、Target 和 DEVICE_LIVE 负向测试全部保留。

本轮仍只重验现有原始 Evidence；Explicit/Implicit 均有效，未重新执行设备 Intent，未修改历史原始文件。

## Recovery Fix 4：Final Report Target Isolation

最终报告新增三种明确分类：

- `SINGLE_TARGET`：所有 Execution 的 Device、Package、APK 完整且一致，Raw/Verified 相同；允许输出顶层 Target，既有 DEVICE_LIVE 行为不变。
- `MULTIPLE_TARGETS`：各 Execution 各自有效但 Target 不同；顶层 Device、Package、APK 和 target_identity 均为 null，保留 `execution_targets`，整体不得 DEVICE_LIVE_COMPLETED。
- `TARGET_IDENTITY_UNRESOLVED`：字段缺失、非法或 Raw/Verified 不一致；同样不输出顶层 Target，不退回第一份 Raw Report。

JSON 与 Markdown 使用同一分类和身份来源。多 Target/未解析时 Markdown 明确写出无统一顶层 Target，并列出每个 Execution 的 Target Identity；不会显示 first-report-wins。

新增 11 个完整报告生成测试，直接调用 `phase3e_report.main()` 并检查 JSON 与 Markdown：正常单 Target、不同 Device/Package/APK、三个字段分别缺失、三种 Raw/Verified 错配，以及 Device A/B 顺序反转。报告输出目录可独立指定，测试不会覆盖正式报告或原始 Evidence。

本轮仍无需重新执行设备；正式历史 Evidence 分类为 SINGLE_TARGET，DEVICE_LIVE、PARTIAL Assessment 和 COMPLETE Manifest 语义保持不变。

## Recovery Fix 5：Unresolved Verified Target Report Generation

上一轮在 Verified Target Identity 无效时，`execution_targets` 可能包含 None，Markdown 直接索引会中断报告；Assessment Target 字段也可能因缺失而无法构造。

本轮仅修复该降级路径：

- `execution_targets` 对无效 Verified Identity 使用 null。
- 新增 `execution_target_verification`，逐 Execution 记录 VERIFIED 或 UNRESOLVED、Target Identity 和原因。
- Markdown 不再索引未验证 Identity；UNRESOLVED 明确输出原因。
- Assessment 的 Device/Package/APK 字段允许 null，不用 Raw Target 或其他 Execution 补齐。
- JSON、Evidence Manifest、Markdown 在一个或两个 Execution Verified Identity 无效时仍完整生成，分类为 TARGET_IDENTITY_UNRESOLVED，device_live_completed=false，顶层 Target 为 null。

新增 6 个完整 main() 报告测试，覆盖 Verified 缺少 Device/Package/APK、非法 APK 格式、None Identity、Raw 完整但 Verified 不完整、一个无效一个有效和两个均无效；三种文件均实际生成并解析。SINGLE_TARGET 和 MULTIPLE_TARGETS 既有测试继续通过。

未重新执行设备，未修改历史原始 Evidence。

## Recovery Fix 6：Null / Invalid Verified Identity Handling

上一轮处理了 Target 字段缺失，但 `verified.identity` 整体为 None、list、string 等非法类型时，Assessment 解包和 Execution ID 索引仍可能中断报告。

本轮在报告入口和 Assessment 同时防御：

- 非 dict Identity 标记为 UNRESOLVED，不再解包或索引。
- Raw Execution ID 仅作为执行关联保留，不作为 Verified Identity 证据。
- Assessment 新增 `identity_status`；非法 Identity 时为 UNRESOLVED、assessment_status=BLOCKED、independent_evidence_valid=false。
- Device/Package/APK 保持 null，不使用 Raw 或其他 Execution 补齐。
- Assessment 其他关联字段允许 null，避免构造看似有效的假身份；正常 VERIFIED 路径不变。
- JSON、Manifest、Markdown 均保留 Execution 并一致表达 TARGET_IDENTITY_UNRESOLVED、无统一顶层 Target、device_live_completed=false。

新增 6 个完整 main() 测试，覆盖 None/list/string、单执行 None、双执行 None、Raw 完整不补齐和 Execution ID 关联保留。三种报告均实际生成并解析，无 TypeError/KeyError，Execution 不被静默丢弃。

未重新执行设备，未修改历史原始 Evidence。

## Recovery Fix 7：Verified Identity Completeness Validation

仅检查 dict 类型不足以证明 Identity 有效。本轮依据当前 Verifier 实际输出，要求 Task ID、Execution ID、Validation ID、Device ID、Package Name、APK SHA-256、Session ID、Candidate ID、Plan ID、Dispatch ID、Script Artifact ID、Script Hash 全部存在且格式正确。ID 使用当前契约前缀/长度，APK 与 Script Hash 必须为 64 位小写十六进制；不引入新字段。

完整性、Raw/Verified Binding 和 Evidence Chain 分开判断：

- 完整 Identity + 一致 Binding + 有效 Chain：identity_status=VERIFIED，independent_evidence_valid=true，Assessment 按正常规则。
- Identity 不完整或 Binding 不一致：UNRESOLVED、BLOCKED、independent_evidence_valid=false，即使 chain_complete=true。
- Identity 完整且 Binding 一致但 Chain 无效：identity_status=VERIFIED，assessment_status=BLOCKED，independent_evidence_valid=false。
- None/非 dict：UNRESOLVED、BLOCKED、false。

非 Target 字段缺失也会使 Execution Target Verification 和聚合分类为 UNRESOLVED，不再仅凭 Device/Package/APK 三元组形成 SINGLE_TARGET。Raw Execution ID 仅作关联，Raw Target 不补齐。

新增 13 个完整 main() 测试，覆盖空字典、仅 Execution ID、Session/Validation/Dispatch/Script Artifact/Script Hash 缺失、空字符串/None、APK 长度与非 hex、Chain 无效和 Execution Binding 错配。三种报告均实际生成，Execution 保留且无 DEVICE_LIVE_COMPLETED。历史原始 Evidence 重验仍为 VERIFIED/PARTIAL，Manifest COMPLETE。

未重新执行设备，未修改历史原始 Evidence。

## 完整回归

`.venv/bin/pytest -q tests/unit tests/integration --tb=short`：**848 passed，0 failed，0 skipped**，1 个既有 Starlette TestClient 弃用警告。Phase 3D-4 Independent Evidence Verification 相关测试同时通过。

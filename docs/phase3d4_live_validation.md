# Phase 3D-4 — Frida Compatibility & InsecureShop DEVICE_LIVE Validation

日期：2026-12-15
基线：`f2fffc916ba7f8c3889f87df3624ac4ef3c6ed54`

## 结论

本阶段已在真实 Pixel 4 XL 上完成受治理的 InsecureShop Explicit Intent、Implicit Deep Link、Activity RECEIVED 和 WebView Runtime Observation 验证。

- Frida Compatibility：**COMPATIBLE**（由真实 attach 和必需 Hook Evidence 证明，而不是由 UNKNOWN 推断）。
- Device Preflight：**READY**。
- Explicit Intent Delivery Live：**PASS**。
- Implicit Resolver / Intent Delivery Live：**PASS**。
- Activity RECEIVED Live：**PASS**（Explicit 和 Implicit 均真实观察）。
- WebView Runtime Observation Live：**PASS**；保留原始 10 条调用，其中严格 Hook/Method allowlist 验证的 `TARGET_ACTIVITY_OBSERVED` 为 9 条。
- Evidence Chain：**COMPLETE**。
- 不需要替换 Frida Server，不需要修改项目 Frida 依赖。
- `security_outcome=NOT_EVALUATED`，`business_outcome_verified=false`；没有漏洞利用或业务成功结论。

## Phase 3D-4A：真实 Frida 诊断

| 项目 | 实际值 |
| --- | --- |
| Python `frida` package | `17.31.0` |
| 项目 `.venv/bin/frida` CLI | `17.31.0` |
| 系统 `/usr/local/bin/frida` CLI | `17.15.1` |
| Runtime API Client | `17.31.0` |
| Device Frida Server | `17.15.1`（实际二进制 `--version`） |
| Frida API Server Version | `null` |
| Server SHA-256 | `521c1c5cab31648856029e912f4a8464a07de2ab71185d33ced42d2daf080c9a` |
| Server 路径 | `/data/local/tmp/frida-server-17.15.1-android-arm64` |
| Server 进程 | PID `16588`，UID `0`，运行中 |
| Device | Pixel 4 XL / `coral` |
| Android | 13 / API 33 |
| ABI / 架构 | `arm64-v8a`；Server `android-arm64` 匹配 |
| Transport | USB，`usb:20-2`，ADB state `device` |
| InsecureShop 进程 | `com.insecureshop`，PID `32237` |

项目 Client 与 Server 存在版本字符串不匹配，但项目 Runtime `17.31.0` 已真实 attach/detach 成功；匹配的系统 CLI `17.15.1` 也完成只读进程枚举。最终两次 Registered Artifact 的 Activity/WebView Hooks 均真实安装成功，因此该具体设备/版本组合标记为 COMPATIBLE。此结论不外推为所有 Frida 版本或 App 的通用兼容保证。

没有下载、替换或重启 Server，没有修改 `pyproject.toml`/依赖锁。保留现有 Server 路径和 SHA-256 作为恢复信息。

### Implicit Resolver 的真实兼容修复

前两次 Implicit 尝试均在 Intent Dispatch 前失败，没有 Activity RECEIVED：

1. `VAL_9a43874898544c5f9b4bc0ed66a158b8`：读取 `ResolveInfo.activityInfo` 后字段访问失败。
2. `VAL_47c14813294a4b0093c183d68ecb1495`：直接 `.value` 访问仍因未固定 Java 类型而失败。

实际修复仅限 Registered Script 的 Resolver 字段读取：

- `Java.cast(matches.get(index), ResolveInfo)`
- `Java.cast(resolveInfo.activityInfo.value, ActivityInfo)`
- `info.packageName.value` / `info.name.value`

第三次使用新 Candidate/Plan、Artifact Hash 和独立一次性 Approval，成功完成系统 Resolver 与投递。没有 Explicit fallback。

结构化诊断：[phase3d4_frida_compatibility.json](../artifacts/phase3d4_frida_compatibility.json)。

## Phase 3D-4B：DEVICE_PREFLIGHT

真实报告全部检查为 true：

- Device Connected / Identity / USB transport。
- `com.insecureshop` 已安装，版本 `1.0 (1)`。
- 单 APK 布局，APK SHA-256 `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd`。
- Package / Process / PID / Process Identity 一致。
- Frida Server 可连接，两个 Runtime Session 真实 attach。
- `Activity.onCreate/onNewIntent` 等生命周期 Hooks 安装成功。
- `WebView.$init/loadUrl/loadData/loadDataWithBaseURL/setWebViewClient/addJavascriptInterface` 和 WebViewClient Hook 安装成功。
- 两个 Artifact/Execution Source Hash 与磁盘归档一致。
- Device + Package + APK + Process + Session Target Binding 有效。

Hook 证据来自 Registered Artifact 在 `dispatch_started` 之前发出的 `hooks_installed`：

- `script://EXE_48fdcba9b6c245a3a6f3eef905818d38/message/1`
- `script://EXE_3439dad0af7d4d2c8fe3612051e5ac9a/message/1`

报告生成器本身只读，不执行 Intent Dispatch；Preflight 聚合的是已治理 Artifact 的 Hook 启动证据。

结果：[phase3d4_device_preflight.json](../artifacts/phase3d4_device_preflight.json)。

## Phase 3D-4C：受治理 DEVICE_LIVE Intent

### Explicit Intent

| 字段 | 实际结果 |
| --- | --- |
| Activity | `com.insecureshop.WebView2Activity` |
| Action | `com.insecureshop.action.WEBVIEW` |
| Validation | `VAL_5044654655f24384acb11bf1fda2e881` |
| Task | `TASK_743c30f10219cda6259993fad6dfde86` |
| Execution | `EXE_48fdcba9b6c245a3a6f3eef905818d38` |
| Dispatch | `DSP_e2f862d0ce5e45328353cb1495121dc1` |
| Candidate | `CAND_bc65ca02caf4666ca1800cfa` |
| Plan | `IVP_9c42cc52d3da5a3611fad2ff` |
| Artifact SHA-256 | `f6cbfc601967f3d7caccc5565c2289179f919f6304303d793e8bb9d37d4881f8` |
| Authorization | `AUT_e926fccdf12c48b889d3973d2f41ca4e` |
| Dispatch / RECEIVED | `SENT` / 真实 RECEIVED |
| RECEIVED Wall Time | `2026-12-15T02:54:17.922489+00:00` |
| Activity Instance | `233084433` |
| WebView Instance | `116951317` |
| Evidence Chain | `COMPLETE` |

### Implicit Deep Link

| 字段 | 实际结果 |
| --- | --- |
| URI | `insecureshop://com.insecureshop` |
| Resolver Candidates | 仅 `com.insecureshop/com.insecureshop.WebViewActivity` |
| Selected Activity | `com.insecureshop.WebViewActivity` |
| Component/Package Explicit Override | 无 |
| Explicit Fallback | 无 |
| Validation | `VAL_318bc4af9b184ff094696ce4527cf21f` |
| Task | `TASK_402352c999f0ccbc76e9de6d0c094ce7` |
| Execution | `EXE_3439dad0af7d4d2c8fe3612051e5ac9a` |
| Dispatch | `DSP_045b7d05871f4e288eb4b3f8c98d3cd3` |
| Candidate | `CAND_5f65a561bef4b0f6b0a1d24b` |
| Plan | `IVP_23bde1d1d9fc6747a1c2dec9` |
| Artifact SHA-256 | `312776e7f52a222e86e7d22b92e08ab3252978c6355dda28b621a35f8bc30d64` |
| Authorization | `AUT_3a64e2661d654bf3be0573ce40d771d1` |
| Dispatch / RECEIVED | `SENT` / 真实 RECEIVED |
| RECEIVED Wall Time | `2026-12-15T03:02:39.646007+00:00` |
| Activity Instance | `152809182` |
| WebView Instance | `56029316` |
| Evidence Chain | `COMPLETE` |

两次执行分别经过 Trusted Operator TTY、一次性 Token 原子消费、最长 600 秒 TTL、Candidate/Plan/Target/Artifact 绑定和 Worker `before_load` 重授权。Manifest 中保留实际 Authorization/TTL，不含可重放 Token。

## Phase 3D-4D：真实 WebView Observation

### Explicit

观察到 4 个真实 `WebView.$init` 调用，均属于 Activity instance `233084433` / WebView instance `116951317`。

- RECEIVED monotonic：`1189713150`
- WebView monotonic：`1189713437` 至 `1189713440`
- 全部严格大于 RECEIVED。
- 没有观察到 URL 参数；字段保持 `null`。

### Implicit

观察到 6 个真实调用：

- 4 个 `WebView.$init`
- 1 个 `setWebViewClient`
- 1 个 `loadUrl`

均属于 Activity instance `152809182` / WebView instance `56029316`。

- RECEIVED monotonic：`1190214888`
- WebView monotonic：`1190214910` 至 `1190214934`
- 全部严格大于 RECEIVED。
- `loadUrl` 的真实 URL 参数为 `null`，报告保留 `null`，没有替换成 Deep Link URI。
- 没有据此声称页面加载成功。

原始 10 个事件均保留 Dispatch、Activity instance、Artifact Hash、Evidence Ref 和时间字段。Recovery Fix 2 后，9 个 `$init/loadUrl` 事件满足严格 TARGET 条件；1 个历史 `setWebViewClient` 调用仅作为非目标原始观察保留，不计入新的 TARGET 数量。没有 Process-level、Ambiguous 或 Unattributed 事件被提升。

## Evidence Chain

每个成功执行的磁盘链均验证通过：

`Task → TaskResult → Validation → Device → Package → APK Hash → Session → Candidate → Plan → Dispatch → Script Artifact → Runtime Evidence`

验证内容包括：

- Task metadata / Validation ID / TaskResult / Execution ID。
- Trusted Operator Approval、Context Hash、实际 TTL ≤ 600 秒。
- Device、Package、PID、Process Identity、Session、Candidate、Plan、Dispatch。
- 单 APK SHA-256。
- Registered Source SHA-256 与 Artifact 相同。
- Archived Source 与 Artifact 完全相同。
- Composed Execution Source 以 Registered Source 结尾，Execution Source Hash 匹配。
- Script Evidence `SCRIPT_COMPLETED`，TaskResult `SUCCEEDED`。
- 真实 `activity_received` 消息与 Dispatch 相同。
- Live Evidence Chain 为 COMPLETE。

Manifest：[phase3d4_evidence_manifest.json](../artifacts/phase3d4_evidence_manifest.json)。其中列出每个持久化文件的路径、大小和 SHA-256，以及原始 Evidence/Observation References。

## 报告与测试分类

- DEVICE_LIVE：两次受治理真实设备执行成功，见 [phase3d4_insecureshop_live_result.json](../artifacts/phase3d4_insecureshop_live_result.json)。
- DEVICE_PREFLIGHT：真实版本、设备、APK、attach、Hook 和哈希检查 READY。
- DEVICE_SIMULATED：完整 pytest、Mock Frida 和报告回放测试；不替代上述 Live 执行。

完整 pytest：`.venv/bin/pytest -q tests/unit tests/integration --tb=short`，**727 passed，0 failed，0 skipped**，1 个既有 Starlette TestClient 弃用警告。新增 Phase 3D-4 集成测试只回放已记录的真实报告和磁盘哈希，不会重新执行设备或把回放称作新的 DEVICE_LIVE。

## Recovery Fix：Independent Runtime Evidence Verification

本修复没有重新执行设备 Intent。报告生成器现在直接读取 Validation、TaskResult、Script Evidence、Registered Source 和 Execution Source，从原始 `frida_messages` 独立重建 Hook、Dispatch、Activity 和 WebView 结果，不采用 raw report 已计算的 WebView PASS 或计数。

新增独立检查：

- `raw_hook_evidence_valid`
- `raw_dispatch_evidence_valid`
- `raw_activity_received_valid`
- `raw_webview_evidence_valid`
- `webview_temporal_attribution_valid`
- `webview_target_instance_binding_valid`
- `webview_target_event_count_verified`

校验按原始消息顺序执行，核对连续 Sequence、Evidence Ref、完整 Binding 和 TaskResult Observation Payload。第一条 `hooks_installed` 必须真实包含 `Activity.onCreate/onNewIntent` 与 `WebView.$init/loadUrl`，且先于 Dispatch。

WebView TARGET 计数只接受同 Dispatch、同 Activity instance、有效 WebView instance/Hook/Method/Artifact/Evidence Ref，并严格要求事件在原始顺序和 monotonic/wall 时间上晚于已出现的 Activity RECEIVED。PROCESS、AMBIGUOUS、UNATTRIBUTED 单独计数，不得提升。后续 RECEIVED 不会追溯提升先前 WebView。

`chain_complete` 现在还包含 raw report 计数/状态与独立结果的一致性。篡改 raw report 的 PASS 或计数无法覆盖原始 Frida Evidence。

新增 12 个只读证据副本测试，覆盖无 WebView、instance 不匹配、时间倒序、跨 Dispatch、PROCESS/AMBIGUOUS、缺 monotonic、缺 WebView instance、缺 Hook、raw 计数篡改、RECEIVED 晚于 WebView，以及原 Explicit/Implicit 正常证据。首轮独立验证的原始计数为 Explicit 4、Implicit 6；下述 Recovery Fix 2 进一步将非 allowlist 的历史事件排除在 TARGET 计数之外。

## Recovery Fix 2：Hook Identity & Execution Binding

本次未重新执行设备，也未修改任何原始 DEVICE_LIVE Evidence 文件。

### Hook / Method Identity

TARGET WebView Evidence 只允许：

- `WebView.$init` + `$init`
- `WebView.loadUrl` + `loadUrl`

每条候选事件还必须证明对应 Hook 出现在当前 Execution 的原始 `hooks_installed.installed` 中，安装消息属于当前 Execution 且先于 Dispatch。未知 Hook、Hook/Method 不匹配、未安装 Hook 或 Dispatch 后安装均 fail closed，非法事件不得增加 TARGET 计数。

原始 Implicit 的 `setWebViewClient` 不属于新的 TARGET allowlist。仅为保持历史记录可解释性，Verifier 对固定 Execution、固定 Message 10 的该事件做 legacy excluded 登记，并仍检查其 Dispatch、instance、Hook 安装和时间边界。它不能用于隐藏其他新事件。

最终保留原始调用 10 条：Explicit 4 条 TARGET，Implicit 5 条 TARGET，历史非目标排除 1 条；独立 TARGET 合计 **9**，WebView Live 仍为 PASS。

### Execution / Script / Evidence Ref Identity

新增并纳入 `chain_complete`：

- `execution_identity_valid`：`evidence.execution_id` 必须等于 Report/Validation Execution ID。
- `script_identity_valid`：`evidence.script_id` 必须等于 Validation 注册的 Script ID。
- `message_evidence_refs_valid`：每条 Ref 必须属于当前 Execution、序号与消息位置一致、格式正确且不得重复或缺失。
- `webview_hook_method_identity_valid`：严格 Hook/Method 映射和当前 Execution 安装关系。

Registered Source、Artifact、Execution Source Hash，以及 Binding、TaskResult Provenance、时间和 instance 校验全部保留。异常记录明确失败原因，不通过未处理异常输出 COMPLETE。

新增 14 个证据副本测试，覆盖合法 `$init/loadUrl`、未知 Hook、错误 Method、未安装 Hook、Dispatch 后安装、其他 Execution 的 Hook 消息、Execution ID、Script ID、外部/错序/重复/缺失 Evidence Ref，以及 legacy 排除不可隐藏新事件。原 Independent Evidence 测试继续通过。

最终 Explicit / Implicit 的上述身份检查均为 true，`chain_complete=true`，Manifest `COMPLETE`。

## 限制

- COMPATIBLE 是当前设备、Client `17.31.0`、Server `17.15.1` 和已注册 Hook/Resolver 路径的实证结果，不是通用 Frida 兼容认证。
- Frida API 仍不暴露 Server Version；实际版本来自设备二进制 `--version`。
- WebView 方法调用不证明页面加载成功、Bridge 可利用或漏洞存在。
- `loadUrl(null)` 按真实参数记录，不改写为 Deep Link URI。
- 未执行 JavaScript Bridge 主动调用、Intent Fuzzing、任意 Java/Frida/ADB 执行、其他 Package 测试或业务数据修改。

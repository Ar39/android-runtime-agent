# Phase 3D-3：InsecureShop 真实设备 Intent / Deep Link / WebView 验证

日期：2026-12-14；Recovery Fix：2026-12-15
基线：`main@6a28c9423e698d98bb5569f70af9218768542d90`
迁移分析：[phase3d3_insecureshop_migration.md](phase3d3_insecureshop_migration.md)
结构化结果：[`artifacts/phase3d3_insecureshop_live_result.json`](../artifacts/phase3d3_insecureshop_live_result.json)

## 结论

自建 `org.example.runtimefixture` APK、Echo/Link Activity、固定 Fixture URI、SelfTest 回执和 Gradle 构建流程已移除。Phase 3D-3 的默认目标选择器现在是 `com.insecureshop`；该字符串只是发现选择器，不是对设备安装状态或组件的事实断言。Activity、action、category、scheme、host、path、版本和 APK 摘要均从本次设备 Package Manager 与实际安装 APK 获取。

本次真实 Target Discovery 成功，但 **DEVICE_LIVE 为 0，最终状态为 BLOCKED**。Frida Client 可连接设备，但 Server 未通过 Frida API 暴露版本，兼容性为 `UNKNOWN`。Runner 在建立 Active Validation、请求 Operator Approval 或发送 Intent 之前停止。模拟测试没有回填成设备成功。

## 本次真实设备发现

| 字段 | 实际结果 |
| --- | --- |
| Device Serial | `9B071FFBA005TL` |
| Android | `13` / SDK `33` |
| Package | `com.insecureshop` |
| Version | `1.0` / versionCode `1` |
| minSdk / targetSdk | `16` / `29` |
| base APK | `/data/app/~~6WR_APTehAnYY8xpNLITpw==/com.insecureshop-4lax28e-4HkX1y_PD8yokg==/base.apk` |
| APK SHA-256 | `a83298ae4a37fcab8101e8b41e513dd2199af71a94ea537d556a318e07d4d1bd` |
| 运行进程 | `com.insecureshop`，PID `32237`，UID `10292`（发现时） |
| Launchable Activity | `com.insecureshop.ProductListActivity` |
| Frida Client | `17.31.0` |
| Frida Server | 连接可达；API 版本 `null`，兼容性 `UNKNOWN` |

Package Manager 本次返回 11 个声明 Activity：`AppDetailsActivity`、`AboutUsActivity`、`CartListActivity`、`ChooserActivity`、`LoginActivity`、`PrivateActivity`、`ProductListActivity`、`ResultActivity`、`SendingDataViaActionActivity`、`WebViewActivity`、`WebView2Activity`。另发现一个 UploadService。完整限定类名和证据见 JSON。

实际解析到的主要 Intent Filter：

- `ProductListActivity`：`MAIN` + `LAUNCHER`。
- `ChooserActivity`：`SEND` + `DEFAULT` 的多个 MIME 类型，以及 `VIEW` + `DEFAULT`。
- `WebView2Activity`：`com.insecureshop.action.WEBVIEW` + `DEFAULT` + `BROWSABLE`。
- `WebViewActivity`：`VIEW` + `DEFAULT` + `BROWSABLE`，scheme `insecureshop`，Authority host `com.insecureshop`，port `-1`，无 path。

由此生成的 **待验证 Candidate URI** 是 `insecureshop://com.insecureshop`。它不是本次已测试 URI：`actual_tested_uri=null`，Resolver、Activity 接收和 WebView 调用均未执行。

当前 `dumpsys` 没有提供这些组件的 exported 值，因此保留 `null/UNKNOWN`，不推断为 exported 或 private。声明权限和请求权限以 JSON 为准。Manifest/Resolver 行均是 `PACKAGE_MANAGER` 声明证据，`runtime_verified=false`。

## Target Discovery 与安装

`android_runtime/installed_apps.py` 提供通用只读 Installed App Discovery：

1. 明确选择唯一 ready 设备，读取 Android 版本和 SDK。
2. 通过 `pm list packages` 验证安装状态；不存在时返回 `INSTALLED_APP_NOT_FOUND/BLOCKED` 和显式安装指导。
3. 读取 `pm path` 的全部 APK 路径，先规范化去重；只有恰好一个 base APK 才计算设备 `sha256sum`，并再次读取路径以检测发现期间变化。多个 split 直接返回 `UNSUPPORTED_TARGET_PACKAGE_LAYOUT/BLOCKED`，不会只哈希 base 后继续。
4. 从 Package Manager 的已安装 Manifest/Resolver 输出解析版本、权限、声明/可启动 Activity、exported（若提供）、Intent Filter 和 Deep Link。
5. 读取目标进程；无法获得的字段保持 `UNKNOWN`，Manifest 信息不改标为 Runtime Observed。
6. Target Binding 固定 `device_serial + package_name + apk_sha256`。当前只支持单 APK 安装布局；空路径、非 base 单路径、多 split 或摘要无法确认时均拒绝建立 Target。

本次还适配了真实 Android 13 输出：空 Receiver/Service Resolver 表可省略、Compiler stats 可为 `(No recorded stats)`，Deep Link host 可使用 `Authority: "…": -1`。这些变化均有失败关闭的完整性检查，不把缺表解释为组件不存在。

安装与 Active Validation 完全分离：

```bash
.venv/bin/python scripts/insecureshop_live.py install \
  --serial DEVICE_SERIAL --apk /explicit/local/InsecureShop.apk \
  --sha256 EXPECTED_SHA256 --approve-install
```

Runner 不下载 APK，不用 `-r` 覆盖安装，已安装任何版本都会拒绝重复安装。本地文件 digest、包名和 minSdk 先检查；安装后只重新 Discovery，不在同一命令中启动 Active Validation。已有可信安装时无需执行 install。

## Live Runner

```bash
# 只读检查设备、APK、Android 和 Frida
.venv/bin/python scripts/insecureshop_live.py preflight --serial DEVICE_SERIAL

# 只读 Target / Manifest / Deep Link 发现
.venv/bin/python scripts/insecureshop_live.py discover --serial DEVICE_SERIAL
.venv/bin/python scripts/insecureshop_live.py candidates --serial DEVICE_SERIAL

# 完整 prepare -> TTY authorize -> governed run；按实际发现结果选择
.venv/bin/python scripts/insecureshop_live.py run --serial DEVICE_SERIAL \
  --activity com.insecureshop.WebViewActivity --intent-type DEEP_LINK

# 查询或取消已知 Validation
.venv/bin/python scripts/insecureshop_live.py status --validation-id VAL_...
.venv/bin/python scripts/insecureshop_live.py cancel --validation-id VAL_...
```

`run` 在同一 Runtime 生命周期中完成 prepare 和 authorize，避免跨进程保留失效的 Frida Attachment 或复用旧 Session。没有 Filter 的 Activity 可以使用 `action=null` 的显式 Intent；不会臆造 VIEW action。多个 READY Candidate 时必须用 `--activity` 和必要的 `--intent-type` 唯一选择。无设备、Frida 不兼容、无运行进程、无唯一 Candidate 或非 TTY 环境均为 `BLOCKED`，不会降级成模拟成功。

## Active Validation 安全链

原 Phase 3D-1 控制面未替换：

- Trusted Operator controlling TTY、一次性 Token、原子消费、最长 600 秒 TTL。
- Approval 绑定 Validation、Device、Package、APK SHA-256、Process Identity、Session、Candidate、Plan、action、categories、URI、目标 Activity、Capability、Script Hash 和过期时间。
- prepare、authorize、submit 和 Worker 执行前都重新核对 Candidate/Plan 与设备 APK；TaskValidator 在 `before_load` 再次授权。
- 固定服务器生成 Artifact、归档 source/hash 验证、确定性 Task ID、幂等提交、取消、超时和重启失效。
- Phase 3F-2 起，InsecureShop 与其他已安装 App 的 caller-supplied 动态 `FRIDA_SCRIPT_EXECUTE` 统一经 TaskManager、Script Governance 和 Frida Runtime 执行，不要求预先登记。Hermes 仍不能获得通用 ADB Intent、通用 shell 或 Frida Session 直执行旁路。
- 目标只限 InsecureShop 主进程；本次工作没有扩展成任意业务 App 扫描或漏洞利用。

## Delivery 与 WebView 证据边界

- Explicit Intent 只设置发现的 Component；无声明 action 时保留 `null`。
- Implicit Deep Link 不设置 Component 或 Package，先调用真实 PackageManager Resolver。唯一候选且等于绑定 Activity 才投递；多候选为 `AMBIGUOUS/BLOCKED`，无匹配或选择其他 Activity 均不回退为显式 Intent。
- `RESOLVER_MATCHED`、`SENT`、`RECEIVED` 分开记录。`startActivity` 返回只支持 SENT；只有目标 `Activity.onCreate/onNewIntent` Hook 的匹配事件才支持 RECEIVED。
- WebView 观察覆盖实际可用的 `$init`、`loadUrl`、`loadData`、`loadDataWithBaseURL`、`setWebViewClient`、`addJavascriptInterface` 和 `WebViewClient` 回调。不可用的方法记录 UNAVAILABLE，不假设一定存在。
- `hooks_installed` 只表示安装；`runtime_events.hook_status=INVOKED` 必须来自真实消息。`loadUrl` 不证明页面加载成功，更不证明漏洞。没有独立证据时不生成 PROCESSING/HANDLED。
- Target、Manifest、Delivery 和 Runtime Evidence 绑定 Task、TaskResult、Validation、Device、Package、APK Hash、Session、Candidate、Plan、Dispatch 和 Script Artifact。跨上下文消息拒绝。
- `security_outcome=NOT_EVALUATED`、`business_outcome_verified=false`。本阶段不执行任意 JavaScript、Bridge exploit 或漏洞 Payload。

## 2026-12-15 Recovery Fix

### P2-1：WebView Evidence Attribution

- 每次投递新增 `dispatch_started`，记录唯一 `dispatch_id`、主机采集时间和设备 `SystemClock.elapsedRealtime()` monotonic 毫秒边界。
- Activity Hook 使用运行时 `System.identityHashCode` 记录实际 Activity instance，并尽力采集 `CREATED/STARTED/RESUMED/PAUSED/STOPPED/DESTROYED` 生命周期。无法解包 WebView Context 获得 Activity 时保持空值，不伪造 identity。
- WebView 事件记录 `activity_class`、`activity_instance_id`、生命周期、WebView instance、Context class、事件 monotonic/主机采集时间、Dispatch ID 和 attribution reason。
- Python 可以延迟计算归属，但只使用该 WebView 原始消息位置冻结的 Activity Receipt 快照，不信任脚本自报成功，也不使用 URL 匹配。只有 WebView Context 能解析到“本次 Dispatch 实际接收 Intent 的同一 Activity instance”时才是 `TARGET_ACTIVITY_OBSERVED`。
- 其他 Activity 或只有 Context/进程信息时为 `PROCESS_LEVEL_OBSERVATION`；instance 冲突为 `AMBIGUOUS_ATTRIBUTION`；缺少时间或可信关联时为 `UNATTRIBUTED`。
- Dispatch 前事件增加 `webview_excluded_event_count`，不加入本次 Dispatch 的 WebView runtime Evidence/Evidence refs。多个 WebView、相同进程或相同 URL 均不是目标 Activity 的充分条件。

### Recovery Fix 2：WebView Temporal Attribution

- 每个 `(dispatch_id, activity_instance_id)` 独立记录 `ActivityDispatchReceipt`：`received_wall_time` 来自 Runtime 消息接收记录，`received_monotonic_time` 来自 Activity Hook 的设备 monotonic 时间；不使用 Python 延迟处理时的当前时间。
- 每个 pending WebView 保存其原始消息位置可见的 Receipt 快照。后续 Activity RECEIVED 不会追溯提升此前 WebView 的归属。
- `TARGET_ACTIVITY_OBSERVED` 额外要求 WebView monotonic **严格大于** 同 Dispatch、同 Activity instance 的 RECEIVED monotonic。相等、倒序、缺失、非法或跨 Dispatch 均降级并保留原因。
- `activity_receipts` 和 Runtime Evidence 的 `received_wall_time/received_monotonic_time` 以向后兼容的可选字段写入 Active Evidence Schema；Live Result v2 Schema 无需变化。

### P2-2：APK Identity Integrity

`installed_apk_identity()` 在哈希前读取并去重所有路径。单 APK 行为保持不变；多 split 在 Discovery、Prepare、Submit 和 Worker `before_load` 重验证中均返回 `UNSUPPORTED_TARGET_PACKAGE_LAYOUT`。Prepare 后单 APK 变多 split 同样失败。内容变化仍由 SHA-256 不匹配阻断，不允许 package-name-only fallback。

### P2-3：独立 Live 能力结果

Live Result 升级为 **schema v2**：

- `intent_delivery_live`：真实设备、受治理 Dispatch、可信 Activity RECEIVED、完整 Validation/Device/Package/APK/Session/Candidate/Plan/Dispatch/Artifact 绑定同时成立才为 `PASS`。
- `webview_runtime_observation_live`：另行要求 WebView Hook 已安装、至少一个 Dispatch 后真实方法调用，且该事件为 `TARGET_ACTIVITY_OBSERVED` 并关联同一 Dispatch/Activity instance。
- 分别统计 `observed_event_count`、`target_activity_event_count`、`process_level_event_count`，并报告 ambiguous、unattributed 和 pre-Dispatch excluded 数量。
- `overall_status=DEVICE_LIVE` 只由 Intent Delivery Live PASS 决定。WebView FAIL/BLOCKED 不会抹掉已独立验证的 Intent Delivery；Intent 未通过时整体不得为 DEVICE_LIVE。
- 旧 `status` 暂保留为 `overall_status` 兼容别名。v1 Live JSON 不会被静默解释为 v2；新 Schema 使用 `schema_version=2`。Active Evidence 的旧 `activity`、`webview_instance`、`timestamp` 字段保留，新 Runtime 可读取缺少新增可选字段的旧记录。

Process-level Observation 只说明目标进程中观察到了调用，不说明 Deep Link 触发了目标 Activity 的 WebView。Hook Installed 也不计入 invocation 数。

## 自动化测试（SIMULATED）

最终全量结果见下方“回归记录”。测试包括 Package/APK Discovery、Authority/Manifest 解析、Candidate/Plan、Target/Evidence 绑定、APK/版本变化、显式与隐式投递、Resolver 多候选、Activity/WebView Hook、Worker 重授权、过期、重放、取消、超时、幂等，以及所有要求的负向安全边界。

模拟 Frida 消息只验证 Python 治理和证据状态机，统一标记 `SIMULATED`，不计为 DEVICE_LIVE。

## 本次 Live / NOT_RUN

| 项目 | 结果 |
| --- | --- |
| DEVICE_PREFLIGHT / Target Discovery | 成功读取真实设备、APK、Manifest、进程和 Deep Link |
| DEVICE_LIVE | `0` |
| Explicit Intent Delivery | `NOT_RUN`：Frida 版本兼容性 UNKNOWN |
| Implicit Intent / Android Resolver | `NOT_RUN`：同上；没有 Resolver 结果 |
| Activity RECEIVED | `NOT_RUN`：没有真实 Hook 调用证据 |
| WebView 创建 / loadUrl / Bridge | `NOT_RUN`：没有真实 Hook 调用证据 |
| Operator Approval / Token | `NOT_RUN`：前置检查已停止 |
| 既有 tests/live | 本轮未执行，不计入本次主动验收 |

真实阻塞原因是 `server_version=null`、`compatible=null`。进程名中的 Frida 文本不被当作版本证明。没有修改设备 Frida Server、没有安装 APK、没有静默降低兼容性要求。

## 已知限制

- exported 只能采用 Package Manager 实际提供的值；本次 UNKNOWN。没有额外 Root Manifest 反推或历史资料补全。
- Deep Link 当前只为主动投递生成无 MIME、无 port、无 pathPattern/pathPrefix 的确定 URI；不完整或模糊 Candidate 保持 NEEDS_REVIEW/BLOCKED。
- 多 split 安装布局暂不支持；Prepare、Submit 和 Worker 重验证均 fail closed，不回退为 base-only 或 package-name-only 身份。
- WebViewClient 子类覆写、Bridge 方法可见性和页面最终加载状态需要独立运行时证据；Hook 不可用不等于方法不存在。
- 真实 Frida Java Bridge、Resolver 和 Activity/WebView 行为仍需在版本兼容性可确认的环境完成 DEVICE_LIVE 验收。

## 回归记录

| 实际命令 | 最终结果 |
| --- | --- |
| `.venv/bin/pytest -q tests/unit --tb=short` | **541 passed**，0 skipped |
| `.venv/bin/pytest -q tests/integration --tb=short` | **154 passed**，0 skipped；包含回环 Uvicorn 测试 |
| 合计 | **695 passed**，仅各有 1 个既有 Starlette TestClient 弃用警告 |
| `.venv/bin/python scripts/export_contracts.py` | 已重新生成全部契约，schema parity 通过 |
| `.venv/bin/python -m compileall -q android_runtime hermes scripts` | 通过 |
| 当前 Deep Link / null-action Explicit Script 的 `node --check` | 均通过；未执行 Android API |
| `git diff --check` | 通过 |

InsecureShop 定向 Integration 覆盖 44 项场景，其中包含已签发 Approval 后的 Device/APK/Session/Candidate/Plan 变化，以及 Activity 从最新 Package Manager 结果消失后的拒绝。Recovery Fix 另覆盖 Dispatch 前 WebView 排除、Activity instance 冲突/缺失、多 WebView 同 URL、多 split 的 Prepare/Submit/Worker 阻断，以及两项 Live 能力的独立判定。Recovery Fix 2 新增 WebView 先于 RECEIVED、多 Activity instance 独立边界、跨 Dispatch 隔离及相等/倒序/缺失/非法 monotonic 时间测试。沙箱内禁止回环监听时三个既有 Uvicorn 用例出现 `PermissionError`；最终在允许 `127.0.0.1` 临时端口的环境按原命令全量重跑通过，未跳过测试或放宽生产控制。

上述 695 项均为 **SIMULATED / 离线或模拟设备治理测试**。DEVICE_LIVE 仍为 0；结构化 JSON 将模拟统计放在独立 `automated_validation` 字段，不计入 Live 通过数。

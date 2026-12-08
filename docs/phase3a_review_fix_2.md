# Phase 3A Review Fix 2 — Existing JavaScript Bridge Invocation Tracking

日期：2026-12-08
基线：`main` / `9cd923f4e67da27a8afb9b062883707f4d2301cb`
前次修复：`249a0ea0773cc3ee69d44bf4b55cfc0f24691afa`
分支：`phase-3a-existing-bridge-invocation`

本次只处理已有 JavaScript Bridge 的实际调用追踪，没有修改 Phase 2 Task Engine、Script Governance、Session Manager、Task Type Registry 或 Hermes API 架构。

## 1. 根因与修复范围

原 `discoverExistingInterfaces(view)` 只发出接口注册和方法元数据 Observation，没有调用 `hookBridgeMethods()`。因此 Attach 前注册的接口可能被发现，却无法产生后续 `javascript_bridge_call`。

修复后：

- 已有接口通过 `observeBridge()` 进入与新注册接口相同的 Hook 路径。
- 绑定身份由 WebView 对象、接口名和 Bridge 对象共同决定，不使用全局 interface name 作为唯一键。
- 以 Frida overload handle（不可用时使用类/方法/签名）去重实际方法 Hook；同一个 overload 只安装一个分发 Hook。
- 分发时按调用接收对象匹配当前有效绑定，区分多个 WebView 的同名接口。
- `removeJavascriptInterface` 使绑定失效；重新注册同一个对象复用已安装 Hook，不重复包裹；新对象建立独立绑定。
- 优先使用 Bridge 实际 ClassLoader 获取方法 dispatcher，兼容受控 DEX 和 App 自定义 ClassLoader；不可用时回退到对象 dispatcher。
- 已注册接口的 Observation 也包含 `webview_instance_id`、`interface_class`、`discovery_source` 和注解方法元数据。

## 2. 原始行为与 Origin 约束

调用 Hook 使用保存的精确 overload，以原始 `arguments` 调用原方法：

- 不修改参数。
- 原样返回原始返回值。
- 不捕获或吞掉原方法异常。
- 观察发送失败不会替代目标方法的业务行为。

每条调用 Observation 保留接口名、接口类、方法名、方法签名、调用时间、当前页面 URL 和实例 ID。内置 Hook 始终使用 `origin_verified=false`、`origin_trusted=null`，不会根据 URL 或方法名推断 Origin 信任，也不会自动产生 HIGH/CONFIRMED 漏洞。

无法反射、没有 overload 或 Hook 安装失败时，输出 `BLOCKED`/`NOT_APPLICABLE` capability Observation；不会将失败方法标为 ready。Finding 分析将这些状态加入 limitations。

## 3. 针对性回归测试

新增 `tests/unit/test_webview_bridge_hooks.py` 和 `tests/unit/webview_bridge_harness.cjs`，使用 Node VM 执行真实生成的 JavaScript，并用受控 Java/Bridge Fake 验证行为，而非只检查源码字符串：

| 场景 | 验证 |
|---|---|
| Existing Bridge | Script 启动前已注册；发现后产生调用 Observation；实例、接口、方法正确 |
| New Bridge | Script 启动后注册；仍能追踪调用 |
| Duplicate discovery | 重复发现、移除后重注册不重复安装 Hook，不重复报告同一次调用 |
| Multiple WebViews | 同类、同名接口的调用关联到正确的 WebView 实例和 URL |
| Hook failure | 输出 BLOCKED，不产生 ready，不改变原方法结果 |
| Original behavior | 参数不变、返回值不变、原始异常继续抛出 |

另增加了 controlled-fixture 不重注册断言、ClassLoader/Hook 路径 Contract 断言以及 Hook 失败 limitations 测试。

## 4. Live fixture 与实际结果

`tests/live/test_webview_runtime.py` 已更新：

- 使用 `tests/fixtures/ControlledBridge.java` 对应的内存 DEX（Base64 数据在 `tests/live/controlled_bridge_dex.py`）。
- 在 Discovery Script 启动前创建带 `phase3aFixture` 标签的 WebView，并注册真正带 `@JavascriptInterface` 的 `phase3aPing(String)`。
- 仅在显式 `controlled_fixture=true` 且标签匹配时，由 Discovery Script 调用这个无害 fixture 方法。
- 要求发现来源为 `existing_instance`，并检查一条且仅一条匹配的 `javascript_bridge_call`、实例 ID、方法名、Origin 字段和 Evidence 引用。
- 清理只处理带测试标签的 fixture，并在成功或失败路径尽量清除标签；不将 Harness 结果升级为宿主 App 漏洞。

实际设备：Pixel 4 XL / Android 13（API 33），目标为既定授权的 `com.google.android.apps.nexuslauncher`；Frida Client 17.31.0，Server 可通信但版本未暴露。

实际执行命令：

```bash
ANDROID_RUNTIME_LIVE_SERIAL=<authorized-serial> \
ANDROID_RUNTIME_LIVE_PACKAGE=com.google.android.apps.nexuslauncher \
uv run pytest tests/live/test_webview_runtime.py -q -s
```

结果：**NOT RUN / SKIPPED，不是 PASS**。

真实 fixture 创建、配置采集和 Task 执行成功，但当前系统的 WebView 没有 `getJavascriptInterfaces()`：

- 第一次执行因没有 `javascript_interface_registered` 而失败，未记为通过。
- 只读诊断确认 `getMethods()` 和 `getDeclaredMethods()` 均不包含该方法，未加入私有字段 workaround。
- 测试加入明确的能力限制处理后再次执行，保存报告并以 `1 skipped` 结束，原因是 `TypeError: not a function`。
- 因无法枚举已有接口，本轮真实设备没有产生可用于验收的既有 Bridge 调用 Observation；没有用 Mock 结果冒充 Live PASS。
- 清理完成，Session 最终为 `CLOSED`。真实报告保存在 Git 忽略的 `artifacts/phase3a_existing_bridge_live.json`。

因此，当前设备只能证明配置采集、受控 fixture 创建和限制处理，不能证明本设备上的既有 Bridge Live 调用追踪通过。

## 5. 完整验证结果

执行：

```bash
uv run python -m compileall -q android_runtime hermes scripts tests
uv run pytest tests/unit -q
uv run pytest tests/integration -q
uv run pytest -q
uv run python scripts/export_contracts.py
uv run python scripts/check_environment.py
hermes plugins doctor hermes/plugin/android_runtime --ci
node --check tests/unit/webview_bridge_harness.cjs
git diff --check
```

| 验证 | 实际结果 |
|---|---|
| Unit Tests | 228 passed |
| Integration Tests | 20 passed |
| 默认完整 Pytest | 248 passed，4 skipped |
| WebView 专项 Unit/Integration | 67 passed |
| Hermes Doctor | 通过，18 tools、0 hooks；既有 2 Skills 保持注册 |
| Contract 导出 | 6 份成功；无 Contract 结构变更 |
| 环境检查 | overall PASS：有授权在线设备、Frida 可通信 |
| Live WebView 本次回归 | NOT RUN / SKIPPED：平台缺少既有接口枚举 API |

默认 4 个跳过项均为未提供 Live 环境变量时的跳过；本次另行用显式授权设备执行了 WebView Live，并按上述平台限制标记 NOT RUN。唯一常规警告为 FastAPI TestClient 的第三方 httpx 弃用提示。

## 6. 剩余限制

- 既有 Bridge 发现依赖运行时是否提供 `getJavascriptInterfaces()`；没有该 API 时只能报告 `UNAVAILABLE/BLOCKED`，不能猜测接口或重新注册冒充发现。
- 当前设备尚未验证自定义 ClassLoader Hook 和真实既有 Bridge 调用；这些路径由本地行为测试覆盖，但不等于 Live PASS。
- Live fixture 的调用是受控 Java 方法调用，不是不可信网页来源，也不证明宿主 App 存在漏洞。
- 同一个 Java Bridge 对象同时绑定到多个 WebView 时，单个 Java 调用没有调用方 WebView 信息，不能据此建立可信 Origin 关联；当前实现不会把这种情况升级为确认漏洞。
- 静态 Script Policy 不是沙箱；Frida 方法可用性、Looper、隐藏 API 和 Android 版本差异仍可能导致 BLOCKED/INCONCLUSIVE。
- 未执行真实敏感文件读取、上传、导出、Root、APK/Frida Server 安装或网络攻击测试。

## 7. 提交

独立提交信息：

```text
fix: track invocation of existing webview bridges
```

完成后停止，等待独立 Review，不自动进入 Phase 3B，不宣称 Phase 3A Final PASS。

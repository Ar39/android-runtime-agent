# Phase 3A Review Fix 3 — Shared Bridge Object Attribution Integrity

日期：2026-12-09
基线：`aa455440e42f7363c2756d84069d3616b972d103`（已合并到当前 `main`）
分支：`phase-3a-shared-bridge-attribution`

本次只修复共享 Java Bridge 对象的 WebView 归因完整性，不重写上一版已有 Bridge 调用追踪，不修改 Phase 2 Runtime Engine、Script Governance、Session 身份绑定或 Phase 3B 功能。

## 1. Root cause

上一版 Hook 遍历所有与 receiver 匹配的 active binding，并分别发出 `javascript_bridge_call`。同一个 Java 对象注册到多个 WebView 后，一次 Java 方法调用因此可能被写成多个不同的 `webview_instance_id`。

Java receiver 只能证明哪个 Bridge 对象被调用，不能证明哪个 WebView 发起了 JavaScript 调用。注册顺序、最近发现和全局 active binding 都不能补充这项证据。

## 2. Attribution semantics

`TaskObservation.data` 是可扩展字典，因此不需要修改 Pydantic 或 JSON Schema 结构。调用 Observation 新增明确语义字段：

| 场景 | `attribution_status` | `webview_instance_id` | 其他字段 |
|---|---|---|---|
| 仅一个有效 WebView | `verified` | 真实实例 ID | 候选实例列表只有该实例 |
| 同一对象对应多个有效 WebView | `ambiguous` | `null` | 保留全部候选实例，不发多个 per-WebView Observation |
| remove/destroy 后无有效绑定 | `unverified` | `null` | `stale_binding=true`，候选实例为空 |
| 同一 WebView 下多个接口名 | WebView 为 `verified` | 真实实例 ID | `interface_attribution_status=ambiguous`，接口名为 `null`，保留候选接口名 |
| 不同对象分别对应不同 WebView | 各自 `verified` | 各自真实实例 ID | 不按 interface name 合并 |

共享对象的一次调用只生成一条 Observation。歧义路径不选择任意 WebView、不读取任意候选 WebView 的 URL，也不将 receiver identity 当作调用方证明。`origin_verified` 继续为 `false`，`origin_trusted` 为 `null`。

FindingValidator 对 `attribution_status` 或 `interface_attribution_status` 为 `ambiguous`/`unverified` 的危险调用保持 LOW/INCONCLUSIVE，即使输入同时包含不可信 Origin 字段，也不能升级为 HIGH/CONFIRMED。唯一明确归因的既有路径不改变。

## 3. Invocation evidence and behavior

调用 Hook 现在：

1. 在原方法调用前保存归因、参数快照和调用时间。
2. 用精确 overload 和原始参数调用原方法恰好一次。
3. 保存返回值或异常后发出一条 Observation。
4. 原异常对象继续抛出；观察构造或发送失败不会替代 App 方法行为。

保留字段包括：

- `interface_name`（可确定时）、`interface_class`、`method_name`、`method_signature`；
- `arguments`、`return_value`、`return_value_available`；
- `exception_thrown`、`exception`、`original_invocation_count=1`；
- `bridge_object_id`、`call_observed=true`、`evidence_source=annotated_method_hook`；
- `attribution_reason`、候选实例/接口列表和 stale 状态。

字符串、数字、布尔参数保留原值；Java 对象参数只记录类名和进程内 identity hash，不调用其业务方法、不序列化私有字段或导出内容。对象返回值同样只做非内容快照。

`removeJavascriptInterface` 和 `destroy` 会使相应绑定失效。Runtime Session Detach 继续由现有 Script 停止/卸载流程处理，不伪造新的运行时归因。

## 4. Files changed

- `android_runtime/webview/script_generator.py`
  - 共享 receiver 的统一归因与单次 Observation；
  - 参数/返回/异常证据；
  - remove/destroy 生命周期处理；
  - 受控 fixture 通过各 WebView 的 `evaluateJavascript` 调用。
- `android_runtime/webview/analysis.py`
  - 歧义归因不能升级为确认高风险 Finding。
- `tests/unit/webview_bridge_harness.cjs`
  - 新增共享对象、接口别名、remove/destroy 场景及重载验证。
- `tests/unit/test_webview_bridge_hooks.py`
  - 新增归因、证据和原始行为断言。
- `tests/unit/test_webview_analysis.py`
  - 新增 WebView/接口歧义不能 HIGH/CONFIRMED 的反例。
- `tests/unit/test_webview_contracts.py`
  - 新增归因字段和生命周期 Hook Contract 检查。
- `tests/live/test_webview_runtime.py`
  - 同一个真实注解 Bridge 对象预注册到两个 WebView，并检查 ambiguous 语义。

## 5. Tests added and exact results

### Targeted Bridge and WebView tests

```bash
uv run pytest tests/unit/test_webview_bridge_hooks.py \
  tests/unit/test_webview_contracts.py \
  tests/unit/test_webview_analysis.py \
  tests/unit/test_webview_evidence_integrity.py \
  tests/unit/test_webview_runner.py \
  tests/integration/test_runtime_api.py -q
```

结果：**72 passed**。

覆盖：

- 同一 Bridge 对象在两个 WebView：每次调用只有一条 `ambiguous` Observation，`webview_instance_id=null`，参数、返回和候选实例保留，不产生两个虚假 per-WebView 结果。
- 单实例：保持 `verified`。
- 不同对象在不同 WebView：各自归因正确。
- 同一对象不同接口名：WebView 可确认时保留实例，接口归因明确为 ambiguous。
- 重复发现和重注册：不重复 Hook、不重复同一次调用。
- remove/destroy：旧绑定不再产生 verified 归因。
- 重载、参数、返回值、异常：原方法恰好调用一次，行为不变。
- 明确不可信 Origin 但归因歧义：不能 HIGH/CONFIRMED。

### Full pytest

```bash
uv run pytest -q
```

结果：**253 passed，4 skipped**。

默认跳过项均为未设置 Live 环境变量的测试，不将默认跳过当作 Live PASS。

### Static checks

```bash
uv run python -m compileall -q android_runtime hermes scripts tests
node --check tests/unit/webview_bridge_harness.cjs
uv run python scripts/export_contracts.py
hermes plugins doctor hermes/plugin/android_runtime --ci
git diff --check
```

结果：全部通过。Doctor 注册 18 tools、0 hooks；六份 Contract 成功导出，无 Schema 结构变更。Hermes 的自动 source update 提示不影响 Doctor 通过结果。

另执行 `uv run python scripts/check_environment.py`：ADB、在线 Pixel 4 XL、Frida Client 和 Frida Server 通信均为 PASS，但 `hermes --version` 在 20 秒后超时，因此该次综合环境检查为 **overall FAIL**，Hermes Plugin API 项未由该脚本完成检查。独立 `hermes plugins doctor ... --ci` 随后仍通过；没有执行 `hermes update` 或修改全局配置。

## 6. Live status

状态：**SKIPPED / NOT RUN，不是 PASS**。

实际执行：

```bash
ANDROID_RUNTIME_LIVE_SERIAL=<authorized-serial> \
ANDROID_RUNTIME_LIVE_PACKAGE=com.google.android.apps.nexuslauncher \
uv run pytest tests/live/test_webview_runtime.py -q -s
```

设备为 Pixel 4 XL / Android 13。fixture 在同一个 Java Bridge 对象上完成两个 WebView 的预注册，并在 Discovery 中对两个带标签实例分别调度无害 `evaluateJavascript` 调用。

最终执行结果为 **1 skipped**：两个受控实例都返回 `javascript_interfaces_unavailable` / `TypeError: not a function`，因为当前平台没有 `getJavascriptInterfaces()`。因此：

- 真实 fixture 创建和配置采集成功；
- 平台枚举限制阻止了后续真实 JavaScript Bridge 调用验证；
- 没有可宣称的 Live `javascript_bridge_call` 证据；
- 没有用 Node/Mock 结果冒充 Live PASS；
- 清理流程执行，未将 Harness 结果升级为宿主漏洞。

最终报告保存在 Git 忽略的 `artifacts/phase3a_shared_bridge_live.json`。

## 7. Remaining limitations

- 当同一 receiver 同时映射多个 WebView 时，现有 Java Hook 没有调用方 WebView 信息，所以只能保留 `ambiguous`，不能恢复真实的逐实例归因。
- `identityHashCode` 仅用于进程内关联，不是跨重启稳定身份，也不是 Origin 证据。
- Java 对象参数和返回值不包含字段内容，只保留非内容身份快照；原始方法参数本身未被改写。
- 当前设备的既有接口枚举 API 不可用，真实共享 fixture 的调用路径仍未完成 Live 验证。
- 受控 JavaScript 调用只证明测试 Harness 行为，不证明页面 Origin 可信或不可信，也不证明宿主 App 漏洞。
- 未加入私有 WebView 字段 workaround，未进行真实敏感文件、网络、Root 或 Frida Server 安装操作。

## 8. Commit

独立提交信息：

```text
fix: preserve shared webview bridge attribution
```

提交后停止并等待独立 Review，不进入 Phase 3B，不仅凭测试通过宣称该问题已在所有运行时环境中解决。

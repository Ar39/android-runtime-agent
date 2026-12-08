# Phase 3A Evidence & Finding Integrity Review

日期：2026-12-08
分支：`phase-3a-evidence-integrity`

本次仅修复三个 P2：JavaScript Bridge 实际调用追踪、File Access 跨实例错误关联，以及 Observation 截断导致的 Finding 引用失效。未修改 Phase 2 核心生命周期，未扩大测试范围，未宣称 Phase 3A Final PASS。

## 1. P2-1：Bridge 实际调用追踪缺失

### Review 发现

原内置 Script 只有注册和元数据 Observation，无法证明暴露方法是否被 JavaScript 实际调用。`FindingValidator` 却可能依据 `javascript_bridge_call`，就可能生成 HIGH/CONFIRMED Finding。

### 修复

- 注册完成后，对带 `@JavascriptInterface` 的方法安装调用 Hook，并调用原实现，不改变参数或返回值。
- Observation 记录：`webview_instance_id`、`interface_name`、`interface_class`、`method_name`、`invocation_time`、当前页面 URL、`origin_source`、`origin_verified`、`origin_trusted`、`call_observed`、`evidence_source`。
- 没有注解方法时返回 `bridge_call_tracking_unavailable` / `NOT_APPLICABLE`；Hook 全部失败时返回 `BLOCKED`，不伪造调用 Observation。
- 内置 Hook 默认 `origin_verified=false`、`origin_trusted=null`，不会仅凭 URL 将页面认定为安全或危险来源。
- Finding将受到以下证据约束：
  - `origin_verified=true && origin_trusted=false`：HIGH / CONFIRMED。
  - `origin_verified=true && origin_trusted=true`：LOW / POTENTIAL，不当作已确认漏洞。
  - Origin 或 trust 未知：LOW / INCONCLUSIVE。
- `getToken`、`readFile`、`execute` 等危险名称仍只是审计线索，不能单独触发 HIGH/CONFIRMED。

###本章测试

- 已注册但未调用：危险名称仅保留 POTENTIAL。
- 可信 Origin 的实际调用：LOW / POTENTIAL。
- 不可信 Origin 的实际调用：HIGH / CONFIRMED。
- 来源未知：LOW / INCONCLUSIVE。
- 危险方法名存在但无实际调用：不能 HIGH。
- 内置 Script 包含 `hookBridgeMethods`、实例 ID、调用时间、Origin 字段和 unavailable 状态。

## 2. P2-2：File Access 跨实例错误关联

### Review 发现

原逻辑使用 TaskTarget 关联配置与 file:// 加载，可能把 WebView A 的危险配置与 WebView B 的 URL 加载错误组合成 HIGH/CONFIRMED。

### 修复

- `webview_instance` 同时保留 `instance_id` 和标准 `webview_instance_id`；文件 URL 加载和 Bridge 调用也携带实例 ID。
- `FindingValidator._instance_id()` 只使用 Runtime Observation 中的真实 ID，兼容旧 `instance_id` 字段，不使用数组索引或猜测值。
- 仅当配置与加载属于同一实例时才允许 CONFIRMED，并将 Finding 限定为“该实例的配置与加载行为”。
- ID 缺失或属于不同实例时保持 POTENTIAL，并记录缺少实例关联或跨实例关联证据的 limitations，不升级为 CONFIRMED。
- 配置与 file:// 加载不等于本地数据访问，更不等于敏感数据泄露。即使同实例 CONFIRMED，也明确记录“未证明实际本地数据访问或敏感数据披露”。

### 测试

- 同实例危险配置与 file://：允许确认该实例的配置与加载组合。
- A详细的危险配置、B 加载 file://：不能确认，保留 POTENTIAL。
- 仅 A 有危险配置、B __('; ?>其他行为：不得跨实例确认。
- 实例 ID 缺失：不得确认，并记录原因。
- 即使同实例，也明确没有证明真实数据访问或泄露。

## 3. P2-3：Observation 截断破坏引用

### Review 发现

原 Runner 在 Finding 生成后使用 `observations[:128]`，可能裁掉 Finding 实际引用的 Observation，破坏 Finding → Observation → Evidence 链。

### 修复

- 先汇总所有 Finding 的 `observation_refs`。
- 小于等于 128 时全部保留，不创建 Artifact。
- 大于 128 时：
  - 优先保留全部被 Finding 引用的 Observation；
  - 剩余 inline 容量按原顺序填充未引用 Observation；
  -pink- 额外写入完整 `test_run_id.observations.json` Artifact；
  - `evidence_refs` 增加 `webview://<test_run_id>/observations`。
- 报告新增 `observations_total`、`observations_retained`、`observations_truncated`、`truncation_reason`、`observation_artifact_ref`、`integrity_warning`。
- 生成和重新读取报告时检查所有 Finding 引用。缺失 Observation 会抛出 `WEBVIEW_EVIDENCE_INTEGRITY_ERROR`，不再静默保存不完整报告。

### 测试

- <128、=128：全部保留，reason/artifact 为空。
- >128 且引用第 129 条：引用完整保留，另有完整 Artifact。
- 多个 Finding 引用不同 Observation：全部可解析。
- 超出容量时所有 Finding 引用仍可解析。
- 引用不存在：明确拒绝生成报告。

## 4. 修改文件

- `android_runtime/webview/script_generator.py`
- `android_runtime/webview/analysis.py`
- `android_runtime/webview/runner.py`
- `android_runtime/webview/models.py`
- `contracts/webview_test_report.schema.json`（重新导出）
- `tests/unit/test_webview_analysis.py`
- `tests/unit/test_webview_contracts.py`
- `tests/unit/test_webview_evidence_integrity.py`（新增）
- `docs/phase3a_webview.md`
- `docs/testing.md`
- `docs/phase3a_evidence_review.md`（本报告）

未修改 TaskManager、ScriptExecutor、ScriptValidator、Evidence Collector 或 Phase 1/Phase 2 生命周期。

## 5. 完整测试结果

执行：

```bash
uv run python -m compileall -q android_runtime hermes scripts
uv run pytest tests/unit -q
uv run pytest tests/integration -q
uv run pytest -q
uv run python scripts/export_contracts.py
uv run python scripts/check_environment.py
hermes plugins doctor hermes/plugin/android_runtime --ci
git diff --check
```

| 验证 | 总数 | 通过 | 失败 | 跳过 |
|---|---:|---:|---:|---:|
| Unit Tests | 220 | 220 | 0 | 0 |
| Integration Tests | 20 | 20 | 0 | 0 |
| 默认完整 Pytest | 244 | 240 | 0 | 4 个 Live 未配置时跳过 |
| Hermes Plugin Doctor | 1 | 1 | 0 | 18 tools / 0 hooks / 2 Skills |
| 环境检查（9 项） | 7 | 2 | 0 | overall FAIL：无在线设备及 Frida Server |
| Contract / Schema 导出 | 6 份 | 6 份 | 0 | 0 |

默认 4 个 Live 跳过仅为未配置环境变量；随后当前无设备，不能声称 Live PASS。

## 6. 未执行测试及原因

当前 `adb devices -l` 没有在线 Android 设备，因此本次 Review Fix 的 WebView Live Test 为 **NOT RUN**：

- WebView Discovery、配置采集和 Bridge 实机行为未执行。
-奔腾彩票不能以之前的设备结果代替本轮验证。
- 原因：当前无可用授权 Android Runtime 环境，不影响 Mock/Integration 证据的真实性，但影响 Phase 3A 的 Live 验收，需要后续在真实设备上补验。

## 7. 剩余限制

1. Bridge 调用 Hook 只覆盖可注解的方法；其他调用方式、hidden API 或无法 Hook 的 overload 只能标记 NOT_APPLICABLE/BLOCKED/INCONCLUSIVE。
2. 内置 Hook 无法独立证明页面 Origin 可信，默认 Origin 未验证；需要后续可信来源评估或明确策略才能进行 HIGH 判定。
3. 配置与 file:// 仍不证明实际本地数据访问或敏感数据泄露。
4. 完整 Observation Artifact 虽保留全部证据，但 inline 报告可能省略未引用 Observation，必须在 `truncation_reason` 和 `integrity_warning` 中披露。
5. 真机 WebView Looper、注解反射和隐藏 API 存在版本差异，仍需实机复核。
6. 原始脚本和 Evidence 采用限额与 `0600` 保存，并非加密存储；提供给 Hermes 的内容仍需最小化。

## 8. Git Diff 摘要

本次仅修改 WebView 相关 Runtime、Contract、测试和文档。`git diff --check` 已通过，敏感信息检查未发现真实 serial 或凭据。`.runtime/` 与 `artifacts/` 继续 Git 忽略，不进入提交。

## 9. 独立提交

本次 Review Fix 作为独立 Git Commit 提交，Commit message 为：

```text
fix: preserve webview finding and evidence integrity
```

完成后等待独立 Review，不自行宣称 Phase 3A Final PASS。

# Phase 3A Review Fix — WebView Evidence & Finding Integrity

日期：2026-12-08
分支：`phase-3a-evidence-integrity`

本次仅修复三个 Phase 3A 证据完整性问题，不修改 Phase 2 Task/Script 生命周期、Task Type Registry、Session 状态机或 Hermes API 路由。

## 1. P2-1：JavaScript Bridge 实际调用追踪

### 根因

原实现只记录接口注册、接口类和反射元数据，没有 Hook 暴露方法的实际调用，无法为 `javascript_bridge_call` 提供真实运行时依据。另有 Origin 误将 URL 本身当成可信或不可信来源的风险。

### 修复

- 注册完成后，仅对带 `@JavascriptInterface` 注解且存在有效 overload 的方法安装调用 Hook。
- `javascript_bridge_call` 记录：
  - `webview_instance_id`
  - `interface_name` / `interface_class`
  - `method_name`
  - `invocation_time`
  - 当前页面 URL
  - 来源信息及 `origin_verified=false`
- Hook 继续执行原方法，不改变业务行为。
- 只有存在有效 overload 时才发出 `bridge_call_tracking_ready`。空方法清单记录 `NOT_APPLICABLE`，Hook 失败记录 `BLOCKED`，不伪造调用 Observation。
- Finding 分级改为：
  - `origin_verified=true && origin_trusted=false` 且存在实际危险调用：HIGH / CONFIRMED。
  - 可信 Origin：LOW / POTENTIAL，不视为确认漏洞。
  - Origin 未验证或 trust 未知：LOW / INCONCLUSIVE，不得升级为 CONFIRMED。
- URL 字符串只作为来源线索，不自动视为已验证安全或恶意 Origin。

### 新增测试覆盖

- 已注册但未调用，仅 POTENTIAL，不因 `getToken`/`readFile` 名称升级为 HIGH。
- 可信 Origin 的实际调用为 LOW / POTENTIAL。
- 明确不可信 Origin 的实际调用为 HIGH / CONFIRMED。
- Origin 未知为 LOW / INCONCLUSIVE。
- Script Contract 包含调用 Hook、instance ID、invocation_time 和 origin_verified 字段。

## 2. P2-2：File Access 跨实例错误关联

### 根因

原实现以设备/包/进程关联配置与 file:// 加载。同进程多个 WebView 实例会导致危险配置 A 被错误地与实例 B 的 file:// 加载组合，形成误确认。

### 修复

- Discovery 使用 `System.identityHashCode(view)` 作为运行时实例 ID，并统一写入 `webview_instance_id`。
- `loadUrl` 和 `loadDataWithBaseURL` Observation 同样携带实例 ID。
- 配置与加载只有在 ID 完全一致时才能进入 CONFIRMED；缺失或不同 ID 仅保留 POTENTIAL，并附带缺少实例关联证据的 limitations。
- 明确区分危险配置、URL 加载、实际本地数据访问和敏感数据泄露。即使同实例配置与 URL 加载得到确认，也不自动等价于敏感数据泄露。
- 未发现实际文件内容读取或敏感数据泄露时，始终保留该限制。

### 新增测试覆盖

- 单实例危险配置 + 同 ID file:// 加载可确认配置/加载事实。
- 危险配置 A + 不同 ID 的 B 加载，不能 CONFIRMED。
- 实例 ID 缺失，不能 CONFIRMED。
- 同实例配置和加载也明确不代表实际敏感数据泄露。

## 3. P2-3：Observation 截断破坏 Finding 引用

### 根因

Finding 先使用全部 Observation 分析，但报告随后直接 `observations[:128]`，导致 Finding 仍引用报告中不存在的 Observation，破坏 Finding → Observation → Evidence 链。

### 修复

- Finding 生成后收集全部 `observation_refs`，优先保留所有被引用的 Observation。
- inline 报告尽量保持 128 条总容量；若引用超过容量，优先保证引用完整，未引用部分才允许截断。
- 超过 128 时写入独立完整 Observation Artifact：`{test_run_id}.observations.json`，不丢失原始 Observation。
- 报告新增必填 `observations_total`、`observations_retained`、`observations_truncated`；存在 inline 截断时另有 `truncation_reason`、`integrity_warning` 和完整 `observation_artifact_ref`。
- 所有 Finding 引用的 Observation 优先保留，即使第 129 条及之后也完整保留；剩余 inline 容量仅用于未引用 Observation。独立 Artifact 保存完整原始集合，不表示 Evidence 被删除。
- 序列化前后校验每个 Finding 的 `observation_ref`，缺失时抛出 `WEBVIEW_EVIDENCE_INTEGRITY_ERROR`，不生成断链报告。
- `evidence_refs` 同时包含 Observation Artifact 引用。

### 新增测试覆盖

- 少于 128、恰好 128 均无截断。
- 第 129 条及之后的 Finding 引用仍完整保留。
- 多个 Finding 引用不同 Observation 时全部可解析。
- 超出容量时完整 Artifact 保留全部 Observation，Finding 引用始终可解析。
- 人工制造缺失引用时明确报错。

## 4. 修改文件

### Runtime

- `android_runtime/webview/script_generator.py`
- `android_runtime/webview/analysis.py`
- `android_runtime/webview/runner.py`
- `android_runtime/webview/models.py`

### 测试与文档

- `tests/unit/test_webview_analysis.py`
- `tests/unit/test_webview_contracts.py`
- `tests/unit/test_webview_evidence_integrity.py`（新增）
- `docs/phase3a_webview.md`
- `docs/testing.md`
- `docs/phase3a_review_fix.md`

## 5. 测试命令与实际结果

```bash
uv run python -m compileall -q android_runtime hermes scripts
uv run pytest tests/unit/test_webview_analysis.py tests/unit/test_webview_contracts.py tests/unit/test_webview_evidence_integrity.py -q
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
| 三个 P2 专项测试 | 34 | 34 | 0 | 0 |
| Unit Tests | 220 | 220 | 0 | 0 |
| Integration Tests | 20 | 20 | 0 | 0 |
| 默认完整 Pytest | 244 | 240 | 0 | 4 个 Live 未配置时跳过 |
| Hermes Plugin Doctor | 1 | 1 | 0 | 18 tools / 0 hooks / 2 Skills |
| 环境检查（9 项） | 9 | 7 | 2 | overall FAIL：无在线设备及 Frida Server |

WebView API 的 `additionalProperties` 校验通过，更新后的 Pydantic 与 JSON Schema 字段一致。`compileall`、`git diff --check` 均通过。唯一警告仍为 FastAPI TestClient 的第三方 httpx 弃用提示，不是测试失败。

## 6. Live Test 与未执行原因

本轮开始时 `adb devices -l` 显示 **无已连接 Android 设备**，因此没有执行真实 WebView Live Test，标记为 **NOT RUN**。未用 Mock/Fake Observation 替代真实设备结果，也未声称 Live PASS。

受影响的是本轮真实设备复核，不影响已通过确定性 Unit/Integration 验证的修复逻辑。此前已有的真实 WebView fixture 和 Hermes 证据仍保留在 Git 忽略的 artifacts 中，但不作为本轮新增 Live 证据。

## 7. 剩余限制

- 真实 annotated Bridge 调用追踪依赖 Frida/Android 对方法 overload 和注解元数据的可用性；不可用时必须是 NOT_APPLICABLE、BLOCKED 或 INCONCLUSIVE，而非伪造 Observation。
- 内置 Hook 默认 `origin_verified=false`，无法仅凭 URL 自动建立页面信任。可信来源需要独立、可审计的评估依据。
- 实例 ID 代表对象身份，不代表页面来源可信，也不代表实际敏感数据访问。
- 独立 Observation Artifact 是完整原始记录，inline 报告只保留容量说明，不表示 Evidence 被删除；Artifact 未加密，发送给 Hermes 的内容仍需最小化。
- `TIMED_OUT`、`STOP_UNCONFIRMED`、Session 失效和缺失 Evidence 仍按现有状态语义处理，不能生成确定性漏洞结论。
- 本轮无真实设备，Bridge 实际调用和 File Access 的真实设备行为需要在后续有授权设备时补做，不能宣称已覆盖真实设备验证。

## 8. Git Commit

建议提交信息：`fix: preserve webview finding and evidence integrity`。

本提交只包含 Phase 3A 相关代码、测试和文档，等待独立 Review，不自行宣称 Phase 3A Final PASS。

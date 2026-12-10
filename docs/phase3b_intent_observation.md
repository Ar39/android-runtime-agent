# Phase 3B-2 — Runtime Intent Observation

日期：2026-12-09
分支：`phase-3b-2-intent-observation`
状态：**被动运行时 Intent Observation 已实现并完成本地/真机验证；主动 Intent Testing 未开始**

Review Fix 见 [`phase3b_intent_observation_review_fix.md`](phase3b_intent_observation_review_fix.md)：修正 Android incoming-category 方向和 Intent destination package 绑定。最新解锁设备 Live 通过正常触摸 Native Test 测试 App 捕获真实 `ACTIVITY_INTENT_SENT / SENT`，并保留隐式目标包未知时的 `INSUFFICIENT_EVIDENCE`；详细证据和限制以该报告为准。

## 1. 实现范围

本阶段只观察明确绑定 Android 进程中的实际 Intent 活动，不发送 Intent、不启动组件、不变异输入、不执行真实业务操作。

- 新增 `INTENT_RUNTIME_OBSERVATION` Task 类型，复用现有 Task Registry、Task Validator、TaskManager、Script Contract、Script Governance、ScriptExecutor/Monitor 和 Evidence Collector。
- 新增受治理的 `IntentScriptGenerator`，只生成观察 Hook 和当前状态读取，不生成 `am start`、`am broadcast`、Service dispatch、Deep Link fuzzing、Intent 注入或业务调用。
- 区分 `CREATED`、`SENT`、`RECEIVED`、`PROCESSING`、`ACCESSED`、`CURRENT_STATE`，分别记录创建、发送 API、组件回调、Intent 访问和现有 Activity 的 `mIntent` 快照。
- 记录 action、data URI、categories、MIME、flags、source/target component、caller 可用性、Hook 来源、时间戳、confidence、callback 结果、异常和 limitations。未知值保留 `null`，不把缺失值当成 false 或已验证事实。
- Extras 有数量、字符串长度和嵌套深度限制；支持 primitive/String/Bundle/array 的有界快照，未知对象不递归展开，并记录 `filtered`、`truncated` 和具体原因。默认不采集值，URI query/fragment/userinfo 和 extra value 按策略脱敏。
- 反射读取 `Activity.mIntent` 后显式 `Java.cast` 为 `android.content.Intent`，避免把 `Field.get()` 的通用 Object 当作 Intent 调用。
- 通过 `intent_monitor_ready` 报告 Hook 覆盖和不可用项；同一进程的 Observation Task 使用进程级锁，避免重复安装竞争 Hook，不同 PID 不共享该锁。
- `analyze_intent_observations()` 将 Observation 与真实 Task/Script Evidence 关联；Surface correlation 支持 `matched`、`partial_match`、`unmatched`、`insufficient_evidence`，多个候选不任意选择。
- 当前状态快照不会证明新 Intent 投递；`delivery_verified` 仅在匹配的接收/处理事件上成立，`business_outcome_verified` 始终为 `false`。Observation 不是漏洞或业务成功结论。

## 2. Hermes 和 Contract

- 复用现有 `android_submit_runtime_task` 和 Evidence 查询工具，没有新增第二套执行机制或 Hermes 工具数量。
- 更新 Hermes Task allowlist、Tool Schema、Plugin 描述及两份 `android-runtime-testing` Skill，加入 Discovery → terminal polling → Observations → Evidence 的被动工作流。
- 新增并导出：
  - `contracts/intent_observation.schema.json`
  - `contracts/intent_surface_correlation.schema.json`
- 更新 `contracts/runtime_task.schema.json` 的 TaskType 枚举。
- Hermes Doctor 保持 **18 tools、0 hooks**。

## 3. 修复和回归覆盖

实现过程中先用 Node VM 行为 harness 验证了原 overload 恰好调用一次、原参数/返回路径、重复 Hook 防护、BroadcastReceiver 的 `(Context, Intent)` 参数位置、Hook 失败和 extras 限制；生成代码同时保留原异常传播路径。

随后通过真实 FastAPI + TaskManager Integration 发现 Observation Contract 一直停在 `VALIDATING`。根因是共享 `ContractModel` 的 `str_strip_whitespace=True` 会移除生成脚本末尾换行，而 Contract 在校验前对未规范化源码计算了 hash；失败记录路径再次触发同一异常。现在对实际存储的规范化源码计算 SHA-256，Integration 不再卡死。

另外补充了以下保守行为测试：

- 反射 Object → Intent cast 和 Android `Set` categories 形状。
- Activity/Service/Broadcast scope 独立开关。
- Intent 创建事件的来源组件保持未知，不伪写为 `android.content.Intent`。
- 多个部分匹配 Route 不任意选取 Route ID。
- Component Filter 的 host、port、path、pathPrefix、pathPattern、MIME 和未知字段不会被忽略或当成匹配。

## 4. Changed files

### Runtime

- `android_runtime/intents/models.py`
- `android_runtime/intents/script_generator.py`
- `android_runtime/intents/analysis.py`
- `android_runtime/intents/correlation.py`
- `android_runtime/tasks/models.py`
- `android_runtime/tasks/registry.py`
- `android_runtime/tasks/validator.py`
- `android_runtime/tasks/manager.py`

### Contracts / Hermes

- `contracts/intent_observation.schema.json`
- `contracts/intent_surface_correlation.schema.json`
- `contracts/runtime_task.schema.json`
- `scripts/export_contracts.py`
- `hermes/plugin/android_runtime/tools.py`
- `hermes/plugin/android_runtime/schemas.py`
- `hermes/plugin/android_runtime/plugin.yaml`
- `hermes/plugin/android_runtime/skills/android-runtime-testing/SKILL.md`
- `hermes/skills/android-runtime-testing/SKILL.md`

### Tests / 文档

- `tests/unit/intent_observation_harness.cjs`
- `tests/unit/test_intent_observation_hooks.py`
- `tests/unit/test_intent_observation_models.py`
- `tests/integration/test_runtime_api.py`
- `tests/live/test_intent_observation.py`
- `docs/phase3b_intent_observation.md`（本报告）
- `docs/testing.md`

未修改 Phase 1/2 的 Session 状态机、ADB 安全边界、Frida 17 Bridge 组合机制或既有 ScriptExecutor 执行协议。

## 5. 实际验证结果

### Integration

```bash
uv run pytest tests/integration/test_runtime_api.py -q
```

结果：**25 passed**。覆盖 Observation 生命周期、Surface correlation、未 Attach 拒绝、未知 Surface 拒绝、timeout 和 Script unload。

### Observation Unit

```bash
uv run pytest tests/unit/test_intent_observation_hooks.py \
  tests/unit/test_intent_observation_models.py -q
```

结果：**18 passed**。

### Full pytest

```bash
uv run pytest -q
```

结果：**351 passed，6 skipped，1 warning**。跳过项均为未配置显式 Live 环境的测试，包括未设置环境变量时的 Observation Live；没有使用 Mock 结果冒充 Live PASS。

### 静态和插件检查

```bash
uv run python scripts/export_contracts.py
uv run python -m compileall -q android_runtime hermes scripts tests
node --check tests/unit/intent_observation_harness.cjs
git diff --check
hermes plugins doctor hermes/plugin/android_runtime --ci
```

以上检查通过。Doctor 输出 `OK: runtime discovery, manifest parsing, import, and registration passed`，注册数为 18 tools、0 hooks；Hermes 同时打印了 source update 提示，但未导致 Doctor 失败。

### 真实 Android Live

最终执行：

```bash
ANDROID_RUNTIME_LIVE_SERIAL=<authorized-serial> \
ANDROID_RUNTIME_LIVE_PACKAGE=com.google.android.apps.nexuslauncher \
uv run pytest tests/live/test_intent_observation.py \
  tests/live/test_intent_surface_discovery.py -q -s
```

结果：**2 passed**。设备为明确授权的 Pixel 4 XL / Android 13，目标为运行中的 Nexus Launcher；本次进程 PID 为 1349。

Live Observation 证据：

- 真实 Frida Script 编译、加载、Hook、监控和卸载完成，Task 为 `SUCCEEDED`，Script 为 `SCRIPT_COMPLETED`。
- `intent_monitor_ready.ready=true`，Hook 安装错误为空。
- 记录到 1 条 `ACTIVITY_CURRENT_INTENT` / `CURRENT_STATE`，来源为 `activity_mIntent_field`，目标为 `NexusLauncherActivity`，action 为 `android.intent.action.MAIN`，category 包含 `android.intent.category.HOME`。
- 默认脱敏 extras 保留了类型、过滤状态和原因；未读取或导出真实敏感文件。
- 该快照与 Surface 的关联结果保持未验证/不匹配的保守语义，`delivery_verified=false`、`business_outcome_verified=false`，没有生成漏洞结论。
- Session 和 Frida attachment 均为 `CLOSED`，Evidence 中的 Task、Session、PID、process identity 和 message refs 可解析。
- 未调用任何主动 Intent dispatch；Live 没有证明新的 Intent 投递、外部 caller、业务成功或漏洞。

证据保存在 Git 忽略的：

```text
artifacts/phase3b_intent_observation_live.json
artifacts/phase3b_intent_discovery_live.json
```

## 6. 剩余限制和后续边界

- 当前 Live 主要证明现有 Activity Intent 的被动快照及完整清理，不证明主动发送、接收、业务处理或外部无权限 caller。
- Frida/Java Bridge、ART overload、隐藏字段、OEM/Android 版本和 Bundle 内容可能导致部分 Hook 或字段不可用；此时保留 limitation，并标记 `SKIPPED`/`UNSUPPORTED`，不猜测结果。
- Surface correlation 不是 Android resolver、PatternMatcher 或业务授权的完整模拟；证据不足时保持 `partial_match` 或 `insufficient_evidence`。
- 本阶段没有实现主动 Intent Testing、参数变形、Deep Link fuzzing、Service dispatch、权限绕过、Intent Redirection、支付/删除/发布/转账等真实业务验证。
- 不自动 Root、不自动安装/升级 Frida Server、不开放通用 Shell 或任意 Frida Script endpoint；后续阶段仍需复用同一 Session/Task/Script/Evidence 路径。

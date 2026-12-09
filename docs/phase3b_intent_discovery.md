# Phase 3B Stage 1 — Intent Surface Discovery

日期：2026-12-09
分支：`phase-3b-intent-deeplink`
状态：**只读 Discovery 已实现；主动 Intent 测试尚未开始**

Review Fix 1 见 [`phase3b_review_fix_1.md`](phase3b_review_fix_1.md)：补齐 Hermes Task 暴露、Discovery 工作流和 Package Dump 完整性校验；最新全量结果为 303 passed、5 skipped，真实只读 Live 为 1 passed。

## 实现范围

本阶段只实现 Intent/Deep Link 的只读发现和契约，不实现 `am start`、广播、Service 调用、Frida Intent Hook 或主动参数变形。

- 新增 `android_runtime/intents/models.py`：严格的 `IntentComponent`、`IntentFilter`、`DeepLinkRoute`、Discovery 参数和结果模型。
- 新增 `android_runtime/intents/discovery.py`：解析所选包的 `dumpsys package --all-components -f <package>`，去重 resolver/filter，提取 action/category/MIME/scheme/host/port/path/pathPrefix/pathPattern/autoVerify。
- 新增 `android_runtime/intents/uri.py`：有界 URI 规范化、单次解码、重复 Query 参数和原始顺序保留、非法编码和控制字符检查。
- `ADBAdapter.dump_package()` 与 `DeviceManager.dump_package()`：显式 serial/package、只读参数数组、超时、缺失包和 4 MiB 输出上限。
- 新增普通 `INTENT_SURFACE_DISCOVERY` Task 类型，复用现有 Registry、Validator、Handler、TaskManager 和 `task://` Evidence，不增加第二套执行器。
- 新增 `intent_component.schema.json`、`deep_link_route.schema.json`、`intent_discovery.schema.json`；`runtime_task.schema.json` 做增量 TaskType 扩展。

## 证据和兼容语义

- `ComponentName` 的 owner package 用于目标隔离；Java 类名可以是 `androidx.*` 或其他包名，不能误拒绝合法组件，也不能接受其他 owner package。
- `component_id`/`route_id` 由目标与声明内容确定性生成。Route ID 包含 action、categories、scheme、host、port、path 变体、MIME 和 autoVerify。
- 同一 filter 在多个 resolver 分类出现时合并，Provider 和 Preferred Activities 不混入 receiver。
- `exported`、运行时可达性和 caller 身份不能从组件名或 resolver 行推断，当前保持 `null`。
- `required_permission` 和 protection level 只使用实际可用元数据；缺失值保持 `null`，不表示无权限保护。多个 filter 权限冲突时保留 filter 级证据，组件级字段为 `null`。
- Package Manager 结果只是声明证据，Route 默认 `runtime_unverified`，不会因为 scheme/host 匹配就称为已验证或漏洞。
- Query 参数只解码一次，保留重复项、空值、顺序和双重编码标记；不会把 URI 规范化结果当成 Android `Uri`/`PatternMatcher` 全部语义证明。

## 实际测试结果

### 新增和 Task 专项 Unit

```bash
uv run pytest tests/unit/test_intent_models.py \
  tests/unit/test_intent_uri.py \
  tests/unit/test_intent_discovery.py \
  tests/unit/test_intent_task_handler.py \
  tests/unit/test_adb_adapter.py \
  tests/unit/test_phase2_contracts.py -q
```

结果：**66 passed**。

### Integration

```bash
uv run pytest tests/integration/test_runtime_api.py -q
```

结果：**21 passed**，包含真实 FastAPI + TaskManager 的 Discovery Task 生命周期、结果、Observation 和 Evidence 引用。

### 默认完整 Pytest

```bash
uv run pytest -q
```

结果：**285 passed，5 skipped**。

默认跳过包括未设置 Live 环境变量的测试；其中 Intent Live Discovery 是独立环境门控，不用 Mock 代替 Live。

### 真实只读 Live Discovery

执行：

```bash
ANDROID_RUNTIME_LIVE_SERIAL=<authorized-serial> \
ANDROID_RUNTIME_LIVE_PACKAGE=com.google.android.apps.nexuslauncher \
uv run pytest tests/live/test_intent_surface_discovery.py -q -s
```

结果：**1 passed**。

真实设备为 Pixel 4 XL / Android 13，使用真实 `dumpsys package` 和现有 TaskManager：

- 19 个组件；
- 1 条 `content` Deep Link Route；
- 1 条带真实 `task_id` 和 `task://.../result` 的 Observation；
- 未启动任何 Activity、Service 或 BroadcastReceiver；
- 没有 Frida Script 或主动 Intent 执行；
- 证据保存在 Git 忽略的 `artifacts/phase3b_intent_discovery_live.json`。

此 Live 结果只证明只读发现和证据链，不证明组件运行时可达、漏洞存在或 Deep Link 已验证。

## 静态检查

已执行并通过：

```bash
uv run python -m compileall -q android_runtime scripts tests
uv run python scripts/export_contracts.py
git diff --check
```

## 尚未实现及后续阶段

- Frida Intent/Extra/嵌套 Intent Hook 和 `intent_monitor_ready`。
- 运行时组件/Route 验证、主动 dispatch 和参数变形。
- 正常基线与变形 Case 关联、权限绕过和 Intent Redirection Finding。
- 异步 RunHandle、超时/取消和 Artifact 查询。
- Intent 专用 Hermes Tools、Skill、target/caller fixture 和完整 Live 测试。

下一阶段仍需遵守：不新增 Executor、不绕过 Script Governance、不将声明直接等同于漏洞、不将 Shell 可达性等同于无权限调用。

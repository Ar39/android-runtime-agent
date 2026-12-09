# Phase 3B-1 Review Fix — Hermes Exposure & Package Dump Integrity

日期：2026-12-09
基线：`fc48b808ea021ed196c2e79e52ec1b19c58e5120`
分支：`phase-3b-1-review-fix`

本次只修复独立 Review 的两个 P2，不实现 Phase 3B-2、Frida Intent Hook、`am start`、广播、Service dispatch 或主动参数变形。

## 1. P2-1：Hermes 暴露 INTENT_SURFACE_DISCOVERY

### 修改

- `hermes/plugin/android_runtime/tools.py`：将 `INTENT_SURFACE_DISCOVERY` 加入现有 `android_submit_runtime_task` allowlist。
- `hermes/plugin/android_runtime/schemas.py`：同步 TaskType JSON Schema enum，避免 Python handler 与 Tool Schema 不一致。
- 两份 Android Runtime Skill 同步加入只读 Discovery 工作流：
  1. 使用明确选择的 Session target；
  2. 提交 `INTENT_SURFACE_DISCOVERY`；
  3. 轮询 Task 到 `SUCCEEDED`、`FAILED`、`TIMED_OUT`、`CANCELLED` 或 `STOP_UNCONFIRMED`；
  4. 调用 `android_get_task_observations`；
  5. 保留 Observation/Evidence 引用。
- 明确该 Task 不需要 Frida Attach，Package Manager 声明证据不等于运行时可达性，`runtime_unverified`、未知 exported/权限/caller/敏感影响不得猜测。
- 没有新增 Task 执行机制、通用 Shell、ADB command 工具或绕过 Runtime API 的路径。

### 回归

- 证明 Hermes 能提交 Discovery Task 和参数，同时未知 TaskType 仍在发请求前拒绝。
- 校验 Tool Schema enum 和两份 Skill 的 Discovery/Evidence 文本一致性。

## 2. P2-2：Package Dump 完整性校验

### 修改

`android_runtime/intents/discovery.py` 新增 `validate_package_dump()`，并在 `parse_package_dump()` 入口执行；`ADBAdapter.dump_package()` 在返回文本前执行同一校验。

完整性判断采用 fail-closed：

- 空输出：`INTENT_PACKAGE_DUMP_EMPTY`。
- 已知 dump timeout：`INTENT_PACKAGE_DUMP_TIMEOUT`。
- 不支持参数/选项：`INTENT_PACKAGE_DUMP_UNSUPPORTED`。
- 权限拒绝：`INTENT_PACKAGE_DUMP_PERMISSION_DENIED`。
- 已知截断/失败/服务不可用：`INTENT_PACKAGE_DUMP_INCOMPLETE`。
- 缺少 Android 13 结构锚点、目标 Package header 或完整 compiler-stats 终止记录：`INTENT_PACKAGE_DUMP_COMPLETENESS_UNKNOWN`。
- 正常 `Unable to find package` 继续使用独立的 `INTENT_PACKAGE_NOT_FOUND`，不与空输出混淆。

Android 13 的完整结构检查包括三个 resolver table、目标 `Package [<package>]` 和 package-specific compiler-stats 记录。无法可靠判断格式的版本明确返回 completeness limitation，不猜测为完整结果。

校验不会把组件名中的普通 `error`/`failed` 文本误判为 dump 错误；错误识别使用 `dumpsys:` 前缀或明确独立错误前缀。已有 4 MiB 限制、显式 device/package 绑定、缺失包错误和有效 Android 13 输出行为保留。没有修改现有 JSON Contract。

## 3. 修改文件

- `android_runtime/adapters/adb_adapter.py`
- `android_runtime/intents/discovery.py`
- `hermes/plugin/android_runtime/tools.py`
- `hermes/plugin/android_runtime/schemas.py`
- `hermes/plugin/android_runtime/skills/android-runtime-testing/SKILL.md`
- `hermes/skills/android-runtime-testing/SKILL.md`
- `tests/unit/test_adb_adapter.py`
- `tests/unit/test_intent_discovery.py`
- `tests/unit/test_intent_dump_integrity.py`（新增）
- `tests/unit/test_hermes_plugin.py`
- `tests/integration/test_runtime_api.py`
- `docs/testing.md`
- `docs/phase3b_intent_discovery.md`
- `docs/phase3b_review_fix_1.md`（本报告）

## 4. 实际测试结果

### 专项 Unit 与 Hermes

```bash
uv run pytest tests/unit/test_intent_dump_integrity.py \
  tests/unit/test_intent_models.py \
  tests/unit/test_intent_uri.py \
  tests/unit/test_intent_discovery.py \
  tests/unit/test_intent_task_handler.py \
  tests/unit/test_adb_adapter.py \
  tests/unit/test_phase2_contracts.py \
  tests/unit/test_hermes_plugin.py -q
```

结果：**122 passed**。

覆盖完整、空、超时、截断、`--all-components` 不支持、权限拒绝、服务不可用、正常缺包、未知格式、有效 Android 13，以及 Hermes 提交/未知 TaskType 拒绝。

### Integration

```bash
uv run pytest tests/integration/test_runtime_api.py -q
```

结果：**21 passed**。

### 默认完整 Pytest

```bash
uv run pytest -q
```

结果：**303 passed，5 skipped**。默认 Live 跳过均为未设置环境变量的测试，不视为 Live PASS。

### 真实只读 Live

```bash
ANDROID_RUNTIME_LIVE_SERIAL=<authorized-serial> \
ANDROID_RUNTIME_LIVE_PACKAGE=com.google.android.apps.nexuslauncher \
uv run pytest tests/live/test_intent_surface_discovery.py -q -s
```

结果：**1 passed**。

在 Pixel 4 XL / Android 13 上使用真实 ADB 和 TaskManager 完成只读 Discovery，没有启动任何组件或执行主动 Intent。真实有效输出仍得到 19 个组件和 1 条 content Route，证明校验未破坏当前 Android 13 输出。证据位于 Git 忽略的 `artifacts/phase3b_intent_discovery_live.json`。

### 其他检查

```bash
uv run python -m compileall -q android_runtime hermes scripts tests
uv run python scripts/export_contracts.py
hermes plugins doctor hermes/plugin/android_runtime --ci
git diff --check
```

全部通过。Doctor 继续注册 18 tools、0 hooks；没有新增 Hermes 工具数量。

## 5. 剩余限制

- 完整性校验是基于已知错误标记和 Android 13 终止结构的保守检查，不是所有 Android 版本的完整性证明。无法建立结构完整性的版本会显式失败，而不会返回“完整 Discovery”。
- 本阶段仍未验证 exported 的真实运行时状态、组件可达性、外部 caller、权限绕过或敏感业务影响。
- Live 结果仅是只读 Package Manager 发现和 Task/Evidence 链验证，不是 Deep Link 运行时验证，也不是漏洞结论。
- 不包含 Phase 3B-2 的 Frida Hook、主动 Intent、参数变形、重定向验证或 caller fixture。

## 6. Commit

提交信息：

```text
fix: expose intent discovery and validate package dumps
```

提交后停止，等待后续独立 Review，不自动进入 Phase 3B-2。

后续 stderr 完整性修复见 [`phase3b_review_fix_2.md`](phase3b_review_fix_2.md)：复用同一诊断分类检查 stderr，保留 benign warning，并验证完整 stdout 不会被错误诊断冒充完整 Discovery。

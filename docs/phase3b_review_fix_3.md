# Phase 3B-1 Review Fix 3 — stderr Diagnostic Classification

日期：2026-12-09
基线：`644bc4299a856b4dc1dc64965721db648a8c5149` / `4c5791493c9d69f4bac6e23cfef0ba964af578eb`
分支：`phase-3b-1-stderr-classification`

本次只完善 `_classify_dump_line()` 及其对应测试，不实现 Phase 3B-2，不改变 Intent Discovery 解析语义、TaskManager、Hermes Tool/Skill 或 API Contract。

## 1. 修复内容

- `dumpsys:` 前缀改为可选，stdout 和 stderr 使用完全一致的分类规则。
- 对 `error:`、`failed:`、`fatal:` 等 severity 前缀先检查更具体的错误类别，无法细分时才回退到 generic incomplete。
- 支持无前缀诊断：
  - `unknown option --all-components`
  - `Error: unknown option --all-components`
  - `output truncated`
  - `operation timed out`
  - `Permission Denial: ...`
  - `service package unavailable`
- 使用逐行、行首/边界匹配和明确的 service-unavailable 格式，不把所有 marker 改成任意位置的全局子串匹配。
- 保留针对明确权限短语的边界匹配，避免普通组件名、组件描述或日志中的 `error`、`failed`、`timeout` 被误判。
- 空 stderr、`warning: verbose logging enabled` 和普通非错误日志继续接受完整 stdout。
- 错误码和 HTTP 状态保持不变：
  - timeout：502
  - permission denied：403
  - unsupported：422
  - incomplete：502

`validate_package_dump_diagnostics()` 继续同时服务 stdout 和 stderr；Android 13 结构完整性检查没有放宽。

## 2. 新增测试场景

均通过真实 `ADBAdapter.dump_package()` 路径、完整 stdout 加不同 stderr：

- `unknown option --all-components` → UNSUPPORTED / 422。
- `Error: unknown option --all-components` → UNSUPPORTED / 422。
- `output truncated` → INCOMPLETE / 502。
- `operation timed out` → TIMEOUT / 502。
- `Permission Denial: package dump requires permission` → PERMISSION_DENIED / 403。
- `service package unavailable` → INCOMPLETE / 502。
- 空 stderr、`warning: verbose logging enabled`、普通非错误日志 → 接受。
- 组件名含 `error`、`failed`、`timeout`，以及普通组件 timeout 描述 → 不误报。
- 既有 stdout 诊断和 Android 13 有效输出测试继续通过。

## 3. Changed files

- `android_runtime/intents/discovery.py`
- `tests/unit/test_intent_dump_integrity.py`
- `docs/testing.md`
- `docs/phase3b_review_fix_2.md`（增加后续报告链接）
- `docs/phase3b_review_fix_3.md`（本报告）

`android_runtime/adapters/adb_adapter.py` 无需修改；stderr 已在上一修复中接入共享分类函数。

## 4. Exact test results

### Required unit suites

```bash
uv run pytest tests/unit/test_intent_dump_integrity.py \
  tests/unit/test_adb_adapter.py \
  tests/unit/test_intent_discovery.py \
  tests/unit/test_hermes_plugin.py -q
```

结果：**92 passed**。

### Integration

```bash
uv run pytest tests/integration/test_runtime_api.py -q
```

结果：**21 passed**。

### Full pytest

```bash
uv run pytest -q
```

结果：**315 passed，5 skipped**。默认跳过均为未配置 Live 环境变量的测试，不描述为 Live PASS。

### Live Intent Discovery

```bash
ANDROID_RUNTIME_LIVE_SERIAL=<authorized-serial> \
ANDROID_RUNTIME_LIVE_PACKAGE=com.google.android.apps.nexuslauncher \
uv run pytest tests/live/test_intent_surface_discovery.py -q -s
```

结果：**1 passed**，真实执行于 Pixel 4 XL / Android 13。该测试只读，不启动组件、不执行主动 Intent；证据保存在 Git 忽略的 `artifacts/phase3b_intent_discovery_live.json`。

### Static checks

```bash
uv run python -m compileall -q android_runtime hermes scripts tests
uv run python scripts/export_contracts.py
hermes plugins doctor hermes/plugin/android_runtime --ci
git diff --check
```

全部通过。Doctor 继续注册 18 tools、0 hooks。

## 5. Remaining limitations

- 分类覆盖已知诊断格式，不是所有 Android/OEM 错误文本的完整语义解析；未知格式仍由结构完整性检查 fail closed。
- 本修复只改善错误识别，不证明运行时组件可达性、外部 caller、权限绕过或漏洞影响。
- Live 结果仅是只读 Discovery 和 Task/Evidence 链验证，不是主动 Intent 测试或漏洞结论。
- 未开始 Phase 3B-2 的 Frida Hook、主动 dispatch、参数变形或 caller fixture。

## 6. Commit

提交信息：

```text
fix: classify prefixless package dump diagnostics
```

完成后停止，等待独立 Review，不自动开始 Phase 3B-2。

后续标点边界修复见 [`phase3b_review_fix_4.md`](phase3b_review_fix_4.md)：支持句号、逗号、分号、右括号和右方括号，同时保留行首匹配与误报控制。

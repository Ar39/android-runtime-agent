# Phase 3B-1 Review Fix 2 — Package Dump stderr Integrity

日期：2026-12-09
基线：`1441689006b9a16241ba81ac585a3d6ae3990ad5` / `8754e468a7f1d49c5fb38a7c21272af943117598`
分支：`phase-3b-1-stderr-integrity`

本次只修复 `ADBAdapter.dump_package()` 忽略 subprocess stderr 的问题，不实现 Phase 3B-2，不改变 Intent Discovery 解析语义、Hermes Task 架构或现有 Contract。

## 1. Minimal fix

`android_runtime/intents/discovery.py` 将既有逐行诊断分类提取为 `validate_package_dump_diagnostics()`：

- `validate_package_dump()` 继续调用同一函数检查 stdout；
- `ADBAdapter.dump_package()` 在 stdout 结构校验前，额外调用同一函数检查 `result.stderr`；
- 没有复制第二套错误分类实现，也没有把所有非空 stderr 当作失败。

stderr 中出现已识别的 timeout、permission denial、unsupported argument、truncated/failed/service-unavailable 诊断时，即使 stdout 看起来完整，也按原错误码拒绝：

- `INTENT_PACKAGE_DUMP_TIMEOUT`（HTTP 502）
- `INTENT_PACKAGE_DUMP_PERMISSION_DENIED`（HTTP 403）
- `INTENT_PACKAGE_DUMP_UNSUPPORTED`（HTTP 422）
- `INTENT_PACKAGE_DUMP_INCOMPLETE`（HTTP 502）

空 stderr 和 benign warning（例如 verbose logging）不影响有效 stdout。正常 package-not-found、4 MiB 限制、Android 13 结构完整性检查和 stdout 诊断测试保持不变。

## 2. Regression tests

`tests/unit/test_intent_dump_integrity.py` 新增：

- 完整 stdout + stderr timeout：拒绝并验证错误码/HTTP 状态。
- 完整 stdout + stderr permission denial：拒绝并验证错误码/HTTP 状态。
- 完整 stdout + stderr unsupported argument：拒绝并验证错误码/HTTP 状态。
- 完整 stdout + stderr incomplete/truncated：拒绝并验证错误码/HTTP 状态。
- 完整 stdout + 空 stderr：接受。
- 完整 stdout + benign warning：接受。
- 既有 stdout 诊断、结构完整性和组件名误报测试继续执行。

## 3. Changed files

- `android_runtime/adapters/adb_adapter.py`
- `android_runtime/intents/discovery.py`
- `tests/unit/test_intent_dump_integrity.py`
- `docs/testing.md`
- `docs/phase3b_review_fix_1.md`（增加后续报告链接）
- `docs/phase3b_review_fix_2.md`（本报告）

`tests/unit/test_adb_adapter.py` 经检查无需额外重复实现 stderr 测试；新增测试直接通过真实 `ADBAdapter` 覆盖其 stderr 路径。

## 4. Exact test results

### Required unit suites

```bash
uv run pytest tests/unit/test_adb_adapter.py \
  tests/unit/test_intent_dump_integrity.py \
  tests/unit/test_intent_discovery.py \
  tests/unit/test_hermes_plugin.py -q
```

结果：**85 passed**。

### Integration

```bash
uv run pytest tests/integration/test_runtime_api.py -q
```

结果：**21 passed**。

### Full pytest

```bash
uv run pytest -q
```

结果：**308 passed，5 skipped**。默认跳过均为未设置 Live 环境变量的测试，不视为 Live PASS。

### Live Intent Discovery

```bash
ANDROID_RUNTIME_LIVE_SERIAL=<authorized-serial> \
ANDROID_RUNTIME_LIVE_PACKAGE=com.google.android.apps.nexuslauncher \
uv run pytest tests/live/test_intent_surface_discovery.py -q -s
```

结果：**1 passed**。Pixel 4 XL / Android 13 上使用真实 ADB/TaskManager 完成只读 Discovery，未启动组件或执行主动 Intent。证据继续保存在 Git 忽略的 `artifacts/phase3b_intent_discovery_live.json`。

### Static checks

```bash
uv run python -m compileall -q android_runtime hermes scripts tests
uv run python scripts/export_contracts.py
hermes plugins doctor hermes/plugin/android_runtime --ci
git diff --check
```

全部通过。Doctor 继续注册 18 tools、0 hooks。

## 5. Remaining limitations

- 完整性检查仍是已知诊断和 Android 13 结构的保守校验，不是所有 Android 版本的完整性证明；无法确认结构时继续 fail closed。
- stderr 中未覆盖的未知诊断格式仍需通过结构完整性检查兜底，不能把本修复解释为所有错误文本的通用识别器。
- Live 结果仅证明只读发现和 Task/Evidence 链，不证明运行时组件可达性、外部 caller 或漏洞影响。
- 未开始 Phase 3B-2 的 Frida Hook、主动 dispatch、参数变形或 caller fixture。

## 6. Commit

提交信息：

```text
fix: validate package dump stderr diagnostics
```

完成后停止，不进入 Phase 3B-2。

后续无前缀诊断分类修复见 [`phase3b_review_fix_3.md`](phase3b_review_fix_3.md)：统一可选 `dumpsys:`/severity 前缀处理，覆盖无前缀错误并控制组件名和普通日志误报。

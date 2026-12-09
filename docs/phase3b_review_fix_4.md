# Phase 3B-1 Review Fix 4 — Diagnostic Punctuation Boundary

日期：2026-12-09
分支：`phase-3b-1-diagnostic-boundary`

本次只扩展 `_matches_diagnostic_prefix()` 的诊断结束边界，不实现 Phase 3B-2，不改变 ADB 命令流程、stdout/stderr 检查顺序、Package Dump 结构完整性规则、错误码/HTTP 状态或 API Contract。

## 1. 修复内容

诊断 marker 仍必须从行首匹配，但现在支持以下结束边界：

- 空格、Tab、冒号；
- 句号、逗号、分号；
- 右括号 `)`、右方括号 `]`。

匹配仍然是大小写不敏感的逐行判断，不退化为任意位置的 `marker in text`。普通组件名、类名、普通日志描述和包含相似词语的句子不会仅因包含 marker 而被拒绝。

错误分类优先级、错误码和 HTTP 状态完全保持不变：

- `INTENT_PACKAGE_DUMP_TIMEOUT`：502
- `INTENT_PACKAGE_DUMP_PERMISSION_DENIED`：403
- `INTENT_PACKAGE_DUMP_UNSUPPORTED`：422
- `INTENT_PACKAGE_DUMP_INCOMPLETE`：502

## 2. 新增测试场景

全部通过真实 `ADBAdapter.dump_package()` 路径，以完整 stdout 加对应 stderr：

| stderr | 预期 |
|---|---|
| `output truncated.` | INCOMPLETE / 502 |
| `output truncated, partial result` | INCOMPLETE / 502 |
| `output truncated)` | INCOMPLETE / 502 |
| `output truncated]` | INCOMPLETE / 502 |
| `operation timed out.` | TIMEOUT / 502 |
| `timed out; retry unavailable` | TIMEOUT / 502 |
| `unknown option.` | UNSUPPORTED / 422 |
| `unknown option, --all-components` | UNSUPPORTED / 422 |

负向场景均接受完整 stdout：

- `com.example.TimeoutActivity`
- `com.example.ErrorActivity`
- `Note: timeout metadata is available`
- `The component name contains the word error.`

Fix 3 的全部正向、负向测试保留，没有删除或降低断言。

## 3. Changed files

- `android_runtime/intents/discovery.py`
- `tests/unit/test_intent_dump_integrity.py`
- `docs/testing.md`
- `docs/phase3b_review_fix_3.md`（增加后续报告链接）
- `docs/phase3b_review_fix_4.md`（本报告）

`android_runtime/adapters/adb_adapter.py` 无需修改，stderr 继续通过既有共享分类函数检查。

## 4. Exact test results

### Required unit suites

```bash
uv run pytest tests/unit/test_intent_dump_integrity.py \
  tests/unit/test_adb_adapter.py \
  tests/unit/test_intent_discovery.py \
  tests/unit/test_hermes_plugin.py -q
```

结果：**104 passed**。

### Integration

```bash
uv run pytest tests/integration/test_runtime_api.py -q
```

结果：**21 passed**。

### Full pytest

```bash
uv run pytest -q
```

结果：**327 passed，5 skipped**。默认跳过均为未配置 Live 环境变量的测试，不描述为 Live PASS。

### Live Intent Discovery

```bash
ANDROID_RUNTIME_LIVE_SERIAL=<authorized-serial> \
ANDROID_RUNTIME_LIVE_PACKAGE=com.google.android.apps.nexuslauncher \
uv run pytest tests/live/test_intent_surface_discovery.py -q -s
```

结果：**1 passed**，真实执行于 Pixel 4 XL / Android 13。仅执行只读 Discovery，没有启动组件或执行主动 Intent。证据保存在 Git 忽略的 `artifacts/phase3b_intent_discovery_live.json`。

### Static checks

```bash
uv run python -m compileall -q android_runtime hermes scripts tests
uv run python scripts/export_contracts.py
hermes plugins doctor hermes/plugin/android_runtime --ci
git diff --check
```

全部通过。Doctor 继续注册 18 tools、0 hooks。

## 5. Remaining limitations

- 标点边界只改善已知诊断的识别，不保证覆盖所有 Android/OEM 错误表达；无法确认结构时继续 fail closed。
- 本修复不证明运行时组件可达性、外部 caller、权限绕过或漏洞影响。
- Live 结果仅是只读 Discovery 和 Task/Evidence 链验证，不是主动 Intent 测试或漏洞结论。
- 未开始 Phase 3B-2 的 Frida Hook、主动 dispatch、参数变形或 caller fixture。

## 6. Commit

提交信息：

```text
fix: recognize punctuation after package dump diagnostics
```

完成后停止，等待独立 Review，不自动开始 Phase 3B-2。

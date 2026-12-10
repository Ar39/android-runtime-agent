# Phase 3B-2 Review Fix — Correlation and Live Delivery Validation

日期：2026-12-10
分支：`phase-3b-2-review-fix`
Review target：`ac585424f6c1fc2a4f6d1d103496a14ee2272800`

本次只修复 Category 匹配方向、Surface 包绑定和 Live delivery 验证，不重新设计 Runtime Intent Observation，也不进入 Phase 3B-3 主动测试。

## 1. Category matching correction

`android_runtime/intents/correlation.py` 的 `_route_match()` 和 `_filter_match()` 现在遵循 Android `IntentFilter.matchCategories` 的方向：

```text
incoming Intent categories ⊆ declared IntentFilter categories
```

因此：

- filter 为 `[DEFAULT, BROWSABLE]`、incoming 为 `[BROWSABLE]` 或两者完整集合时，可以 `MATCHED`。
- filter 为 `[DEFAULT]`、incoming 为 `[BROWSABLE]` 时，`UNMATCHED`。
- incoming 为 `null` 而 filter 有声明时，保留 `PARTIAL_MATCH`，不把未知当成空集合或匹配成功。
- 双方 categories 为空不会仅因空集合被拒绝；filter 为空而 incoming 非空会被拒绝。

DeepLinkRoute 和 Component IntentFilter 两条路径均使用相同规则，其它 action、URI、MIME 等维度未改。

## 2. Package binding correction

在组件和 Route 查找前先检查 `observation.intent_target_package`：

- 包名与 `surface.package_name` 一致时，保留原有 component/Route 关联和 candidate IDs。
- 包名明确不同，即使 `component_name` 完全相同，也返回 `UNMATCHED`，不产生内部组件或 Route ID。
- 目标包名为 `null` 时返回 `INSUFFICIENT_EVIDENCE`，不仅凭类名声称唯一包范围匹配。
- 已知的 unmatched component 仍为 `UNMATCHED`；上述无关联结果的 candidate IDs 为空，Evidence refs 原样保留。

这里检查的是 Intent destination package，不改变 Task 自身的 target package 绑定。

## 3. Live delivery validation

`tests/live/test_intent_observation.py` 新增独立 `test_live_intent_observation_captures_normal_ui_delivery`：

- 可显式设置 `ANDROID_RUNTIME_LIVE_UI_KEYEVENTS`（固定 allowlist）或单次 `ANDROID_RUNTIME_LIVE_UI_TAP=x,y`（有界整数坐标），二者不能同时设置。
- 先等待真实 `intent_monitor_ready`，再由测试进程通过 ADB 做正常 UI 操作；该操作在被动 Frida Script 外，不调用 `startActivity`、`startService`、`sendBroadcast` 或 `am`。
- 只有捕获到 `SENT`、`RECEIVED` 或 `PROCESSING` 事件，才会检查事件包名、组件、事件类型、Task/Session identity、Observation/Evidence linkage 并将 delivery 测试标为 PASS。
- `CURRENT_STATE` 继续由原有独立测试验证，不能替代 delivery 事件。没有合适 UI 环境或没有实际 delivery 时，测试明确 `SKIPPED`。

实际设备为授权 Pixel 4 XL / Android 13 / Nexus Launcher：

- 锁屏时的 keyevent 尝试均为 **SKIPPED**，没有输入或绕过认证。
- 解锁后，通过 Launcher 当前公开 UI 控件正常触摸现有 **Native Test** 测试 App（`icu.nullptr.nativetest`），没有使用 Intent dispatch API。
- 最终 delivery Live：**1 passed**，`active_dispatch=false`。实际命令为：

  ```bash
  ANDROID_RUNTIME_LIVE_SERIAL=<authorized-serial> \
  ANDROID_RUNTIME_LIVE_PACKAGE=com.google.android.apps.nexuslauncher \
  ANDROID_RUNTIME_LIVE_UI_TAP=888,2460 \
  uv run pytest tests/live/test_intent_observation.py::test_live_intent_observation_captures_normal_ui_delivery -q -s
  ```

  坐标是本次 Pixel 4 XL 当前 Launcher 控件的位置，其它设备应先选择自己的授权测试控件，不能盲目复用。

最终捕获的真实事件为：

| 字段 | 实际值 |
|---|---|
| delivery stage | **`SENT`** |
| event type | **`ACTIVITY_INTENT_SENT`** |
| Hook | `android.app.Activity.startActivityForResult`（另有一条 `startActivity` SENT） |
| source component | `com.google.android.apps.nexuslauncher.NexusLauncherActivity` |
| target component / destination package | `null` / `null`（隐式 Intent，未知不猜测） |
| runtime behavior | `INVOCATION_RETURNED`，原 callback 返回 |
| Evidence | `script://EXE_cc2eabf07e914172af1a7ae54fd9fd73/message/3` |

Task/Session identity、目标进程和 Evidence linkage 均通过断言。由于该发送事件的 destination package 不可用，Surface correlation 正确为 `INSUFFICIENT_EVIDENCE`，没有凭类名或绑定 Task 包名伪造内部组件匹配，也没有将 SENT 当成 RECEIVED、业务成功或漏洞。

证据为 `artifacts/phase3b_intent_delivery_live.json`；原有 CURRENT_STATE 证据仍为 `artifacts/phase3b_intent_observation_live.json`。两种事件分开记录，Session 和 Frida attachment 清理均为 `CLOSED`。

## 4. Exact regression results

### Required Observation tests

```bash
uv run pytest tests/unit/test_intent_observation_models.py \
  tests/unit/test_intent_observation_hooks.py -q
```

结果：**35 passed**。包含两条 correlation 路径的 12 个 Category 场景，以及包匹配、相同类名的外部包、缺失包、unmatched component 和 candidate/Evidence 一致性检查。

### Integration

```bash
uv run pytest tests/integration/test_runtime_api.py -q
```

结果：**25 passed**。

### Phase 3B-1 / WebView / Phase 2 定向回归

```bash
uv run pytest tests/unit/test_intent_models.py \
  tests/unit/test_intent_uri.py \
  tests/unit/test_intent_discovery.py \
  tests/unit/test_intent_task_handler.py \
  tests/unit/test_intent_dump_integrity.py \
  tests/unit/test_webview_contracts.py \
  tests/unit/test_webview_analysis.py \
  tests/unit/test_webview_runner.py \
  tests/unit/test_webview_evidence_integrity.py \
  tests/unit/test_phase2_contracts.py \
  tests/unit/test_phase2_validators.py \
  tests/unit/test_phase2_review_recovery_cancellation.py \
  tests/unit/test_phase2_timeout_cancellation_review.py -q
```

结果：**159 passed**。

### Full pytest

```bash
uv run pytest -q
```

结果：**368 passed，7 skipped，1 warning**。默认跳过包含未配置 Live 环境的测试；真实 delivery 通过上节的独立显式 UI Live 运行验证，没有混入默认全量通过数。

### Static / Hermes

```bash
uv run python scripts/export_contracts.py
uv run python -m compileall -q android_runtime hermes scripts tests
node --check tests/unit/intent_observation_harness.cjs
git diff --check
hermes plugins doctor hermes/plugin/android_runtime --ci
```

全部通过。Hermes Doctor 保持 **18 tools、0 hooks**；Hermes 的 source update 提示不影响 Doctor 通过结果。

## 5. Changed files

- `android_runtime/intents/correlation.py`
- `tests/unit/test_intent_observation_models.py`
- `tests/integration/test_runtime_api.py`（使 fixture categories 符合修正后的声明/观测关系）
- `tests/live/test_intent_observation.py`
- `docs/testing.md`
- `docs/phase3b_intent_observation.md`（增加最新 Review Fix/Live 状态链接）
- `docs/phase3b_intent_observation_review_fix.md`（本报告）

没有修改 `IntentScriptGenerator`、Task 生命周期、Script Governance、ADB Runtime API 或主动 Intent dispatch 实现。

## 6. Known limitations

- 本次真实 Live 证明的是 Launcher 的 `SENT` 发送事件，不是目标 App 的 `RECEIVED`/`PROCESSING`，也不是业务成功；隐式发送的 destination package 仍未知，Surface 不做唯一匹配。
- UI 坐标具有设备/页面状态依赖性，后续运行必须选择当前授权测试控件；没有合适 UI 或没有事件时仍应保持 SKIPPED。
- Category/Package 修复只改善关联证据，不证明组件 exported、外部 caller、业务成功或漏洞影响。
- 不实现主动 Intent 调用、参数变形、Deep Link fuzzing、权限绕过或真实业务操作。

初始 Review Fix 提交信息：

```text
fix: correct Intent correlation and Live delivery validation
```

解锁后正常触摸验证的后续提交信息：

```text
test: confirm Live Intent delivery through normal UI
```

# Phase 3A Technical Report — Android WebView Runtime Security Testing

日期：2026-12-07
分支：`phase-3a-webview-security`
状态：**IMPLEMENTED — awaiting independent review**

Review Fix 专项报告见 [`phase3a_review_fix.md`](phase3a_review_fix.md)，其中包含 Bridge 实际调用追踪、实例级 File Access 关联和 Observation 截断完整性三项修复及最终验证结果。

后续 Review Fix 2 见 [`phase3a_review_fix_2.md`](phase3a_review_fix_2.md)：已有 JavaScript Bridge 的调用 Hook、去重、多实例关联和真实设备限制。最新 Live 状态以该报告为准，本节保留历史 fixture 证据。

Review Fix 3 见 [`phase3a_review_fix_3.md`](phase3a_review_fix_3.md)：共享 Bridge 对象的 verified/ambiguous/unverified 归因语义、单次调用证据和 remove/destroy 生命周期。最新共享对象 Live 回归仍为 NOT RUN/SKIPPED，未宣称 Live PASS。

本阶段交付了一个真实可运行的 WebView Runtime Security Testing Skill，而不是只有 Skill 文本或 Frida 示例。它复用现有 Hermes + Python Runtime Engine + Android Runtime 架构，动态脚本继续通过 Phase 2 Script Governance 执行。

## 1. 交付能力

- WebView 实例、Java 类、Activity/context、进程身份、URL、加载进度和数量发现。
- JavaScript、file/content/file-URL/universal-file-URL、mixed content、Safe Browsing、debugging、third-party cookie 配置采集。
- JavaScript Interface 注册/移除、接口类、注解暴露方法元数据及证据分级。
- Navigation、`evaluateJavascript`、HTTP/可疑 scheme 观察。
- `onReceivedSslError`、`SslErrorHandler.proceed` 和 `cancel` 分离分析。
- `file://` 和 `content://` URL 观察，不读取真实敏感文件。
- 结构化 Finding、Observation/Evidence 引用、NOT_RUN/BLOCKED 和 limitations。
- 完整自定义 Frida JavaScript 通道，以及可组合的 WebView discovery Script Generator。
- FastAPI、Hermes 工具、独立 Skill、持久化报告和真实设备 fixture 验证。

未实现 Intent/DeepLink、Exported Component、Content Provider、APK 静态分析或全面敏感数据测试。

## 2. 新增和修改的文件

### 新增 Runtime 实现

```text
android_runtime/webview/
├── __init__.py
├── analysis.py
├── models.py
├── runner.py
└── script_generator.py
```

### 新增 Contract 与文档

- `contracts/webview_test_input.schema.json`
- `contracts/webview_finding.schema.json`
- `contracts/webview_test_report.schema.json`
- `docs/phase3a_webview.md`
- `docs/phase3a_report.md`

### 新增 Skill

- `hermes/skills/android-webview-security-testing/SKILL.md`
- `hermes/plugin/android_runtime/skills/android-webview-security-testing/SKILL.md`

### 新增测试

- `tests/unit/test_webview_contracts.py`
- `tests/unit/test_webview_analysis.py`
- `tests/unit/test_webview_runner.py`
- `tests/integration/test_runtime_api.py`（新增 WebView E2E 场景）
- `tests/live/test_webview_runtime.py`

### 修改的现有模块

- `android_runtime/api/app.py`：新增 WebView 测试与报告路由。
- `android_runtime/service.py`：组合 WebViewTestRunner。
- `android_runtime/validation.py`：新增 test_run_id 格式。
- `android_runtime/__init__.py`、`pyproject.toml`、`uv.lock`：版本升级为 0.3.0。
- `scripts/export_contracts.py`：导出 WebView 三份 Schema。
- Hermes Plugin 的 `__init__.py`、`plugin.yaml`、`schemas.py`、`tools.py`：18 个工具和第二个 Skill。
- `README.md`、`docs/api.md`、`docs/hermes_integration.md`、`docs/testing.md`。
- `tests/unit/test_hermes_plugin.py`：18 工具及 WebView 参数验证。

未重写 TaskManager、ScriptExecutor、ScriptValidator、Evidence Collector 或 Phase 1 Session 状态机。

## 3. 最终架构

```text
Hermes WebView Skill
  │  scope / constraints / optional complete custom JavaScript
  ▼
POST /api/v1/webview/tests
  │
  ├── WebView Test Runner
  │   ├── Session/start-time target validation
  │   ├── Scoped test plan
  │   └── Finding/report persistence
  │
  ├── Existing Task Manager
  │   └── FRIDA_SCRIPT_EXECUTE
  │       ├── Syntax/Policy/Target Validator
  │       ├── Frida 17 Bridge Manager
  │       ├── Script Executor / Monitor
  │       └── Evidence Collector
  │
  ├── Main-Thread WebView discovery/configuration/bridge/navigation/SSL/file URLs
  │
  └── Finding Validator
      ├── INFO runtime facts
      ├── POTENTIAL risky behavior
      ├── CONFIRMED observed behavior
      └── INCONCLUSIVE / NOT_RUN / BLOCKED / limitations
```

## 4. Input 示例

```json
{
  "device_serial": "emulator-5554",
  "session_id": "SES_11111111111111111111111111111111",
  "package_name": "com.example.app",
  "process_name": "com.example.app",
  "pid": 1234,
  "process_identity": "pi.v1.start_time_identity",
  "test_scope": ["DISCOVERY", "CONFIGURATION", "JAVASCRIPT_BRIDGE"],
  "test_constraints": {
    "observe_only": true,
    "allow_network": false,
    "allow_file_reads": false,
    "max_script_timeout": 30
  },
  "custom_scripts": [],
  "metadata": {}
}
```

## 5. Finding 示例

```json
{
  "finding_id": "FND_e7138a4e3cf9c5863cdfee61",
  "title": "JavaScript interface registered",
  "category": "JAVASCRIPT_BRIDGE",
  "severity": "INFO",
  "confidence": "MEDIUM",
  "affected_component": "android.webkit.WebView",
  "package_name": "com.google.android.apps.nexuslauncher",
  "process_name": "com.google.android.apps.nexuslauncher",
  "evidence_refs": ["script://EXE_cadf1c77a9184c64ad9742bf2cb96e47/message/3"],
  "observation_refs": ["OBS_02e6cabc38eb433582e9613f8e4dc0d2"],
  "root_cause": "Interface 'phase3aBridge' is registered with 0 annotated exposed methods",
  "impact": "Interface registration alone is not a vulnerability; page trust and invocation paths determine risk",
  "validation_status": "CONFIRMED",
  "remediation": "Minimize exposed methods and verify trusted page sources and argument validation",
  "limitations": []
}
```

这是实际接口注册事实，不是漏洞结论。危险 Bridge 方法只有在实际不可信页面调用证据存在时才可提升为 CONFIRMED 高风险。

## 6. Dynamic Script Integration

- 内置生成器按 scope 组合 Main-Thread discovery/configuration、Bridge、Navigation、SSL、File Access 观察段。
- 自定义完整源码通过 `custom_scripts` 提交，Runner 不改变源码，仍生成 `FRIDA_SCRIPT_EXECUTE` Task。
- 原始/执行源码、双 hash、Task、execution、target identity、validation、message、error 和 observation refs 由 Phase 2 机制保留。
- Main-Thread 修复满足 WebView Looper 限制；完成窗口等待 Main-Thread 行为完成，避免过早 unload。
- 无 `require()`、任意设备 Shell、真实文件访问或绕过 Validator 的入口。

## 7. Finding Validation 规则

| 场景 | 处理 |
|---|---|
| 无 WebView | 正常负结果和 NOT_RUN，不生成漏洞 |
| 配置 getter 失败 | limitations，不推断风险 |
| JavaScript 开启 | INFO 配置事实，不自动判漏洞 |
| Bridge 注册 | INFO；危险方法名通常仅为 POTENTIAL |
| 不可信页面实际调用危险 Native 方法 | 可生成 HIGH/CONFIRMED，必须有关联 Observation/Evidence |
| HTTP `loadUrl` | POTENTIAL；HTTP `onPageFinished` 才确认 cleartext 加载 |
| 仅存在 SSL error callback | INCONCLUSIVE，不等于忽略证书错误 |
| 实际无条件 SSL proceed | HIGH/CONFIRMED；条件不完整则降级 |
| file URL 配置危险但无加载 | POTENTIAL；有实际加载再增强验证状态 |
| 多 Activity/进程实例 | INFO inventory，不是漏洞 |
| 重复回调 | 按行为/组件去重，不重复生成 Finding |

## 8. Hermes 调用示例

```text
android_webview_security_test(
  device_serial=serial,
  session_id=session_id,
  package_name=package_name,
  process_name=process_name,
  pid=pid,
  process_identity=process_identity,
  test_scope=["DISCOVERY", "CONFIGURATION", "JAVASCRIPT_BRIDGE"],
  test_constraints={
    "observe_only": true,
    "allow_network": false,
    "allow_file_reads": false,
    "max_script_timeout": 30
  },
  custom_scripts=[]
)

android_get_webview_test_report(test_run_id)
android_get_script_evidence(execution_id)
```

真实 Hermes 测试返回：

- `test_run_id=WVR_800de14ac3db49978eca34eac3b478ab`
- `TASK_3ebf770aafb040499a709ace09b2a875` / `SCRIPT_SUCCEEDED`
- `EXE_cadf1c77a9184c64ad9742bf2cb96e47` / `SCRIPT_COMPLETED`
- 真实 `webview_instance`、JavaScriptEnabled=true、注册 `phase3aBridge`
- 3 条 INFO Finding：`WebView runtime instances discovered`、`JavaScript is enabled`、`JavaScript interface registered`
- 接口 `exposed_methods=[]`，没有被宣称为可调用 Bridge 方法或宿主漏洞
- 清理成功，Session `CLOSED`

证据：`artifacts/phase3a_hermes_webview_report.json`、`phase3a_hermes_output.txt`、`phase3a_hermes_runtime_api.log`。

## 9. 动态 Java Bridge Live 示例

真实 Live 受控 fixture：

```text
test_run_id: WVR_5154b1b447e145f781984650513d0940
task_id:      TASK_41a441bf0ff74db5b58f08c8179a0f3a
execution_id: EXE_953c7b9a48fd487a8ab280ff8994bdd6
pid:          21609
script:       SCRIPT_COMPLETED
```

实际 Observation 包括：

- `android.webkit.WebView` 实例和唯一 fixture instance ID。
- `current_url=data:text/html,<html><body>phase3a controlled fixture</body></html>`。
- `javascript_enabled=true`、`allow_file_access=false`、`allow_content_access=false`、`allow_universal_access_from_file_urls=false`。
- `safe_browsing=true`、`third_party_cookies=false`、`mixed_content_mode=1`。
- `javascript_interface_registered: phase3aBridge`，反射方法清单为空。
- `webview_debugging=UNAVAILABLE`，作为 limitation，而不是风险结论。

完整报告：`artifacts/phase3a_webview_report.json`。

## 10. Native Hook 测试情况

本阶段重点是 WebView，Native getpid 能力来自 Phase 2 回归。最终 Phase 2 Live 仍观察到真实 `native_hook` 消息并成功停止；没有把 Native Hook 的加载状态当成命中证据。Phase 3A 没有声称新增其他 Native Hook 类型或覆盖所有 Native exports。

## 11. 测试命令与实际结果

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
| Unit Tests | 207 | 207 | 0 | 0 |
| Integration Tests | 20 | 20 | 0 | 0 |
| 默认完整 Pytest | 231 | 227 | 0 | 4 个 Live 未配置时跳过 |
| Hermes Plugin Doctor | 1 | 1 | 0 | 18 tools / 0 hooks / 2 Skills |
| 环境检查（9 项） | 9 | 9 | 0 | overall PASS |

默认跳过项随后均使用显式授权设备执行，见下节。唯一持续警告是 FastAPI TestClient 的第三方 httpx 弃用提示，不是失败。

## 12. Live Device Results

设备：Pixel 4 XL / Android 13 / arm64-v8a，serial 脱敏为 `9B07…05TL`。Frida Client 为 17.31.0，Server 可通信但版本未暴露。

| Live 场景 | 结果 | 证据 |
|---|---|---|
| Phase 1 Session/Attach/Observation/Detach | 1/1 PASS | `artifacts/phase3a_phase1_live.json` |
| Phase 2 动态 Java Hook | 1/1 PASS | `artifacts/phase2_java_hook_evidence.json` |
| Phase 2 动态 Native Hook | 1/1 PASS | `artifacts/phase2_native_hook_evidence.json` |
| Phase 3A WebView 受控 fixture | 1/1 PASS | `artifacts/phase3a_webview_report.json` |
| 真实 Hermes WebView Task/Evidence/清理 | 1/1 PASS | `artifacts/phase3a_hermes_webview_report.json` |

所有 Live 都使用真实 Frida 和真实 Android WebView/进程，未用 Mock 代替。受控 fixture 只证明测试 harness，不是宿主自然 WebView 使用或宿主漏洞。

## 13. 未完成的功能

- 未实现 Intent/DeepLink、Exported Components、Content Provider、APK 静态分析、敏感数据全面测试或后续 Phase 的通用漏洞框架。
- 未提供每一种 Hook 类型的真实 App 示例：Native exports、Call Stack、Memory Inspection、复杂 WebView Navigation/SSL 交互仍受目标与证据可用性限制。
- 未对宿主自然 App 的 WebView 漏洞作出结论；真实 Live 使用明确标记的受控 fixture。
- 未执行真实不可信网络页面、真实 SSL 错误或真实敏感文件访问，避免扩大测试副作用。
- 未增加分布式任务队列、MCP Server、自动 Root/APK/Frida Server 管理或破坏性测试。

## 14. Known Limitations

1. WebView 实例只能代表采集时刻和进程；后台或其他进程可能暂时无实例，不能据此证明 App 不使用 WebView。
2. 某些 getter、调试状态、既有接口枚举和 SSL 类在当前 Android/Frida 环境不可调用，结果只能是 `UNAVAILABLE`。
3. `WebView` 自注册的反射方法清单为空，因此 Live 不宣称任何 exposed method 或 Bridge 调用成功。
4. 受控 fixture 的实例创建/接口注册是测试动作，不是宿主自然行为；报告必须始终保留该限制。
5. `loadUrl`、接口注册、配置启用、SSL callback、文件 URL 或危险方法名都不能单独证明漏洞。
6. `TIMED_OUT`、`STOP_UNCONFIRMED`、Session 失效和缺失 Evidence 仍需按实际 Task/Script 状态降级，不能生成确定性结论。
7. 输出限额和策略检查不是沙箱，也不能限制所有 WebView 进程外副作用。
8. Live 仅覆盖一台 Android 13 设备、一个受控 WebView 场景和既有 Java/Native 示例，不能推断所有 Android 版本/App 兼容。
9. 长期运行的 Hermes Gateway 需要官方 Plugin 热重载或新会话加载新工具；本次使用官方 `reload-plugins` 完成，未重启 Gateway。

## 15. Remaining Risks

- 静态策略无法识别所有动态 WebView 风险或混淆行为，页面来源和调用条件可能仍不完整。
- Frida JavaScript 在目标进程中具有高权限，策略检查不能保证所有进程外副作用都被阻止。
- 反射注解和 Android 隐藏 API 可用性随版本变化，证据缺失必须显式披露。
- Evidence 采用限额、脱敏和 `0600` 持久化，但并非加密存储；提交给 Hermes 的 Observation 仍需最小化。
- 受控 fixture 若清理失败，必须报告残留风险，不能假设 destroy 成功；本次实际清理成功。
- 真实 App 重启会改变 PID/start-time identity，必须重新 Attach 和规划，旧身份不得复用。

## 16. Git Diff 摘要

本阶段在独立 `phase-3a-webview-security` 分支完成，包含 WebView Runtime 模块、三份 Contract、独立 Skill、API/Hermes 扩展、Unit/Integration/E2E/Live 测试和文档。

提交前完成 staged diff whitespace、敏感信息和真实 serial 检查。`.runtime/` 与 `artifacts/` 中的真实执行证据继续 Git 忽略，不进入提交。

等待独立 Review，不自行宣称 Phase 3A PASS。

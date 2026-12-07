# Phase 2 交付报告 — Runtime Tasks and Governed Dynamic Frida Scripts

日期：2026-12-07
分支：`phase-2-runtime-task-execution`
完成状态：**PASS WITH LIMITATIONS**

本结论基于 165 个 Unit、18 个 Integration、3 个真实 Live 测试，以及一次真实 Hermes 动态 Java Task 端到端执行。动态 Script 的生成、校验、执行、消息采集、停止、Evidence 和 Detach 均有实际证据。限制与未完成项见第 13–14 节。

## 1. 实际实现的功能

- 八种 Runtime Task 类型及独立 Pydantic/JSON Schema 参数校验。
- 本地 `ThreadPoolExecutor` Task Manager，支持按 Session 串行、跨 Session 并行、超时、取消、状态查询和原子 JSON 持久化。
- Task Result、标准化 Observation、Evidence 引用及失败后的有效结果保留。
- 动态 Frida Script Contract、服务端 SHA-256、原始源码与实际执行 bundle 双 hash。
- Node.js 语法检查、Frida 编译检查、Session/start-time identity/attachment 目标校验。
- 显式 Script Capability 和允许/禁止策略；始终披露非沙箱与非资源隔离。
- Frida 17 `frida-java-bridge` 受控组合，记录 Bridge 版本/hash，不增加新依赖。
- Script compile/load/message/completion/timeout/stop/unload/destroyed 生命周期。
- 输出总量、频率、列表长度限制和敏感键脱敏。
- Session/Script 失效监控、停止未确认和重试、Task/Script 超时状态一致性。
- Task/Script/Execution/Evidence API，以及 16 个 Hermes 工具。
- 真实 Java Hook、Native Hook 和真实 Hermes 动态 Java Hook 闭环。

## 2. 新增和修改的文件

### 新增 Runtime 实现

```text
android_runtime/scripts/
├── __init__.py
├── bridges.py
├── evidence.py
├── executor.py
├── models.py
└── validator.py

android_runtime/tasks/
├── __init__.py
├── handlers.py
├── manager.py
├── models.py
├── registry.py
└── validator.py
```

### 新增 Contract 与文档

- `contracts/runtime_task.schema.json`
- `contracts/frida_script.schema.json`
- `docs/phase2.md`
- `docs/phase2_report.md`（本报告）

### 新增测试

- `tests/fakes/__init__.py`
- `tests/fakes/frida.py`
- `tests/live/test_phase2_frida_scripts.py`
- `tests/unit/test_phase2_contracts.py`
- `tests/unit/test_phase2_validators.py`
- `tests/unit/test_script_executor.py`
- `tests/unit/test_task_manager.py`

### 修改的已有文件

- 项目与配置：`.env.example`、`pyproject.toml`、`uv.lock`、`config/default.yaml`、`android_runtime/__init__.py`、`android_runtime/config.py`、`android_runtime/service.py`、`android_runtime/validation.py`
- Phase 1 复用层：`android_runtime/adapters/adb_adapter.py`、`android_runtime/adapters/frida_adapter.py`、`android_runtime/core/device_manager.py`、`android_runtime/core/runtime_inspector.py`、`android_runtime/core/session_manager.py`、`android_runtime/models.py`
- API/Contract：`android_runtime/api/app.py`、`contracts/runtime_observation.schema.json`、`scripts/export_contracts.py`
- Hermes：`hermes/plugin/android_runtime/plugin.yaml`、`schemas.py`、`tools.py`、`skills/android-runtime-testing/SKILL.md`，以及 `hermes/skills/android-runtime-testing/SKILL.md`
- 文档：`README.md`、`docs/api.md`、`docs/architecture.md`、`docs/hermes_integration.md`、`docs/testing.md`、`docs/phase1_report.md`
- 测试：`tests/integration/test_runtime_api.py`、`tests/unit/test_hermes_plugin.py`、`tests/unit/test_adb_adapter.py`

## 3. 最终架构图

```text
Hermes Agent
  │  goal / plan / complete generated JavaScript
  ▼
Loopback FastAPI
  │
  ├── Task Type Registry ─ Pydantic + JSON Schema
  ├── Task Manager ─ local workers + per-Session serialization
  │   ├── Ordinary Handlers ─ Device/Process/Observation/Attach/Detach
  │   └── Script Governance
  │       ├── Validator ─ Node syntax + policy + target identity
  │       ├── Bridge Manager ─ trusted Frida 17 Java Bridge
  │       ├── Executor / Monitor ─ compile/load/messages/stop/unload
  │       └── Evidence Collector ─ source + hashes + messages + observations
  │
  └── Phase 1 Session Manager / Device Manager / Frida Adapter
                    │
                    ▼
          Explicit Android App process
```

完整设计见 `docs/phase2.md`。

## 4. Runtime Task Contract 示例

```json
{
  "task_type": "DEVICE_INFO",
  "session_id": "SES_11111111111111111111111111111111",
  "target": {
    "device_serial": "emulator-5554",
    "package_name": "com.example.app",
    "process_name": "com.example.app",
    "pid": 1234,
    "process_identity": "pi.v1.start_time_bound_identity"
  },
  "parameters": {},
  "timeout": 30,
  "metadata": {"authorized_goal": "device-runtime-status"}
}
```

`task_id` 和 `created_at` 可由 Runtime 生成。动态 Task 使用 `task_type=FRIDA_SCRIPT_EXECUTE`，参数使用独立 Frida Script Input Schema。

## 5. Frida Script Contract 示例

```json
{
  "script_id": "SCR_11111111111111111111111111111111",
  "script_version": 1,
  "task_id": "TASK_11111111111111111111111111111111",
  "session_id": "SES_11111111111111111111111111111111",
  "target": {
    "device_serial": "emulator-5554",
    "package_name": "com.example.app",
    "process_name": "com.example.app",
    "pid": 1234,
    "process_identity": "pi.v1.start_time_bound_identity"
  },
  "source": "Java.perform(() => { send({type: \"java_hook\", value: 42}); });",
  "script_hash": "77077d6d50d39767483e28de6476e24038b0931a6f3463365d726e43a20aa1a3",
  "purpose": "Observe one authorized Java runtime value",
  "capabilities": ["JAVA_HOOK"],
  "timeout": 30,
  "expected_observations": ["java_hook"],
  "metadata": {}
}
```

Hash 由 Python 根据实际 source 计算。执行时另行保存 composed execution source、其 hash 和 Bridge 版本/hash。

## 6. Task Type Registry

| Task | 实现 |
|---|---|
| `DEVICE_INFO` | Android/SDK/model/ABI/root-status/ADB state |
| `APP_PROCESS_LIST` | 当前明确设备上的运行 App 进程 |
| `APP_PROCESS_INFO` | Session 目标进程及 start-time identity |
| `RUNTIME_OBSERVATION` | Phase 1 Device/App/Frida/Session/identity Observation |
| `APP_RUNTIME_ATTACH` | 复用 Phase 1 Attach 生命周期 |
| `APP_RUNTIME_DETACH` | 复用 Phase 1 Detach 生命周期 |
| `FRIDA_SCRIPT_EXECUTE` | 动态 Script 校验、执行、监控和 Evidence |
| `FRIDA_SCRIPT_STOP` | 控制面停止及实际停止状态查询 |

## 7. Script Governance 设计

1. **Contract Validation**：未知类型/参数/能力、非法 timeout/target/source/hash 被拒绝。
2. **Target Validation**：重新读取 Session，比对 device/package/process/PID/start-time identity 和当前 attachment。
3. **Syntax Validation**：Node `--check` 加真实 Frida 编译；Node 不可用时明确 `FRIDA_COMPILE_ONLY`。
4. **Policy Validation**：允许观察型 Java/Native Hook；阻止检测到的模块加载、任意 Native 调用、文件/网络/进程控制、内存修改、Interceptor 替换和无界循环等模式。
5. **Execution**：独立 execution ID、compile/load/message/timeout/cancel/stop/unload/destroyed 状态。
6. **Monitoring**：输出限额、频率限制、Session 失效处理、取消、停止未确认及重试。
7. **Evidence**：原始源码、执行 bundle、双 hash、Bridge 信息、目标身份、消息、状态、时间和 observation refs。
8. **明确限制**：Capability 标签不是沙箱，静态检查不是完整安全隔离，输出限制不是 CPU/内存隔离。

## 8. Hermes 调用示例

```text
android_attach_session(device_serial, package_name, pid)
  → 保存完整 Session target 和 process_identity

android_submit_runtime_task(DEVICE_INFO, session_id, target)
android_get_runtime_task(task_id)

android_execute_frida_script(
  session_id,
  target,
  source=complete_generated_source,
  purpose="Observe String.length return value",
  capabilities=["JAVA_HOOK"],
  script_version=1,
  timeout=30
)

android_get_task_observations(task_id)
android_get_script_execution(execution_id)
android_get_script_evidence(execution_id)
android_stop_script_execution(execution_id)  # 若仍运行
android_detach_session(session_id)
```

真实 Hermes 动态调用返回：

- 普通 `DEVICE_INFO`、`RUNTIME_OBSERVATION` Tasks：`SUCCEEDED`
- 动态 Java Task：`SUCCEEDED`
- Script：`SCRIPT_COMPLETED`
- `java_hook.return_value=6`
- 原始 hash 与执行 bundle hash 不同
- Session/Task/Evidence 的 `process_identity` 完全一致
- 最终 Session：`CLOSED`

证据：`artifacts/phase2_hermes_output_success.txt`、`phase2_hermes_runtime_api.log`、`phase2_hermes_java_evidence.json`。

## 9. 动态 Java Hook 执行示例

真实 Live 示例 Hook `java.lang.String.length`，调用原方法并发送返回值：

```text
execution_id: EXE_7d39d9234ecf411b9b195465fc112abe
task_id:      TASK_df5f5155413b4020bc6b6658ef730d4f
pid:          20881
status:       SCRIPT_COMPLETED
message:      {type: "java_hook", class_name: "java.lang.String",
               method_name: "length", return_value: 6}
```

原始 `script_hash=b4aa9a7f…`，执行 `execution_source_hash=996a9d2d…`，Bridge 为 `frida-tools 14.13.2`。完整证据：`artifacts/phase2_java_hook_evidence.json`。

## 10. Native Hook 测试情况

真实 Live 使用 Frida 17.31 的 `Module.getGlobalExportByName("getpid")` 安装 Interceptor，并通过 Android Runtime API 尝试触发：

```text
execution_id: EXE_20164a6db8f04f019052b42913898cda
task_id:      TASK_44f741747a12455da37000e9b0d06bdc
pid:          21609
status:       SCRIPT_STOPPED
messages:     2 × {type: "native_hook", export_name: "getpid"}
error:        null
```

Native Hook 确实命中，不是仅加载成功，也不是 `NOT RUN`。完整证据：`artifacts/phase2_native_hook_evidence.json`。

## 11. 测试命令和实际结果

执行命令：

```bash
uv run python -m compileall -q android_runtime hermes scripts
uv run pytest tests/unit -q
uv run pytest tests/integration -q
uv run pytest -q
uv run python scripts/export_contracts.py
uv run python scripts/check_environment.py
hermes plugins doctor hermes/plugin/android_runtime --ci
```

| 验证 | 总数 | 通过 | 失败 | 跳过/说明 |
|---|---:|---:|---:|---|
| Unit Tests | 165 | 165 | 0 | 0 |
| Integration Tests | 18 | 18 | 0 | 0 |
| 默认完整 Pytest | 186 | 183 | 0 | 3 个 Live 未配置时跳过 |
| Task/Script 超时竞态压力复跑 | 10 | 10 | 0 | 同一竞态测试连续通过 |
| Hermes Plugin Doctor | 1 | 1 | 0 | 16 tools / 0 hooks |
| 环境检查（9 项） | 9 | 9 | 0 | overall PASS |
| 真实 Hermes 动态 E2E | 1 | 1 | 0 | 普通 Task + 动态 Java + Evidence + Detach |

唯一持续警告为 FastAPI TestClient 的第三方 httpx 弃用提示，不是失败。

## 12. Live Test 结果

设备：Google Pixel 4 XL / Android 13 / arm64-v8a，serial 发布脱敏为 `9B07…05TL`。Frida Client 为 `17.31.0`，Server 可通信但版本未暴露，保持 `null`。

| Live 场景 | 结果 | 真实证据 |
|---|---|---|
| Phase 1 Session/Observation/Detach | 1/1 PASS | `artifacts/phase2_phase1_live_smoke.json` |
| Phase 2 动态 Java Hook | 1/1 PASS | `artifacts/phase2_java_hook_evidence.json` |
| Phase 2 动态 Native Hook | 1/1 PASS | `artifacts/phase2_native_hook_evidence.json` |

Live 合计 **3/3 PASS**。Java 和 Native 使用不同时间点的新 PID，均重新校验 start-time identity。Launcher 重启时旧 Session 曾被正确标记身份失效，未继承旧 PID 或旧 attachment。

## 13. 未完成的功能

- 未实现通用漏洞扫描器、自动漏洞判定或 Phase 3 自主漏洞验证/报告体系。
- 未提供专门的 WebView、Intent、Activity、Call Stack、Memory Inspection 固定模板；这些可以通过动态 Script 接口扩展，但本阶段没有逐一提供 Live 证据。
- 未实现分布式任务队列、MCP Server、自动 Frida Server 管理、自动 Root/APK 安装或设备配置修改。
- 未实现 Frida JavaScript 沙箱、完整 CPU/内存限制或所有场景下的强制终止保证。
- 真实 Hermes 动态 E2E 覆盖 Java；Native Live 使用同一 Runtime Task 路径直接执行，未额外重复一次 Hermes Native 会话。

## 14. 风险和当前限制

1. 动态 Frida JavaScript 具有目标进程内高权限；静态策略无法识别所有等价或混淆行为，也不能阻止所有进程外副作用。
2. `SCRIPT_STOP_UNCONFIRMED` 仍是合法且必要的真实状态；某些原生阻塞或 Frida 状态无法保证强制停止。
3. 输出限制主要保护 Evidence 和控制面，不等于限制目标进程全部 CPU/内存消耗。
4. `process_identity` 依赖 `/proc/<pid>/stat` 可用性；无法获取时动态 Script 会被拒绝而不是降级猜测。
5. App 重启会改变身份，必须重新规划和绑定 Session；旧 Session 不得继承新 PID。
6. 原始脚本和输出虽限额、脱敏并以 `0600` 保存，但并非加密存储；发送给 Hermes 的内容仍应最小化。
7. Frida 17 Bridge 来自受信任的 `frida-tools` 包；升级会改变 Bridge hash，需要重新审核兼容性。
8. Live 覆盖一台 Android 13 设备、一个 Java 方法和一个 Native export，不能据此推断所有 App/API/ABI 均兼容。
9. 长时间运行的 Gateway 需要官方 Plugin 热重载或新会话才能看到更新后的工具；本次使用官方 `reload-plugins` 完成，没有重启 Gateway。

## 15. Git Diff 摘要

本阶段形成独立的 `phase-2-runtime-task-execution` 分支。变更包括 Task/Script 新模块、三份 Contract、API/Hermes 扩展、测试和文档。另对早期测试及 Phase 1 报告中的真实 serial 做了合成化/脱敏处理。

`git diff --check` 已通过，敏感信息扫描未发现私钥、凭据或未脱敏的真实 serial。所有提交内容均为本项目源码、测试和文档；`.runtime/` 与 `artifacts/` 中的真实执行证据保持 Git 忽略，不进入提交。

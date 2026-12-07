# Phase 1 最终交付报告

日期：2026-12-07  
结论：**PASS WITH LIMITATIONS**

本结论基于真实 Pytest、真实 Uvicorn、真实 Android 设备、真实 Frida Attach/Detach，以及真实 Hermes 工具调用和对应 Runtime API 访问日志。限制主要是 Frida Server 版本未暴露、单设备平台覆盖，以及个别进程 Attach 超时；详见 F。

## Phase 1 Review Fix 补充（2026-12-07）

在原始交付后，针对 Review Findings 增加了 per-Session 生命周期串行化、Attach 失败补偿、可重试的 Detach 错误语义、HTTP 超时 pending 状态，以及 Observation 一致性防护。当前 Observation 契约新增必填 `session_status`，并将 `runtime.frida_attached` 定义为必填但可为 `null` 的独立采集结果；身份验证失败时不会返回确定的 `true`。

本轮新增真实线程竞态、提交/持久化回滚、Detach 重试、真实网络超时和延迟 detached-event 测试。更新后的 Mock 测试数量为 Unit 100、Integration 14；原始交付的 86/12 及 Live 证据保留作历史记录，最终验收数量以本轮测试输出为准。

## A. 项目结构

以下目录树省略 `.venv/`、`__pycache__/`、`.pytest_cache/`、`*.egg-info/`、`.runtime/` 和 Git 忽略的本机 `artifacts/` 证据生成物。

```text
android-runtime-agent/
├── .env.example
├── .gitignore
├── .python-version
├── LICENSE
├── README.md
├── pyproject.toml
├── uv.lock
├── android_runtime/
│   ├── __init__.py
│   ├── __main__.py
│   ├── config.py
│   ├── errors.py
│   ├── models.py
│   ├── service.py
│   ├── validation.py
│   ├── adapters/
│   │   ├── __init__.py
│   │   ├── adb_adapter.py
│   │   └── frida_adapter.py
│   ├── api/
│   │   ├── __init__.py
│   │   └── app.py
│   └── core/
│       ├── __init__.py
│       ├── device_manager.py
│       ├── runtime_inspector.py
│       └── session_manager.py
├── config/
│   └── default.yaml
├── contracts/
│   └── runtime_observation.schema.json
├── hermes/
│   ├── __init__.py
│   ├── plugin/
│   │   ├── __init__.py
│   │   └── android_runtime/
│   │       ├── __init__.py
│   │       ├── plugin.yaml
│   │       ├── schemas.py
│   │       ├── tools.py
│   │       └── skills/
│   │           └── android-runtime-testing/
│   │               └── SKILL.md
│   └── skills/
│       └── android-runtime-testing/
│           └── SKILL.md
├── scripts/
│   ├── check_environment.py
│   ├── export_contracts.py
│   └── install_hermes_plugin.py
├── tests/
│   ├── unit/
│   │   ├── test_adb_adapter.py
│   │   ├── test_config_and_errors.py
│   │   ├── test_frida_adapter.py
│   │   ├── test_hermes_plugin.py
│   │   ├── test_observation_contract.py
│   │   ├── test_runtime_inspector.py
│   │   ├── test_session_concurrency.py
│   │   └── test_session_manager.py
│   ├── integration/
│   │   └── test_runtime_api.py
│   └── live/
│       └── test_live_device_smoke.py
└── docs/
    ├── api.md
    ├── architecture.md
    ├── hermes_integration.md
    ├── testing.md
    ├── phase2_proposal.md
    └── phase1_report.md
```

## B. 实现内容

| 模块 | 完成职责 |
|---|---|
| 项目初始化 | Python 3.12、uv、锁定依赖、YAML/环境配置、最小化包结构、CLI 入口 |
| ADB Adapter | 固定只读 ADB 操作、显式 serial、参数数组、超时、stderr/退出码、进程/包/前台解析 |
| Frida Adapter | Client 检查、Server 协议检查、可用时版本比较、进程枚举、无 Script Attach/Detach、断连回调 |
| Device Manager | 统一 ADB/Frida 设备入口、设备模型、连接和 Frida 状态合并 |
| Runtime Inspector | 运行 App、包/PID/进程名识别、前台状态、可附加性、多进程显式选择 |
| Session Manager | 唯一设备/包/PID 绑定、状态机、Attach 前后身份复核、断连清理、JSON 原子持久化和恢复 |
| Observation Contract | Pydantic + Draft 2020-12 JSON Schema、结构化采集错误、未知字段 `null` |
| Runtime API | 9 个固定用途端点、回环监听、请求超时、严格 Schema、统一错误、服务端 Session 绑定 |
| Hermes Plugin | 8 个原生工具、独立 JSON Schema、loopback-only JSON client、结构化错误 |
| Hermes Skill | 设备/App 选择、Session/Recon/Detach、异常区分、证据不足处理，无漏洞测试指导 |
| 环境检查 | Python、uv、ADB/Server、在线设备、Frida Client/Server、Hermes 和真实 Plugin Doctor |
| 测试与文档 | Mock Unit、API/Uvicorn Integration、真实 Live Smoke、真实 Hermes E2E、从零文档 |

未实现 Phase 2 Capability Framework、Phase 3 漏洞测试、通用 Shell、任意命令、任意 Frida Script、自动 Root/Server 安装或设备配置修改。

## C. Hermes 集成结果

### 加载方式

- 已核对实际安装版本：**Hermes Agent v0.23.1**。
- 使用官方 `plugin.yaml + register(ctx)`、`ctx.register_tool()` 和 `ctx.register_skill()`。
- 经用户明确授权，已新增并启用：`~/.hermes/plugins/android-runtime`。
- 未覆盖已有 Plugin，未修改无关 Hermes 配置；`android-runtime` 被加入现有 Hermes 的启用集合。
- 源码目录与安装副本的最后差异仅为 IPv6 loopback 格式修正，已在审阅 diff 后同步，并重新通过 Doctor。

官方验证结果：

```text
manifest: android-runtime 0.1.0 (standalone)
OK: runtime discovery, manifest parsing, import, and registration passed
registrations: 8 tool(s), 0 hook(s)
Status: enabled
```

### 注册工具

`android_runtime_status`、`android_list_devices`、`android_get_device_info`、`android_list_running_apps`、`android_attach_session`、`android_get_session_status`、`android_runtime_recon`，以及用于可靠清理的 `android_detach_session`。

### Skill

通过 `ctx.register_skill()` 注册只读 Skill：

```text
skill_view("android-runtime:android-runtime-testing")
```

Plugin 内置 Skill 与项目独立 Skill 源一致，并有测试防止漂移。

### Hermes 到 Runtime API 的真实调用

Plugin 通过 `http://127.0.0.1:8765` 调用 FastAPI。真实 Hermes one-shot 使用 `-t android_runtime`，完成了状态、设备、运行 App、Attach、Session 状态、Recon、Detach。

Runtime API 独立访问日志证实：

```text
GET  /health                                             200
GET  /api/v1/devices                                     200
GET  /api/v1/devices/9B071FFBA005TL                      200
GET  /api/v1/devices/9B071FFBA005TL/apps/running         200
POST /api/v1/sessions                                    201
POST /api/v1/sessions/SES_38aae79e…/attach               200
GET  /api/v1/sessions/SES_38aae79e…                      200
GET  /api/v1/sessions/SES_38aae79e…/observation          200
POST /api/v1/sessions/SES_38aae79e…/detach               200
```

最终 Hermes Session：`CLOSED`，`frida_attachment_id=null`。证据位于 Git 忽略的 `artifacts/hermes_e2e_output.txt`、`artifacts/hermes_runtime_api.log`、`artifacts/hermes_session_closed.json` 和 `artifacts/hermes_plugin_show.txt`。

## D. 测试结果

| 测试名称 | 总数 | 通过 | 失败 | 跳过 | 失败原因 |
|---|---:|---:|---:|---:|---|
| Unit Tests | 86 | 86 | 0 | 0 | — |
| Integration Tests | 12 | 12 | 0 | 0 | — |
| 默认完整 Pytest（含未配置 Live） | 99 | 98 | 0 | 1 | 无失败；Live 未提供 serial/package，按设计 SKIPPED |
| 显式 Live Device Smoke | 1 | 1 | 0 | 0 | — |
| Hermes Plugin Doctor | 1 | 1 | 0 | 0 | — |
| 环境就绪检查（9 项） | 9 | 9 | 0 | 0 | — |

说明：

- Unit + Integration 合计 **98/98**；默认完整 Pytest 是同一组 98 项加 1 个未配置 Live 项，不应重复累计。
- 显式 Live 是另一次真实执行：**1 passed in 6.08s**。
- 唯一警告来自第三方 `fastapi.testclient` 关于 httpx 集成的弃用提示；没有测试失败。
- `scripts/check_environment.py` 最终为 `overall: PASS`，包括 Python 3.12.12、uv、ADB Server、在线设备、Frida Client/Server、Hermes 和 Plugin API。
- 证据文件：`artifacts/pytest_unit.txt`、`pytest_integration.txt`、`pytest_full_default.txt`、`pytest_live.txt`、`environment_report.json`。

## E. Live Device 证据

### 设备与目标

| 项目 | 真实结果 |
|---|---|
| 设备 | Google Pixel 4 XL（`coral`） |
| Serial（发布脱敏） | `9B07…05TL` |
| 状态 | USB、`device` |
| Android | 13，SDK 33 |
| ABI | arm64-v8a |
| 明确目标 App | `com.breel.wallpapers19`（系统壁纸 App） |
| 进程名 / PID | `com.breel.wallpapers19` / `2654` |
| Frida Client | `17.31.0` |
| Frida Server | `server_reachable=true`；版本未暴露，`server_version=null` |
| 精确版本匹配 | `frida_compatible=null`；没有猜测版本，真实 Attach 另行成功 |

### Session 生命周期

```text
Session ID: SES_b8f77c7de6964e018d92446461e450ca
创建:      FRIDA_READY，绑定 serial/package/PID/android_version
Attach:    ATTACHED
状态复核:  ATTACHED
Detach:    CLOSED，frida_attachment_id=null
资源检查:  live_session_reference_released=true
          live_device_reference_released=true
```

### Runtime Observation（发布时仅隐藏 serial 中间部分）

```json
{
  "observation_id": "OBS_40f8e89071c74f27b17454349f31725c",
  "session_id": "SES_b8f77c7de6964e018d92446461e450ca",
  "session_status": "ATTACHED",
  "timestamp": "2026-12-07T03:10:01.700463Z",
  "device": {
    "serial": "9B07…05TL",
    "model": "Pixel 4 XL",
    "android_version": "13",
    "state": "device"
  },
  "application": {
    "package_name": "com.breel.wallpapers19",
    "process_name": "com.breel.wallpapers19",
    "pid": 2654,
    "foreground": false
  },
  "process": {
    "pid": 2654,
    "name": "com.breel.wallpapers19",
    "state": "S",
    "running": true,
    "identity_verified": true
  },
  "runtime": {
    "frida_available": true,
    "frida_server_reachable": true,
    "frida_attached": true,
    "frida_client_version": "17.31.0",
    "frida_server_version": null,
    "frida_compatible": null
  },
  "capabilities": {"adb": true, "frida": true, "logcat": null},
  "collection_errors": []
}
```

完整未脱敏本机证据位于 `artifacts/live_smoke_evidence.json`，已被 Git 忽略；上述发布内容仅对 serial 做了显示脱敏。

## F. 已知问题与限制

1. **Frida Server 精确版本不可见。** 当前 Frida API 成功完成协议通信，但未暴露 Server 版本，因此 `server_version` 和精确 `compatible` 保持 `null`。真实 Attach 成功证明该次操作可用，但不伪造版本字符串。
2. **平台覆盖有限。** 真机验证为一台 Pixel 4 XL / Android 13；未在计划提到的 Pixel 6 Pro / Android 12 AVD 上重复。多设备逻辑由 Mock 覆盖，未做同时多真机验证。
3. **进程相关 Attach 超时。** `com.android.settings` 在项目 Frida 17.31 和系统 Frida 17.15.1 对照中均出现超时；未将其归因为反调试。另一个明确系统 App 随后完成完整流程。
4. **Frida 名称差异。** Frida 可返回 `Settings` 等显示名而非包名。实现以 ADB 为包/PID 权威来源，并在 Attach 后复核；显示名本身不作为身份冲突证据。
5. **第三方警告。** FastAPI TestClient 当前发出 httpx 集成弃用警告；真实 Uvicorn 测试独立通过。
6. **Hermes 自身更新提示。** 当前 CLI 提示一次源代码更新未自动完成。未擅自执行 `hermes update`，它不影响本次 Doctor 或真实工具调用。
7. **设计限制。** Runtime 无认证且仅允许 loopback；不要绕过校验暴露到局域网。Frida Server 的安装和生命周期始终由用户手动管理。

## G. Git

最终检查结果：当前目录**不是 Git 仓库**，其父目录也不是。因而：

- 未创建提交；
- 未擅自 `git init`；
- 未覆盖或丢弃任何已有未提交修改；
- 所有项目源码均为本阶段新创建文件。

变更摘要：新增完整 Runtime Engine、ADB/Frida Adapters、设备/进程/Session 核心、Observation 合约、FastAPI、Hermes Plugin + Skill、环境与安装脚本、98 项 Mock/Integration 测试、1 项 Live 测试及完整文档。

额外用户级变更（经明确授权，不在项目 Git 范围内）：新增并启用 `~/.hermes/plugins/android-runtime`，未覆盖已有 Plugin。

## H. 下一阶段建议

只建议 Phase 2 — Capability Framework 的范围：

1. 版本化 Capability Descriptor、输入/输出 JSON Schema 和先决条件；
2. 内置 Capability Registry，禁止任意代码路径、LLM 生成脚本和未声明副作用；
3. 基于现有 Session 的执行状态机、超时、取消、并发与资源清理；
4. 带来源、时间、状态和错误的标准 Evidence Envelope 与持久化；
5. 固定 API/Hermes 工具，以及少量非漏洞基础采集能力的独立安全评审；
6. 完整 Unit/Integration/Live 验证。

不包含漏洞扫描、自动测试规划、任意 Frida Script 或 Phase 3 实现。详见 `docs/phase2_proposal.md`。

## 验收判断

| 验收项 | 结果 |
|---|---|
| Runtime 独立启动、API 可访问、真实 Uvicorn | PASS |
| ADB 设备发现、指定 App 进程识别 | PASS |
| Frida Client/Server 检查 | PASS WITH LIMITATIONS（协议检查成功；精确 Server 版本不可见） |
| 指定 App Frida Attach、唯一身份绑定 | PASS |
| Runtime Observation | PASS |
| Hermes Plugin 调 API、Hermes 获取设备/App 信息 | PASS（有真实请求序列） |
| Detach、状态与资源清理 | PASS |
| Unit / Integration | PASS（86 + 12） |
| Live Device 证据 | PASS（1/1，真实执行） |
| 从零文档 | PASS |

**最终判断：PASS WITH LIMITATIONS。**

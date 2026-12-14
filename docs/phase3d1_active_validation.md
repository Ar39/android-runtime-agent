# Phase 3D-1 — Active Validation Framework

日期：2026-12-10

分支：`phase-3d-1-active-validation`

基线：`main@28567b9`（包含 Phase 3C Decision/Evidence 复审修复）

状态：**最小主动验证治理框架已实现；等待独立 Reviewer 审查。**

> 2026-12-11 Recovery Fix：可信 Operator TTY Approval、一次性 Token、consumed grant 和 600 秒最大授权 TTL 见 [Recovery Fix 说明](phase3d1_recovery_approval_ttl.md)。该修复取代本文中旧的调用方自我声明审批语义；本文原有测试数字保留为历史基线。

## 1. 实现范围

本阶段在现有 Hermes → loopback FastAPI → Python Runtime → TaskManager/TaskValidator → Frida 链路上增加明确授权的 Active Validation Framework。

唯一注册并可直接运行的 Capability 是 `RUNTIME_PROBE`：服务器生成固定结构的 Frida 探针，在当前绑定进程内发送一个 `active_validation_probe` Observation 后完成。它不调用 Android Intent dispatch，不启动组件，不调用业务方法，不读写文件或网络，也不修改 App 业务状态。

因此，本阶段证明的是**授权、目标绑定、脚本注册、Task 执行、取消/超时和 Evidence 关联框架真实可用**，不是 Intent/Deep Link 漏洞测试能力已经完成。

## 2. 架构与既有模块复用

```text
Persisted Candidate Analysis / READY Validation Plan
        │
        ▼
ActiveValidationEngine.prepare
        │  canonical Candidate/Plan + Target binding + policy + built-in Artifact
        ▼
PENDING_AUTHORIZATION
        │  explicit bounded ACTIVE_VALIDATION record
        ▼
AUTHORIZED
        │  fresh preflight + deterministic RuntimeTask
        ▼
Existing TaskValidator ──► ActiveValidationEngine.validate_execution_task
        │  authorization + full timeout window + Target + Artifact + policy again
        ▼
Existing TaskManager / FRIDA_SCRIPT_EXECUTE
        │  unique Execution ID, cancellation, timeout, persistence
        ▼
Existing ScriptExecutor / ScriptEvidenceCollector
        │
        ▼
Active Validation Evidence evaluation
```

没有新增第二执行器、数据库、Docker、Agent Framework 或 Runtime TaskType。主动验证复用 `FRIDA_SCRIPT_EXECUTE`，其 `active_validation_id` metadata 触发 TaskValidator 中的额外授权检查。即使绕过 Active Validation Service 直接调用 TaskManager，worker 仍会重新检查。

## 3. 新增数据模型

`android_runtime/active/models.py` 定义：

- `ActiveValidation`：validation/candidate/plan/analysis IDs、完整 TaskTarget、package/process/device/session、authorization、type、policy、actions、Capabilities、Artifact、deterministic Task ID、Execution ID、状态、Evidence、时间与失败原因。
- `ActiveApprovalRequest` / `ActiveApprovalRequestView`：只提交期望 expiry 的审批请求，以及不含 Token/digest 的服务端权威审批上下文。
- `ActiveAuthorizationRequest` / `ActiveAuthorization`：授权级别、Capabilities、UTC expiry、一次性 Operator Token（仅入站 SecretStr）、可信 provenance、context/target hash，以及 Python 生成的 Target/Session/Plan/Process 绑定。旧 confirmation/reference 不再产生信任。
- `ActiveExecutionPolicy`：execution time、script/payload/action/retry limits、Capabilities、network/file/process access 和 user approval。
- `ActiveScriptArtifact`：Artifact/Script IDs、注册状态、source、SHA-256、Target/Session/Validation 绑定、Capability declaration、expected Observations、Execution ID。
- `ActiveExecutionResult` / `ActiveValidationResponse`：Task/Execution/Script 状态、Evidence chain、原始 TaskResult、失败原因、partial Evidence 和运行不确定性。
- `ActiveValidationProbeObservation`：严格 probe payload，包含 Validation/Task/Session、action、parameters，以及 `active_dispatch=false`、`app_state_mutation=false`。

Validation 状态：`PENDING_AUTHORIZATION`、`AUTHORIZED`、`REJECTED`、`READY`、`RUNNING`、`COMPLETED`、`FAILED`、`CANCELLED`、`EXPIRED`。

Evidence 状态：`COMPLETE`、`INSUFFICIENT_EVIDENCE`、`NEEDS_REVIEW`。`security_outcome` 固定为 `NOT_EVALUATED`，`business_outcome_verified` 固定为 `false`。

## 4. Authorization 与 Target Binding

授权级别为 `READ_ONLY`、`PASSIVE_OBSERVATION`、`ACTIVE_VALIDATION`、`DESTRUCTIVE_ACTION`。

- 本阶段没有改变既有只读/被动能力。
- `RUNTIME_PROBE` 必须持有 `ACTIVE_VALIDATION` 授权；READ_ONLY/PASSIVE_OBSERVATION 不够。
- DESTRUCTIVE_ACTION 直接拒绝，没有执行器注册。
- 授权只能创建一次，不能续期或在同一 Validation 上替换。
- 授权绑定 validation、candidate、plan、package、process、device、session 和 process identity。
- authorization Capabilities 必须与 Validation policy 完全一致。
- 有效期必须带时区并晚于当前时间；Recovery Fix 后原始授权 TTL 最大为 600 秒，Worker 同时校验 consumed Operator grant。
- TaskValidator 在每次新执行前重新检查：剩余授权时间必须覆盖**完整 Task timeout**，不能只检查开始时尚未过期。
- 无授权、过期、跨 Package/Session/Device/Plan/Process 的授权均 fail closed。

Target 不来自客户端自由输入。prepare 通过 Phase 3C canonical loader 重新读取成功的 Candidate Analysis、Candidate 和 READY Plan，继承其完整 TaskTarget。执行前由现有 SessionManager/TaskValidator 刷新 Session，检查设备、Package、PID、进程名和 start-time process identity；ActiveValidationEngine 再比较一次授权与 Artifact 绑定。

## 5. Execution Policy

本阶段结构化策略约束：

- 只接受一个 `RUNTIME_PROBE` action；未知 action/Capability 由严格 enum 拒绝。
- `max_execution_time`：大于 0.1 秒、最多 30 秒，默认 5 秒。
- `max_script_size`：默认 4096 bytes，执行前按 UTF-8 实际大小检查。
- `max_payload_size`：默认 1024 bytes，按 action JSON payload 检查。
- `max_actions`：默认 1，数量超限拒绝。
- `max_retries`：本阶段只能为 0，不自动重试主动执行。
- `network_access=false`、`file_access=false` 强制要求。
- `process_access=true` 仅表示当前绑定进程，不允许选择其他进程。
- `requires_user_approval=true` 强制要求。

这些限制由 Pydantic、ActiveValidationEngine、TaskValidator、确定性 RuntimeTask 和实际 Capability 注册共同执行；不依赖字符串黑名单或 Prompt。既有 Frida 静态检查仍明确不是 sandbox。

## 6. Dynamic Script Governance

本阶段只注册服务器内置 probe Artifact：

```text
Candidate/Plan binding
  → server-generated Script Proposal
  → execution policy + size + Capability validation
  → Target/Session/Validation binding
  → REGISTERED Artifact + SHA-256
  → deterministic FRIDA_SCRIPT_EXECUTE Task
  → TaskValidator preflight and worker revalidation
  → existing ScriptExecutor
  → Script Hash / Execution / Observation Evidence binding
```

- Active Validation API 不接受自定义 source。
- 未注册、REVOKED、hash 不匹配或 Target/Session/Plan 不匹配的 Artifact 均拒绝。
- Artifact Execution ID 与 Validation Execution ID 必须一致。
- 既有 Phase 2 自定义 Frida 工作流保持独立；`RUNTIME_PROBE` enum 本身不是权限授予，也不构成 sandbox。
- 本阶段没有实现自由执行 LLM 生成主动脚本的能力。

## 7. Executor、幂等、取消和超时

- deterministic `runtime_task_id` 从 Validation ID 派生。
- 唯一 `execution_id` 由现有 TaskManager 生成，ActiveValidationEngine 不伪造 Execution ID 或 Frida handle。
- 同一 Validation 重复 SUBMIT 比较完整 Task definition 后原子复用，不创建第二个 Execution。
- 新 Task 必须先通过 preflight；worker 内再次执行授权与 Target/Artifact 检查。
- 取消复用 TaskManager/ScriptExecutor 的真实取消路径。CANCEL_REQUESTED 不冒充已经停止。
- 超时保留原始 `TIMED_OUT` / `SCRIPT_TIMED_OUT` 和 `operation_may_still_be_running`；异步清理完成前不声称已经停止。
- PENDING/VALIDATING 映射 READY，RUNNING/CANCEL_REQUESTED 映射 RUNNING。
- FAILED/CANCELLED 可以保留 partial Evidence，但不能被解释为验证成功。

## 8. Evidence Chain

可信结果链为：

```text
Candidate Analysis / Validation Plan
  → Authorization record
  → Active Validation record
  → deterministic Runtime Task
  → unique Script Execution
  → registered Artifact + Script Hash
  → exact active_validation_probe Observation
  → Script message Evidence
```

COMPLETED 需要同时满足：

1. Runtime Task SUCCEEDED 且 Script SCRIPT_COMPLETED。
2. canonical `task://<task>/result` 存在。
3. 当前 Execution 的 `script://<execution>/evidence` 存在。
4. ScriptEvidence 的 Task、Session、Device、Package、Process、PID、process identity、Script Hash 全部匹配。
5. Script validation accepted。
6. 恰好一个 probe Observation 匹配 Validation/Task/Session、action、parameters 和完整 Target。
7. Observation source/message execution 与当前 Execution 一致，且 message ref 存在于该 ScriptEvidence 的 Observation refs。

其他 Task、Session 或 Execution 的 refs 不会被合并为可信 Evidence。缺少 Execution ID、hash 不匹配、跨 Task Observation、跨 Session Evidence 或缺失 probe 时，结果为 FAILED + INSUFFICIENT_EVIDENCE。失败或取消后的有效 partial Evidence 标记 NEEDS_REVIEW。

## 9. API 与 Hermes

Loopback API：

- `POST /api/v1/active-validations/prepare`
- `POST /api/v1/active-validations/{validation_id}/approval-request`
- `POST /api/v1/active-validations/{validation_id}/authorize`
- `POST /api/v1/active-validations/{validation_id}/submit`
- `GET /api/v1/active-validations/{validation_id}`
- `POST /api/v1/active-validations/{validation_id}/cancel`

Hermes 工具：

- `android_prepare_active_validation`
- `android_request_active_validation_approval`
- `android_authorize_active_validation`
- `android_submit_active_validation`
- `android_get_active_validation_status`
- `android_cancel_active_validation`

Recovery Fix 后 Hermes 工具总数为 **25**。工具只接受结构化 selectors、policy、actions、审批请求和已签发 opaque Token，不接受 Target override、主动 Script source 或 Token 生成参数。Python 负责最终状态、授权与执行控制。

## 10. 持久化

`ActiveValidationStore` 在 Task state 目录下的 `active-validations/` 中保存每个 `VAL_<id>.json`。写入采用同目录 temporary file、fsync、mode 0600 和 atomic replace，无数据库。审批请求、Token digest 和 consumed grant 只在进程内保存；重启后未消费 Token 失效，缺少 consumed grant 的持久化授权不能执行。Task/Script 的原有持久化与恢复规则保持不变。

## 11. 原始交付的验证命令与历史结果

以下为原始 Phase 3D-1 交付基线；Recovery Fix 的新测试、契约与当前结果见 [Recovery Fix 说明](phase3d1_recovery_approval_ttl.md)。

### Phase 3D-1 focused

```bash
uv run pytest -q \
  tests/unit/test_active_validation_contracts.py \
  tests/unit/test_active_validation_hermes.py \
  tests/integration/test_active_validation_api.py \
  tests/integration/test_active_validation_governance.py \
  tests/integration/test_active_validation_evidence.py
```

结果：**62 passed**。

覆盖：无授权、过期和过短授权、跨 Package/Device/Session/Plan/Process/Capability、非 ACTIVE 和 DESTRUCTIVE、Session Detach、process identity 变化、script/payload/action/retry 限制、未知 Capability、未注册/篡改 Artifact、worker 二次校验、重复提交、取消、超时、缺 Execution ID、hash/Task/Session/Artifact 不匹配、partial Evidence 和正常完整链。

### Phase 3A～3C focused regression

结果：**291 passed，4 skipped，1 warning**。覆盖 WebView、Intent Discovery、被动 Observation、Candidate Analysis、Orchestration 和 Runtime API；4 个跳过均为未配置显式 Live 环境的既有 Live 测试。

### Full pytest

```bash
uv run pytest -q
```

结果：**552 passed，7 skipped，1 warning**。7 个 skipped 均为未配置显式授权 Android Live 环境的既有 Live 测试；warning 为 Starlette TestClient 的第三方弃用提示。

### Static / Schema / Hermes

```bash
uv run python scripts/export_contracts.py
uv run python -m compileall -q android_runtime hermes scripts tests
node --check tests/unit/intent_observation_harness.cjs
node --check tests/unit/webview_bridge_harness.cjs
git diff --check
hermes plugins doctor hermes/plugin/android_runtime --ci
```

以上检查在原始交付时通过。原始交付包含 8 份 Active Validation JSON Schema 和 Hermes Doctor **24 tools，0 hooks**。Recovery Fix 后契约、25-tool Doctor 结果及新安全测试以 Recovery Fix 文档为准。Hermes source update 提示不影响 Doctor 退出码，未修改全局 Hermes 配置。

## 12. 修改文件

### 新增实现

- `android_runtime/active/__init__.py`
- `android_runtime/active/models.py`
- `android_runtime/active/engine.py`
- `android_runtime/active/store.py`

### 新增 Contracts

- `contracts/active_validation.schema.json`
- `contracts/active_validation_prepare.schema.json`
- `contracts/active_validation_authorization_request.schema.json`
- `contracts/active_authorization.schema.json`
- `contracts/active_execution_policy.schema.json`
- `contracts/active_script_artifact.schema.json`
- `contracts/active_validation_result.schema.json`
- `contracts/active_validation_response.schema.json`

### 新增测试与文档

- `tests/unit/test_active_validation_contracts.py`
- `tests/unit/test_active_validation_hermes.py`
- `tests/integration/test_active_validation_api.py`
- `tests/integration/test_active_validation_governance.py`
- `tests/integration/test_active_validation_evidence.py`
- `docs/phase3d1_active_validation.md`
- `docs/phase3d1_recovery_approval_ttl.md`（Recovery Fix 当前安全语义）

### 增量修改

- `android_runtime/api/app.py`
- `android_runtime/intents/orchestration.py`（公开 canonical Candidate/Plan loader）
- `android_runtime/scripts/models.py`（RUNTIME_PROBE 声明）
- `android_runtime/service.py`
- `android_runtime/tasks/validator.py`（Active marker 的 worker 授权 hook）
- `android_runtime/validation.py`
- `scripts/export_contracts.py`
- `hermes/plugin/android_runtime/{plugin.yaml,schemas.py,tools.py}`
- 两份 `android-runtime-testing/SKILL.md`
- `contracts/{frida_script,runtime_task,webview_test_input}.schema.json`
- `tests/unit/test_hermes_plugin.py`
- `docs/api.md`
- `docs/testing.md`

没有修改 SessionManager、TaskManager、ScriptExecutor 或 Evidence Collector 的核心实现。

## 13. 未完成项与已知限制

- 只有 RUNTIME_PROBE，没有真实 Intent/Deep Link 主动漏洞验证 Capability。
- 没有 Intent dispatch、Deep Link fuzzing、批量 payload、自动遍历组件、权限绕过或业务影响验证。
- 没有自由执行 LLM 主动 Script；未来 provider/Artifact 类型需要独立安全设计和授权。
- **本阶段真实 Android Live 测试为 NOT RUN。** 62 个专项测试使用 FastAPI、真实 TaskManager/TaskValidator/ScriptExecutor 与确定性 Frida fake；fake 不代替设备端 Live 证据，历史 Phase 1～3B Live 结果也不作为本阶段 Live PASS。
- Recovery Fix 前，`EXPLICIT_HUMAN_APPROVAL` 只是 loopback 信任边界内的结构化记录。Recovery Fix 后必须由 Runtime controlling TTY 的可信 Operator 入口签发一次性 Token，并由 Python 验证 Token、完整上下文、单次消费和 consumed grant；Hermes/LLM 不得自行决定或生成审批。
- Evidence 校验证明本地 governed Task/Script/Observation 关联一致，不是对 App 安全性质的自动判断，也不是远程 attest。
- Frida 静态策略不是 sandbox；CPU/内存隔离和停止清理仍受既有 Runtime 限制。
- 自动重试、授权续期、批量执行和破坏性操作均未实现。

提交信息：`feat: add governed Active Validation framework`。Git Commit SHA 以交付 HEAD 为准。

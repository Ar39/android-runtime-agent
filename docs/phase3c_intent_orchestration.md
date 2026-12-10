# Phase 3C — Intent Validation Planning Integration & Agent Orchestration

日期：2026-12-10
分支：`phase-3c-intent-orchestration`
状态：**实现完成，待独立 Reviewer 审查；不包含主动 Intent Testing**

## 1. 实现范围

Phase 3C 将 Phase 3B-3 的 Candidate Analysis 接入 Hermes 的任务决策与 Runtime 编排，但没有新增 Intent Validation 执行器、数据库、容器、独立 Agent Framework 或 LLM provider。

```text
Surface/Observation Task
        │
        ▼
Candidate Analysis Task (persisted result)
        │
        ▼
PREPARE: Python Decision Engine
        │
        ▼
Proposal + deterministic runtime_task_id
        │
        ├─ ATTACHED → existing passive INTENT_RUNTIME_OBSERVATION
        └─ offline  → existing INTENT_CANDIDATE_ANALYSIS
        │
        ▼
TaskValidator → TaskManager → TaskResult/Observations
        │
        ▼
EVALUATE: delivery/evidence separation + conservative security outcome
```

实际只复用两种 Runtime 能力：

- `INTENT_RUNTIME_OBSERVATION`：需要补充运行时投递证据时使用，要求新鲜 ATTACHED Session、进程身份和 Frida preflight。
- `INTENT_CANDIDATE_ANALYSIS`：已有唯一 RECEIVED/PROCESSING 证据时使用，使用原 Surface/Observation Task IDs 做离线复核，支持 Detach/CLOSED。

没有主动 Intent dispatch、组件启动、Deep Link fuzzing、参数注入、权限绕过或业务影响验证。

## 2. Agent 如何消费 Candidate Analysis

`PREPARE` 不接受客户端上传的 Candidate 或 TaskResult 作为权威输入。它只接受：

- `analysis_task_id`
- `candidate_id`
- 可选 `validation_plan_id`
- 可选 narrative-only suggestion

Runtime 从 TaskManager 读取 Task definition/result，要求：

1. 外层 TaskType 是 `INTENT_CANDIDATE_ANALYSIS` 且状态为 `SUCCEEDED`；
2. `IntentCandidateAnalysisResult` 的 Task ID、Session、完整 TaskTarget 和 package 与定义一致；
3. canonical `task://<analysis-task>/result` 存在；
4. canonical `INTENT_CANDIDATE_ANALYSIS` Observation 的 Evidence ref、Target 和内嵌结果与持久化结果一致。

Candidate/Plan 通过精确 ID 和所属关系选择，不按数组位置或 risk 排序选择。`analysis_task_id + candidate_id/plan_id` 是 Decision 身份范围；不会把其它 analysis 中相同的 Candidate ID 当成同一来源。

## 3. Decision Engine 规则

`android_runtime/intents/decision_engine.py` 只执行确定性规则：

| 条件 | Decision |
|---|---|
| AMBIGUOUS | DEFER |
| UNMATCHED | REJECT |
| INSUFFICIENT_EVIDENCE、PARTIAL_MATCH、LOW/UNKNOWN confidence | NEED_MORE_EVIDENCE |
| BLOCKED Candidate 或 BLOCKED Plan | BLOCKED |
| NEEDS_REVIEW、缺 package/component/Evidence/Plan | NEED_MORE_EVIDENCE |
| 唯一 MATCHED + ANALYZED + 有效 Evidence + READY Plan | ACCEPT_FOR_VALIDATION（仅限受支持能力） |

`risk_level` 只影响 priority，不能单独触发执行。`delivery_verified`、correlation、analysis status、confidence、Evidence refs 和 Plan 完整性共同决定结果。

READY Plan 仍不是主动执行授权。当前 Runtime 没有对应主动能力时，Decision/Proposal 必须 BLOCKED，不生成虚假 Task 类型或成功结果。

### LLM 边界

`IntentDecisionSuggestion` 只允许 `decision` 和 `reasoning`，不允许 target、Evidence、confidence、risk、status 或执行参数。

- 非法 Schema 直接拒绝；
- 与 Python Decision 冲突时标记 `llm_status=REJECTED`，保留分歧原因，但不改变 Python Decision、Proposal 状态、Target 或 TaskType；建议在 PREPARE/SUBMIT/EVALUATE 中始终只是解释性输入；
- 注入的 suggester 超时/异常时标记 UNAVAILABLE，原本可接受的情况降级为 NEED_MORE_EVIDENCE；
- 匹配的建议只补充叙述，不改变 ID、target、TaskType、Evidence 或安全结论；
- 默认不调用 LLM，不增加 provider、SDK、凭据或网络调用。

## 4. Proposal 和 Task 转换

`IntentValidationTaskProposal` 包含：

- proposal/candidate/decision/plan/analysis IDs；
- 受限 `task_type`；
- 原 Session 和完整 TaskTarget；
- package/component；
- required Evidence refs、preconditions、validation objective、安全约束；
- 原 Surface/Observation Task IDs；
- 实际 RuntimeTask parameters；
- deterministic runtime_task_id；
- status、failure_reason、result Evidence refs 和截断计数。

Decision 另外保留 `supporting_evidence_refs_truncated`，Proposal 保留 `required_evidence_refs_truncated`。合并 Candidate/Plan Evidence 超过 64 条时，canonical analysis ref 优先保留，其余省略数量显式记录，不让合法分析仅因输出容量失败。

### Observation Proposal

当需要额外投递证据且 Candidate 有唯一 Surface 时生成：

```json
{
  "surface_task_id": "TASK_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "observation_window_seconds": 5.0,
  "include_current_state": true,
  "capture_values": false
}
```

READY 前执行新鲜 TaskValidator preflight，检查 ATTACHED、Frida attachment、精确 PID/process identity 和 Surface 引用。Detached 或 stale attachment 不自动 Attach，不创建 Task/Script。SUBMIT 再次 preflight；已存在的重复 Task 则先复用，避免 detach 后无法查询历史结果。

### Offline Analysis Proposal

参数只来自原 Candidate 的 Surface/Observation IDs，绝不把上一个 Candidate Analysis Task 放进上游列表：

```json
{
  "surface_task_ids": ["TASK_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
  "observation_task_ids": ["TASK_dddddddddddddddddddddddddddddddd"],
  "max_candidates": 64
}
```

使用现有 `refresh=False`，支持 Detach/CLOSED，不创建 Frida Script 或要求进程仍存活。

### Proposal 状态

- READY：仅表示当前受支持的现有任务可提交，不表示验证成功；
- BLOCKED：前置条件、目标、证据或能力不满足；
- SUBMITTED：Task 已提交但未完成评估；
- COMPLETED：真实结果和 canonical Evidence 通过校验；
- FAILED：提交、执行或结果 Evidence 失败；
- CANCELLED：真实 Task 已取消。

`failure_reason` 始终保留提交/执行/证据失败原因。

## 5. 原子幂等与目标绑定

Proposal 和 Runtime Task ID 从 analysis/candidate/plan/TaskType 确定性派生，排除 created_at、preflight 状态和 LLM 文本。

`TaskManager.submit_task_idempotent()` 在现有 lock 内：

1. 同 ID 且 task type、Session、完整 Target、parameters、timeout、metadata 一致，返回最新 TaskResult，不重复执行；
2. 同 ID 但定义不同，抛出 `TASK_ID_PAYLOAD_MISMATCH`；
3. 新 ID 才调用原 `submit_task()`。

普通 `submit_task()` 语义不变。SUBMIT/EVALUATE 携带 selectors 和 proposal_id，可在没有 Proposal 数据库的情况下确定性重建并校验，支持重启后的持久化 Task 复用。

提交前再次检查：

- Candidate ↔ Plan ↔ Proposal ↔ analysis_task_id；
- Session、完整 TaskTarget、package、component；
- Surface/Observation 源 Task 类型、成功状态、Session/Target、canonical Evidence；
- `task://` 只能引用原 analysis/Surface/Observation Task；
- `script://` 只能属于同 Session/Target 的源 Observation execution；
- 不允许跨 Session/Package Evidence、LLM target override 或自定义执行参数。

## 6. Evidence 与 Result Evaluation

`result_evaluation.py` 不直接沿用 Candidate 的结论，而是重新关联实际 TaskResult。

### Task/Proposal 结果

- PENDING/VALIDATING/RUNNING/CANCEL_REQUESTED：SUBMITTED；
- SUCCEEDED：只有非空结果、canonical Task Evidence、实际 Observation Evidence 和正确身份才 COMPLETED；
- FAILED/TIMED_OUT/STOP_UNCONFIRMED：FAILED，保留原始 TaskStatus 和原因；
- CANCELLED：单独映射为 CANCELLED；
- 完成但无结果 body 或 canonical Evidence：FAILED，不宣称成功。

Offline Analysis 还验证新的 `IntentCandidateAnalysisResult` 的 analysis_task_id、Session/Target、选中 Candidate 和 canonical Observation。Observation 还要求完成的 governed Script。

### 事件语义

| 事件 | 来源与含义 |
|---|---|
| PLAN_CREATED | 已生成 Decision/Proposal，不是执行 |
| TASK_SUBMITTED | Task 已进入 TaskManager |
| TASK_STARTED | Task worker 已实际开始 |
| INVOCATION_SENT | 观测到 SENT，不是目标接收 |
| DESTINATION_RECEIVED | 观测到 RECEIVED，不是漏洞 |
| DESTINATION_PROCESSING | 观测到 PROCESSING，不是业务影响 |
| SECURITY_BEHAVIOR_OBSERVED | 仅用于独立安全行为证据，不能由普通 Task 成功推断 |
| BUSINESS_OUTCOME_VERIFIED | 需要独立业务影响证据，本阶段不自动产生 |

Observation payload 必须匹配 source Task ID、Session、package 和 TaskTarget。message Evidence 必须直接存在于 `source.evidence_refs`，且 Observation source、message execution 与 `TaskResult.script_execution_id` 完全一致。Runtime Observation Task 在写入/恢复时把 inline Observation message refs 纳入该顶层集合；Evaluation 不用 Observation 自身构造并集绕过检查。只有同一 `observation_id + evidence_ref` 组合具有有效 matched correlation 时，RECEIVED/PROCESSING 才能设置 `delivery_verified=true`。SENT、CREATED、CURRENT_STATE、缺失/跨 Task/跨 Script Execution 的 message Evidence 或无精确匹配 correlation 都不能验证 delivery；无效 provenance 只保留带 limitation 的原始事件和 canonical refs。

`business_outcome_verified` 永远为 `false`，`security_outcome` 只能为 NOT_EVALUATED 或 INCONCLUSIVE；当前没有独立敏感影响证据时不生成 CONFIRMED。

## 7. Loopback API 与 Hermes

新增：

```text
POST /api/v1/intents/validation/orchestration
```

操作：

- PREPARE：读取 Candidate Analysis 并生成 Decision/Proposal；
- SUBMIT：执行 preflight 和幂等 Task 提交，立即返回，不等待观察窗口；
- EVALUATE：查询真实 TaskResult 并生成 Evaluation，可在 Detach 后调用。

新增 Hermes 工具 `android_orchestrate_intent_validation`，工具总数为 **19**。它只转发 selectors 和可选 suggestion，不接受 target、Evidence refs、task parameters 或 Proposal JSON。两份 Skill 已加入：

```text
Candidate Analysis → PREPARE → 检查 Decision/Proposal
→ 仅 READY 才 SUBMIT → EVALUATE → 原 Task/Script Evidence
```

## 8. 已实现能力与未实现能力

### 已实现

- 读取真实持久化 Candidate Analysis 结果；
- Python 确定性 Decision；
- 两类合法现有 Task Proposal；
- 新鲜 Attachment preflight 和离线 refresh=False；
- TaskManager/Validator/Session/Target/Evidence 复用；
- 原子幂等、并发重复提交防护、失败原因保留；
- Task/Observation/Evidence 全链路关联；
- SENT/RECEIVED/PROCESSING 与业务结果严格分离；
- Loopback API、Hermes Tool、JSON Schema 和 Unit/Integration 覆盖。

### 未实现

- 主动 Intent dispatch、组件启动、Deep Link fuzzing、payload 注入；
- 权限绕过、外部无权限 caller fixture、敏感业务影响验证；
- 可执行 Validation Plan 或 Plan-to-Frida 编译器；
- LLM provider、结构化模型调用、云端 Agent Runtime；
- 新数据库或 Proposal 持久化存储；
- 自动漏洞确认、支付/删除/发布/转账/账号修改或敏感文件访问。

## 9. Exact verification results

### Decision / Orchestration / TaskManager

```bash
uv run pytest tests/unit/test_intent_decision_engine.py \
  tests/unit/test_intent_orchestration.py \
  tests/unit/test_task_manager.py -q
```

结果：**41 passed**。

其中 Decision Engine **10 passed**，Orchestration **20 passed**，TaskManager 其它及原子幂等测试 **11 passed**。覆盖 READY/BLOCKED、错误 ID、LLM 冲突/超时、跨绑定、缺 Evidence、并发重复提交、提交失败、无结果 Evidence 和状态映射。

### Runtime API Integration

```bash
uv run pytest tests/integration/test_runtime_api.py -q
```

结果：**36 passed**。包括真实 FastAPI + TaskManager 的：

- offline PREPARE → SUBMIT → EVALUATE 和重复复用；
- ATTACHED Observation 完成及 detach 后重复复用；
- 默认 UNKNOWN Candidate 不 ACCEPT；
- 原有 Surface/Observation/Candidate/大型批次回归。

### Hermes

```bash
uv run pytest tests/unit/test_hermes_plugin.py -q
```

结果：**46 passed**，注册数为 **19 tools**，两份 Skill 保持一致。

### Full pytest

```bash
uv run pytest -q
```

结果：**478 passed，7 skipped，1 warning**。跳过项均为未配置显式 Live 环境的既有测试，不把 Mock/Integration 当成 Live PASS。

### Static / Schema / Hermes Doctor

```bash
uv run python scripts/export_contracts.py
uv run python -m compileall -q android_runtime hermes scripts tests
node --check tests/unit/intent_observation_harness.cjs
git diff --check
hermes plugins doctor hermes/plugin/android_runtime --ci
```

全部通过。Decision、Proposal、Evaluation、Orchestration request/response 与 Pydantic 模型及 JSON Schema 一致。Hermes Doctor 为 **19 tools、0 hooks**；source update 提示不影响 Doctor 通过。

## 10. Changed files

### 新增

- `android_runtime/intents/decision_models.py`
- `android_runtime/intents/decision_engine.py`
- `android_runtime/intents/orchestration.py`
- `android_runtime/intents/result_evaluation.py`
- `contracts/intent_agent_decision.schema.json`
- `contracts/intent_task_proposal.schema.json`
- `contracts/intent_validation_evaluation.schema.json`
- `contracts/intent_orchestration.schema.json`
- `contracts/intent_orchestration_response.schema.json`
- `tests/unit/test_intent_decision_engine.py`
- `tests/unit/test_intent_orchestration.py`
- `docs/phase3c_intent_orchestration.md`

### 修改

- `android_runtime/service.py`
- `android_runtime/api/app.py`
- `android_runtime/tasks/manager.py`
- `scripts/export_contracts.py`
- `hermes/plugin/android_runtime/tools.py`
- `hermes/plugin/android_runtime/schemas.py`
- `hermes/plugin/android_runtime/plugin.yaml`
- `hermes/plugin/android_runtime/skills/android-runtime-testing/SKILL.md`
- `hermes/skills/android-runtime-testing/SKILL.md`
- `tests/integration/test_runtime_api.py`
- `tests/unit/test_hermes_plugin.py`
- `tests/unit/test_task_manager.py`
- `docs/api.md`
- `docs/testing.md`

没有修改 Task Registry、Discovery、Observation Hooks、Candidate correlation、ScriptExecutor、SessionManager、ADB 或现有 Phase 3A/3B 数据契约。

## 11. Live 状态与已知限制

- 本阶段没有新增 Live 测试，Live 状态为 **NOT RUN**。
- 实际执行过的是现有 Runtime Task 的 Unit/Integration 路径，包括 FastAPI 提交、TaskValidator、TaskManager、离线 Analysis 和 ATTACHED Observation mock；这些不是 Live 设备漏洞验证。
- 生产 Candidate 若 exported/permission/destination 未知，会保守地 NEED_MORE_EVIDENCE 或 BLOCKED，不因 risk_level 或 Task 成功自动执行。
- 离线复核只能评估已有 Evidence，不能证明主动输入校验、权限绕过、外部 caller 或业务影响。
- 旧 Observation/Script 的 inline 限制、message drop 和恢复限制仍会影响可见 Evidence 范围。
- 当前没有主动验证能力；未来能力必须重新经过明确人类授权和独立安全设计，不能借 READY Proposal 绕过。

提交信息：

```text
feat: add Intent validation orchestration
```

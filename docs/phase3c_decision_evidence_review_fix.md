# Phase 3C Review Fix — Decision Consistency & Evidence Provenance

日期：2026-12-10  
分支：`phase-3c-review-decision-evidence`  
基线：`d8fe134`  
状态：**两项 P1 修复及下列本地验证已完成；等待独立 Reviewer 复审，不自行宣布 Phase 3C PASS。**

## 1. 修复范围

本次只修复以下两个问题，没有 redesign Phase 3C，也没有新增 Runtime TaskType、主动 Intent Dispatch、数据库、Agent Framework 或 LLM provider：

1. PREPARE 中的 LLM 分歧可能导致一次性 BLOCKED，而 SUBMIT 丢弃 suggestion 后得到不同授权结果。
2. Observation 的 message Evidence、所属 Task、Script Execution 和 correlation 没有被严格绑定，可能错误验证 delivery 或信任无关 Evidence ref。

SessionManager、TaskManager 原子幂等机制、TaskValidator、ScriptExecutor 和现有 Runtime Task 参数契约保持不变。Phase 3A/3B 的 Hooks、correlation 和 Task 生命周期不变；仅为本修复补齐 Runtime Observation TaskResult 的 message Evidence 集合，并保持 Candidate Analysis 的逐 Observation 输入语义不变。

## 2. Finding 1：Decision 在 PREPARE/SUBMIT/EVALUATE 中不一致

### 根因

原 `_apply_suggestion()` 在 LLM suggestion 与 Python Decision 不同时，会把 Decision 改为 BLOCKED，并把 Proposal 改为 BLOCKED。PREPARE 可以携带 suggestion，而后续 SUBMIT 可以不携带它；于是同一 Candidate/Plan 在 SUBMIT 重新计算时可能恢复 ACCEPT/READY，绕过 PREPARE 的 BLOCKED 表现。

问题的本质是解释性 LLM 输出参与了授权状态计算，并使授权结果依赖某一次请求是否携带 suggestion。

### 修复

`android_runtime/intents/decision_engine.py` 现在把 Python Decision 作为唯一授权来源：

- suggestion 仍通过严格 `IntentDecisionSuggestion` Schema 校验；非法建议直接拒绝。
- 当 suggestion 与 Python Decision 不同时，仅设置 `llm_status=REJECTED`，并把双方分歧及 LLM reasoning 写入解释性 `reasoning`。
- 不再因分歧修改 Python `decision`、Proposal `status`、Target、package/component、TaskType 或 deterministic IDs。
- PREPARE、SUBMIT、EVALUATE 因而对同一持久化 Candidate/Plan 得到相同的确定性授权结果；SUBMIT 是否携带 suggestion 不再改变授权。
- SUBMIT 仍通过原 Orchestrator 重新构建并核对 Proposal；只有会创建新 Runtime Task 的 SUBMIT 才进入提交路径，并且必须再次通过现有 TaskValidator preflight 和 TaskManager。已存在 deterministic Task 的重复 SUBMIT 只做 Python Decision、完整 Task definition 一致性检查和原子幂等复用，不创建新执行，也不要求为了读取历史结果重新 Attach。
- 不接受客户端任意 Proposal JSON；新执行不能绕过 preflight，重复查询也不能借 Detach 后的状态变化创建另一个 Task。
- deterministic `proposal_id/runtime_task_id` 和 TaskManager 原子 compare-and-reuse 保持不变，重复 SUBMIT 不创建第二个 Task。

行为矩阵：

| Python Decision | LLM suggestion | 最终授权结果 |
|---|---|---|
| ACCEPT_FOR_VALIDATION | REJECT | 保持 ACCEPT_FOR_VALIDATION / READY，`llm_status=REJECTED` |
| BLOCKED | ACCEPT_FOR_VALIDATION | 保持 BLOCKED / BLOCKED |
| DEFER | ACCEPT_FOR_VALIDATION | 保持 DEFER / BLOCKED |
| 与 suggestion 相同 | 相同值 | 授权不变，`llm_status=ACCEPTED` |
| 任意 | 非法 Schema | 拒绝输入，不执行 |
| 原本可 ACCEPT | 已配置 provider 超时、异常或返回空值 | 保留原有 fail-closed 降级为 NEED_MORE_EVIDENCE / BLOCKED |

最后一项是 provider 不可用时的保守降级，不是 LLM 建议覆盖 Python 授权；未配置 provider 的正常确定性路径不调用 LLM。

## 3. Finding 2：Observation Evidence provenance 验证不足

### 根因

原实现只要求 TaskResult 中存在某个 Observation Evidence ref，并把 `source.evidence_refs` 与当前 Observation ref 合并到事件中。它没有完整验证：

- message ref 是否属于当前 source Task 的 Evidence 集合；
- message execution 是否等于 `TaskResult.script_execution_id`；
- Observation `source` 是否指向同一个 Script Execution；
- matched correlation 是否同时匹配当前 `observation_id` 和当前精确 message Evidence ref。

仅匹配 observation_id 或持有一个看似合法的 ref，不能证明该 Observation、Script message 和 delivery correlation 来自同一次执行。

### 修复

`android_runtime/intents/result_evaluation.py` 增加以下 fail-closed 关联：

1. **类型化 canonical Evidence**
   - Runtime Observation 必须有 canonical `task://<task-id>/result`。
   - 必须有当前 `script_execution_id` 对应的 `script://<execution-id>/evidence`。
   - 至少一个当前 TaskObservation 的 source 和 message execution 必须指向该 execution。
   - Candidate Analysis 继续验证其 canonical Task Observation、持久化结果和选中 Candidate，不套用 Frida message 规则。

2. **source TaskResult 顶层 Evidence 集合**
   - `observation.evidence_ref in source.evidence_refs` 是必须直接满足的条件；Evaluation 不再用 Observation 自身持有的 ref 构造并集来绕过该检查。
   - Runtime Observation 在 TaskManager 完成写入时，把当前持久化 inline TaskObservations 的 message refs 加入 `TaskResult.evidence_refs`。
   - `TaskManager.get_task()` 刷新或恢复 Script Execution Observations 时执行同样的服务器端归一化，因此 Detach、重启恢复和重复 EVALUATE 仍使用一致的 source Evidence 集合。
   - Candidate Analysis 输入适配层排除当前 execution 的 Task 级 `/message/` refs，再由既有逻辑逐条加入当前 Observation 自己的 message ref，避免把一个 Task 的全部 message refs 重复并入每条 Candidate correlation，保持既有容量和分析行为。
   - correlation 中单独出现的 ref 不会被反向加入 source Evidence 集合。

3. **Task / Script Execution / message 绑定**
   - Observation 必须来自当前 source Task，并继续满足原有 Task ID、Session、package 和完整 TaskTarget 绑定。
   - message ref 必须匹配 `script://EXE_<32 lowercase hex>/message/<index>`。
   - message ref 中的 execution 必须等于 `source.script_execution_id`。
   - `observation.source` 必须等于 `frida://<source.script_execution_id>`。
   - 其他 Task 或其他 Script Execution 的 ref 不能替代当前 message Evidence。

4. **精确 correlation 绑定**
   - 可验证集合由 `(observation_id, evidence_ref)` 对组成，不再只保存 observation_id。
   - correlation 必须是 matched、自身 `delivery_verified=true`，并显式携带同一 observation_id 和精确 message ref。
   - 当前 payload 还必须为 RECEIVED 或 PROCESSING，才能令 Evaluation 的 `delivery_verified=true`。
   - SENT 仍只是 INVOCATION_SENT；不会冒充 DESTINATION_RECEIVED。

5. **无效 provenance 的保守输出**
   - 原始 SENT/RECEIVED/PROCESSING 事件可以保留用于审计，但必须添加 limitation，`delivery_verified=false`。
   - 无效 message ref 不加入该事件的可信 Evidence refs；只保留当前 Task/Script 的 canonical refs。
   - Evaluation 顶层 Evidence refs 也经过过滤：Observation Proposal 只接受当前 Task/Script canonical refs；Candidate Analysis 只接受当前分析声明的 refs 和 canonical Task ref。
   - 无关 Task、其他 execution 或只在 correlation 中出现的 ref 不会进入可信 Evaluation Evidence。

这些检查验证的是本地 governed Task/Script/Observation/Evidence 之间的来源一致性，不把 RECEIVED/PROCESSING 解释为漏洞，也不证明业务影响。`business_outcome_verified` 仍为 `false`，没有独立安全影响证据时结果仍为 NOT_EVALUATED 或 INCONCLUSIVE。

## 4. 回归覆盖

### Decision Engine / Orchestration

- Python ACCEPT + LLM REJECT：PREPARE、SUBMIT、EVALUATE 和重复 SUBMIT 决策一致。
- Python BLOCKED + LLM ACCEPT：不能变为 READY 或执行。
- Python DEFER + LLM ACCEPT：不能变为 READY 或执行。
- 非法、空值和 provider 不可用的既有保守行为保持不变。
- 相同 suggestion 只补充说明，不改变 deterministic IDs。
- PREPARE 后 SUBMIT 再丢弃 suggestion，不改变 Python 授权结果。
- 重复 SUBMIT 复用同一个 Runtime Task，不重复执行。
- Loopback FastAPI + 实际 TaskManager 集成路径覆盖同一一致性场景。

### Evidence provenance

`tests/unit/test_intent_evidence_provenance.py` 覆盖：

1. canonical Task ref 不能授权另一个 Task/execution 的 Observation ref。
2. message ref 不在 `source.evidence_refs` 时不能验证或进入事件可信 refs；测试保留该 Observation 及其合法 correlation pair，仅删除顶层 ref，确保不能用 Observation 自身构造并集绕过。
3. 来自另一个合法格式 Script Execution 的 source/message 被拒绝。
4. correlation observation_id 相同但 message ref 不同，不验证 delivery。
5. correlation 缺少 message Evidence，不验证 delivery。
6. Task、execution、Observation source/message 和 correlation 全部精确匹配时才验证 delivery。
7. 缺失 message Evidence 不能验证 delivery。
8. 无关 Result/Event Evidence refs 被排除。

跨 execution 回归使用合法格式的另一个 `EXE_<32hex>`，确保测试验证的是执行绑定，而不是仅依赖 malformed ID 被拒绝。Runtime API Integration 还先断言正常 TaskResult 的顶层 `evidence_refs` 确实包含当前 message ref，再修改实际 ScriptExecutionRecord 中的 Observation source/ref，验证 TaskManager 刷新 Observation 后仍无法伪造 delivery。既有 80/128 Observation 大容量 Candidate Analysis 回归同时保持通过。

## 5. 最终验证命令与结果

### Focused Unit

```bash
uv run pytest -q \
  tests/unit/test_intent_decision_engine.py \
  tests/unit/test_intent_orchestration.py \
  tests/unit/test_intent_evidence_provenance.py
```

结果：**40 passed**（Decision Engine 11、Orchestration 21、Evidence provenance 8）。

### Runtime API Integration

```bash
uv run pytest -q tests/integration/test_runtime_api.py
```

结果：**38 passed**。

### Full pytest

```bash
uv run pytest -q
```

结果：**490 passed，7 skipped，1 warning**。

7 个 skipped 均为未配置显式授权 Android Live 环境的既有 Live 测试；warning 为 Starlette TestClient 的第三方弃用提示。没有通过删除或放宽旧测试制造通过结果。

### Static / JSON Schema / Hermes

```bash
uv run python scripts/export_contracts.py
uv run python -m compileall -q android_runtime hermes scripts tests
node --check tests/unit/intent_observation_harness.cjs
git diff --check
git diff --exit-code -- contracts
hermes plugins doctor hermes/plugin/android_runtime --ci
```

- Schema export、compileall、Node syntax、`git diff --check` 均通过。
- JSON Schema 导出后 `contracts/` 无差异；Decision、Proposal、Evaluation 和 Orchestration request/response parity 测试通过。本次未修改 Pydantic 数据契约或 Schema。
- Hermes Doctor 通过：**19 tools，0 hooks**。
- Hermes 打印 source update 未完成提示，但 Doctor 自身退出码为 0；未自动修改 Hermes 全局配置或执行 source update。

## 6. 本次修改文件

实现：

- `android_runtime/intents/decision_engine.py`
- `android_runtime/intents/result_evaluation.py`
- `android_runtime/tasks/manager.py`（仅补充 Runtime Observation 的 message Evidence 集合，不改变原子幂等）
- `android_runtime/tasks/handlers.py`（保持 Candidate Analysis 逐 Observation Evidence 输入语义）

测试：

- `tests/unit/test_intent_decision_engine.py`
- `tests/unit/test_intent_orchestration.py`
- `tests/unit/test_intent_evidence_provenance.py`（新增）
- `tests/integration/test_runtime_api.py`

文档：

- `docs/phase3c_intent_orchestration.md`
- `docs/phase3c_decision_evidence_review_fix.md`（新增）

没有修改 ADB、Frida hooks、SessionManager、TaskValidator、Task Registry、ScriptExecutor、Hermes 工具注册或现有 JSON Schema。TaskManager 的原子 compare-and-reuse、锁和幂等提交路径没有改动。

## 7. Live 状态与限制

**本次 Phase 3C Review Fix 没有执行真实 Android Live 测试，Live 状态为 NOT RUN。** 上述结果来自 Unit、Node behavioral harness、FastAPI/TaskManager Integration 和静态检查；没有使用 Mock/Integration 结果冒充 Live PASS，也没有把 Phase 1–3B-2 的历史 Live 结果当成本次 Phase 3C Live Evidence。

本次没有进行主动 Intent dispatch、启动未知组件、权限绕过、Deep Link fuzzing 或支付/删除/转账/发布等业务操作。未来主动验证能力仍需明确的人类授权和独立安全设计。

提交后等待独立 Reviewer 复审，不提前宣布 Phase 3C PASS。

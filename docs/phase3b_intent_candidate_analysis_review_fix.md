# Phase 3B-3 Review Fix — Evidence Capacity, Correlation Ambiguity & Plan Truncation

日期：2026-12-10
分支：`phase-3b-3-review-fix`
Base implementation：`31cb907a2221ce5e6c37cf4fe58d2ec15e0b7fa4`
Review baseline：`bd33c869998a919181852346b62ad640a496cc41`

本次只修复三个独立问题，不重新设计 Candidate Analysis，不增加主动 Intent dispatch、LLM provider、数据库或执行层。

后续 Review Fix 2 见 [`phase3b_intent_candidate_analysis_review_fix_2.md`](phase3b_intent_candidate_analysis_review_fix_2.md)：补充 Surface schemes/hosts/paths/actions/categories 的确定性聚合截断、精确省略计数和 Plan 复核状态。

## 1. Fix A — Evidence and Observation capacity

### 统一容量策略

保留既有 JSON/Pydantic 上限，不为规避错误而删除上限。每个受限引用集合在最终输出前执行确定性截断，并记录精确省略数：

| 集合 | 上限 | 新增元数据 |
|---|---:|---|
| Candidate `observation_ids` | 64 | `observation_ids_truncated` |
| Candidate `evidence_refs` | 64 | `evidence_refs_truncated` |
| Candidate `observation_evidence_refs` | 64 | `observation_evidence_refs_truncated` |
| Candidate `surface_evidence_refs` | 32 | `surface_evidence_refs_truncated` |
| Candidate `route_ids` | 64 | `route_ids_truncated` |
| Observed endpoint `evidence_refs` | 32 | endpoint 自身的 `evidence_refs_truncated` |
| Risk reason `supporting_evidence_refs` | 32 | `supporting_evidence_refs_truncated` |
| Result `evidence_refs` | 64 | `evidence_refs_truncated` |
| Result `limitations` | 64 | `limitations_truncated` |
| Plan `evidence_refs` | 64 | `evidence_refs_truncated` |
| Plan `test_inputs` | 16 | `test_inputs_truncated` |

引用选择顺序为 canonical Task refs、完整 Script Evidence、其它 source refs、message refs；同级保持原始稳定顺序。Observation IDs 使用输入顺序。

Candidate 新增 `observation_task_ids`，并保留 canonical `task://<surface>/result`、`task://<observation>/result`，因此即使 Observation ID 或 message ref 超出 inline 上限，也可以通过来源 Task 的 Observations 查询原始记录，不需要伪造或删除来源。

内部聚合先保留完整引用，最后统一截断。`IntentObservedEndpoint` 不再在第 33 条引用时因 `validate_assignment` 提前失败；32/33/64+ 的批次都能产生合法模型和明确省略计数。每个截断字段都向结果 limitations 添加 Candidate/字段/数量说明。

例如 80 条关联到同一 Candidate 的 Observation：

- `observation_ids_truncated=16`；
- Candidate Evidence 省略 19，Observation Evidence 省略 18；
- 两个 observed endpoint 各省略 50；
- 每个 risk reason 的 supporting refs 省略 51；
- Result 和 Plan Evidence 各省略 20；
- `observation_task_ids` 和 canonical Task refs 仍保留，Task 状态保持可成功分析。

128 条 Observation 也保持有界，Candidate/Result/Plan 的 Evidence 省略数分别为 67/68/68，Plan 输入省略 113，不因模型容量而意外失败。

## 2. Fix B — MATCHED + PARTIAL_MATCH attribution

现在先评估全部 Surface，再决定是否允许唯一关联：

- 只有一个 MATCHED 且其它 Surface 全部 UNMATCHED，才允许附着到唯一 Surface Candidate。
- 一个 MATCHED 加任何 PARTIAL_MATCH、INSUFFICIENT_EVIDENCE 或 AMBIGUOUS 可能性时，生成 Candidate 层 `AMBIGUOUS`，不设置唯一 `intent_surface_id`，不设置 `delivery_verified=true`。
- 多个 MATCHED、多个 PARTIAL_MATCH 仍为 AMBIGUOUS。
- 仅 PARTIAL_MATCH、全部 UNMATCHED、全部 INSUFFICIENT_EVIDENCE 的既有保守语义保留。

新增回归使用真实 Route 字段：第二个 Surface 只改变 `pathPattern`，使 Android PatternMatcher 语义无法由当前关联器完全确认，从而形成 PARTIAL_MATCH；没有放宽既有 correlation 规则。

测试覆盖：

1. MATCHED + PARTIAL_MATCH → AMBIGUOUS、无唯一 Surface ID、delivery=false，保留两个 Surface Task IDs 和 PatternMatcher 原因。
2. MATCHED + UNMATCHED → 允许唯一 MATCHED。
3. MATCHED + MATCHED → AMBIGUOUS。
4. PARTIAL_MATCH + PARTIAL_MATCH → AMBIGUOUS。

## 3. Fix C — Validation Plan input truncation

`test_inputs` 保持最多 16 条，顺序仍为 Surface Route 优先、Observation 随后，截断选择确定且可重复。

新增字段：

- `test_inputs_truncated`：被容量省略的输入数量；
- `test_inputs_unavailable_reasons`：无输入、来源字段不完整、pathPattern/参数声明不可用等原因；
- Plan `evidence_refs_truncated`：Plan Evidence 容量省略数量。

截断会同时进入 Plan 的 `blocked_reasons`/复核理由和 Result limitations。`READY + test_inputs_truncated` 或 `READY + test_inputs_unavailable_reasons` 会被 Pydantic 交叉校验拒绝，因此截断或输入不完整的计划不能宣称完整 READY。

现在可以区分：

- 没有任何 Route/Observation 输入；
- 有输入但 action、URI、categories、extras 或 PatternMatcher 证据不完整；
- 输入达到 16 条容量后被省略，及具体省略数量。

测试覆盖 16 条不截断、17 条省略 1 条、20 条 Route 省略 4 条、Route+Observation 混合顺序、重复运行确定性、Candidate/Plan 引用完整性和 READY 反例。

## 4. Changed files

- `android_runtime/intents/candidate_analysis.py`
- `android_runtime/intents/candidate_models.py`
- `contracts/intent_candidate.schema.json`
- `contracts/intent_risk_assessment.schema.json`
- `contracts/intent_validation_plan.schema.json`
- `contracts/intent_candidate_analysis.schema.json`
- `tests/unit/test_intent_candidate_analysis.py`
- `tests/integration/test_runtime_api.py`
- `docs/phase3b_intent_candidate_analysis_review_fix.md`（本报告）
- `docs/testing.md`
- `docs/phase3b_intent_candidate_analysis.md`（增加 Review Fix 链接）

没有修改 Phase 3B-1 Discovery、Phase 3B-2 Observation Hook、ScriptExecutor、SessionManager、ADB、Hermes 工具数量或主动 Intent 执行路径。

## 5. Exact test results

### Candidate + Runtime API

```bash
uv run pytest tests/unit/test_intent_candidate_analysis.py \
  tests/integration/test_runtime_api.py -q
```

结果：**83 passed**（Candidate 51、Runtime API 32）。

其中包含真实 FastAPI + TaskManager 的 80 条 Observation 分析：Task 为 `SUCCEEDED`，`observation_ids_truncated=16`，保留来源 Task refs，未创建额外 Frida Script。

### Required legacy regressions

```bash
uv run pytest tests/unit/test_intent_observation_models.py \
  tests/unit/test_intent_observation_hooks.py \
  tests/unit/test_intent_models.py \
  tests/unit/test_webview_analysis.py \
  tests/unit/test_phase2_validators.py -q
```

结果：**82 passed**。

### Full pytest

```bash
uv run pytest -q
```

结果：**428 passed，7 skipped，1 warning**。默认跳过均为未配置显式 Live 环境的测试，未以 Mock/Integration 代替 Live PASS。

### Static and JSON Schema

```bash
uv run python scripts/export_contracts.py
uv run python -m compileall -q android_runtime hermes scripts tests
node --check tests/unit/intent_observation_harness.cjs
git diff --check
hermes plugins doctor hermes/plugin/android_runtime --ci
```

全部通过。新增/更新的 Candidate、Risk、Plan、Analysis Schema 与 Pydantic 模型一致，32/33/64+ 输出均满足上限和省略计数字段。Hermes Doctor 保持 **18 tools、0 hooks**；Hermes 的 source update 提示不影响 Doctor 通过。

## 6. Known limitations

- 截断只限制 inline 输出，不会把被省略的 Observation 身份或 Evidence 伪称为完整内联结果；需要通过保留的来源 Task 查询原始 Observations。原始 Task 的 128 条 inline 限制和 Script dropped messages 仍然影响可见范围。
- 省略计数针对去重后的引用集合；同一来源 Task 的 canonical refs 优先保留，原始消息仍可从其来源查询。
- MATCHED/PARTIAL 修复不实现完整 Android resolver 或 PatternMatcher，也不证明外部 caller、业务成功或漏洞影响。
- Plan 仍是不可执行的分析产物，不执行任何主动 Intent 调用或破坏性业务操作。
- 本阶段没有新增 Live 测试；没有新的 Live PASS 声明。

提交信息：

```text
fix: preserve Intent analysis evidence capacity and attribution
```

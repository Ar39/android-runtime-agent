# Phase 3B-3 Review Fix 2 — Surface Aggregation Capacity

日期：2026-12-10
分支：`phase-3b-3-surface-capacity`
Previous feature：`31cb907a2221ce5e6c37cf4fe58d2ec15e0b7fa4`
Previous review fix：`a4c32ba62acc65fdb84cc57e69e45bd7c64aa0be`
Review baseline：`f39c6b3dfbef4c3e3286e8f80efa9ebc720fd3f0`

本次只修复 Surface 聚合维度超出模型容量的问题，不重构 Candidate Analysis，不增加主动 Intent dispatch 或执行层。

## 1. Root cause

`_new_surface_work()` 将一个 Component 的所有 `IntentFilter` 和 `DeepLinkRoute` 聚合成 schemes、hosts、paths、actions、categories。虽然聚合时进行了去重，但没有按 `IntentSecurityCandidate` 的容量截断和计数。

因此，当一个 Component 有超过 32 个唯一 paths 时，直到 `_finalize()` 的 `IntentSecurityCandidate.model_validate()` 才触发 `max_length` 校验错误，整个 Candidate Analysis Task 失败。`IntentDiscoveryResult.deep_links` 支持最多 1024 条 Route，该输入条件真实可达。

## 2. Deterministic bounded aggregation

在 finalize 输出前复用已有的 `_truncate_candidate_field()`：

1. 先按原始 Filter/Route 发现顺序去重；
2. 保持去重后的稳定顺序；
3. 按模型上限保留前缀；
4. 记录去重后实际省略数量；
5. 为每个字段生成带 Candidate ID、字段名和省略数量的 limitation。

新增字段：

| 聚合字段 | 保留上限 | 新增计数 |
|---|---:|---|
| schemes | 16 | `schemes_truncated` |
| hosts | 32 | `hosts_truncated` |
| paths | 32 | `paths_truncated` |
| actions | 32 | `actions_truncated` |
| categories | 32 | `categories_truncated` |

没有删除或提高任何 `max_length` 限制。Observation-only 的 `null` 维度仍保持未知，不会被转换为空集合。

同时检查了其它多 Surface 聚合字段：`route_ids`、Evidence/Observation refs、match/mismatch/missing reasons 已有上一轮容量处理；Surface/Observation Task ID 列表受输入参数上限约束。本次未扩大修复范围。

## 3. Plan review requirement

只要任一 Surface 维度有省略，Plan 就会：

- 在复核理由中列出被截断的字段；
- 在 `test_inputs_unavailable_reasons` 中明确 Surface 信息不完整；
- 保持 `NEEDS_REVIEW` 或 `BLOCKED`，不能因其它条件满足而静默生成 `READY`。

因此，截断后的值列表不会被误认为完整 Surface 覆盖。

## 4. Regression coverage

新增 11 个 Candidate 单元场景：

- 16/17 schemes；
- 32/33 hosts；
- 32/33 paths；
- 32/33 actions；
- 32/33 categories；
- 多字段同时超限，并包含重复值以验证去重后的精确计数。

每个边界均验证：

- 分析成功而非模型校验失败；
- 保留值不超过模型上限且无重复；
- 省略数精确；
- 重复执行结果确定；
- limitations 指向具体字段；
- 未截断时可以 READY，截断后不得 READY。

测试 fixture 使用合法的 `IntentComponent`、`IntentFilter`、`DeepLinkRoute` 和 `IntentDiscoveryResult`，通过多个合法 Filter 构造聚合超限，没有绕过 Pydantic 制造无效对象。

另增加真实 FastAPI + TaskManager Integration：两个合法 Filter 共形成 33 个 paths，Discovery 和 Candidate Analysis 均为 `SUCCEEDED`，最终 `paths_truncated=1`，Plan 不是 READY，未创建 Frida Script。

上一轮 32/33/80/128 Observation 容量测试、MATCHED+PARTIAL 歧义测试和 Plan 输入截断测试均保留并通过。

## 5. Changed files

- `android_runtime/intents/candidate_models.py`
- `android_runtime/intents/candidate_analysis.py`
- `contracts/intent_candidate.schema.json`
- `contracts/intent_candidate_analysis.schema.json`
- `tests/unit/test_intent_candidate_analysis.py`
- `tests/integration/test_runtime_api.py`
- `docs/phase3b_intent_candidate_analysis_review_fix_2.md`（本报告）
- `docs/phase3b_intent_candidate_analysis_review_fix.md`（增加后续链接）
- `docs/phase3b_intent_candidate_analysis.md`（增加后续链接）
- `docs/testing.md`

未修改 Phase 3B-1 Discovery、Phase 3B-2 Observation Hook、ScriptExecutor、SessionManager、ADB、Hermes 工具数量或主动 Intent dispatch 行为。

## 6. Exact validation results

### Candidate unit

```bash
uv run pytest tests/unit/test_intent_candidate_analysis.py -q
```

结果：**62 passed**。

### Runtime API Integration

```bash
uv run pytest tests/integration/test_runtime_api.py -q
```

结果：**33 passed**。

### Full pytest

```bash
uv run pytest -q
```

结果：**440 passed，7 skipped，1 warning**。跳过项均为未配置显式 Live 环境的既有测试；没有使用 Mock 或 Integration 结果宣称 Live PASS。

### Static / Schema / Hermes

```bash
uv run python scripts/export_contracts.py
uv run python -m compileall -q android_runtime hermes scripts tests
git diff --check
hermes plugins doctor hermes/plugin/android_runtime --ci
```

全部通过。`intent_candidate.schema.json` 和 `intent_candidate_analysis.schema.json` 与更新后的 Pydantic 模型一致；原有其它 Schema 语义不变。Hermes Doctor 保持 **18 tools、0 hooks**；source update 提示不影响 Doctor 通过。

## 7. Known limitations

- 截断仅发生在 Candidate 的派生展示字段，原始 Surface Task 仍是完整声明证据来源；省略值不代表不存在，也不代表完整覆盖。
- 省略计数针对去重后的值，原始声明中的重复项不会重复计数。
- 本修复不实现 Android resolver/PatternMatcher 的完整语义，不证明外部 caller、业务成功或漏洞影响。
- 没有新增 Live 测试或主动 Intent 执行；本修复不声明 Live PASS。
- 阶段实现提交给独立 Reviewer 审查，不自行宣布 Phase 3B-3 验收通过。

提交信息：

```text
fix: bound aggregated Intent Surface dimensions
```

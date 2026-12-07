# Phase 2 Review Fix — Script Recovery & Cancellation Race

日期：2026-12-07
分支：`phase-2-review-recovery-cancellation`

本报告仅记录两个小范围可靠性修复，不改变 Phase 1 Session 生命周期、Phase 2 Task Contract、Frida 17 Bridge 或 Hermes Plugin API。

## 1. 两个问题的复现过程

### Runtime Restart 查询丢失

1. 创建并运行 `FRIDA_SCRIPT_EXECUTE` Task，确认 Task JSON 和 Script Evidence 已持久化。
2. 不停止旧 Frida Script，创建全新的 TaskManager 和 ScriptExecutor 模拟 Python Runtime 重启。
3. Task Result 按原有逻辑恢复为 `STOP_UNCONFIRMED` 且 `operation_may_still_be_running=true`。
4. 修复前查询 Execution 抛出：

```text
SCRIPT_EXECUTION_NOT_FOUND: The Script execution does not exist
```

### Script 创建前取消

1. 用 `threading.Event` 将 Worker 暂停在 `VALIDATING`，此时 Execution Record 尚未创建。
2. 调用 `cancel_task()`，其设置 cancel_event 后立即调用 `stop_execution(execution_id)`。
3. 修复前取消 API 抛出：

```text
SCRIPT_EXECUTION_NOT_FOUND: The Script execution does not exist
```

## 2. 根因

- `TaskManager.get_script_execution()` 的内存缺失回退只接受 PENDING/VALIDATING/RUNNING/CANCEL_REQUESTED/TIMED_OUT，遗漏恢复后的 STOP_UNCONFIRMED，也没有从 Evidence 重建记录的路径。
- 取消入口把 Execution Record 尚未创建误当成目标不存在，未区分“尚未创建”和“需要卸载”。
- Worker 在 Executor 前拦截取消时产生 FAILED 而非 STOPPED；卸载失败后的重试在 Worker 已结束时可能停留于 CANCEL_REQUESTED。

## 3. 修改文件

- `android_runtime/scripts/executor.py`
- `android_runtime/scripts/evidence.py`
- `android_runtime/scripts/models.py`
- `android_runtime/tasks/manager.py`
- `tests/unit/test_phase2_review_recovery_cancellation.py`（新增）
- `docs/phase2.md`
- `docs/testing.md`
- `docs/phase2_review_fix.md`（本报告）

## 4. 修复方案

### 查询恢复

- 新增 query-only `recover_execution()`，从持久化 Task 和 Evidence 重建 Execution。
- 保留 execution/script/Task/Session IDs、目标身份、原始和执行 hash、validation、消息及错误。
- 恢复状态固定为 `SCRIPT_STOP_UNCONFIRMED` 且 `operation_may_still_be_running=true`，完成时间保持 `null`。
- 有效 Evidence 会更新为本地恢复状态；缺失/损坏 Evidence 返回 `SCRIPT_EVIDENCE_UNAVAILABLE`，不覆盖损坏原件。
- 内部 `recovered=true` 标记表示没有原 Frida Handle；停止请求不会调用未知远端 unload。
- Evidence 增加可选 message/output/stop 字段，以兼容旧文件并改善恢复保真度。

### 取消竞态

- 新增 `cancel_execution()`：记录不存在时返回可接受的 pre-creation 状态，由 cancel_event 阻止后续 create/Load；已停止时幂等返回。
- Executor 接收明确取消终态：普通取消为 `SCRIPT_STOPPED`，超时为 `SCRIPT_TIMED_OUT`。
- 创建后、Load 前取消会卸载已创建 Script；运行中取消等待真实 unload；失败保持 STOP_UNCONFIRMED 并允许重试。
- Task 状态同步在 Worker 已结束后仍能处理停止重试，不再停留于 CANCEL_REQUESTED。
- FRIDA_SCRIPT_STOP 继续绕过普通 Session 执行冲突锁，其余同 Session 普通 Task 仍串行，不同 Session 仍并行。

## 5. 新增测试

新增 7 个测试场景：

1. Runtime 重启且 Evidence 完整：恢复 Task/Execution/Evidence、ID/hash/target/validation/messages，无虚假 Handle。
2. Runtime 重启且 Evidence 缺失：保守 STOP_UNCONFIRMED 和 `SCRIPT_EVIDENCE_UNAVAILABLE`。
3. Runtime 重启且 Evidence 损坏：同上，不覆盖损坏文件。
4. Scenario A：VALIDATING 暂停时取消，恢复 Worker 后 Script 从未创建/Load，最终 CANCELLED。
5. Scenario B：Script 已创建未 Load 时取消，确认清理且未 Load。
6. Scenario C/E：运行中取消并实际 unload，重复取消幂等且只 unload 一次。
7. Scenario D：unload 失败保持 STOP_UNCONFIRMED，清除故障后重试成功。

所有并发场景使用真实线程和 Event 控制，不使用纯顺序 Mock 模拟竞态。

## 6. 完整测试结果

| 验证 | 总数 | 通过 | 失败 | 跳过 |
|---|---:|---:|---:|---:|
| Unit Tests | 172 | 172 | 0 | 0 |
| Integration Tests | 18 | 18 | 0 | 0 |
| 默认完整 Pytest | 193 | 190 | 0 | 3 个 Live 未配置时跳过 |
| Hermes Plugin Doctor | 1 | 1 | 0 | 16 tools / 0 hooks |
| 环境检查（9 项） | 9 | 9 | 0 | overall PASS |

同时通过：

- `uv run python -m compileall -q android_runtime hermes scripts`
- `uv run python scripts/export_contracts.py`
- `git diff --check`

唯一警告仍为 FastAPI TestClient 的第三方 httpx 弃用提示，不是测试失败。

## 7. Live Test 结果

授权设备：Pixel 4 XL / Android 13，serial 脱敏为 `9B07…05TL`。

| 场景 | 结果 |
|---|---|
| Phase 1 Session/Attach/Observation/Detach | 1/1 PASS |
| Phase 2 动态 Java Hook（String.length 返回值） | 1/1 PASS |
| Phase 2 动态 Native Hook（getpid 消息） | 1/1 PASS |

Live 合计 3/3 PASS；未使用 Mock 结果代替真实设备结果。证据位于 `artifacts/review_recovery_phase1_live.json`、`phase2_java_hook_evidence.json`、`phase2_native_hook_evidence.json`。

## 8. Git Diff 摘要

本次变更为 4 个 Runtime 文件、1 个新测试文件和 3 个文档文件，未修改 Session 状态机、Task Type Registry、Frida 17 Bridge、Hermes Tool Schema 或公开 API 路由。

提交前检查包括 staged diff whitespace、敏感信息、真实 serial、完整测试和 Live 证据。`.runtime/` 与 `artifacts/` 继续 Git 忽略。

## 9. 尚存风险

1. 恢复只能证明本地持久化状态，无法证明远端 Frida Script 的真实状态；重启后仍必须保持 STOP_UNCONFIRMED，不能自动卸载或伪造停止。
2. Evidence 每 5 条消息检查点一次，硬崩溃可能丢失最后不足一个检查点的消息；恢复不会伪造这些未持久化内容。
3. Evidence 缺失/损坏时只能依据 Task 重建保守状态，原 validation/messages 可能不可用，并通过明确错误披露。
4. 原生 create/load 调用本身不一定可中断；取消可能需要等待调用返回后才能 unload，但最终状态仍以真实结果为准。
5. 恢复后的 STOP_UNCONFIRMED 没有本地 Worker，调用 `wait_task()` 仍可能等待超时；直接状态/Evidence 查询是恢复后的正确查询方式。

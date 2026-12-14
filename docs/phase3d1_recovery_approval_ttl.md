# Phase 3D-1 Recovery Fix — Trusted Operator Approval 与授权 TTL

日期：2026-12-11
分支：`phase-3d-1-recovery-approval-ttl`

本次只修复 Phase 3D-1 的两个安全问题：调用方可以自我声明人工审批，以及 ACTIVE_VALIDATION 授权没有最大有效期。没有新增 Intent Dispatch、Deep Link 触发、任意 Frida Script、业务状态修改、破坏性操作或漏洞确认逻辑。

## 1. Trusted Operator Approval 调用链

```text
Hermes / ordinary local API caller
  → POST /active-validations/{id}/approval-request
  → ActiveValidationEngine derives the authoritative approval context
  → non-secret ActiveApprovalRequestView (never a Token)
  → human reviews the same context in the Runtime controlling TTY
  → TrustedOperatorConsole.approve(APR_...)
  → exact request-specific interactive confirmation
  → secrets.token_urlsafe(32)
  → Runtime displays the raw Token only on that TTY
  → caller submits the Token to /authorize
  → ActiveValidationStore atomically consumes its digest
  → trusted ActiveAuthorization + process-local ConsumedApprovalGrant
  → TaskValidator preflight
  → TaskManager worker verifies the same consumed grant again
  → existing governed ScriptExecutor / Evidence chain
```

普通审批请求只包含 `expires_at`。Target、Session、Candidate、Plan、Capability、Script Hash 和其他绑定均由 Python 从当前 Validation 派生。`ActiveAuthorizationRequest.approval_token` 是 43 字符的 `SecretStr`，不会出现在 repr 或序列化模型中。

旧 `confirmation` 和 `approval_reference` 仅为兼容输入：它们不参与信任决策，不能替代 Token。新授权中的 reference 是服务端 `APR_...` 请求 ID，provenance 是 `TRUSTED_OPERATOR_CONSOLE`。

## 2. Token 生成、绑定、消费与秘密卫生

- Token 只能由 Runtime 进程内的 `TrustedOperatorConsole` 在明确 TTY 确认后生成，使用 `secrets.token_urlsafe(32)`。
- Store 不保存原始 Token，只保存域分隔 SHA-256 digest、不可变审批上下文、签发/过期/消费状态。
- 审批上下文绑定 Validation、Analysis、Candidate、Plan、Session、固定 ACTIVE_VALIDATION level、Capability 集合、完整 TaskTarget、device/package/process/PID/process identity、Script Hash 和 UTC expiry。`target_hash` 由完整 Target 派生，不接受客户端 target ID。
- 同一 Validation 同时只有一个有效审批请求；相同请求幂等返回同一公开视图，冲突请求拒绝。一个请求只能签发一个 Token。
- Token 先以 `PENDING_DELIVERY` 登记，TTY 写入成功后才激活。写入失败或控制台关闭时，未交付 Token 被吊销。
- Token 消费、Validation 状态转换、JSON 持久化和 consumed-grant 安装位于同一进程内 `RLock` 临界区。并发消费只有一个成功。
- 写盘失败时 Token 保持 burned，不安装授权或 grant；调用方必须重新申请审批。错误上下文的提交不会误烧 Token，之后可在正确上下文使用。
- 普通 `store.save()` 不能新增、替换或删除授权。状态、取消和 Evidence 更新必须保持授权值不变，避免陈旧副本覆盖已提交授权。
- Worker 不重新接受 Token，而是验证 authorization ID 对应的进程内 consumed grant、完整上下文、时间和 Capability。持久化的 provenance 字符串本身不足以获得执行资格。
- 原始 Token 不进入 Validation/Task JSON、Evidence、Observation、Task metadata 或仓库普通日志。

## 3. 最大授权 TTL

集中常量：`MAX_ACTIVE_VALIDATION_TTL_SECONDS = 600`。

- 审批请求、Token 签发和授权消费均使用 UTC aware datetime，拒绝 naive、缺失、非法、零/负数、已过期和超过 600 秒的窗口；恰好 600 秒允许。
- 保留原有 `>0.1s` 最短可执行窗口。
- `created_at` 是消费时的服务端签发时间。submit/preflight/Worker 验证 `created_at < expires_at` 且原始总时长不超过 600 秒，不只检查当前剩余时间。
- `execution_timeout=min(policy.max_execution_time, remaining)`。Worker 只有在完整 Task timeout 仍能落入剩余授权窗口时才启动。
- 同一 Validation 只有一次授权，重复 authorize 或重复 Token 不能延长原窗口。

## 4. 信任边界与部署限制

Python Runtime Engine 是最终安全决策主体。Hermes 可以请求审批和转发人类提供的 Token，但没有生成、批准或免除审批的工具。`localhost`、loopback、隐藏路径、`operator_approved`、confirmation 和 approval reference 都不是人类身份凭证。

可信入口是 **Runtime 进程自己的 controlling TTY**。没有 TTY 或 TTY 不可信时，普通 Runtime 功能可以继续，Active Validation 审批返回 `ACTIVE_OPERATOR_APPROVAL_UNAVAILABLE` 并 fail closed。独立 ASGI `app` 使用 lazy 构造且没有控制台；正式 `android-runtime` CLI 将控制台连接到实际 served service/store。

原子保证只覆盖**一个进程、一个 RuntimeService、一个 ActiveValidationStore**。不支持多 Uvicorn worker、多 RuntimeService 或多进程共享一个 state dir；进程内锁不解决跨进程共享状态。

TTY 是独立 Operator 通道，不是密码学人类身份认证。同 OS 用户/终端会话是信任边界；已取得同账户任意代码执行能力的进程不在此机制可防御范围内。终端 scrollback/录屏和外部 Hermes transcript 是否记录工具参数不受本仓库控制。严格避免外部 transcript 时，应由 Operator 通过独立本地 API 客户端提交 Token。

## 5. 旧记录与重启

| 场景 | 行为 |
|---|---|
| Legacy PENDING，无授权 | 可以重新申请可信审批 |
| Legacy AUTHORIZED / 自我声明授权 | 可恢复查询，但 provenance 不可信，禁止执行；需要新的 Validation |
| 新 AUTHORIZED，Runtime 重启 | 进程内 consumed grant 不存在，禁止执行；持久化 provenance 不足以恢复执行资格 |
| 未消费 Token / 审批请求，Runtime 重启 | 进程内注册表为空，全部失效；必须重新请求并审批 |
| 已消费 Token 重放 | 拒绝，不论 Runtime 是否重启 |
| 历史 terminal / Evidence 记录 | 保留原始审计结果，不 retroactively 改写 security outcome |
| READY/RUNNING 状态恢复 | 沿用既有 TaskManager/Session 恢复和 STOP_UNCONFIRMED 规则，不恢复新的执行资格 |

重启不能 retroactively 停止已经在设备侧运行的工作；既有 `operation_may_still_be_running` 和停止不确定性语义保持不变。

## 6. 安全边界结论

1. 普通 Agent 不能生成有效 Token；它只能生成非秘密审批请求或转发可信入口已签发的 Token。
2. 普通 localhost API 调用不能通过 confirmation、reference、`operator_approved` 或路径伪造审批。
3. Token 不能重复消费；同一 Store 内并发消费只有一个成功。
4. Token 不能跨 Validation、Target、Session、Candidate、Plan、Capability、Script Hash 或 expiry 使用。
5. Worker 执行前重新检查原始 TTL、当前 expiry、完整 Task 窗口和 consumed grant；无有效 grant 时不执行。
6. 并发保证覆盖单进程单 Store，不覆盖多进程。
7. Runtime 重启后未消费 Token 全部失效；已持久化授权在没有进程内 grant 时也不能执行。

## 7. 复审后续修复（2026-12-14）

独立复审后进一步收紧了以下边界：

- **失败审批不污染 Validation**：过去 expiry、伪造/错误/跨上下文 Token、DESTRUCTIVE 或低级别授权均只返回错误，不把 Pending Validation 写成 EXPIRED 或 REJECTED。过期 Token 仅更新进程内 Token/request 状态，Operator 可以重新审批。已有有效授权后的 submit/Worker 过期处理保持原语义。
- **错误顺序与控制台竞态**：审批请求先解析记录和绑定，再在同一 Store 锁内检查 PENDING 状态、控制台连接、expiry 和上下文。未知 ID 为 404，非 Pending 为 409，控制台断开为 503；不会在控制台断开后创建 stranded request。
- **Plan/Artifact 重验**：create/issue/activate/consume 均调用 Engine 安装的 Candidate/Plan/Artifact guard，避免在绑定已失效时交付或燃烧 Token。Worker 最终检查不变。
- **并发初始化与生命周期冲突**：lazy ASGI 首次构造由模块锁保护。普通 `save()` 的授权不可变保护不变；合法 cancel/status 遇到陈旧副本冲突时重新加载并最多重试一次，不合并陈旧授权。
- **控制台 I/O**：真实 fd 使用 raw 逐字节读取，避免 buffered reader 与 select 不一致；支持 raw/non-canonical TTY，超长行丢弃整行。写入有 5 秒上限并响应关闭，失败或超时立即吊销未交付 Token。线程启动失败回滚 attach 并允许 headless Runtime 继续运行。
- **Operator revoke**：控制台新增 `revoke APR_...`，可撤销 pending/issuing/issued-but-unconsumed 请求及 Token，并允许新的审批。consumed grant 不可撤销；没有 HTTP 撤销入口。
- **输入契约**：Token 空白填充和换行被明确拒绝；Hermes expiry 只接受带时区的扩展日期时间格式，basic/week date 不再通过工具层预检。

控制台退出、TTY EOF 或 ssh 断开后，审批保持不可用，直到 Runtime 重启并重新附加可信控制台。已经交付且未消费/未撤销的 Token 在控制台断开后仍按其原 expiry 有效；如需阻止后续消费，Operator 必须先执行 revoke。时钟回拨导致签发时间落在当前时间之后时，Token/grant 继续 fail closed，可能暂时不可用；不会钳制时间戳、改用 monotonic expiry 或放宽原始 TTL 检查来规避该限制。

## 8. 验证

专项测试使用真实 FastAPI、Engine、Store、TaskValidator、TaskManager、ScriptExecutor 和确定性 Frida fake，并使用 OS pseudo-terminal 驱动实际 OperatorConsole。没有使用恒真的 `is_human_approved()` mock。

```bash
uv run pytest -q \
  tests/unit/test_active_validation_contracts.py \
  tests/unit/test_active_validation_hermes.py \
  tests/unit/test_operator_console_wiring.py \
  tests/integration/test_active_validation_api.py \
  tests/integration/test_active_validation_governance.py \
  tests/integration/test_active_validation_evidence.py \
  tests/integration/test_active_validation_operator_approval.py \
  tests/integration/test_active_validation_recovery_ttl.py
  tests/integration/test_active_validation_review_followup.py
  tests/integration/test_operator_console_lifecycle.py
uv run python scripts/export_contracts.py
uv run python -m compileall -q android_runtime hermes scripts tests
uv run pytest -q
hermes plugins doctor hermes/plugin/android_runtime --ci
```

本次实际结果：

- Active Validation + Recovery focused：**112 passed，1 warning**。
- Phase 3A focused regression：**90 passed，1 warning**。
- Phase 3B focused regression：**269 passed，1 warning**。
- Phase 3C focused regression：**135 passed，1 warning**。
- 全量 pytest：**602 passed，7 skipped，1 warning**。7 个 skipped 均为未配置显式授权 Android Live 环境的既有 Live 测试；warning 为 Starlette TestClient 第三方弃用提示。
- Pydantic/JSON Schema parity（含新增 approval request/view）通过；重复运行契约导出后 diff 哈希不变。
- `compileall`、两个 Node harness 的 `node --check`、`git diff --check` 均通过。
- Hermes Doctor：discovery/import/registration 通过，**25 tools，0 hooks**。Hermes 另提示 source update 未完成；未运行 update、未修改全局配置，不影响 Doctor 退出码。

PTY/mocked 全链路结果不是 Android 真机 Active Validation Live PASS；本修复没有运行真机 Active Validation。

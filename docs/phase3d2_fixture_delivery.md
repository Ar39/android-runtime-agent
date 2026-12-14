# Phase 3D-2 实施与验证报告：私有夹具投递

2026-12-14；基线 `main` / `18052991319a575640e37e5da083a233b36258d6`，开始时工作区干净，祖先检查成功。交付范围为项目自有、同进程夹具的单次投递与证据判定。自动化回归通过，**不宣称真机验收通过或支持任意 Android 应用**。

## 链路和可信边界

1. 原有 Package Manager Discovery、Phase 3B-2 被动观察与 Candidate Analysis 生成持久化结果。仅唯一匹配且已观察到投递、没有截断、没有额外输入的两个固定 Activity 可生成 `SAME_PROCESS_FIXTURE_ONLY` 计划。未知 exported 和权限仍是未知，不将它们解释为公开或无权限。该计划只用于同进程自测；真正发送前夹具检查组件未导出、同 UID、同进程且无额外权限。其他目标保留原有计划规则。Phase 3C 不自动执行计划。
2. `android_prepare_active_validation` 只需 `analysis_task_id`、`candidate_id`、`validation_plan_id` 和 `validation_type=INTENT_DELIVERY_PROBE`。Python 从持久化分析重新解析，不接收自定义 component、action、URI、MIME、extras、脚本或 Shell。一次、零重试、最多 5 秒，禁止网络和文件访问。两条路由均为显式 `VIEW` + `DEFAULT`：`org.example.runtimefixture.EchoActivity` 不带 URI；`org.example.runtimefixture.LinkActivity` 只带 `fixture://local.invalid/echo`。唯一额外输入是服务器生成的 `DSP_` 加 32 位十六进制关联 ID。分配 ID 不表示已发送。
3. `android_request_active_validation_approval` → 原 controlling-TTY 查看目标、路由及工件并明确批准 → `android_authorize_active_validation` 转交一次性 Token、相同到期时间和唯一能力。上下文哈希覆盖 Intent、Candidate/Plan 内容摘要、策略及原有目标、会话和脚本绑定。TTL 最多 600 秒；进程重启不恢复 Grant。请求自报的审批声明不能替代 Token。
4. `android_submit_active_validation` 走原 TaskManager 的确定性任务、会话及 PID 互斥、Worker 复验、ScriptExecutor 加载前复验。只加载重新生成后逐字匹配的工件，调用夹具的固定 `SelfTest.runOnce`，不使用 ADB 写操作。普通 Task API 不接受主动标记；夹具进程拒绝普通自定义 Frida 任务。其他应用的旧版动态脚本机制不因此变成沙箱，不能以本次测试宣称任意 JavaScript 都是安全的。
5. `android_get_active_validation_status` 同时返回状态和结果。`android_cancel_active_validation` 可取消；已发生的投递不回滚。Prepare/授权输入被拒时返回结构化 HTTP 错误，不创建投递，已有未授权记录可继续等待合法批准。已授权后提交预检失败则为 `REJECTED` / `BLOCKED`。Worker 拒绝可有失败审计记录，但没有投递消息。

## 如何读结果

- `execution` 复用 validation/task/execution ID、device/session、`started_at`、`finished_at`、`failure_reason`、`evidence_refs` 和 `observation_refs`。`execution.intent` 含 candidate、plan、目标摘要、PID、组件、路由、dispatch ID、投递与回调状态。原始消息见 `runtime_result.observations` 和对应 Script Evidence。时间采用 Runtime 接收消息时记录的 UTC 时间，不是设备时钟测量。
- `PREPARED → AUTHORIZED → SUBMITTED` 仅描述准备、授权及提交。`SENT` 只表示夹具的发送调用返回。`RECEIVED` 需要 Activity 的关联事件，`PROCESSING` 需要进入输入检查，`HANDLED` 需要检查成功返回。阶段必须顺序连续，单独一个后续标记不提升结论。原始消息与 Task Observation、执行来源、脚本/执行摘要、完整目标及引用不匹配时不接纳相应事件。
- `COMPLETED` 表示探针完成，不表示目标已接收。只有发送证据时为 `SENT` + `INSUFFICIENT_EVIDENCE`。若发送后超时或取消，保留 `SENT`，分别查 `task_status=TIMED_OUT` 或 `CANCELLED`；无投递证据时不声称一定没有发生底层调用。`security_outcome=NOT_EVALUATED`、`business_outcome_verified=false`，不生成漏洞 Finding。

## 实测记录

| 分组 | 实际命令 | 结果 |
| --- | --- | --- |
| 契约生成 | `.venv/bin/python scripts/export_contracts.py` | 已生成并通过 schema parity 测试 |
| Unit | `.venv/bin/pytest -q tests/unit --tb=short` | 509 passed，0 skipped |
| Integration | `.venv/bin/pytest -q tests/integration --tb=short` | 188 passed，0 skipped，1 个 Starlette TestClient 弃用警告 |
| 文档后复测 | `.venv/bin/pytest -q tests/unit/test_active_validation_hermes.py tests/unit/test_hermes_plugin.py --tb=short` | 67 passed，已计入 Unit |
| 静态检查 | `.venv/bin/python -m compileall -q android_runtime hermes`、`git diff --check` | 通过 |
| 夹具静态检查 | `.venv/bin/python -` 内联解析 Manifest 并对两种工件分别执行 `node --check -` | 清单匹配，1735 / 1753 字节，语法通过；没有执行 Android API |
| Live | 未运行 | 无指定授权设备、已安装夹具与真实回调证据；没有把 passive Live 用例计作本次主动验收 |

新增 17 项 Unit、78 项 Integration，均已执行。集成使用模拟 ADB/Frida 和测试 TTY，运行真实 Python API、分析、审批存储、任务调度与证据评估。覆盖两种投递的四层结果、并发/重复提交、授权上下文与重启、目标变化、队列取消、发送后取消/超时、脚本异常、跳级和跨任务消息、候选及工件篡改、通用工具拒绝。仅执行自动化，不含真实 Android 进程。开发中先发现导出契约过期、同名测试收集冲突以及 5 个加载前拒绝误标 `FAILED`；均已修复并全量重跑。中间定向运行不重复计入 697 项总数。

## 尚未验证与限制

`tests/fixtures/intent/` 提供 Java 和 Manifest 源码，不含 APK 或构建工程。Android SDK 未配置，未编译、签名、安装或运行夹具；未编写独立的主动 Live 自动化用例。未运行 `tests/live`。不支持 Implicit Intent、其他包、任意输入变形、外部服务或真实业务操作。需要可信安装的自有夹具，未校验 APK 签名。不同系统的 Package Manager 文本格式、Frida Java Bridge / 类加载器及回调可见性仍需真机验证。没有精确解析声明或没有匹配的被动观察时停止，不手改证据使计划就绪。

真机验收需要操作者在隔离测试设备安装可信夹具，保持 `SelfTest` 前台。对指定 Session 做发现，并在被动观察窗口内手动点击对应 sample（`capture_values=true`，不采集当前状态），再选匹配的 Candidate 和 READY Plan。核实无审批的提交失败；经真实 TTY 批准后核实单次投递、目标 Activity 事件、同一 dispatch/validation 证据链和重复提交不再投递。两条路由应分别批准、分别留证。

## 文件清单

新增：

- `android_runtime/active/delivery.py`、`android_runtime/intents/fixture.py`
- `tests/fixtures/intent/AndroidManifest.xml`、`tests/fixtures/intent/SelfTest.java`、`tests/fixtures/intent/EchoActivity.java`、`tests/fixtures/intent/LinkActivity.java`
- `tests/unit/test_fixture_delivery_contracts.py`、`tests/integration/test_fixture_delivery.py`、`docs/phase3d2_fixture_delivery.md`

修改：

- `android_runtime/active/approval.py`、`android_runtime/active/engine.py`、`android_runtime/active/models.py`、`android_runtime/active/store.py`
- `android_runtime/api/app.py`、`android_runtime/intents/candidate_analysis.py`、`android_runtime/scripts/executor.py`、`android_runtime/tasks/manager.py`、`android_runtime/tasks/validator.py`
- `contracts/active_authorization.schema.json`、`contracts/active_execution_policy.schema.json`、`contracts/active_script_artifact.schema.json`、`contracts/active_validation.schema.json`、`contracts/active_validation_approval_request_view.schema.json`、`contracts/active_validation_authorization_request.schema.json`、`contracts/active_validation_prepare.schema.json`、`contracts/active_validation_response.schema.json`、`contracts/active_validation_result.schema.json`
- `hermes/plugin/android_runtime/schemas.py`、`hermes/plugin/android_runtime/tools.py`、`hermes/plugin/android_runtime/skills/android-runtime-testing/SKILL.md`、`hermes/skills/android-runtime-testing/SKILL.md`
- `README.md`、`docs/hermes_integration.md`

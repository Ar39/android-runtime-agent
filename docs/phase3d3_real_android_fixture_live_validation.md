# Phase 3D-3：真实 Android 私有夹具验证

2026-12-14，基线 `main` / `18899d83d0f1db32281ae6fedee3fc570e753d36`，初始工作区干净。**阶段结论：REQUEST CHANGES**。已连接真实设备，不等于已执行应用内测试。当前结果见 [脱敏的设备 JSON](phase3d3_live_result.json)，没有模拟回填的成功记录。

## 构建与安装

`tests/fixtures/intent/` 是一个单模块 Gradle 工程。`settings.gradle`、`build.gradle`、根目录 `AndroidManifest.xml` 和 `src/main/java/org/example/runtimefixture/` 下的 `SelfTest`、`EchoActivity`、`LinkActivity` 构成全部应用。无外部业务依赖、网络权限或服务。版本 3.0 / 3，min SDK 23，compile/target SDK 34，Build Tools 34.0.0，AGP 8.3.2。用已安装的 Gradle 8.5 和 JDK 21，准备由操作者接受许可的 Android SDK，并将 `ANDROID_HOME` 指向 SDK 根目录。

```sh
gradle --no-daemon -p tests/fixtures/intent fixtureConfig
gradle --no-daemon -p tests/fixtures/intent fixtureApk
shasum -a 256 tests/fixtures/intent/build/outputs/apk/debug/runtimefixture-debug.apk
```

`fixtureApk` 在 `assembleDebug` 后将版本、SDK、工具版本、变体、APK 文件名及其 SHA-256 写入同目录的 `fixture.json`。使用本地可信源码和调试签名，校验这一份 APK 的摘要，不声称不同签名密钥或环境可生成逐字节相同 APK。不得从不受信任来源替换工作区或构建产物。

下列命令在仓库根目录运行。`SERIAL` 指定一台授权的隔离测试设备，`APK_SHA256` 由操作者核对本次构建后填写。设备须启用 USB 调试，允许本机访问，Frida Server 须由操作者事先准备，且与本项目 Python 客户端兼容。版本不可读时报告 null，不猜测版本。多设备未明确选择、设备离线或服务不可达时停止。

```sh
.venv/bin/python scripts/fixture_live.py preflight --serial "$SERIAL"
.venv/bin/python scripts/fixture_live.py install --serial "$SERIAL" --sha256 "$APK_SHA256"
```

首次预检若未安装会 BLOCKED。安装是独立的 provisioning，不代表批准主动验证。只允许固定路径、签名可验证、包名和启动入口正确、无请求权限的本地 debug APK；不覆盖、不卸载、不自动启动。核对回读的版本和单个 base APK 哈希。安装后请在手机手动打开 **Delivery QA** 并保持前台，重新预检。只读操作通过现有适配器，未使用 ADB 启动 Intent。若系统不允许读取 APK 摘要、无法确定前台进程或 PID 起始身份，不继续。

## 人工批准和执行

```sh
.venv/bin/python scripts/fixture_live.py run --serial "$SERIAL"
```

1. 在真实交互终端运行，核对输出的设备、系统、客户端、包、进程及构建摘要。每次运行使用单独的本地归档目录和同一个 Python `RuntimeService`，不运行第二套 API 或授权服务。
2. 通过原 SessionManager 绑定 PID/启动身份和 Frida attachment。每轮先发现 Activity；在 15 秒被动观察窗口点击手机上指定的 observation sample **一次**。此手动样本是显式的，只有生成 Candidate 的用途，不是 Test A 或 Test B 投递证据。只接受唯一匹配且 READY 的计划。
3. 原 ActiveValidationEngine Prepare → 控制 TTY 展示请求 → 操作者本人核对并确认 → 将一次性 Token 输入隐藏提示 → 原授权流程消费。本入口请求 300 秒，沿用 600 秒上限。不要在聊天、命令参数或报告中粘贴 Token。每个测试单独批准。
4. Submit → TaskValidator → Worker 重新授权、加载前复验 → 固定注册工件 → 私有夹具。重查 APK 摘要、设备、包、进程、会话、候选/计划、工件及策略。一次、零重试、最多 5 秒。不接受任意组件、脚本或 URI。Hermes 原入口不生成 Token；没有新增自批入口。
5. Test A 显式发送到未导出的 `EchoActivity`，按 3D-2 契约无 URI。Test B 只在同次运行 A 的证据和手机回执均核实后进行。B 使用 `VIEW`、`DEFAULT`、`fixture://local.invalid/echo`，仅限定本包，发送前 Component 必须为空。要求系统候选唯一，且解析结果和实际接收组件均是同进程、同 UID、无额外权限、未导出的 `LinkActivity`。不满足时停止，不用显式组件替代。
6. `SENT` 仅表示发送调用返回。`RECEIVED`、`PROCESSING`、`HANDLED` 分别来自同一 Activity 实例的三个顺序事件。版本 3 使用 `runOnceV3`，旧 APK 和旧工件不能继续执行。处理成功后在手机界面显示一次回执，操作者在本机输入。回执摘要绑定 Dispatch ID 和事件 UUID；回执不是审批、不是硬件证明，也不替代 Worker Evidence。

## Evidence

原始记录在 `artifacts/fixture-live/<run>/tasks/`，结果在同目录上一级的 `result.json`。`status` 是两项投递的合并结果；单独预检或安装成功不等于 Live PASS。仅测试数据标为 SIMULATED；设备运行根记录标为 DEVICE_LIVE。仅当 Worker 完成、原始消息与归档工件一致、设备/进程及控制台回执均核对后，才在 `test_a.evidence` 或 `test_b.evidence` 记录 FIXTURE_OBSERVED。入口不接受导入消息或已有结果文件。

| 字段组 | 成功记录字段 |
| --- | --- |
| 身份 | validation_id、task_id、execution_id、dispatch_id、target_id、device_serial、package_name、process_name、pid、process_identity、session_id、attachment_id |
| 计划与工件 | candidate_id、validation_plan_id、apk_sha256、script_artifact_id、script_hash、execution_source_hash |
| 投递 | intent_type、action、categories、data_uri、component_specified、expected_component、resolved_component、delivery_status、fixture_event_id |
| 顺序 | dispatch_timestamp、receive_timestamp、processing_timestamp、handling_timestamp 为设备 Unix 毫秒；evidence_timestamp 为主机 UTC。两条时间线分别校验，不假设两端时钟同步 |
| 来源 | evidence_source、collection、integrity_status、evidence_refs、security_outcome=NOT_EVALUATED、business_outcome_verified=false |

原始 Fixture Event 还包含 Activity 启动时间、MIME 与 extras 类型摘要；不回传其他参数值。失败、超时、取消或不完整归档不作为 HANDLED 成功。没有真实送达时不填造事件 ID、APK 摘要或时间。当前唯一真实样例是上方链接的 BLOCKED 记录。

## 实测与限制

- `adb devices -l` 和两次 Runtime 入口实测：仅一台 Pixel 4 XL，Android 13 / SDK 33，Frida Client 17.31.0，Server 可达，未返回版本，兼容性未知。Python Runtime 0.3.0。公开 JSON 仅将设备序列号替换为 SHA-256；本地归档保存原值。
- `gradle --no-daemon --offline -p tests/fixtures/intent fixtureConfig`：PASS。实际使用本机缓存的 Gradle 8.5 可执行文件，非 PATH 上的 8.3。两次 `fixtureApk` 均在 Java 编译任务依赖解析时失败：`SDK location not found`。无 APK、未安装、未签名验证。JDK 21 的 `javac -proc:none --release 8` 用本地 Android API 存根检查源码通过，三个过时选项警告；这不等于 Android 构建或行为测试。
- `preflight` 和 `run` 均以 2 退出：主机缺 Android SDK 34 / Build Tools 34.0.0，手机未安装夹具。Test A **BLOCKED**，Test B **NOT_RUN**（前置 A 不通过）。没有创建 Live Session、人工批准、Worker 投递或真实接收记录。安装和真实回调待验收。没有执行其他 App 的 Live 测试。
- 尚不能证明真机的包管理器输出、Java Bridge、系统 Resolver、APK 读取权限、超时预算及 Activity 生命周期满足要求。签名验证与摘要配对依赖受信任工作区，未做硬件远程证明。自动化负向测试未发现所测路径绕过，不能据此断言真机无旁路。

### 自动化结果（SIMULATED，不计入设备验收）

| 实际命令 | 结果 |
| --- | --- |
| `.venv/bin/python scripts/export_contracts.py` | 已生成，契约回归通过 |
| `.venv/bin/pytest -q tests/unit --tb=short` | 524 passed，0 skipped，包括 15 项新增预检、摘要、Manifest、回执测试 |
| `.venv/bin/pytest -q tests/integration --tb=short` | 206 passed，0 skipped，1 个 Starlette 弃用警告，包含 96 项夹具模拟测试 |
| `.venv/bin/pytest -q tests/integration/test_runtime_api.py --tb=short` | 38 passed，已计入集成总数 |
| `.venv/bin/pytest -q tests/integration/test_fixture_delivery.py -k 'incomplete_archive or ttl_limit' --tb=short` | 5 passed，91 deselected，已计入集成总数 |
| `.venv/bin/python -m compileall -q android_runtime scripts`、`git diff --check` | 通过 |

总计 730 项。负向测试覆盖伪造、缺失、过期、重放及跨上下文授权，600 秒限制，重启失效，Worker 前 APK/设备/进程变化，工件和归档哈希，普通脚本拒绝，错误 Resolver 回调、时间倒序、事件替换、缺失处理证据、模拟来源、取消、超时和重复提交。没有把 Python 生成的回调当作 Android Resolver 或 Activity 行为测试。开发期间 TTL 用例最初未连接测试 TTY，先被控制台守卫拒绝；脚本摘要用例最初修改了会被刷新覆盖的缓存，后改为直接提供不一致的证据。三个现有网络测试在沙箱内不能绑定回环端口；最终完整集成回归在允许回环监听后运行。未放宽生产审批规则。

### 文件清单

- 新增：`scripts/fixture_live.py`、`tests/unit/test_fixture_live.py`、`tests/fixtures/intent/build.gradle`、`tests/fixtures/intent/settings.gradle`、`docs/phase3d3_live_result.json`、`docs/phase3d3_real_android_fixture_live_validation.md`。
- 移动并更新：`tests/fixtures/intent/` 下的 `EchoActivity.java`、`LinkActivity.java`、`SelfTest.java` 移至该工程的 `src/main/java/org/example/runtimefixture/`。
- 修改：`.gitignore`、`README.md`、`tests/fixtures/intent/AndroidManifest.xml`、`tests/integration/test_fixture_delivery.py`、`android_runtime/active/delivery.py`、`android_runtime/active/engine.py`、`android_runtime/active/models.py`、`android_runtime/adapters/adb_adapter.py`、`android_runtime/intents/fixture.py`。
- 再生成：`contracts/active_authorization.schema.json`、`contracts/active_validation.schema.json`、`contracts/active_validation_approval_request_view.schema.json`、`contracts/active_validation_response.schema.json`、`contracts/active_validation_result.schema.json`。

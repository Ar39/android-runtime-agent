# Phase 3D-3 InsecureShop 定向迁移分析

日期：2026-12-14
基线：`main@6a28c9423e698d98bb5569f70af9218768542d90`

## 范围与结论

本次仅把 Phase 3D-3 的测试目标从私有 `org.example.runtimefixture` 替换为设备上已安装、可重新发现的 InsecureShop。Phase 3D-1 的 Operator TTY、一次性 Approval Token、最长 600 秒 TTL、原子消费、Target/Session/Candidate/Plan/Artifact 绑定，以及 TaskValidator 中的 Worker Reauthorization 均保留为唯一主动执行控制面。

## 强绑定实现

- `active/models.py` 的 `IntentBinding` 将 Package、两个 Activity、VIEW/DEFAULT 和 `fixture://local.invalid/echo` 写成 Literal。
- `active/delivery.py` 调用 Fixture 自带的 `SelfTest.runOnceV3/drain`，并信任 Fixture 自己生成的 RECEIVED/PROCESSING/HANDLED 回执。
- `active/engine.py` 在 prepare、授权上下文和 Worker 重授权时调用 Fixture 专用 hash/binding。
- `intents/fixture.py` 和 `candidate_analysis.py` 只允许私有 Fixture Plan 进入主动投递。
- `scripts/fixture_live.py` 负责构建产物检查、安装、Fixture 回执码和固定两条路径。

这些内容不能通过简单改包名迁移：InsecureShop 没有可信的 SelfTest 回执，不能把应用自报事件当作 Android Resolver 或业务成功证明。

## 必须保留的通用能力

- Phase 3B 的 Package Manager Surface/Deep Link 解析，以及 Manifest Evidence 与 Runtime Observation 的分离。
- Phase 3C 的 Candidate、READY/NEEDS_REVIEW/BLOCKED Plan 和持久化分析结果。
- Phase 3D-1 的 ActiveValidationEngine、Approval/Operator/Store、一次性 Token、600 秒 TTL、Target Revalidation、固定 Artifact、幂等 Task ID、取消/超时和 Worker 重授权。
- Phase 3D-2 的 SENT 不等于 RECEIVED、接收不等于 HANDLED、规范 Evidence Ref 和跨上下文拒绝原则。
- 现有 Frida Task/ScriptExecutor/EvidenceCollector；Hermes 仍只编排并调用 Python Runtime。

## 不适合直接迁移的测试

- Fixture 构建元数据、Gradle 配置、Java 源码、自签名路径、私有 SelfTest 和人工回执码测试。
- 依赖 Fixture 固定版本号、固定两个 Activity、固定 URI 和三个自报回调的正向测试。
- 将 Fixture 自报 `HANDLED` 当作真实业务处理完成的断言。

其中授权过期、Token 重放、Target/APK/Session/Candidate/Plan 变化、任意 Script、取消、超时、幂等和 Worker 重授权测试必须迁移到 InsecureShop 模拟目标后保留。

## 新目标与证据边界

新增只读 Installed App Discovery：选择唯一设备，从 Package Manager 获得安装路径和版本，从设备实际 base APK 计算并复核 SHA-256，读取 Package Manager 对已安装 APK Manifest 的解析结果，结合 dumpsys Resolver 和进程信息生成 Target Evidence。默认选择器是 `com.insecureshop`，但包、Activity、exported、permission、scheme、host、path 和 URI 均以本次设备发现为准；缺失值为 `UNKNOWN`/`INSUFFICIENT_EVIDENCE`。

Target Binding 固定 Device + Package + 单 APK SHA-256。多 APK/split 无法建立单一可信摘要时保持 BLOCKED，不猜测合并身份；Recovery Fix 后任何多路径布局均在哈希前直接拒绝。安装只接受用户显式给出的本地 APK，不自动下载、不覆盖已安装版本，安装后丢弃旧发现并重新发现。

主动脚本仍由服务器生成且不可由调用方提供。Explicit Intent 使用发现的组件；Implicit Intent 不设置 component/package，先记录系统 Resolver 结果，再投递。Activity hook entry 只证明 RECEIVED；WebView hook installed 只证明安装，`loadUrl` 调用不证明页面加载成功，更不证明漏洞存在。本阶段不生成 HANDLED 或安全漏洞结论，除非未来有独立、可验证的处理证据。

## 防绕过检查

所有入口继续产生带 `active_validation_id` 的 RuntimeTask，由 TaskValidator 在 Worker 执行前重新加载持久化 Validation 并核对完整审批上下文、实时 APK hash、进程身份、Session、Candidate/Plan 和 Artifact。直接 ADB 安装不属于 Active Validation；直接 ADB Intent、任意 Frida Script、旧 Fixture 路径和 Hermes 直执行为均不提供生产入口。

## 实施结果补充

- 新增 `installed_apps.py` 与 `intents/installed.py`，分别负责实际设备 Target Evidence 和仅从持久化 Candidate/Plan 派生路由。`active/models.py` 不再含 Fixture Literal；无 Filter 的显式投递使用 `action=null`，不伪造 Manifest action。
- `active/delivery.py` 由服务器生成固定观察脚本：Activity Hook、真实 PackageManager Resolver 和 WebView 方法 Hook。Runtime Evidence 新增 Resolver、Hook、WebView、Artifact Hash 和时间字段；不生成 Fixture HANDLED 回执。
- `engine.py` 在 prepare、Approval、submit 与 Worker `before_load` 使用通用 `installed_apk_hash(device, package)` 重验证。TaskValidator 和 Hermes 对 InsecureShop 自定义 Script 均拒绝。
- `scripts/insecureshop_live.py` 替代旧 Runner，提供 preflight、discover、candidates、显式 install、run、status、cancel。prepare/authorize 在 run 内同一 Session 生命周期完成，避免跨进程复用失效 Attachment。
- 真机格式适配包括 Android 13 空 Resolver 表省略、`(No recorded stats)` 终止记录及 `Authority` host/port。未知 exported 保留 UNKNOWN。
- 删除 `tests/fixtures/intent/`、`intents/fixture.py`、`scripts/fixture_live.py` 与 Fixture 专用测试；通用 ControlledBridge/WebView 测试基础设施保留。

## 2026-12-15 Recovery Fix

仅补充 WebView Dispatch/Activity instance 归属、多 split fail-closed 和 v2 独立 Live 能力结果；未改变 Active Validation、Approval、TTL、Worker Reauthorization 或 InsecureShop 定向范围。

## Recovery Fix 2：WebView Temporal Attribution

仅将 WebView 归属依据冻结为其原始事件位置已存在的 Activity Receipt，并严格要求 WebView monotonic 晚于同 Dispatch、同 instance 的 RECEIVED 边界；未修改 APK Identity、Live 分离、Approval 或 Runtime 执行架构。

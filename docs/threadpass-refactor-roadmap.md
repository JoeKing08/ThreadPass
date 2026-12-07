# ThreadPass 架构演进与实施路线图

本文档对应架构宪章第二层，定义 `Pure Core ← Pluggable Profile ← Application Shell` 的分阶段实施依赖顺序、各阶段交付契约、验收门禁及架构变更管理要求。各阶段的落地进度不属于本文档内容；仓库本身即是状态的唯一权威来源。

架构目标、通用分布式模型与系统不变量见 `docs/threadpass-architecture-baseline.md`；各子系统的精确 Schema、状态机与契约测试见 `docs/specs/*.md`。

## 1. 文档治理层级与分工

| 层级 | 文档 | 职责 |
| --- | --- | --- |
| 第一层（宪章与边界） | `docs/threadpass-architecture-baseline.md` | 多态一致性架构（Poly-Consistency Architecture）、三层解耦定位、PACELC 可调策略空间、核心不变量、跨子系统归属表 |
| 第二层（实施与门禁） | `docs/threadpass-refactor-roadmap.md`（本文档） | 依赖顺序、阶段交付契约、验收门禁、架构变更流程 |
| 第三层（子系统规范） | `docs/specs/universal-distributed-kernel.md` | 纯核心原语、端口契约、PACELC 策略表、`ArbiterPort`、应用注册与通用投影 |
| 第三层（子系统规范） | `docs/specs/lineage-dag-transactions-and-mailbox.md` | 谱系 DAG、5 步事务提交、终结证书、崩溃恢复、重协调、三态信箱 |
| 第三层（子系统规范） | `docs/specs/redaction-acl-and-blob-store.md` | 滑动窗口脱敏、出站门禁、跨平台独占 ACL、内容寻址 Blob 与 GC、离线同步白名单 |
| 第三层（子系统规范） | `docs/specs/session-lifecycle-and-disaster-recovery.md` | Main 角色指定、Coordinator Journal、Escrow 授权链、野生收编、窗口迁移与灾备恢复 |
| 第三层（子系统规范） | `docs/specs/canonical-session-ir.md` | ThreadPass 三层会话 IR、工作区清单、事件去重与未知块隔离 |
| 第三层（子系统规范） | `docs/specs/completeness-floor-and-host-budget.md` | 五要素完整性下限、保守 Token 计量、双层宿主预算与分片协议 |
| 第三层（子系统规范） | `docs/specs/prompt-handoff-trust-and-harvest.md` | 信任来源分级、一次性 Ed25519 确认凭证、统一粘贴往返闭环与角色简报 |
| 第三层（子系统规范） | `docs/specs/host-descriptors-and-adapters.md` | 五维宿主描述符、能力路由、`thp locate` 会话定位与可选外挂门禁 |
| 第三层（子系统规范） | `docs/specs/heterogeneous-application-targets.md` | WaveVM / PASM 异构应用靶标、通用性验收矩阵与 Core 泄漏禁令 |
| 第三层（子系统规范） | `docs/specs/reconciliation-scenario-matrix.md` | 多源重协调输入固定、采纳级别、冲突分类、人工门禁与标准场景矩阵 |
| 第三层（子系统规范） | `docs/specs/host-extensions-and-native-resume.md` | 只读旁路采集、增量游标、空洞检测、Native Resume 写回门禁与回滚协议 |
| 第三层（子系统规范） | `docs/specs/offline-sync-and-trust-propagation.md` | 端到端离线同步包、原子导出/导入、接收端 fsck、缺片状态与设备信任传播证据链 |
| 第三层（子系统规范） | `docs/specs/alternative-profile-contracts.md` | Shared-Log/Cloud-Object、Online-Consensus 与 Low-Latency Directory Profile 的部署前提、事务映射、故障边界与迁移验收 |

## 2. 分阶段实施顺序与交付契约

所有阶段遵循**内核优先、契约门禁先行**的依赖顺序；前置门禁未通过前，不跨越至上层特性堆砌。

### 阶段 1：纯核心状态机与抽象端口

- **交付内容**：`src/core/` 零运行时依赖纯模块（`canonical.ts`、`types.ts`、`consistency.ts`、`core-types.ts`、`ports.ts`、`registry.ts`、`state-machine.ts`、`errors.ts`）。
- **核心能力**：通用词汇（`namespace_id` / `space_id` / `lineage_id` / `coordinator_lineage_id` / `coordinator_designated`）、开放式泛型载荷 `OpenPayload`、`RecordTypeRegistry`、`ProjectionStore`、CALM/`I-Confluence` Journal 投影、`Escrow` 配额守恒与不可逆撤销、因果生命周期投影、三态信箱与祖先预分析。
- **验收测试**：`test/core-state-machine.test.ts`（含种子置换模糊测试 Core DST）、`test/registry-and-format.test.ts`。

### 阶段 2：`Local-Offline Profile` 事务底盘与故障恢复

- **交付内容**：`src/profile/local-offline/`（`acl-and-fs.ts`、`crypto-keys.ts`、`redaction.ts`、`state-store.ts`、`txn-engine.ts`）。
- **核心能力**：跨平台独占 ACL、硬链接探针、`PublishImmutable`（同盘临时文件 + `fsync` + `no-replace` 硬链接）、`node:sqlite`（`WAL` + `BEGIN IMMEDIATE` + 结构格式指纹 `STATE_FORMAT_FINGERPRINT`）、Ed25519 设备信任密钥、全局与空间级一次性确认 nonce 防重放、5 步事务引擎（证书即提交）、4 步 `fsck` 校验与删库重建（含并发头检测）、滑动窗口脱敏与出站门禁、孤儿 Blob 宽限期 GC。
- **验收测试**：`test/fault-injection-and-fsck.test.ts`、`test/registry-and-format.test.ts`。

### 阶段 3：ThreadPass 参考应用薄壳（CLI + `thp web`）

- **交付内容**：`src/apps/threadpass/`（`types.ts`、`registry.ts`、`projections.ts`、`shell/*`）。
- **核心能力**：三层会话 IR 与多片 JSON 重组、来源信任分级、CLI TTY 与 Web 端本机一次性挑战确认签发、三态 `WorkspaceManifest`（Git 可选）、双层预算与分片 `.md` 双向导入导出、`Current Role Briefing` 身份重框定、`thp locate` 会话身份与位置分离（`session_beacon`）及 `thp grep` 检索、活跃宿主窗口迁移与 epoch 隔离、`thp` CLI 与仅监听 `127.0.0.1` 的临时本机网页 `thp web` 全量齐平。
- **验收测试**：`test/bootstrap-7ai-e2e.test.ts`、`test/shell-hardening.test.ts`、`test/transcript-locate.test.ts`、`test/host-window-migration.test.ts`。

### 阶段 4：通用投影冲突隔离与多应用通用性验收

- **规范归属**：
  1. `docs/specs/heterogeneous-application-targets.md` 定义 WaveVM / PASM 的最小验收靶标、资源模型、注册记录、证明摊销映射与 Core/Profile 泄漏硬门禁。
  2. `docs/specs/reconciliation-scenario-matrix.md` 定义多源重协调场景矩阵、输入固定、四级采纳状态、冲突分类与人工确认边界。
  3. `docs/specs/session-lifecycle-and-disaster-recovery.md` 定义生命周期观测、恢复、复活对账、`disaster_redundant` 证据模型与恢复演练契约。
  4. `docs/specs/offline-sync-and-trust-propagation.md` 定义端到端同步包、设备信任证据链、离线 revoke/use 因果判定、未知远端类型保真与接收端 fsck 契约。
- **交付契约**：
  1. **通用证书与投影冲突隔离**：`certified` 语义对 Event、Control、Journal 三类记录统一强制；应用投影器按 `(resource_id, epoch)` 检测同 epoch 不同证书的并发写入并显式隔离冲突，禁止静默先到先得。
  2. **异构应用靶标验证**：在 `Pure Core` 零改动前提下实现 WaveVM 页/vCPU 所有权与故障切换模型及 PASM Authority Cell 与持久化模型；三类应用通过同一套 Core DST 与 Profile Conformance 测试。
  3. **多源重协调实证**：场景矩阵以可执行的端到端/fixture 测试落地，覆盖普通分叉、部分采纳、部分共享祖先、野生收编、含语义冲突的多路归并。
  4. **生命周期与灾备闭环**：显式 lifecycle/recover 命令、独立副本证据对象、`disaster_redundant` 证据推导与恢复演练验证。
  5. **离线同步闭环**：`sync export/import`、partial transfer 报告、`trust_transition` 证据对象与 `observed_trust_epoch` 链接。

### 阶段 5：可选演进 Profile 与宿主外挂

- **演进 Profile**：`docs/specs/alternative-profile-contracts.md` 定义 `Shared-Log / Cloud-Object Profile`（云端条件写共享日志）、`Online-Consensus Profile`（在线多节点强定序）、`Low-Latency Directory Profile`（热路径证明摊销）的通用契约、故障边界、迁移与三层验收要求；各 Profile 的物理偏向不得回流污染 `Pure Core`。
- **Low-Latency Directory 验收范围声明**：当前实现处于 conformance fixture 层级——BatchProofBlob 的信任域/资源范围/tick 区间/Merkle 根绑定与外域证明拒绝已验证；完整的证书闭环（证明覆盖 epoch、生产者身份、输入依赖、证书引用的全字段绑定，以及 Release Barrier 实际验证 Checkpoint Certificate 而非调用方布尔断言）属于内核级后续验收范围，在补齐之前，WaveVM/PASM 靶标尚不具备完整通用内核证书闭环。
- **可选宿主外挂**：`docs/specs/host-descriptors-and-adapters.md` 定义版本化 `HostDescriptor`、声明非证明、动态探测与恶意描述符 fail-closed 路由；`docs/specs/host-extensions-and-native-resume.md` 定义只读旁路采集外挂与 `Native Resume` 原生写回的版本/锁/预算/授权/备份/回滚门禁。通用粘贴路径始终为一等默认路径，任何不确定状态 fail-closed 回退；交付物包含描述符注册/探测路由器与各宿主外挂实现。

## 3. 持续验证门禁（CI 与本地）

每次合入 `main` 必须同时满足：

1. **零运行时依赖边界与纯核心隔离**：`package.json` 的 `dependencies` 必须为空（0 第三方运行时依赖）；`src/core/` 不得导入 `node:fs`、`node:sqlite`、`node:http` 或上层目录；`src/core/` 与 `src/profile/` 不得引用 `src/apps/` 或 ThreadPass 应用业务词汇。
2. **静态类型与构建**：`npm run typecheck`（`tsc --noEmit`）与 `npm run build`（`tsc`）零错误；CLI 入口保持 LF 行尾 shebang。
3. **跨平台多版本矩阵测试**：在 Windows、macOS、Linux 上覆盖 Node `22.18.0`、`22.x`、`24.x`、`26.x` 全部受支持 LTS 主线，运行 `npm test`（`package.json` 中显式列出的全部 `dist/test/*.test.js`）。新增测试文件须同步加入 `package.json` 的 `test` 脚本。
4. **CLI 冒烟**：`node dist/src/apps/threadpass/shell/cli.js --help` 正常退出。

## 4. 架构变更管理

涉及三层边界、持久化布局、一致性策略或信任模型的变更须按以下顺序推进：

1. 先更新归属的 `docs/specs/*.md`（若涉及顶层原则或不变量，同步更新基线文档）。
2. 若持久化 SQLite 表结构变更，`STATE_FORMAT_FINGERPRINT` 会自动随 DDL 哈希变化，拒绝打开不匹配布局的库。
3. 在同一提交或紧邻提交中补充对应的单元、故障注入或端到端契约测试，确保测试矩阵全绿。

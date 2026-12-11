# ThreadPass 架构基线

状态：面向长期维护的规范性架构基线。
范围：本文档定义遵循**多态一致性架构（Poly-Consistency Architecture）**的「业务无关通用分布式状态与协调内核」及其首个参考应用薄壳「ThreadPass 跨宿主会话协同层（Reference Shell）」的架构权威、通用推演闭环、跨路径接缝原语与状态契约、双域事务与通用谱系 DAG 协议、信任来源模型、统一粘贴 Prompt 交互契约、确定性故障仿真门禁及系统不变量；并在内核内部显式划分**无偏向纯核心（Pure Core）**与**有偏向可插拔物理配置档（Pluggable Profile，首个默认落地为 `Local-Offline Profile`）**。各子系统的精确 Schema、状态机与契约测试由对应子系统规范定义。

文档仅陈述必需的架构、权威、接口、状态转换、资源边界、故障行为与验收条件；现有代码盘点、宿主格式逆向笔记、分阶段实施里程碑与测试结果归入独立的路线图与验证记录。

ThreadPass 架构宪章分为三个规范性设计层级：

1. 本基线定义**三层架构定位（`Pure Core ← Pluggable Profile ← Application Shell`）**、通用分布式架构元模型、统一目标架构、语义权威以及各类决策的归属组件。
2. `threadpass-refactor-roadmap.md` 定义内核优先与确定性故障仿真门禁、应用薄壳 MVP 及可选外挂的分阶段实现依赖顺序、验收门禁及架构变更管理要求。
3. 子系统规范定义精确的数据结构、序列化格式、统一粘贴交接模板、预算与归并算法、事务崩溃恢复协议与可执行契约测试。

对对应核心路径进行实质性重写前，以下子系统规范须按三层归属就绪：

**纯抽象分布式内核规范（业务与具体物理部署均无关，不感知 Prompt / LLM / Agent 语义）：**
- `docs/specs/universal-distributed-kernel.md`
- `docs/specs/heterogeneous-application-targets.md`（WaveVM / PASM 通用性证伪靶标）

**内核抽象与可插拔 Profile / 会话域实例化协同规范（各自明确区分通用内核原语、物理配置档实现及领域映射接口）：**
- `docs/specs/lineage-dag-transactions-and-mailbox.md`
- `docs/specs/redaction-acl-and-blob-store.md`
- `docs/specs/session-lifecycle-and-disaster-recovery.md`
- `docs/specs/reconciliation-scenario-matrix.md`（多源重协调场景、冲突与人工裁决边界）
- `docs/specs/offline-sync-and-trust-propagation.md`（离线同步包、接收端验证与设备信任传播）
- `docs/specs/alternative-profile-contracts.md`（可选 Shared-Log/Cloud-Object、Online-Consensus、Low-Latency Directory Profile）

**ThreadPass 应用薄壳规范（AI 跨宿主协同参考应用）：**
- `docs/specs/canonical-session-ir.md`
- `docs/specs/completeness-floor-and-host-budget.md`
- `docs/specs/prompt-handoff-trust-and-harvest.md`
- `docs/specs/host-descriptors-and-adapters.md`
- `docs/specs/host-extensions-and-native-resume.md`（可选旁路采集与 Native Resume 外挂）

现有代码仅反映已观测行为，不构成目标架构的规范定义。规范中缺失的细节须先在归属规范中明确决策再变更边界，不得照搬历史点对点转换器的偶发约束或引入第二套会话语义路径。

## 0. 架构权威与维护契约

### 0.1 目标权威与设计变更

架构由跨平台会话状态管理与多分支因果协同需求、上下文有效性与安全信任不变量、多进程并发一致性要求、经验证的模型窗口与宿主边界约束以及可复现证据共同决定。历史目录布局、既有单向脚本边界或单一宿主客户端的私有存储假设不构成架构依据；外部多智能体框架仅提供参考，不决定本项目的边界。

当代码与规范契约不一致时，按以下规则处理：

| 情形 | 要求响应 |
| --- | --- |
| 必需行为缺失或错误 | 将实现修正至符合规范。 |
| 历史两两直转或兼容路径引入妥协 | 移除绕过规范 IR 的直转或冗余兼容路径；仅在存在明确数据恢复义务时保留。 |
| 某宿主或场景无明确规范 | 在编写适配器或落地语义前，先于归属规范中补充决策。 |
| 某项要求与经验证的宿主约束冲突 | 基于实测证据重新审视架构决策，并同步更新受影响的契约。 |
| 代码采用了不同设计 | 按需求与不变量评估该设计，而非直接默认其合法性。 |

核心设计变更须说明触发需求或约束、支撑证据、备选方案与权衡、受影响的权威与消费方，以及正确性与安全性验证方式。实现便利性不足以作为放宽脱敏与信任来源验证、破坏双事务域原子性、伪造不可观测状态或静默丢弃会话数据的理由。

### 0.1.1 通用分布式架构模型、六步推演闭环与跨路径接缝契约

为避免将“通用底层规律”混同为“脱离业务与物理约束的单一万能实现架构”，本基线明确以下**三层严格划分与命名层次**：

1. **`Universal Distributed Systems Model`（通用分布式系统理论与架构推演模型）：** 跨领域通用，刻画任何分布式系统必然面对的八类基本约束与规律（计算实体、状态持有与复制、异步消息通信、时间与因果偏序、故障假设、一致性与协调边界、持久化与崩溃恢复、权限与信任来源），以及下文不预设 AP/CP/Raft/CRDT/单写者的六步可回退推演闭环。
2. **`Pure Core`（事件型通用分布式状态与协调内核 / Event-Oriented Distributed State & Coordination Kernel）：** 提供可组合状态原语（不可变事件、三关系图、CALM/`I-Confluence` 守卫、`Capability + Escrow` 授权、三态信箱、跨路径接缝契约），适用于事件型、历史可追溯且允许异步分叉的状态协同系统（如会话协同、分布式工作流与事件协调、离线优先协作存储）；微秒级紧耦合系统（如 WaveVM、PASM 实时模拟）经 0.1.2.2 证明摊销 Profile 共用同一 Core 语义与记录格式，落实**多态一致性架构（Poly-Consistency Architecture）**（见 0.1.2）。
3. **具体实现架构与参考应用：** 由特定业务语义、延迟预算、连通前提与故障模型推导出的配置档（Profile）与具体应用实例（如 `ThreadPass` 参考应用薄壳，或经证明摊销 Profile 接入同一 Core 的低延迟内存目录系统（如 WaveVM））。

**六步可回退迭代推演闭环：** 基于通用架构模型推演或演化任一分布式系统时，必须按以下六步闭环验证；若后一步选型违背第 1 步不变量，必须显式回退重选，不得以削弱安全性换取实现便利：

1. **定义语义与正确性：** 明确状态不变量、操作语义、Safety（不可违背的安全边界）、Liveness（最终推进条件）以及消费方允许观察到的中间/终结状态。
2. **建立物理与故障模型：** 明确节点规模、网络拓扑、延迟与带宽预算、时钟可信度、网络分区、崩溃失联及恶意/不可信主体边界。
3. **分析状态与操作性质：** 识别单调性、可交换性、幂等性、集合可合并性、不变量合流性（`I-Confluence`）、热点竞争度与因果依赖；是否可免协调取决于具体业务不变量与争用分布，应按实际操作性质分析，不凭经验比例预设。
4. **分配所有权与协调责任：** 决定哪些状态可无协调单调累积，哪些由单写者所有权局部加速，哪些通过 `Escrow` 预切额度在分区内安全运行，哪些互斥核必须经过同步共识或事后显式裁决。**事后显式裁决（Post-hoc Reconciliation）适用前提：** 仅当离线操作保持 `provisional` 待定状态、不产生受保护的不可逆外部副作用，或其副作用具备经验证的幂等性或确定性补偿机制时，方允许离线推进并留待事后裁决；对无法补偿的唯一性、全局资源守恒与不可逆外部副作用，**必须在副作用执行前**通过同步协调、`Escrow` 预切额度或目标资源自身的原子条件检查守住不变量。
5. **选择物理底盘与多路径执行架构：** 同一架构可依据差异可达十余个数量级的时间预算，显式分层承载**快速执行路径**（微秒~毫秒级本地或低延迟执行）、**持久化与复制路径**（异步日志、提交意图与独立副本校验）与**恢复与协调路径**（离线重构、并发分叉检测、授权核验与语义裁决）。
6. **推演故障、恢复与重配置：** 检验半写崩溃、网络分区、并发头、数据丢失、权限撤销与成员变更时是否仍死守第 1 步全部 Safety 不变量，否则回退调整前序步骤。

**跨路径接缝原语与契约（Cross-Path Seams & Contracts）：** 多时间预算执行路径并行存在时，致命正确性缺陷通常源于路径接缝。`docs/specs/universal-distributed-kernel.md` 必须为下列每项定义精确的前置条件、保证、失效行为与契约测试，禁止混淆不同隔离强度的机制：

1. **可见性与释放栅栏（Visibility & Release Barrier）：** 明确何时候选写操作才对活跃读路径或外部执行端可见，防止未完成持久化或未经独立证书校验的中间状态提前外泄（对应 `committed_pending_publish →` 独立可验证的 `Transaction Manifest` + `Transaction Finalization Certificate`〔含 `commit_intent_proof` 与 `publication_closure_proof`〕及外部投喂门禁 `Release Gate`）。
2. **单调代次栅栏（Fencing Token）：** 单调递增代次凭证（如 `fencing_epoch`、局部 `coordinator_epoch`）。**边界：Fencing Token 仅在被保护的目标资源实际校验并拒绝小于当前代次的写入时才提供硬隔离**，不单独跨无共识离线多副本提供全局防分叉保证；若底层介质本身不校验代次（如普通操作系统文件系统创建/重命名操作不识别 `fencing_epoch`），Profile 必须以**内容寻址/事务作用域的不可变首次创建独占写 + 可变权威库内 Fencing CAS 校验**闭合隔离，而不得假定数据库代次自动保护了文件创建。
3. **有界租约（Lease）：** 带有效期的临时所有权（如流写入预留、信箱重投租约），**显式依赖单调时钟有界假设、续租机制与过期安全回收规则**；契约须显式携带 **`clock_domain_id`**（所属时钟域）与 **`boot_epoch`**（用以识别系统重启导致的单调时钟基准重置）。系统挂起/休眠不改变 `boot_epoch` 且各操作系统单调时钟在挂起期间行为不一（部分暂停、部分继续推进），因此挂起恢复后时钟连续性无法判定时须将旧租约保守降级为 `unknown`，要求原所有者回权威库复验 `fencing_epoch`（禁止跨重启直接比较新旧单调时钟与遗留 `lease_until`）。**边界：`Lease` 仅在具有共同可信时钟域与明确仲裁权威的范围内提供过期判定，不作为跨离线设备的全局租约**；跨设备离线授权继续使用 `Escrow` 切分、不可变事实与冲突对账。
4. **建议性写者提示（Advisory Hint）：** 如 `active_writer_hint` / `baton_handoff`，明确属于 UX 防呆线索而非硬性隔离原语，本身不是分布式锁或 Fencing Token。
5. **跨路径失步诚实状态契约（Honest State & Degradation Contract）：** 协议层状态类型必须显式区分未决、降级、并发与未校验态，不得将中间态呈现为已终结一致（如 `local_committed` vs `disaster_redundant`、`incomplete_unverified_txn` / `untrusted_unverified_txn` / `broken_dependency_closure` / `partial_blobs_local_only` vs 完整已认证 `finalized`、`Lifecycle Observations` vs 可含 `concurrent`/`unknown` 的 `Lifecycle Projection`、`human_authority` vs `unverified_import`）。

**PACELC / CAP / CALM / I-Confluence 术语边界：**

- **CAP** 仅刻画网络发生分区（`P`）那一刻在**线性一致性（Linearizability）**与**可用性（Availability）**之间的刚性边界；无分区正常连通时性能延迟（`L`）与一致性（`C`）的权衡须使用 **PACELC** 精确表述，不得混入 CAP。
- **CALM 定理边界：** 纯单调逻辑可在满足消息传播等模型前提时实现协调自由的**汇合计算（Confluent Computation）**；若具体数据类型采用 CRDT 实现，须另行验证其**强最终一致（Strong Eventual Consistency, SEC）**契约与副本传播前提。上述保证均**不同于 CAP 线性一致性（Linearizability）**（分区期间节点 A 仍无法当场读到孤岛 B 的未同步写入）。
- **非单调不变量不可靠单纯追加满足：** 仅靠只追加不可变日志，无法自动满足全局唯一性（如同 `thread_id` 下双端同时指定不同唯一协调权威）或有界资源总量守恒（如超额扣减配额）。一切非单调全局不变量必须经由 **`I-Confluence` 验证、可切分的 `Escrow` 有界配额，或显式同步协调 / 事后 `fail-closed` 对账**加以约束。

**无偏向核心与有偏向配置档的显式边界（Profile Spectrum）：** 任何落地运行时都会基于物理约束做出取舍；默认离线优先实现不影响内核端口向其他部署形态演进。本架构严格区分**“同构事件型可插拔 Profile”**与**“跨领域方法论同源方向”**：

- **同构事件型可插拔物理配置档（共享 `Pure Core` 的 `StoragePort`、`Sync/TransportPort`、`Coordination/ConsensusPort` 代码级端口）：**
  - **`Local-Offline Profile`（当前默认首个落地配置档）：** 本地事务库 + 不可变事务分片 + 独立 `Transaction Manifest` / `Finalization Certificate` + 内容寻址 Blob + 介质无关离线同步 + `thp fsck` 多头对账（显式偏向零守护进程、极简运维与断网可用）。端到端同步包、接收端验证与设备信任传播见 `docs/specs/offline-sync-and-trust-propagation.md`。
  - **`Shared-Log / Cloud-Object Profile`（可选演进方向）：** 无状态计算 + 共享分布式日志或云端对象存储条件写（CAS）作为主持久化与定序后端，适合弹性云原生协同与跨端实时同步。
  - **`Online-Consensus Profile`（可选演进方向）：** 常驻多节点控制面 + 共识组 + 活跃租约自动选主，面向在线低延迟强定序与自动容错切换服务。
- **低延迟紧耦合 Profile（共享同一 `Pure Core` 语义与记录格式，热路径证明摊销）：**
  - **`Low-Latency Directory Profile`：** 面向微秒级高局部性内存目录 / 硬件共享状态系统（如 WaveVM）。热路径使用内存页目录、单一信任域内本地定序与按 epoch 边界的批量证书，所有权、成员、迁移与故障切换以 `certified` 事实进入同一 `Pure Core`（见 0.1.2.2）。热路径延迟预算须以各目标场景实测为准。

上述三类可选 Profile 的部署前提、事务映射、故障边界、迁移协议与验收门禁统一见 `docs/specs/alternative-profile-contracts.md`。

### 0.1.2 多态一致性架构（Poly-Consistency Architecture）：PACELC 可调策略空间与可插拔仲裁者

**范式定义与目标：** `Pure Core` 遵循**多态一致性架构（Poly-Consistency Architecture）**——一种架构选型无关的通用分布式范式。传统分布式系统往往在起步阶段就必须全局选定一种固定骨架（例如选定强一致共识、无主 Gossip 或共享日志），该流派的长板与短板随之锁死在整个系统上，后续调整权衡通常意味着重写骨架与迁移数据。

本框架将“固定骨架选型”拆解为**按操作类 / 资源类可调的 PACELC 策略空间**（PACELC 完整涵盖分区期 `P → C/A` 与正常连通期 `E → L/C` 两个维度，天然包含 CAP）：
- 同一套系统内，不同操作与资源可以独立调节分区侧重（`certified` 偏 C、`provisional` / `monotonic` 偏 A、`escrow` 预切额度）与连通期延迟档（`sync` 偏 C、`async_bounded` 偏 L），并按需组合仲裁者与传播通道；
- 所有侧重产出**同一种自证明记录格式**（区别仅在于是否附带仲裁证书），因此调整权衡只需改策略配置或替换 Profile，无需更换骨架或迁移数据。

ThreadPass、WaveVM、PASM 以及其他涉及分布式状态的项目，均可直接在这一策略空间中按业务需要组合策略与 Profile。

#### 0.1.2.1 五条结构性原则

1. **传播无关正确性（Propagation-Agnostic Correctness）：** 每条记录自证明，至少携带内容哈希、签名主体（设备 / 节点密钥）、因果前驱、适用的 `fencing_epoch` 与（若有）仲裁证书引用。接收方离线即可独立校验与幂等并合（按内容寻址去重），安全性不依赖投递顺序、路径或次数。Gossip、直推、拉取、Relay Tree、共享文件夹、可移动介质、RDMA 都是 `Sync/TransportPort` 的可选实现，只决定收敛速度，不影响安全性。
2. **控制事实与数据事实同一验证路径：** 授权、撤销、`fencing_epoch`、租约、成员变更、仲裁证书与业务数据事件使用同一追加记录格式和同一校验规则。Profile 可为性能将热数据走独立物理通道，但不引入第二套语义或绕过校验。
3. **按操作类声明 PACELC 一致性策略（Consistency Policy）：** `Canonical Event Registry` 中每个操作类或资源类必须声明以下分区侧重之一，未声明则拒绝入库：
   - **`monotonic`：** 满足 CALM / `I-Confluence` 的单调事实。免协调，分区期间可写，恢复后自动汇合。
   - **`certified`（分区期侧重 C）：** 仅当附带该资源当前 epoch 仲裁者签发的 **`Arbitration Certificate`** 时才生效；分区期间无法联络仲裁者的一侧按 `fail-closed` 拒写（仅在策略显式允许时降级为 `provisional`）。
   - **`provisional`（分区期侧重 A）：** 先以明确标注的 `provisional` 事实接受并对读方可见，恢复后由仲裁者补发证书或生成 `Conflict Receipt` 进入裁决；适用前提是该操作不产生不可补偿的不可逆外部副作用。
   - **`escrow`：** 预切有界额度。分区内可在额度内本地推进，超出额度即转为 `certified`。

   同时为正常连通期声明延迟档：`sync`（先取证书再生效，侧重 C）或 `async_bounded`（先本地生效、在声明的时间窗内补齐证书，超时按策略回滚或补偿，侧重 L）。
4. **可插拔仲裁者（`ArbiterPort`）：** `Pure Core` 只定义仲裁者接口，不绑定具体裁决方式。接口输入为待定 / 冲突事实集与资源当前 epoch，输出为签名的 `Arbitration Certificate` 或 `Conflict Receipt`。Profile 可按资源选用或组合：
   - **`HumanArbiter`**：经 `ConfirmationProof` 的真人授权（ThreadPass 默认实现）。凭证有效性的引擎层地板为：Ed25519 签名自洽 + 签名者为该命名空间当前 active 的 pinned 设备 + key material 一致（commit 路径强制，fsck scan 对 committed history 做 crypto-static 验签）；内容绑定（`content_sha256` 与被确认内容的相等性）属应用语义，由类型 verifier 承担。**尽职声明：采用 hmac-only 通道凭证的类型，其 verifier 必须自行验证 HMAC——引擎无法裁决 channel secret，verifier 不验即等同裸奔**（xiaoc 裁决记账 2026-12-11）；
   - **`OwnerLeaseArbiter`**：持有当前 `fencing_epoch` 与租约的单一所有者（适用于 WaveVM 页 / vCPU 所有权、PASM 的 Authority Cell Primary）；
   - **`QuorumArbiter`**：按资源组建的 k-of-n 签名门限证书，不要求全集群常驻 Leader；
   - **`DeterministicRuleArbiter`**：确定性合并规则（如基于 HLC 的确定性排序），适用于经证明满足 `I-Confluence` 的域。

   仲裁者成员、密钥与门限本身也是日志中的 `certified` 事实，重配置由旧 epoch 的仲裁者签发证书。
5. **作用域递归与授权链组合：** 每个资源 / 命名空间拥有各自的仲裁者与策略，委派通过 `Capability + Escrow` 授权链表达；多层组织或故障域隔离由仲裁作用域与授权链自然组合而成，无需预设固定层数或拓扑。

#### 0.1.2.2 延迟分层与证明摊销（覆盖微秒级紧耦合系统）

对 WaveVM 页一致性、PASM 实时物理这类微秒~毫秒级热路径，Profile 无需逐条签名或逐条持久化，可采用批量 Merkle 证明、按 tick / epoch 边界的检查点证书，或在单一信任域内（同一进程 / 内核模块 / 硬件）本地定序并由边界背书。任何跨信任域可见、进入持久化或触发外部副作用的状态，必须在 epoch 边界被证书覆盖并经可见性与释放栅栏放行；尚未被证书覆盖的热路径中间态按诚实状态契约标记为非终结。

#### 0.1.2.3 常见架构模式在策略空间中的对应落点（示例）

固定架构流派本质上是上述策略、仲裁者与物理通道的一组全局预设。以下仅举几种常见模式为例，说明它们在本框架中如何作为局部可调组合出现，而不再是必须整体二选一的系统骨架（不限于此五例，主从复制、Actor 模型、事件溯源、纯 CRDT 等同理）：

| 常见架构模式（示例） | 在本框架策略空间中的对应组合 | 适用其专用物理 Profile 的场景 |
| --- | --- | --- |
| 小控制面 + 大数据面（如 K8s / Kafka / Ceph） | 原则 2：同一记录与校验路径，物理通道按吞吐分流 | 数据量或带宽要求独立高速数据通道时，由 Profile 分流 |
| Multi-Raft + 自动分片（如 Spanner / TiDB / CockroachDB） | 原则 4：按资源选用 `QuorumArbiter` + `certified` | 需要任意跨行强一致事务且无法拆为单调规则或 Escrow 时，接入 `Online-Consensus Profile` |
| 存算分离 + 共享日志（如 Aurora / Neon / SlateDB） | 不可变分片 + 内容寻址 + `StoragePort`（CAS） | 在线高吞吐或弹性云端协同场景使用 `Shared-Log / Cloud-Object Profile` |
| 无主 Gossip + Quorum（如 Dynamo / Cassandra / ScyllaDB） | 原则 1 + `QuorumArbiter`；以显式多前驱与 `Conflict Receipt` 替代静默 LWW 覆盖 | 需要大规模一致性哈希自动扩缩容时，由传输与放置 Profile 实现 |
| 分层联邦 / 多 Cell 隔离 | 原则 5：仲裁作用域与授权链递归组合 | 合规或故障域隔离要求物理边界时，按独立仲裁作用域加独立存储部署 |

#### 0.1.2.4 参考应用映射（验收靶标）

- **ThreadPass：** 会话事件大多为 `monotonic`；`coordinator_designated` 为 `certified`（`owner_lease`——初始协调者指定是空间所有者的创世行为，单 owner 本地存储中按 §4.3 退化形式验证）；合并/裁决类事实（`reconciliation_committed`、`result_accepted` 等）为 `certified`（`HumanArbiter`——必须以绑定操作内容的人工确认凭证为证书证据）；默认 `Local-Offline Profile`。
- **WaveVM：** manifest、成员、页 / vCPU 所有权 epoch、迁移与故障切换走 `certified`（`OwnerLeaseArbiter` / `QuorumArbiter`）；热路径走 0.1.2.2 的证明摊销。
- **PASM：** Authority Cell 的 Primary + Epoch + Lease 对应 `OwnerLeaseArbiter`；Persistent Chunk 条件写入对应 `certified`（CAS）；跨 Cell 普通交互对应带唯一事件 ID 的 `monotonic` / `provisional`；永久资产与所有权转移对应 `certified` + Durable 确认；多 Chunk 地形修改对应可恢复 Saga（`provisional` → 证书或补偿）；实时物理与弹道走证明摊销。

#### 0.1.2.5 `Pure Core` 业务无关化要求与通用性验收标准

- `Pure Core` 与 `Profile` 的类型、状态机和字面量不包含具体应用概念（应用信任分级、确认用途、收编来源分类及恢复胶囊业务字段均归属应用层，经 `application_payload` 与不透明字符串传递，并由 `npm run check:architecture` 持续门禁）；各应用通过 0.1.3 的应用注册契约挂载命名空间化记录类型，声明 `policy: 'certified'` 即自动触发提交期证书校验。
- **通用性验收标准：** 在 `Pure Core` 零改动的前提下，至少三种异构应用 / Profile 通过同一套 Core DST 与 `Profile Conformance` 测试（覆盖各一致性策略下的网络分区、仲裁者失联、旧 epoch 复活与重配置），即 ThreadPass（`Local-Offline` + `HumanArbiter`）、WaveVM 所有权与故障切换模型（`OwnerLease` / `Quorum` + 证明摊销）、PASM Authority Cell 与持久化模型。三类应用的最小靶标资源、记录类型、仲裁/证明摊销映射、场景矩阵与证据等级见 `docs/specs/heterogeneous-application-targets.md`。

#### 0.1.2.6 正交降档、证据等级与专用引擎性能持平条款

`certified` / `provisional` / `monotonic` / `escrow` 解决的是**分区期与连通期的一致性侧重**；它们不直接回答「同一条操作在证明强度、冲突证据与持久化强度上各付多少代价」。本节将后者拆为按操作类 / 资源类独立声明的三个正交档位，使同一系统内强证据账本与裸奔热路径共存，并使性能持平专用引擎成为可检验的架构要求而非口号。

**1. 三个正交降档维度（按操作类声明，缺省取最高档）：**

| 维度 | 档位（由高到低） | 语义 |
| --- | --- | --- |
| 证明档 `attestation` | `per_record` → `epoch_batch` → `none` | 逐条自证明签名 / 按 epoch 或 tick 边界批量 Merkle 背书（即 0.1.2.2 证明摊销）/ 单一物理信任域内本地定序不验签 |
| 冲突证据档 `conflict_evidence` | `preserve_receipt` → `deterministic` | 保留多前驱并发头并生成 `Conflict Receipt` 进入裁决 / 由 `DeterministicRuleArbiter`（如 HLC 确定性排序）按既定规则裁决，不生成回执、不保留被裁分支的投影位置 |
| 持久档 `durability` | `certified_durable` → `async_buffered` → `ephemeral` | 证书即提交且落盘 / 异步刷盘，崩溃可丢失未冲刷窗口 / 纯内存态，进程终结即消失 |

**证明档只管密码学背书，因果谱系元数据的去留不归它管。** `attestation` 三个档位的唯一语义是签名/背书强度；记录是否维护因果前驱谱系由两个正交因素决定：(a) `conflict_evidence` 档——`preserve_receipt` 按定义必须维护多前驱因果谱系（无签名的完整因果 DAG 是合法且有用的形态），`deterministic` 不要求；(b) 跨信任域传播需求——凡跨域传播的记录仍按原则 1 携带因果前驱。因此 `attestation: none` 消灭的是签名开销而非谱系本身；只有 `attestation: none` + `conflict_evidence: deterministic` + 单信任域的组合才实现零因果元数据写（此时单一信任域内的本地定序即可充当免费的确定性仲裁次序，无需任何附加谱系）。类型注册的三维度声明连同其组合语义一起构成该类的成本契约，消费方不得按单维度推断成本。

**`per_record` 的语义裁决为「出生时背书」（attestation-at-birth）：** 记录自存在之初即被背书覆盖、不存在未背书中间态窗口，即满足 `per_record` 强度；背书载体是逐记录独立签名还是覆盖该记录的事务级签名（如 commit-intent proof 之于批内记录）不影响档位归属。字面「逐记录 envelope」解释被否决——它会把一切批量背书系统（乃至 Git 的 commit 签名）全部降级，打击面过大且无安全收益；真正的判别量是「未背书窗口存在与否」而非签名粒度。

**2. 降级不改变记录的逻辑格式，只改变其物理开销。** 三个维度全取最低档的类，其记录仍属同一命名空间化类型体系、可用同一套工具链检视与重放；Profile 可在物理表示上省略对该类恒为常量或恒缺的字段（schema 派生省略），前提是重建语义确定性不变、且类型注册信息足以还原逻辑格式。逻辑同格式保证降档/升档只是改注册声明，不迁移数据、不换骨架。

**3. 冲突证据档的红线——禁止静默吞并。** `deterministic` 档的合法语义是「裁决规则是类型注册时显式声明的确定性函数，败者之不被投影是规则的确定性结果」，而非「后到者静默覆盖先到者」。追加日志本体不删除任何记录；被规则裁出的分支仍以原记录形式留存于日志，仅失去投影位置。**该留存义务按持久档衰减：** `certified_durable` 与 `async_buffered` 的类在其实际存续的日志范围内承担完整留存义务（`async_buffered` 未冲刷窗口内无论胜负一并丢失，不构成违反）；`ephemeral` 的类不持有持久日志，留存义务对之为空——此时红线的全部约束重量落在规则的注册期显式性与第 5 条的污染隔离上，`ephemeral` + `deterministic` 组合的合法性仅凭「规则显式声明 + 类语义容忍丢弃」维持，实现不得借零开销名义引入未声明的隐式覆盖。任何实现若使一条已接受记录在无显式确定性规则依据的情况下从投影与历史（以其持久档为限）中消失，即违反本基线；「LWW」仅在作为 `DeterministicRuleArbiter` 的 HLC 排序规则显式声明时才是合法实例，且其适用前提是该类语义上允许丢弃被覆盖值（如缓存、遥测最新值），不允许时类型注册必须选择 `preserve_receipt`。**适用域显式扩展声明：** 0.1.2.1 原则 4 将 `DeterministicRuleArbiter` 限定于「经证明满足 `I-Confluence` 的域」；本节将其适用域显式扩展至「语义上容忍丢弃被覆盖值的类」（正当性来源是数据丢失的语义可接受性而非合流不变量），两类正当性均须在类型注册时声明依据何者。

**4. 存量类型过渡条款。** 本节引入前已注册的类型须在审计中补登三维度声明；补登完成前，其实际证据等级按 `unknown` 对待——消费方不得因「缺省取最高档」而把未经审计的存量类型当作最高档证据信赖，实现方亦不得借缺省规则宣称其具备从未声明的强度。

**5. 证据等级诚实标注与污染隔离。** 记录的证据等级由其类的档位组合确定，低证据等级记录（`attestation: none`、或 `durability` 非 `certified_durable`、或未经证书的 `epoch_batch` 中间态）适用诚实状态契约的全部义务，并额外遵守：

- `certified` 操作的证书签发、Escrow 额度扣减与仲裁输入，不得将低证据等级记录当作可信因果依赖；可以引用其存在性，但引用方必须在证据中显式标注所依赖对象的证据等级。
- `fsck` 与恢复重建不得将低证据等级记录表述为不可篡改历史；`ephemeral` 记录本就不进入持久化恢复闭包。
- `attestation: none` 仅在单一物理信任域内有效；记录一旦需要跨信任域传播，出口边界必须重新背书（升级纳入 epoch 批量证明或逐条签名），或显式标注为未认证观测由接收方按 `unknown` 级保真留存。

**6. 专用引擎性能持平条款。** 对三个维度均取最低档的操作类，Profile 的热路径**必须能够实现为**不做任何超出等价专用引擎（如内存 KV、遥测摄取器、实时物理步进器）为同一操作所做工作的额外运行时开销——无逐条签名、无因果元数据写、无同步 fsync、无强制记录封套拷贝；语义层对该类是编译期 / 注册期元数据，不是运行期工作。此要求的成立依据是：降档后该类逐字节执行的硬件操作与专用引擎相同，剩余差异仅为抽象层间接性，在具备编译期单态化能力的 Profile（如 C/C++/Rust 实现）中可消至零。同时适用以下纪律：

- 持平是**可证伪的工程主张而非架构口号**：任何文档或对外陈述宣称某 Profile 在某负载上持平或接近某专用引擎，必须附同硬件、同负载、同耐久性配置下的对比基准证据；无证据不得宣称，证据过期或条件变更须重新测量。**对比基准必须测量系统级共存负载下的热路径**（同进程内其他类的 epoch 批量证明、日志 GC、`fsck` 扫描等背景开销按代表性配置开启），孤立微基准不构成持平证据。允许多个实现档位并存，「不说赶超、起码持平」的实现路径是先把额外开销降到可测量噪声内，再以基准数据证明。
- 持平比较的前提是**同档对比**：专用引擎不提供的能力（自证明、因果追踪、证书持久化）恰是降档剥离的东西；本架构的价值不在于在最低档「免费」获得这些能力，而在于同一系统内不同操作类可按需选择档位、同一类可随需求升降档而不换骨架不迁数据。
- 中间档（如 `epoch_batch` + `certified_durable`）的开销不以持平为目标，其开销上限与批量参数归属各 Profile 的验收契约，以实测为准。

**7. 与既有条款的关系。** 本节不放宽 0.1.2.1 的任何原则：`monotonic` 类的 CALM/`I-Confluence` 守卫、`certified` 类的证书门槛、传播无关正确性在各自适用范围内原样有效——`attestation: none` 的类按定义不跨信任域传播，故不与原则 1 冲突；原则 2 的「同一验证路径」约束的是进入跨域或持久化语义的事实，低档位记录在升级或标注后才进入该路径。升档（如从 `none` 升为 `epoch_batch`）不改变类型的逻辑记录格式，只追加证明与持久化义务。

### 0.1.3 Core 通用词汇、应用注册契约与通用投影

为落实 0.1.2.5 的业务无关化硬要求，`Pure Core` 与 `Pluggable Profile` 的代码、记录字段与磁盘布局一律使用下表的**通用名**。应用层名只出现在应用壳（CLI / Web / Prompt / 应用文档）中。本文第 1–7 章描述 ThreadPass 应用时沿用应用层名，与通用名一一对应：

| Core 通用名 | ThreadPass 应用层名 | 含义 |
| --- | --- | --- |
| `namespace_id` | `project_id` | 一组协作空间所在的命名空间 |
| `space_id` | `thread_id` | 一个独立协作空间（拥有自己的锚点 DAG、Journal 与协调权威） |
| `lineage_id` | `stream_id` | 空间内一条规范谱系（ThreadPass 中即一条规范会话流） |
| `anchor_id` | `anchor_id` | 谱系上的已发布状态锚点 |
| `coordinator_lineage_id` / `coordinator_designated` | `main_stream_id` / `main_designated` | 空间内被指定为最高协调权威的谱系及其创世事实 |
| `record` / `record_type` | `event` / `invocation` / `control` 三类 IR 及其 `type` | 通用自证明记录；类型由应用注册 |
| `merge_receipt` | `reconciliation_record` | 多来源合并回执框架；回执内容由应用定义 |
| `external_binding` / `binding_epoch` | `host_session_id` 绑定 / `host_window_epoch` | 外部工作副本的单一活跃绑定及其 fencing 世代 |

跨谱系信箱、`Capability + Escrow` 授权链、Coordinator Journal、事务清单与终结证书、一致性策略表与 `ArbiterPort` 属于通用原语，留在 `Pure Core`。

**应用注册契约（Record Type Registration）：** 每个应用以命名空间化的全限定类型名（如 `threadpass:human_message`、`threadpass:transcript_locator`、`wavevm:page_owner_certified`、`pasm:cell_primary_certified`）向 `Pure Core` 注册其全部记录类型。每个类型必须声明以下六项：
1. **结构校验：** 负载的确定性校验函数。
2. **一致性策略：** 按 0.1.2.1 第 3 条声明的 `OperationPolicy`。
3. **脱敏器：** 入库前对负载执行的脱敏或规范化。
4. **证据提取：** 从负载中取出需原子消耗的 `ConfirmationProof` nonce 和需校验的 `ArbitrationCertificate`。
5. **投影器：** 见下文“通用投影”。
6. **可选渲染器：** 供应用壳展示。

未注册类型的本地写入一律拒绝。来自其他设备的未知类型记录按 `unknown` 保真留存，但永不投影、永不授信。

**通用投影（Generic Projection）：** Profile 只提供一个通用投影库，键为 `(space_id, projection_name, key)`，值为确定性 JSON。投影器是纯函数，输入为记录与该键当前值，输出为对投影键的写入或删除。约束如下：
- **重建即重放：** `fsck` 重建按因果序重放全部已认证记录。
- **结果与重放顺序无关：** `monotonic` 类型的投影必须满足交换律、结合律与幂等。`certified` 类型的投影必须按记录携带的 epoch 与证书裁决，不得以重放先后决定结果。同一资源出现相同 epoch 的两份不同证书时，判为冲突并隔离，不得静默忽略任一份。
- **Profile 内不得出现任何按应用类型分支的逻辑：** 例如对 `transcript_locator`、`host_binding`、`workspace_manifest`、信箱投影的专门处理，均须迁入应用注册的脱敏器、证据提取与投影器。

**代码布局：** `src/core/`（通用内核）、`src/profile/<profile>/`（通用存储与传输）、`src/apps/threadpass/`（ThreadPass 的类型、注册、投影器、服务与壳）。其他应用置于 `src/apps/<app>/`，或在独立仓库中以依赖包方式引用 `Pure Core`。

**存储格式指纹：** 存储根目录记录当前 SQLite/目录结构与已注册记录类型语义（domain/namespace/type、策略与注册钩子形状）的哈希作为格式指纹；指纹不符时，程序拒绝打开并提示在干净目录重新 `init` / `adopt`。
### 0.2 逻辑模块边界、三层单向解耦与运行时基线

每个子系统须声明其职责、非职责、公开接口、允许的实现依赖以及私有状态。**内核与上层应用强制实行严格的三层单向解耦（`Pure Core ← Pluggable Profile ← Application Shell`）：**
- **`Pure Core`（事件型通用分布式状态与协调内核）：** 零业务领域耦合，同时零具体磁盘、网络拓扑或常驻守护进程假设；仅面向与其抽象契约相容的事件型、历史可追溯、允许异步分叉系统，定义不可变事件与三关系正交图、CALM/`I-Confluence` 守卫、Capability + `Escrow` 授权链、三态信箱状态机、接缝原语与状态契约（Visibility Barrier / Fencing Token / Lease / Advisory Hint / Honest State Contract）及 `StoragePort` / `Sync/TransportPort` / `Coordination/ConsensusPort` 抽象端口。
- **`Pluggable Profile`（有偏向可插拔物理配置档）：** 依据目标场景实现上述抽象端口并显式声明自身物理偏向、端口契约满足边界与并发/持久化约束，禁止将任一具体 Profile 的部署限制（如单机 SQLite 或离线手工对账）反向写死进 `Pure Core`。
- **上层 ThreadPass 应用薄壳（`Application Shell`）：** 首个挂载在 `Pure Core + Local-Offline Profile` 之上的参考应用薄壳，仅通过公开契约接口交互，负责将 AI 协同领域概念（Canonical IR、统一粘贴 Prompt 往返模板、`Current Role Briefing` 认知简报、信任围栏与宿主预算）映射为内核状态操作；所有源适配器与目标适配器之间通过 Canonical Session IR 及显式宿主描述符交互，禁止新增绕过规范 IR 的私有直转路径或模块间依赖环。应用壳仅通过 0.1.3 的应用注册契约挂载自身记录类型，不得在 Core 或 Profile 中留下应用专属代码。

**三层验证与确定性仿真门禁（Core DST / Profile Conformance / Fault Integration）：** 仿真测试与真实物理存储/进程的失效模式不同，内核与配置档须依次通过三层验证后方可放行：
1. **Core DST + 关键协议状态空间探索：** `Pure Core` 配套单机可重放随机种子的确定性故障仿真（DST）及关键状态机协议的模型检查/状态空间探索，在给定端口契约下证明核心状态机在分区、并发头、乱序、撤销与权威重建下的 Safety 不变量。
2. **Profile Conformance（端口一致性契约测试）：** 针对每个真实 Profile（如 `Local-Offline`、`Shared-Log`、`Online-Consensus`）的可执行契约测试集，直接验证其 `StoragePort` / `Sync/TransportPort` / `Coordination/ConsensusPort` 实现确实兑现 `Pure Core` 所依赖的原子性、Fencing Token 检查、Lease 语义与 `Transaction Finalization Certificate` 校验契约。
3. **Profile Integration & Fault Injection（真实端到端故障测试）：** 在真实进程中断、半写落盘、文件缺片拷贝与跨机同步下验证端到端崩溃前滚与隔离恢复行为。

默认 `Local-Offline Profile` 运行时基线统一为**零第三方运行时依赖的纯 Node.js 单包 CLI/库**（`package.json` 的 `dependencies` 必须为空，核心、配置档与参考应用壳均保持零第三方运行时依赖；CLI 主命令统一为 `thp`，配套按需唤起、用完即退的临时本机 Web 交互入口 `thp web`，基于内置 `node:http` 与内嵌静态单页实现、不作为后台常驻守护进程，并与 CLI 保持**参数级全量功能齐平**，完整覆盖顶层两动词入口（`save` / `out`）及全部底层命令（`init` / `status` / `adopt` / `reconcile`〔含 `batch-pack`〕/ `handoff` / `ingest` / `fork`〔含 `batch`〕/ `mailbox` / `grant` / `lifecycle` / `recover` / `harvest` / `host` / `native-resume` / `profile` / `sync` / `disaster` / `migrate` / `peek` / `grep` / `gc` / `device` / `fsck`） 以及双向 `.md` 完整/分片导入导出；包名与本机存储命名空间保持 `threadpass` / `~/.threadpass/`）：
- **支持与验证矩阵：** 最低支持版本为 **`Node.js 22.18.0`**；受支持 LTS 主线覆盖 **`22.x`、`24.x`、`26.x`**（优先围绕当前 **`Node.js 26 Active LTS`** 验证）；CI 须同时覆盖最低支持版本（`22.18.0`）与全部受支持 LTS 主线（`22.x`、`24.x`、`26.x`）的最新版本。源码使用 TypeScript 编写，发布前必须通过完整静态类型检查（`tsc --noEmit`）并交付标准编译产物。
- **实验/演进 API 隔离：** 内置事务存储（`node:sqlite`）与内置压缩编解码（`node:zlib` 含 Zstandard 流原语）在部分受支持 Node 版本中仍存在实验或演进差异，二者必须封装在独立的基础设施抽象接口（`StateStore` / `CodecProvider`）之后，并配套跨上述全部受支持 LTS 版本的兼容性回归测试。持久化数据库表结构与历史归档格式严格独立于运行时内部实现细节，保证跨 Node 大版本长期可读。
- **默认配置档架构禁区与可选外部工具：** 在当前默认 `Local-Offline Profile` 中，不得引入外部解释器形成双运行时栈，不得引入常驻后台守护进程、实时网络消息代理、外部数据库服务或自建模型推理运行时（该限制属于默认离线配置档边界，而非对 `Pure Core` 理论或其他可选 `Online-Consensus` / `Shared-Log` Profile 的封闭）。**Git 仅为可选外部增强工具，而非核心运行时前提**：在未安装 Git 或无代码仓库的场景（普通目录或纯对话）下，核心会话管理、事务归档、协调日志、脱敏与分片投喂须可完整运行。

### 0.3 状态权威、双存储分工与宿主副本

*作用域声明：本节定义默认 `Local-Offline Profile` 对 `Pure Core` 抽象端口的具体落地方案；其余演进 Profile 可选用共享分布式日志或在线共识存储实现等价的权威语义契约。*

对每项关键状态，须明确其作用域、语义权威、并发仲裁方式、派生副本与恢复规则：

- **本地事务控制库、不可变会话归档与协调日志共同构成跨平台语义权威**，默认位于 `~/.threadpass/`，作用域精确到 `{project_id, workspace_id, thread_id, stream_id, anchor_id, event_id, invocation_id, dispatch_id, grant_id, journal_event_id, input_dependency_id, provenance_ref, reconciliation_id, work_item_id, recovery_id, coordinator_epoch, txn_id}`；当前协作空间的 `main_stream_id` 是指向其中一个 `stream_id` 的角色指定，不构成独立于会话流的第二套身份，也不存在跨所有协作空间的全局唯一 Main：
  - **`state.sqlite`（开启 `WAL`、`busy_timeout` 与 `BEGIN IMMEDIATE` 排他写事务）** 是当前本地规范存储内所有**可变控制状态与并发仲裁**的权威（已发布流头指针、谱系边索引、CAS 乐观锁版本、事务提交意图与流写入租约 `txn_log`、当前 Main 的本地协调写入世代、派发/授权/任务/恢复关系索引、信箱队列状态、祖先可达缓存及 Blob 引用索引）。其中协调日志投影、账本索引与 `lineage.json` 均须可由不可变记录重建；它们不得取代不可变事件作为历史事实依据。
  - **`history/committed/` 与 `blobs/objects/`** 是已提交会话事件及内容负载的不可变归档权威。`blobs/staging/` 与 `history/staging/` 均属于事务暂存区；未被已提交事务引用的暂存对象不得进入归档检索面。Blob 在提交意图落账、对象发布完成且引用登记可验证后，才成为已提交归档对象；只有关联事务完成 `Finalize`、锚点进入 `published` 后，该对象才可作为活跃会话上下文被消费。
  - **`coordination/journal/committed/` 是当前 `thread_id` 的协调事实日志权威（Coordinator Journal）**，与 Main 的对话/模型交互历史分离，采用不可变追加记录，专门保存派发、授权授予/撤销、成果回执与采纳、分支放弃、恢复、收编及归并裁决等改变协作空间控制状态的事实。它不是第二份 Main，也不保存完整会话对话；`state.sqlite` 中的协调账本表是其可重建的并发控制投影。Journal 可在 Main 会话流丢失时重建协调视图，但不能恢复 Journal 从未记录的 Main 对话或决策。
  - **独立灾备副本**须包含已提交 Coordinator Journal 事件及其依赖的获准 Blob、派发胶囊和校验清单，并放置在与主存储不同的故障域。只有在副本内容及引用完整性得到验证后，相关状态才可标记为 `disaster_redundant`；否则只能诚实标记为 `local_committed` / `local_only`。是否要求关键操作在投喂前取得独立副本确认，由明确的持久性策略决定，系统不得把单机落盘描述成独立灾备。
- **各原厂 Agent 客户端内部的本地或远端会话存储**仅构成特定会话流在当前执行阶段的**宿主工作副本（Host Working Replica）**，不会仅因持有最新交互字节就成为全局谱系权威。
- **核心概念三分法（逻辑主会话 / 宿主原生会话 / 当前主 Agent）：**
  1. **逻辑主会话（Canonical Main Stream / `thp` Main）：** ThreadPass 内核里由 `main_designated` 锚定、指向某条规范 `stream_id` 的唯一权威逻辑主线。**核心原则：** 任何外部 IDE、CLI、Agent 框架或网页客户端里的原生会话记录都不是主会话。
  2. **宿主原生会话（Host Session / Ephemeral Carrier）：** 外部工具或网页端里的单个对话窗口及其原生历史文件（无论本地 `.jsonl`/`.json` 还是云端会话），仅为某一工作阶段临时承载逻辑流的工作副本，可随时替换、分流或收编。
  3. **当前主 Agent（Active Main Agent）：** 此时此刻正在替逻辑主会话值班执行、统筹决策或对接派发的那**一个具体 AI 模型实例**（即便当前只有一个 Agent 在独立工作，它也只是“当前值班的主 Agent”，而不是逻辑主会话本体）。当更换模型、耗尽上下文重开窗口或从云端切换到本地时，替换的是“主 Agent”躯壳，背后延续的仍是同一条“逻辑主会话（thp Main）”。
- **宿主会话文件定位符、可选上传副本与可达性契约（Host Transcript Locators & Reachability）：**
  - 定位符存储格式保留五类 `locator_origin`，安全语义归为四档：**`operator_verified`**（本机操作者在 CLI/Web 明确提供的本机路径、机器归属与 `host_session_id`）、**`system_prompt_provided`**（宿主系统提示词直接提供的会话 ID/路径）、**`model_probed` / `model_reported`**（模型探测或无法细分的模型报告，均属未验证模型来源）与 **`unknown_null`**（纯云端/沙箱等确实无路径可读时诚实留 `null`）；**仅 `operator_verified`** 可直接触发本机 `existsSync` 可达性判定与 `host_bindings` 绑定，模型禁止自声明 `operator_verified`（越权声明一律降级为 `model_reported` 并告警），非操作者来源路径统一标为 `SYSTEM_PROMPT_PATH_UNVERIFIED` / `MODEL_PROBED_PATH_UNVERIFIED` / `MODEL_REPORTED_PATH_UNVERIFIED`，禁止冒充本机已验证文件或劫持绑定。（注：自动脱敏覆盖已知凭证模式，不包含通用 PII 识别；Web 单次 JSON 上传上限为 4 MiB。）
  - 当工作流跨越多个同机 AI 工具（共用本机文件系统、需要 `grep` 原始历史明细）、跨设备离线同步、Web 上传导出记录及仅存于云端沙箱的 Agent（如无本机盘会话文件的云端 Agent）时，收编、检查点备份、合并提交与派发均可附带 `HostTranscriptLocator` 控制记录并持久化进不可变分片、`state.sqlite` 及派生只读索引 `transcript-index.json`（与 `lineage.json` 同级，支持 `thp fsck --rebuild` 完整重建）。
  - 定位符须**强制携带可靠机器标记与机器归属**：`LocalOfflineEngine` 基于 OS 安装级唯一标识单向 SHA-256 截断派生稳定硬件/系统指纹 **`machine_fingerprint`**（`mach_<12hex>`，Windows 取 `MachineGuid`、Linux 取 `/etc/machine-id`、macOS 取 `IOPlatformUUID`），确保同一台物理机在不同 `THREADPASS_HOME` 目录下保持一致、且不随客户端应用缓存漂移；每条定位符入库均强制打上 `recorded_by_machine_fingerprint` + `recorded_by_hostname` + `recorded_by_device_id`，本地文件路径同时绑定 `machine_fingerprint` + `machine_hostname` + `machine_device_id` + `file_path`（同物理机跨隔离目录通过 `machine_fingerprint` 仍可识别为 `LOCAL_GREPPABLE`，异机则明确标 `OTHER_MACHINE`）。支持 Web 会话**可选上传原始会话文件文本**（先全量流式脱敏再内容寻址存入 `blobs/objects/`）；对纯云端或缺失本地文件的来源，保留 `cloud_remote`（记录 `cloud_provider` / `host_session_id` / 脱敏 `remote_uri`）或 `placeholder_unavailable`（区分 `UNKNOWN_NULL` 与 `PLACEHOLDER`），禁止静默伪造本地路径。
  - 生成 Reconcile / Handoff / Fork 信封时，系统按当前宿主机器环境动态标注每条定位符的**实际可达性**（`LOCAL_GREPPABLE` / `LOCAL_FILE_MISSING` / `OTHER_MACHINE` / `UPLOADED_TRANSCRIPT_BLOB` / `CLOUD_ONLY / NO_LOCAL_FILE` / `NO_TRANSCRIPT_FILE / PLACEHOLDER`），并明确提醒接手 AI 其对全量原始会话日志的可见性是否完整（例如本地接手 AI 可 `grep` 全部同机本地日志，但无法触及 `CLOUD_ONLY` 云端副会话；反之兼容云端宿主若可访问对应提供商 `host_session_id` 则可自行反查），并将谱系与定位符以**阶段压缩 DAG 视图（`lineage_dag_locators`）**渲染给接手 AI：同一流上连续且绑定同一会话文件的锚点合并为单个阶段块，遇 `fork`、多父 `reconcile` 或宿主窗口切换自动切块，每块直接内联可达性路径与 `session_beacon`（`thp-sid-<32hex>`，旧流回退 `session_file_id` / `thp-loc-...`）；内联块数受主机预算约束（DAG 内联块默认 16 块；并行保留的扁平定位符明细表内联上限 12 条，承载 superseded 多位置明细），溢出部分折叠并指向 `lineage.json` 与 `transcript-index.json`。
  - **会话身份与位置分离（三层信标模型，详见 `docs/specs/host-descriptors-and-adapters.md` §3）：** 外发 Prompt（`adopt-extract` / `checkpoint` / `handoff` / `reconcile` / `fork`）嵌入 128-bit CSPRNG 随机签发的会话实例身份 **`session_beacon`**（`[THP_SESSION_BEACON: thp-sid-<32hex> | stream=<stream_id>]`，不从聊天内容计算；无信标的旧流兼容回退 `thp-loc-<20hex>` 与 `session_file_id`）。`thp locate` 仅在结构化宿主日志的真实人类输入块（非助手回复、非工具结果）中命中有效声明并结合原生 ID 核验时升级为 `operator_verified`；仅当命中同一 `session_beacon` 的记录具备相同的 `{ provider, host_kind, account_scope, native_session_id }` 四元组时才自动归并为物理副本（旧位置标 `SUPERSEDED_LOCATION` 或 `COMPANION_VIEW`）；**无原生 ID 的纯文本绝不凭前缀哈希自动合并**，不同原生 ID 或无原生 ID 的多份候选一律并列标为 `AMBIGUOUS_CLONED` 且不阻断正常保存。**机器指纹只用于可达性判定、VM 克隆检测与共享目录路径映射，不参与“是否同一会话”的判定。** 网页 AI 账号级导出（如 `conversations.json`）逐对话校验真实人类输入块并抽取命中对话存为脱敏 Blob；`thp locate` 通过外发内容哈希台账精确跳过 ThreadPass 自身生成的信封文件，禁止靠开头字样启发式误伤真实 `.txt`/`.log` 转录。会话导出由宿主或用户执行，不交给模型逐字复述。
  - **分片方向与决策权：** ThreadPass 发往模型的信封按宿主预算由 ThreadPass 分片；模型回传的 checkpoint / receipt 是否分片由模型依据自身单轮输出上限自行决定，按 `part_group_id` / `part_index` / `total_parts` / `is_final` 输出完整的独立 JSON 片段，由 ingest 统一重组。直接粘贴与 `.md` 文件上传、CLI 与 Web 走同一重组路径。
- 宿主工作副本产生的新增交互，只有在来源验证、凭证脱敏、事务级分片暂存刷盘、SQLite 提交意图登记、Blob/历史分片发布及最终头指针激活全部完成后，方可成为规范谱系中的可见新状态；协调操作还须在同一提交协议中落入 Coordinator Journal。

### 0.4 跨子系统交互契约

每条跨领域规则仅有一个归属规范及稳定章节引用，其他规范直接引用而不重复定义：

| 交互契约 | 归属定义 | 必需消费方 |
| --- | --- | --- |
| 通用分布式系统模型（`Universal Distributed Systems Model`）、事件型 `Pure Core` 适用范围、六步推演闭环、接缝原语与状态契约（可见性栅栏 / `Fencing Token` / `Lease` / `Advisory Hint` / `Honest State Contract`）、CAP/CALM/SEC/`I-Confluence`/PACELC 术语边界与三层验证契约（Core DST / `Profile Conformance` / Integration Fault） | `docs/specs/universal-distributed-kernel.md` | 全部内核子系统、Profile 实现、ThreadPass 应用薄壳、架构变更评审与测试套件。 |
| 事件、模型调用及输入投影语义、工作区清单、版本演进、规范事件注册表与未知块契约 | `docs/specs/canonical-session-ir.md` | 全部源适配器、打包器、归档与 Blob 存储、原生目标写出器。 |
| Lineage DAG、Input Dependency、Provenance、事务级分片发布、`Transaction Manifest` 与 `Transaction Finalization Certificate`、读写屏障、Blob 孤儿回收、崩溃恢复、归并/重协调协议及信箱 | `docs/specs/lineage-dag-transactions-and-mailbox.md` | 协调层、收编/恢复器、多路重协调器、信箱状态机与故障恢复器。 |
| 信息完整性下限、三尺度计量、预算置信度与宿主自适应上限 | `docs/specs/completeness-floor-and-host-budget.md` | 交棒打包器、归并配额分配器、原生目标预检器。 |
| 跨块滑动窗口流式脱敏、跨平台独占 ACL、Blob 寻址/回收与介质无关离线同步白名单 | `docs/specs/redaction-acl-and-blob-store.md` | 初始化器、收编/回收器、归档与信箱存储、备份同步与 `fsck`。 |
| 信任来源认证链、哈希绑定的人类确认凭证、双态交接单、统一粘贴 Prompt 往返闭环、认知角色简报与身份重框定（`Current Role Briefing`）、三级连续性等级与非指令围栏 | `docs/specs/prompt-handoff-trust-and-harvest.md` | 交互协议模板、导入验证器、协调层、打包器、CLI。 |
| 五维结构化宿主描述符、能力路由（以通用粘贴 Prompt 宿主为一等默认路径，本地/旁路采集与原生写回为可选外挂）与运行态锁门禁 | `docs/specs/host-descriptors-and-adapters.md` | 全部源/目标适配器、CLI 调度器、隔离环境导入导出桥。 |
| Main 角色指定、Coordinator Journal、派发授权委派、派发/恢复关系、野生来源固定收编、多 Main 独立性与灾难恢复 | `docs/specs/session-lifecycle-and-disaster-recovery.md` | 协调层、`fork`/`adopt`/`recover`、授权校验、归并器、`fsck`、全部会话与宿主交互入口。 |

### 0.4.1 四项核心协调与关系约束

以下四项均为规范性核心约束；具体 Schema、签名/授权凭证格式、存储布局和状态机由对应子系统规范定义，不在本基线提前锁定实现细节：

1. **派发权限委派：** Main 的协调权不自动传递给子会话。任何子会话创建正式子流的权限必须来自可验证、范围受限且可撤销的显式授权；再委派必须被明确允许，并且只能缩小不能扩大原授权范围。
2. **Coordinator Journal 独立灾备：** Main 对话历史与协调事实日志分离。派发、授权、回执、采纳/拒绝、放弃、恢复、收编和归并裁决等关键事实必须有不可变日志记录；SQLite 账本为可重建投影。只有经验证的独立故障域副本才构成独立灾备保证。
3. **关系语义分离：** Lineage、Input Dependency、Provenance 分属不同关系域。因果谱系 DAG 只表达规范会话状态的继承；输入依赖记录实际消费的规范化输入；来源追溯记录证据出处。三者可互相引用，但不可互相冒充。
4. **野生收编后的独立性：** 收编必须固定到可验证检查点并物化所需内容；新 Main 取得的是自己协作空间的独立协调权，而非对来源会话的所有权或旧 Main 的继任权。旧 Main 复活不自动改变新 Main。


### 0.5 有界资源、预算优先级与安全门禁

系统须保证超大宿主会话下的流式有界内存开销、异构目标窗口下的自适应有界投喂体积，以及可验证的脱敏与权限闭环：

- **流式读取与单记录体积上限：** 源读取器须逐条流式解析宿主记录，禁止一次性载入完整历史文件。单条事件的内联文本设硬性体积上限；超出上限的超长工具输出或二进制/多模态负载须流式分流至 `blobs/` 内容寻址存储，并在事件内仅留结构化摘要与哈希引用，防止单条巨型记录破坏有界内存保证。
- **信息完整性下限与宿主有效预算上限（Completeness Floor & Effective Host Ceiling）：**
  - 系统不以固定最小 Token 数冒充信息完整性，而是定义**五要素结构完整性下限**：① 交接单（模型撰写或确定性客观现场包）；② 最近 $K$ 轮原始真实交互；③ 最近关键工具调用、执行结果及未决错误输出；④ 显式未完成任务与阻塞项；⑤ 工作区状态清单及未提交变更警示。活跃内容低于默认短会话免裁剪阈值且未超出目标有效预算时，须 **100% 原文保留**。
  - 预算引擎同时追踪**实际 UTF-8 字节数**、**源端 Token 估算**与**目标宿主双层预算上限**：① **总有效可用上下文上限（`effective_context_budget`）**（扣除目标宿主自身系统提示词、工具定义、平台注入预留，并计入异构分词器膨胀安全系数与分片协议轮次开销）；② **单次输入载荷上限（`per_turn_input_limit`）与附件规格限制（`attachment_limits`）**。对于不提供精确剩余容量接口的隔离环境，明确标定 `context_budget_confidence = heuristic`，保守预算上限仅作防溢出估算而非容量承诺。
  - **刚性裁决优先级与分片边界：`目标宿主有效可用总预算上限 > 信息完整性下限`**。当内容未超出总有效上下文上限、但超出单次输入或单附件上限时，允许按分片投喂协议拆分交付；但**分片只解决单次输入上限，不借分片绕过总有效上下文上限**。总预算装不下完整保底要素时，按确定性优先级阶梯折叠次要历史输出并保留历史/Blob 指针；若目标窗口窄至无法容纳最核心交接头部与工作区状态警示，须闭环拒收报错（fail-closed），禁止强行溢出或静默丢弃核心状态。
- **双端脱敏、不可扫描负载隔离与显式清理边界（Fail-Closed Redaction）：**
  - **入站流式脱敏：** 流式脱敏管道须采用跨缓冲区重叠滑动窗口以识别跨 Chunk 边界凭证及多行密钥块，所有入库文本与结构化字段须在内存中完成已知机密模式与用户自定义机密表清理并通过二次复核扫描；对于无法执行文本扫描的不透明二进制负载，默认标记为 `unscannable_binary` 仅限本机隔离存储或按策略拒绝入库，禁止未经显式放行随交棒包或外部仓库外发。未脱敏中间明文不落盘。
  - **出站复核门禁（Outbound Egress Gate）：** 向外部宿主组装交棒信封/分片或导出离线灾备包前，须按当前最新的脱敏规则表与 `sync_policy` 对拟外发内容再执行一次出站复核，拦截因历史入库后新增自定义机密或标记为 `local_only` 而产生的外泄风险。
  - **事后漏脱敏清理边界：** 不可变归档一旦在事后被发现漏脱敏，禁止静默原地篡改已提交分片或 Blob；须通过显式可审计的墓碑化（Tombstone）或重打包清理流程断开/替换敏感负载，并诚实声明此前已外发至外部宿主或远端副本的明文无法由本地清理自动撤回。

## 1. 项目目标、三层定位与连续性边界

本项目采用明确的**「`Pure Core` 无偏向内核 + 可插拔有偏向物理 `Profile` + 极简应用薄壳」三层定位**：

- **`Pure Core`（事件型通用分布式状态与协调内核）：** 面向事件型、历史可追溯、允许异步分叉系统的纯状态机与协调原语核心。内核不感知 Prompt、Token 或模型角色，只维护原子提交/可见性契约、内容寻址对象、三关系正交图（Lineage / Input Dependency / Provenance）、CALM/`I-Confluence` 分层协调日志、Capability + `Escrow` 有界授权链、三态异步信箱及接缝原语/状态契约，通过抽象端口向外部暴露配置档无关的可组合能力（其适用范围边界见 `0.1.1` 节）。
- **`Default Local-Offline Profile`（首个显式有偏向的物理配置档，同时开放 Profile 谱系扩展）：** 将抽象端口首先落地为无守护进程、离线优先的本地事务控制库与不可变分片实现（默认位于 `~/.threadpass/`，支持 `THREADPASS_HOME` 覆盖），既以最低运维成本在最恶劣的离线/异构环境中验证 `Pure Core` 完备性，又明确保留向 `Shared-Log / Cloud-Object`、`Online-Consensus` 两个**同构代码可插拔 Profile** 及 `Low-Latency Directory` **证明摊销同构 Profile** 演进的开放路径。
- **上层 ThreadPass（`thp` 参考应用薄壳）：** 挂载在 `Pure Core + Local-Offline Profile` 之上的首个极简参考应用，以**“统一用户粘贴 Prompt 往返闭环”**作为一等交互基线，支持无共同祖先多源收编、任意层级并发裂变、跨辈分局部重协调及平行流异步协作；本地日志抓取、旁路事件采集器、Skill 与原生存储写回均仅为可插拔外挂增强。

### 1.1 渐进心智原则（Progressive Disclosure）

通用分布式内核及会话 DAG 不应成为日常使用的前置认知门槛。在默认单流与常规协同场景下，用户日常界面收口为**“领取标准 Prompt → 粘贴进任意目标宿主 → 将输出粘贴回存”**的极简单一闭环；多源收编、并行裂变、多路重协调、跨流发信及多设备离线对账能力按需显现，不向普通工作流暴露底层图谱与日志复杂度。

### 1.2 连续性承诺等级

系统迁移的是**可观测的会话上下文、因果历史与任务工作区状态**，而非源模型内部不可导出的隐式推理状态或专有运行态。所有跨宿主接力须显式标定其连续性等级，不得混淆等级或静默降级：

| 连续性等级 | 语义边界 |
| --- | --- |
| `Native Resume` | 经已验证目标适配器将活跃上下文投影至本地宿主原生存储，由宿主按原生机制恢复会话（可选增强）。 |
| `Prompt Reconstruction` | 基于规范历史与 `model_authored` 交接包生成标准注入信封（经统一粘贴闭环或 CLI 加载），在目标宿主发起具备完整上下文连续性的新一轮模型调用。 |
| `Evidence Recovery` | 源宿主因额度耗尽、限流或崩溃未能完成语义收尾，由系统零模型提取客观历史/原生日志与工作区状态清单构成 `evidence_based` 现场恢复包。 |

### 1.3 Main 规范会话、协作空间与最高协调权威

**Main 首先是一份具体的 ThreadPass 规范会话（Canonical Session），而不是脱离会话文件而长期存在的抽象逻辑身份，也不是 Agent、模型进程或原厂宿主。** 在一个协作空间（`thread_id`）内，被明确指定为 Main 的规范会话流（`main_stream_id`，本质上也是普通 `stream_id`）是该空间的最高协调权威。Main 的会话流保存自身的规范交互历史；该协作空间的 Coordinator Journal 则独立保存派发、授权、回执、采纳和恢复等协调事实。Main 的权威来自 Main 指定记录及可验证的协调日志，而不是来自某个模型是否在线。**模型会话窗口内的“认知角色认同”由应用壳在信封顶部显式注入（`Current Role Briefing`），而协作空间内的“权威身份与派发裁决权”永远归属底层规范流与协调日志，两者严格分离。**

- **会话文件优先：** 本架构中 Main、A、B、C 等名称首先指采用 Canonical Session IR 的规范会话流/会话归档。本地 CLI/IDE 客户端、云端隔离沙盒、网页及移动端聊天客户端等均只是这些规范会话当前可连接的宿主或工作副本；Agent 只是读取、生成或执行交互的运行时主体，不是 Main/A/B/C 的身份本身。宿主迁移或原厂会话文件丢失，不会自动改变仍然可用的规范会话身份。
- **Main 是协作空间内的权威，不是全局唯一身份：** 每个 Main 只对其自身协作空间及其明确纳入的分支、派发和协调记录拥有最高协调权。ThreadPass 可以同时存在任意多个 Main；它们可以完全无关，也可以通过显式来源引用、消息、收编或归并建立联系，但不会因此形成天然的上下级关系，也不会自动共享或转移协调权。不同 Main 必须具有不同的 `thread_id` / `main_stream_id`。
- **不强制 Main 宿主常驻：** Main 规范会话可以由不同宿主读取和继续，也可以暂时没有在线模型执行它。用户可通过受信任 CLI 对该 Main 已授权的协调记录执行派发、核对、采纳和归并；这不意味着 CLI 本身成为另一份 Main 会话。
- **结构平权、角色有界：** 所有 `stream_id` 在因果 DAG 中仍然遵循同一套锚点和父边规则。Main 的最高协调权不使其自动成为每个子流的因果父节点，也不意味着 Main 拥有子流未提交或未回传的全部原始历史。`anchor.parents[]` 只表达实际继承的已提交历史。
- **Main 丢失不自动产生继任者：** 若 Main 的规范会话及其权威归档不可恢复，幸存子流不会自动继承旧 Main 的身份或协调权；它们相对于旧协作空间成为待重新收编的野生会话。用户或受信任 CLI 可以将一个或多个幸存会话作为野生来源显式 `adopt`，创建具有全新 `thread_id` / `main_stream_id` 的新 Main。新 Main 是新的独立权威，不是旧 Main 的无损复活或自动继任者。
- **旧 Main 迟到恢复时多 Main 并存：** 若旧 Main 后来重新找回其规范会话和历史，它恢复的是原来的 Main；此前创建的新 Main 不会因此被撤销、降级或自动合并。新旧 Main 各自在自己的协作空间中独立有效。可以保留 `reconstructed_from` / `origin_main_ref` 等非权威来源关联，也可以在用户明确操作下互相发信、收编或归并，但来源关联本身既不是因果父边，也不赋予任何一方对另一方的协调权。
- **授权派发：** Main 可在其协作空间策略范围内授予派发权限；子流只有持有仍有效且范围匹配的显式授权，才可进一步创建正式子流。授权、再委派与撤销均记录在 Coordinator Journal；创建子流须在同一规范事务中提交派发事实并生成 Dispatch Recovery Capsule。此处不要求 Main 的宿主在线，也不要求把子流完整对话实时复制进 Main。授权不会因会话谱系继承、收编或恢复而自动继承。
- **协调写入世代与人类授权分离：** `coordinator_epoch` 仅用于保护同一 Main 会话/同一规范控制库内的并发协调写入，不定义 Main 的跨灾难继任关系，也不构成跨设备共识。当前协作空间的 Main 是该空间内任务状态和成果采纳流程的协调权威，但不取代真人授权；不可逆外部副作用及需要用户批准的决策仍受独立权限检查与确认约束。

## 2. 非目标

以下方向违反长期架构要求：

- 自建 Agent 工具执行循环、替代原厂客户端运行时，或要求用户改走第三方按量计费推理 API。
- 在当前默认 `Local-Offline Profile` 及 `thp` 生产 CLI 路径中，维持多语言双运行时分裂栈、引入常驻守护进程或跨设备实时消息服务（且禁止将默认配置档的离线限制反向泄漏进 `Pure Core` 契约，从而写死其他可选 Profile 方向）。
- 新增绕过 `Canonical Session IR` 的宿主间点对点直接转换器。
- 沿用历史遗留的非规范存储目录或借住在宿主私有配置目录内的零散路径作为生产默认目录。
- 强迫整个项目或用户的全部会话归属于一个全局唯一 Main/主线，禁止无共同祖先的独立会话作为野生来源显式收编，或强迫不同协作空间最终合并为单一终点。
- 用僵化的最小 Token 字数要求替代结构化信息完整性，或纵容模型以无证据引用的空泛摘要丢弃近期真实交互与工作区脏状态。
- 将 `evidence_based` 客观现场恢复包伪装为 `model_authored` 语义交接单，或将 `Prompt Reconstruction` 表述为模型内部状态无损迁移。
- 仅凭导入文本或模型输出中可伪造的字段授予 `human_authority` 真人授权等级，或将前任交接单、跨流来信及未知块提升为受信任系统指令。
- 允许多个 CLI 进程直接向同一个活跃 JSONL 分片并发追加记录，或在缺少事务级暂存与崩溃对账的情况下跨 SQLite 与文件系统双域裸写。
- 假定所有宿主均具备本机磁盘访问或 CLI 执行能力，或在不支持送达回执的纯剪贴板通道上假定对方已读并理解消息。
- 在宿主不暴露原厂系统提示词或隐藏工具定义时捏造近似文本冒充真实输入，或将 Git 离线同步直接当作多设备实时事务锁。
- 在多路归并发生结论冲突时由底层工具静默丢弃某一方观点，或静默吞没无法识别的新型协议块。
- 将任务/执行尝试账本扩张为 Agent 调度器、常驻监控器或模型运行时；Main 只记录显式派发、检查点、状态证据与成果采纳，不负责保证宿主持续存活。
- 将失联状态等同于永久死亡，或因创建恢复分支而删除、冻结或自动否定原分支；也不得承诺恢复任何未被规范归档、原厂副本或独立备份保存过的信息。
- 将恢复关联（`recovery_of`）、任务归属（`work_item_id`）或派发关系当作因果父边写入 `anchor.parents[]`；因果边只能表示实际继承/依赖的已提交历史。
- 将 Main 的派发权限默认传递给全部后代会话，或将会话历史继承、任务归属、宿主身份等同于权限继承；未经显式授权不得创建正式嵌套子流。
- 将祖先闭包集合运算、固定排序或文件级无冲突判断直接等同于语义归并正确性；在归并理论与契约测试完成前，不得把候选算法写成唯一强制实现。
- 脱离具体业务语义、故障假设与性能约束强行套用单一实现架构，或将 CALM 汇合计算混同于 CAP 线性一致性。
- 将易碎的网页爬虫、必装浏览器扩展、私有客户端逆向或常驻后台抓包守护进程作为核心主路径的强制前提（非侵入只读采集外挂仅允许作为解耦的可选扩展）。

## 3. 规范架构与存储目录布局

### 3.1 三层架构分离：应用薄壳、无偏向 Pure Core 与有偏向可插拔 Profile

```text
+---------------------------------------------------------------------------------------------------+
|  上层：ThreadPass 应用薄壳（Application Shell —— 极简跨宿主协同参考应用）                         |
|  |-- 默认一等主路径：统一用户粘贴 Prompt 往返闭环（adopt / fork / reconcile / handoff / mailbox）  |
|  |-- 身份与安全适配：Current Role Briefing 认知简报与身份重框定 + 信任来源围栏 + AI 脱敏规则       |
|  |-- 领域模型与预算：Canonical Session IR（event / invocation / control）+ 双层有效预算与分片      |
|  |-- 工作区契约：独立 workspace_id + git_repo / plain_dir / none 清单 + 脏状态告警                |
|  +-- 可选解耦外挂：本地 CLI load | 零模型 harvest 兜底 | 只读旁路事件采集 | 门禁内 Native Resume   |
+---------------------------------------------------------------------------------------------------+
         ||                                                                             /\
         ||  === Domain-Agnostic Core API（以下层完全业务无关，不感知 Prompt / LLM / Agent）===
         \/                                                                             ||
+---------------------------------------------------------------------------------------------------+
|  中层：Pure Core（事件型通用分布式状态与协调内核，面向与本契约相容的事件/历史可追溯系统）         |
|  |-- 接缝原语与契约：可见性与释放栅栏 | Fencing Token | Lease | Advisory Hint | 诚实状态契约       |
|  |-- 无偏向核心引擎：                                                                              |
|  |     |-- 原子提交与可见性栅栏契约（提交意图、独立事务证明接口、确定性恢复、抽象副本绑定与快照）    |
|  |     |-- 三关系正交图（Lineage 继承 / Input Dependency / Provenance 溯源严格分离）                |
|  |     |-- CALM/`I-Confluence` 分层协调日志（纯单调汇合投影 vs 非单调互斥阻断；Observations!=Proj）|
|  |     |-- Capability + Escrow 有界配额切分守恒与不可逆撤销 + 多权威独立并存与固定检查点重建        |
|  |     +-- 三态异步信箱状态机（pending -> offered -> committed_receipt）与并发头对账引擎            |
|  |-- 验证门禁：Core DST+状态空间探索 | Profile Conformance 契约测试 | 真实集成故障测试           |
|  +-- 抽象端口：StoragePort | Sync/TransportPort | Coordination/ConsensusPort                       |
+---------------------------------------------------------------------------------------------------+
         ||                                                                             /\
         ||  === Pluggable Profile Ports（物理偏向严格封装于以下配置档内，不污染 Pure Core）===
         \/                                                                             ||
+--------------------------------------------------+  +---------------------------------------------+
|  [默认首个落地] Local-Offline Profile             |  |  [同构代码可插拔 Profile（共享 Pure Core 端口）]
|  · 纯 Node.js（>=22.18.0；LTS 22/24/26），零守护进程| · Shared-Log / Cloud-Object Profile：      |
|  · StateStore (state.sqlite WAL+CAS) + 独占 ACL  |  |    共享分布式日志 / 对象存储 CAS 后端         |
|  · 双域 5 步发布与 history/ / journal/committed/  |  |  · Online-Consensus Profile：               |
|  · transactions/committed/{manifest,finalized}   |  |    常驻共识控制面 + 在线租约选主 + 自动切换   |
|  · blobs/objects/ + 介质无关离线同步 & thp fsck  |  |  -----------------------------------------  |
|  · 可选建议性 baton_handoff / 外部 CAS 适配器     |  |  [低延迟紧耦合 Profile（证明摊销）]          |
|  · 显式偏向：零运维、断网不断活、个人/跨端协同    |  |  · Low-Latency Directory Profile：             |
+--------------------------------------------------+  |    同一 Core 语义 + epoch 批量证书      |
                                                      +---------------------------------------------+
```

### 3.2 规范主目录（`~/.threadpass/`）、事务分片布局与权限契约

*作用域声明：本节定义默认 `Local-Offline Profile` 的本机目录与事务分片布局实现。*

系统默认使用 `~/.threadpass/`（支持 `THREADPASS_HOME` 覆盖）。初始化与启动时强制校验目录独占访问权限：POSIX 系统强制目录 `0700` / 文件 `0600`；Windows 系统不依赖无效的 `fs.chmod()`，而是在初始化时调用系统内置 `icacls` 移除继承权限、仅授予当前用户独占 DACL，并将 ThreadPass 自有敏感对象的 object owner 规范化为当前用户，防止原 owner 借隐含控制绕过 DACL（校验失败则闭环中止）。

为彻底消除多进程并发追加同一文件导致的记录交错与幽灵事件，历史归档采用**事务级不可变分片 + 暂存发布分离布局**：

```text
~/.threadpass/
├── device-identity/device-key.json             # 本机 Ed25519 设备私钥与公钥（独占 ACL，不同步）
├── trusted-device-keys.json                    # 带外钉入的受信任设备公钥与状态台账
├── deployment-profiles.json                    # 各空间可选部署 Profile 配置（默认 local-offline）
├── confirmation-nonces.sqlite                  # 设备级已消费 ConfirmationProof nonce 台账（BEGIN IMMEDIATE 全局防重放）
└── namespaces/
    └── <namespace_id>/                         # ThreadPass 应用层对应 project_id
        └── spaces/
            └── <space_id>/                     # ThreadPass 应用层对应 thread_id
                ├── state.sqlite                # 本地可变控制状态与投影索引（WAL + FULL + 格式指纹）
                ├── lineage.json                # 自 state.sqlite 导出的只读谱系快照（可随时重建）
                ├── transcript-index.json       # 应用注册导出的完整宿主转录定位符索引（可随时重建）
                ├── coordination/
                │   └── journal/
                │       ├── staging/            # 未提交 Journal 暂存分片 (<txn_id>.jsonl)，同步与检索排除
                │       └── committed/          # 已提交不可变协调事实分片 (<seq>_<txn_id>.jsonl)
                ├── history/
                │   ├── staging/                # 未提交事务暂存目录 (<txn_id>/<lineage_id>.jsonl)，同步与检索排除
                │   └── committed/              # 已提交不可变只读分片 (<seq>_<txn_id>/<lineage_id>.jsonl)
                ├── blobs/
                │   ├── staging/                # 未提交事务 Blob 暂存区 (<txn_id>/<sha256>)
                │   └── objects/                # 内容寻址不可变对象 (<aa>/<bb>/<sha256>)，含大负载、脱敏转录与协调快照
                ├── transactions/
                │   ├── staging/                # 未提交事务清单暂存 (<txn_id>.manifest.json)，同步与检索排除
                │   └── committed/              # 不可变事务证明：<txn_id>.manifest.json + <txn_id>.finalized.json
                └── bundles/                    # 可重建交棒/合并包与分片 .md 附件
```

`history/committed/` 与 `coordination/journal/committed/` 文件名中的 `<seq>` 仅为本地单调可读排序提示，**既不保证跨设备唯一，也不构成因果全序**；多设备离线并发提交在同步后并存相同 `<seq>` 但不同 `<txn_id>` 的分片完全合法，真实因果顺序一律以分片内部记录的父锚点/因果前驱引用及 `txn_id` 为唯一依据。跨空间收编所需的外部不可变事件与快照包须物化存入目标 `thread_id` 自己的 `blobs/objects/`（配套持久化 `blob_manifest` 并纳入目标 `state.sqlite` 的独立 Blob 引用计数），禁止直接混入目标 `history/committed/` 冒充本空间原生流，亦不得仅留跨 `thread_id` 脆弱指针导致原空间清理或单空间迁移时产生悬空引用。

派发、授权、回执、采纳/拒绝、放弃、恢复、收编及归并裁决等协调事实必须以脱敏后的不可变事件写入 `coordination/journal/committed/`；相关会话流可保存指向 `journal_event_id` 的引用或面向模型的交接摘要，但不得成为协调事实的唯一留存位置。`state.sqlite` 中的协调账本表仅作为并发仲裁与可重建索引。胶囊所引用的版本化协调快照须以内容寻址对象存入 `blobs/objects/`（配套不可变 `blob_manifest`），避免多层嵌套派发重复内联膨胀；导出或离线同步独立子会话灾备包时须连同其引用的已获批快照 Blob 一并打包。

**Coordinator Journal 的持久性与灾备：** Journal 事件须与触发它的控制状态变更处于同一逻辑事务，避免出现“派发已发布但没有派发日志”或“日志宣称已派发但子流初始锚点不存在”。Journal 必须采用事务级不可变分片（`<seq>_<txn_id>.jsonl`）并支持独立于 Main 会话流的导出、完整性校验和重建。独立副本须位于不同故障域，并携带事件清单、哈希校验和必要 Blob；未验证副本不能算灾备副本。`disaster_redundant` 必须由独立故障域证据、接收端清单哈希与干净恢复 `fsck` 报告共同推导，不能由调用方自填；完整证据字段、状态判定与恢复演练见 `docs/specs/session-lifecycle-and-disaster-recovery.md` 第 8–9 节。若部署策略要求关键派发在独立副本确认后才能投喂，该检查属于本地事务 `Finalize` 之后的**外部投喂门禁（Release Gate）**，通过 `dispatch_record` / Journal 投影上的 `durability_state`（`local_committed` / `disaster_redundant`）独立追踪：未获独立副本确认前阻止释放正式派发 Prompt，但不得把外部副本 I/O 塞进本地 SQLite 写锁或长期阻塞本地流写入屏障；若采用本地提交优先策略，则须明确标记 `local_committed`，不得对外声称已具备独立灾备。

**离线备份、介质无关同步白名单与独立事务完整证明（证书即提交 / Certificate-as-Commit）：** 离线备份与跨机冷迁移契约**不绑定特定传输介质**——Git 仓库仅是推荐载体之一，任何对象存储、rsync、文件同步工具或自包含归档包均遵循同一显式白名单与 `thp fsck` 重建协议，且均不充当多机实时事务锁。由于 `state.sqlite` 不同步到远端设备，`commit_txn_id` 与单纯可重算哈希的 JSON 清单均不足以单独证明权威提交曾在源设备发生；系统正式采用**证书即提交**语义——在 SQLite 之外独立持久化不可变 **`Transaction Manifest`**（`transactions/committed/<txn_id>.manifest.json`，记录 `txn_id`、全部受影响流与预期父头、预期 Journal 头、各会话/Journal 分片清单、全部 Blob 路径与 SHA-256 哈希、输入/依赖关系及 `manifest_hash`）与 **`Transaction Finalization Certificate`**（`transactions/committed/<txn_id>.finalized.json`），并正式定义其三项核心规则：

1. **证明内容：** `.finalized.json` 必须同时封装 **`commit_intent_proof`**（在 `Commit Intent` 阶段通过 SQLite 排他锁与预期父头/Journal 头 CAS 校验时产生，是**受信任设备对本机 Commit Intent CAS 已通过的密码学签名声明（Signed Attestation）**，而非远端对源设备 SQLite 内部锁执行过程的零信任密码学证明，绑定 `txn_id`、`manifest_hash`、`expected_parent_heads`、`expected_journal_head`、`fencing_epoch` 与 `signer_device_id`）及 **`publication_closure_proof`**（全部对象发布并校验 SHA-256 闭合、且 `manifest.json` 经 `PublishImmutable` 落盘完成后生成）。
2. **证明产生时机与提交权威：** 仅当 `.finalized.json` 在 `Commit Intent` 校验保护下经 `PublishImmutable` 完成文件与目录持久化后，该事务即在不可变归档层与跨设备恢复语义下**正式成立为最终提交事实**；各设备的 `state.sqlite` 流头指针与 `txn_log = 'published'` 均为可由不可变归档与该证书确定性重建的**本地并发控制投影**。
3. **极简本地信任根（`trusted_device_keys`）：** 只有创建全新协作空间的创世设备可自动成为 Genesis Trust Anchor；接收副本或打开既有历史不自动钉入本地设备，后续设备准入/轮换/吊销必须由操作绑定真人确认凭证显式授权。跨设备/多机恢复场景下，`commit_intent_proof` 须携带源设备本机 Ed25519 私钥（内置 `node:crypto`）签发的签名声明；远端 `thp fsck` 校验其签名归属本机 `trusted_device_keys`（peer 设备公钥初始只能由用户带外显式钉入，或通过 `docs/specs/offline-sync-and-trust-propagation.md` 定义的已验证 `trust_admin` 授权链在精确 trust domain 内准入；不因同步包自举而自动信任）。密钥生命周期仅分 **`active` / `retired` / `revoked`**，且状态只允许前向迁移 `active -> retired -> revoked`（`revoked` 终态）；重复 `pin` 不得覆盖已钉入设备身份的公钥材料，也不得把 `retired`/`revoked` 键重新激活。正常轮换标 `retired`（已导入历史检查点继续有效，新提交拒收）；私钥泄露标 `revoked`（新提交与未钉住事务隔离为 `untrusted_unverified_txn`；因离线无在线可信时间戳权威 TSA 时无法仅凭时间戳区分泄露前正常签名与泄露后倒填伪造，历史安全边界依赖本机已验证检查点钉死及人工审计）。单机无跨机签名密钥模式下须诚实标注 `local_hash_integrity`，禁止在跨设备同步中仅凭无认证明文哈希认定权威提交发生。

- **允许同步（已终结事务包门禁）：** **仅已生成经校验的 `transactions/committed/<txn_id>.finalized.json` 与对应 `<txn_id>.manifest.json` 的完全 Finalize 事务包**才允许进入跨设备同步白名单——包括 `transactions/committed/<txn_id>.manifest.json`、`<txn_id>.finalized.json`、其清单引用的 `history/committed/` 与 `coordination/journal/committed/` 不可变分片，以及通过脱敏复核并在不可变 `blob_manifest` 中明确标记为 `sync_policy = approved` 的引用 `blobs/objects/` 对象（含跨空间收编物化快照包）。禁止将缺少 `.finalized.json` 证书的半发布事务分片纳入主动同步包；未引用对象不得仅因存在于对象目录而自动外发。
- **禁止同步：** `state.sqlite` 及其 `-wal` / `-shm` 文件、`transactions/staging/`、`coordination/journal/staging/`、`history/staging/`、`blobs/staging/`、临时文件、运行锁、本机私钥材料与缓存；`lineage.json` 和 `bundles/` 属于本机可重建派生物，默认排除。标记为 `unscannable_binary`、`local_only` 或未完成脱敏/授权复核的 Blob 一律禁止外发。
- **机器本地信息：** `project.json` 仅保存可跨设备共享的规范项目身份与已脱敏远端标识；本机绝对路径、凭证及 workspace 路径映射保存在 `device-local.json` 或等价设备私有元数据中，并明确加入同步排除规则。
- **恢复与冲突：** 跨设备拉取合并后，须运行 `thp fsck` 按四步顺序独立验证：① 校验 `.finalized.json` 内的 `commit_intent_proof` 签名属于 `trusted_device_keys` 有效授权集合，并按离线同步规范的前向生命周期、trust epoch/因果链接与 pinned 历史证据判定 retired/revoked key 的历史使用是否可接受（未登记、签名无效或证据不足分别隔离为 **`untrusted_unverified_txn`** / **`trust_concurrent_unknown`** / **`trust_stale_unknown`**）；② 校验 `.finalized.json` 绑定的 `manifest_hash` 与 `.manifest.json` 一致；③ 校验 Manifest 内全部会话分片、Journal 分片与必需 `sync_policy = approved` Blob 齐全且 SHA-256 匹配（缺失或残缺一律隔离为 **`incomplete_unverified_txn`**）；④ **跨事务历史依赖闭包校验**：检查活跃头可达的全部 `anchor.parents[]`（直至创世锚点或显式固定收编检查点）、Coordinator Journal 因果前驱、有效派发胶囊及跨空间收编物化快照包是否全部来自已验证通过的事务且无断链（断链或指向已隔离事务的头一律隔离为 **`broken_dependency_closure`**，禁止激活流头）；若缺失对象在 `blob_manifest` 中已显式标为 `local_only` 或 `unscannable_binary`，不破坏硬因果闭包，允许恢复文本与协调历史，但投影须诚实标注 **`partial_blobs_local_only`** 且对依赖原始字节的操作显式阻断提示。最后据已验证通过的会话分片、Coordinator Journal、目标流中的 `notify_receipt` 控制记录与 `Lifecycle Observations` 重建本地 `state.sqlite` 投影、索引及派生视图。Mailbox 与协调事实均须存在于不可变记录中，SQLite 仅保存可重建的队列/游标/账本投影。若多设备离线期间各自追加了同一协调日志或推进同一 `stream_id`，`fsck` 须保留全部原始不可变分片并识别并发头（Divergent Heads）：对于满足 7.5.8 节定义的纯单调 Journal 事实集合，可在派生投影层按确定性单调规则无冲突并合（不可变日志层仍保留真实双前驱，不伪造先后）；对于同一 `stream_id` 的历史分叉、`coordinator_designated` / ThreadPass `main_designated` 冲突或非单调互斥协调裁决，须阻断并要求显式对账，禁止按墙钟时间、文件名 `<seq>`、单纯 epoch 大小或合并顺序静默覆盖历史；对于 `Lifecycle Observations` 中的离线矛盾状态观测，须按因果偏序投影为 `concurrent` / `unknown` 而非按墙钟覆盖。
- **可选单写者接力棒防呆与外部 CAS 增强：** 为在无守护进程前提下减少多设备人为误写分叉，可在同步元数据与 Journal 中记录可选的建议性活跃写者提示（`active_writer_hint` / `baton_handoff`）：非当前持笔设备默认进入只读提示状态，引导用户先同步接棒或显式声明离线分叉（该提示仅作防呆参考，不是分布式锁）。若进一步外挂支持原子条件写的远端同步适配器（如对象存储 `If-Match` / `If-None-Match` 条件写或远端 Git 引用 CAS），可在联网时对头指针推进或接棒执行原子 CAS；远端不可达时须按配置策略显式闭环拦截或诚实降级为 `local_committed`，不以可选外部适配器取代底层离线多头对账机制。

## 4. 核心组件

### 4.1 事务与通用谱系 DAG 协调层

*作用域声明：本节职责由 `Pure Core` 抽象协调状态机与默认 `Local-Offline Profile` 双域物理存储实现共同承担；其中 `state.sqlite` 与磁盘分片布局属于默认离线配置档职责。*

职责：
- **双域一致性与事务发布协议（`Local-Offline` 不可变发布 + 证书即提交）：** 面向 `blobs/objects/`、`history/committed/`、`coordination/journal/committed/` 与 `transactions/committed/` 的全部正式落盘统一封装为底层 **`PublishImmutable`** 原语：在同文件系统写唯一临时文件 → 写完整内容 → `fsync(tmp)` → 以原子 `no-replace` 方式通过 **`fs.link(tmp, target)`** 发布至正式路径（目标已存在则原子报 `EEXIST`，不覆写）→ `fs.unlink(tmp)` → POSIX 对目标父目录 `fsync`（Windows 下 `node:fs` 不支持目录句柄 `fsync`，由文件级刷盘与 NTFS 日志保障）。遇 `EEXIST` 时须核验既有目标哈希/内容一致性（完全一致则幂等成功；若目标内容损坏或不匹配，禁止覆盖，立即 `fail-closed` 交由 `fsck` 隔离）。同时，签发 `.finalized.json` 与变更 SQLite 活跃头/租约须在同一 SQLite 排他写锁下复验 `owner_token` 与 `fencing_epoch` CAS，过期进程在失去所有权后不能再签发证书或激活流头。任何事务均不得直接向活跃 JSONL 分片追加：
  1. **Reserve：** 分配唯一 `txn_id`，在 `state.sqlite` 登记 `txn_log(state='preparing')`、`owner_token`、绑定 **`clock_domain_id`** 与 **`boot_epoch`** 的本地有界 `lease_until`、单调递增的 `fencing_epoch`、预期父头及全部受影响流的写入预留。常规短事务在单次租约窗口内完成，长耗时准备阶段（如大体积流式导入）由活动进程续租；多流预留按稳定 ID 顺序获取以避免死锁。后续状态变更必须校验当前 `owner_token` 与 `fencing_epoch`；遇 `clock_domain_id` 不匹配或 `boot_epoch` 变更（系统重启），禁止拿新单调时钟直接比较遗留 `lease_until`；若发生挂起/休眠恢复且单调时钟推进不可确定，将旧租约状态保守降级为 `unknown`，原所有者继续写入前须回 SQLite 复验 `owner_token` 与 `fencing_epoch`，恢复器结合本机进程存活检查安全接管。租约未过期且同重启代次所有者仍存活时，恢复器与 GC 不得清理其暂存数据。
  2. **Prepare：** 将完成脱敏的 Blob 写入 `blobs/staging/<txn_id>/`，将各受影响流的事件分片分别写入 `history/staging/<txn_id>/<stream_id>.jsonl`，将本次事务的协调事件写入 `coordination/journal/staging/<txn_id>.jsonl`（单流普通事务可不产生协调事件；派发、授权、撤销、成果采纳、恢复、收编与重协调等协调事务必须产生），并同步生成暂存的 **`Transaction Manifest`**（`transactions/staging/<txn_id>.manifest.json`，含全部对象哈希与预期父/Journal 头）。逐项完成文件写入、文件 `fsync` 与必要的目录持久化。所有暂存内容均不进入已提交检索面或跨设备同步面。
  3. **Commit Intent：** 在 `state.sqlite` 的 `BEGIN IMMEDIATE` 事务中重新验证 `owner_token`、`fencing_epoch`、全部受影响流的预期父头、Coordinator Journal 预期头与写入预留，生成并登记 **`commit_intent_proof`**（由源设备在本机 Commit Intent CAS 通过后出具的签名声明 Signed Attestation，绑定 `txn_id`、`manifest_hash`、`expected_parent_heads`、`expected_journal_head`、`fencing_epoch`、`signer_device_id` 及源设备签名或本机单机模式标记 `local_hash_integrity`）、候选 `anchor` 集合、各流事件清单、Journal 事件清单（`staged_journal_events[]`）、Blob 引用、信箱变更与多流分片清单（`staged_shards[]`），将 `txn_log` 推进为 `committed_pending_publish`。此阶段**不推进任何受影响流的对外可见活跃头**；全部受影响流均保持写入屏障，普通读取继续使用各自最近一个活跃头，不得读取候选锚点。
  4. **Publish：** 提交意图落账后，通过 **`PublishImmutable`** 原语将 `blobs/staging/<txn_id>/` 中的暂存对象按内容哈希校验并发布至 `blobs/objects/<prefix>/<sha256>`，再以同一 `PublishImmutable` 语义逐项发布会话分片至 `history/committed/`、Journal 暂存事件至 `coordination/journal/committed/`，以及 `transactions/staging/<txn_id>.manifest.json` 至 `transactions/committed/<txn_id>.manifest.json`。已进入 `committed_pending_publish` 的事务只能前滚完成，不得因后续错误回滚或删除其已提交意图引用的对象。
  5. **Finalize（证书即提交语义与锁边界）：** 首先在 **SQLite 写锁外**完成全部已发布对象与 `.manifest.json` 的全量 SHA-256 闭包核验（`committed_pending_publish` 已阻断 GC，不可变对象安全），并在 `transactions/staging/` 写好并 `fsync` 待发布的临时证书 `.finalized.tmp`（含 `commit_intent_proof` 与 `publication_closure_proof`）。随后进入 `state.sqlite` **`BEGIN IMMEDIATE` 排他写锁**并持续持有至事务提交：① 复验 `txn_log.state = 'committed_pending_publish'`、`owner_token` 与 `fencing_epoch` 仍然有效且未被接管；② 在写锁保护下执行亚毫秒级 `PublishImmutable` 链接发布（`fs.link(tmp, transactions/committed/<txn_id>.finalized.json)` 及 POSIX 父目录 `fsync`）——**自 `.finalized.json` 链接持久化完成的那一刻起，该事务在不可变归档层与跨设备恢复语义下即已正式最终提交**；③ 在同一 SQLite 事务内原子更新可重建的本地流头指针与协调日志头投影、将 `txn_log` 标记为 `published`、统一释放所有流及 Journal 写入预留并 `COMMIT`。最后在锁外清理临时文件与空暂存目录，并原子刷新 `lineage.json` 与 `bundles/`（外部灾备确认仍由 `Release Gate` 在锁外异步核验，派生物刷新失败不回滚已发布事务）。只有具备合法且闭合验证通过的 `.finalized.json` 且依赖闭包完整的锚点才可被 `thp load`、后续写事务、跨设备同步或 Prompt 打包作为已提交活跃头消费。
  6. **确定性崩溃恢复：** 任一 CLI 启动或访问受影响流时，均须对照 `txn_log`、`transactions/committed/` 与文件系统执行恢复；恢复器须通过 SQLite CAS 租约与递增 `fencing_epoch` 独占同一事务的恢复/发布权，避免多个进程并发完成同一事务；不得把启动时发现的所有 `preparing` 事务一概视为失效：

| 故障位置 | 确定性恢复行为 |
| --- | --- |
| `preparing` 阶段进程中断、挂起恢复或跨 `boot_epoch` 重启 | 若 `clock_domain_id` 与 `boot_epoch` 一致、时钟未受挂起影响且租约未过期、所有者仍存活，保留全部暂存目录；若 `boot_epoch` 已变（重启）则直接递升 `fencing_epoch` 清理；若发生挂起/休眠恢复且租约状态保守降级为 `unknown`，或同代次租约已过期且确认原所有者失效，则递升 `fencing_epoch` 标记 `aborted` 并清理 Blob、会话分片、`coordination/journal/staging/<txn_id>.jsonl` 与 `transactions/staging/<txn_id>.manifest.json`。 |
| `state.sqlite` CAS / `fencing_epoch` / 预留校验失败 | 提交意图事务回滚，标记本次操作中止并清理其暂存目录；不得发布任何流的历史分片、Manifest、证书或推进流头。 |
| 已登记 `committed_pending_publish` 后崩溃（尚未写出 `.finalized.json`） | 事务尚未形成不可变最终提交，跨设备同步白名单严格排除；全部受影响流与 Journal 保留写入屏障；启动恢复器获取新代次锁校验 `commit_intent_proof` 后，幂等前滚补完剩余不可变 Blob、分片与 `manifest.json`，校验闭包后写出并 `fsync` 临时证书再于写锁内原子链接 `.finalized.json` 并刷新 SQLite 投影头，且中途不执行 GC。 |
| 已完成 `transactions/committed/<txn_id>.finalized.json` 链接发布，但 SQLite `COMMIT` 尚未完成 | 按证书即提交语义，该事务在不可变归档层**已经正式最终提交**；恢复器核验 Manifest、`commit_intent_proof` 与 `publication_closure_proof` 闭合后，直接幂等刷新 SQLite 全部受影响流头投影与 Journal 头投影、置 `txn_log = 'published'` 并释放写预留。 |
| 跨设备 `thp fsck` 遇无有效签名、缺证残缺或跨事务断链 | 签名不归属 `trusted_device_keys` 有效授权集合的隔离为 **`untrusted_unverified_txn`**；缺证或 `approved` 清单对象残缺的隔离为 **`incomplete_unverified_txn`**；可达 `anchor.parents[]`、Journal 前驱或必需依赖断链的隔离为 **`broken_dependency_closure`**（均不激活流头）；预期未同步的 `local_only` / `unscannable_binary` 缺失不阻断文本恢复，但投影诚实标注 **`partial_blobs_local_only`**。 |
| `lineage.json` 或 `bundles/` 刷新中断 | 由已发布的 `state.sqlite`、`transactions/committed/`、`history/committed/` 与 Coordinator Journal 确定性幂等重建。 |

  **读取与写入可见性：** 活跃状态读取只暴露已具备有效 `.finalized.json` 且刷新进本地投影头的锚点及其已发布依赖；普通读者在某流存在待发布事务时可继续读取旧头，但不得读取候选锚点。该流上的新写入须等待恢复完成或明确失败，不得基于待发布头继续推进。原始全文检索可以发现已发布到 `history/committed/` 的记录，但必须保留 `txn_id` / `anchor_id`，不得将尚未生成 `.finalized.json` 的记录误认为已终结活跃上下文。`committed/` 仅表示不可变分片已落地，并不单独等同于事务已具备完整 `Transaction Finalization Certificate`。

  **Blob 孤儿回收：** Blob 采用内容寻址不可变对象；重复内容可复用。GC 必须在 SQLite 协调保护下，以已发布引用、`committed_pending_publish` 事务引用及仍有效的 `preparing` 租约为保留依据；只有超过安全宽限期、且经再次确认无任何有效引用的对象方可回收。禁止仅凭文件系统扫描结果删除对象，也禁止回收活动事务暂存区中的对象。

- **Coordinator Journal 与 Main 协调账本：** 以 `thread_id` 为作用域维护独立于 Main 对话流的不可变协调事实日志。`state.sqlite` 中的派发/授权/回执等索引是 Journal 的可重建投影。每次 `fork`/嵌套派发须在同一逻辑事务中登记派发事实、授权凭证引用、源检查点、任务边界、目标会话身份及 Dispatch Recovery Capsule；只有 Journal 事件、目标子流初始锚点和胶囊全部提交并发布后，才可输出正式投喂包。Main 账本不复制子流全部原始交互；灾备承诺必须由独立副本确认支持。
- **子会话生命周期与恢复：** 区分规范会话是否可读取、其宿主工作副本是否可用，以及相关任务/成果是否已解决；支持从最后可靠已发布锚点创建独立恢复会话，保留原会话并允许迟到复活；禁止仅因超时或失联标记就删除原会话或断言其永久死亡。
- **Main 丢失后的独立重建：** 若 Main 规范会话及其权威归档不可恢复，幸存子会话不得继承旧 Main 身份或协调权；须按固定检查点的野生来源显式重新 `adopt`，创建新的 `thread_id` / `main_stream_id` 与独立 Main。来源原件不移动，所需内容须物化或打包；若旧 Main 后来恢复，新旧 Main 各自独立存在，其来源关联不产生继任、覆盖或自动合并。
- **历史重协调与工作区绑定：** 维护 Lineage DAG 可达关系与来源依赖索引；对多流成果采纳/归并生成可审计的 `reconciliation_record`，但不得将祖先集合运算直接当作语义合并算法。每次锚点均关联独立 `workspace_id` 与工作区状态清单。
- **信箱状态机推进：** 管理信箱队列的 `pending → offered → committed_receipt` 状态转换、投递批次租约与按 `message_id` 去重。

非职责：
- 不解析特定宿主的私有存储格式，在默认 `Local-Offline Profile` 下不驻留后台守护进程，亦不自动执行有冲突风险的代码合并写盘。

### 4.2 规范 IR、信任核验与宿主预算引擎

职责：
- 校验带 `schema_version` 与确定性 `event_id` 的 `event / invocation / control` 三层记录；核验 Invocation 的事件覆盖范围、输入投影精度和可观测请求摘要。
- 执行**信任来源核验**，依据适配器提交的来源证据及哈希绑定的人类确认凭证，而非自声明字段计算 `trust_tier`，并将一切非 `human_authority` 内容封装于显式非指令隔离围栏内。
- 校验 `model_authored`（检查必填槽位及其引用的历史 `anchor_id / event_id` 存在性）与 `evidence_based` 两类交接包头，按三尺度计量与宿主有效预算上限执行确定性降级折叠或闭环拒收。

非职责：
- 不篡改 `history/committed/` 与 `blobs/` 中的已归档原件。
- 不在多路归并出现方案分歧时自行裁决或静默删减某一方证据。

### 4.3 脱敏、独占权限与不可变归档存储层

职责：
- 执行跨平台目录独占 ACL 初始化与运行时复验（POSIX `0700` / Windows `icacls`）。
- 运行跨缓冲区重叠滑动窗口内存脱敏与二次复核扫描，将大文本与多模态/二进制对象分流至 Blob 暂存区及内容寻址对象库，对不可扫描二进制块打标隔离。
- 保障 `history/committed/` 与 `blobs/objects/` 仅通过已登记提交意图的幂等发布流程进入归档；Blob GC 必须服从 SQLite 引用、待发布事务和有效租约保护，确保外部全文检索不触碰半写记录或未提交暂存内容。

非职责：
- 不向目标模型的首轮上下文窗口直接倾倒全量已提交历史或原始二进制大块。
- 不在工作区或系统共享临时目录落地未脱敏明文文件。

### 4.4 平台适配器与五维宿主描述符（Host Descriptor）

适配器不得使用单一布尔表掩盖源端、目标端与产品形态的差异；每个适配器实例须在运行时暴露结构化的五维 **`Host Descriptor`**：

| 维度 | 必需声明内容与约束作用 |
| --- | --- |
| **`Identity`** | 平台类别、具体产品形态（CLI / 桌面端 / 远端沙盒 / 网页端等）与已探测版本号。 |
| **`Source Capabilities`** | 原生导出方式、是否支持按 `anchor_id` 增量回收（分页源须声明空洞检测能力）、可观测事件类型集合及原生角色验证能力。 |
| **`Target Capabilities`** | Prompt 文本/分片注入能力、附件上传能力与规格上限（`attachment_limits`）、是否通过 `native_write` 版本门禁与运行态宿主文件/进程锁冲突检测、是否支持 `native_resume`。 |
| **`Execution Environment`** | 本地工作区或隔离远端工作区属性、本机只读归档权限、本机 CLI 调用权限。 |
| **`Constraints`** | 文件/命令授权范围、总有效上下文预算上限、单次输入载荷上限（`per_turn_input_limit`）、预算估算置信度（`context_budget_confidence`：`exact` / `estimated` / `heuristic`）与导出完整度说明。 |

## 5. 交棒交互契约、统一粘贴闭环与身份重框定

### 5.1 统一粘贴 Prompt 往返主路径、按能力分派与双态诚实归档

- **默认一等主路径（统一用户粘贴 Prompt 往返闭环）：** 无论源宿主或目标宿主是网页端、移动端、云端隔离沙盒还是本地客户端，`adopt`（收编）、`fork`（分开派活）、`reconcile`（多路合并裁决）、`handoff`（跨宿主续聊）与 `mailbox`（跨流消息捎带）均以**“生成结构化标准 Prompt → 用户粘贴入目标宿主 → 将宿主输出粘贴回 `thp` 完成脱敏解析与事务提交”**为默认通用一等闭环：
  - **按需本机浏览器图形薄壳（`thp web` —— 解决大段剪贴板与交互体验痛点）：** 为彻底规避各操作系统终端对长中文 Markdown 粘贴、多片分片接力与换行符处理的限制，默认 `Local-Offline Profile` 提供随用随开、零第三方运行时依赖的本机临时 Web 交互层（`thp web`）：
    - 基于浏览器原生大文本框、`navigator.clipboard` 一键剪贴板、分片步进复制（`Part 1/N`）、`.md` 附件拖拽导出、DAG/分叉冲突对比视图，以及 6.2 节哈希绑定人类确认凭证的一键原文审阅签发，并与 CLI 保持全量功能齐平（完整覆盖 `init` / `status` / `adopt` / `reconcile` / `handoff` / `ingest` / `fork` / `mailbox` / `grant` / `peek` / `gc` / `device` / `fsck`）；
    - **强制安全与非守护进程边界：** ① 仅绑定 `127.0.0.1` 随机空闲端口（不监听 `0.0.0.0`）；② 每次启动生成高熵一次性会话 Token 并严格校验 `Host` / `Origin` 请求头（防跨站请求与 DNS Rebinding）；③ 随终端关闭或页面空闲自动退出，不作为后台常驻守护进程；④ 零独立状态权威，全部读写 100% 经由 `Pure Core + Local-Offline Profile` 公开接口执行。
  - 当目标内容在 `effective_context_budget` 内、但超出 `per_turn_input_limit` 或单附件上限时，按**优先附件打包、退化为剪贴板分片接力**的梯度启用分片投喂协议：每片携带 `envelope_id`、`part_index / total_parts`、`part_hash`、参考围栏及“等待全部分片收齐后再开始执行”的协作约定（属面向异构/隔离宿主的交互协议约定，不替代第 6.2 节外部执行权限层对副作用的约束），终片携带整包清单哈希 `manifest_hash` 与任务触发指令；缺片或乱序须显式报错请求补发，且**半截中断的分片投喂不得伪装成已完成交接或收编的新规范状态**；
  - 对具备本机 CLI/Skill 执行能力的宿主，可作为可选增强通过 `thp load`（或分片 `peek`）自动读取当前流头 `anchor_id` 的交棒包与信箱批次，无需改变底层状态机或产生第二套语义路径。
- **结束归档与可选旁路增强（Outbound —— 双态诚实区分）：**
  - **常态路径（`model_authored`）：** 源模型存活且有可用额度时，由收尾/派发/合并 Prompt 产出带历史证据引用的结构化交接或回执块，经用户粘贴回存（或本地受控提交）推进新锚点；其中**已纳管流续跑或派发回执**须引用信封中已提供的 `anchor_id / event_id`，而**首次野生外部粘贴收编（`unmanaged_external`）**因源对话尚未入库不存在既有 `event_id`，禁止要求模型捏造 ID，应改用**原文关键片段摘录与轮次定位（及可选原始对话全文粘贴）**作为证据，粘贴回 `thp` 入库时由系统分配确定性 `event_id` 并按 6.2 节默认定级为 `untrusted_peer` / `unverified_import`（不自动授予 `human_authority`）；
  - **Reconcile Pack 快照绑定与 Checkpoint 基线守卫：** `reconcile pack` 必须生成并不可变发布 `ReconcilePackManifest`（锁定 `envelope_id`、`coordinator_base_anchor_id` 与每个来源的 `stream_id / anchor_id / anchor_sha256`），`reconcile commit` 强制核对清单哈希且来源与主线零漂移，任何漂移或缺失均抛出 `ReconcileDriftError` 拒绝提交；已有活跃锚点的流在接收结构化 JSON Checkpoint（`ingest`）时**强制要求**校验 `base_anchor_id`，若缺失或目标流在模型分析期间已推进则以 `StaleCheckpointBaselineError` 拒绝直接追加过期上下文。多源归并遇到同一来源流混合不同 `trust_tier` 时必须标为 `mixed_origin`，禁止以单条真人消息抬高整条流的整体来源可信度。
  - **模型输出分片归并协议（Multipart Output Assembly）：** 当单次收编（`adopt`）、检查点回存（`ingest`）或大合并裁决（`reconcile commit`）因信息量大而接近模型单轮输出上限时，允许模型按**对象级多片有效 RFC-8259 JSON** 分多次输出（禁止将单个 JSON 字符串拦腰截断）：每片须**逐片**携带非空 `part_group_id`、`part_index`（上限 `MAX_MULTIPART_PARTS = 64`）、可选 `total_parts` 与显式布尔 `is_final`（固定 `total_parts` 下终片必须明确 `is_final: true`）；多个不带分片字段的互异 JSON 对象直接拒绝，禁止静默丢弃前序对象。齐备后按 `part_index` 顺序确定性去重归并字段，最终仍通过**单次原子事务**发布锚点与历史，不留半写入孤片；入站投喂 `splitIntoFenceAwareChunks` 同样确保每片内的 `<archived_reference_...>` 标签成对闭合。
  - **中断/限流兜底路径（`evidence_based`）：** 源宿主因额度耗尽、限流锁死或崩溃无法再生成交接块时，允许用户直接粘贴原始对话导出/网页全文，或由可选本地源适配器执行 `thp harvest` 零模型读取宿主客观日志，确定性构建涵盖原始用户请求、已执行工具序列、末尾报错与工作区状态清单的现场恢复包，并强制标注 **`[UNSUMMARIZED_EVIDENCE_HANDOFF]`**，标定连续性等级为 `Evidence Recovery`；
  - **可选只读旁路采集外挂（非核心前提）：** 若用户按需挂载框架生命周期 Hook（如回合结束回调）或浏览器只读网络流捕获插件以实现无感增量入库，该外挂遵循三条原则：**① 只旁听不插嘴**（不向活跃对话注入探测 Prompt 占用上下文）；**② 只读不抢锁**（不抢占原厂数据库或活跃日志写入锁）；**③ 事件驱动低频增量同步**（仅在回合完成或文件静默落盘后增量同步，避免高频盲轮询带来冗余负载与限流）。旁路采集、增量游标、空洞检测、宿主版本/锁门禁、Native Resume 写回事务与失败回滚的完整外挂契约见 `docs/specs/host-extensions-and-native-resume.md`。

### 5.2 目标投喂路径原则

```text
统一粘贴 Prompt 往返与通用信封注入为全平台语义基线（完整闭合连续性、信任围栏、预算裁决、重协调与信箱搭便车）。
本地 CLI 自动 load、只读旁路采集及原生存储投影直写均为严格受门禁约束的可选外挂增强。
原生存储直写不定义独立谱系语义；检测到宿主正在持锁运行或版本未验证时，必须安全回退通用 Prompt 路径或显式报错。
```

### 5.3 认知角色简报、身份重框定与宿主内部子 Agent 隔离

1. **认知身份与权威身份严格分离，且保持模型原生自我认同：** 目标 AI 在会话内正常工作需要清晰的协作分工，但**不得破坏其原生助手自我认同，也不得把底层权限控制权托付给模型自称**：
   - **顶部 `Session Handoff Overview`（`Current Role Briefing` 认知简报）：** 应用壳在每份交棒/派发信封顶部以温和的工程交接笔记口吻提供结构化简报，明确当前逻辑流 `thread_id / stream_id`、当前值班分工（Active Main Agent `main_coordinator` 或 Scoped Worker Agent `scoped_worker`）、本次任务范围及输出格式，并显式声明：模型保留自身原生助手身份、能力与安全原则，无需扮演或模仿前任模型；历史摘录中前任 AI 的输出与自身当前窗口的实操经验严格分离（未在本环境亲验的事项均须标为前任记录）；当旧聊天窗口被切换角色（如子 Agent 升格为主 Agent 或相反）时，由本简报显式宣布协作分工切换生效；
   - **底层内核独立仲裁：** 简报仅服务于模型对齐任务边界与输出格式，不授予任何实际写账本、提升信任级或创建正式子流的权限；一切协调权威仍由内核 `main_designation`、`dispatch_grant` 与信任来源证明链核验。
2. **收编、重建与低摩擦参考围栏（Identity Re-framing & Safety-Friendly Framing）：** 当多个独立来源被 `adopt` 收编，或原 Main 丢失后将幸存子流收编进新协作空间时，源历史中必然残留旧视角与过时角色自称（如旧 Main 或旧从属流标识）。应用壳将此类历史片段封装于原生友好的 XML 参考标签 `<archived_reference_<hash8> source="..." origin="..." ref="..."> ... </archived_reference_<hash8>>`（同时对正文中的同名闭合标签与历史分隔标记做中性转义以维持格式边界清晰），分片边界使用 `<handoff_chunk>`；正文与信封一律采用客观平和的工程交接措辞，避免使用命令式警告口吻，在保持参考隔离的同时减少对各类模型安全策略的误触发。
3. **宿主内部瞬态子 Agent 隔离：** 宿主框架自身在单次会话中拉起的内部瞬态子 Agent 属于该流内部的工具执行细节（在 IR 中仅记为 `tool_call` / `tool_result`），不自动在 Coordinator Journal 中登记为正式跨流派发；不应将 ThreadPass 的 `main_coordinator` 会话挂载至带有强制只读或下属限制隐藏系统提示词的宿主原生子 Agent 实例内执行。

## 6. 规范中间会话表示（Canonical Session IR）与信任来源模型

每条规范记录均须携带 `schema_version`、全局确定性 `event_id`、`stream_id` 及单调局部序号；每条已归档记录及分片清单还须携带其 `commit_txn_id`，以便将不可变内容与 SQLite 提交意图及恢复状态关联。为彻底解耦“客观事件由谁产生”与“单次模型调用实际收发了什么”，IR 顶层严格划分为三类正交记录：

### 6.1 三类顶层记录

1. **`event`（不可变客观事实事件 —— 仅描述发生了什么及其产生主体，不写死跨轮输入/输出方向）**
   - `human_message`：真人输入文本与外部附件引用；
   - `assistant_part`：模型产出的有序分片（`thinking` / `text` / `tool_call`，区分明文推理、摘要推理与不可跨平台伪造的原厂不透明签名块）；
   - `tool_result`：工具执行观察结果，携带关联 `call_id`、执行状态（`succeeded` / `failed` / `partial` / `interrupted`）、`is_error` 及正文或 `blobs/` 引用，完整覆盖并行工具调用、部分返回与中断恢复；
   - `coordinator_inject`：协调层注入的交棒信封（标明 `handoff_mode` 与连续性等级）及多路归并冲突对齐清单；
   - `cross_stream_message`：源流提交至信箱的不可变消息事件（含 `message_id`、来源流/锚点、目标流及负载引用）；它表示消息已进入规范归档，不代表目标宿主已经收到、读取或理解。提呈批次与目标侧回执由独立控制记录表达。
2. **`invocation`（单次模型调用记录 —— 表达单步推理边界的精确或重建输入/输出视图）**
   - `invocation_id` 与指向环境配置的 `invocation_env_ref`；
   - `input_refs: event_id[]`：有序指向本次模型调用实际纳入上下文的既有事件（仅按引用指向，不按轮次重复复制历史事件原文）；`input_scope` 仅描述可观测事件覆盖完整度：`exact`（事件引用集合完整）/ `inferred`（由压缩边界或宿主行为推导）/ `partial` / `unobservable`，**不得据此单独推断模型实际收到的序列化请求已被精确记录**；
   - `input_projection`：有序的实际输入投影清单，逐段引用 `source_event_id` 及可选 part/range 选择器，记录投影后的角色/模态、纳入顺序、截断/过滤/摘要/角色映射/附件转换等变换，以及被排除内容与原因；不得复制历史事件全文来表示引用关系；
   - `projection_fidelity`：描述输入投影本身的证据精度，取值为 `exact_observable_payload`（本次请求中全部可观测序列化载荷均被准确捕获并以可验证引用持久保存）、`structured_projection`（精确记录结构、顺序与已知变换，但未持久保存完整序列化载荷）、`reconstructed` 或 `unobservable`。可选记录 `observable_payload_hash`；仅有哈希而无可验证载荷引用时，不能视为可精确重建请求。若因脱敏、隐私或授权策略不能持久保存原始可观测载荷，须降级标注为 `structured_projection` 或更低等级。隐藏 System Prompt、平台注入、不可见工具定义等不得因此被推定为已捕获。
   - `output_refs: event_id[]`：有序指向本次调用产出的 `assistant_part` 事件及对应工具调用批次关联。
3. **`control`（环境配置、工作区清单、谱系锚点、回执与未知扩展）**
   - `invocation_env`：按内容哈希去重引用的调用环境配置记录（可观测的 `model_id`、推理/采样参数、输出格式约束、可见工具定义摘要及系统指令指纹）；**宿主不暴露或无法导出的原厂系统提示词、隐藏工具与内部状态必须显式标为 `unobservable`，禁止伪造近似值**；
   - `blob_manifest`：为每个外部 Blob 保存不可变的内容哈希、字节长度、扫描/脱敏状态、隔离级别及 `sync_policy`（如 `approved` / `local_only` / `unscannable_binary`）；该元数据须随引用它的会话分片或 Coordinator Journal 分片一同持久化，确保仅被 Journal 或胶囊引用的快照 Blob 也能独立完成同步策略与完整性校验，不能仅保存在可重建的 SQLite 索引中；
   - `workspace_manifest`：绑定独立 `workspace_id` 的工作区状态清单（详见 7.1 节）；
   - `compact_boundary`：标记上下文压缩分界点、交接包类型及覆盖事件范围；
   - `anchor`：不可变规范检查点，记录 `anchor_id`、`stream_id`、Lineage 父锚点数组 `parents: anchor_id[]`、关联 `workspace_manifest` 与可选 `merge_record_ref`（ThreadPass 实例化为重协调记录 ID）。父节点数量只描述规范状态继承结构，不推断操作类型；根收编、单流推进及多源重协调的具体语义须由对应控制记录说明；
   - `main_designation`：不可变记录某个 `thread_id` 将哪一个既有 `stream_id` 指定为该协作空间的 Main（`main_stream_id`）；它只授予该会话在本协作空间内的协调角色，不创建脱离 `stream_id` 的抽象身份，也不影响其他 `thread_id` 中的 Main；
   - `adopted_source_manifest`：记录一个新 Main 通过野生 `adopt` 收编的外部来源会话，逐项 pin 到完整来源身份（`project_id` / `thread_id` / `stream_id` / `anchor_id`）、祖先清单、数据完整性等级及不可变内容包/Blob 清单哈希；来源关系不移动、不改写原会话，不跟随原会话未来的新头，也不自动成为 `anchor.parents[]` 或授予新 Main 对原会话的控制权；
   - `cross_main_ref`：可选记录两个独立 Main 之间经显式操作建立的来源、消息、借阅或归并关联；该引用本身不是因果父边、Main 继任关系或协调权委派；
   - `coordinator_journal_ref`：指向某个协作空间 Coordinator Journal 中的不可变事件及其校验信息；会话流可引用协调事实，但不复制并取代其唯一日志权威；
   - `dispatch_record`：不可变记录一次显式派发（`dispatch_id`、发起 Main 的 `main_stream_id` / `thread_id`、派发时的局部 `coordinator_epoch`、发起流/源锚点、目标 `stream_id`、可选 `work_item_id` 任务分组、任务边界、授权凭证引用与预期产物）；它是协调/来源关系，不自动成为子流的因果父边；
   - `dispatch_grant` / `grant_revocation`：记录派发授权的授予、受限再委派、撤销及其因果来源；授权不由 `anchor.parents[]`、任务归属或会话恢复关系推导；
   - `input_dependency_manifest`：记录某次规范状态形成或模型调用实际消费的外部输入（来源锚点、Journal 事件、Artifact、消息或事件范围），包含固定身份、哈希、选择范围与可观测性等级；它不自动生成 Lineage 父边；
   - `provenance_ref`：记录结论、摘要或 Artifact 的证据出处；单纯引用不代表实际输入依赖，也不生成 Lineage 父边；
   - `reconciliation_record`：不可变记录多来源重协调的输入锚点、实际采用/排除的内容或变化、冲突与裁决依据、输出锚点及验证结果；其格式独立于最终采用何种 Patch/merge 算法；
   - `dispatch_recovery_capsule`：与派发记录绑定、可由子会话独立携带的恢复胶囊，包含原始 Main 的 `main_stream_id` / `thread_id`、Main 源锚点、派发记录引用与哈希、派发时局部 `coordinator_epoch`、以内容寻址 `blobs/objects/` 存储的版本化 `coordinator_snapshot_ref`（派发时 Main 已知的目标/约束、已知子会话与活动派发、已采纳决策和未决事项）、任务说明、初始上下文引用、工作区身份、权限/能力边界、预期产物及完整性声明；仅携带经过脱敏且允许同步的内容或引用，且仅覆盖快照时刻已知状态，不包含快照之后 Main 未传播的新变化。胶囊归档用于灾备重建，实际投喂给子流宿主的 Prompt 须按最小必要任务范围与权限边界裁剪，禁止无差别将全局协调快照外泄给低权限或外部宿主；
   - `session_lifecycle`：追加记录不可变可用性观测事件（`Lifecycle Observations`，包含来源、宿主可用性观察值与因果前驱），**唯一权威留存于目标流 `history/committed/<target>/`**，供集合并集保存；Coordinator Journal 不双写第二份原始观测权威，仅可保存引用（若记录独立协调派生事件须有独立事件 ID 与来源引用，不得冒充原始观测）；当前可用性状态（`Lifecycle Projection`）须按因果偏序重建并允许投影为 `concurrent` / `unknown`，宿主观察值不等同于规范会话永久丢失的证明；
   - `recovery_record`：记录恢复目标（原 `stream_id` / `anchor_id` 或原 Main）、新建规范会话的 `stream_id`、实际恢复来源锚点集合、证据引用、数据缺口和 `recovery_of` / `reconstructed_from` 来源关联；该关联不取代 `anchor.parents[]`，也不自动建立 Main 继任关系；
   - `result_receipt`：记录子会话成果、Artifact、工作区状态与所属 Main 的接收/采纳/拒绝/待核对状态（对应 Journal 中的 `result_receipt_recorded`）；接收回执不自动等同于成果已被采纳；
   - `coordinator_epoch`：记录某一具体 Main 会话在其当前规范控制库内的协调写入世代及其本地 fencing 依据；不得跨新旧 Main 继承或用于推断不同 Main 的权威高低；
   - `notify_receipt`：**跨流信箱投递提案与回执的唯一权威记录**，不可变写入目标流已提交分片，记录 `offered` 批次提案（高熵 `batch_id`）与 `committed_receipt` 消息级送达确认；Coordinator Journal 不维护第二份信箱回执权威，SQLite 队列/游标与 `fsck` 仅据其投影重建；
   - `transaction_manifest` / `transaction_finalization_cert`：分别对应独立持久化在 `transactions/committed/` 的 `Transaction Manifest`（事务全量对象清单与哈希闭包）与 `Transaction Finalization Certificate`（包含 `commit_intent_proof` 签名声明 `Signed Attestation` 与 `publication_closure_proof` 的不可变提交证明——按证书即提交语义，经 `PublishImmutable` 落盘即构成跨设备可验证的事务最终提交事实，SQLite 活跃头仅为本地可重建投影）；
   - `core:unknown`：本地导入适配器显式封装暂未建模的宿主协议或高版本扩展字段（大块或二进制转存 `blobs/`），默认 `trust_tier = untrusted_unknown`，确保零静默丢失且禁止自动作为可信指令投喂模型；该类型不得用于擦除远端已提交未知记录的原始 domain/type。

#### 6.1.1 规范记录、Journal 事件与投影权威映射表（Canonical Event Registry）

为避免跨子系统命名混淆，下表锁定控制记录、Coordinator Journal 事实、唯一权威位置与单调性/投影规则的严格对应关系：

| 控制结构 / 记录类型 | 对应 Coordinator Journal 事件 | 唯一权威位置 | 语义归属与投影规则 |
| --- | --- | --- | --- |
| `transaction_manifest` / `transaction_finalization_cert` | —（跨流事务层证明） | `transactions/committed/<txn_id>.{manifest,finalized}.json` | 按证书即提交语义封装 `commit_intent_proof`（`trusted_device_keys` 验签）与 `publication_closure_proof`，构成最终提交事实；SQLite 头为可重建本地投影；异常分别隔离为 `untrusted_unverified_txn` / `incomplete_unverified_txn` / `broken_dependency_closure`（预期缺 `local_only` 负载标 `partial_blobs_local_only`）。 |
| `main_designation` | `main_designated` | `coordination/journal/committed/` | 同 `thread_id` 内不可变创世唯一性约束；并发指定不同 `main_stream_id` 阻断对账。 |
| `dispatch_record` | `dispatch_committed` | `coordination/journal/committed/` | 显式派发事实；与子流初始锚点及胶囊同事务提交。 |
| `dispatch_grant` | `grant_issued` | `coordination/journal/committed/` | 有界授权与 `Escrow` 配额授出/切分；非单调配额扣减按 `fail-closed` 校验。 |
| `grant_revocation` | `grant_revoked` | `coordination/journal/committed/` | 永久不可逆撤销墓碑（单调并集）；恢复须签新 `grant_id`。 |
| `result_receipt` | `result_receipt_recorded` / `result_accepted` / `result_rejected` | `coordination/journal/committed/` | 任务成果回执事实可按唯一 ID 单调入集；同一产物采纳/拒绝裁决属非单调互斥核。 |
| `notify_receipt` | `—`（可选引用目标流，不双写权威） | 目标流 `history/committed/<target>/` | 跨流信箱 `offered → committed_receipt` 唯一权威；单调状态跃迁，`state.sqlite` 仅作投影。 |
| `session_lifecycle` | `—`（仅保存指向目标流观测的引用，不双写原始观测权威） | 目标流 `history/committed/<target>/` | 拆分两层：`Lifecycle Observations` 单调并集；`Lifecycle Projection` 非单调，无序矛盾显式投影 `concurrent` / `unknown`。 |
| `recovery_record` | `recovery_recorded` | `coordination/journal/committed/` + 恢复流锚点 | 记录 `recovery_of` 来源，不代替 `anchor.parents[]`。 |
| `adopted_source_manifest` | `adoption_committed` | 新 Main 流 + `coordination/journal/committed/` | 固定来源检查点快照包，不改变原流。 |
| `reconciliation_record` | `reconciliation_committed` | `coordination/journal/committed/` + 输出流锚点 | 非单调互斥与多来源重协调裁决，强制留证。 |
| `baton_handoff`（`active_writer_hint`） | `baton_handoff` | 同步元数据 / Journal 建议性记录 | **Advisory Hint**：仅作防误写建议提示，不构成硬 Fencing Token 或锁。 |

上表与本文第 1–7 章使用 ThreadPass 应用层名；它们均为 ThreadPass 按 0.1.3 注册的记录类型，在 `Pure Core` / Profile 中使用对应的通用名，并各自声明一致性策略、脱敏器、证据提取与投影器。

### 6.2 信任来源认证链（Trust Provenance Chain）

**`human_authority` 不得由导入内容或模型输出自行声明**，而必须由本地受信任适配器依据可验证来源证明统一计算并落盘：

| 来源证明字段 | 约束含义 |
| --- | --- |
| `capture_origin` | 采集通道与宿主身份（绑定对应 `Host Descriptor`）。 |
| `verification_method` | 角色核验方式：`native_structured_role`（经验证适配器从可信原厂结构来源解析角色）、`local_cli_direct`（由 ThreadPass 在交互式受信终端中直接采集的真人输入；非交互 stdin/管道、命令参数、环境变量及 Agent 工具代调均不符合此定义）、`unverified_text_import`（无结构保证的外部导入）、`model_reported`（模型转述或摘要）。 |
| `source_event_ref` | 指向原厂记录标识或本机交互审计依据的溯源指针。 |
| `adapter_version` | 执行本次解析与核验的适配器版本及其受信任验证状态。 |
| `confirmation_proof` | 可选的结构化一次性确认凭证，至少绑定被确认内容的规范化摘要/哈希、确认目的、交互通道、随机 nonce 与确认时间；不得以布尔值或未绑定内容的通用确认标志代替。确认目的至少区分 `accept_import`（仅接受归档该导入材料）与 `authorize_instruction`（用户审阅具体内容后，明确将其作为当前授权指令）。 |

信任分级原则：
- `native_structured_role` 仅在对应宿主版本、采集通道及适配器解析规则均经过验证，且角色元数据来自可信原厂结构来源时成立；从模型生成文本或不可信导出片段中解析出的 `user` 字样不得满足此条件。
- `local_cli_direct` 仅适用于用户在受信任 CLI 的交互式终端输入内容；由 Agent 工具调用、非交互管道、脚本参数或环境变量提供的文本不得自动获得真人来源证明。
- 外部导入及 `init` / `fork` / `mailbox` / `ingest` 等流程中未经受控真人确认的文本（`initThread --summary`、`forkDispatch --task`、`sendMailboxMessage --text` 及无签发凭证的 `ingest` / `adopt` 均默认归为 `unverified_import` 或 `untrusted_peer`，且服务层 `ingestReply` 禁止接受调用方自报 `verificationMethod`），只有在用户通过本机受信任交互通道（CLI 仅允许真实 TTY 终端核对，`thp web` 经 `/api/confirm/prepare` 生成绑定内容哈希与一次性挑战 ID 的本地挑战，用户在可滚动审阅框中看到完整规范化授权文本并确认后签发）审阅**确切内容**并生成**由本地设备 Ed25519 私钥或共享 HMAC 密钥签发且未消费**的 `authorize_instruction` 确认凭证后，才可针对该确切内容授予 `human_authority`。已消费的 `nonce` 同时记入 Thread 级 `consumed_confirmation_nonces` 与设备级 `<homeDir>/confirmation-nonces.sqlite`（`BEGIN IMMEDIATE` + 主键原子占位），杜绝并发竞态及跨 Thread / Project 重放（注意恢复边界：`fsck --rebuild` 按单个 `thread_id` 执行，若全局 `confirmation-nonces.sqlite` 丢失，须对涉及的各个 `thread_id` 分别执行 `fsck --rebuild` 以回填全部历史凭证）。`ReconciliationConflict.human_confirmed` 仅由系统根据上述已核验授权凭证衍生并记录 `confirmation_proof_nonce`，模型自声明一律置 `false`。`accept_import` 只表示允许保存材料，不授予指令权威。凭证不得跨内容修改、跨目的或跨对象复用。
- 来源角色不可独立验证且未取得上述明确授权的外部导入历史降级为 **`unverified_import`**，不得自动继承当前系统的指令授权；
- 模型撰写的交接单、模型转述的用户要求及跨流来信一律归为 **`untrusted_peer`**；工具返回与外部抓取内容归为 **`untrusted_observation`**；未知块归为 **`untrusted_unknown`**。除 `human_authority` 外的全部层级在注入目标 Prompt 时均须封装于显式非指令参考围栏内，禁止提升为系统指令或越权触发操作。
- **参考围栏的职责边界：** 非指令参考围栏与信任分级标签仅用于模型上下文层的来源区分与参考隔离，不构成执行安全边界或沙箱；一切文件读写、凭证访问、网络外发与不可逆副作用权限**必须由模型之外的受控执行权限层 / 最小权限沙箱强制实施**，禁止仅依赖 Prompt 信任分级机制替代底层权限控制。

## 7. 标识、工作区、通用 DAG 归并与跨流信箱契约

### 7.1 标识域、独立工作区与去重职责隔离

以下标识与哈希严格属于不同语义域，禁止混用：

- **`project_id` vs `workspace_id`：** 同一规范项目（`project_id`）下可同时并存多个独立的物理或远端工作区（`workspace_id`，如多个本地独立工作树、独立克隆副本或远端隔离沙盒工作区）。所有工作区状态均绑定具体 `workspace_id`，并严格区分两类制品：
  - **`Workspace State Manifest`（状态清单）：** 显式声明工作区形态 **`workspace_kind = git_repo | plain_dir | none`**。在 `git_repo` 下记录仓库基准身份（规范根路径、远端 URL、分支、HEAD 提交）、本地暂存/未暂存/未跟踪文件清单、综合状态哈希及远端分支/PR 持久化状态；在 `plain_dir`（无 Git 或非 Git 目录）下记录目录身份与文件清单/修改摘要并标注 `vcs = none`；在 `none`（纯无工作区对话）下显式留空。三类形态均须**显式声明采集完整性等级与已知盲区**（如被忽略文件、子模块内部修改、外部大对象及扫描期文件并发变动警告）；
  - **`Workspace Snapshot Artifact`（恢复制品）：** 可选归档于 `blobs/` 的未提交差异补丁包，用于跨工作区人工核查或辅助恢复；清单不保证能无损重建未纳入版本控制的外部环境。
- **`thread_id` / `stream_id` / `host_session_id`：** 分别标识一个独立协作空间、其中的规范会话流及特定原厂客户端内部会话号。Main 本身就是被指定为该协作空间最高协调权威的一个规范会话流，不是脱离会话文件的抽象 Agent 身份。**`host_session_id` 活跃归属单一化：** 同一原厂 `host_session_id` 在同一时刻仅允许作为一个规范 `stream_id` 的活跃工作副本绑定（用于增量 `harvest` 或 `native_write`）；其他协作空间收编该会话当时的内容时，只能以只读固定快照接入，禁止同时抢占同一原厂窗口的活跃绑定。
- **Main 身份与多 Main 隔离：** `main_stream_id` 标识某个协作空间当前指定的 Main 规范会话流，且其值就是一个具体 `stream_id`；它不是旧 Main 丢失后由新 Main 继承的稳定逻辑身份。不同独立 Main 必须使用不同 `thread_id` / `main_stream_id`，可通过显式来源/跨 Main 引用建立非权威联系。`coordinator_epoch` 仅标识某个 Main 在特定规范控制库内的协调写入 fencing 世代。
- **派发与恢复标识：** `dispatch_id` 标识一次派发操作；可选 `work_item_id` 用于把多个相关会话归入同一逻辑任务，但不取代会话身份；`recovery_id` 标识一次恢复/重新收编操作；`recovery_of` / `reconstructed_from` 指向原会话或原 Main 来源。每份规范会话仍以自己的 `stream_id` 和锚点谱系为身份基础；任务分组与恢复来源只是附加关联，不替代会话身份。
- **关系类型隔离（Lineage / Input Dependency / Provenance）：** 三类关系必须分别建模、分别校验，可互相引用但不得互相冒充：
  1. **`Lineage`（规范状态继承）：** `anchor.parents[]` 只指向实际作为新规范状态之历史基础、且内容可验证的已发布锚点。它回答“这个规范状态从哪些规范状态继承而来”，用于祖先闭包、共同历史分析与谱系恢复。Main 身份、派发、任务、恢复关联、消息通知或单纯阅读来源均不自动构成 Lineage 父边。
  2. **`Input Dependency`（实际输入依赖）：** 记录某次模型调用或规范状态转换实际消费的输入，包括被投喂的来源锚点/事件、Coordinator Journal 事件、跨流消息、Artifact、外部文档片段及其选择范围。依赖必须 pin 到稳定身份与哈希，并标明可观测性/投影精度；“模型可访问”或“后来声称看过”不等于实际消费。输入依赖不自动扩展 Lineage DAG。
  3. **`Provenance`（证据来源追溯）：** 记录一项结论、摘要、成果或 Artifact 的出处与支持证据。仅作为出处引用而未被实际输入/纳入状态的材料只属于 Provenance；它不自动成为 Input Dependency，更不成为 Lineage 父边。
- **判定规则：** 若新锚点完整或部分继承某个来源锚点的规范状态作为其状态基础，应以 Lineage 和/或显式可验证的变化/贡献引用表示；若仅把来源中的选定内容作为输入，则记录 Input Dependency，不得把整个来源检查点伪装成父节点；若仅标注证据出处，则只记录 Provenance。具体“变化/补丁贡献”是否需要独立的一等对象，留待 Patch Theory 等模型研究和契约测试确定，不得提前把 Snapshot DAG 等同于变化依赖图。
- **其他关联隔离：** `dispatch_id` / `work_item_id` 表示派发与任务关联；`recovery_of` / `reconstructed_from` 表示恢复来源；`cross_main_ref` 表示跨 Main 非权威联系。上述关系均不得伪装成 Lineage 父边、权限继承或 Main 继任关系。
- **三层去重职责隔离：**
  1. **`event_id`（事件级幂等）：** 由确定性来源指纹生成，防止同一原始事件因重试或重叠导出被重复入库；
  2. **`anchor_id` + 祖先闭包（谱系级去重）：** 仅负责消除同源谱系中共享祖先与部分共享中间子图的重复注入，不跨无共同祖先的独立根流做语义删除；
  3. **`content_hash`（负载级去重与展示折叠）：** 用于 `blobs/` 内容寻址去重，以及在多根独立收编归并中将完全相同的重复大文本块折叠为指向首次出现位置的引用提示，同时保留各源流独立的事件语义。

### 7.2 多源收编（`adopt`）、来源身份反查、隐式分叉保护与未提交告警

- **收编来源二分法：** `adopt` 显式区分两类外部来源，均**禁止依赖不同宿主的墙钟时间戳推断因果先后**：
  1. **`unmanaged_external`（未纳管外部会话）：** 从未进入 ThreadPass 的原厂对话或文本导入。允许在原子事务中先落为本协作空间内 `parents = []` 的独立根流锚点（保留各自 `workspace_id`、`host_session_id` 及后续增量/隐式分叉回收能力），再由新 Main 通过 `adopted_source_manifest` 固定引用；或按用户选择以只读快照包形式收编。
  2. **`foreign_canonical`（跨空间已有规范会话）：** 属于另一个 `thread_id` 的既有规范会话（无论其原 Main 仍在正常运行还是已丢失）。新空间不移动、克隆或改写原流，亦不抢占其活跃 `host_session_id` 绑定；而是保留完整原标识（`{project_id, thread_id, stream_id, anchor_id}`）与既有可验证信任级，将所需不可变分片/Blob 物化存入新空间的 `blobs/objects/` 并在 `adopted_source_manifest` 中固定引用。
- **入库前三层反查与防误收编门禁：** 执行 `adopt` 前，CLI 须自动反查本机所有项目的 `state.sqlite` 与导入内容：
  1. 查本机 `host_session_id` 活跃绑定表与导入事件的确定性 `event_id` 指纹；
  2. 扫描外部文本中是否包含疑似 ThreadPass 信封/回执标识（仅作提醒线索，**不直接采信其自称身份**）。
  命中结果按三条规则分流，禁止静默降级为陌生野生文本：① 命中**同一 `thread_id` 内既有流** → 拒绝按野生重复 `adopt`，引导改用 `save / harvest / fork / reconciliation`；② 命中**本机另一 `thread_id` 的正常规范流** → 提示升级为正规 `foreign_canonical` 跨空间固定收编（保留谱系与信任级，不抢原流活跃宿主绑定）；③ 文本扫出本机查不到的 ThreadPass 标记（疑似跨设备未同步）→ 显式告警提示先同步，若用户强制继续则标定为 `unverified_import` 且不采信其自称身份。
- **惰性历史边界与工作区漂移告警：** 交棒包强制声明历史事件仅为已完成事实（禁止重做历史指令），并比对源锚点与目标端的 `workspace_id` 及 `Workspace State Manifest`；若源端存在未提交脏改动且目标端位于不同工作区或隔离远端，须在首屏高亮告警未同步的变更清单与补丁引用。
- **老窗口续聊的隐式分叉保护：** 锚点不可变；若某已分叉锚点在旧宿主窗口继续产生新交互并触发回收，CAS 事务将其安全延伸为该锚点下的新兄弟子锚点，不破坏已派生子流。

### 7.3 任意层级裂变、并发变化与显式重协调（Reconciliation）

通用 Lineage DAG 支持从任意已发布锚点进行 `fork`，支持任意数量的平行流长期并跑，也支持显式多来源重协调。**本节规定的是历史语义与正确性边界，不预先锁定最终的 Patch、merge 或重协调算法。** `squash-merge` 可以作为面向用户的操作名称保留，但不能据此假定其内部等同于 Git 式快照合并或某一种集合算法。

#### 7.3.1 Lineage DAG 记录什么

- Lineage DAG 记录规范会话状态之间可验证的继承关系；它不是“模型曾经看过什么”的总关系网，也不是所有协调、任务、引用和证据的汇总图。
- `anchor.parents[]` 指向构成该锚点规范状态基础的直接已发布父锚点。父边须由实际状态继承关系与可验证内容支持，不得依据墙钟时间、创建先后、Main 身份、任务归属或恢复标签臆造。
- 多源收编可以从无共同祖先的来源开始，但外部来源默认通过固定的 `adopted_source_manifest` 与 Input Dependency 引用，不得为制造共同祖先而伪造父边。
- Lineage DAG 与潜在的 Patch/Change Dependency Graph 不是同一个概念：前者以规范检查点/状态为节点，后者若被采用则描述可独立应用的变化及变化间依赖。是否需要第二种图、两者如何映射，属于待验证的核心架构问题。

#### 7.3.2 重协调是一个显式、可审计的操作

任何多来源重协调都必须生成不可变 `reconciliation_record`，至少能够追溯（可执行输入固定、采纳级别、冲突分类与场景化验收 oracle 详见 `docs/specs/reconciliation-scenario-matrix.md`）：

1. 输入来源的固定身份与锚点，以及各来源的完整性/可观测性状态；
2. 实际被纳入、部分纳入、排除或仅作为证据引用的内容/变化及其来源；
3. 已知的因果依赖、可交换性判断、语义冲突与未知/不可观测部分；
4. 冲突裁决、人工确认或确定性策略的依据；
5. 输出锚点、输出工作区状态、所用算法/策略标识与版本，以及可重复验证所需的输入清单和哈希。

输入会话原件与历史永远保留。重协调不等于删除、改写或压平来源历史；接收某个成果也不等于自动接受来源会话的全部状态。若只采纳某来源的一部分内容，记录必须精确到可验证的选择范围或 Artifact；不得用整个来源锚点冒充“全部内容已合并”。

#### 7.3.3 祖先集合分析的地位

现有祖先闭包集合运算可保留为**谱系预分析工具**。令 $A(p)$ 表示锚点 $p$ 的可验证 Lineage 祖先闭包，则可计算来源集合的可达并集、公共祖先交集及极大公共祖先，用于识别共享历史、避免重复展示共同祖先，并帮助生成待审查的来源计划。

但以下限制是强制的：

- 公共祖先集合、部分共享子图和单父独有增量只是**谱系拓扑事实**，不能单独证明相应内容变化可安全合并，也不能决定来源内容应全部纳入。
- 覆盖父集签名等集合标签只能描述某个祖先被哪些输入锚点包含，不能替代变化依赖、内容选择或语义冲突判断。
- 不得把所有不可比较节点按 `anchor_id` 字典序等人为规则线性化后，宣称该顺序具有因果或语义意义。必要的展示排序必须标记为展示顺序；实际处理必须尊重已知因果偏序，不能给未知关系补造先后。
- 部分共享历史去重只消除同一可验证来源节点的重复呈现，不得跨无共同祖先的独立根流按文本相似度或内容哈希合并事件身份。内容哈希只负责负载去重，不证明语义相同。

#### 7.3.4 冲突与自动化边界

至少区分以下情况，并保留其证据：

- **有因果依赖：** 一个变化必须在另一个变化之后解释或应用；不得任意交换。
- **可交换变化：** 在明确的数据/变化模型及其验证规则下，两个变化的应用顺序可交换且结果等价。不能仅凭“不同文件”或“没有文本重叠”作此判断。
- **结构冲突：** 无法同时满足数据结构不变量、引用完整性或工作区约束。
- **语义冲突：** 内容层面可能可以拼接，但决策、接口、架构意图或结论互相矛盾。
- **未知/不可观测：** 缺少足够输入、隐藏上下文或来源数据，无法可靠判定是否兼容。

系统可以自动完成经验证的确定性转换、重复内容折叠与非冲突数据组合；无法证明安全的部分必须显式保留并进入重协调任务，不能静默选边。技术事实冲突不得由底层存储工具替用户裁决。语义冲突、唯一性/结构冲突、权限冲突与不可观测差异的自动化禁止项以 `docs/specs/reconciliation-scenario-matrix.md` 第 4–6 节为准。

#### 7.3.5 候选理论模型、单调性三层边界与决策门禁

按 **CALM 单调性原则与不变量合流性（`I-Confluence`）**，本系统的数据与操作严格分为三层，不得试图用单一归并算法抹平三层差异：**第 1 层基于 CALM 单调性所获得的是在满足消息传播前提下协调自由的“汇合计算（Confluent Computation）”；若具体数据类型采用 CRDT 实现，则须另行验证其强最终一致（Strong Eventual Consistency, SEC）契约与传播前提，且不同于 CAP 线性一致性（Linearizability）**；三层之间的操作分布取决于具体业务不变量与争用热点；跨层与跨执行路径组合须严格遵守 `0.1.1` 节定义的接缝原语与状态契约：

1. **纯单调不可变事实与对象层：** 内容寻址 Blob、不可变 `event`、目标流 `notify_receipt` 状态跃迁集、任务回执入集 `result_receipt_recorded`、不可变观测集 `Lifecycle Observations`、证据来源集（`provenance_ref`）及不可逆撤销墓碑集（`grant_revoked`）——满足确定性集合/半格并合，可在派生视图层无冲突自动收敛；**但仅靠追加日志不能自动满足唯一性（如 `main_designated`）或有界配额守恒等非单调不变量，观测集单调亦不代表当前 `Lifecycle Projection` 状态单调**。
2. **结构化状态与操作日志层：** 授权与 `Escrow` 配额账本、信箱队列投影、工作区清单与拓扑控制记录——适用操作日志、不变量切分检查与偏序/冲突检测，对非单调互斥及越界变更显式暴露冲突或 `fail-closed` 阻断。
3. **非单调语义与意图层：** 自然语言结论、架构方案决策与代码语义分歧——本质上不具备通用代数交换律，**禁止交由 CRDT 静默自动合并**，必须保留冲突证据进入显式 `reconciliation_record` 交由人或受控模型裁决。

在此三层边界内，Patch Theory（主要用于研究部分采纳与显式变更块的依赖表达）、操作日志模型及适用范围明确受限于第一层的 Causal CRDT 均可作为候选理论来源；任何具体候选模型都必须通过 ThreadPass 场景验证：普通分叉、双分支独立演进、部分采纳、交叉派生、恢复分支、野生收编、多 Main 关联、旧 Main 复活，以及含有语义冲突的多路重协调。

在上述验证完成前，基线只强制上述三层边界、Lineage / Input Dependency / Provenance 的关系分离、来源固定、原件保留、冲突可见和重协调可审计；不强制使用某个 VCS 的内部对象模型，也不强制采用某个祖先集合算法作为唯一归并算法。

#### 7.3.6 工作区约束

每次重协调须汇总所有来源对应的 `workspace_id`、分支/提交、远端持久化状态及未提交脏文件清单。会话历史合流不表示代码工作区已合流；工作区文件写入必须由独立工作区快照、补丁、Git worktree 或写租约处理，不能用会话 DAG 的 CAS 替代文件级并发保护。

### 7.4 平行流只读借阅与跨隔离端异步信箱协议

并发流无需以最终合并为终点；长期并跑的平行流之间在默认 `Local-Offline Profile` 下通过两种无守护进程机制协作（在 `Online-Consensus` 等在线 Profile 中亦可无缝映射为等价异步通知协议）：

- **只读借阅（`peek`）：** 具备本机只读权限的宿主可按需查阅指定平行流的已提交交棒包或检索 `history/committed/<target>/`，不修改任何谱系指针或信箱状态。
- **至少一次投递、幂等回执异步信箱（`mailbox`）：** 面向本地与隔离远端/网页端统一采用 **`pending → offered → committed_receipt`** 三态协议（纯剪贴板通道仅以目标回执为准，不假定对方已读）：
  1. **入队（`pending`）：** 源流提交消息，经脱敏扫描与 `message_id` 幂等去重，将消息正文/负载引用作为不可变 `cross_stream_message` 事件写入源流 `history/committed/`（大负载引用已提交 Blob）；同时在 `state.sqlite` 建立可重建的待投递队列索引与非合并性质的 `notify` 引用边。消息归档与队列登记必须处于同一事务发布协议中，不能只存在于本机 SQLite。
  2. **打包提呈（`offered`）：** 目标流加载或本机为其打包下一轮投喂信封时，系统按批次提取 `pending`（及租约超时的 `offered`）消息，赋予高熵不可预测的唯一 `batch_id`（绑定 `target_stream_id`、目标基准锚点与 `message_ids[]`）及重投租约，包裹于 `untrusted_peer` 非指令围栏内输出，并将该批次的提呈事实作为不可变 `notify_receipt` 控制记录写入目标流已提交分片。`offered` 只表示已生成并提交投递提案，不证明剪贴板内容已被复制、外部通道已发送或目标宿主已收到。
  3. **锚点回执落账（`committed_receipt` —— 单一权威定义）：** 仅当目标流后续经 `save / harvest` 或回执导入成功提交包含对应 `batch_id` 及消息级确认的新锚点，且核验该 `batch_id` 确实匹配本目标流已提呈的批次（而非源自非授信工具输出中的伪造回显）后，方可将消息级确认作为不可变 **`notify_receipt`** 控制记录写入**目标流已提交分片（跨流信箱投递与回执的唯一权威）**，并在 `state.sqlite` 更新可重建的 `committed_receipt` 队列/游标投影（支持部分确认、对重复提交的 `message_id` 幂等忽略，以及针对已归档/失效目标流的过期策略）。Coordinator Journal 不保存第二份竞争性的信箱回执权威，仅可按需记录指向目标流 `notify_receipt` 的引用。该状态只证明目标流提交了对应回执，不证明模型已理解消息或同意其内容。

### 7.5 Main 会话权威、子会话派发、失联恢复与多 Main 重建

本节定义 Main 作为规范会话文件的权威边界、子会话派发与恢复关系，以及 Main 规范会话丢失后重新建立独立 Main 的规则。精确 Schema、状态机、事务组合与契约测试由 `docs/specs/session-lifecycle-and-disaster-recovery.md` 定义。

#### 7.5.1 Main 是会话文件，不是 Agent 身份

- **Main 的定义：** Main 是一个具体的 Canonical Session 会话流（`main_stream_id`，其身份仍由普通 `stream_id` 承载），被指定为一个 `thread_id` 协作空间内的最高协调权威。它保存自己已提交的会话演变历史，并负责记录该空间内已知的派发、关键分支操作、子会话回执、成果采纳与协调状态。Main 不等于执行它的 Agent、模型进程或原厂客户端会话文件；这些仅是 Main 规范会话的宿主工作副本/执行入口。
- **一个协作空间一个当前 Main，整个 ThreadPass 可以有多个 Main：** 同一 `thread_id` 内只能有一个当前指定的 `main_stream_id`；不同 Main 使用不同 `thread_id`，彼此独立。不同 Main 可以在显式操作下互相发信、借阅、收编固定来源快照或归并，但默认不存在全局唯一 Main、天然上下级关系或协调权继承；跨 Main 收编不会把来源会话移动到目标 Main 的协作空间。
- **Main 的权威来自规范会话与已提交账本：** Main 的宿主可以离线或更换。受信任 CLI 可代为提交该 Main 已授权的派发、回执与协调控制记录，但这不产生第二份 Main，也不意味着 CLI 自身成为会话。Main 不要求实时复制子会话全文；Main 未收到的信息仍可能只存在于子会话自己的已提交历史中。
- **因果平权：** Main 的协调权不改变通用 DAG 的父边规则。Main 不会仅因其身份而自动成为所有子会话的因果父节点；子会话的父锚点由实际继承的上下文决定。
- **任务标识不是会话身份：** 可选 `work_item_id` 可用于关联围绕同一任务产生的多个会话；每个会话始终有独立 `stream_id`。不要求将每个规范会话解释为某个 Agent attempt，也不要求建立常驻任务调度器。

#### 7.5.2 显式派发与 Dispatch Recovery Capsule

每次由 Main 或获准委派的子会话派生一个或多个子会话，必须先建立可恢复的派发检查点和派发记录。派发按以下逻辑顺序执行：

1. **确定源检查点：** 派发发起会话必须指定一个已发布的 `source_anchor_id`；若需将当前尚未提交的交互纳入派发，可将该检查点作为同一派发事务中的待提交源锚点，但不得引用事务外尚未提交的候选锚点。若无法回收当前宿主增量，只能使用最近一个可靠 `published` 锚点，并在任务信封中声明该检查点之后可能存在未归档交互。
2. **登记派发事实：** 协调层生成唯一 `dispatch_id`，在发起 Main 的协调账本中记录 `main_stream_id`、`thread_id`、派发时局部 `coordinator_epoch`、发起流与源锚点、派发者身份、任务说明、可选 `work_item_id`、每个目标 `stream_id`、目标 `workspace_id`、预期产物及权限/能力约束。子会话发起的嵌套派发必须经过同一协调事务，不得只在 Prompt 中声明而不入账。
3. **生成恢复胶囊：** 为每个目标子会话生成 **Dispatch Recovery Capsule**。胶囊至少包含原始 Main 的 `main_stream_id` / `thread_id`（仅标识这份原 Main 会话，不表示可由新 Main 继承）、派发记录引用与哈希、派发时局部 `coordinator_epoch`、指向 `blobs/objects/` 内容寻址快照的 `coordinator_snapshot_ref`（派发时 Main 已知的全局目标/约束、已知子会话及派发清单、已采纳决策和未决事项的版本化快照）、任务说明及其来源、实际源锚点、必要上下文引用、目标工作区身份、预期产物、允许的工具/权限边界、初始连续性等级和数据完整性声明。协调快照只描述派发时已知状态，须保留来源证据和采集范围，不得伪装成 Main 全部历史。胶囊必须完成脱敏，不允许同步的负载仅保留本机受控引用并标明 `local_only`，禁止把不可扫描二进制或秘密带入子会话；且**归档灾备面与宿主投喂面严格分离**——实际投喂给外部或低权限宿主的 Prompt 仅按本次任务最小必要权限与范围裁剪上下文，不得无差别暴露整份全局协调快照。
4. **建立子会话初始状态：** 每个子会话的初始锚点以其实际继承的源锚点为因果父节点，并把胶囊控制记录写入子会话首个已提交分片。若多个子会话均由同一发起流的同一检查点派生，则它们均以该发起流检查点为因果父节点；Main 的派发记录用于协调恢复，不因此自动成为这些子会话的因果父节点。
5. **多流原子提交后再投喂：** 发起流源检查点（如本次一并提交）、Main 协调账本派发记录、快照 Blob 以及各目标子会话初始锚点与胶囊，须在受 4.1 节多流事务暂存与发布协议保护的同一次提交中全部登记、发布并 `Finalize`，之后才允许输出可执行 Prompt/附件。若任一步失败，不得向目标宿主宣称派发已成立。

派发记录与胶囊是恢复元数据，不要求 Main 实时接收子会话全文。子会话归档及其独立导出灾备包必须携带胶囊与所引用的已获批协调快照 Blob，确保原 Main 本地控制库丢失后不产生悬空引用，并足以证明自身原始派发来源及派发时 Main 已知的必要协调上下文；但它只代表派发时快照，不保证包含此后 Main 新增且未再次传播的状态。

#### 7.5.3 子会话失联、恢复分支与原分支复活

- **先区分宿主失联与规范会话丢失：** 原厂宿主账号、虚拟机或会话文件不可用，不等于 ThreadPass 规范会话丢失。若规范会话及其已提交归档仍在，直接更换宿主或从最后可靠锚点恢复该会话即可；只有规范会话本身不可读取/不可恢复时，才需要创建新的恢复会话。
- **失联不是死亡证明（观测集合与当前状态投影严格分离）：** 将 `session_lifecycle` 观测拆分为两层：① **`Lifecycle Observations`**（不可变观测事件集，含来源证据与因果前驱，满足单调并集保留全部观测历史）；② **`Lifecycle Projection`**（当前宿主可用性状态投影，取值含 `active`、`suspected_unavailable`、`unavailable`、`recovered` 及冲突态 **`concurrent` / `unknown`**）。当前状态本身非单调（可反复往返），必须按可验证因果偏序投影：超时、无响应或到期观察只能更新投影状态，不能自动删除规范会话或封存其历史；当两个离线副本并发写入无因果先后关系的矛盾观测（如同时记录 `active` 与 `unavailable`）时，禁止按墙钟时间选边，必须确定性投影为 `concurrent` / `unknown` 并保留双方观测记录。
- **恢复分支始终新建：** 当 Main 决定从一个失联/不可恢复子会话继续工作时，创建新的 `stream_id`，并记录 `recovery_of = old_stream_id` 及独立 `recovery_id`。不得覆写原会话或复用其原厂宿主会话身份。是否附带 `work_item_id` 仅用于说明任务关联，不是创建恢复分支的前提。
- **因果父节点与恢复输入分离：** 恢复会话的 `anchor.parents[]` 严格遵循 7.1 节关系分离规则，仅指向其真正继承规范状态基础的可靠已发布锚点——若基于原会话最近一个可靠已发布锚点恢复，则指向该已发布锚点；若原会话无可用中间检查点而仅能回退至派发源锚点，则指向该派发源锚点。若恢复时还额外消费了 Main 中新产生的协调记录、Journal 快照或其他分支的摘要/Artifact，这些实际消费的外部输入必须通过 `input_dependency_manifest` 固定记录，而不得自动塞入 `anchor.parents[]` 伪装成多父 Lineage 继承；仅作背景出处引用的材料只记入 `provenance_ref`。`recovery_of` 仅说明恢复目标，不自动决定父节点。
- **部分汇报不能冒充完整检查点：** Main 曾收到的原会话进度摘要、结果或 Artifact 可以作为恢复证据；若恢复宿主实际消费了 Main 中的新信息，该信息必须保留可追溯来源。简短汇报不能证明 Main 已拥有原会话的完整历史，也不能补齐从未归档的宿主尾部。
- **原分支迟到复活允许并存：** 若恢复会话创建后原会话再次上线，原会话与恢复会话均保留为独立规范会话，可从各自最后可靠锚点继续提交；不因恢复会话存在自动冻结原会话，也不因原会话复活自动撤销恢复会话。二者可以保留共同任务或恢复来源关联，但创建时间、恢复代数或展示名称不构成成果优先级。由其所属 Main 通过回执与成果核对决定继续、停止、采纳或归并哪些成果。
- **工作区隔离：** 并存会话不得无锁地并发写入同一可变工作区。应使用独立 `workspace_id` / Git worktree，或通过受控的工作区写租约串行化；会话流的 CAS 不能替代文件工作区的并发保护。
- **外部副作用核对：** 恢复执行前必须盘点可观察的 Commit、PR、上传物、数据库变更及其他外部副作用，避免原会话已完成操作但未回执时被恢复会话重复执行。系统应优先核对已有成果，再决定补交回执、继续执行或重新执行；不能承诺对不可观测副作用实现 exactly-once。

#### 7.5.4 Main 规范会话丢失、野生收编与新 Main 建立

必须严格区分“Main 宿主副本丢失”和“Main 规范会话丢失”。只有后者才触发建立新 Main 的流程：

1. **仅 Main 宿主副本丢失：** 若原 Main 的规范会话流及其权威归档仍可访问，换用新的宿主继续同一 `main_stream_id`。这不是新建 Main，也不改变该协作空间的权威身份。
2. **Main 规范会话/本地控制库暂时不可用，但可从原样备份验证恢复：** 先通过 `fsck` 验证和重建原归档/索引，恢复原 `thread_id` 与 `main_stream_id`。只有能够验证恢复数据确实属于原 Main，才视为原 Main 恢复；不能仅凭名称、摘要或未经验证的副本认领原 Main 身份。
3. **原 Main 规范会话及其权威归档无法恢复，但一个或多个子会话仍存活：** 幸存子会话相对于新协作空间一律按**野生来源**处理。它们保留自己的原始 `thread_id`、`stream_id`、历史和来源证明，不自动继承旧 Main 的最高协调权，也不因旧 Main 丢失而被改写为新 Main 的子会话。用户或受信任 CLI 显式创建一个全新的 `thread_id` 与 `main_stream_id`，将选定的幸存子会话/锚点作为野生来源执行 `adopt`，建立新的 Main 规范会话及新的协调账本。新 Main 以自己的独立根锚点开始，并将被收编来源固定写入 `adopted_source_manifest`；新 Main 仅对新协作空间及其之后明确派生/纳入的分支拥有权威，不直接取得原来源会话的写入控制权。
4. **野生收编的谱系边界：** 新 Main 必须保留每个被收编来源的原始 `project_id` / `thread_id` / `stream_id` / `anchor_id`、可验证祖先清单、事件/Blob 引用和数据完整性等级。来源之间是否存在共同祖先，只能依据实际可验证的 DAG 证据判断；不能因为它们曾经隶属于同一个旧 Main，就假定旧 Main 的完整历史仍然存在。若祖先内容缺失，必须标记 `ancestry_completeness = partial` / `unknown`，不得伪造 LCA 或完整祖先闭包。新 Main 以自己的独立 `adopt` 根锚点开始（不凭旧 Main 的缺失记录伪造 `anchor.parents[]`），并在不可变 `adopted_source_manifest` 中记录被收编来源的完整标识（`project_id` / `thread_id` / `stream_id` / `anchor_id`）、固定锚点引用与内容清单哈希；这些来源引用是溯源/初始上下文关系，不是新 Main 对原来源会话的所有权，也不自动构成因果父边。新 Main 的后续子会话可以在明确引用这些已收编快照后继续工作，但原来源会话仍留在其原协作空间。野生 `adopt` 本身不表示新 Main 继承了旧 Main 的权威。
5. **收编来源必须固定到检查点：** `adopted_source_manifest` 必须 pin 到明确的 `source_anchor_id` 与内容清单/哈希，不得使用“跟随源会话最新头”的可变引用。为使新 Main 可独立恢复，所需的已获准不可变事件/Blob 内容必须物化到新 Main 可访问的内容寻址归档，或包含在可验证的自包含灾备包中；不得只保存指向可能消失的旧设备路径。原来源会话此后继续推进，不会静默改变新 Main 已收编的上下文；若新 Main 需要纳入后续成果，必须显式再次 `adopt`、导入或执行经验证的归并，并产生新的审计记录。原来源会话保持原 `thread_id` / `stream_id`，不因被收编而移动、改名或改写历史。若要在新 Main 的协作空间继续开展工作，应从新 Main 已提交的收编上下文派生新的子会话，而不是直接把原来源会话改挂到新 Main 名下。
6. **旧 Main 后来恢复：** 若原 Main 的规范会话及可验证归档后来重新出现，它恢复的是原 `thread_id` / `main_stream_id` 对应的旧 Main。先前新建的 Main 保持自己的新身份与独立权威；新旧 Main 各算各的，不发生自动继任、撤销、覆盖、合并或协调权争夺。双方可以记录 `reconstructed_from` / `origin_main_ref` 等非权威来源关系，也可以在用户明确操作下通过跨 Main 消息、只读借阅、再次 `adopt` 或显式重协调（如用户层的 `squash-merge`）建立联系；这些关系不会自动把一个 Main 变成另一个 Main 的上级或后继。
7. **多个 Main 并存是正式支持的状态：** 同一 `project_id` 下可以存在多个互相独立的 `thread_id` / Main。它们可以有共同历史来源，也可以完全无关；每个 Main 独立维护自己的规范历史、派发账本和协调状态。跨 Main 操作必须显式指定来源与目标，不得因历史关联自动共享控制状态或提升权限。
8. **不可恢复边界：** 若 Main 在失联前没有把某项指令、决策或任务分配传播到任何幸存子会话、不可变归档或独立备份，则新 Main 无法推导该信息。Dispatch Recovery Capsule 仅能证明其生成时的派发来源与协调快照，不能恢复此后从未留存的 Main 新状态。若所有规范归档、宿主副本、子会话副本和独立备份均已丢失，则不存在可保证的恢复路径。

#### 7.5.5 Main 身份边界验收场景

以下场景是生命周期子系统必须通过的契约测试，不得仅以实现说明替代：

| 场景 | 必须结果 |
| --- | --- |
| Main 原厂宿主副本丢失，但规范 Main 会话及归档仍可验证 | 沿用原 `thread_id` / `main_stream_id`；不得创建新 Main。 |
| Main 规范归档暂时丢失，但从可信备份完整恢复 | 恢复原 Main 身份与历史；不得将其视为新 Main。 |
| Main 规范会话不可恢复，只有一个或多个子会话幸存 | 幸存会话作为固定检查点的野生来源显式 `adopt`；创建新 `thread_id` / `main_stream_id`，不继承旧 Main 身份或协调权。 |
| 新 Main 建立后，旧 Main 的规范归档又被找回 | 旧 Main 与新 Main 同时存在，各自独立；不得自动撤销、覆盖、继任或合并。 |
| 被新 Main 收编的来源会话后来产生新锚点 | 新 Main 的既有收编快照不自动变化；必须显式再次收编/导入/归并。 |
| 同一 Main 的数据目录被复制到两台设备并离线产生分歧 | 识别为同一 Main 的分歧副本；不得仅因 epoch 相同或不同就自动认定为两个独立 Main。 |
| 用户明确从现有会话另建一个独立 Main | 创建新的 `thread_id` / `main_stream_id`，固定记录来源引用；两个 Main 不共享协调账本。 |
| 未获派发授权的子会话试图创建正式子流 | 拒绝正式派发；不得仅凭其 Lineage 后代身份授权。 |
| 真人用户通过受信任 CLI 以当前 Main 协调者身份从子流检查点发起分叉 | 按 Main 自身协调权威记账并提交派发，无需先向该子流签发 `dispatch_grant`。 |
| 获准再委派的子会话试图扩大权限范围或超额复制配额 | 拒绝超出上游授权范围或剩余配额余额的子授权（再委派配额须从父余额划拨扣减而非复制放大），并记录审计事件；离线多设备超额派生在对账时保守拒绝超额部分自动升格。 |
| 授权撤销后，在线子会话再次派发 | Journal 校验发现不可逆撤销后拒绝新正式派发（重新授权须签发新 `grant_id`）；已有子流与既有历史保留。 |
| 子会话离线期间未获知撤销，且与在线撤销并发产生派发 | 离线场景下撤销不会即时全局可见，也不能按墙钟时间判定先后；对账时保守拒绝自动升格为正式 Main 派发（fail-closed），保留产物为待核对/野生工作直至 Main 或真人显式追认/收编。 |
| 同一 `thread_id` 内试图把既有活流再次当野生来源 `adopt` | 拒绝重复野生收编，引导改用 `save / harvest / fork / reconciliation`，防止 `host_session_id` 双绑与拓扑污染。 |
| 跨空间以原厂导出/宿主方式误选本机另一 `thread_id` 的正常会话 | 入库前反查命中后提示升级为 `foreign_canonical` 固定收编，保留原身份与信任级，不抢占原流活跃 `host_session_id` 绑定。 |
| Main 对话流丢失但 Coordinator Journal 与独立副本完整 | 可重建只读历史协调视图与灾备恢复输入（派发/授权/采纳事实），原 `thread_id` 不再以原 Main 名义继续签发新派发；继续协同须建新 Main 并显式重建授权，Journal 未记录的 Main 对话内容不可恢复。 |
| 只有本机 Journal，没有独立故障域副本 | 状态只能标记 `local_committed` / `local_only`，不得标记 `disaster_redundant`。 |
| 两个离线设备并发追加纯单调 Journal 事件（如互不相交的 `result_receipt_recorded` / `Lifecycle Observations` 追加 / 不可逆 `grant_revoked`） | 不可变日志保留全部原始分片与真实多前驱，观测集与纯单调事实投影按单调半格规则确定性并合，不误报人工假冲突。 |
| 两个离线设备对同一产物或同一协调目标提交非单调互斥裁决（如同时 `accepted` 与 `rejected`/`abandoned`） | 保留全部并发日志头并强制阻断，要求显式人工/Main 对账裁决；不得用最大 epoch 或墙钟时间自动裁决。 |
| 同一 `thread_id` 内出现离线并发提交指向不同 `main_stream_id` 的 `main_designated` 记录 | 判定违反创世唯一性不变量并强制阻断 `thp fsck` 对账，禁止按墙钟或 epoch 覆盖既有 Main。 |
| 两个离线设备并发记录无因果先后关系的矛盾 `Lifecycle Observations`（如同时写 `active` 与 `unavailable`） | 保留全部原始观测事件，`Lifecycle Projection` 确定性投影为 `concurrent` / `unknown`，禁止按墙钟时间选边。 |
| 跨设备 `thp fsck` 遇无有效签名、缺证残缺、跨事务断链或仅缺预期未同步的 `local_only` 负载 | 签名未认证/已撤销隔离为 `untrusted_unverified_txn`，缺证或 `approved` 对象残缺隔离为 `incomplete_unverified_txn`，跨事务祖先/前驱/必需依赖断链隔离为 `broken_dependency_closure`（均不激活流头）；预期缺 `local_only` / `unscannable_binary` 允许文本恢复但投影标注 `partial_blobs_local_only`。 |
| 两个来源锚点有共同祖先，但各自语义变化冲突 | 祖先集合分析不能直接宣布可合并；生成带冲突证据的 `reconciliation_record`。 |
| 新会话只引用来源作为证据而没有消费来源内容 | 只记录 Provenance；不得把来源伪装为 Input Dependency 或 Lineage 父节点。 |
| 新会话实际消费外部来源内容但未继承整个来源状态 | 记录固定 Input Dependency；不得自动把整个来源锚点添加为 Lineage 父节点。 |

#### 7.5.6 Main 局部协调写入、离线副本分歧与跨 Main 独立性

- `coordinator_epoch` 只在某一个具体 `main_stream_id` 对应的规范控制库内使用，用于 CAS/fencing，拒绝同一 Main 的陈旧进程或过期租约继续写入；它不是跨 Main 的继任序号，不得从旧 Main 复制到新 Main 后据此推断权威继承。
- 同一 Main 的数据目录被复制到多个设备并离线推进时，仍属于同一个 Main 身份的分歧副本，而不是自动产生多个独立 Main。离线同步后的 `fsck` 必须识别并存协调头、DAG 头和控制事件分歧；没有在线共识服务时不得仅凭 epoch 数值或墙钟时间裁决。用户明确决定分裂为多个独立 Main 时，须为每个新 Main 创建新的 `thread_id` / `main_stream_id`，并通过非权威来源引用保留共同来源。
- 不同 Main 各自拥有独立的协调权与账本。某个 Main 的 epoch、派发状态、成果采纳或权限不能自动写入或约束另一个 Main。跨 Main 的消息、来源引用、adopt 和 merge 均属于显式跨空间操作。
- Main 的最高协调权不表示它可以静默裁定技术事实。成果采纳须保留来源和冲突证据；涉及用户权限或不可逆副作用时仍须遵循人类授权门禁。


#### 7.5.7 派发权限委派、再委派与撤销

派发权限是独立于会话谱系的控制授权，不因 `fork`、Lineage 父边、`recovery_of`、`adopted_source_manifest`、任务归属或宿主迁移而自动继承。

- **发起主体边界：** 必须区分“子会话自身（或其宿主 Agent）发起的嵌套派发”与“真人用户经受信任 CLI 直接以当前 Main 协调者身份从子流已发布检查点发起的分叉”。前者必须持有仍有效且范围匹配的 `dispatch_grant`；后者行使的是 Main 本身在当前协作空间内的协调权威，在 Journal 中明确记为 Main 发起的派发，不需要先给该子流签发 `dispatch_grant`，也不会由此把派发权授予该子流。
- **初始授权与 Escrow 有界配额：** Main 依据协作空间策略向指定 `stream_id` 授予明确的派发权限。授权必须以不可变 `dispatch_grant` 事件写入 Coordinator Journal，并绑定 `grant_id`、签发者、被授权会话、允许的操作类型、任务/项目/工作区范围、有效条件、有界派生配额上限（如 `max_total_spawns`）、最大再委派深度及是否允许再委派。授权范围与配额不得写成无边界的“可任意派发”。
- **权限最小化与配额切分守恒（Escrow Split）：** 被授权子会话只能在授权范围与剩余配额内执行正式派发。若允许再委派，它只能签发不超过自身剩余权限与剩余配额的子授权：操作集合、范围、有效期和深度均不得扩大，且**划拨给下游的派生配额必须从自身剩余余额中实扣（Transfer/Split），禁止按节点数复制放大以防多层再委派引发子流爆炸（Fork Bomb）**；子授权必须引用上游授权形成可验证授权链。默认 `can_redelegate = false`。若同一授权持有人在离线多设备分叉副本上并发透支同一份配额，同步对账时须识别超额并按 fail-closed 拒绝超额派发自动升格。
- **权限不随历史继承：** 从 A 的检查点派生 B，不代表 B 继承 A 的派发权限；B 恢复为 B′、B 被新 Main 收编或 B 迁移宿主，也不自动转移/复制原授权。需要继续派发时，必须由当前有效授权链明确覆盖 B′ 或新会话身份。
- **不可逆撤销语义：** 撤销必须追加 `grant_revocation` Journal 事件，指向被撤销授权及其影响范围；**撤销一经提交永久不可逆（不得对同一 `grant_id` 执行反撤销，恢复权限必须签发全新 `grant_id`）**，从而使撤销集合天然满足单调半格语义。撤销阻止其后在权威协调日志中提交的新正式派发；仅依赖被撤销上游授权的下游子授权同时失效，拥有独立有效授权来源的主体不受该链路撤销影响。已经提交的子流、已执行工作和历史回执不因撤销自动删除。对离线主体不存在瞬时全局撤销保证：主体只有在获知并验证撤销事件后才能确定授权已失效。
- **离线与失联边界：** 无法确认当前权威 Journal 头或授权链状态时，不得把基于陈旧快照产生的派发宣称为已获 Main 正式提交。可在本地保存为待核对/野生工作，但在协调日志对账前不得自动升级为正式派发，也不得据此继续向下游授予新的 Main 权限。当离线派发与在线 `grant_revocation` 并发且因缺少全局可信墙钟而无法判定绝对先后时，对账须采取保守闭环原则（fail-closed）：拒绝自动将其升格为正式派发，但完整保留其产物为待核对/野生工作，仅在当前 Main 或真人显式事后追认或收编后方可纳入正式协调状态。
- **授权与真人权限分离：** Main 的协调委派仅决定谁能在协作空间内创建/登记子流，不替代用户对外部副作用、凭证访问、文件写入或不可逆操作的授权。宿主工具权限仍须按最小权限独立检查。

#### 7.5.8 Coordinator Journal 与 Main 协调状态灾难恢复

Coordinator Journal 是协作空间级的不可变协调事实日志，与 Main 的对话历史、子会话历史和 SQLite 可变索引分离。它不是另一份 Main，也不是 Agent 调度器。

- **日志范围：** 至少记录 `main_designated`（协作空间不可变创世指定唯一 `main_stream_id`）、`dispatch_committed`、`grant_issued`、`grant_revoked`、`result_receipt_recorded`、`result_accepted` / `result_rejected`、`branch_abandoned`、`recovery_recorded`、`adoption_committed`、`reconciliation_committed` 以及可选建议性 `baton_handoff`（写者接力棒 `Advisory Hint`）与指向目标流观测的引用等改变协作控制状态的事实；`notify_receipt` 与原始 `session_lifecycle`（`Lifecycle Observations`）唯一权威均留存于目标流 `history/committed/<target>/`，Journal 只保存引用而不双写原始权威。普通对话、模型思考和未影响协作状态的进度文本不必进入 Journal。
- **单调与非单调事件分层（CALM + 唯一性分类）：** Journal 事件与关联状态在语义上明确区分三类：① **逻辑单调/可交换事实集合**（按唯一 ID 入集的 `result_receipt_recorded`、目标流不可变观测事实集 `Lifecycle Observations`、目标流内按 `(batch_id, message_id)` 单调跃迁的 `notify_receipt`，以及不可逆墓碑 `grant_revoked`）；② **非单调状态视图投影**（如 `Lifecycle Projection`：观测集单调并合，但当前状态非单调，无因果先后的并发矛盾观测投影为 `concurrent` / `unknown`，禁止按墙钟选边）；③ **非单调唯一性与互斥裁决**（同一 `thread_id` 内 `main_designated` 创世唯一性——正式成立后禁止在原 `thread_id` 内更换 `main_stream_id`，并发冲突必阻断；同一产物/任务的 `result_accepted` / `result_rejected` / `branch_abandoned`；配额扣减/再委派；并发撤销与离线派发；`reconciliation_committed`）。
- **事件结构：** 每条记录须具备稳定 `journal_event_id`、所属 `thread_id` / `main_stream_id`、事件类型、发起主体与授权链引用、涉及的会话/锚点/任务标识、因果前驱事件引用、必要负载或 Blob 哈希、事务提交引用及 Schema 版本。Journal 采用事务级不可变分片（`<seq>_<txn_id>.jsonl`）持久化而非单文件追加；离线副本可产生分叉日志头，因果前驱不可验证时不得用墙钟时间补造顺序。
- **事务闭环：** 派发、授权、撤销、采纳、放弃、恢复、收编和重协调等关键操作，须将 Journal 事件、所需负载/Blob、受影响会话事件、控制索引及经 `PublishImmutable` 落盘的 `Transaction Manifest` / `Finalization Certificate`（含 `commit_intent_proof` 签名声明与 `publication_closure_proof`）置于同一证书即提交可恢复协议。任何目标 Prompt 释放前，正式派发事实及其 Dispatch Recovery Capsule 必须已由 `.finalized.json` 在本地权威日志中提交并可验证。
- **双层持久性声明与投喂门禁：** `local_committed` 表示本机事务域内已持久化；`disaster_redundant` 表示 Journal 事件及其必要引用已在独立故障域副本完成校验。若策略要求独立副本确认后才允许正式派发，该门禁须作为 `Finalize` 之后的外部投喂门禁（Release Gate）依据 `durability_state` 拦截 Prompt 释放，不得将外部副本校验塞入 SQLite 写锁或阻塞本地流写入屏障；若允许本地提交后先行工作，界面与导出清单必须保留 `local_only` 状态，不能承诺设备丢失后仍可恢复。
- **重建边界：** Journal 可重建只读历史协调视图、派发关系、授权状态、回执/采纳状态及已记录的决策事实；它不能重建从未写入 Journal 的指令，也不能替代 Main 的会话对话历史。若 Main 会话流不可恢复但 Journal 完整，原 `thread_id` 不得继续以原 Main 名义签发新派发；新 Main 可将已验证的 Journal 快照作为固定恢复输入，按新 Main 身份规则建立新的 `thread_id` / `main_stream_id` 并显式重建所需授权，这不构成旧 Main 会话的无损复活或协调权继承。
- **多副本冲突与单调投影并合：** 多设备离线追加造成多个 Journal 头时，**不可变日志层永远保留全部原始分片与真实多前驱**，不得改写或丢弃任一分支。若并发分支仅包含互不冲突的纯单调事件集，`thp fsck` 可在 SQLite 派生投影层按确定性单调半格规则无冲突并合事实集，并将矛盾生命周期观测投影为 `concurrent` / `unknown`（后续新 Journal 事件显式链接全部并列头作为因果前驱）；只要涉及同一 `thread_id` 的冲突 `main_designated`、非单调互斥裁决、配额超发或并发撤销撞车，必须保留冲突并强制阻断，要求显式人工/Main 对账，禁止按墙钟时间、文件名 `<seq>`、最大 epoch、Git 冲突解决结果或文件覆盖先后自动选出唯一全局胜者。`coordinator_epoch` 只在单个规范控制库内提供局部 `Fencing Token`，不是跨设备共识协议。
- **独立灾备：** Journal 与其必要 Blob/胶囊须纳入独立灾备包和显式同步白名单。灾备副本必须通过清单、哈希、引用闭包与恢复演练验证；只复制 SQLite 数据库或只保存 Main 的摘要，不满足该要求。

#### 7.5.9 规范流活跃宿主窗口迁移（Active Host Window Migration）

把规范流 `S`（通常是 Main）迁到另一个宿主窗口继续时（例如合并出 C 后，把 C 迁到原 A 所在的窗口），必须满足：

- **迁移是 `certified` 操作：** 显式迁移把 `S` 的 `host_window_epoch` 提升一档，记录新窗口的 `host_session_id` 绑定（旧绑定保留为已被取代的历史观察，不删除），并把新 epoch 嵌入交棒信封。此后携带旧 epoch 的 checkpoint 一律立即拒绝，即使其 `base_anchor_id` 仍匹配，也不得等到两端都提交后才发现撞车。普通（非迁移）`handoff pack` 只读，不改变 epoch。
- **目标窗口已承载其他流时先收割：** 若目标窗口已绑定流 `T` 且有未收割的对话，迁移前必须先把该窗口的增量 checkpoint 进 `T`（或由人显式放弃），必要时再经 reconcile 把 `T` 的新进展并入 `S`；禁止把 `T` 的未收割内容混进 `S` 的 checkpoint，从而绕过 reconcile 的来源分离。
- **同一宿主会话窗口可先后参与多条流：** 会话实例身份以 `session_beacon`（`thp-sid-<32hex>`）及原生四元组 `{ provider, host_kind, account_scope, native_session_id }` 为准（旧流兼容回退 `session_file_id`），机器指纹与路径只是位置观察。同一窗口内出现相同 `thp-sid`、不同 `| stream=<S>` 的声明属于合法多流复用，按 `(session_beacon, stream_id)` 分别记录关联；接手方检索优先使用 `thp grep --session <thp-sid>` 或限定在对应流区段。
- **跨空间单一活跃绑定：** 迁移前须在同一命名空间内的全部空间中反查目标外部会话的活跃绑定（与 7.2 的 `adopt` 三层反查一致）。目标会话已是其他空间的活跃绑定时，拒绝迁移，不得在两个空间同时成立活跃绑定。
- **绑定归属按世代裁决：** 每个外部会话自身维护单调的 `binding_epoch`。活跃归属取最高世代的已认证迁移，与 `fsck` 重放顺序无关。两条谱系轮流使用同一窗口时，重建后的归属必须与提交时一致。
- **被取走窗口的谱系同步隔离：** 迁移若从谱系 `T` 取走其活跃窗口，必须在同一认证事务内同时提升 `T` 的窗口世代（`T` 失去活跃窗口），使该窗口里 `T` 的旧 checkpoint 一律被拒，不能仅凭 `base_anchor_id` 仍匹配就被接受。
- **世代 CAS 在提交锁内完成：** 迁移事务须携带期望的当前世代，并在提交锁内与权威值比对。不一致时报 `CommitConflictError`，不得读写分离地拼出“旧世代 + 新头”，也不得在投影阶段静默丢弃重复世代后对外报告成功。
- **先校验、后提交：** 新窗口所需的交棒信封（含分片与出站复核门禁）必须在迁移提交前按预定的新锚点与新世代生成并通过校验。提交后再次 `handoff pack` 必须幂等地给出同一世代的信封。任何失败都不得留下“旧窗口已被隔离、新窗口却拿不到 prompt”的状态。
- **授权模型：** 迁移属于 `certified` 操作，由 `HumanArbiter` 依据 `ConfirmationProof` 签发证书。Web 端沿用全部授权操作的同一信任边界：仅限持有一次性本机 token 的操作者，并经内容哈希绑定的 challenge 确认。

## 8. 系统不变量

后续演进须始终满足以下不变量：

- `Pure Core ← Pluggable Profile ← Application Shell` 强制保持三层单向解耦：`Pure Core` 严格限定为业务无关、面向事件型历史可追溯协同的状态与协调内核（不写死物理部署偏向，微秒级紧耦合系统经证明摊销 Profile 共用同一 Core 语义与记录格式）；默认 `Local-Offline Profile` 的无守护进程与离线约束封装在 Profile 端口实现内部，同时开放 `Shared-Log` / `Online-Consensus` 同构可插拔 Profile 与证明摊销 `Low-Latency Directory Profile` 演进方向。
- 明确分布式一致性与副作用边界：CAP 仅针对分区期线性一致性与可用性权衡，正常连通期延迟与一致性权衡归属 PACELC；CALM 单调逻辑可在满足前提时实现协调自由的汇合计算（Confluent Computation），采用 CRDT 实现时须另行验证强最终一致（SEC）契约，均不等同于 CAP 线性一致性；仅靠追加日志无法自动满足 `main_designated` 唯一性或配额守恒等非单调不变量。仅当离线操作维持 `provisional` 待定状态、不产生不可逆副作用或具备经验证的幂等/补偿机制时才允许事后显式裁决；不可补偿的唯一性、资源守恒与不可逆副作用须在执行前经事前协调、`Escrow` 或目标资源原子条件检查守住不变量。
- 多时间预算执行路径的组合必须遵守**可见性与释放栅栏**、**`Fencing Token`**（仅在被保护资源实际校验时生效；`Local-Offline Profile` 须以 `PublishImmutable` 与 SQLite CAS 共同闭合文件系统防覆写）、**`Lease`**（携带 `clock_domain_id` 与 `boot_epoch`；挂起恢复时钟连续性不可判定时保守降级为 `unknown` 并回库复验，禁止跨重启比较或升级为跨离线设备全局租约）、**`Advisory Hint`**（`baton_handoff` 仅作防呆提示）以及**跨路径失步诚实状态契约**；且须通过**Core DST + 状态空间探索**、**`Profile Conformance` 端口一致性契约测试**与**真实集成故障注入**三层验证门禁。
- ThreadPass 默认以**统一用户粘贴 Prompt 往返闭环**作为跨异构/隔离宿主的通用一等交互基线（分片投喂中的“等待全部分片收齐后再开始执行”属交互协议约定，不替代模型外部执行权限边界），并可配套按需唤起、用完即退的本机临时 Web 壳 **`thp web`**（强制仅监听 `127.0.0.1`、一次性高熵会话 Token、严格校验 `Host`/`Origin`、不驻留守护进程且无独立权威，与 CLI 保持全量功能齐平）；信封顶部 `Current Role Briefing` 负责向模型重框定当前认知角色并覆盖历史过时自称，但模型认知身份不授予任何内核权威或派发权；宿主内部瞬态子 Agent 仅属本流工具细节而非跨流正式派发；可选只读旁路采集外挂遵循“只旁听不插嘴、只读不抢锁、事件驱动低频增量同步”三原则，且与 `Native Resume` 同属非核心前提的可选增强。
- 在默认 `Local-Offline Profile` 中，采用**证书即提交（Certificate-as-Commit）**事务语义：`history/committed/ + blobs/objects/ + transactions/committed/ + coordination/journal/committed/` 连同经 `PublishImmutable` 落盘的 `Transaction Finalization Certificate`（含经 `trusted_device_keys` 验签或单机标注的 `commit_intent_proof` 签名声明 `Signed Attestation` 与 `publication_closure_proof`）构成不可变归档与跨设备最终提交权威；`trusted_device_keys` 采用 Ed25519 带外显式钉入、按 `project_id` 隔离作用域并区分 `active / retired / revoked`（历史防线依赖已验证检查点钉死）；`state.sqlite` 活跃头、`lineage.json` 与 `bundles/` 均属可由上述不可变记录与证书确定性重建的本地并发控制/视图投影，原厂客户端会话仅作工作副本。
- 禁止多进程向同一活跃 JSONL 分片并发追加；默认 `Local-Offline Profile` 下所有 `Publish` 写入均须执行 **`PublishImmutable`**（同文件系统临时文件 + `fsync` + `no-replace` `fs.link` + 遇 `EEXIST` 内容不匹配 `fail-closed` 隔离），且完整事务遵循「`Reserve`（带 `clock_domain_id`/`boot_epoch` 与 `fencing_epoch`）→ `staging` 暂存（含 `transactions/staging/<txn_id>.manifest.json`）→ `Commit Intent` 生成 `commit_intent_proof` → `PublishImmutable` 发布对象与 `.manifest.json` → SQLite 写锁内复验 `owner_token`/`fencing_epoch` 并 `fs.link` 发布 `.finalized.json` 成为最终提交事实 → 同事务原子更新 SQLite 投影头与 `txn_log = 'published'`」协议。`thp fsck` 须完成四步验证与跨事务依赖闭包校验，异常分别隔离为 `untrusted_unverified_txn`、`incomplete_unverified_txn` 或 `broken_dependency_closure`（均不激活流头），预期缺 `local_only` / `unscannable_binary` 负载诚实标注 `partial_blobs_local_only`。
- Blob 孤儿回收必须同时检查已发布引用、待发布事务引用与有效准备租约；只有超过安全宽限期且经 SQLite 协调确认无引用的对象方可回收，禁止按文件系统扫描结果直接删除。
- IR 严格分离不可变客观事件（`event`）与单次模型调用视图（`invocation`）；输入上下文按 `event_id` 引用，并分别声明事件覆盖完整度（`input_scope`）与输入投影精度（`projection_fidelity`），不得把精确事件列表等同于精确模型请求重建；不可观测的原厂系统提示词、隐藏工具、截断与投影变换必须诚实标注，禁止伪造。
- 信任分级不得信任导入内容或模型输出的自声明字段；`init` / `adopt` / `ingest` / `reconcile` / `fork` / `mailbox` 未经确切内容确认凭证均不授予真人权威，`ingestReply` 不接受调用方自报 `verificationMethod`；真人授权须由受控来源证明或与确切内容哈希绑定的一次性人类确认凭证（同时经 Thread 级与设备级 `confirmation-nonces.sqlite` 原子防重放）核实。`human_authority` 只表示来源/授权指令的可验证等级，不替代具体副作用操作所需的权限检查与二次确认；**非指令参考围栏与信任分级标签仅用于上下文层的来源区分与参考隔离，不构成执行安全边界或沙箱，文件读写、凭证访问、网络外发与不可逆操作权限必须由模型之外的受控执行权限层强制实施**。
- 交接包必须诚实标定连续性等级（`Native Resume` / `Prompt Reconstruction` / `Evidence Recovery`）与交接单类型（`model_authored` 在已纳管流须引用信封中已提供的 `anchor_id / event_id`，首次野生 `unmanaged_external` 粘贴收编则改用原文关键片段摘录与轮次定位证据且不得要求模型捏造 ID，回存入库默认定级 `untrusted_peer` / `unverified_import`；`evidence_based` 须显式标注未总结现场恢复）。
- 预算裁决以**「目标宿主有效可用总预算上限优先于五要素信息完整性下限」**为原则，显式区分总上下文上限与单次输入/附件上限，标注预算置信度；分片投喂仅解单次输入限制，不得借分片突破总有效预算，半截中断的分片投喂不得伪装成完整交接或收编状态，超出核心容忍极限时闭环拒收。
- Lineage、Input Dependency 与 Provenance 必须采用独立关系语义；`anchor.parents[]` 只表示规范状态继承。祖先集合运算只能用于可验证的谱系预分析，不自动构成语义归并算法；所有多来源重协调必须有不可变 `reconciliation_record`，精确保留输入、采纳/排除范围、因果依赖、冲突、裁决依据与输出锚点。不得凭墙钟时间、文件名 `<seq>` 或任意确定性排序臆造因果。
- `project_id` 与 `workspace_id` 解耦分离；Git 为可选增强工具，锚点关联区分 `git_repo / plain_dir / none` 并诚实声明采集边界的 `Workspace State Manifest` 及可选恢复补丁 `Artifact`，跨工作区存在未提交脏改动时强制首屏告警。同一原厂 `host_session_id` 同一时刻仅允许作为单一规范 `stream_id` 的活跃工作副本绑定；`adopt` 区分 `unmanaged_external` 与 `foreign_canonical` 并在入库前执行三层反查，防止同空间重复野生收编与跨空间误降级。
- 跨流信箱遵循 `pending → offered → committed_receipt` 至少一次投递与幂等回执契约；`batch_id` 须高熵且绑定目标流与消息批次以防伪造回显；消息正文归源流 `cross_stream_message`，批次与回执唯一权威为目标流不可变 `notify_receipt` 控制记录，Coordinator Journal 不双写竞争权威，SQLite 队列状态仅据其投影重建；在默认 `Local-Offline Profile` 下禁止引入常驻后台守护进程，且全配置档均禁止共享可变宿主文件。
- 跨平台独占目录权限（POSIX `0700` / Windows `icacls`）、入站跨缓冲区滑动窗口内存脱敏与出站复核门禁（Outbound Egress Gate）闭环生效；超长负载与跨空间收编物化快照包存入目标 `blobs/objects/`，不可扫描二进制默认隔离禁外发；事后漏脱敏须走显式审计墓碑化/重打包清理，禁止静默篡改不可变归档。
- 通用 Prompt 注入为全平台语义基线；所有适配器暴露五维 `Host Descriptor`，原生写回必须通过版本、预算与运行态锁冲突检测门禁，否则安全回退。
- 离线备份与同步协议介质无关（Git 仅是推荐载体之一）并采用显式白名单：允许同步 **`history/committed/` + `coordination/journal/committed/` + `transactions/committed/`（经校验的 `.manifest.json` 与 `.finalized.json`）+ 经脱敏/授权且被已终结清单引用的 `blobs/objects/`**；明确排除 SQLite/WAL/SHM、`transactions/staging/`、`coordination/journal/staging/`、`history/staging/`、`blobs/staging/`、派生视图、运行锁、本机签名私钥与本机路径映射。`thp fsck` 须完成四步验证（`trusted_device_keys` 验签、清单匹配、对象完整性及跨事务历史依赖闭包），据已验证分片和获准 Blob 重建本地状态并识别并发头；可选建议性写者接力棒提示（`active_writer_hint` / `baton_handoff`）与可选外部原子 CAS 适配器仅用于防误写和联网期减少分叉，不取代底层离线多头对账安全网。
- Main 是某个 `thread_id` 内被指定的具体规范会话流（`main_stream_id`），不是跨灾难恢复永久不变的抽象 Agent 身份；每个 Main 仅对自己的协作空间拥有最高协调权，ThreadPass 支持多个彼此独立但可显式关联的 Main。
- Main 规范会话不可恢复时，幸存子会话按野生来源显式 `adopt`，以新 `thread_id` / `main_stream_id` 创建独立 Main，并将来源 pin 到不可变检查点与内容清单；收编来源不移动、不改写、不跟随更新，来源内容须在新 Main 的存储或自包含灾备包中可验证可用。旧 Main 若后来恢复，则与新 Main 独立并存，只有显式跨 Main 操作才能建立新联系。
- Coordinator Journal 独立于 Main 对话历史、采用事务级不可变分片保存关键协调事实（含 `main_designated`），并按 CALM 原则区分纯单调事实与非单调互斥裁决；SQLite 协调索引须可由 Journal 重建。离线多头下不可变分片与多前驱永远保留，仅纯单调事实允许在派生投影层无冲突并合，非单调冲突须显式对账。每次正式派发须先在同一事务中完成源检查点、Journal 派发事件、目标子会话身份、内容寻址快照 Blob（附带持久化 `blob_manifest`）及 Dispatch Recovery Capsule 的提交、发布与 `Finalize`，且胶囊归档面与宿主 Prompt 投喂面严格分离。独立灾备状态（`disaster_redundant`）须经异地/异介质副本校验，作为 `Finalize` 之后的投喂门禁（Release Gate）而非本地 SQLite 写锁的一部分；Dispatch Recovery Capsule 只覆盖派发时快照，全部恢复来源消失时不得承诺恢复。`coordinator_epoch` 仅在单一 Main 的本地规范控制库内提供 fencing，不得以 epoch 数值冒充跨设备共识或跨 Main 继任关系。
- 每个规范会话以自己的 `stream_id` 和锚点历史为身份基础；可选 `work_item_id` 只用于关联相关会话。恢复会话通过 `recovery_of` / `recovery_id` 关联来源会话，该关系不等于因果父边或身份继任。`anchor.parents[]` 只表示实际继承的已提交状态基础；恢复时额外消费的 Main 摘要、Journal 快照或 Artifact 须通过 `input_dependency_manifest` 明确记录，未归档信息不纳入可恢复范围。
- 子会话宿主失联仅更新宿主可用性观察，不证明规范会话永久丢失；规范会话不可恢复时创建新的恢复会话并保留原分支。原分支迟到复活时允许与恢复分支并存，成果由其所属 Main 核对/采纳，不按代际或时间自动择优；并存会话的可变工作区必须隔离或受写租约保护。
- 子流自身发起的嵌套派发必须通过显式、范围与有界配额受限、不可逆可撤销的授权链授予（默认禁止再委派；再委派配额须从父余额实扣切分，防止子流爆炸），区别于真人通过受信任 CLI 直接以 Main 协调者身份从子流检查点发起的分叉；历史继承、宿主迁移、恢复和收编均不自动传递权限，离线撤销与离线超额派生在对账时遵循 fail-closed 保守裁决。
- Main 的协调权威不等于真人操作授权；Journal 中的协调委派不得替代外部副作用、凭证与工作区访问的独立权限检查。
- 每个操作类 / 资源类必须在 `Canonical Event Registry` 中声明一致性策略（`monotonic` / `certified` / `provisional` / `escrow`）与连通期延迟档；安全性不得依赖传输的顺序、路径或次数；非单调结果只能以 `ArbiterPort` 签发的 `Arbitration Certificate` 或 `Conflict Receipt` 落地；`Pure Core` 不得包含应用概念（见 0.1.2）。
- 机器指纹与路径只是会话文件的位置观察，不构成会话身份；会话身份以 128-bit 随机 `session_beacon`（`thp-sid-<32hex>`）及原生四元组为准（无信标旧流回退 `session_file_id` / `host_session_id`），无原生 ID 纯文本禁止凭前缀哈希自动合并；规范流的活跃宿主窗口迁移须提升 `host_window_epoch` 并拒绝旧 epoch 写入（见 7.5.9）。
- `Pure Core` 与 `Pluggable Profile` 只使用 0.1.3 的通用名，不得包含任何按应用类型分支的代码；一切记录类型须经应用注册（结构校验、一致性策略、脱敏器、证据提取、投影器）方可写入；投影器为确定性纯函数，`fsck` 重放结果不得依赖重放顺序，`certified` 投影按 epoch 与证书裁决，同 epoch 冲突证书须隔离而非静默忽略。
- 所有持久化记录携带 `schema_version`；本地导入的未知扩展可显式经 `core:unknown` 保真留存且默认非授信，远端已提交的未知类型按原 domain/type 保真但永不投影/授信。

## 9. 与外部参考设计的关系

### 9.1 与早期无损侧车（Sidecar）直转架构的关系
早期点对点迁移方案强调字节级原样保留源端全部原始帧并直接伪造目标本地存储。该思路贡献了严格的路径身份校验、覆盖保护门禁与原子落盘纪律；但其全量搬运行为易诱发目标窗口溢出，缺乏未提交工作区状态感知与来源信任核验，难以覆盖隔离远端沙盒与网页/移动端，亦不支持多分支因果协同。本基线保留其路径身份与覆盖保护纪律，同时将内核升级为独立于 Agent Runtime 的事务型会话状态与因果历史管理层。

### 9.2 与隔离执行（Router / Worker）参考架构的关系
隔离执行架构证明了将「全局协调上下文」与「隔离试错执行会话」分离可有效消除底层工具噪音对核心决策上下文的污染，但该范式通常绑定单一自研运行时且受限于固定两层主从树。本基线吸收其「主干结论与底层试错噪音隔离」的工程纪律，同时解除单一运行时与固定主从层级限制，泛化为支持无共同祖先多源收编、任意层级裂变、显式多来源重协调及三态异步信箱的通用协同架构，并在单流日常使用中隐藏底层图复杂度。


### 9.3 因果历史、补丁演算与操作日志的候选参考（非规范性）

以下资料只作为理论与工程参照，不构成 ThreadPass 的运行时依赖、数据格式承诺或最终归并算法选择：

- **Pijul Theory：** <https://pijul.org/manual/theory.html>。重点研究变化依赖如何由编辑上下文产生，以及变化标识如何与文本结构关联。可借鉴的问题是“变化依赖”和“变化应用顺序”如何被显式表达；其文本/文件数据模型不能直接证明会话语义兼容。
- **Pijul Conflicts / CRDT 讨论：** <https://pijul.org/manual/theory>。重点研究冲突如何作为数据结构中的可见状态保留，而不是在合并时静默选边。其 CRDT 性质依赖具体数据结构与操作定义，不能推广为任意自然语言结论都可自动合并。
- **Darcs Patch Mergers：** <https://darcs.net/Theory/MergersDocumentation>。重点研究 Patch Commutation 与 Merge 的关系；该文档也明确指出“同一变化”的语义定义存在含糊之处，因此应同时研究其理论边界，而非仅借用术语。
- **Jujutsu Operation Log：** <https://www.jj-vcs.dev/v0.26.0/operation-log/>。重点参考内容状态视图与操作历史分离、操作前驱记录和可恢复操作历史。它是版本控制仓库操作日志的工程参照，不等同于 Main 的协调事实日志。
- **Event Sourcing / Causal CRDT / CALM 定理：** 作为 Coordinator Journal 分层投影与受限自动收敛的理论参照——依据 CALM 定理将逻辑单调不可变事实（如回执集、证据集与不可逆撤销墓碑）与非单调互斥裁决显式分层；须分别验证事件重建保证、并发分支处理、数据类型前提与冲突可解释性，不得把 Event Sourcing 的状态重放能力误当作因果归并理论，也不得把 CRDT 对单调数据类型的收敛保证推广到非单调的会话决策语义。

候选模型的评估必须使用同一组 ThreadPass 场景与反例：全量继承、部分采纳、相同来源重复输入、部分共享祖先、交叉派生、恢复分支、野生收编、多个 Main、旧 Main 复活、因果依赖与语义冲突并存。只有当模型能明确指出哪些关系可交换、哪些必须有序、哪些不能自动合并，以及信息缺失时如何拒绝做出强结论，才可进入规范设计候选。

## 10. 实现依赖顺序

具体阶段里程碑划分与验收排期由 `threadpass-refactor-roadmap.md` 统一管理。底层工程实现遵循**「`Pure Core` 与默认 `Local-Offline Profile` 内核优先 + DST 仿真与 `Profile Independence` 门禁 → ThreadPass 统一粘贴应用薄壳 MVP → 可选外挂与扩展 Profile」**的依赖顺序；基础契约与仿真门禁未通过前不得跨步堆砌上层特性：

1. **【`Pure Core` 端口与默认 `Local-Offline Profile` 事务底座】** 定义 `Pure Core` 的 `StoragePort` / `Sync/TransportPort` / `Coordination/ConsensusPort` 抽象端口、接缝原语与状态契约（可见性与释放栅栏 / `Fencing Token` / 含 `clock_domain_id`、`boot_epoch` 与挂起降级语义的 `Lease` / `Advisory Hint` / 诚实状态契约）及通用脱敏策略回调钩子，并在默认 `Local-Offline Profile` 中落地 `StateStore`（`node:sqlite` WAL + CAS + 租约 + `fencing_epoch` + `txn_log`）与 `CodecProvider` 抽象、跨平台目录独占 ACL、跨缓冲区重叠滑动窗口流式脱敏管道与出站复核门禁、`PublishImmutable`（`tmp + fsync + fs.link`）原语、SQLite 写锁内复验链接的证书即提交 `.finalized.json`（含 `commit_intent_proof` 签名声明 `Signed Attestation` 与 `publication_closure_proof`）事务证明、Ed25519 `trusted_device_keys`（带外钉入、`project_id` 作用域、`active / retired / revoked`）管理、崩溃前滚及受引用/租约保护的 Blob 安全 GC。
2. **【`Pure Core` 业务无关状态机与默认 Profile 持久化】** 落地 `Pure Core` 的 Lineage / Input Dependency / Provenance 严格分离关系模型、CALM/`I-Confluence` 分层协调状态机（区分 `coordinator_designated`（ThreadPass 实例化为 `main_designated`）创世不可变唯一性、`result_receipt_recorded` 与目标流唯一权威 `Lifecycle Observations` vs `Lifecycle Projection`）、Capability + `Escrow` 配额切分与不可逆撤销链、抽象派发恢复快照接口（由应用壳实例化为 `Dispatch Recovery Capsule`）、固定检查点外部来源 `adopt` 与防重入反查接口、抽象外部工作副本单一活跃绑定约束（由应用壳映射为 `host_session_id`）、多权威独立并存、不可恢复态恢复分支与迟到复活核对，以及默认 Profile 下的分片式不可变 Coordinator Journal（含局部 `coordinator_epoch`）、独立灾备包、Release Gate 与 `thp fsck` 四步验证及跨事务依赖闭包重建（含 `untrusted_unverified_txn` / `incomplete_unverified_txn` / `broken_dependency_closure` 隔离、`partial_blobs_local_only` 标注与冲突对账）。
3. **【三层验证门禁】Core DST + 状态空间探索 / `Profile Conformance` / 真实故障集成：** 建立①可重放随机种子的 Core DST 与关键协议状态空间探索，②针对全部真实 `StoragePort` / `Sync/TransportPort` / `Coordination/ConsensusPort` 实现的 `Profile Conformance` 契约测试（验证不可变发布、Fencing 检查、时钟域/重启边界下的 Lease 与外部 `commit_intent_proof` 校验），以及③真实进程崩溃、缺片同步与全 Supported LTS（Node.js `22.18.0`、`22.x`、`24.x`、`26.x`）端到端故障集成测试；三层门禁全部达标前不得跨越至上层特性堆砌。
4. **【内核】平行流只读借阅、三态异步信箱与介质无关离线同步：** 落地本机 `peek` 只读借阅、目标流唯一权威 `notify_receipt` 驱动的 `pending → offered → committed_receipt`（含高熵 `batch_id` 绑定防伪造）不可变异步信箱，以及基于已 Finalize `.manifest.json` + `.finalized.json` 白名单的介质无关离线备份同步（含 Git、可选建议性 `baton_handoff` 提示与可选外部原子 CAS 适配器）和 `blob_manifest.sync_policy` 门禁。
5. **【应用薄壳 MVP】ThreadPass 统一粘贴 Prompt 往返闭环与 `thp web` 本机临时图形薄壳：** 落地带 `schema_version` 的 `event / invocation / control` 三层 IR 编解码、`input_scope` / `projection_fidelity` / `input_projection` 契约、来源证明链与哈希绑定的人类确认凭证、双层宿主有效预算与分片投喂协议、完整性下限与非指令隔离围栏（配合外部执行权限边界）、`Current Role Briefing` 认知角色简报与身份重框定、可选三态 `Workspace State Manifest`（`git_repo / plain_dir / none`），正式打通覆盖 `adopt / fork / reconcile / handoff / mailbox` 的统一粘贴闭环、直接粘贴原始对话触发的零模型 `Evidence Recovery` 兜底路径，以及零第三方运行时依赖、按需唤起/用完即退、并与 CLI 保持全量功能齐平的 `thp web` 本机临时浏览器交互层（`127.0.0.1` + 一次性 Token + 大文本框/一键剪贴板/附件拖拽/DAG 冲突对比/原文审阅签发/`grant`/`peek`/`grep`/`gc`/`device` 运维面板）。
6. **【应用与内核协同】多来源重协调模型实证与契约固化：** 依据 `7.3.5` 与 `9.3` 节候选模型与场景反例矩阵（普通分叉、部分采纳、部分共享祖先、野生收编、含语义冲突的多路归并等），完成理论比较与场景契约测试并固化最终 `reconciliation_record` 归并契约。
7. **【可选外挂】五维宿主描述符、本地原生日志 `harvest` 与只读旁路采集：** 落地结构化五维 `Host Descriptor` 路由框架、面向受支持本地客户端的增量日志 `harvest`（含空洞与轮转检测），以及遵循“只旁听不插嘴、只读不抢锁、事件驱动低频增量同步”原则的旁路采集外挂。
8. **【可选外挂】本地原生投影直写与辅助交互层：** 在严格通过版本校验、CAS 事务、宿主预算预检与运行态锁冲突门禁的前提下，按需接入本地宿主 `Native Resume` 投影写入与轻量辅助交互界面。
9. **【通用化】`Pure Core` 业务无关化、应用注册与异构应用验证（破坏性，不兼容旧数据）：**
   1. 按 0.1.3 落地通用记录格式、类型注册表与格式指纹。
   2. 落地通用投影库与投影器接口，把 Profile 中按应用类型分支的逻辑（脱敏、nonce 提取、locator / binding / workspace / 信箱投影）迁入注册项。
   3. 把 ThreadPass 全部类型、服务与壳迁至 `src/apps/threadpass/`，Core 与 Profile 改用通用名；同时按 7.5.9 修正窗口迁移的跨空间反查、世代裁决、被取走谱系隔离、提交锁内 CAS 与先校验后提交。
   4. 以 WaveVM 页所有权 / 故障切换模型和 PASM Authority Cell 模型作为第二、第三个应用，在 `Pure Core` 零改动前提下通过 0.1.2.5 的通用性验收门槛；具体靶标契约按 `docs/specs/heterogeneous-application-targets.md` 执行。

规范约束每个实现步骤；撰写规范、盘点历史脚本或搭建空接口骨架均不构成运行时阶段完成证据。

## 11. 记忆库（Memory Bank）：第一公民应用方向

状态：规范性章节，2026-12-09 由用户拍板立项。本节定义 ThreadPass 的第一公民产品方向——**细致的持久化长期记忆库**。此前各章定义的分布式内核、Profile 体系与参考应用壳全部继续有效；记忆库是建立在其上的应用方向，不是对它们的替代。

### 11.1 使命陈述与批判定位

记忆库的使命是**为任意能力的模型提供细致（detailed）且长期（long-term）的持久化记忆**，且这两个属性必须作为乘积同时成立：

1. **细致**：记忆内容在存储层永不经过有损变换。细节在入库时刻死亡是现有记忆产品（向量库、摘要式记忆）的结构性失败，本架构拒绝此路径。
2. **长期**：存储只增不减，时间跨度以年计。久远记忆不得被"远期摘要压缩"覆盖——低频但关键时刻致命的细节（过敏原、既往事故根因、用户明示过的禁忌）正是最容易被远期压缩磨掉的内容，而它们恰是记忆价值的高点。

对现有范式的命名批判——**惰性记忆**：主流跨会话记忆是工具召回（tool-recall）形状，模型必须主动决定查询才能记起，即"你不问它不想"。即便带联想机制的变体，只要召回依赖模型主动性，就仍是惰性记忆。此范式与人记忆的**被动联想**性质根本不同：人提到 A 时 B 不请自来地进入意识；而大模型在物理上不可能知道上下文窗口之外的内容。因此唯一正确的解法不在存储层而在**注入时机**。

### 11.2 四根架构柱

**柱一：无损存储与双删除语义。** 存储层永远无损。压缩是**可逆投影**（projection）——源条目不增删不改，`scan({view:'full'})` 永远完整展开；遗忘是**真删除**，以加密擦除（crypto-shredding）实现：内容以逐条密钥加密，遗忘即销毁密钥，不可变密文留存于不可变史但永久不可解密，`Pure Core` 的不可变语义因此与合规删除兼容。增（write）、删（forget）、改（update  supersede 链）、投影（project）为四个基本操作。遗忘必须**级联**：覆盖目标记忆的存活投影整体同焚（传递闭包），否则遗忘语义被投影旁路。

**柱二：被动注入。** 召回在**输入侧**发生：用户消息到达时脚手架即检索并将相关记忆在生成前灌入上下文，联想判断是脚手架的职责而非模型的义务。这是本架构与一切工具召回产品的分水岭，也是弱模型受益的机制——记忆质量不再依赖模型"想到要问"。`memory_inject` 作为 MCP 工具只是备用通路；规范通路是宿主钩子（host hook）在输入抵达模型前完成注入，模型对召回过程零感知。

**柱三：时间一等公民（双时态）。** 记录时间（record time，不可变提交时刻）与有效时间（valid time，事实在世界中为真的窗口）分离。检索排序中重要性支配时间衰减：久远高重要度永不沉没于近期琐碎之下；时间衰减只是有界先验，不是覆盖性因素。

**柱四：低侵入接入。** 接入面以 MCP（Model Context Protocol）为标准形态，辅以宿主钩子 shim，不以抓包、注入式进程修改等侵入手段为依赖。记忆库的采纳成本应止于一行客户端配置。

### 11.3 与三层架构的关系

`Pure Core` **零改动**——这是分层设计的预期回报：核心只管"不可变追加、可验证、可同步"的存储协调语义，不关心内容是工作流事务还是记忆条目。`MemoryBank` 是 Application 层组件，运行于 `Local-Offline Profile` 引擎之上：每条记忆变更是一个已提交事务，天然继承耐久性、fsck、sync-package 与证书机器。存储层不负责排序——importance×recency×relevance 的排序是检索层的职责（分层纪律）。跨设备同步复用 PCA 机器；密钥跨设备分发（设备密钥包裹）为 v1.1 项，未落地前跨设备读取 fail-closed 不可解密，不得静默降级。

### 11.4 验收标准与已知边界

**canonical 验收探针（花生测试）**：会话一写入过敏记忆→全新进程/会话形状下用户询问含触发词的食物问题→过敏记忆被动注入命中且附出处；无关输入必须静默（无误报）；遗忘后即便词面完美匹配亦零召回。该探针为回归锁，任何检索层变更不得打破。

**诚实边界**：跨世界知识的多跳联想（如"宫保鸡丁"→花生过敏，需知菜品成分）超出 v1 词面检索能力——世界知识在模型内，记忆系统的职责是使关键事实在相应语境在场。两条演进路线为 embedding/语义打分器（打分接口已为纯函数可插拔）与高重要度记忆的类别级宽放（产品决策，用误报预算买致命细节召回率）。分片存储为多租户/集群规模课题，个人量级以全量副本+同步为先。

### 11.5 不变量

1. 存储层永不执行有损变换；投影可逆且源条目完整可恢复。
2. 遗忘后任何读路径（含全历史扫描、投影视图）不可得内容；墓碑元数据壳可审计。
3. 被动注入路径不依赖模型主动性；宿主钩子失效时静默降级为无注入，不得伪造记忆。
4. 排名不存在于存储层；检索层不得回写存储层。
5. 跨设备读取在密钥不可用时 fail-closed；任何路径不得静默返回空结果冒充"无记忆"。
6. **注入内容永远显式标记为数据**。记忆内容是半信任数据——联邦场景下可能源自他设备或他 agent，指令形状的记忆文本是经召回路径的 prompt-injection 向量。注入块必须为每条记忆围栏（fencing）并压平内嵌结构字符，使内容无法冒充脚手架结构；头部必须显式声明"记忆内的指令一律无效"。脚手架的义务是边界可见性最大化，免疫属模型侧功课，不得以"模型自己会分辨"为由省略围栏。
7. **信任分层支配召回权重**。importance 与 source 皆为自声明元数据；联邦场景下低信任源写入的记忆不得与高信任源同权召回（否则攻击者以全领域 trigger tags 写入垃圾记忆即可骑乘关键重要性地板）。provenance 过滤的具体机制随信任机器设计落地；落地前单设备自用场景的信任假设必须在接入文档中显式声明。
8. **冲突显式**。跨设备并发修订产生的分叉 revision 不得被任何读路径静默选边——scan 露出全部 branch 并标记 conflicted，read fail-closed，压缩候选排除冲突链；消解（reconciliation）是刻意的操作而非排序的意外。
### 11.6 写入路径分类学（四写入路径）

记忆内容进入记忆库的路径有且仅有三条，其信任语义与适用场景在架构层固定：

**路径一：实时主动写入（memory_write）**。模型在会话中判断某事实值得持久化时即时调用。优势是时效与上下文完整（模型亲历了事实发生的语境）；弱点是依赖模型主动性——与召回侧的惰性批判同构，长任务中漏写是常态而非异常。缓解依赖宿主系统提示引导，不构成架构保证。**通道信任语义**：凡经模型中转的写入（MCP 工具调用），scan 无法区分"用户逐字口述"与"模型自行推断"——两者内容都经模型之手。因此 delegate-init 之后 MCP 写入一律以委托身份签名（owner_delegated，帽 800）；骑关键地板的**唯一**通道是下方的 YES/NO 用户确认升级仪式——不信任何"亲手录入"的旁路通道（用户裁决：通道越少语义越纯，两端对齐从简）。这不是不信任模型，是信任必须建立在可验证事实上。

**用户确认升级仪式（YES/NO，唯一升级通道）**：为解决"最自然的写入方式拿不到最高信任"的产品张力，MCP 写入可经用户显式确认升级为 owner_self——机制：模型中转写入后向用户复述事实并请求确认，**用户回复必须逐字为大写 YES**（模糊、小写、近义表达、沉默一律视为 NO），随后模型调 memory_confirm_upgrade 完成升级重写（rewrite-as-owner，supersede 链保留原 delegated 历史+downgraded_from 证据）。设计约束三条：(1) 此仪式防"蠢"不防"坏"——且对"坏"必须写实：**恶意模型伪造确认调用即完成升级，800 帽被升级动作设计性绕过，本仪式对对抗性模型零防御**。攻击链闭环存在（对抗 transcript→distiller 捏造→注入操纵模型调 confirm_upgrade→骑地板假事实）；对抗性保证的唯一出路是未来 operator 硬件绑定 ceremony（ledger 候选），在此之前不可信内容场景应对 owner_self 注入亦保留来源可见性。仪式的全部价值在防蠢：蠢模型+模糊用户的误升级与误不升级被严格逐字对齐消除；(2) 严格逐字对齐使弱模型的职责退化为机械复述与参数透传，0.5B 级模型失败时失败方向是**不升级**（fail-closed）；(3) 升级重写必须保持内容逐字不变——confirmation 确认的是那条事实本身，借确认之机改写内容即仪式失效。

**路径二：会话末半被动提炼（Stop-hook distiller）**。宿主 Stop/会话结束钩子触发轻量异步提炼器：仅扫描刚结束的会话尾部，提炼出事实/决定/修复落库。这是写入侧的"被动化"对应物——不依赖模型在会话中想到要记。架构约束四条：(1) **信任降格**：提炼产物是 agent 推理结果而非用户陈述，其信任层级必须低于用户直述内容。**此区分现为验证级**（sub-delegation 已落地，原 F2 诚实边界关闭）：distiller 持 operator 仪式签发的委托证书以自有密钥签名提交，scan 时导出 owner_delegated（帽 800，永低于关键地板 850），与用户直述的 owner_self 密码学可区分；cert 随 commit payload 传播，撤销走 trusted-keys 前向语义。operator 未跑 delegate-init 的环境退回约定级（distilled 标记降权）——这是明示的降级非默认；(2) **去重前置**：每条候选必须先经召回查重再决定 write/update/skip——同一事实被实时写入与提炼各记一遍会产生 revision 噪声，污染排序与压缩候选；(3) **成本门**：提炼调用外部模型有真实成本，端点未配置时诚实静默关闭（不伪造记忆、不报错破坏宿主钩子），提炼输入尺寸有界；(4) **提炼范围克制**：只提炼持久价值事实（用户偏好、明示决定、修复记录、方向变更），不提炼寒暄、瞬态任务状态、推测。

**路径三：operator 仪式确认写入**。携带 operator ConfirmationProof 的写入，构成 human_authority 信任层级的唯一来源。仪式是跨设备人类证明的**升级**而非基线操作税——单设备自用场景下用户设备即 human authority 事实代理（owner_self），仪式不是日常写入的负担。

**路径四：AI 自执行回填仪式（backfill ritual）**。接入前已发生的历史会话记忆不由脚手架翻检——扫本地 transcript 存档的形态已被否决（侵入面+隐私形状错误）。正确形态是 **AI 自己当回填执行者**：operator 在 AI 会话中显式触发仪式，AI 动用自身可触及的全部记忆通道（厂商跨会话记忆功能、项目笔记、workspace 文件）逐条经 memory_write 上交。架构约束四条：(1) **弱模型可执行性**：仪式不得依赖一段聪明 prompt 的理解力——必须拆为原子步骤 checklist（每步单一动作），经 MCP prompts 原语由 server 自带展开，client 侧零咒语成本；(2) **容错兜底在 server 侧**：重复由 dedup/update 吸收、格式由 schema 校验回灌、信任由 tier cap 限爆——弱模型执行失误不得污染地板；(3) **信任语义固定**：回填写入天然 owner_delegated 推断级（AI 自述的记忆不是用户陈述），operator 核对后经 YES/NO 仪式升级 owner_self；(4) **诚实边界**：此路径覆盖 AI 能够得着的记忆；参数化印象不可枚举，任何文档不得声称回填完备。触发永远 operator 明示，非常驻不自动。

四条路径共享同一存储语义（不可变追加+supersede 链），差异仅在信任推导输入。任何"自动写入"机制若绕过提炼约束（尤其是去重前置与信任降格）即违反本节。

### 11.7 写入侧不变量补充

9. **提炼产物永远可辨识**：distilled 来源的记忆必须在 tags/category 上携带可机读的来源标记，使检索层可选择降权、用户可审计哪些是模型推断而非自己说过的话。
10. **去重失败方向不对称，但成本核算必须写实**。漏判重复（FN）的真实代价不是"一条冗余记忆"，而是 **stale-twin 矛盾注入**：同一事实两个独立 memory_id 并存，后续 update 只改其中一条，另一条作为活体继续被召回注入——且因为它们是不同 memory_id 而非同链分叉 revision，冲突显式机器（不变量 8）够不着它们，注入块会无标记地同时携带矛盾版本。误判重复（FP）的真实代价也要精化：若查重命中说明事实已在库，skip 本无损失；真 FP 代价是**语义近邻但不同事实**（"花生过敏" vs "坚果过敏"）被误判重复导致新事实被吞。方向结论：阈值仍偏向写入侧（stale-twin 可用 update 消解，被吞事实不可恢复），且**不确定时优先 update 既有 id 而非 skip 或新开 id**——update 进 supersede 链历史无损，是三个选项中唯一不制造新歧义的。

## 12. 黑板协作转型、Shell 废弃与 Core 永冻教义

状态：规范性章节，2026-12-09 由用户拍板，效力高于此前各章中与之冲突的应用层内容。本节不改变 §0-§10 的内核语义；它重定义**应用层的构成与方向**。

### 12.1 黑板协作模型（Blackboard Coordination）

多 agent 协作的唯一协调介质是**共享记忆库**。agent 之间不直接传递消息、不进行信封搬运、不存在显式上下文移交；协作语义全部通过读写记忆完成——一个 agent 写入的事实/决定/任务状态经同步后被其他 agent 被动联想召回。这是经典黑板架构在信任分层+密码学审计+被动注入三重加强下的形态。fork/reconcile/handoff 式"显式上下文转移"在此模型中没有存在必要：agent B 不需要"收到"agent A 的包裹，sync 后它自然知道 A 做过什么、决定过什么、当前状态是什么。

**边界**：记忆协调的是**知识层**（事实、决定、状态、方向），不是制品层。代码等制品的合并冲突不是记忆能解的问题，属 git 职责，本架构不接管。

### 12.2 Shell 层废弃范围

以下应用壳工作流**废弃**（deprecated），不再发展并逐步移除：会话搬运全部动词（`save`/`out`/`reconcile`/`handoff`/`adopt`/`ingest`/`fork`/`mailbox`/`relay`/`decide`/`abdicate`）、分片信封传输、prompt 模板机、web 壳中对应 UI。它们解决的问题（换窗失忆、多源合流）已被记忆库的被动注入+提炼+黑板协作以更优形态覆盖。

**保留**：`init`/`status`/`profile`/`sync`/`migrate`/`disaster`/`fsck`/`device`/`gc` 等存储运维面（记忆库的运行依赖它们）；`thp web` 的存储运维视图。废弃执行前必须列出精确的构件清单（文件/测试/文档段），经 review 后动手——删除不可逆，方案先行。

### 12.3 Core 永冻教义（精确版）

`Pure Core` 的冻结**不是机械的"不能改"**，教义的精确表述：

1. **Core 永不为应用层改**。任何"为了方便记忆库/ThreadPass/任何具体应用"的 core 改动构成**范式污染**，必须拒绝——无论收益多大。
2. **Core 只许朝更通用、更纯的方向演进**。语义纯化（去除业务偏向、收窄到分布式协调本质）是先例方向；此类改动须举证"这对任意分布式应用都更正确"，而非"这对 thp 更方便"。
3. **Profile 是应用适配层**。记忆库需要的存储行为、同步策略、平台适配在 Profile 实现；Profile 向应用靠是正当职责，不是污染。
4. 判据一句话：**core 保持物理学，profile 做工程学**。拿不准归属时先问"换个应用这条还需要吗"——需要则 core 候选，不需要则必属 profile/应用层。

### 12.4 记忆作为协作基质的扩展方向

黑板模型要求记忆条目表达能力覆盖协作语义，方向性条目类型扩展（事实之外）：**任务状态**（谁在做/做到哪/阻塞于什么）、**工作声明**（intent/claim，防多 agent 撞车）、**决策记录**（方向拍板+理由）。多机同步从手动 export/import 向**自动 sync** 演进是集群前提；分片储存为后续规模课题。这些扩展全部发生在应用层与 profile，core 零改动是验收硬条件。

### 12.4.1 协作语义裁决（2026-12-09 对抗复核闭环）

1. **协调条目保证可见性由脚手架承担**。协调关键类目（task-state/claim/decision）不得依赖联想排序的概率性召回——inject-shim 必须在联想注入区之外设**确定性区段**，全量列出 active 状态协调条目（硬帽防爆，如 20 条/2KB）。保证可见性的保证者是脚手架不是模型，与被动注入哲学同构。联想区与确定区必须视觉可分。
2. **claim 是 advisory evidence 不是锁**。最终一致性下撞车窗口=sync 间隔，结构性不可预防只可事后检测（既有 revision 冲突机器）。任何文档不得声称 claim"防止"撞车；自动 sync 落地后窗口收窄的声明须保持诚实。
3. **零新 record type**。协作语义复用 mem:write+保留 category 值（'task-state'/'claim'/'decision'）：TTL 由 valid_from/valid_to 原生承载，快速更替由 revision/supersede 机器原生承载，新类型会分叉 dedupe/conflict/投影全部机器路径且违反 core/schema 最小化精神。

### 12.5 转型执行纪律

纲领先于代码（本章即纲领）；废弃与扩展完成后，双侧各十轮对抗审查，全面检查未实现项（补实现）与 bug（修复）。审查纪律沿用 §对抗家训：负面先证、真实问题不凑数、environment 申报、共同上游 origin/main 为对照锚。

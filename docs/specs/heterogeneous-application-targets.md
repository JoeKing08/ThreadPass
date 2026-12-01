# 异构应用靶标与通用性验收规范（WaveVM / PASM）

归属层级：`Pure Core` 通用性验收契约；靶标应用自身归属各自应用命名空间，不进入 `src/core/`。
适用范围：定义 WaveVM 与 PASM 两个非 ThreadPass 应用靶标的最小记录模型、资源/epoch/仲裁者映射、故障场景与三层验收门禁，用于证伪或确认 `Pure Core ← Pluggable Profile ← Application Shell` 的真实通用性。

> 本规范描述的是**验收靶标与最小应用契约**，不是完整 WaveVM 或 PASM 产品实现。靶标必须足够真实地覆盖所有权、故障切换、持久化、热路径证明摊销与多步补偿，但不承担完整业务功能。

## 1. 验收目标与判定原则

通用性验收的目标不是“让两个 demo 能跑”，而是判定以下哪一层需要修改：

1. 若新应用只需注册命名空间化类型、脱敏器、投影器、证书校验器并复用现有 Profile，即可通过全部验收，则说明 Core/Profile 边界成立。
2. 若必须为某类系统新增通用物理能力（如在线仲裁通道、低延迟证明批量通道），该能力必须进入可插拔 Profile，不得污染 Core。
3. 若必须向 Core 增加 WaveVM/PASM 专有概念，则说明 Core 尚不 pure；必须先抽象出真正通用的分布式 primitive，或承认通用边界更窄。

**硬门禁：** 验收期间禁止把 `wavevm`、`pasm`、页、vCPU、Cell、Chunk、资产、游戏世界等应用词写入 `src/core/` 或 `src/profile/local-offline/`；应用词只允许出现在各自 `src/apps/<app>/`、独立应用仓库或测试 fixture 中。

**与当前实现的差距口径：** 本规范中的 `certified` Event/Journal 场景假定 `OperationPolicy.requires_certificate` 对所有注册 domain 都有统一可执行语义。若当前实现仍只对 Control 记录强制证书校验，对应靶标结果必须诚实记为“内核通用能力缺口/未实现”，不得通过把证据检查硬编码进应用投影或事务引擎来伪装通过。

## 2. 三个应用共用的一致性验收矩阵

每个应用必须至少覆盖以下矩阵；测试名与具体实现可变化，但 oracle 不得削弱：

| 场景 | 必须验证的结果 |
| --- | --- |
| 未注册类型写入 | 提交前 fail-closed，抛出 `UndeclaredOperationPolicyError` 或等价错误 |
| malformed payload | 注册 `validate` 在证书/发布前拒绝，不产生部分提交 |
| 脱敏与 Blob 引用 | `sanitize` 生效；`requiredBlobRefs` 在 Event / Control / Journal 三个 domain 统一纳入恢复闭包 |
| 乱序重放 | `monotonic` 投影满足交换/结合/幂等；`certified` 投影按 epoch 与证书裁决，不由重放先后决定 |
| 同 epoch 不同证书 | 显式冲突隔离；不得让后到或字典序较小者静默覆盖 |
| 旧 epoch 复活 | 目标资源在提交锁内拒绝旧 fencing epoch；不得出现投影层“写入成功但资源未生效” |
| 仲裁者失联 | `certified` 拒写；`provisional` 仅按 pending/可补偿语义推进；不得自动升级为 certified |
| 崩溃在发布前后 | 按证书即提交语义前滚或安全丢弃；不得出现半条记录可见 |
| 缺片同步 / 缺 Blob | 接收端 `fsck` 判 `incomplete_unverified_txn` 或 `broken_dependency_closure`，不得激活断链状态 |
| 格式/契约版本变化 | 格式指纹变化并 fail-closed，不静默误读旧语义 |

## 3. WaveVM 靶标：页 / vCPU 所有权与故障切换

### 3.1 靶标范围

WaveVM 靶标覆盖虚拟化控制面的分布式协调问题：

- 页所有权与跨节点迁移；
- vCPU/虚拟机执行所有权与 fencing；
- 节点失联后的故障切换；
- 高频页脏位/执行状态的证明摊销 checkpoint。

不覆盖真实指令执行、设备模拟、存储复制协议或完整迁移算法；这些可由应用自身的快速数据面实现，只要跨信任域可见结果按本规范进入 Core/Profile。

### 3.2 资源模型

| 资源 ID | 语义 | 主要不变量 |
| --- | --- | --- |
| `wavevm:cluster:<cluster_id>` | 集群成员与配置 | 成员变更必须按配置 epoch 裁决 |
| `wavevm:node:<node_id>` | 物理/虚拟执行节点 | 节点身份不可伪造；失联只是观测，不等于死亡 |
| `wavevm:page:<page_id>` | 一页内存或持久页所有权 | 同一 epoch 最多一个 active owner |
| `wavevm:vcpu:<vcpu_id>` | 一个 vCPU 执行权 | 执行权迁移必须 fencing 旧 owner |
| `wavevm:vm:<vm_id>` | 一台 VM 的控制面对象 | 关机/迁移/故障切换不得互相矛盾 |

资源 epoch 只证明控制面所有权更替，不代表底层内存/设备状态已经完成复制；数据面完成证据必须作为独立输入依赖或 artifact 引用记录。

### 3.3 最小记录类型

类型名使用 `wavevm:` 全限定名；以下字段为最小契约，应用可扩展但不得删除必填字段。

| 类型 | domain | policy | 必填字段与语义 |
| --- | --- | --- | --- |
| `wavevm:node_membership_observed` | event | `monotonic` | `cluster_id/node_id/observation_id/observed_state/causal_predecessors`；节点可用性观测集合，观测本身单调追加，当前状态投影仍可为 `concurrent/unknown` |
| `wavevm:page_owner_certified` | control | `certified` | `cluster_id/page_id/owner_node_id/epoch/lease_ref/certificate_ref`；页所有权经 OwnerLease 或 Quorum 证书认证 |
| `wavevm:vcpu_owner_certified` | control | `certified` | `cluster_id/vm_id/vcpu_id/owner_node_id/epoch/fencing_token/certificate_ref`；vCPU 执行所有权 fencing |
| `wavevm:migration_proposed` | event | `provisional` | `migration_id/vm_id/source_node_id/target_node_id/epoch/created_by`；迁移计划处于待定，不得对外宣称完成 |
| `wavevm:migration_committed` | journal | `certified` | `migration_id/vm_id/source_epoch/target_epoch/result/artifact_refs/certificate_ref`；迁移结果的唯一权威事实 |
| `wavevm:failover_committed` | journal | `certified` | `vm_id/failed_owner_node_id/new_owner_node_id/epoch/evidence_refs/certificate_ref`；故障切换结果，必须引用足够可用性证据 |
| `wavevm:hot_path_checkpoint` | event | `monotonic` | `batch_id/resource_scope/start_tick/end_tick/state_root_sha256/proof_blob_ref`；热路径批量检查点，不逐条持久化每个微状态 |
| `wavevm:page_snapshot_ref` | control | `monotonic` | `page_id/snapshot_blob_ref/byte_length/created_epoch`；页快照或迁移负载的内容寻址引用 |

`contract_version` 必须随验证、投影、证据提取或恢复依赖语义变化而变更；fixture 可使用 `wavevm.fixture.*`，真实靶标必须使用 `wavevm.contract.*`。

### 3.4 仲裁者与证明摊销映射

- **OwnerLeaseArbiter** 用于单写者页/vCPU 所有权：证书绑定 `(resource_id, epoch, owner_node_id, fact_ids, content_sha256)`；旧 owner 必须在目标资源处被 fencing token 拒绝。
- **QuorumArbiter** 用于集群成员变更或跨故障域 failover：证书必须能验证签名者集合、threshold、配置 epoch 与事实哈希；靶标最小实现可用固定测试 signer set，但接口不得写死。
- **证明摊销**：页脏位、执行进度等热路径不要求逐条签名；每个 tick/epoch 边界生成 `hot_path_checkpoint`，其 `proof_blob_ref` 指向 Merkle/batch proof。未覆盖的中间态只能标为非终结，不得跨信任域作为恢复依据。

### 3.5 WaveVM 验收场景

| 场景 | 输入 | 必须通过 |
| --- | --- | --- |
| 正常页所有权移交 | owner A epoch 7 → owner B epoch 8，证书有效 | 投影只承认 epoch 8；A 的后续写入被拒 |
| 分区期双 owner 疑似 | A/B 在分区两侧分别声称同页 epoch 8 | 同 epoch 不同证书触发冲突隔离，禁止静默选边 |
| failover 证据不足 | 仅单条模型/节点自述“对方已死” | 不允许签发 failover certificate；保持 `unknown/provisional` |
| failover 合法 | quorum/owner lease 证据齐、epoch 递增 | 记录 `failover_committed` 并激活新 owner |
| migration provisional | 迁移计划已写但结果未证 | 读视图标 pending；不得把目标 owner 当 active |
| hot path batch | 10,000 个热状态只产生 1 个 checkpoint | Core 不感知热状态细节；缺 proof blob 时恢复闭包断裂 |
| stale owner 复活 | 旧 owner 拿 epoch 7 证书写入 | fencing/epoch CAS 拒绝；投影不倒退 |

## 4. PASM 靶标：Authority Cell、持久化与可恢复 Saga

### 4.1 靶标范围

PASM 靶标覆盖实时世界/游戏类系统的典型问题：

- Authority Cell 的 Primary + Epoch + Lease；
- Persistent Chunk 条件写入；
- 跨 Cell 普通交互与永久资产转移；
- 多 Chunk 地形修改 Saga；
- 实时物理/弹道的证明摊销。

不覆盖渲染、真实物理引擎、网络同步或完整游戏规则。

### 4.2 资源模型

| 资源 ID | 语义 | 主要不变量 |
| --- | --- | --- |
| `pasm:cell:<cell_id>` | 一个 Authority Cell | 同一 epoch 最多一个 Primary |
| `pasm:chunk:<chunk_id>` | 一个持久化 Chunk | 条件写必须按 expected version/hash CAS |
| `pasm:asset:<asset_id>` | 永久资产或账户物品 | 所有权转移必须唯一且可审计 |
| `pasm:saga:<saga_id>` | 多 Chunk 修改 Saga | 未完成前可恢复；不得半完成后不可解释 |
| `pasm:physics:<region_id>` | 实时物理热状态 | 只按 checkpoint/certified boundary 持久化 |

### 4.3 最小记录类型

| 类型 | domain | policy | 必填字段与语义 |
| --- | --- | --- | --- |
| `pasm:cell_observation` | event | `monotonic` | `cell_id/tick/observer_id/state_summary`；观测事实单调追加，tick 投影只前进不后退 |
| `pasm:cell_primary_certified` | control | `certified` | `cell_id/primary_node_id/epoch/lease_ref/certificate_ref`；Cell Primary 所有权 |
| `pasm:chunk_write_committed` | event | `certified` | `chunk_id/write_id/expected_version/new_version/payload_hash/certificate_ref`；持久 Chunk 条件写 |
| `pasm:asset_transfer_committed` | journal | `certified` | `asset_id/from_owner/to_owner/transfer_id/certificate_ref/durable_blob_ref`；永久资产转移，必须 durable 后才可见 |
| `pasm:terrain_saga_step` | event | `provisional` | `saga_id/step_index/action/chunk_id/idempotency_key/compensation_ref`；Saga 步骤，pending 可恢复 |
| `pasm:terrain_saga_outcome` | journal | `certified` | `saga_id/outcome/completed_steps/compensated_steps/certificate_ref`；Saga 最终提交或补偿结果 |
| `pasm:physics_checkpoint` | event | `monotonic` | `region_id/start_tick/end_tick/state_root_sha256/proof_blob_ref`；实时物理批量检查点 |

### 4.4 策略映射

- **Cell Primary** 使用 `OwnerLeaseArbiter`：同一 Cell 同 epoch 只能有一个 Primary；失联观测不直接等于所有权转移。
- **Persistent Chunk** 使用目标资源 CAS 的 `certified`：写入必须绑定 expected version/hash 与新 payload hash，避免离线 duplicated write 被误认为成功。
- **跨 Cell 普通交互** 默认 `monotonic` 或 `provisional`：可交换事实自动汇合；影响唯一资产/所有权时不得停留在 provisional。
- **资产转移** 使用 `certified + durable`：证书覆盖逻辑裁决，durable artifact 证明状态已落入恢复闭包；二者缺一不可。
- **多 Chunk Saga** 使用 `provisional → certified outcome / compensation`：不可变归档禁止删除半步操作，补偿也是追加事实。
- **实时物理/弹道** 使用证明摊销：热循环不入 Core，边界 checkpoint 入 Core 并受恢复闭包约束。

### 4.5 PASM 验收场景

| 场景 | 输入 | 必须通过 |
| --- | --- | --- |
| Cell 正常换主 | epoch 3 → 4，新证书有效 | 投影前进；epoch 3 的旧写被拒 |
| Chunk CAS 冲突 | 两个写都声称 expected version 9 | 只有一个可获证书/资源 CAS；另一个产生 conflict receipt |
| 资产跨 Cell 转移 | 从 Cell A owner X 到 Cell B owner Y | 无 durable artifact 或证书缺失时不得生效 |
| Saga 中途崩溃 | step 1 committed、step 2 pending | 恢复器能继续或补偿；不得把 saga 标 complete |
| Saga 补偿 | step 2 永久失败 | `terrain_saga_outcome` 明确补偿集合；原步骤历史保留 |
| physics batch 缺 proof | checkpoint 引用不存在 blob | read/sync/fsck 一律不把 checkpoint 当可恢复事实 |
| tick 乱序 | tick 9 先于 tick 7 重放 | cell tick 投影最终为 9，不因顺序倒退 |

## 5. 测试组织与交付证据

异构验收至少分三层交付：

1. **契约 fixture**：`test/fixtures/heterogeneous-records.ts` 这类小型记录定义，验证注册、校验、脱敏、投影和 Blob 闭包。fixture 只能证明接口形状，不能单独宣布通用性验收完成。
2. **靶标场景测试**：按第 3.5 / 4.5 矩阵实现确定性场景，覆盖证书、epoch、故障切换、Saga 与证明摊销。
3. **三层门禁**：同一靶标类型必须进入 Core DST、`Profile Conformance` 与 Fault Integration；乱序 seed、故障注入点与失败 oracle 必须可重放。

每项验收输出必须明确区分：

- `pass`：行为符合规范；
- `xpass_with_profile_extension`：需要新增 Profile 能力但 Core 未变；
- `fail_core_leak`：必须修改 Core 才能表达，说明 Core 抽象不足；
- `fail_profile_leak`：应用语义泄漏进 Profile；
- `not_applicable`：说明为什么不适用，不得静默跳过。

## 6. 反例与禁止事项

- 禁止把 WaveVM/PASM fixture 的“能共存”当作完整通用性证明。
- 禁止为了通过测试把 arbitrator、resource id 或应用类型 hard-code 在 `txn-engine`。
- 禁止用墙钟解决同 epoch 冲突、owner 复活、Cell 换主或 saga 恢复顺序。
- 禁止把热路径 checkpoint 当作逐条实时状态的历史真相；它只证明被批量证明覆盖的状态根。
- 禁止把会话、prompt、host、transcript 等 ThreadPass 词汇写入 WaveVM/PASM 靶标类型。

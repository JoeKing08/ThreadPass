# 可选演进 Profile 契约（Shared-Log / Online-Consensus / Low-Latency Directory）

归属层级：`Pluggable Profile` 规范；不得把任一 Profile 的物理假设上移到 `Pure Core`。
适用范围：定义三类可选演进 Profile 的部署前提、端口实现映射、事务/仲裁/恢复语义、故障边界、互通与验收要求。默认 `Local-Offline Profile` 仍是一等基线；本文不要求 ThreadPass 用户启用在线服务。

## 1. 共同 Profile 契约

任何 Profile 都必须实现同一组 Core 端口与语义，而不是只实现相似存储 API：

| 契约面 | 必须满足 |
| --- | --- |
| 记录模型 | Event / Invocation / Control / Journal 四类载体与 `(domain, namespace, type)` 注册身份不变 |
| 提交语义 | 有明确单点或证书化提交点；候选、provisional、certified、committed 状态不得混淆 |
| 恢复语义 | 崩溃/重启/网络分区后能从不可变记录或可复制日志确定性恢复；派生索引可重建 |
| 依赖闭包 | anchor parent、Journal predecessor、input dependency、required blob 引用闭包 fail-closed |
| Registry | `contract_version`、验证、脱敏、证据提取、证书校验、required blob、投影钩子不被 Profile 特判绕过 |
| PACELC | `monotonic/certified/provisional/escrow` 与 `sync/async_bounded` 的生命周期映射显式声明 |
| 诚实状态 | 在线服务不可达、quorum 不足、租约连续性未知、副本未校验时不得呈现为 committed/durable |
| 观测门禁 | Core DST、Profile Conformance、Fault Integration 三层测试全部通过，不能以 ThreadPass happy path 替代 |

Profile 可以改变物理 availability/latency/durability 权衡，但不能改变三关系图、授权守恒、因果生命周期、信箱回执或信任分级的语义。

## 2. Profile 选择矩阵

| Profile | 适用场景 | 主要增益 | 明确代价/前提 |
| --- | --- | --- | --- |
| `Local-Offline` | 单机、冷同步、断网优先、零运维 | 无在线依赖、可离线分叉与恢复 | 跨设备并发需要事后对账；无双写者在线互斥 |
| `Shared-Log / Cloud-Object` | 少量设备经常在线，愿使用对象存储/共享日志 | 更紧的头指针 CAS、共享同步顺序、较少手动拷贝 | 依赖云端身份、网络可用性与对象存储条件写语义；断网时仍需离线降级规则 |
| `Online-Consensus` | 多节点在线控制面、强一致协调、低人工对账 | quorum 定序、自动 leader/failover、在线 fencing | 运维复杂度最高；分区少数派拒写；需要明确 quorum 信任根与重配置链 |
| `Low-Latency Directory` | WaveVM/PASM 等微秒/毫秒热路径 | 热路径本地定序 + 批量证明摊销 | 只覆盖单信任域热路径；跨信任域状态仍需证书/checkpoint；实现复杂 |

选择 Profile 是部署决策，不是应用语义迁移。一个空间从一个 Profile 迁移到另一个 Profile 时，必须通过显式 export/import 与依赖闭包校验，不得假装物理复制等于无缝在线切换。

## 3. `Shared-Log / Cloud-Object Profile`

### 3.1 部署模型

该 Profile 以支持条件写的共享对象存储或 append-only 共享日志作为协调媒介：

- `object_put_if_absent(key, bytes, sha256)`：等价 no-replace 发布；
- `object_cas(key, expected_version/hash, bytes)`：头指针或小对象条件更新；
- `log_append_if_seq(log_id, expected_next_seq, entry)`：共享日志顺序追加；
- `object_get/read/list` 与可选 `object_lock/lease`：读取与防误写辅助。

对象存储本身不是可信安全边界：所有内容仍需内容寻址哈希、签名/证书、脱敏策略与接收端验证。远端 ACL/加密是附加防护，不替代 Core 验证。

### 3.2 事务映射

1. **Prepare**：本地完成脱敏、结构校验、canonical serialization 与 manifest hash；大对象先上传到 content-addressed key，但不得链接进头。
2. **Commit Intent**：在共享日志或控制对象上执行条件写，绑定 `txn_id/manifest_hash/expected_heads/resource_epoch_claims/fencing_epoch`；条件冲突即拒绝，不重试覆盖。
3. **Publish**：以 no-replace 语义发布 manifest、record shards、journal shards 与 approved blobs；缺失对象在接收端仍是 incomplete。
4. **Finalize**：发布 finalization certificate 或追加 finalize log entry；提交点必须是显式证书/日志位点，不是“所有对象似乎都上传完”。
5. **Activate**：本地/读端投影只有在验证证书、manifest、对象闭包后激活。

若共享日志提供全局顺序，该顺序只是**提交/恢复顺序证据**，不改变因果偏序；并发离线分支仍需显式重协调。

### 3.3 故障与降级

| 故障 | 必须行为 |
| --- | --- |
| 对象存储不可达 | 新 certified/commit 操作 fail-closed；可按类型进入明确 `provisional`，不得假装远端 durable |
| CAS 冲突 | 输出冲突/重试为新的高层操作；不得读取对方写入后覆盖 |
| 上传部分对象后崩溃 | 未链接对象可 GC；恢复器只按 manifest/cert 前滚，不把 orphan 对象当提交 |
| bucket 被误删/篡改 | 哈希与证书校验失败，隔离为 untrusted/incomplete |
| 多区域复制滞后 | 读端必须区分 `local_observed` 与 `durable_replicated`；不得把最终一致读当作强一致头 |

## 4. `Online-Consensus Profile`

### 4.1 部署模型

该 Profile 用在线 quorum/consensus 控制面裁决非单调写入：

- quorum 成员、签名密钥、门限与 `quorum_epoch` 都是显式配置事实；
- 初始 signer set 必须由空间 genesis 或外部信任根锚定；
- 重配置必须由旧 quorum 的合法门限证书认证；
- leader/owner lease 只优化提出路径，不是安全根；安全来自 quorum 证书。

### 4.2 操作映射

| OperationPolicy | 在线行为 | 分区/少数派行为 |
| --- | --- | --- |
| `monotonic` | 可本地/异步追加，按单调合并 | 可继续写入，恢复后汇合 |
| `certified` | quorum 证书先行，证书覆盖 resource/epoch/content hash | 无法取得 quorum 则拒写 |
| `provisional` | 可本地标记 pending，后续补证/冲突回执 | 只允许可补偿操作，不得外部副作用 |
| `escrow` | 在线切分/补充额度 | 预切额度内可推进，耗尽即转 certified |

`sync` / `async_bounded` 是与上表正交的 latency tier，不是第五种 consistency policy。声明 `async_bounded` 的类型还必须声明其分区期 policy；只有该 policy 允许 provisional/compensable 语义时才可先进入 provisional 视图并在持久化截止时间前补证。超时必须追加显式 `expired` 与补偿事实，不得静默转正；`requires_certificate: true` 或纯 `certified + sync` 类型不得因 latency tier 而在证书前激活。

### 4.3 leader、租约与 failover

- leader lease 必须携带 `clock_domain_id/boot_epoch/fencing_epoch`；休眠/重启/时钟连续性未知时降级为 `unknown`。
- failover 证据必须是 quorum 证书或明确可用性证据集合；单个节点自述“对方已死”不足。
- 旧 leader 以旧 epoch 提交必须在资源或日志 CAS 层被拒绝；仅投影层忽略不算 fencing。
- quorum 不可用期间，系统可以服务已认证快照的只读视图，但必须标注 `stale_read` 或 `as_of_certificate`，不得呈现为实时权威。

## 5. `Low-Latency Directory Profile`

### 5.1 目标与硬边界

该 Profile 面向页目录、内存所有权、实时物理/游戏 tick 等热路径。核心思想是：**热路径在单信任域内快速推进，跨信任域或持久化边界用批量证明/checkpoint 背书**。

硬边界：

1. Core 永不逐条感知微状态，也不承载热路径 latency 目标；
2. 单信任域内的本地定序只对域内有效；跨域可见结果必须有 checkpoint certificate；
3. 未覆盖中间态不是可恢复事实，不得作为跨设备恢复或外部副作用依据；
4. 所有权、成员、迁移、failover、资产/资源守恒仍走 `certified` 路径。

### 5.2 最小组件

| 组件 | 职责 |
| --- | --- |
| Hot Path Sequencer | 单信任域内对 tick/page/cell 微状态定序；不跨信任域自称共识 |
| Batch Proof Builder | 对 `[start_tick,end_tick]` 或 epoch 边界的状态转换构造 Merkle/batch proof |
| Checkpoint Certificate | 绑定 resource scope、epoch/tick 范围、状态根 hash、proof blob hash 与 signer/arbiter |
| Proof Blob Store | 内容寻址保存证明与必要 witness；纳入 required blob closure |
| Release Barrier | 只有 checkpoint 证书和依赖闭包完整后，跨域读/恢复/副作用才可消费 |

### 5.3 可恢复语义

- checkpoint 的 `proof_blob_ref` 必须通过注册类型 `requiredBlobRefs` 进入恢复闭包；缺 proof blob 时 checkpoint 不可作为恢复事实。
- 状态根只证明批量覆盖的终点/转换根，不补写每个中间态；恢复器只能从最近完整 checkpoint + 之后已认证事实继续。
- 如果热路径崩溃，未 checkpoint 的尾部默认丢失并诚实标记；应用可选择重放输入日志，但输入日志本身也必须满足不可变与闭包要求。
- batch proof 的验证算法与版本必须显式记录；算法变更等价于 contract version 变化。

## 6. Profile 间迁移与互通

1. **导出**：源 Profile 必须导出完成验证的 immutable artifact set、trusted device/trust metadata（不含私钥）、required blobs、contract versions 与格式指纹。
2. **导入**：目标 Profile 不继承源本地 SQLite/lease/pid；必须重新执行结构、签名、哈希、依赖闭包、registry/contract compatibility 校验。
3. **未知类型**：未知应用类型按原 wire record 保真但不投影不授信；不能因目标应用不认识而丢弃。
4. **在线/离线混合**：在线证书和离线 provisional 事实相遇时，以因果与证书语义判定，不用墙钟或 Profile 名称决定胜负。
5. **回退**：迁移失败必须保留源 artifact，不得半迁移后要求用户手工判断哪边是权威。
6. **部署选择与诚实后端边界**：空间级部署 Profile 选择必须是显式、持久、可查询的配置事实；默认 `Local-Offline` 不得被静默替换。若后端是内存、单进程或模拟条件写/quorum 实现，CLI/Web/读接口必须在同一输出面明确标注其非生产模拟性质及持久权威边界，不得把模拟镜像表述为生产级分布式部署。
7. **迁移演练接口**：迁移演练必须以用户可执行接口完成源导出、目标 Profile 导入、回导出与逐字节闭包比对；报告必须区分 artifact 迁移验证成功与 live authority 切换完成，二者不得混同。

## 7. 验收要求

每个 Profile 至少提供以下可重复证据：

1. **端口 conformance**：CAS/no-replace/lease/clock 语义与错误路径；
2. **故障注入**：提交点前后崩溃、网络分区、quorum 不足、对象缺失、时钟休眠、旧 epoch 复活；
3. **异构应用复用**：ThreadPass 与至少一个非 ThreadPass 靶标共享 Core DST/contract fixture；
4. **迁移演练**：从 `Local-Offline` 导出到目标 Profile 再返回，验证无丢失、无静默覆盖；
5. **诚实降级报告**：CLI/Web/读接口能区分 active committed、provisional、stale read、local only、quorum unavailable 与 incomplete closure。

任何一项缺失时，Profile 只能标记为实验实现，不得在纲领或用户界面中宣称达到对应一致性/持久性等级。

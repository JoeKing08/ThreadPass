# 谱系 DAG、事务协议与三态异步信箱规范

归属层级：`Pure Core` 状态机与 `Local-Offline Profile` 事务底盘协同规范（`src/core/state-machine.ts`、`src/profile/local-offline/state-store.ts`、`src/profile/local-offline/txn-engine.ts`）。
适用范围：定义三关系正交图、5 步事务提交协议、SQLite 控制库结构、崩溃恢复与 4 步 `fsck`、显式重协调记录及跨谱系三态异步信箱。

类型记号约定：为可读性，本文正文常省略固定命名空间前缀（如把 `threadpass:reconciliation_record` 简写为 `reconciliation_record`）；线格式与注册表中的真实类型名必须使用 `docs/specs/universal-distributed-kernel.md` 与 `docs/specs/canonical-session-ir.md` 定义的全限定 `namespace:type`。

## 1. 三关系正交图

系统将谱系演进、依赖追踪与来源证明拆分为三张正交图，避免把引用关系混同为历史父子关系：

1. **Lineage DAG（历史演进图）**：以 `LineageAnchor.parents[]` 为有向边，记录同一谱系推进、显式分叉（fork）与显式重协调（reconcile）后的锚点祖先关系。
2. **Input Dependency Graph（输入依赖图）**：以 `InputDependencyManifest` 记录本次产出所依赖的外部锚点、Journal 事件、跨谱系消息、事件区间或 Blob 哈希，并标注 `observability` 与 `required_for_recovery`。
3. **Provenance Graph（来源证明图）**：以 `ProvenanceRef` 与 `EventRecord.provenance` 记录结论或产物的原始出处、采集通道与确认凭证，不改变谱系 DAG 拓扑。

祖先预分析工具（`computeAncestorClosure`、`analyzeCommonAncestors`）仅用于计算可达祖先闭包、共同祖先集合与极大共同祖先（MCA），不隐含语义可自动合并。

### 1.1 输入依赖图的统一可验证性

输入依赖图与血缘图适用同级的因果诚实要求，不因引用类型不同而降低验证强度：

1. **全类型引用解析**：六种 `ref_type`（`anchor` / `journal_event` / `artifact` / `cross_stream_message` / `event_range` / `blob`）必须统一纳入引用存在性与完整性校验，不允许任何类型仅作登记不做验证。`cross_stream_message` 引用必须解析到已提交 Journal 中对应类型的消息事件；`event_range` 引用必须解析到其锚定的锚点或事件对象，且区间声明完整可验。
2. **写入时因果存在性**：与锚点父引用同理，`required_for_recovery` 的依赖项在写入时必须已存在于已提交历史或同事务暂存集中——悬空依赖引用是等待发生的因果倒错。此因果存在性要求仅适用于同空间引用（`space_id` 缺省或等于本空间）；跨空间引用是 §5.2 的快照式引用，其完整性由哈希钉扎保证，不以本空间因果存在性校验——写入、`fsck` 与读取/同步闭包对此必须一致，不得出现在写入时按快照放行、在闭包时按同空间存在性强查的不对称。
3. **无环性**：依赖边构成的有向图必须无环。`fsck` 与读取/同步闭包过滤必须将依赖边纳入统一的拓扑剥壳判环，环上及环下游的事务按依赖闭包破损隔离。由于写入时存在性校验保证依赖边在提交顺序上严格指前，同步注入是构造依赖环的唯一残余通道，闭包判环是其必要的纵深防御。
4. **规则唯一性**：写入校验、`fsck`、读取路径与同步导出白名单必须共享同一套依赖闭包规则，不允许各路径各自实现强度不一的版本。

生命周期观测（`LifecycleObservation.causal_predecessors`）同样适用上述原则：前驱引用必须解析到已存在的观测事件且不得成环，仅作语法检查不构成验证。

## 2. `Local-Offline Profile` 磁盘布局与 SQLite 控制库

### 2.1 目录结构

单个空间位于 `<homeDir>/namespaces/<namespace_id>/spaces/<space_id>/`（由 `SpaceDirLayout` 管理）：

```text
<homeDir>/
├── device-identity/device-key.json          # 本机 Ed25519 密钥对（独占 ACL）
├── trusted-device-keys.json                 # Genesis 设备 + 带外钉扎的受信任设备公钥表
├── confirmation-nonces.sqlite               # 设备级全局一次性确认凭证防重放库
└── namespaces/<namespace_id>/spaces/<space_id>/
    ├── state.sqlite                         # 本地可变控制状态与投影索引（WAL + FULL）
    ├── lineage.json                         # 可由不可变分片重建的派生只读索引
    ├── history/
    │   ├── staging/<txn_id>/                # 事务暂存历史分片
    │   └── committed/<lineage_id>/<seq>_<txn_id>.jsonl
    ├── coordination/journal/
    │   ├── staging/<txn_id>/                # 事务暂存 Journal 分片
    │   └── committed/<seq>_<txn_id>.jsonl
    ├── blobs/
    │   ├── staging/<txn_id>/                # 事务暂存 Blob
    │   └── objects/<aa>/<sha256>            # 内容寻址不可变 Blob
    └── transactions/
        ├── staging/<txn_id>/                # 暂存 Manifest、Intent 与临时证书
        └── committed/
            ├── <txn_id>.manifest.json       # 不可变事务清单
            └── <txn_id>.finalized.json      # 不可变事务终结证书（提交点）
```

### 2.2 `state.sqlite` 核心表与格式指纹

`StateStore` 启动时开启 `WAL`、`synchronous = FULL`、`busy_timeout = 5000`、`foreign_keys = ON`，并以全部 DDL 的规范化 SHA-256 前 16 位作为 `STATE_FORMAT_FINGERPRINT` 写入 `meta(key='format_fingerprint')`。打开已有数据库时若指纹不匹配，直接抛出 `StorageFormatMismatchError` 并关闭连接。

核心表清单：
- `meta`：格式指纹与 `global_fencing_epoch`。
- `spaces`：`space_id`、`namespace_id`、`coordinator_lineage_id`、`coordinator_epoch`、`journal_head_id`、`journal_last_seq`。
- `lineages`：`lineage_id`、`space_id`、`head_anchor_id`、`last_seq`、`health`、`is_coordinator`。
- `anchors` & `lineage_edges`：已发布锚点 JSON 与 `(child_anchor_id, parent_anchor_id)` 边索引。
- `txn_log` & `lineage_leases`：事务生命周期状态（`preparing` / `committed_pending_publish` / `published` / `aborted`）及带 `clock_domain_id`、`boot_epoch`、`fencing_epoch`、`pid` 的写租约。
- `journal_events_proj`、`mailbox_proj`、`blobs_index`、`resource_epochs`、`event_fingerprints`、`fsck_quarantine`、`projections`、`consumed_confirmation_nonces`。

所有表除运行中租约外，均是已提交不可变文件的可重建投影。

## 3. 5 步事务提交协议（证书即提交）

`LocalOfflineEngine.executeTransaction(namespaceId, spec)` 执行严格 5 步协议，并在提交前通过 `RecordTypeRegistry` 校验全部记录类型已注册及必选 `ArbitrationCertificate` 匹配 `resource_epoch_claims`：

1. **Step 1 — Reserve（预约租约与代次）**：在 `BEGIN IMMEDIATE` 内校验目标谱系无活跃冲突租约（对已死亡 `pid` 或过期 `preparing` 租约自动回收；对 `unknown` 租约且进程仍存活者拒抢），递增 `global_fencing_epoch`，登记 `txn_log(state='preparing')` 与 `lineage_leases`。
2. **Step 2 — Prepare（脱敏、落盘暂存与清单计算）**：执行所有记录脱敏与 Blob 落盘至 `staging/<txn_id>/`，刷盘（`fsync`）后计算全部对象 SHA-256，生成 `TransactionManifest`（含 `manifest_hash`）。
3. **Step 3 — Commit Intent（提交意图落账）**：在 `BEGIN IMMEDIATE` 内复验 `owner_token`、`fencing_epoch`、各谱系 `expected_parent_head` CAS、`expected_journal_head` CAS 及 `resource_epoch_claims` CAS；原子占位本机与设备级 `GlobalConfirmationNonceStore` 一次性确认凭证；签发 Ed25519 `CommitIntentProof`，将 `txn_log` 推进至 `committed_pending_publish`。此时活跃头指针仍未推进。
4. **Step 4 — Publish（不可变对象发布，但尚非最终提交）**：以 `PublishImmutable`（同盘临时文件 + `fsync` + `no-replace` 硬链接 `fs.linkSync`）发布全部 Blob、历史分片、Journal 分片与 `<txn_id>.manifest.json`。Step 4 只发布数据对象与清单，**不得发布 `<txn_id>.finalized.json`**；此时事务仍不是跨设备最终提交事实。
5. **Step 5 — Finalize（证书即提交、投影激活与清理）**：先在 SQLite 写锁外核验全部已发布对象与 `.manifest.json` 的 SHA-256 闭包，计算 `PublicationClosureProof`，在 `transactions/staging/` 写入并 `fsync` 临时证书 `.<txn_id>.finalized.tmp`。随后进入 `BEGIN IMMEDIATE` 排他写锁，复验 `txn_log.state='committed_pending_publish'`、`owner_token`、`fencing_epoch` 与资源 epoch CAS；在锁内以 `PublishImmutable`/`fs.linkSync` 将临时证书发布为 `transactions/committed/<txn_id>.finalized.json`。**该链接持久化完成的一刻才是事务不可逆提交点**；在发布完成前，锁外临时证书不具备最终提交语义。随后在同一 SQLite 事务中原子更新 `spaces`、`lineages`、`anchors`、`journal_events_proj`、`mailbox_proj`、`resource_epochs`、`projections` 与 `txn_log(state='published')` 并 `COMMIT`；锁外再导出 `lineage.json` 与应用派生索引、清理 `staging/<txn_id>/`。

## 4. 崩溃前滚与 4 步 `fsck` 校验重建

### 4.1 挂起事务恢复（`recoverPendingTransactions`）

启动或显式恢复时扫描 `txn_log` 中未终结事务：
- 若 `<txn_id>.finalized.json` 已存在：先独立核验其签名、`manifest_hash` 与发布闭包完整性（防篡改），校验通过后幂等前滚 Step 5 投影；若校验失败则隔离并报错。
- 若处于 `committed_pending_publish` 且尚未落盘终结证书：补齐缺失的不可变对象发布并完成终结。
- 若处于 `preparing` 且租约已过期或持有进程已退出：标记 `aborted` 并清理暂存目录。

### 4.2 4 步 `fsck`（`runFsck`）

`runFsck(namespaceId, spaceId, { rebuildSqlite, requireTrustedSignature })` 按四步顺序独立验证 `transactions/committed/` 中全部事务：

1. **签名信任校验**：验证 `.finalized.json` 中的 `commit_intent_proof` 属于 `trusted-device-keys.json` 有效集合，并按 `docs/specs/offline-sync-and-trust-propagation.md` 的前向生命周期、trust epoch/因果链接与 `pinned_txn_ids` 证据判定 retired/revoked key 的历史使用是否可接受；不得把 retire/revoke 简化成“除 pinned 外全部历史无效”，也不得在证据不足时激活。验证失败或信任因果不可判定分别标记为 `untrusted_unverified_txn` / `trust_concurrent_unknown` / `trust_stale_unknown`。
2. **清单哈希绑定校验**：验证 `.finalized.json` 绑定的 `manifest_hash` 与 `.manifest.json` 内容规范哈希一致；不通过标记为 `incomplete_unverified_txn`。
3. **对象完整性校验**：验证 Manifest 内全部历史分片、Journal 分片与 `sync_policy = 'approved'` Blob 存在且 SHA-256 匹配；缺失或损坏标记为 `incomplete_unverified_txn`。若仅缺失 `local_only` / `unscannable_binary` Blob，不阻断文本恢复，但对应谱系健康度降级为 `partial_blobs_local_only`。
4. **跨事务依赖闭包校验**：检查活跃头可达的全部 `anchor.parents[]`、Journal 因果前驱、有效派发胶囊及收编快照是否均来自验证通过的事务；断链则标记为 `broken_dependency_closure` 且不激活流头。

启用 `rebuildSqlite` 时，删库按因果序重放全部通过校验的事务，回填 `state.sqlite`、`lineage.json`、应用派生索引与全局 `confirmation-nonces.sqlite`。若多设备离线产生同一谱系或同一 Journal 的多个并行头，`fsck` 保留全部不可变分片，标记 `divergent_heads` / `divergent_lineage_heads` / `divergent_journal_heads` 并阻断静默覆盖。

## 5. 显式重协调（Reconciliation）

多分支合流通过显式 `reconciliation_record` 控制记录与 `reconciliation_committed` Journal 事件完成：
- `ReconcilePackManifest` 固化打包时刻的 `namespace_id`、`space_id`、目标流 `coordinator_lineage_id`（字段名为历史兼容保留，语义为目标流而非限定主线）、目标流基线锚点 `coordinator_base_anchor_id`（创世式合并显式为 `null`）与每个输入源的 `(lineage_id, anchor_id, anchor_sha256, completeness)` 快照。目标流可以是同线程内任意流，不限于 coordinator——见 `reconciliation-scenario-matrix.md` §2.5 的目标流泛化约束（同线程边界、因果无环、创世式合并、逐目标守卫）。
- 提交重协调回执时强制核对目标流及输入源未发生漂移，记录 `adopted_items`、`partial_items`、`excluded_items`、`provenance_only_refs`、`conflicts` 及可选的人类确认凭证与仲裁证书。

## 6. 三态异步信箱协议

跨谱系异步消息完全由不可变记录驱动，投影由纯函数 `projectMailboxState` 计算：

1. **`pending`**：发送方谱系提交 `cross_stream_message` 事件（携带 `message_id`、`from_lineage_id`、`target_lineage_id`）。
2. **`offered`**：目标谱系打包投喂时写入 `notify_receipt(receipt_type='offered', batch_id, target_lineage_id, message_ids)`，并可选附带单调时钟重投租约 `lease_until_mono_ns`。
3. **`committed_receipt`**：目标谱系在后续回合回传对 `batch_id` 与 `message_ids` 的确认，经 `verifyMailboxReceiptAck` 校验该 `batch_id` 确实曾向同一 `target_lineage_id` 投递且消息 ID 属于该批次后，写入 `notify_receipt(receipt_type='committed_receipt')`。伪造或不匹配的 `batch_id` 一律忽略。

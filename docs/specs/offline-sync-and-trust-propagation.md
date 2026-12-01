# 离线同步与设备信任传播规范

归属层级：`Local-Offline Profile` 同步/恢复契约，辅以 `Pure Core` 的因果与未知类型边界。
适用范围：定义用户可执行的端到端离线同步包导出、介质无关传输、接收端导入、`fsck` 验证、缺片/失败状态、外来未知类型保真，以及 trusted device key 准入、退休、撤销与 `pinned_txn_ids` 证据的跨设备传播。

> 本文是目标协议规范；当前实现仅覆盖对象级同步白名单、设备 key 生命周期与 fsck 基础验证，完整 `sync export/import` 与 trust transition 证据链实现状态以 `docs/threadpass-refactor-roadmap.md` 为准。

## 1. 信任与传输总原则

1. **传输只搬运字节，不产生信任。** Git、rsync、对象存储、网盘、共享目录、可移动介质或手工压缩包都只是 bit transport；它们不决定 artifact 是否可信。
2. **信任根不随包自举。** 接收端永不得因为同步包里出现某个公钥、`trusted-device-keys.json` 片段或自述声明就自动信任新设备。初始设备公钥只能来自本机 genesis 或操作者带外显式 pin。
3. **信任变更可以作为证据传播，但不能伪造因果。** retire/revoke/pin 证据必须签名、版本化并携带因果前驱；滞后、冲突或不可验证的元数据只能导致 fail-closed 状态，不得覆盖本地前向生命周期。
4. **revocation 不是在线即时生效。** 离线设备在收到撤销证据前可能继续产出签名 artifact；接收端按因果闭包与 pinned 历史白名单判定，不按墙钟假装全网同时看到撤销。
5. **未知远端类型不是本地未注册写入的例外。** 本地新写入未注册类型仍必须在提交前拒绝；外来已提交 artifact 中的未知类型按原 domain 与原 wire record 保真留存，但永不投影、永不授信、永不当成本地指令。

## 2. 同步对象与禁止对象

允许进入同步包的只有经源端结构验证、因果闭包验证且完成 finalization 的对象：

- `transactions/committed/<txn_id>.manifest.json`；
- `transactions/committed/<txn_id>.finalized.json`；
- 其引用的 `history/committed/<lineage_id>/<seq>_<txn_id>.jsonl`；
- 其引用的 `coordination/journal/committed/<seq>_<txn_id>.jsonl`；
- 其引用且 `sync_policy === 'approved'` 的 `blobs/objects/<aa>/<sha256>`；
- 可选的、按本文第 6 章签名的 device trust transition evidence（位于包级保留路径 `trust-evidence/`，不是空间 canonical artifact）；
- `sync-package.manifest.json` 自身。

禁止同步：

- `state.sqlite`、`-wal`、`-shm`、`confirmation-nonces.sqlite`；
- 任何 `staging/`、运行锁、临时文件、本机缓存、`lineage.json` 派生索引；
- `device-identity/` 私钥与任何未脱敏 secret；
- `sync_policy !== 'approved'` 的 Blob；
- 未验证、未 finalized、duplicate identity、broken closure 或 quarantined transaction。

## 3. `SyncPackageManifest`

同步包必须包含一个规范化 JSON 清单：

```ts
export interface SyncPackageManifest {
  schema_version: 'threadpass.syncpkg.1';
  package_id: string;
  namespace_id: string;
  space_id: string;
  created_by_device_id: string;
  created_at: string;
  source_format_fingerprint: string;
  artifact_entries: Array<{
    path: string;
    sha256: string;
    byte_length: number;
    kind: 'transaction_manifest' | 'finalization_certificate' | 'history_shard' | 'journal_shard' | 'blob' | 'trust_evidence';
    txn_id?: string;
  }>;
  included_txn_ids: string[];
  excluded: Array<{ ref: string; reason: string }>;
  trust_evidence_refs: string[];
  closure_sha256: string;
}
```

约束：

1. `path` 必须使用 POSIX `/`，不得含 `..`、绝对路径、驱动器盘符或控制字符。事务/blob/history/journal 条目必须是 canonical artifact path；`kind='trust_evidence'` 的条目必须位于包级保留前缀 `trust-evidence/`，不得写入空间 canonical artifact tree。
2. `closure_sha256` 覆盖规范化后的全部 artifact entry（路径、哈希、长度、kind、txn 关联），用于发现缺片/多片/篡改。`trust_evidence_refs` 必须逐项等于包内 `kind='trust_evidence'` 证据对象的主键：`DeviceTrustTransition.transition_id` 或 `DeviceTrustAdminAuthorization.authorization_id`（不是文件路径）；不得重复，不得引用未包含在 artifact entries 中的证据。
3. Manifest 是索引与完整性证据，不是信任授权。即使 manifest 本身哈希正确，接收端仍必须独立验签、验证证书、依赖闭包和 Blob policy。
4. 若源端排除 local-only/unscannable blob，必须在 `excluded` 中说明；接收端据此诚实显示 `partial_blobs_local_only`，不得误报完整。

## 4. 导出工作流

`thp sync export <space> --out <dir|archive>` 的逻辑顺序：

1. **收集候选**：调用 `collectSyncableWhitelist(spaceId)`，只收集结构验证与 closure 通过的 finalized txn。
2. **闭包固定**：记录 included txn 集合；任一依赖缺失时不得静默导出半截活跃头，必须 fail-closed 或将受影响谱系标为 excluded。
3. **暂存打包**：先写入 `<out>/.threadpass-sync-staging-<package_id>/` 或临时 archive stream；所有 artifact 按 canonical relative path 放置并计算哈希。
4. **生成 Manifest**：最后写 `sync-package.manifest.json`，计算 `closure_sha256`。
5. **原子完成**：目录导出先写 `.complete` commit marker，再将 staging 目录原子 rename 为最终包目录；archive 导出先写临时文件再原子 rename。没有 commit marker/最终 rename 的包是 `export_incomplete`。
6. **导出报告**：输出 included/excluded txn、blob 数、closure hash、缺项与建议导入命令。

打包过程不得覆盖已有非空包目录；同名同 hash 可幂等，同路径异 hash 必须报错。

## 5. 传输介质无关要求

传输层只需保证最终接收端能看到一组字节。具体要求：

- 不要求实时在线、不假定传输顺序、不假定单一往返；
- 支持分卷/断点续传，但每个接收侧文件必须在校验前落在 quarantine staging；
- 不允许传输工具自动 symlink 解引用、覆盖已有 artifact 或把额外文件混进 canonical archive root；
- 传输完成与否不由文件存在判断，而由 manifest closure 全量校验判断。

## 6. 设备信任传播模型

`trust_domain_id` 是对授权适用范围的密码学绑定，不是随意显示名。v1 只支持精确 space 级域：`td_<sha256(canonicalJSON({schema_version:'threadpass.trust-domain.1', namespace_id, space_id}))>`。暂不支持通配、跨 namespace 继承或层级化“更小域”；若未来引入层级域，必须升级 schema 并显式定义包含关系。

### 6.1 信任证据记录

跨设备传播的信任元数据必须表示为显式签名证据，而不是直接复制可变 `trusted-device-keys.json`。每条 transition 独立存为一个 canonical JSON 文件，包内路径固定为：

```text
trust-evidence/<trust_domain_id>/transitions/<subject_device_id>/<trust_epoch>_<transition_id>.json
trust-evidence/<trust_domain_id>/admin-authorizations/<authorization_id>.json
```

第一行是 transition 路径，第二行是 trust-admin authorization 路径；路径段必须经 URL-safe/文件系统安全编码，禁止 `/`、`\\`、控制字符与 `..`。同一路径不同字节按包完整性冲突处理。证据对象 schema：

```ts
export interface DeviceTrustTransition {
  schema_version: 'threadpass.device-trust.1';
  transition_id: string;
  trust_domain_id: string;
  subject_device_id: string;
  subject_public_key_spki_b64: string;
  transition: 'pin' | 'retire' | 'revoke';
  from_status?: 'active' | 'retired' | 'revoked';
  to_status: 'active' | 'retired' | 'revoked';
  trust_epoch: number;
  causal_predecessors: string[];
  pinned_txn_ids: string[];
  reason?: string;
  issuer_device_id: string;
  /** Required for issuer-signed pin/retire/revoke; canonical SHA-256 of the verified trust_admin authorization fact. */
  trust_admin_authorization_ref?: string;
  issued_at: string;
  signature_b64: string;
}
```

issuer 签署 transition 时引用的 trust-admin 授权事实必须是显式、可验证、可纳入同步包的对象：

```ts
export interface DeviceTrustAdminAuthorization {
  schema_version: 'threadpass.trust-admin-auth.1';
  authorization_id: string;
  trust_domain_id: string;
  grantee_device_id: string;
  issuer_device_id: string;
  /** Canonical SHA-256 of the parent authorization fact when delegated. */
  parent_authorization_ref?: string;
  allowed_operations: Array<'pin' | 'retire' | 'revoke' | 'delegate'>;
  not_after?: string;
  causal_predecessors: string[];
  issued_at: string;
  signature_b64: string;
}
```

授权链规则：`trust_admin_authorization_ref` 与 `parent_authorization_ref` 都必须等于对应授权事实移除 `signature_b64` 后 canonical JSON 的 SHA-256，不能只匹配可碰撞或可伪造的 `authorization_id` 字符串；使用该授权的 transition 还必须满足 `transition.issuer_device_id === authorization.grantee_device_id`。根授权只能来自本机 genesis 或操作者带外确认，绝不能由同步包自举；若根授权对象本身由 root key 自签，接收端接受它的依据必须是操作者带外 pin 的授权事实哈希或 genesis 中明确记录的 trust-admin 授权事实哈希，而不是“签名者恰好也是受信 artifact signer”这一推论。子授权只有在父授权允许 `delegate` 时有效，且 `allowed_operations` 必须是父授权子集、v1 中 `trust_domain_id` 必须与父授权完全相同、`not_after` 不得晚于父授权。`not_after` 只是接收端本地准入规则，不参与离线因果排序；历史 transition 是否有效仍按签署时可验证的授权链与因果闭包判定。授权事实与 transition 一样以 `kind='trust_evidence'` 保真传输，签名覆盖移除 `signature_b64` 后的 canonical JSON。

- 生命周期只允许 `active -> retired -> revoked` 前向迁移；任何回退、重置公钥或同设备替换 key material 都是无效证据。
- `pin` 新设备可以由操作者带外完成，或由已受信设备在明确授权的信任域内签发；接收端必须把自动 pin 的适用域限制在同一 `trust_domain_id`，不得扩散到其他 namespace/space。这里“明确授权”必须是独立的 `trust_admin` 授权范围事实：初始授权只能来自 genesis/操作者带外根；v1 委派必须保持完全相同的 `trust_domain_id`，只允许收窄 `allowed_operations` 或缩短 `not_after`。能把 artifact 签进空间不等于能管理 trust，绝不能从普通设备信任反推出 trust-admin 能力。
- `retire` 表示不再接受该设备的新签名，但不抹除历史；`revoke` 表示密钥安全性或授权失效，同样不抹除已被 pinned 的历史 artifact。
- `issued_at` 只作审计提示，不作离线因果排序。

签名与准入规则：

1. `signature_b64` 覆盖移除该字段后的 canonical JSON；接收端必须用 `issuer_device_id` 对应的已验证公钥验签。
2. `pin` 只能由操作者带外确认，或由同一 `trust_domain_id` 内仍 `active` 且持有已验证 `trust_admin` 授权链的 issuer 签发；issuer 签名 pin 必须携带 `trust_admin_authorization_ref`，接收端必须验证该授权事实本身在因果闭包内、本地准入未过期、允许 `pin` 且范围覆盖本次 transition。subject 自签名 pin 只能作为线索，不能自动激活。
3. `retire` / `revoke` 是收紧性操作，可由 subject 自签名；若由其他 issuer 签发，同样必须携带覆盖 `retire`/`revoke` 的已验证 `trust_admin_authorization_ref`，普通 artifact signer 或空间写入能力不得隐含 trust-admin 能力。同一 subject 的同一 `trust_epoch` 出现不同 transition、不同公钥或不同 causal 集合时，必须标 `trust_transition_conflict` 并 fail-closed。
4. `trust_epoch` 对每个 `trust_domain_id + subject_device_id` 单调递增；旧 epoch 不得覆盖新 epoch，未知 epoch 空缺不得自动补齐信任。
5. 任何无法验签、issuer 不受信、trust domain 不匹配、生命周期回退或 key material 变化的 evidence 都只能进入 quarantine 报告，不得修改本地 trust store。

### 6.2 因果可判定性与信任 epoch

信任证据若只是包外元数据，通常无法与 transaction 建立可比因果。因此目标协议要求：

1. 每个生效的 trust transition 必须分配单调 `trust_epoch`，并由后续签名者在 `CommitIntentProof` 或事务输入依赖中声明其观察到的 `observed_trust_epoch` / transition reference；
2. 最优形式是把 transition 作为协调/控制事实纳入同一不可变因果图；同步包中的 `trust-evidence/` 文件只是该事实的导出副本或待准入证据；
3. 缺少 trust epoch/transition 链接的旧格式 transaction 不自动无效，但在 revoke/use 并发判定时只能标为 `legacy_trust_unlinked`；若 key 不再 `active`，必须依赖显式 pinned 历史证据或操作者裁决，不得推断它发生在 revoke 前；
4. 接收端不得以本地第一次收到证据的时间反推远端签名时间。

### 6.3 离线并发 revoke/use 判定

对某个由 subject key 签署的 transaction：

1. 若签名 artifact 的因果祖先包含有效 `revoke`/`retire` transition，则该 artifact 属于已知撤销/退休后的使用，必须拒绝作为新权威写入；它只可保真 quarantine 作证据，`pinned_txn_ids` 不得把这类事后使用重新洗白。
2. 若有效 `revoke`/`retire` transition 的因果祖先包含该 transaction，则该 transaction 是撤销前历史事实，不因后来撤销自动无效。
3. 若二者因果不可比，接收端标记 `trust_concurrent_unknown` 并 fail-closed：不得激活其下游头，只能等待更多同步证据或操作者显式 pin/裁决。
4. 若完全没有收到 transition，只能按当前本地 trust store 判定；滞后信任状态必须诚实显示为 `trust_stale_unknown`，不得自称拥有全网最新 revocation 状态。

### 6.4 `pinned_txn_ids` 证据

`pinned_txn_ids` 是历史审计白名单，不是批量信任后门：

- pin/retire/revoke 时携带的 pinned 集合必须逐项对应已经存在于接收端或同一同步包内的 finalized transaction；
- 接收端验证每个 pinned txn 的 `.finalized.json`、`manifest_hash`、签名与依赖闭包后，才允许把该项纳入本地 trust store；
- 指向缺失、哈希不匹配、签名不闭合或属于其他 device/key 的 pinned entry 必须忽略并报告，不得部分静默接受；
- 恶意信任证据不能把未验证 transaction 变成 active truth；最坏只能造成 quarantine，不能造成激活。

## 7. 接收端导入工作流

`thp sync import <package> [--trust-evidence <ref>]` 的逻辑顺序：

1. **隔离暂存**：把包复制/解包到 `<homeDir>/sync-import-staging/<package_id>/`，不直接写 canonical archive。
2. **清单校验**：解析 `SyncPackageManifest`；schema、路径、长度、哈希、closure digest 或 commit marker 任一失败即 `import_invalid`。
3. **缺片检测**：manifest 有而文件缺、文件多而 manifest 无、hash/length 不匹配分别标 `missing_piece`、`unexpected_piece`、`corrupt_piece`；不得只凭目录存在视为成功。
4. **canonical 发布**：按 `PublishImmutable`/no-replace 语义把非 trust-evidence artifact 放入对应 `transactions/committed/`、`history/committed/`、`coordination/journal/committed/`、`blobs/objects/`；同内容幂等，异内容 fail-closed。`trust-evidence/` 条目只进入信任准入暂存，不写入空间 canonical artifact tree。
5. **信任证据准入**：先验证 trust transition 签名链、前向生命周期、trust domain、因果/trust epoch 与 pinned txn 证据，再更新本地 trust store。更新失败不得阻断 artifact 的保真 quarantine，但不得激活依赖这些 key 的 txn。
6. **独立 fsck**：执行 `thp fsck --rebuild`；接收端重建 `state.sqlite`、投影、nonce 回填与 health 标注。fsck 未通过的对象保持 quarantine。
7. **导入报告**：输出 `imported_verified`、`imported_quarantined`、`partial_blobs_local_only`、`trust_stale_unknown`、`trust_concurrent_unknown`、unknown remote type 数量与下一步人工操作。

## 8. 外来未知类型保真边界

外来已提交 artifact 的未知 Event/Control/Journal 类型必须按原 domain、原 `type` 字符串、原 payload bytes/canonical JSON 保真留存：

- 不得把 Event/Journal 未知类型改写为 `control.payload.type='core:unknown'`；那会丢失原始 domain 并造成类型擦除。
- 未知远端类型永不投影、永不授信、永不作为指令或协调事实激活；但它们的 bytes、hash、签名绑定与因果位置仍是恢复证据的一部分。
- 若下游 artifact 因果依赖未知类型，接收端可以验证对象存在与 hash 闭包，但必须把语义投影标为 `uninterpreted_remote_records`，不得假装理解其协调效果。
- `core:unknown` 只用于本地应用/适配器把非结构化或宿主私有未知块显式包装成 ThreadPass 控制记录；它是导入时的显式归档选择，不是对远端已提交记录的自动转换。
- 本地新写入未注册类型仍在提交前拒绝；上述规则只适用于接收端验证已经存在于外部不可变历史中的记录。

## 9. 失败与诚实状态

| 状态 | 含义 | 允许动作 |
| --- | --- | --- |
| `export_incomplete` | 导出未写完或无 commit marker | 重新导出，不得传输为正式包 |
| `package_partial` | manifest 闭包缺片/多片/损坏 | 补齐重传或整包重导 |
| `import_invalid` | manifest/schema/path/hash 校验失败 | 全部 quarantine |
| `imported_quarantined` | artifact 已保真落盘但签名/闭包/信任未通过 | 只可 fsck 审计，不得激活 |
| `trust_stale_unknown` | 本地信任证据可能滞后 | 等待更多证据或带外 pin |
| `legacy_trust_unlinked` | 旧格式 transaction 缺少 trust epoch/transition 因果链接 | 仅在 key 仍 active 或 pinned 证据充分时保守处理 |
| `trust_transition_conflict` | 同 epoch/生命周期信任证据冲突 | fail-closed，人工裁决 |
| `trust_concurrent_unknown` | revoke/use 因果不可比 | fail-closed，人工裁决 |
| `partial_blobs_local_only` | 文本闭包可用但 local-only/unscannable blob 缺失 | 诚实降级展示 |
| `uninterpreted_remote_records` | 存在未知远端类型 | 保真，不投影/不授信 |
| `imported_verified` | fsck 完整通过 | 可进入本地读/恢复流程 |

任何失败都不能通过复制 `state.sqlite`、手工编辑 trust store 或删除 quarantine 记录来“修复”。恢复权威只能是不可变 artifact、有效信任证据与接收端独立 fsck。

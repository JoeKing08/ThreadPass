# 会话生命周期、协调日志与灾难恢复规范

归属层级：`Pure Core` 状态机与 `Local-Offline Profile` / ThreadPass 领域映射协同规范（`src/core/state-machine.ts`、`src/apps/threadpass/projections.ts`、`src/apps/threadpass/registry.ts`、`src/apps/threadpass/shell/service.ts`）。
适用范围：定义协作空间协调权威（Main）指定、Coordinator Journal 状态机、Escrow 派发授权链与撤销、子流失联恢复与野生收编、活跃宿主窗口迁移及灾难恢复。

类型记号约定：正文中的 `coordinator_designated`、`grant_issued`、`notify_receipt` 等简写分别对应线格式中的全限定 `core:` / `threadpass:` 类型；实现与跨文档接口必须以 Registry 的全限定名为准。

## 1. 逻辑主会话与协调权威指定

- 在 Core 中，每个 `space_id` 拥有一条由 `coordinator_designated` Journal 事件锚定的 `coordinator_lineage_id`（ThreadPass 应用层称为 `main_stream_id` / 逻辑主会话 `thp` Main）。
- 任何外部宿主客户端（IDE / CLI / Web）里的原生会话记录只是当前阶段的工作副本，不因包含最新字节而自动成为逻辑主会话；更换模型或窗口替换的是值班的“当前主 Agent”，底层延续的仍是同一条 `coordinator_lineage_id`。
- **唯一性不变量**：同一 `space_id` 下若离线并发出现指向不同 `coordinator_lineage_id` 的多条 `coordinator_designated` 事件，`projectJournalState` 产出阻断冲突 `coordinator_designation_conflict`，交由显式裁决处理，不按时间戳静默覆盖。

## 2. Coordinator Journal 状态机（CALM + `I-Confluence`）

`projectJournalState(spaceId, events)` 纯函数按 `journal_event_id` 去重后，将 Journal 事件划分为两类：

1. **单调汇合事实（顺序无关）**：
   - `result_receipt_recorded`：成果回执集合并合。
   - `grant_revoked`：不可逆撤销墓碑，并沿 `parent_grant_id` 委派树单调向下传播至所有子授权。
   - `recovery_recorded`、`baton_handoff`、`notify_receipt_ref`、`session_lifecycle_ref`。
2. **非单调互斥与有界资源不变量（冲突显式阻断）**：
   - `coordinator_designated`：多值冲突 → `coordinator_designation_conflict`。
   - `result_accepted` / `result_rejected` / `branch_abandoned`：同一 `target_id` 出现不同终态裁决 → `result_decision_conflict`。
   - `grant_issued` 与 `dispatch_committed`：见第 3 节 Escrow 规则。

## 3. Capability + Escrow 派发授权与撤销

每个 `grant_issued` 事件声明：
- `grant_id`、`issuer_lineage_id`、`grantee_lineage_id`、可选 `parent_grant_id`；
- `allowed_actions`、`workspace_scope`、`max_total_spawns`、`max_depth`、`can_redelegate`、`expires_at`。

### 3.1 守恒与缩窄规则

- **重复 ID 防碰撞**：同一 `grant_id` 出现多条 `grant_issued` 触发 `grant_scope_expanded`。
- **再委派约束（存在 `parent_grant_id` 时）**：
  1. 子授权签发者必须等于父授权的持有者（`parent.grantee_lineage_id === child.issuer_lineage_id`）。
  2. 父授权必须允许再委派（`can_redelegate === true`）。
  3. `allowed_actions` 与 `workspace_scope` 必须为父授权的子集（父含 `*` 时除外），且 `child.max_depth < parent.max_depth`（非负整数）。
  4. **Escrow 额度守恒**：子授权的 `max_total_spawns` 从父授权剩余额度中扣减；每次 `dispatch_committed` 扣减 1。剩余额度低于 0 即触发 `grant_quota_exceeded`。

### 3.2 撤销与离线派发的因果判定

当父授权或直接授权已被 `grant_revoked` 标记撤销时，基于 `causal_predecessors` 闭包进行偏序判定：
- 派发/再委派的因果祖先中包含撤销事件（明确发生在撤销之后）→ 阻断冲突 `revoked_grant_used`。
- 撤销事件的因果祖先中包含该派发（派发发生在撤销之前）→ 合法历史事实，不报错。
- 二者因果不可比（离线并发发生）→ 阻断冲突 `offline_dispatch_vs_revocation`，要求人工对账。

## 4. 派发胶囊、因果生命周期与恢复分支

### 4.1 显式派发与 `DispatchRecoveryCapsule`

正式拆分独立子谱系（`fork`）在同一事务中原子写入：
- 子谱系初始锚点、`coordinator_inject` 简报事件与 `dispatch_recovery_capsule` 控制记录；
- Journal 中的 `dispatch_committed` 事件；
- 指向内容寻址 `blobs/objects/` 的协调快照 `coordinator_snapshot_ref`（供灾备重建；实际投喂给子宿主的 Prompt 按任务最小权限裁剪）。

### 4.2 因果生命周期投影（`projectLifecycle`）

基于单调追加的 `LifecycleObservation`（`active` / `suspected_unavailable` / `unavailable` / `recovered`）及其 `causal_predecessors` 找极大前沿观测集合：
- 无观测或存在环 → `unknown`。
- 前沿观测状态一致 → 返回该状态。
- 前沿存在多个矛盾观测 → 确定性返回 `concurrent`，不用墙钟覆盖。

### 4.3 失联恢复与野生收编（`adopt`）

- 某分支失联时可基于其已发布锚点或恢复胶囊创建新的恢复谱系（`recovery_record` + `recovery_recorded`），不删除或篡改原分支历史；原分支恢复后作为平行谱系经显式重协调处理。
- 将未托管外部对话纳入当前空间时执行 `adopt`：先通过 `event_fingerprints` 与宿主绑定反查是否已属于另一规范空间（命中则抛出 `ForeignCanonicalDetectedError` 阻止隐式复制）；通过后写入 `adopted_source_manifest` 与 `adoption_committed`，默认以 `unverified_import` 落地。

## 5. 活跃宿主窗口迁移（Active Host Window Migration）

当某条规范谱系从旧宿主窗口切换到新宿主窗口时，通过 `host_window_migration` 控制记录与 `HumanArbiter` 认证完成世代推进：

1. **跨空间冲突检查**：若目标 `host_session_id` 已绑定在其他空间，拒绝迁入并抛出 `ForeignCanonicalDetectedError`。
2. **原子世代推进（`resource_epoch_claims`）**：在事务提交锁内对 `host_window:<stream_id>`、`host_binding:<host_session_id>` 及（若抢占了同空间其他流的窗口）`host_window:<displaced_stream_id>` 同时执行 `expected_epoch → expected_epoch + 1` CAS 声明。
3. **仲裁证书校验**：`host_window_migration` 注册了 `requires_certificate: true`，提交前校验其携带的 `ArbitrationCertificate`（`arbiter_kind = 'human'`、匹配 `resource_id`、`epoch` 与 `confirmation_proof` 哈希及一次性 nonce）。
4. **旧窗口栅栏隔离**：后续检查点（`ingest`）携带的 `host_window_epoch` 若低于当前投影世代，直接拒绝写入；被取走窗口的谱系世代递增且活跃窗口置空。

## 6. 灾难恢复与独立副本诚实标注

- 仅当已提交 Journal、历史分片、Manifest/终结证书与必需 `approved` Blob 已复制到独立故障域并通过校验时，状态方可标为 `disaster_redundant`；单机落盘诚实标为 `local_committed`。
- 主数据库 `state.sqlite` 丢失或损坏时，执行 `thp fsck --rebuild` 从不可变归档重建全部投影与派生索引；若设备级 `confirmation-nonces.sqlite` 丢失，须对相关各 `space_id` 分别执行 `fsck --rebuild` 以回填全部已消费确认凭证。

## 7. 生命周期观测、恢复与复活对账的产品化流程

Core 的 `projectLifecycle` 只提供确定性状态判定；应用层必须把观测、恢复与复活对账拆成显式工作流，禁止把某次宿主掉线直接当成规范谱系死亡。

### 7.1 生命周期观测记录

每次宿主可达性变化由适配器或服务端产生一条不可变 `LifecycleObservation`：

| 字段 | 要求 |
| --- | --- |
| `observation_id` | 高熵唯一 ID；同一输入重复导入时按确定性 fingerprint 幂等 |
| `subject_lineage_id` | 被观察的规范谱系 |
| `observer` | 观测来源（本机探测、远端导入、操作者声明、宿主心跳），携带 provenance |
| `state` | `active` / `suspected_unavailable` / `unavailable` / `recovered` |
| `evidence_refs` | 心跳缺失、进程退出、宿主错误、网络不可达等证据；无证据时标 `unverified` |
| `causal_predecessors` | 观测者实际看到的先前观测/协调事实；不得用墙钟伪造先后 |

观测集合是单调事实；当前状态是非单调投影。若极大前沿同时存在 `active` 与 `unavailable`，CLI/Web 必须显示 `concurrent`，不得只显示最新写入。

### 7.2 失联判定与恢复分支创建

应用层推荐流程：

1. **观察（observe）**：`thp lifecycle observe <stream> --state suspected_unavailable --evidence <text|file>` 只追加观测，不改变谱系身份。
2. **核对（triage）**：`thp lifecycle status <stream>` 展示极大前沿、证据、最近一次已提交锚点、宿主 locator 与是否仍有活跃窗口。
3. **恢复（recover）**：用户显式执行 `thp recover <stream>` 时才基于最后已验证锚点或 dispatch capsule 创建 `recovery_lineage`。恢复事务必须同时写入：
   - 新谱系初始锚点与 `recovery_record`；
   - `recovery_of`、原谱系固定锚点、使用的 input dependencies；
   - Journal `recovery_recorded`；
   - 若继续使用原宿主窗口，按活跃宿主窗口迁移规则完成 epoch CAS。
4. **后果提示**：恢复成功后，CLI/Web 必须提示“原分支若复活不会自动被覆盖，后续需要显式 reconcile”。

`unavailable` 不是删除墓碑；即使所有当前证据都表明不可恢复，也只能表示当前恢复决策，不得篡改原谱系历史。

### 7.3 原分支复活与迟到回执

当原分支之后重新可读或产生新提交：

- 若原分支状态与恢复分支无冲突：二者作为平行谱系保留，应用层显示来源关系与各自头锚点。
- 若二者都声称同一活跃宿主窗口：按 `host_window_epoch` 与证书裁决；旧 epoch 输入 fail-closed。
- 若二者产出需要合并：必须按 `docs/specs/reconciliation-scenario-matrix.md` 的重协调场景矩阵显式处理，不得按“恢复分支更新/更新近/更接近 Main”自动胜出。
- 迟到 `notify_receipt` 只在其目标批次确实存在于对应目标流时生效；过期回执不能反向证明原分支一直存活。

## 8. `disaster_redundant` 证据模型

`disaster_redundant` 不是调用方自填 checkbox，而是由副本证据推导出的状态。证据对象必须是不可变、可哈希、可独立校验的 artifact；若选择进入规范历史，应注册为通用 `core:durability_evidence` 控制记录（Profile 特定报告细节放入其 `profile_evidence` 子对象），不得以 ThreadPass 业务类型冒充通用灾备事实。无论采用控制记录还是独立审计 artifact，至少包含：

| 字段 | 要求 |
| --- | --- |
| `evidence_id` / `evidence_version` | 唯一 ID 与证据 schema/摘要算法版本；算法变化必须升版本 |
| `namespace_id/space_id` | 被验证空间 |
| `source_txn_closure_digest` | 对源端已验证事务清单集合、各 Manifest hash 与 Journal/anchor 闭包摘要按 canonical JSON 排序序列化后的 SHA-256；算法版本必须随证据记录 |
| `replica_identity` | 副本所在独立故障域标识（机器指纹、存储桶/卷、介质或异地描述） |
| `replica_channel` | `git` / `rsync` / `object_store` / `removable_media` / `manual_copy` 等 |
| `copied_object_manifest_sha256` | 接收端实际落盘对象清单哈希 |
| `receiver_fsck_report_sha256` | 接收端独立 `fsck` 报告哈希；必须标明签名信任、对象完整性与依赖闭包结果 |
| `verified_by_device_id` | 执行验证的设备身份 |
| `verified_at` / `valid_until` | 验证时间与需要重新验证的截止时间；仅作运维提示，不作因果裁决 |
| `gaps[]` | 缺失 Blob、未同步事务、local_only 例外或信任未决项 |

### 8.1 状态判定

| 状态 | 判定 |
| --- | --- |
| `local_committed` | 只在本机通过提交/校验，无独立故障域证据 |
| `replica_copied_unverified` | 已复制但接收端未完成独立 fsck，或清单/签名信任未闭合 |
| `disaster_redundant` | 至少一个独立故障域副本具备完整有效证据，且无未说明 gaps |
| `replica_stale` | 副本曾经有效，但源端已有新 finalized txn 未纳入副本证据 |
| `evidence_invalid` | 证据哈希、设备签名、副本清单或 fsck 报告任一不匹配 |

只有 `disaster_redundant` 可用于解除 Release Gate 的灾备要求；`replica_copied_unverified` 只能作为运维进度提示。

Release Gate 的语义是 fail-closed 的写入闸：操作者要求灾备冗余而当前状态未达 `disaster_redundant` 时，派生（fork/dispatch）操作必须在任何事务提交之前被拒绝，规范谱系中不得留下该次派生的任何记录。不允许"先提交再扣住产物"的 neutered 形态——它既污染谱系（产生永远无法激活的幽灵流），又让证据进一步过期，使闸口更难解除。

### 8.2 恢复演练

声明灾难恢复能力前必须至少执行一次演练：

1. 在干净 `THREADPASS_HOME` 或干净设备导入副本；
2. 不复制 `state.sqlite` / 私钥 / 本机 nonce DB；
3. 钉入必要的源设备公钥后执行 `fsck --rebuild`；
4. 验证锚点、Journal、投影、必需 Blob 与确认 nonce 回填结果；
5. 将演练输出哈希写入 `receiver_fsck_report_sha256` 对应证据。

只复制文件、看到目录存在、或源端自报“已上传”均不构成恢复证据。

## 9. 灾难恢复操作边界

- 恢复器不得从同步包自动信任新设备公钥；trusted device key 只能由本机 genesis 或带外显式 pin/生命周期操作产生。
- 已 `revoked` 的设备钥只允许验证显式 pinned 的历史事务，且生命周期不得回退；跨设备迟到的 revocation 传播规则由设备信任规范定义。
- 恢复期间发现的 `untrusted_unverified_txn`、`incomplete_unverified_txn`、`broken_dependency_closure` 与 duplicate identity 都必须隔离，不得为了“尽量恢复”而激活。
- 恢复完成后，CLI/Web 必须输出诚实状态：`local_committed` / `replica_copied_unverified` / `disaster_redundant` / `replica_stale` / `evidence_invalid`，以及仍需人工处理的冲突和缺失项。

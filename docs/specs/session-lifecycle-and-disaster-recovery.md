# 会话生命周期、协调日志与灾难恢复规范

归属层级：`Pure Core` 状态机与 `Local-Offline Profile` / ThreadPass 领域映射协同规范（`src/core/state-machine.ts`、`src/apps/threadpass/projections.ts`、`src/apps/threadpass/registry.ts`、`src/apps/threadpass/shell/service.ts`）。
适用范围：定义协作空间协调权威（Main）指定、Coordinator Journal 状态机、Escrow 派发授权链与撤销、子流失联恢复与野生收编、活跃宿主窗口迁移及灾难恢复。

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

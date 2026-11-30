# 通用分布式内核规范（Universal Distributed Kernel）

归属层级：`Pure Core`（`src/core/`）。
适用范围：定义业务无关、物理部署无关的通用分布式状态与协调内核，包括通用词汇、PACELC 一致性策略模型、跨路径接缝原语、抽象端口、`ArbiterPort`、应用记录类型注册契约、通用投影存储及三层验证要求。

## 1. 模块边界与依赖约束

`src/core/` 仅允许依赖标准类型与纯计算模块（`node:crypto` 的确定性哈希/随机数），禁止导入 `node:fs`、`node:sqlite`、`node:http`、`node:child_process` 以及 `src/profile/`、`src/apps/` 中的任何模块。

核心文件分工：

| 文件 | 职责 |
| --- | --- |
| `src/core/canonical.ts` | 递归键排序 `canonicalJson`、SHA-256、安全标识符校验 `assertSafeIdentifier`、确定性事件 ID `deterministicEventId` |
| `src/core/types.ts` | 通用实体与开放式载荷类型（`OpenPayload`、`CoreEventPayload`、`CoreControlPayload`、`EventRecord<P>`、`ControlRecord<P>`、`LineageAnchor<M>`、`JournalEventRecord`、事务清单与终结证书、仲裁证书与冲突回执） |
| `src/core/consistency.ts` | Core 级一致性策略表（`JOURNAL_EVENT_POLICIES`、`CONTROL_PAYLOAD_POLICIES`）与 `UndeclaredOperationPolicyError` |
| `src/core/registry.ts` | `RecordTypeRegistry`、`RecordTypeDefinition`、`ProjectionStore`、`ProjectionContext`、`EpochClaim` |
| `src/core/core-types.ts` | Core 内置记录类型注册集合 `coreRecordTypes()` |
| `src/core/ports.ts` | `ClockPort`、`RedactionHook`、`StoragePort`、`CoordinationPort`、`SyncTransportPort`、`ArbiterPort` |
| `src/core/state-machine.ts` | 纯函数状态机：`projectJournalState`、`projectLifecycle`、`projectMailboxState`、`verifyMailboxReceiptAck`、`computeAncestorClosure`、`analyzeCommonAncestors` |
| `src/core/errors.ts` | 跨层通用错误（`CommitConflictError`） |

## 2. 通用词汇与实体作用域

Core 与 Profile 统一使用以下命名，不引入任何具体应用词汇：

- **`namespace_id`**：一组协作空间所在的逻辑命名空间。
- **`space_id`**：独立协作空间，拥有独立的锚点 DAG、Coordinator Journal 与协调权威。
- **`lineage_id`**：空间内一条规范谱系。
- **`anchor_id`**：谱系上已发布的不可变状态锚点。
- **`coordinator_lineage_id` / `coordinator_designated`**：空间内被指定为最高协调权威的谱系及其创世 Journal 事件。
- **`record`**：统一追加记录，分为 `event`、`invocation`、`control` 与 `journal` 四类载体。

所有映射到文件系统路径或外部接口的标识符（`namespace_id`、`space_id`、`lineage_id`）须通过 `assertSafeIdentifier` 校验，匹配 `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` 且不含 `..`。

## 3. PACELC 一致性策略模型与 `ArbiterPort`

### 3.1 `OperationPolicy` 声明

每个注册的记录类型必须声明 `OperationPolicy`（未声明类型在写入前直接抛出 `UndeclaredOperationPolicyError`）：

```ts
export type ConsistencyPolicy = 'monotonic' | 'certified' | 'provisional' | 'escrow';
export type LatencyTier = 'sync' | 'async_bounded';
export type ArbiterKind = 'human' | 'owner_lease' | 'quorum' | 'deterministic_rule';

export interface OperationPolicy {
  policy: ConsistencyPolicy;
  latency: LatencyTier;
  arbiter?: ArbiterKind;
  requires_certificate?: boolean;
}
```

- **分区期维度（`P → C/A`）**：
  - `monotonic`：满足 CALM / `I-Confluence` 的单调事实，分区期可无协调写入，恢复后按集合并合自动汇合。
  - `certified`（偏 C）：必须附带对应资源当前 epoch 的 `ArbitrationCertificate`；分区期无法联络仲裁者时按 `fail-closed` 拒写。
  - `provisional`（偏 A）：允许离线写入并诚实标注待定态，恢复后补发证书或生成 `ConflictReceipt`；仅适用于不产生不可补偿外部副作用的操作。
  - `escrow`：在预切有界额度内离线推进，超出额度自动转为 `certified`。
- **正常连通期维度（`E → L/C`）**：
  - `sync`（偏 C）：先取得证书再生效。
  - `async_bounded`（偏 L）：本地先推进并在有界时间窗内补齐证书，超时按策略回滚或补偿。

### 3.2 `ArbiterPort` 契约

```ts
export interface ArbitrationRequest {
  resource_id: string;
  epoch: number;
  fact_ids: readonly string[];
  outcome: string;
  policy: ConsistencyPolicy;
  content_sha256: string;
}

export interface ArbiterPort<Evidence = unknown> {
  readonly kind: ArbiterKind;
  arbitrate(req: ArbitrationRequest, evidence: Evidence): ArbitrationCertificate | ConflictReceipt;
}
```

- 仲裁者输入待裁决事实集与证据，输出且只能输出二选一：绑定 `resource_id`、`epoch`、`content_sha256` 的 `ArbitrationCertificate`，或说明拒绝原因的 `ConflictReceipt`。
- 常见仲裁者形态：`HumanArbiter`（人工确认凭证）、`OwnerLeaseArbiter`（单写者租约与代次）、`QuorumArbiter`（门限签名）、`DeterministicRuleArbiter`（经证明满足 `I-Confluence` 的确定性规则）。

## 4. 跨路径接缝原语与诚实状态契约

当快速执行路径、持久化/复制路径与恢复/协调路径并行时，Profile 必须兑现以下五项接缝契约：

1. **可见性与释放栅栏（Visibility & Release Barrier）**：候选写入只有在 `TransactionManifest` 与 `TransactionFinalizationCertificate`（含 `commit_intent_proof` 与 `publication_closure_proof`）发布完成并激活头指针后，才对读路径与外部输出可见。
2. **单调代次栅栏（Fencing Token）**：单调递增代次（`fencing_epoch`、资源 `epoch`）仅在目标资源实际校验并拒绝旧代次写入时提供硬隔离；对不原生校验代次的介质（如普通文件系统），Profile 须结合“内容寻址/事务作用域的不可变独占创建”与“权威控制库内 CAS 校验”闭合隔离。
3. **有界租约（Lease）**：`LeaseInfo` 显式携带 `clock_domain_id`、`boot_epoch`、`lease_until_mono_ns`、`fencing_epoch` 与 `pid`。时钟域或 `boot_epoch` 变化、或系统休眠后时钟连续性不确定时，租约须保守降级为 `unknown`，由权威控制库复验 `fencing_epoch`。租约仅在共同可信时钟域内有效，不跨离线设备充当全局锁。
4. **建议性提示（Advisory Hint）**：如 `baton_handoff`，仅作协作防呆线索，不提供互斥或隔离保证。
5. **诚实状态契约（Honest State Contract）**：协议状态类型必须如实区分未决、降级、并发与未校验态（如 `complete` / `partial_blobs_local_only` / `divergent_heads` / `quarantined`，以及生命周期的 `concurrent` / `unknown`）。

## 5. 应用记录注册与通用投影契约

### 5.1 `RecordTypeRegistry`

每个应用通过 `RecordTypeDefinition` 向 Core 注册其命名空间化记录类型：

```ts
export interface RecordTypeDefinition<P = any> {
  domain: 'journal' | 'control' | 'event';
  type: string;
  namespace: string;
  contract_version: string;
  policy: OperationPolicy;
  sanitize?(payload: P, scrub: (s: string) => string): P;
  evidence?(payload: P): ConfirmationProof[];
  verifyCertificate?(payload: P, claims: readonly EpochClaim[]): void;
  validate?(payload: P): void;
  requiredBlobRefs?(payload: P): string[];
  project?(payload: P, ctx: ProjectionContext): void;
}
```

- 类型身份为 `(domain, namespace, type)`。新注册定义与新写入的 Journal、Control 与 Event 记录必须使用 `namespace:type` 全限定线格式，且 namespace/type 均不得再含 `:`；查询仍可接受裸类型名以读取兼容输入，但同一裸名被多个命名空间注册时必须 fail-closed。
- 每个注册类型必须声明显式 `contract_version`；验证、脱敏、投影、证据提取、证书校验或恢复依赖语义变化时必须递增/变更，并将其纳入存储格式指纹。不得试图用函数源码哈希替代显式契约版本。
- 重复注册同一 `(domain, namespace, type)` 抛出错误；本地写入未注册类型在提交前抛出 `UndeclaredOperationPolicyError`。
- 注册类型可提供确定性 `validate` 结构校验；事务预检在证书检查前执行它， malformed record 不得进入提交路径。
- 注册类型可通过 `requiredBlobRefs` 声明完整恢复所需 Blob；Profile/fsck 必须对 Event、Control 与 Journal 三个 domain 统一消费该钩子，只依赖注册钩子，不得硬编码应用载荷形状。
- event 与 control 的 `project` 钩子都必须由事务引擎统一执行；应用不得要求 Profile 特判其记录形状。
- 当 `policy.requires_certificate` 为真时，类型定义必须提供 `verifyCertificate` 并在提交锁内校验对应 `EpochClaim` 与 `ArbitrationCertificate`；证书至少绑定 `resource_id`、`epoch`、`outcome`、目标事实集合与确认凭证 nonce/content hash。
- 来自远端设备的未知类型以 `control.payload.type = 'core:unknown'` 保真归档，永不投影、永不授信。

### 5.1.1 Journal 类型开放性

`JournalEventRecord.event_type` 在线格式上是开放字符串并由 Registry 管控。Core 只解释 `core:*` Journal 的协调语义（Coordinator 指定、grant、dispatch、result decision 等）；应用可注册自己的 `namespace:type` Journal fact，用于审计或恢复依赖，但这些事实不会隐式参与 Core 的 coordinator/grant/mutex 投影，除非 Core 明确新增通用语义。这样保持 Journal 可扩展，同时避免应用事实污染 Core 共识规则。

### 5.2 通用投影存储（`ProjectionStore`）

- 投影键空间为 `(space_id, projection_name, key)`，值为规范化 JSON（`canonicalJson`）。
- 读视图可按单个 `space_id` 或全库只读枚举；任何写操作（`put` / `delete` / `claimEpoch`）必须同时绑定 `space_id` 与提交中的 `txn_id`。
- 投影器必须是确定性纯函数，满足重建即重放：
  - `monotonic` 投影满足交换律、结合律与幂等。
  - `certified` 投影按记录携带的 `epoch` 与证书裁决，不以重放先后决定胜出者；同一资源同 epoch 出现不同证书时应判定冲突并隔离。

## 6. 抽象端口与三层验证要求

Profile 实现 `src/core/ports.ts` 中的四个端口：
- `ClockPort`：提供 `clockDomainId()`、`bootEpoch()`、`monotonicNs()`、`wallIso()` 及可选连续性不确定检测 `isClockContinuityUncertain()`。
- `StoragePort`：提供 `getLineageHead`、`getJournalHead`、`getAnchor`、`readShardLines`、`readBlob`。
- `CoordinationPort`：提供 `listJournalEvents`。
- `SyncTransportPort`：提供 `collectSyncableWhitelist`。

任何新 Profile 或新应用接入须依次通过三层验证：
1. **Core DST**：可重放随机种子的乱序/置换模糊测试，验证 CALM 顺序无关性、Escrow 守恒与生命周期确定性。
2. **Profile Conformance**：针对真实端口实现验证不可变发布、Fencing CAS、Lease 重启/休眠降级与格式指纹拒绝。
3. **Fault Integration**：在真实进程中断、半写落盘与跨设备分叉同步下验证崩溃前滚、隔离与 `fsck --rebuild`。

# 通用分布式内核规范（Universal Distributed Kernel）

归属层级：`Pure Core`（`src/core/`）。
适用范围：定义遵循**多态一致性架构（Poly-Consistency Architecture）**的业务无关、物理部署无关通用分布式状态与协调内核，包括通用词汇、PACELC 一致性策略模型及可执行生命周期、跨路径接缝原语、抽象端口、`ArbiterPort`、应用记录类型注册契约、调用记录地位、通用投影冲突隔离及三层验证要求。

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
- **`resource_id`**：需要非单调唯一性、所有权、额度或世代隔离保护的逻辑资源。
- **`epoch`**：资源所有权或裁决世代的单调编号；其含义由资源类型注册契约定义。

所有映射到文件系统路径或外部接口的标识符（`namespace_id`、`space_id`、`lineage_id`）须通过 `assertSafeIdentifier` 校验，匹配 `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` 且不含 `..`。

## 3. PACELC 一致性策略模型与可执行生命周期

### 3.1 `OperationPolicy` 声明

每个注册的记录类型必须声明 `OperationPolicy`（未声明类型在写入前直接抛出 `UndeclaredOperationPolicyError`）：

```ts
export type ConsistencyPolicy = 'monotonic' | 'certified' | 'provisional' | 'escrow';
export type LatencyTier = 'sync' | 'async_bounded';
export type ArbiterKind = 'external_authority' | 'owner_lease' | 'quorum' | 'deterministic_rule' | 'human'; // Core 使用 external_authority；human 仅保留为应用层兼容别名

export interface OperationPolicy {
  policy: ConsistencyPolicy;
  latency: LatencyTier;
  arbiter?: ArbiterKind;
  requires_certificate?: boolean;
}
```

- **分区期维度（`P → C/A`）**：
  - `monotonic`：满足 CALM / `I-Confluence` 的单调事实，分区期可无协调写入，恢复后按集合并合自动汇合。
  - `certified`（偏 C）：必须在提交期完成与该类型仲裁者（`arbiter`）相对应的证书验证——`owner_lease` 类型在单 owner 本地存储中可按 §4.3 退化形式验证，其余仲裁者必须有类型专属验证器验证显式证书证据；分区期无法联络仲裁者时按 `fail-closed` 拒写。声明 `policy: 'certified'` 即自动强制提交期证书校验，`requires_certificate` 不是独立可选项而是对该语义的重申；任何声明 `certified` 却未在提交时验证证书的实现均属契约违规。事务引擎必须以 `policy === 'certified'` 作为调用证书验证器的充分条件。
  - `provisional`（偏 A）：允许离线写入并诚实标注待定态，恢复后补发证书或生成 `ConflictReceipt`；仅适用于不产生不可补偿外部副作用的操作。
  - `escrow`：在预切有界额度内离线推进，超出额度自动转为 `certified`。
- **正常连通期维度（`E → L/C`）**：
  - `sync`（偏 C）：先取得证书再生效。
  - `async_bounded`（偏 L）：本地先推进并在有界时间窗内补齐证书，超时按策略回滚或补偿。

`policy` 与 `latency` 是两个正交声明轴：**`policy` 决定分区/仲裁失败时允许牺牲什么，`latency` 决定正常连通时愿意为低延迟承担多少补证风险**；但二者不是所有笛卡尔组合都自动有效。`monotonic + async_bounded` 若未声明要补什么证，应由 Registry 拒绝。`certified + async_bounded` 只有在类型显式声明“允许降级为可补偿 provisional”时才可先进入 provisional 视图；否则证书前激活属于契约违规，Registry/Profile 应拒绝或按 `sync` fail-closed。任何 provisional 状态补证前不得冒充 `committed_active`。`requires_certificate: true` 优先于延迟档：它禁止记录在证书前进入活跃权威视图，`async_bounded` 不得削弱该约束。实现不得把“已有证书”误当成“已确认无副作用”，也不得把“异步等待证书”误当成“永久 provisional”。

### 3.2 统一生命周期状态词汇

所有非纯 `monotonic` 写入必须能映射到下列逻辑状态；状态名称可以映射为各 Profile 的存储枚举，但语义不得弱化：

1. `candidate`：已通过结构校验、脱敏与注册类型 `validate`，尚未获得协调结论。
2. `adjudicating`：正在等待仲裁者、租约或额度判定；此状态不得对普通读路径可见。
3. `certified_pending_commit`：已取得绑定当前 `resource_id` / `epoch` / 内容哈希的证书，尚未达到不可变提交点。
4. `committed_active`：达到事务提交点且被激活，可对授权读路径可见。
5. `provisional_pending`：已按偏 A 策略本地保留，但明确未被证书确认；只能进入显式标注为 provisional 的读视图，不得冒充活跃权威状态。
6. `confirmed`：provisional 写入补证成功；该状态通过追加确认事实表达，不修改原记录。
7. `conflicted`：仲裁者拒绝或检测到同 epoch/同资源冲突；冲突事实必须可审计。
8. `expired`：`async_bounded` 超过声明时限仍未补证；超时本身必须作为显式事实记录，不能只靠调用方内存状态。
9. `compensating` / `compensated`：正在或已经追加补偿事实。不可变历史中的“回滚”只能是追加补偿记录，不得删除、覆盖或改写原写入。
10. `blocked_uncompensated`：无法自动补偿或补偿本身涉及外部人工/资产/安全边界；必须阻断静默恢复并要求显式裁决。

### 3.3 `monotonic` 生命周期

`monotonic` 只适用于无需仲裁也能汇合的事实。写入路径：

1. 注册类型与结构校验；
2. 幂等键/确定性 ID 去重；
3. 经 Profile 的持久化提交协议提交（`Local-Offline Profile` 中为五阶段事务）；
4. 投影器按交换律、结合律、幂等性合并。

若记录需要唯一性、所有权、额度扣减、排他窗口或不可逆副作用，则不得声明为 `monotonic`。把这类事实包装成“后处理冲突”是架构违规。

### 3.4 `certified` 生命周期

`certified` 写入必须在生效前完成下列顺序：

1. **候选规范化**：对待写事实的规范化表达计算 `content_sha256`；证书必须覆盖该哈希，而非只覆盖人类可读摘要。
2. **资源与 epoch 声明**：记录或事务必须声明 `resource_epoch_claims`；每个 claim 至少绑定 `resource_id` 与 `expected_epoch`。
3. **仲裁前置**：仲裁在事务提交锁外完成，避免在等待人工、网络 quorum 或远端 lease 时持有本地写锁。进入 Step 3 commit intent 时只接受已完成的证书或冲突回执。
4. **提交锁内复验**：Profile 在 `BEGIN IMMEDIATE` 或等价条件写临界区内重新校验资源当前 epoch、证书签名/规则、证书哈希绑定与一次性证据未消费。
5. **不可变提交与激活**：只有达到事务提交点后，结果才进入活跃读视图。

任何一步失败都必须 `fail-closed`：不得先发布再补证，不得用旧 epoch 证书覆盖新 epoch，不得因仲裁者不可达而降级为 `provisional`，除非注册类型显式声明了独立的 `provisional` 策略。

### 3.5 `provisional` 生命周期

`provisional` 是“可补偿的乐观推进”，不是免证书写入。其最小语义：

1. 注册类型必须声明为什么该事实可补偿，以及补偿记录/清除投影的类型。
2. 写入时记录 `provisional_since`、候选内容哈希、因果前驱和声明的资源/epoch；普通权威读视图默认不激活它。
3. 补证成功后追加确认事实，将投影从 `provisional_pending` 迁移为 `confirmed`。
4. 仲裁失败、同 epoch 冲突或超过应用声明期限后，必须追加 `ConflictReceipt` 或过期事实，并触发补偿流程。
5. 无法完全补偿的外部副作用（已发送消息、已执行支付、已控制物理设备等）不得使用 `provisional`，除非系统把外部执行本身也延迟到证书之后。

### 3.6 `escrow` 生命周期与守恒

`escrow` 把非单调资源预先切成有界额度，使离线方可以在额度内自主推进：

1. **账户模型**：每个 escrow 资源由 `(resource_id, escrow_epoch)` 标识，拥有总额度、已分配额度、未分配额度和不可逆撤销墓碑。
2. **分配（grant）**：从父额度派生子额度时必须满足守恒：`已消费 + 活子额度 + 父剩余额度 + 已撤销焚毁额度 = 父总额度`，不得增发；撤销不得复活已消费部分，子额度范围不得超出父额度。
3. **消费（spend/commit）**：每次消费必须携带确定性 `spend_id`、额度所有者、数量和因果前驱；重复重放按同一 `spend_id` 幂等，不重复扣减。
4. **撤销（revoke）**：撤销只对未来消费生效。因果上发生在撤销前的消费是合法历史；因果不可比的撤销与消费必须显式报冲突，不得用墙钟静默排序。
5. **耗尽/越界**：额度不足或过期后，后续写入自动转为 `certified` 路径；无法转证书则拒写。
6. **恢复**：`fsck --rebuild` 必须能从不可变记录重建同一额度状态，不能依赖本地易失缓存。

dispatch grant 是 escrow 的一个应用实例，不应反过来说通用 escrow 只支持 dispatch。

### 3.7 `async_bounded` 时限语义

`async_bounded` 不是“尽量快点补证”，而是带显式截止条件的协议：

- 注册类型或写入请求必须声明 `bounded_window`；可使用逻辑截止时间（目标 epoch/序列）或时钟域内的时间窗。
- 若使用时间窗，必须携带 `clock_domain_id` 与 `boot_epoch`；跨设备比较墙钟不得作为唯一安全依据。
- 超时判定必须由持久化扫描器、事务恢复或后续仲裁输入显式记录为 `expired` 事实；进程内存中的定时器不是权威。
- 超时后的默认动作是停止外部可见推进并追加补偿事实；补偿失败进入 `blocked_uncompensated`。
- 在证书补齐前，`async_bounded` 写入对读路径的可见性不得高于 `provisional_pending`。

### 3.8 时间期限与离线因果（含 `expires_at`）

`expires_at` 这类墙钟期限只可作为**本地受理门禁**，不可单独充当全局因果排序：

1. 签发方可在本地拒绝“签发时已过期”的授权或请求。
2. 离线并发时，两个设备墙钟不可信且不可全局排序；因此“撤销是否早于使用”必须优先按 `causal_predecessors` 偏序判断。
3. 若使用事件的因果祖先包含撤销/过期事实，则使用无效；若撤销/过期事实的因果祖先包含使用事件，则使用是既成历史；二者不可比时输出显式并发冲突。
4. `expires_at` 的到达本身不是自动存在于因果历史中的事实；需要由观察方追加显式 expiry observation/expiration fact 后，后续因果判定才能引用它。不得用它 retroactively 改写已经并发发生的使用事件。
5. 墙钟可作为操作者提示和本地 fail-closed 保护，但不得把较晚墙钟自动解释为较强权威。
6. 需要跨设备强时间语义的场景必须改用 epoch、lease、quorum certificate 或外部可信时间戳，并在证书中明确时间证据。

## 4. `ArbiterPort` 契约与仲裁者族

### 4.1 同步与异步边界

当前最小接口为：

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

仲裁者输入待裁决事实集与证据，输出且只能输出二选一：绑定 `resource_id`、`epoch`、`content_sha256` 的 `ArbitrationCertificate`，或说明拒绝原因的 `ConflictReceipt`。

接口语义边界：

1. **同步仲裁**只允许用于本地可立即判定的机制，例如已持有有效租约和 fencing epoch 的 `OwnerLeaseArbiter`、纯函数 `DeterministicRuleArbiter`。它不得隐藏网络等待、人工交互或重试循环。
2. **人工/quorum/远端 lease 裁决属于异步前置阶段**。调用者必须先收集证书，再把它作为证据传入事务；事务提交锁内只做复验，不等待外部世界。
3. 证书证据必须可序列化、可哈希、可审计。证据中的秘密材料不得进入归档；引用外部证明时只保留哈希与必要元数据。
4. 证书不是通用“批准字符串”：至少绑定仲裁者类型、资源、epoch、事实集合、outcome、规范化内容哈希、签发时间/逻辑序号与签名或规则证明。

### 4.2 `HumanArbiter`

人工仲裁通过本机真人确认流程签发。最低要求：

- `content_sha256` 必须覆盖操作者实际审阅的规范化授权文本；
- `ConfirmationProof` 一次性消费，nonce 不得跨空间/命名空间重放；
- CLI TTY 与本机 Web 挑战确认属于 trusted-channel capability；如需更强外部硬件证明时，可按部署需求可选绑定外部 authenticator assertion 证据；
- 人工证书不跨设备自动转移签名能力。

### 4.3 `OwnerLeaseArbiter`

单写者租约仲裁的最低规范：

- 证书必须携带 lease owner、`fencing_epoch`、`clock_domain_id`、`boot_epoch`、lease 有效期与 owner 签名；
- 目标资源必须实际校验 fencing epoch；不支持 fencing 校验的介质不构成硬隔离；
- lease 只在同一可信时钟域内本地有效，不是跨离线设备的全局锁；

**单 owner 退化形式（隐式证书路径）**：仅当类型声明 `arbiter: owner_lease` 且 `latency: sync`、运行于单 owner 本地权威存储时，仲裁者与事务执行者是同一主体——此时 OwnerLease 证书以退化形式实现：事务自身的 commit intent 签名、fencing-epoch CAS 与 resource epoch claims 一致性校验共同构成该类型的证书验证内容，事务引擎在提交期执行这些校验即视为完成 certified 证书验证，不要求存在一份独立的 ArbitrationCertificate 记录。该退化形式仅在单 owner 本地时钟域内有效；跨设备/多主体场景必须改用显式证书路径（`requires_certificate` 或类型专属验证器），不得把单 owner 退化语义冒充为跨主体仲裁。声明 `arbiter: external_authority`、`arbiter: human`、`arbiter: quorum` 或 `arbiter: deterministic_rule` 的 certified 类型不得走该隐式路径：它们必须在注册时携带类型专属验证器，由验证器校验与该仲裁者相匹配的证书证据——external_authority/human 仲裁的证书证据是绑定操作内容的有效人工确认凭证（ConfirmationProof），其密码学验证由提交期凭证机制完成，验证器至少强制凭证在场；无任何验证器的非 owner_lease certified 类型写入必须被拒。
- owner 更换必须形成可审计的 epoch 链；旧 owner 用旧 epoch 签发的证书在新 epoch 无效。

### 4.4 `QuorumArbiter`

门限仲裁的最低规范：

1. **签名者集合版本**：证书引用 `(quorum_id, quorum_epoch, signer_set_hash)`；成员变更必须递增 `quorum_epoch`。
2. **重配置自认证**：quorum 成员、密钥与门限变更本身也是追加日志中的 `certified` 事实，并由旧 `quorum_epoch` 的合法门限签发；初始 signer set 必须由空间创世记录或显式外部信任根锚定。无有效旧 epoch 证书或未锚定 genesis 的重组配置不得生效。
3. **门限规则**：注册契约声明 `k-of-n`。证书可携带 k 个独立签名，或携带可公开验证的聚合签名；不得只记录“quorum 已同意”。
4. **绑定内容**：每个签名至少覆盖 `quorum_id`、`resource_id`、资源 `epoch`、`content_sha256`、`fact_ids` 哈希、`outcome` 与签名者身份。
5. **防重放**：同一签名者对同一 `(resource_id, epoch, content_sha256, outcome)` 的重复签名幂等；对不同 outcome 的同 epoch 签名构成冲突证据。
6. **验证失败**：签名者数量不足、签名者不属于当期集合、签名内容不一致或 quorum epoch 过期时，只能输出 `ConflictReceipt` 或拒写。

### 4.5 `DeterministicRuleArbiter`

确定性规则仲裁的最低规范：

- 证书引用 `ruleset_id` 与显式 `ruleset_version`，并记录规范化规则输入哈希；
- 同一输入必须在所有 version-compatible 实现节点得到同一结果；任何实现分叉按格式指纹/契约版本 fail-closed；
- 该机制只可用于经证明满足 `I-Confluence` 或等价无协调汇合性质的域；
- 证明义务可以是机器检查证明、确定性性质测试与公开审查材料的组合，测试覆盖范围需与证明范围如实区分；
- 规则不能裁决非单调唯一性或资源守恒问题；遇到此类输入必须输出 `ConflictReceipt`。

## 5. 跨路径接缝原语与诚实状态契约

当快速执行路径、持久化/复制路径与恢复/协调路径并行时，Profile 必须兑现以下五项接缝契约：

1. **可见性与释放栅栏（Visibility & Release Barrier）**：候选写入只有在 `TransactionManifest` 与 `TransactionFinalizationCertificate`（含 `commit_intent_proof` 与 `publication_closure_proof`）发布完成并激活头指针后，才对读路径与外部输出可见。provisional 状态即使提前归档，也必须在读视图中明确降级标注。
2. **单调代次栅栏（Fencing Token）**：单调递增代次（`fencing_epoch`、资源 `epoch`）仅在目标资源实际校验并拒绝旧代次写入时提供硬隔离；对不原生校验代次的介质（如普通文件系统），Profile 须结合“内容寻址/事务作用域的不可变独占创建”与“权威控制库内 CAS 校验”闭合隔离。
3. **有界租约（Lease）**：`LeaseInfo` 显式携带 `clock_domain_id`、`boot_epoch`、`lease_until_mono_ns`、`fencing_epoch` 与 `pid`。时钟域或 `boot_epoch` 变化、或系统休眠后时钟连续性不确定时，租约须保守降级为 `unknown`，由权威控制库复验 `fencing_epoch`。租约仅在共同可信时钟域内有效，不跨离线设备充当全局锁。
4. **建议性提示（Advisory Hint）**：如 `baton_handoff`，仅作协作防呆线索，不提供互斥或隔离保证。
5. **诚实状态契约（Honest State Contract）**：协议状态类型必须如实区分未决、降级、并发与未校验态（如 `complete` / `partial_blobs_local_only` / `divergent_heads` / `quarantined`，以及生命周期的 `concurrent` / `unknown`）。

### 5.1 分支生命周期裁决的 Shell 接线语义

`result_accepted`/`result_rejected`/`branch_abandoned` 为 humanCertified Journal 事件——shell 必须要求绑定操作的人证凭证（`branch_lifecycle_decision` 操作类型，签署文本确定性编码 decision/thread/stream/reason 四元组）；凭证证据嵌入事件 data 的 `operation_confirmation_proof` 供引擎证书校验。裁决不是装饰性记录：被 abandoned/rejected 的分支在合并管线中必须被拒绝作为证据来源——操作者自己的人证裁决不被合并手势静默推翻；重复裁决同一目标是空废操作，fail-closed（冲突性重复由状态机不变量在 fsck 层面暴露）。`baton_handoff` 为 monotonic 建议性提示，不携带互斥语义。

### 5.2 Coordinator 禅让（Abdication / Succession）

空间创世指定的 Main 不是终身制。禅让是因果合法的换帅形状：

1. **禅让=epoch 递增的重指定**：`core:coordinator_designated` Journal 事件以 `coordinator_epoch` = 当前 epoch + 1 指向继任谱系，`causal_predecessors` 必须包含当前 coordinator Journal 头——重指定在因果上严格后于被取代权威的全部已提交历史。**不存在追溯改写**：原 Main 的历史、其签发的一切授权与合并回执权威性与效力不变。
2. **唯一性不变量的 epoch 化**：同一 epoch 内最多一个 designation（同 epoch 双指定=`coordinator_designation_conflict` 照旧）；跨 epoch 高 designation 取代低——投影的当前 coordinator=最高 epoch 的 designation。低 epoch 被取代是演进不是冲突。
3. **继任资格**：本空间已存在、health 非 quarantined/divergent_heads 的谱系。创世全新谱系直接当 coordinator 不属于禅让。
4. **人证绑定**：ConfirmationProof 绑操作类型 `coordinator_abdication`、space_id、原 coordinator_lineage_id、继任 lineage_id、新 epoch 与原 coordinator journal 头哈希；任一漂移 fail-closed。epoch 绑入凭证使旧 epoch 凭证禅让后自动失效（在飞 actAsMain 任务书 fail-closed 要求重签而非静默继续）。
5. **禅让后不变量**：原 Main 不删除不改写，降格为普通支流，可继续作为合并来源/目标参与非特权形状；禁止双 Main 并立、禁止不重增 epoch 的覆盖式重指定、禁止以改写或删除原谱系历史实现禅让。
6. **不需要原 Main 自我让位证据**：谱系是证据不是演员，权威来自操作者人证；禅让 causality 不含继任者头——空间级权威行为与继任流进度无关。

## 6. 应用记录注册、`InvocationRecord` 与通用投影契约

### 6.1 `RecordTypeRegistry`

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
- 外来已提交 artifact 中的未知 Event/Control/Journal 类型必须按原 domain、原 wire type 与原 payload 保真留存，永不投影、永不授信；不得自动改写为 `core:unknown` 而丢失原始 domain。`core:unknown` 仅是本地应用/适配器导入未知块时的显式包装类型，不是对远端已提交记录的自动类型擦除。本地新写入未注册类型仍必须在提交前拒绝，二者边界由 `docs/specs/offline-sync-and-trust-propagation.md` 第 8 章细化。

### 6.1.1 Journal 类型开放性

`JournalEventRecord.event_type` 在线格式上是开放字符串并由 Registry 管控。Core 只解释 `core:*` Journal 的协调语义（Coordinator 指定、grant、dispatch、result decision 等）；应用可注册自己的 `namespace:type` Journal fact，用于审计或恢复依赖，但这些事实不会隐式参与 Core 的 coordinator/grant/mutex 投影，除非 Core 明确新增通用语义。这样保持 Journal 可扩展，同时避免应用事实污染 Core 共识规则。

### 6.1.2 `InvocationRecord` 的注册地位

`InvocationRecord` 是 Core 固定的第四类载体，不是可由应用注册的开放 payload type，原因与约束如下：

1. 它描述一次调用实际观察到的输入投影与输出引用，本身没有 `payload.type` 可分派；开放注册会造成“用未知类型描述观测证据”的递归不可验证问题。
2. Profile 必须按 Core schema 与 `schema_version` 直接校验 invocation 的结构、谱系归属、seq/commit 绑定、输入/输出引用和枚举值；缺失或 malformed invocation 与 malformed event/control 一样使事务不完整。
3. invocation 的文本、参数与环境元数据在写入前必须经过注册应用提供的会话级脱敏管道或 Profile 默认递归脱敏；不得因为它是固定载体而绕过出站门禁。
4. invocation 默认不直接投影为权威应用状态；它作为证据链被 event/control/journal 引用。应用若需要按调用维度建索引，应注册显式 event/control 投影类型。
5. 应用不得通过修改 invocation 扩展语义来夹带新协调事实；新增协调事实必须使用命名空间化 event/control/journal 类型。

### 6.2 通用投影存储（`ProjectionStore`）

投影键空间为 `(space_id, projection_name, key)`，值为规范化 JSON（`canonicalJson`）。读视图可按单个 `space_id` 或全库只读枚举；任何写操作（`put` / `delete` / `claimEpoch`）必须同时绑定 `space_id` 与提交中的 `txn_id`。

投影器必须是确定性纯函数，满足重建即重放：

- `monotonic` 投影满足交换律、结合律与幂等。
- `certified` 投影按记录携带的 `epoch` 与证书裁决，不以重放先后决定胜出者；同一资源同 epoch 出现不同证书时应判定冲突并隔离。

### 6.3 投影同 epoch 冲突隔离模型

通用投影不得通过简单 upsert 让后重放记录静默覆盖先重放记录。每个认证型投影写入在逻辑上携带：

```ts
export interface CertifiedProjectionWrite {
  space_id: string;
  projection_name: string;
  key: string;
  txn_id: string;
  resource_id: string;
  epoch: number;
  certificate_sha256: string;
  outcome: string;
  value_canonical_sha256: string;
}
```

判定规则：

1. **同 key 不同 epoch**：较高 epoch 胜出；较低 epoch 不得覆盖较高 epoch。
2. **同 key 同 epoch 同 certificate/outcome/value**：幂等重放，不产生冲突。
3. **同 key 同 epoch 不同 certificate、outcome 或 value**：产生确定性 `ProjectionConflict` 派生状态，该 key 进入 `quarantined`；不得按事务顺序、文件顺序或墙钟任选胜者。
4. **无证书却写入 certified 投影**：事务不得提交；若在归档重建中发现，标记对应事务/投影为隔离状态。
5. **冲突是派生状态，不是改写历史**：`ProjectionConflict` 由 `(space_id, projection_name, key, resource_id, epoch)` 与规范化参与写集合哈希确定，至少包含参与 `txn_id`、证书哈希、outcome/value 哈希及冲突内容哈希。它可以存入本地 quarantine/投影元数据以便审计，但不得伪装成原始归档事实。
6. **冲突期间不得提供活跃权威值**：即使存在较低 epoch 旧值，认证型读视图也必须把该 key 标为 `quarantined` 或 `stale_lower_epoch_present`，不得把旧值当作当前权威值静默返回。
7. **解决冲突必须推进新 epoch**：后续显式裁决记录必须以大于冲突 epoch 的新 epoch 写入解决值，并引用冲突内容哈希；不能用同 epoch 的另一个证书覆盖冲突，也不得修改历史冲突事实。
8. **重建确定性**：同一批不可变 artifact 在任意机器、任意因果等价遍历顺序下重建，必须得到相同的活跃值、quarantine 集合与冲突哈希集合。

`ProjectionStore` 的实现可以继续提供通用 `put/delete` 给纯 `monotonic` 类型使用，但认证型写入必须通过能携带 epoch/certificate 元数据的受约束 API 或事务上下文完成；Profile 不得依赖应用自觉遵守注释。

## 7. 证明摊销与热路径检查点通用契约

对微秒至毫秒级热路径，Profile 可以摊销逐条签名/持久化成本，但不得因此产生第二套语义。热路径、批量证明与跨信任域释放必须满足以下契约。

### 7.1 术语与分层

- **hot path**：单一信任域内的快速中间态执行路径；它可以低延迟推进，但状态尚未被持久化证书覆盖。
- **checkpoint**：按 tick、epoch、batch 或资源边界产生的确定性切割点。
- **batch proof artifact**：覆盖一个 checkpoint 区间内全部中间态的不可变证明对象，至少包含状态根哈希、区间边界、生产者身份、签名/证书与输入依赖闭包。
- **covered state**：已被有效 batch proof artifact 覆盖并通过发布闭包验证的状态。
- **uncovered intermediate state**：hot path 中尚未被 checkpoint 证明覆盖的中间态。

### 7.2 批量证明 artifact 最低内容

```ts
export interface BatchProofArtifact {
  schema_version: string;
  proof_id: string;
  namespace_id: string;
  space_id: string;
  resource_scope: string;
  epoch: number;
  range_start: string;
  range_end: string;
  state_root_sha256: string;
  input_dependency_refs: string[];
  producer_device_id: string;
  certificate_ref?: string;
  proof_blob_refs: string[];
  created_at: string;
}
```

- `state_root_sha256` 必须由规范化、可重放的区间状态计算；实现可使用 Merkle root、rolling hash 或其他确定性结构，但契约版本必须明确算法。
- `proof_blob_refs` 覆盖恢复该区间所需的 proof blob/witness/snapshot；这些 blob 必须纳入 `requiredBlobRefs` 与 fsck 依赖闭包。应用层 checkpoint 记录若使用单数 `proof_blob_ref` 字段，必须把它规范映射为单元素 `proof_blob_refs` 闭包，不得绕开同一恢复验证。
- batch proof 的签名或仲裁证书必须绑定 `resource_scope`、`epoch`、`range_start/range_end` 与 `state_root_sha256`，不能只签一个无范围摘要。

### 7.3 诚实可见性与释放栅栏

1. uncovered intermediate state 只能在同一信任域内作为非终结热状态使用；跨进程、跨设备、跨信任域、持久化恢复或触发外部副作用前，必须被有效 checkpoint proof 覆盖。
2. `Release Gate` 只放行 covered state；任何 “hot path 已看到” 不得冒充 committed/certified/provisional 持久事实。
3. checkpoint proof 缺失、hash 不匹配、证书无效或 witness blob 缺失时，对应区间标为 `uncovered_unverified` 或 `broken_proof_closure`，不得激活。
4. hot path 崩溃后只允许从最后一个 verified checkpoint 恢复；不得从易失中间态反向伪造已提交历史。
5. 证明摊销只减少证明粒度，不降低因果、信任、脱敏、blob closure 或 projection conflict 要求。

## 8. 抽象端口与三层验证要求

Profile 实现 `src/core/ports.ts` 中的四个端口：

- `ClockPort`：提供 `clockDomainId()`、`bootEpoch()`、`monotonicNs()`、`wallIso()` 及可选连续性不确定检测 `isClockContinuityUncertain()`。
- `StoragePort`：提供 `getLineageHead`、`getJournalHead`、`getAnchor`、`readShardLines`、`readBlob`。
- `CoordinationPort`：提供 `listJournalEvents`。
- `SyncTransportPort`：提供 `collectSyncableWhitelist`。

`collectSyncableWhitelist` 只负责给出可导出的 canonical artifact 闭包；完整导出包 manifest、原子传输、接收端导入、trust evidence 准入与 unknown remote type 保真由 `docs/specs/offline-sync-and-trust-propagation.md` 定义。Core 不把传输过程本身当成信任升级机制。

### 8.1 Core DST

Core DST 使用可重放随机种子对事件进行乱序、重复、因果置换与丢失重放，最低 oracle：

1. `monotonic` 投影对任意顺序汇合到同一结果；
2. grant/escrow 额度不增发、不重复扣减、不复活已撤销授权；
3. 生命周期投影在因果不可比时输出 `concurrent` 或 `unknown`，不用墙钟偷排；
4. 同 epoch 不同证书的投影必然进入冲突集合；
5. 未知类型永不投影、永不授信；
6. 重放不得依赖进程内插入顺序或文件系统枚举顺序。

### 8.2 Profile Conformance

每个 Profile 必须通过同一套端口 conformance，最低覆盖：

1. 不可变发布：同内容幂等、异内容 fail-closed、半写对象不可激活；
2. Fencing CAS：旧 epoch 写入被拒绝，休眠/重启后旧进程不得越权推进；
3. Lease：时钟域/boot epoch 改变或连续性不确定时降级为 `unknown`；
4. 格式指纹：布局、契约版本或存储指纹不匹配时拒绝静默打开；
5. 证书复验：提交锁内重验资源 epoch、证书绑定与一次性证据；
6. 同步白名单与导入：只导出结构验证、因果闭包与 blob 闭包通过的 artifact；接收端对缺片、异 hash、未知信任证据和未知远端类型 fail-closed/诚实降级，不自动授信。

### 8.3 Fault Integration

故障集成测试在真实进程与文件系统/对象介质上注入中断，最低覆盖：

1. prepare、commit intent、publish、finalize 各阶段崩溃后的前滚或安全中止；
2. malformed JSONL、哈希不一致、签名不受信、路径逃逸、symlink 逃逸的 fail-closed 隔离；
3. 删除父 anchor/journal/required blob 后的因果闭包阻断；
4. 跨设备离线分叉后的 divergent heads 与人工重协调；
5. `fsck --rebuild` 在重复 identity、冲突投影和 quarantine 存在时不静默覆盖。

任何新 Profile 或新应用接入须依次通过三层验证：Core DST、Profile Conformance、Fault Integration。三层都不能用“应用层 happy path 已通过”替代。

### Pure Core 语义纯度（应然）

Pure Core 的类型、状态机与词汇对全部应用通用，不得包含任何具体应用的业务语义：

- 信任分级、确认目的、收编来源分类等概念的**通用原语**（如"经验证的签名证据""未验证导入"）可以留在 Core，但具体应用为这些原语命名的业务词汇（如 `foreign_canonical`、`unmanaged_external` 这类收编语义分类）必须定义在应用层。
- 恢复胶囊在 Core 只是"跨边界连续性载荷"的通用容器；任务简报、目标工作区、预期产物等业务字段属于应用层对该容器的填充模式，不得作为 Core 固定字段。
- 架构守门检查（check-architecture）除了依赖方向，还应把"Core 引用应用层词汇"视为违规方向持续收敛；存量残留应随重构清零而非固化。

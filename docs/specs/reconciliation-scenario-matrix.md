# 多源重协调场景矩阵与验收契约

归属层级：`Pure Core` 关系语义边界 + ThreadPass 应用层重协调回执规范。
适用范围：定义多来源 `reconcile` 的固定输入、可自动化边界、冲突分类、人工确认门禁、输出回执内容与标准场景矩阵。本文是 `docs/specs/lineage-dag-transactions-and-mailbox.md` 第 5 节的场景化补充；若两者冲突，以更严格、更保守者为准。正文中的 `reconciliation_record` / `reconciliation_committed` 是 `core:` 全限定类型的简写，线格式与实现必须使用全限定名。

## 1. 目标与硬边界

重协调的目标是生成**可审计、可验证、可重放**的多来源合并回执，而不是发明一种能自动合并所有自然语言语义的算法。

强制边界：

1. 输入来源必须固定到已发布锚点/快照哈希；漂移即拒绝或要求重新打包。
2. 原件永远保留；重协调只追加新锚点与回执，不改写来源历史。
3. Lineage、Input Dependency、Provenance 三图不得互相冒充。
4. 技术事实可自动合并的部分必须能说明验证规则；无法证明安全的内容必须保留冲突或未知状态。
5. 语义冲突、唯一性冲突、配额/授权冲突与不可观测差异不得由存储层、Git、CRDT 或墙钟静默裁决。

## 2. 输入固定与来源计划

每次正式重协调先形成不可变的 `ReconcilePackManifest`：

| 字段 | 要求 |
| --- | --- |
| `envelope_id` | 本次打包唯一身份；用于后续 drift check |
| `namespace_id/space_id` | 输出所属协作空间 |
| `coordinator_base_anchor_id` | 输出主线基线锚点；无基线时必须显式为 `null` |
| `sources[]` | 每项含 `lineage_id/anchor_id/anchor_sha256/completeness`；跨空间来源在应用元数据中另附来源空间与 origin kind，不得塞进 Core 共识字段 |
| `payload_manifest_hash` / `pack_manifest_hash` | 全部规范化输入载荷哈希与整份包清单哈希 |
| `created_at` | 打包者本地时间；仅审计展示，不参与因果裁决 |

提交 `reconciliation_record` 前必须重新读取当前主线头和输入锚点：

- 任一输入头前进且未显式允许追加输入 → `ReconcileDriftError`；
- 基线锚点不再是当前头或未包含在当前头祖先内 → 拒绝直接提交；
- 输入 Blob/快照缺失 → 对应项标 `partial` 或 `unknown`，不得按完整输入处理；
- 同一输入重复出现 → 幂等折叠为同一来源，不产生双倍成果。

**单源吸收（absorb）与多源合成（merge）的形状区分：** 单来源"合并"在语义上合法——主线把单条外部流的证据吸收进自己的因果依赖是真实需求（例如只有一条 foreign 流存活的收尾场景），其与多源合成共用 reconcile 通道但命名区分：多源为合成（merge），单源为吸收（absorb），机械并集在单源时即该源内容本身。然而**隐式单源必须拒绝**：操作者笔误漏掉一个来源是高频事故场，显式列出的来源清单长度为 1 时，`packReconcile` 及手势层必须 fail-closed，除非调用方显式声明 `allowSingleSourceAbsorb`（CLI/Web 须有对应 flag/勾选）。省略来源清单、默认取全部 foreign 流而恰好只有一条时不在此列——"全部"语义明确，无笔误可能，视为合法 absorb。`relay` 复合手势默认要求多源（≥2），在显式 absorb 声明（`allowSingleSourceAbsorb` / `--absorb`）下允许单源机械吸收并受同一四形态空废守卫约束，未声明时必须拒绝。

**absorb 声明的诚实边界（空废声明四形态）：** 声明本身也是形状参数，不得空废——(1) 显式单源清单必须携带声明否则拒绝（防笔误）；(2) 显式多源清单携带声明则拒绝，声明在多源下无意义；(3) 省略来源清单携带声明则拒绝，默认"全部 foreign"解析无法被声明约束，操作者可能误以为限定了某条流而实际全部并入；(4) 非合并形状（handoff/dispatch）携带声明则拒绝，声明只在 merge/absorb 语义下有意义。四形态任一命中都必须 fail-closed 并指引正确形状，不得静默吞没声明。

## 2.5 合并目标流泛化（非 Main 目标）

reconcile 的目标流**不限于 Main/coordinator**——同一线程内任意流都可以作为合并目标。Main 仍是默认目标与高层协调汇聚点，但其"唯一可汇入"地位作废。此泛化覆盖两类真实需求：分支间直接合流（如 worker H 的证据直接并入恢复分支 D'），以及多源诞生新流（如 F+I+E 合成全新流 J，J 不经过 Main）。

强制约束：

1. **同线程边界不动**：目标与全部来源必须同属一个 thread；跨线程隔离、跨线程快照收编（foreign-canonical）语义完全不变。
2. **因果无环不以传递禁令实现——锚点不可变+仅追加写入使环在物理上不可构造**（任何引用只能指向已存在的锚点，证据边恒指向前序时间）。fork-合并回路（worker 从 Main 分裂再合并回 Main）是核心工作流而非环——目标流出现在来源的因果祖先中**不**构成拒绝理由。真正必须 fail-closed 的是**空合并**：若某来源锚点已是目标流头的因果祖先（谱系 parents 闭包 ∪ 既往输入依赖闭包），该来源的全部证据已被目标采信，再合并是零增量却伪装成工作——拒绝并指引"该来源已完全并入，无新证据可吸收"。实现用锚点祖先闭包计算，跨流因果经既往 reconciliation 的输入依赖传递。闭包语义三点：①**传递性**——采信某锚点即采信其全部因果历史，被吸收来源锚点的 parents 链全部计入目标祖先闭包；②**跨流继承**——合并落账在父流、目标流其后 fork 的，吸收经锚点 parents 链遗传给目标（扫描范围为合并输出锚点落在目标祖先闭包内的全部 reconciliation 记录，不限目标流自身）；③**部分采信豁免**——上一轮合并留有非空 partial_items 或 excluded_items 的，该来源未被完全采信，以相同锚点再合并采信余量属真实增量而非空合并——同理，commit 侧精确重复守卫对含部分/排除项的既往记录豁免。
3. **来源不得含目标自身**（既有"主谱系自并"禁令的泛化形式）。
4. **目标健康门禁同 Main**：目标流 quarantined 即拒绝打包，resolve fsck 先行。
5. **drift 与锚点前进检查按目标流泛化**：`coordinator_base_anchor_id` 语义重定义为"目标流基线锚点"（字段名不变以保线格式兼容）；提交前重读的是目标流当前头，不是 Main 头。
6. **重复合并守卫按目标流独立记账**：同一批来源锚点在同一目标流上只采信一次；不同目标流互不干扰。
7. **新流诞生式合并**：目标可以是尚不存在的流——此时基线锚点显式为 `null`，`reconciliation_committed` 即该流创世内容，其因果父为全部来源锚点。创世式合并仍走完整人证仪式，且新流身份必须在仪式文本中显式命名。
8. **人证仪式文本必须显式命名目标流**（流 id 与是否创世），"合并进哪里"不得含糊；relay 复合手势的 fan-out 因果父为合并后目标流头，不再硬编码 Main。
9. **Main 特权收敛为一点**：Main 仅是默认目标与协调语义锚（worker fork 默认 origin、web/CLI 默认视图），不再享有因果结构上的任何特殊豁免；针对 Main 的全部既有校验对任意目标流一视同仁。
10. **混合形状与单源机械并集（形状枚举补全）**：`relay` 复合手势允许同时携带未收编文件项与已收编来源流——野生项经原子批量端点落账后与显式来源**并集**为合并输入，单一手势替代"先收编再合并"的两步走；合并目标谱系自身仍从来源中滤除（因果范畴错误）。单源机械并集即吸收退形，仅在显式 absorb 声明下合法，未声明时按吸收守卫 fail-closed——形状诚实不因便捷形状而豁免。

## 2.6 裂脑愈合合并（divergence-healing reconcile）

谱系裂脑（`divergent_heads`：同一谱系存在多个互不隶属的叶头锚点，引擎将 `head_anchor_id` 置 NULL）只允许一种合并手势：**愈合合并**——把同一谱系的全部裂脑叶头作为合并锚点的因果父母，合成统一续篇，落账后谱系恢复单头。

1. **愈合打包形状**：`packReconcile` 对 divergent 目标的唯一合法调用是显式愈合声明（`healDivergence: true`）且**不得携带任何外部来源流**（外源证据混入愈合正是 xaudit8 r3 拒绝的形状——合并因果父歧义+vacuous 守卫失效）。打包自动解析目标谱系的全部叶头锚点（被任何其他锚点引用为 parent 的锚点不是叶头），将它们作为"来源"快照固化进信封——每张快照携带 `(lineage_id, anchor_id, anchor_sha256)`，与外部来源快照同构。操作者手工挑选叶头是无意义形状：叶头集合是谱系状态的确定性函数，必须自动全量。
2. **愈合合成契约**：信封 prompt 必须如实呈现这是同一条流的裂脑愈合而非普通跨流合并——角色简报、标题编号与输出指引必须明确标示各叶头锚点分支（每片使用独立段键如 `leaf_<anchor_id>` 以防预算去重把不同分叉误判为同节），并要求 AI 保留每一路分叉的有效进展，不得静默丢弃任一分支（明确舍弃的内容须入 `excluded_items` 并以 `<stream_id>:` 开头）。
3. **愈合 commit**：`commitReconcile` 在 divergent 目标+零外源时必须携带愈合信封（`packEnvelopeId` 绑定）——既有的"无信封愈合后门"废除：无信封意味着无快照固化、无漂移校验、无证据边界，违反第 2 节输入固定硬边界。信封内叶头快照与 commit 时实际叶头集合逐一比对，漂移（新叶头出现/叶头被合并消解）即 fail-closed 要求重打包。
4. **因果形状**：愈合合并锚点的 `parents` = 全部叶头锚点（按 id 排序，确定性）； journal 因果前驱=全部 journal 叶头。空废守卫不适用于愈合（无外源输入——愈合的"增量"是分歧本身的消解而非新证据）。
5. **愈合后不变量**：合并落账后谱系必须恢复单头健康（新合并锚点是唯一叶头）；若回执实际未以全部叶头为 parents，引擎锚点构造本身保证失败而非静默落半愈合状态。

## 3. 选择单元与采纳级别

`reconciliation_record` 不得以“整个来源已合并”模糊表达部分采纳。每个选择单元必须能定位到可验证对象：

- 事件或连续事件区间；
- Blob / Artifact / 补丁文件；
- 工作区文件路径或结构化补丁 hunk；
- Journal 事实或授权/回执；
- 仅证据引用，不进入输出状态。

每项使用四级采纳状态：

| 状态 | 语义 |
| --- | --- |
| `adopted` | 完整纳入输出锚点 |
| `partial` | 只纳入明确子范围；记录选择器与未纳入部分 |
| `excluded` | 明确拒绝纳入；记录原因 |
| `provenance_only` | 不作为输出状态，只作为证据/上下文引用 |

## 4. 冲突分类与门禁

| 类别 | 判定依据 | 允许自动化 | 必须输出 |
| --- | --- | --- | --- |
| `monotonic_duplicate` | 同一不可变事实/Blob 重复 | 可幂等去重 | 首次引用与重复来源列表 |
| `causal_dependency` | B 的解释/应用依赖 A | 只能按因果序应用；未知时阻断 | 依赖边与失败原因 |
| `commutative_verified` | 已验证数据模型内顺序无关 | 可自动合并 | 验证规则与版本 |
| `structural_conflict` | schema、唯一键、引用完整性、工作区约束冲突 | 不得自动选边 | 冲突双方与阻断原因 |
| `semantic_conflict` | 决策、接口、意图或自然语言结论矛盾 | 不得自动合并 | 必须由人/授权仲裁者确认 |
| `authority_conflict` | grant、Coordinator、窗口、资源 ownership 冲突 | 不得自动合并 | 对应 Arbiter/Certificate 或人工裁决 |
| `unknown_unobservable` | 输入缺失、隐藏上下文、不可观测副作用 | 不得推断兼容 | 标 `unknown` 并提示补证据 |

`human_confirmed` 只允许由本机确认闭环派生；模型 JSON 自填永远无效。语义/权威类冲突的确认凭证必须绑定规范化冲突主题、双方来源与所选 resolution，不是一个笼统的“确认全部”。

持久化兼容规则：当前 `ReconciliationConflict.kind` 的规范枚举仍只使用 `causal` / `structural` / `semantic` / `unknown` 四个 Core 值；上表更细的 `category` 是应用层审计分类，映射为 `monotonic_duplicate/commutative_verified → causal`、`authority_conflict → structural`（若涉及权限意图冲突可同时标 semantic 证据）、`unknown_unobservable → unknown`。若未来要扩展 Core enum，必须提升 `contract_version` 并纳入格式指纹，不得在旧版本记录中静默写入新枚举。

## 5. 标准场景矩阵

### 5.1 谱系拓扑与重复输入

| 场景 | 输入形态 | 允许输出 | 必须阻断/确认 |
| --- | --- | --- | --- |
| 单源全量继承 | 一个输入锚点，输出直接基于其头 | 可全量继承；记录输入哈希 | 输入 drift 或 Blob 缺失则阻断 |
| 普通分叉无冲突 | 同一祖先后两条分支追加互不依赖事实 | 可自动合并纯单调事实集；结构性内容需验证 | 不能仅凭文本不重叠推定语义兼容 |
| 同源重复输入 | 同一锚点/事件被多个输入包含 | 拓扑去重，事件只出现一次 | 不得将独立根中文本相同事件视为同一事件 |
| 部分共享祖先 | 输入共享部分中间子图但各有独有增量 | 共享祖先只展示/消费一次；独有增量分别审查 | 不得用祖先集合自动判断语义可合并 |
| 交叉派生 | A 部分采纳 B，B 又部分采纳 A | 依赖图显式保留；按因果偏序处理 | 环或不可判定依赖必须阻断 |
| 多路输入 | 三个以上来源同时合并 | 可分批计划，但回执必须列出全部输入 | 不得把丢失输入静默省略 |

### 5.2 收编、恢复与多 Main

| 场景 | 输入形态 | 允许输出 | 必须阻断/确认 |
| --- | --- | --- | --- |
| 野生收编无共同祖先 | 外部来源固定快照进入新空间 | 以 `adopted_source_manifest` + Input Dependency 引用 | 禁止伪造 `anchor.parents[]` 制造共同祖先 |
| 恢复分支合流 | 原分支失联后创建 recovery branch，后来需要合并成果 | 可显式重协调两条谱系；保留全部历史 | 不按“后创建者胜”或 wall-clock 选边 |
| 原分支复活 | 原分支在 recovery 后继续产生新状态 | 两个分支并存，成果由 Main/人工核对 | 不得自动删除或覆盖任一分支 |
| 多 Main 关联 | 不同 `space_id` 的 Main 产物需要汇总 | 只能以固定快照/输入依赖跨空间引用 | 不继承对方协调权，不伪造单空间因果 |
| 旧 Main 复活 | 旧 Main 与新 Main 同时存在 | 独立并存，显式跨 Main reconcile | 旧 Journal epoch 不得冒充跨设备共识 |

### 5.3 内容与冲突

| 场景 | 输入形态 | 允许输出 | 必须阻断/确认 |
| --- | --- | --- | --- |
| 部分采纳 | 只取某分支一个补丁/结论/文件 | `partial` + 精确 selector | 禁止把整个来源 anchor 标为 adopted |
| 可交换结构化变化 | 已证明 commutation 的数据操作 | 可自动合并并记录规则版本 | 规则版本变化或证明缺失则降级 unknown |
| 结构冲突 | 同一唯一键/路径/schema 不兼容 | 保留冲突，输出不得激活 | 需要确定性规则或人工仲裁证书 |
| 语义冲突 | 两个分支给出相反架构决策 | 输出只能列冲突与候选 | 必须 human/arbiter confirmed resolution |
| 未知上下文 | 某输入只有摘要，缺原件/Blob | 标 `partial/unknown`，不得强结论 | 补全证据前不得 human_authority 升级 |
| 因果依赖冲突 | B 依赖 A，但输入只给 B | B 标 blocked/missing dependency | 不得猜测 A 内容 |
| 外部副作用重复风险 | 两分支都可能已创建 PR/上传/发消息 | 先核对可观察副作用 | 不承诺 exactly-once；重复风险必须显式展示 |

### 5.4 信任与安全

| 场景 | 输入形态 | 允许输出 | 必须阻断/确认 |
| --- | --- | --- | --- |
| 未验证导入 | 来源为粘贴文本/模型摘要 | 默认 `unverified_import` | 只有绑定完整原文哈希的确认凭证可升级 |
| 伪造 provenance | 输入自称 human/operator 但无有效 proof | 降级为 `unverified_import` 或 `untrusted_peer` | 不得采信自填身份 |
| drift | pack 后输入继续前进 | fail-closed 或重新打包 | 不得基于过期基线覆盖新状态 |
| 恶意重复 anchor/event id | 多份 artifact 使用相同身份 | fsck/重协调输入均隔离 | 不得按文件遍历顺序选择第一份 |

## 6. 输出回执最低内容

正式 `reconciliation_record` 必须包含：

1. `reconciliation_id`、输出 `space_id/lineage_id/anchor_id`、输入包 `envelope_id`；
2. 全部输入的固定身份、哈希、完整性与信任级；
3. `adopted_items/partial_items/excluded_items/provenance_only_refs` 及每项 selector；
4. 每条冲突的 `topic/kind/positions/resolution/human_confirmed/confirmation_proof_nonce`；
5. 使用的算法/规则标识与版本（如 `manual_review.v1`、`monotonic_set_union.v1`、`workspace_patch_apply.v1`）；
6. 未解决问题、不可观测外部副作用与后续任务；
7. 可重复验证所需 Blob/artifact 引用。

缺任一关键字段时，回执只能作为草稿/模型输出，不得提交为正式 `reconciliation_committed`。

## 7. 验收 oracle

每个场景测试必须同时检查三层结果：

- **归档层**：原件存在、输入哈希不变、输出锚点与回执绑定；
- **投影层**：投影状态不依赖遍历顺序；冲突不会被 upsert 静默覆盖；
- **交互层**：CLI/Web 输出明确显示 adopted/partial/excluded/conflict/unknown，不以绿色成功掩盖人工待决项。

合格的重协调实现不要求“所有场景自动合并成功”；相反，能否**正确拒绝、降级、隔离并要求确认**才是主要验收信号。

# 交接交互、信任来源链与人工确认闭环规范

归属层级：`ThreadPass Application Shell`（`src/apps/threadpass/shell/trust.ts`、`src/apps/threadpass/shell/arbiters.ts`、`src/apps/threadpass/shell/prompts.ts`、`src/apps/threadpass/shell/service.ts`、`src/apps/threadpass/shell/web.ts`、`src/apps/threadpass/shell/cli.ts`）。
适用范围：定义五级信任来源模型、哈希绑定的一次性 Ed25519 人工确认凭证、非指令隔离围栏、认知角色简报（`Current Role Briefing`）、统一粘贴往返闭环以及 `thp` CLI / `thp web` 双端安全与齐平契约。

## 1. 五级信任来源模型（`TrustTier`）与验证方式

每条事件与归并记录必须携带不可篡改的 `trust_tier` 与 `ProvenanceChain`：

| `TrustTier` | 语义 | 允许升级条件 |
| --- | --- | --- |
| `human_authority` | 经本机真人显式审阅并签发有效确认凭证的权威内容 | 仅由本机有效一次性 `ConfirmationProof` 授予；永不采信模型自声明或调用方传参 |
| `unverified_import` | 外部导入或模型自述摘要，尚未经本机真人签发确认 | `init` / `adopt` / `ingest` / `reconcile` / `fork` / `mailbox` 未授权时的默认保守等级 |
| `untrusted_peer` | 来自平行子流或外部协作分支的未经核验消息/回执 | 跨流信箱与未授权派发的默认等级 |
| `untrusted_observation` | 工具输出、只读日志或宿主旁路观测 | 工具日志与外部环境观察 |
| `untrusted_unknown` | 未知扩展块或无法验证结构的原始数据 | 本地显式包装为 `control.payload.type = 'core:unknown'` 时固定为该等级；远端未知类型保真记录同样不得提升信任 |

`VerificationMethod` 在 Core 中是不透明字符串；ThreadPass 应用层目前使用 `native_structured_role`、`local_cli_direct`、`unverified_text_import` 与 `model_reported`。`ingestReply` 等入口始终忽略外部调用方自填的 `verificationMethod`，统一按系统实际校验结果派生。

以 Main 协调权威从子流分叉（`actAsMain`）不是布尔授权：客户端必须先获取确定性操作描述，再让用户确认其规范化文本。服务端要求绑定操作类型、`space_id`、源/目标 `lineage_id`、源检查点、`coordinator_epoch`、`workspace_id` 与 `taskBrief` 哈希的一次性 `human_authority` `ConfirmationProof`；缺失、过期、重放、设备信任不足或任一字段变化时 fail-closed。Main 直接签发/撤销嵌套派发授权也采用同类操作绑定凭证；持有有效父授权的子流委派可不再要求新的真人凭证，因为其权威来自父授权本身。

## 2. 哈希绑定的一次性确认凭证（`ConfirmationProof`）与 `HumanArbiter`

### 2.1 凭证结构与签发校验

```ts
export interface ConfirmationProof {
  nonce: string;
  content_sha256: string;
  purpose: 'accept_import' | 'authorize_instruction';
  /** Application-defined channel audited by the adapter; opaque to Core. */
  channel: string;
  confirmed_at: string;
  /** Optional hash of verified channel ceremony evidence, covered by signature/HMAC. */
  ceremony_evidence_sha256?: string;
  signer_device_id?: string;
  public_key_spki_b64?: string;
  signature_b64?: string;
  hmac_hex?: string;
}
```

- **内容与用途强绑定**：签发凭证前由系统对实际待确认内容的规范化载荷计算 `content_sha256`，并绑定明确 `purpose`（`accept_import` 用于收编/归并/导入确认，`authorize_instruction` 用于授权指令与窗口迁移）。内容哈希或用途任一不匹配即拒签/降级。
- **本机交互式两步确认**：
  - CLI（`--authorize`）要求在真实交互式终端展示目标摘要与哈希并等待人工确认，禁止静默绕过。
  - `thp web` 通过 WebAuthn 绑定挑战签发凭证：`/api/confirm/prepare` 生成绑定内容哈希、挑战 ID 与服务端随机数的 WebAuthn challenge；用户在可滚动审阅框中看到完整规范化授权文本后，必须用已注册 Passkey 完成 `user_verification` 真人手势，`/api/confirm/verify` 服务端验签并更新 credential counter 后，才允许本机 Ed25519 设备私钥签发一次性 `ConfirmationProof`。未完成 WebAuthn 验签的 challenge 不得授权任何 mutation。WebAuthn 模式的 proof 必须携带 `ceremony_evidence_sha256`，该字段哈希绑定服务端收到的验证通过 assertion，并被设备签名/HMAC 覆盖；它用于审计关联，不假装 CLI TTY 或进程内调用本身能产生事后密码学真人证明。

- **确认通道边界不得夸大**：`ConfirmationProof.channel` 是受信适配器写入的审计元数据，本身不是密码学证明。CLI TTY 的“人工输入 yes/code”无法被事后加密验证；进程内调用方若已能读取设备私钥，也总能绕过 JavaScript API 边界。因此服务层签发入口命名/文档必须明确它是 trusted-channel capability，而不是独立授权门禁。强证据只能来自 WebAuthn 这类外部 authenticator assertion 或其哈希绑定。
- **全局单次消费防重放**：提交事务时在 SQLite `BEGIN IMMEDIATE` 锁内同时写入空间级 `consumed_confirmation_nonces` 与设备级 `GlobalConfirmationNonceStore`（`<homeDir>/confirmation-nonces.sqlite`），任一重复 nonce 跨事务、跨空间或跨命名空间均原子阻断。
- **冲突确认由系统派生**：`reconciliation_record` 中各冲突条目的 `human_confirmed` 字段不采信模型 JSON 自填的 `true`，仅当本机人工审阅流程显式确认该冲突主题并绑定有效 `ConfirmationProof` 时，才由系统置为 `true`。确认凭证的签名内容必须同时绑定回执原文与冲突确认选择（主题列表或 confirm-all 的确定性编码），使签名后任何对确认选择的篡改都因哈希失配被拒；确认语义默认为不确认任何冲突，仅显式指定主题或显式 confirm-all 才生效，不存在隐式的“整体确认即全部确认”。

### 2.2 `HumanArbiter`

`src/apps/threadpass/shell/arbiters.ts` 实现 `ArbiterPort`：
- 校验请求附带的 `ConfirmationProof` 存在、`content_sha256` 一致且通过 Ed25519 验签与受信任密钥检查；
- 通过则签发 `ArbitrationCertificate`（绑定 `resource_id`、`epoch`、`fact_ids`、`outcome`、`content_sha256`、`proof_nonce`）；否则返回 `ConflictReceipt`。

## 3. 非指令隔离围栏与 `Current Role Briefing`

### 3.1 非指令隔离围栏（`renderNonInstructionFence`）

所有非 `human_authority` 的历史摘录、外部收编流、平行分支回执均包裹在内容派生标签内：

```xml
<archived_reference_<8hex> source="..." origin="..." ref="...">
...（正文内嵌套的同类标签与伪系统边界标记均转义为 [escaped_tag] / [escaped_marker]）...
</archived_reference_<8hex>>
```

- 标签属性经 `sanitizeXmlAttr` 清洗防属性逃逸；
- 文案采用中性参考说明，避免触发敏感模型的误报拒答。

### 3.2 认知角色简报（`buildCurrentRoleBriefing`）

每份交接与派发信封顶部均附带 `Session Handoff Overview`：
- 显式声明 `thread_id`、`stream_id`、`working_role`（`main_coordinator` 或 `scoped_worker`）、`subtask_delegation_scope`、`task_goal` 与 `expected_output_format`；
- 明确说明逻辑流与值班 Agent 的区分、角色切换覆盖旧窗口自称的规则、`<archived_reference_...>` 的被动参考边界以及禁止把前任 Agent 的操作说成当前环境亲自验证过。
- `task_goal` 来源受信任门禁保护：未经确认的外部摘要或工具错误文本不得自动污染活跃 `task_goal`；anchor/origin summary 在 worker coverage、DAG locator 或其他元数据位置出现时，必须作为 non-instruction evidence fencing 或至少经内联 markup 中和，禁止原样成为活跃指令文本。

## 4. 统一粘贴往返闭环与快照防漂移

完整工作流不依赖任何私有 API 或后台守护进程，全部通过统一文本/附件往返闭环完成：
1. **初始化与收编**：`init` 创建逻辑主会话；`prompt adopt-extract` + `adopt` 收编多源外部 AI 对话。
2. **多源重协调**：`reconcile pack` 发布不可变来源快照 `ReconcilePackManifest`；`reconcile commit --pack <env_id>` 强制核对主线与各输入源自打包后未发生漂移（漂移则抛出 `ReconcileDriftError`）。
3. **跨宿主交棒与阶段备份**：`handoff pack` 打包当前主线或子流；`prompt checkpoint` + `ingest` 强制核对 `base_anchor_id`（及活跃窗口 `host_window_epoch`），防止基于过期基线覆盖最新状态。
4. **原子派发与信箱**：`fork` 原子派生受控子流与恢复胶囊；`mailbox` 投递与确认跨流消息。
5. **高频操作合并入口**：在保留全部原子命令的前提下，壳层应提供聚合入口以降低多 AI 日常协作的心智负担——`save` 按证据自动分流收编（新来源）或续写（已存在流的 checkpoint/宿主绑定命中）；`reconcile batch-pack` 一次批量收编多来源并直接产出合并信封；`handoff` 在填写新宿主窗口时合并为"迁移+交棒"单动作。所有聚合入口不得放宽任何原子操作的安全守卫。
6. **批量写入的两阶段守恒**：凡批量提交入口必须先全量校验所有输入（语法、证据一致性、路由结局预演、重复证据去重），任一失败在首次写入前中止；批量入口不得产生"前几条已落库、后几条失败"的半成品状态。仅有预校验不构成原子性：提交阶段必须是引擎级的单一事务——全部收编/续写记录在同一事务中落库，任一提交失败则整批回滚为零写入。打包（pack）阶段作为提交完成后的可重试派生步骤存在；打包失败不得使已完成的收编处于不一致状态，但实现必须在结果中诚实呈现批次推进到了哪个阶段，操作者可凭此直接重试打包。模型自报的 `host_session_id` 是未验证元数据，不参与路由决策；多通道 continuation 证据相互矛盾时必须 fail-closed 而非静默偏袒其一；操作者显式提供的 continuation 证据（如 base anchor）在本 thread 内无法解析时同样必须 fail-closed，不静默降级为无关联的新收编，避免丢失续写意图；仅模型自报的不可信证据解析失败时可以按无证据路径收编，但必须在结果中显式诚实呈现该降级。

## 4.0 两动词交互模型：入与出

面向操作者的壳层顶层只暴露两个动词：**入（`save`）**与**出（`out`）**。收编、续写、收割定位、合并、分裂、续聊全部是内部实现细节，操作者不学习动词表，只表达意图。

1. **入的形状路由**：单份输入按既有证据自动分流（收编/续写/宿主收割）；一次多份输入即批量入，遵守第 6 条批量守恒。路由规则与安全守卫与原子操作完全一致，不因聚合而放宽。
2. **出的形状路由**：`out` 按操作者给出的形状决定语义——
   - 仅指定流（或缺省主流）且不附任务书、不勾选来源集合 → **续聊交棒**：输出 handoff 信封；填写新宿主窗口 ID 时合并为迁移+交棒单动作。
   - 勾选若干来源流 → **合并信封**：等价于对这些来源执行 reconcile pack，冲突确认仪式按形状要求逐项完成。
   - 附一份或多份任务书（每份可含独立工作区/权限边界）→ **分裂 fan-out**：为每份任务书派生一个 worker 流；同时指定流时该流为分裂原点（缺省主流），嵌套分裂的授权与凭证守卫与原子 fork 完全一致。
   - 形状无法唯一确定语义（如同时勾选来源又附任务书且意图不明）时必须 fail-closed 要求操作者澄清，不得猜测。
   - 形状特定参数不得跨形状静默吞没：与所路由形状无关的参数（如迁移专属的目标收割确认、分裂专属的灾备闸要求、续聊专属的目标覆盖）若出现在不适用形状中，必须 fail-closed 拒绝并说明其归属形状，不得静默忽略。
3. **出×N 分裂的原子性**：批量分裂是引擎级单一事务——全部 worker 流共享同一因果父锚点、在同一事务中落库，任一任务书参数无效或提交失败则整批零写入；Release Gate 对整批检查一次，未解除时整批拒绝。分裂不得绕过胶囊的权限边界与预期产物声明。逐份任务书的人类授权凭证必须绑定任务书的完整语义——文本、工作区、权限边界、预期产物的确定性编码——而非仅文本，使签发后任何对安全相关字段的篡改（如剥除权限边界升级为较宽默认）都因哈希失配被拒；该绑定标准与 actAsMain 操作凭证的覆盖范围一致。批量分裂中的 actAsMain 任务书属于服务层内部能力：每份 actAsMain 任务书需要绑定各自 coordinator epoch 偏移的独立操作凭证，该逐份仪式无法压缩进批量入口的单一用户手势，因此 CLI 与 Web 的批量分裂入口必须显式拒绝 actAsMain 任务书并指引改用单fork路径（单 fork 的 actAsMain 仪式为一对一确认，照常开放）；只有编程调用方在为每份任务书独立完成操作签发后才可使用服务层批量 actAsMain。所有信封形态（handoff/fork/reconcile）的附件导出一律是提交后的可重试派生步骤：导出失败必须诚实报告"规范化提交已发生、仅派生导出失败"，并携带足够定位已提交工件的信息，不得让操作者误以为整批未写入而重试制造重复。
4. **安全仪式不降级**：合并的冲突确认、分裂的 Release Gate 与权限边界、续聊的宿主窗口确认，全部不因两动词聚合而消失或减弱；壳层按推断出的动作情境式地要求对应确认，而不是要求操作者预先理解动词背后的机制。
5. **操作者入口能力齐平**：分裂 fan-out 的逐份任务书配置（独立工作区、权限边界、预期产物、grant）必须在 Web 与 CLI 两个操作者入口完整暴露，不得仅存于 API 层；Web 端以逐份动态配置行呈现，CLI 以可重复参数组呈现。Web 壳层信息架构采用左导航右操作布局：左侧为项目/空间/流的分层导航与选择，右侧主区为入/出两个动词的操作面板，操作者始终清楚当前操作的归属流。分层导航在两个入口能力齐平：Web 侧栏的项目/线程列表一键选择（补充而非替换手工 ID 输入，脚本与跨机场景仍需直填），CLI 以只读 list 命令暴露同一命名空间枚举（`thp projects`/`thp threads`/`thp streams`）；导航发现是只读操作，不触碰任何状态，不需要仪式。
6. **纯壳层重构**：两动词入口仅路由到既有已审计原语，全部原子命令与 API 继续保留且行为不变；任何安全语义不得在聚合层重新实现，只能委托。
7. **复合手势（入N → 合成 → 出N 的一键编排）**：壳层应提供把"批量入、合成一个会话、分裂出N"压缩为单一操作者意图的复合编排，逻辑上保持完整因果链（输入确实经合成节点影响派发），且不引入两动词之外的任何新动词。其语义约束为：
   - **纯编排不创新语义**：复合手势仅能按既有原语编排——批量收编、合并落账、批量分裂各自由对应已审计原语执行；任何安全守卫（路由 fail-closed、凭证绑定、Release Gate、权限边界）不得因编排而放宽、跳过或重新实现。
   - **两段式结构与人证位置**：收编本身属 `unverified_import` 的信任语义，无需人证；人证仪式的唯一对象是合并落账（reconcile commit）。因此复合手势自然分为两段——准备段（全量预校验 → 批量入 → 生成合成草稿）与确认段（人证仪式 → 合并落账 → 批量分裂）。准备段完成后输入已诚实落库为收编流，即使操作者放弃确认也不构成不一致：收编本就是入的语义。确认段必须可以凭 pack 标识与任务书独立进入（草稿是确定性函数，无需重跑收编即可重建同一份签署文档），使仪式中断后的重试与"先审草稿后确认"的两遍操作路径不会撞上重复收编校验墙；重复收编被拒时错误必须指引这条确认段直入路径。
   - **机械并集回执的诚实**：无外部 AI 介入时，合成草稿是系统生成的机械并集回执，显式标注"机械并集、未经智力合成"，其 `conflicts` 在结构上为空（机械合并不具备语义冲突判断能力）。草稿不支持自由改写：确认段会重算确定性草稿并与签署原文逐字比对，有偏差即拒绝，确保"未做智力合成"的标注不可被静默篡改；需要自定义综合、取舍或冲突裁决时，走经典两段式 reconcile（打包 → 外部 AI 合成 → 提交）。
   - **全局预校验**：首次写入前必须完成全部输入的可解析性、任务书字段合法性、路由预演与形状合法性校验，任一失败零写入终止；Release Gate 等状态性闸门在确认段执行时照常检查（其状态在编排期间可能变化，不得以预校验结果替代执行时检查）。
   - **草稿确定性与漂移防护**：合成草稿必须是已收编内容与全部任务书的确定性函数；确认段执行前必须重算草稿并与签发时所见比对，内容漂移或收编集变化即 fail-closed 要求重新确认，签名后任何篡改因哈希失配被拒。
   - **分阶段原子性与中断诚实**：三个阶段各自内部原子，但复合手势整体不是单一事务；任一阶段失败或中断必须诚实报告已提交阶段及定位信息（事务/流/合并节点标识），不得让操作者误以为全部未发生或全部已发生。编排不引入新的持久状态：中断后的恢复路径就是既有原语与可观测的谱系状态本身。
   - **人证必须同时覆盖分裂任务书**：复合手势的确认凭证不得只绑定合并草稿——全部任务书的确定性编码（与逐份授权同一 canonical 编码标准，覆盖文本/工作区/权限边界/预期产物/grant）必须作为签署文档的组成部分一并入签；确认段执行前必须 fail-closed 核验实际执行的任务书与签署文档内编码逐份一致，任一不符即拒绝。分裂胶囊自身的逐份信任级仍由原语按自身证据决定，聚合层不得虚标；权威链的可审计性来自 canonical 谱系上经人证的合并回执完整包含派发计划、且分裂因果锚定于合并之后。
   - **多重度矩阵的完整覆盖**：复合手势的输入与输出形状覆盖多源流转场景——输入侧既支持批量文件（入N），也支持线程内既有流集合（不经收编直接机械并集）；输出侧任务书为零时走**多→单**纯合并形状（合并落账即终态，无分裂段），任务书为 N 时走**多→多**。整体分工为：单收编与单流存档由 `入 (save)` 覆盖（`save` 多选文件用于单 AI 分片拼接），多源批量收编由复合手势准备段（`relay prepare`）、`batch-pack` 或 `save` 多收编模式（服务端 `/api/save-batch` 单事务原子提交，任一失败全部零写入，不得逐条独立提交落半成品）覆盖，单→单交棒由 `出·续聊` 覆盖，单→多由 `出·分裂` 覆盖，多→单与多→多由复合手势覆盖。
   - **actAsMain 同边界**：复合手势的分裂段与批量分裂入口同边界——CLI/Web 必须显式拒绝 actAsMain 任务书并指引单 fork 路径。
   - **零冲突仍保留确认**：机械并集虽无语义冲突条目，合并落账的人工确认仍不省略，表现为一次整文确认；凭证始终绑定最终签署的完整草稿内容。
8. **壳层与提示词人话契约（Plain-Language Shell & Prompt Contract）**：壳层（Web UI、CLI `--help`、`README.md`）与打包给外部 AI 的提示词必须让人与 AI 一眼看懂意图与后果，不得因安全严格而堆砌晦涩行话：
   - **对人说人话**：界面标签、按钮、选项、提示语与报错应优先使用日常汉语直述动作与边界（如“保存/导入”、“续聊/迁移/合并/拆分”、“分叉修复”、“支线结案”、“切换主线”、“独立授权”），仅在括号内或排障细节中按需保留规范英文/协议名；通俗化不得削弱任何 fail-closed 守卫、哈希凭证绑定与漂移校验。
   - **对 AI 说清楚**：发给外部 AI 的简报与输出模板必须中性、简洁、直截了当，如实说明当前操作形态（单流续聊、跨流合并、非 Main 目标合并或单流分叉修复），禁止把单流修复写成“合成 Main”；凡服务端硬校验的 JSON 格式约束（如 `pack_envelope_id`、`host_window_epoch`、以及 `partial_items` / `excluded_items` 每条必须带来源 `stream_id:` 前缀）必须在提示词与模板中事先明示，避免 AI 正常回答后在提交阶段被拒。

## 4.1 面向 AI 的压缩谱系 DAG 视图

`reconcile pack`、`handoff pack` 与 `fork` 信封应向接手 AI 渲染按阶段压缩的谱系 DAG（`lineage_dag_locators` 段），而非仅有扁平定位符清单：
1. **阶段合并规则**：同一流上连续、无分叉无合并且宿主窗口未切换的相邻锚点合并为一个阶段块（`anc_first..anc_last`）；分叉点、合并点、宿主窗口迁移处必须切块，保证拓扑与会话文件边界清晰。锚点所属窗口身份优先采信 certified 的 host binding/migration 控制事务，定位符证据仅用于未绑定窗口的补全。
2. **每块必带信息**：`stage_id`（流+锚点范围）、父块拓扑、角色标签、可达性标签（含机器名/指纹/云端 provider）、**证据位置**（verified 本地路径或上传 Blob 路径内联印出；模型未验证路径永不打印、仅保留警告）、`session_file_id`、流级 `locate_marker` 与一句话摘要。所有字段继续走内联转义防 Markdown 注入。
3. **预算折叠是优先级选择而非滚动窗口**：内联块数有上限，超出部分按"当前目标流 > main 路径 > 含云端/上传线索 > 时间"排名保留，被折块折叠为一行并附精确指针；存储层（`lineage.json`/`transcript-index.json`/分片）永远完整，任何久远节点均可由 AI 按指针自行追查，裁剪只决定"什么零成本内联"，从不决定"什么可查"。
4. **与扁平定位符清单的关系**：扁平清单继续保留——它是 superseded 位置追踪、同会话多路径记录与导出来源细节的唯一信封载体，与 DAG 视图互补而非重复。

## 4.2 分派记忆继承下限（Worker Memory Inheritance）

`fork` 与 `relay` fan-out 派生出的 `scoped_worker` 是因果父流/合并节点派生出的工作分身，不是只领一张孤立任务书的外部人。派发信封必须以“尽可能保留”为原则继承 canonical memory：

1. **继承对象以因果为准**：单→多分裂至少继承直接因果父流截至 `source_anchor_id` 的全部已提交 canonical event memory；嵌套 worker 还必须沿已提交 anchor 的跨 lineage `parents` fork 边回溯祖先流记忆，不能因为 worker 自身继续 checkpoint 而只继承当前头锚点所在流。`source_anchor_id` 截止必须是严格的同流 anchor-parent 因果祖先过滤，不得用全局事务排序切片把 divergent sibling branch 的记忆混入；sibling 分叉内容只有经明确 merge/heal input 继承时才可进入。多→多复合手势在合并后分裂时，除合并目标流自身记忆外，还必须继承该合并节点 `input_dependency` 指向的来源流记忆闭包。递归展开必须按流与事件去重；同一 anchor 若同时沿因果 fork 边与 merge-input 边可达，因果身份必须优先，只有无法沿因果 fork 边到达的记忆才标为 merge-input 证据。`partial_items` / `excluded_items` 涉及的记忆不得伪装成已完整并入；这些记忆可作为 untrusted evidence 保留，但 selector 前缀归属的直接 input stream 记忆块必须显式标注 selective evidence / not fully adopted；nested merge-input ancestor chunks 至少由全局 selective boundary section 标明，不得声称逐块精确归属。
2. **禁止固定滚动窗口冒充记忆继承**：不得把“最近 N 条事件”或“每条固定截断若干字符”作为 worker 默认记忆策略。预算允许时必须完整内联事件正文；只有统一宿主预算不足时才允许压缩，且压缩规则必须来自 `completeness-floor-and-host-budget.md` 的同一裁决器。
3. **新近优先、旧块先折**：canonical memory 应按确定性序号/时间分块进入预算裁决；越新的记忆保留优先级越高，越旧的块越先折叠。直接因果父流记忆的保留优先级必须高于 merge-input 证据记忆；merge-input 内部必须在全部输入流之间全局排序、先旧后新折叠。同一 stream 内必须严格服从 canonical `seq`/chunk 顺序，wall-clock `created_at` 不得覆盖 canonical sequence；跨独立 stream 不存在可信因果全序，`created_at` 只能作为不可信的确定性启发式排序键（平局用 `created_at` 文本、event id、stream/anchor/chunk 序号打破），不得被表述为真实因果年龄，也不得赋予证据更高信任。折叠不是删除：必须留下精确事件范围、内容哈希与 `thp peek` / transcript 指针，使 worker 能明确知道自己缺哪段记忆。
4. **合并来源必须透明**：多→多 fan-out 的信封必须分清哪些记忆来自合并目标流、哪些来自各输入来源流；不得把机械并集摘要误写成智力综合，也不得让 worker 误以为 sibling worker 的任务书或结果自动可见。sibling worker 之间默认互不继承，除非任务书、mailbox 或后续 reconcile 显式提供。 atomic fan-out 中同一 `source_anchor_id` 的 sibling worker 必须共享同一 pre-batch 继承快照；实现不得把同一不可变记忆闭包按 worker 数重复收集/扫描。
5. **定位符是补偿不是替代**：`lineage_dag_locators`、扁平 locator 与 `thp peek` 用于追查完整档案，但不能替代 canonical memory 的内联继承。可达性受限（异机、云端、缺失或未 operator-verified）时必须显式标注为记忆缺口，而不是静默等同“已交接”。

## 5. `thp web` 本机临时交互台安全与功能齐平契约

`src/apps/threadpass/shell/web.ts` 基于 Node 内置 `node:http`、内嵌单页与唯一批准的服务端 WebAuthn 验证库 `@simplewebauthn/server` 实现，遵守以下安全边界与齐平要求：
1. **仅监听本机回环**：强制绑定 `127.0.0.1` 随机空闲端口，禁止监听 `0.0.0.0`。
2. **高熵 Token 与请求头校验**：每次启动生成 256-bit 随机会话 Token，强制校验 `Host` 与 `Origin` 防 CSRF 与 DNS Rebinding；前端渲染禁止使用 `innerHTML` 防 XSS。
3. **按需唤起、用完即退**：随终端退出或显式关闭结束，不驻留后台守护进程，不持有独立状态权威。
4. **WebAuthn 真人确认边界**：首次使用须在本机 `localhost` RP 下注册 Passkey；注册与授权断言均要求 `user_verification`，credential public key/counter 存于 `<homeDir>/webauthn-credentials.json` 并加独占 ACL。浏览器不支持 WebAuthn、未注册 Passkey、断言验签失败或 challenge 未 verified 时必须 fail-closed。内部 API 测试可使用显式 `legacy_test` 模式，但生产 CLI 不得启用。
   - WebAuthn 注册与验证使用 `attestationType: none`：它证明“已注册 credential 的持有者完成了 user verification”，**不**声称证明具体 authenticator 硬件型号或平台身份。
   - 首次注册是明确的本机 TOFU（trust-on-first-use）边界；已有 credential 后追加新 Passkey 必须先用既有 Passkey 完成一次绑定 `webauthn_credential_register` 操作的确认挑战；轮换流程是先注册新 credential，再通过本机 shell 的 credential lifecycle 面板用确认挑战吊销旧 credential。丢失所有 Passkey 时，运维恢复路径是删除/重建 `<homeDir>/webauthn-credentials.json` 并重新执行首次注册。
   - credential store 的所有注册/断言 counter 更新与吊销都必须经过 `<homeDir>/webauthn-credentials.json.lock` 跨进程互斥锁和原子 rename 写入；不得直接半增量改写 JSON 文件。过期 registration/confirmation challenge 必须定期修剪且只能一次性消费。
5. **全量功能齐平**：与 `thp` CLI 保持参数级齐平，完整覆盖 `init` / `status` / `adopt` / `save` / `reconcile`（含 `batch-pack` 与 `--heal-divergence`）/ `handoff` / `ingest` / `fork` / `decide` / `abdicate` / `mailbox` / `grant` / `lifecycle` / `recover` / `harvest` / `host` / `native-resume` / `disaster` / `migrate` / `profile` / `sync` / `peek` / `gc` / `device` / `fsck` 及双向 `.md` 完整/分片导入导出；内联脚本中所有 DOM 引用必须可静态解析到已定义元素。Web 治理按钮（分叉修复打包、支线结案、切换主线）必须准确读取嵌套的 `status.thread` 字段，渲染结构化结果并刷新页面状态，禁止 DOM 标签错配或静默吞掉返回结果。

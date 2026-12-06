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
...（正文内嵌套的同类标签与伪系统边界标记均转义为 [escaped_tag] / [escaped_marker]；正文内旧的 [THP_SESSION_BEACON: ...] 声明框转义为 [escaped_beacon_ref: ...]）...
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
6. **批量写入的全有或全无原则**：凡批量提交入口必须先全量校验所有输入（语法、证据一致性、路由预演、重复内容去重），任一失败在首次写入前中止，不留下“前几条已写入、后几条失败”的半成品。提交阶段必须是引擎级的单一事务——全部导入/续写记录在同一事务中写入，任一失败则整批回滚。打包（pack）作为提交后的可重试派生步骤存在；打包失败不影响已提交的数据，结果中须如实标明已完成到哪一步，方便直接重试。模型自报的 `host_session_id` 属于未验证元数据，不参与路由决策；多通道续写证据冲突时 fail-closed；操作者显式指定的续写基线（如 `base_anchor_id`）无法解析时同样 fail-closed，不静默降级为无关联新导入；仅模型自报证据解析失败时可按无证据路径导入，并在结果中如实提示。

## 4.0 两动词交互模型：入与出

面向操作者的壳层顶层只暴露两个主入口：**入（`save`）**与**出（`out`）**。外部导入、续写存档、从本机日志拉取、合并、派发子任务、续聊迁移全部作为内部路由与模式选项，操作者只需表达意图，不必背诵命令表。

1. **「入」的自动分流**：单份输入按既有证据自动分流（新外部对话导入 / 已有流续写 / 从本机日志拉取）；一次导入多份独立文件走批量写入，遵守第 6 条的原子提交原则。聚合入口不放宽任何安全校验。
2. **「出」的模式路由**：`out` 按操作者选定的模式或输入组合决定行为——
   - 仅指定流（默认主线），无来源流、无子任务 → **续聊交棒**：生成交接信封；填写新宿主窗口 ID 时一并完成窗口迁移。
   - 指定来源流、无子任务 → **多流合并**：打包合并信封供外部 AI 综合（或在直接合并模式下生成自动汇总草稿）。
   - 指定一份或多份子任务（每份可独立配置工作区与权限边界）→ **派发子任务（fan-out）**：为每份任务派生一个 worker 流；同时指定流时以该流为起点（默认主线），嵌套派发的授权与凭证校验与单次 `fork` 一致。
   - 参数组合存在歧义时 fail-closed 要求澄清，不猜测意图。
   - 专属参数不跨模式静默忽略：例如迁移专属的 `target-harvested`、派发专属的灾备门禁、续聊专属的目标覆盖，出现在不适用模式中时必须明确拒绝并提示正确用法。
3. **批量派发的原子性**：一次派发多个子任务在引擎内作为单一事务提交——全部 worker 共享同一因果父锚点，任一任务书无效或提交失败则整批零写入；Release Gate 对整批统一检查。逐份任务书的授权凭证必须绑定任务书完整字段（文本、工作区、权限边界、预期产物的规范化编码），防止签发后篡改权限边界。批量派发中的 `actAsMain` 仅作为服务层内部能力开放：每份 `actAsMain` 任务需绑定各自 epoch 偏移的独立操作确认，无法压缩进一次批量点击，因此 CLI 与 Web 的批量入口必须明确拒绝 `actAsMain` 并指引改用单次 `fork`。所有信封的 `.md` 附件导出均为提交后的派生步骤，导出失败须明确提示“提交已完成、仅导出失败”及定位信息，避免误重试造成重复。
4. **安全确认不降级**：合并冲突确认、派发 Release Gate 与权限边界、迁移窗口确认不因入口聚合而弱化；壳层按实际操作情境触发对应确认。
5. **Web 与 CLI 能力齐平**：子任务逐份配置（工作区、权限边界、预期产物、grant）在 Web（动态配置行）与 CLI（可重复参数组）完整对齐。Web 采用左导航、右操作布局：左侧提供项目 / 线程 / 会话流三级导航（一键切换，同时保留手工 ID 输入供脚本或跨机场景使用），右侧为「入 / 出」两张主卡片；CLI 提供对应的只读列表命令（`thp projects` / `thp threads` / `thp streams`），只读查询不触碰状态、无需确认。
6. **纯壳层委托**：顶层入口仅路由到既有已审计原语，所有原子命令与 API 保持兼容；安全语义只在底层原语实现，不在壳层重复造轮子。
7. **直接合并与合并后再派发（`relay` 两步编排）**：壳层支持把“批量导入外部文件（或选择已有流）→ 自动汇总合并 → 可选派发 N 个子任务”压缩为连贯的两步操作，逻辑上保持完整因果链，且不破坏顶层两入口心智：
   - **纯编排、不放宽守卫**：导入、合并提交、批量派发全部委托既有已审计原语，不跳过任何凭证绑定、Release Gate 或权限边界校验。
   - **两步结构与确认位置**：外部导入默认属 `unverified_import`，无需本人签字；本人确认聚焦在合并提交本身。因此流程自然分为准备阶段（全量预校验 → 按需批量导入 → 生成合并草稿）与确认阶段（本人确认 → 合并保存 → 可选派发子任务）。准备阶段完成后导入流已安全保存，放弃确认不会导致状态不一致；确认阶段支持凭 `pack` ID 与同一组任务书直接重进，方便中断后重试或先审草稿再确认，不会撞上重复导入报错（若误重跑导入，报错须指引直接进入确认阶段）。
   - **自动汇总草稿的诚实标注**：无外部 AI 参与时，草稿由系统自动按来源内容拼接汇总，明确标注“机械汇总、未经 AI 语义综合”，结构上不含冲突条目（`conflicts: []`）。草稿确认时不接受自由改写：提交前会重算草稿并逐字比对，有偏差即拒绝，确保标注不被篡改；需要人工或 AI 做内容取舍与冲突裁决时，走经典两步 `reconcile`（打包 → 外部 AI 合成 → 提交回执）。
   - **全局预校验**：首次写入前完成全部输入解析、任务书字段与路由校验，任一失败零写入终止；Release Gate 等动态状态闸门在确认执行时再次实时检查。
   - **草稿确定性与漂移防护**：草稿是已选来源内容与全部任务书的确定性函数；确认执行前重算比对，若上游内容或来源集合已漂移则拒绝并要求重新生成草稿。
   - **分阶段原子性与失败透明**：导入、合并、派发三个阶段各自内部原子，整体不合并为单一跨阶段事务；若后续阶段失败，错误须明确报告已完成阶段与对应事务/流/合并 ID，便于针对性恢复而不重复提交。
   - **一次确认同时覆盖合并与派发计划**：确认凭证不仅绑定合并草稿，还同时绑定嵌入草稿中的全部下游任务书规范化编码（文本、工作区、权限边界、预期产物、grant）；执行前核验实际派发的任务书与签署计划完全一致。各子流胶囊自身的信任级仍由底层原语按实际证据决定。
   - **全场景流转覆盖**：输入侧支持批量外部文件或线程内既有流；输出侧不填子任务即为**多→单**直接合并，填 N 份子任务即为**多→多**合并并派发。整体分工：单条导入与单流存档走「入 (`save`)」，多条独立文件批量导入走 `save` 批量模式（服务端 `/api/save-batch` 单事务原子提交）或 `relay prepare` / `batch-pack`，单→单交棒与迁移走「出·续聊/迁移」，单→多走「出·派发」，多→单与多→多走「出·合并 / 合并并派发」。
   - **`actAsMain` 同边界**：合并并派发与批量派发一致，CLI 与 Web 均明确拒绝 `actAsMain` 并指引改用单次 `fork`。
   - **无冲突仍保留本人确认**：自动汇总虽然没有语义冲突项，合并提交前仍需一次整文确认，凭证始终绑定最终签署的完整草稿。
8. **壳层与提示词人话契约（Plain-Language Shell & Prompt Contract）**：壳层（Web UI、CLI `--help`、`README.md`）与打包给外部 AI 的提示词必须让人与 AI 一眼看懂意图与后果，不得因安全严格而堆砌晦涩行话：
   - **对人说人话**：界面标签、按钮、选项、提示语与报错应优先使用日常汉语直述动作与边界（如“保存/导入”、“续聊/迁移/合并/拆分”、“分叉修复”、“支线结案”、“切换主线”、“独立授权”），仅在括号内或排障细节中按需保留规范英文/协议名；通俗化不得削弱任何 fail-closed 守卫、哈希凭证绑定与漂移校验。
   - **对 AI 说清楚**：发给外部 AI 的简报与输出模板必须中性、简洁、直截了当，如实说明当前操作形态（单流续聊、跨流合并、非 Main 目标合并或单流分叉修复），禁止把单流修复写成“合成 Main”；凡服务端硬校验的 JSON 格式约束（如 `pack_envelope_id`、`host_window_epoch`、以及 `partial_items` / `excluded_items` 每条必须带来源 `stream_id:` 前缀）必须在提示词与模板中事先明示，避免 AI 正常回答后在提交阶段被拒。
   - **高保真提取不偷懒**：5 类面向模型输出的提示词（`adopt-extract`、`checkpoint`、`reconcile`、`handoff`、`fork` worker）必须直白要求保留具体文件路径、符号名、提交哈希、实测数据、踩坑教训（`pitfalls_and_lessons`）与用户禁止项，不堆砌防御套话，也不用“尽量简短 / Concise”诱导模型删减细节；输出接近单轮或单文件上限时主动走多片 JSON 分段（直接聊天提示用户回复 `continue` 续写，导出 `.md` 文件时按 `.part1ofN.md` 顺序分片），绝不为塞进单轮回复而砍事实。

## 4.1 面向 AI 的压缩谱系 DAG 视图

`reconcile pack`、`handoff pack` 与 `fork` 信封应向接手 AI 渲染按阶段压缩的谱系 DAG（`lineage_dag_locators` 段），而非仅有扁平定位符清单：
1. **阶段合并规则**：同一流上连续、无分叉无合并且宿主窗口未切换的相邻锚点合并为一个阶段块（`anc_first..anc_last`）；分叉点、合并点、宿主窗口迁移或活跃 `session_beacon` 切换处必须切块，保证拓扑与会话窗口边界清晰。锚点所属窗口身份按优先级采信：`certified host_binding / host_window_migration` > `locator.session_beacon` > 历史兼容 `locator.host_session_id / session_file_id`。
2. **每块必带信息**：`stage_id`（流+锚点范围）、父块拓扑、角色标签、`session=thp-sid-<32hex>` 裸会话身份（旧流兼容回退 `session_file_id`）、可达性标签（含机器名/指纹/云端 provider）、**证据位置**（verified 本地路径或上传 Blob 路径内联印出；模型未验证路径永不打印、仅保留警告）与一句话摘要。所有字段继续走内联转义防 Markdown 注入，严禁在 DAG 阶段块内输出 `[THP_SESSION_BEACON:` 声明框前缀或上游流 `locate_marker`。
3. **预算折叠是优先级选择而非滚动窗口**：内联块数有上限，超出部分按"当前目标流 > main 路径 > 含云端/上传线索 > 时间"排名保留，被折块折叠为一行并附精确指针；存储层（`lineage.json`/`transcript-index.json`/分片）永远完整，任何久远节点均可由 AI 按指针自行追查，裁剪只决定"什么零成本内联"，从不决定"什么可查"。
4. **与扁平定位符清单的关系**：扁平清单继续保留——它是 superseded 位置追踪、同会话多路径记录与导出来源细节的唯一信封载体，与 DAG 视图互补而非重复。

## 4.2 全链路记忆继承与高保真打包（Handoff / Reconcile / Fork）

不管是拆出去干活的子流（`fork` / `relay` fan-out），还是换新窗口接力的续聊交棒（`handoff pack`）与多源汇总打包（`reconcile pack`），只要账本里已经存下的事件与合并记录，都应该以“尽量全量带过去”为原则，不随意扔掉历史记忆：

1. **按因果链完整继承**：派发子流与子流续聊交棒（`fork` / `relay` / `handoff pack`）不仅携带目标流截至当前或指定 `source_anchor_id` 之前的全部已提交事件，还要沿着已提交锚点的跨流 `parents` 分叉边往上回溯祖先父流记忆，并沿着合并记录的 `input_sources` 递归展开合并来源记忆（若子流自己尚未单独记录合并裁决，续聊包也一并带出父流最近一份合并裁决，避免子流换窗口后忘掉已拍板结论）。同流截止严格按锚点父链回溯，绝不用全局事务先后顺序一刀切而把旁支分叉混进来（旁支内容只有通过显式合并或分叉修复才会并入）。全链路按流与事件去重；同一个锚点如果既能从因果分叉边走到、又能从合并输入边走到，优先按因果父流保留，只有纯合并来源的才标为合并输入证据。只要合并记录包含 `partial_items` 或 `excluded_items`，对应直接输入流的记忆块必须明确标注“仅作背景参考、未全量采信”，外层也单列选择性采信边界，防止下家把未采信内容当成既成决定。
2. **三口统一取消固定滚动窗口**：`fork`、`handoff pack` 与 `reconcile pack` 一律取消“只保留最近 N 条事件”和“固定截断 N 字符”的硬限制；默认尽量把完整正文放进统一预算器，只有总预算不够时才按 `completeness-floor-and-host-budget.md` 的同一规则折叠或裁切。
3. **新近优先、旧块先折**：事件按流内 `seq` 顺序分块进入预算器，绝不用墙上时间 `created_at` 颠倒同一条流内的真实先后顺序。当预算吃紧需要取舍时，先折纯合并输入证据（`priority = 5`；不同独立流之间没有统一因果时钟，`created_at` 只作为确定性排序参考，平局依次按时间字符串、事件 ID、流名、锚点与块号打破，既不代表真实因果先后，也不提升任何信任等级），再折因果祖先记忆与当前/目标流较早历史块（`priority = 4`），尽量保住当前流与各合并源的最新块（`priority = 3`）。任何被折叠的块都不是静默删除，必须留下精确事件起止范围、内容哈希与 `thp peek` / 会话文件指针。
4. **来源透明与同批分叉共享快照**：信封必须分清哪些记忆来自目标/当前流、哪些来自因果父流、哪些来自各合并输入流；不把机械拼合写成 AI 综合裁决，并明确告知子流“同批兄弟分支的任务书和结果不会自动互相可见（需要分享请走任务书、信箱或后续合并）”。一次批量拆分多个子流时，共源兄弟分支共用预先收集好的同一份记忆闭包快照，不按分支个数重复扫盘。
5. **定位符只是查档补充**：谱系 DAG、定位符表与 `thp peek` 用来查完整原档，不能当作默认省略正文的借口；遇到异机、云端、缺失或未经人工核实的日志路径时，必须如实标明不可直读或存在缺口，不假装已经交接到位。

## 4.3 全提示词按需查忆与轻量检索规程（`thp peek` / `thp grep`）

所有向外投喂上下文的交接与派发信封（`handoff pack`、`fork` / `relay` worker、`reconcile pack`；不包含往外提取摘要的 `adopt-extract` 与 `checkpoint`）均应在 `priority = 2`（高于 `priority = 3..5` 事件记忆块，确保预算吃紧出现 `[FOLDED_FOR_BUDGET]` 时指南本身不被最先折叠）附带紧凑的 **`Memory Lookup & Transcript Search Guide`**，教导接手 AI 按以下阶梯补查记忆：

1. **第 1 级（零工具成本优先读内联）**：先完整阅读信封内已附带的决策、`pitfalls_and_lessons`、未折叠事件块与谱系 DAG 摘要；内联足够时禁止盲目扫盘。
2. **第 2 级（统一只读 CLI `thp peek` / `thp grep`）**：
   - 遇 `[FOLDED_FOR_BUDGET]` 占位符时，直接执行占位符给出的 `thp peek --stream <id> --from-event <start> --to-event <end>` 拉取规范事件全文；
   - 按关键词检索时，使用单个轻量只读命令 `thp grep --project <P> --thread <T> [--stream <S> | --session <thp-sid>] --query "<text>" [--max-hits <N>]`（Web 端提供等价只读 `POST /api/grep`，零状态修改、零额外确认步骤）：
     - 查规范已提交记忆（默认或指定 `--stream <S>`）时，在 ThreadPass 规范事件流上做固定字符串大小写不敏感匹配，内部封装 `history/committed/<lineage_id>/*.jsonl` 物理分片（**严禁**在提示词中硬编码不存在的 `streams/*.jsonl` 或底层分片路径），返回带 `stream_id`、`event_id` 与真实 `trust_tier` 的有界片段；
     - 查已核验原生转录或上传归档（指定 `--session <thp-sid>`）时，仅读取对应已核验 `LOCAL_GREPPABLE` / `UPLOADED_TRANSCRIPT_BLOB` 文件（双日志优先读精简 `transcript.jsonl` 再按需核对 `transcript_full.jsonl`），解析对话正文并自动跳过巨型工具输出/base64，返回命中位置前后约 150 字符的上下文片段，且固定标注 `trust_tier = 'untrusted_observation'`。
3. **第 3 级（无 `thp` CLI 时的单文件切片兜底）**：当本机无 `thp` 可执行文件但手头有已核验 `LOCAL_GREPPABLE` / `UPLOADED_TRANSCRIPT_BLOB` 的精确 `path="..."` 时，仅对该单个文件执行有界片段截取——如 `rg -n -i -o -e ".{0,120}<escaped_kw>.{0,120}" "<exact_path>"` 或流式 Node/PowerShell 子串切片；**严禁**使用 `rg -M`（`--max-columns` 会静默丢弃整行超长 `.jsonl` 匹配），严禁全盘扫 `~/.claude` / `~/.codex` / `~/.gemini`、整文件 `cat` 或检索 `[THP_SESSION_BEACON:` 声明框。
4. **第 4 级（跨环境与未验证路径护栏）**：无本地 Shell 的网页/云端窗口，或遇到 `CLOUD_ONLY`、`OTHER_MACHINE`、`LOCAL_FILE_MISSING` 时，明确向用户索要对应 `thp peek` / `thp grep` 输出，禁止脑补缺失原话；标为 `*_UNVERIFIED` 的路径未经用户明确同意严禁打开或检索。

## 5. `thp web` 本机临时交互台安全与功能齐平契约

`src/apps/threadpass/shell/web.ts` 基于 Node 内置 `node:http`、内嵌单页与唯一批准的服务端 WebAuthn 验证库 `@simplewebauthn/server` 实现，遵守以下安全边界与齐平要求：
1. **仅监听本机回环**：强制绑定 `127.0.0.1` 随机空闲端口，禁止监听 `0.0.0.0`。
2. **高熵 Token 与请求头校验**：每次启动生成 256-bit 随机会话 Token，强制校验 `Host` 与 `Origin` 防 CSRF 与 DNS Rebinding；前端渲染禁止使用 `innerHTML` 防 XSS。
3. **按需唤起、用完即退**：随终端退出或显式关闭结束，不驻留后台守护进程，不持有独立状态权威。
4. **WebAuthn 真人确认边界**：首次使用须在本机 `localhost` RP 下注册 Passkey；注册与授权断言均要求 `user_verification`，credential public key/counter 存于 `<homeDir>/webauthn-credentials.json` 并加独占 ACL。浏览器不支持 WebAuthn、未注册 Passkey、断言验签失败或 challenge 未 verified 时必须 fail-closed。内部 API 测试可使用显式 `legacy_test` 模式，但生产 CLI 不得启用。
   - WebAuthn 注册与验证使用 `attestationType: none`：它证明“已注册 credential 的持有者完成了 user verification”，**不**声称证明具体 authenticator 硬件型号或平台身份。
   - 首次注册是明确的本机 TOFU（trust-on-first-use）边界；已有 credential 后追加新 Passkey 必须先用既有 Passkey 完成一次绑定 `webauthn_credential_register` 操作的确认挑战；轮换流程是先注册新 credential，再通过本机 shell 的 credential lifecycle 面板用确认挑战吊销旧 credential。丢失所有 Passkey 时，运维恢复路径是删除/重建 `<homeDir>/webauthn-credentials.json` 并重新执行首次注册。
   - credential store 的所有注册/断言 counter 更新与吊销都必须经过 `<homeDir>/webauthn-credentials.json.lock` 跨进程互斥锁和原子 rename 写入；不得直接半增量改写 JSON 文件。过期 registration/confirmation challenge 必须定期修剪且只能一次性消费。
5. **全量功能齐平**：与 `thp` CLI 保持参数级齐平，完整覆盖 `init` / `status` / `adopt` / `save` / `reconcile`（含 `batch-pack` 与 `--heal-divergence`）/ `handoff` / `ingest` / `fork` / `decide` / `abdicate` / `mailbox` / `grant` / `lifecycle` / `recover` / `harvest` / `host` / `native-resume` / `disaster` / `migrate` / `profile` / `sync` / `peek` / `grep` / `gc` / `device` / `fsck` 及双向 `.md` 完整/分片导入导出；内联脚本中所有 DOM 引用必须可静态解析到已定义元素。Web 治理按钮（分叉修复打包、支线结案、切换主线）必须准确读取嵌套的 `status.thread` 字段，渲染结构化结果并刷新页面状态，禁止 DOM 标签错配或静默吞掉返回结果。

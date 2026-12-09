# 宿主描述符、转录定位与适配器规范

归属层级：`ThreadPass Application Shell`（`src/apps/threadpass/shell/locate.ts`、`src/apps/threadpass/shell/prompts.ts`、`src/apps/threadpass/projections.ts`、`src/apps/threadpass/shell/service.ts`）。
适用范围：定义版本化五维宿主描述符、能力路由与安全降级、四档会话转录定位符来源分级、`thp locate` 会话身份与位置分离协议、网页账号导出切片以及可选原生外挂的准入门禁。

## 1. 五维结构化宿主描述符与能力路由

ThreadPass 以**通用粘贴 Prompt 往返路径**作为所有异构宿主（本地 CLI、桌面 IDE、云端沙盒、网页聊天）的一等默认基线，不把任何单一宿主私有协议当作核心前提。接入特定宿主增强能力时，适配器须显式暴露版本化 `HostDescriptor`：

```ts
export interface HostDescriptor {
  descriptor_version: 'threadpass.hostdesc.1';
  descriptor_id: string;
  identity: {
    host_kind: 'cli' | 'desktop_ide' | 'web_chat' | 'cloud_sandbox' | 'other';
    product: string;
    product_version?: string;
    version_fingerprint_sha256?: string;
    runtime?: string;
  };
  source_capabilities: Array<{
    kind: 'manual_paste' | 'transcript_file_scan' | 'account_export_slice' | 'passive_harvest' | 'sqlite_readonly_copy' | 'framework_hook';
    confidence: 'exact' | 'estimated' | 'unverified';
    constraints?: Record<string, string | number | boolean>;
  }>;
  target_capabilities: {
    manual_prompt_paste: boolean;
    attachment_upload: boolean;
    max_chars_per_turn?: number;
    max_attachment_bytes?: number;
    native_write?: {
      supported: boolean;
      requires_host_version_fingerprint: boolean;
      requires_lock_probe: boolean;
      adapter_contract_version?: string;
    };
  };
  budget_profile: {
    effective_context_budget: number;
    per_turn_input_limit: number;
    budget_confidence: 'exact' | 'estimated' | 'heuristic';
  };
  isolation_lock_profile: {
    machine_scope: 'local' | 'remote' | 'cloud' | 'unknown';
    host_lock_kind: 'none' | 'file_lock' | 'sqlite_writer' | 'process_exclusive' | 'unknown';
    safe_while_host_running: boolean;
    filesystem_visibility: 'local' | 'shared_mount' | 'none' | 'unknown';
  };
  metadata: {
    source: 'bundled_adapter' | 'operator_config' | 'host_self_report' | 'model_report';
    observed_at: string;
    adapter_version: string;
    probe_max_age_ms?: number;
  };
}
```

### 1.1 五维语义

| 维度 | 声明内容 |
| --- | --- |
| **`Identity`** | 宿主类别、产品标识、版本与版本指纹 |
| **`Source Capabilities`** | 支持的读取方式、可信度与约束 |
| **`Target Capabilities`** | 粘贴/附件上限、是否声明 native write 及必要门禁 |
| **`Budget Profile`** | `effective_context_budget`、`per_turn_input_limit` 与 `budget_confidence` |
| **`Isolation & Lock Profile`** | 锁类型、运行态安全性、机器/云隔离边界与文件系统可见性 |

当目标宿主不支持原生写回、客户端版本未通过门禁或检测到宿主进程正在持锁运行时，路由层自动安全回退至通用 Prompt 粘贴/附件路径。

### 1.2 Descriptor 是声明，不是安全证明

`HostDescriptor` 只是适配器或配置对能力的**声明**，永不单独构成安全授权。每次执行增强路径前必须动态复核：

1. 当前宿主版本与 `version_fingerprint_sha256` 是否仍匹配；
2. 宿主进程/数据库/文件锁状态是否仍满足 `isolation_lock_profile`；
3. 路径、账号导出文件和 attachment 限制是否仍可安全访问；
4. 最近一次探测是否过期；过期或无法判断一律按 `unknown`；
5. 对 `native_write`，还必须执行 `host-extensions-and-native-resume.md` 的写前备份、锁冲突、版本门禁与事务验证。

`metadata.source` 决定最高可用信任上限：

| 来源 | 路由处理 |
| --- | --- |
| `bundled_adapter` | 可参与自动路由，但仍需动态探测 |
| `operator_config` | 可参与自动路由；必须显示为操作者配置 |
| `host_self_report` | 仅作提示，不得自动开启 native write 或锁外读取 |
| `model_report` | 只作线索；必须降级为 unverified，不得自动打开路径或提升能力 |

### 1.3 Schema 校验与 fail-closed 规则

描述符解析与路由输入必须满足：

- `descriptor_version` 精确匹配受支持版本；未知版本不得静默按旧版解释；
- 字符串字段不得包含 NUL、其他 C0/C1 控制字符、Unicode 方向控制符或零宽注入字符；
- 路径不得含 `..` 逃逸、绝对路径混淆、UNC/驱动器前缀混用或 symlink 逃逸；任何路径解析必须在允许根目录内做 realpath containment check；
- capability 数组重复、未知枚举、负上限、NaN/Infinity、缺失必填字段、非正 `probe_max_age_ms`、超大或嵌套不可控的 `constraints`、或自矛盾声明（如 `native_write.supported=true` 但无版本/锁门禁）都视为 invalid；
- invalid descriptor 不报错崩溃主流程，而是降级为 `manual_paste` 唯一可用能力并记录原因；
- 宿主或模型伪造“我支持写回/我无锁/我已验证”不生效；只有本机适配器动态探测和操作者授权能提升路由级别。

### 1.4 能力路由决策

路由结果必须是显式结构：`manual_prompt`、`manual_attachment`、`passive_harvest`、`account_export_slice` 或 `native_write_candidate`。决策优先级：

1. 安全门禁失败 → `manual_prompt`；
2. 预算/附件能力不满足当前 envelope → 分片或降级到 manual attachment/prompt；
3. 只读采集可用但写回不可用 → 可 `passive_harvest` 入、manual prompt 出；
4. `native_write_candidate` 只有在 descriptor valid、版本指纹匹配、锁未占用、备份可写、回滚可用且操作者授权时才允许进入写回事务；
5. 任一判断未知都按不可用处理，不得“乐观试用”。

## 2. 宿主会话转录定位符与四档来源分级

`HostTranscriptLocator` 记录某条规范谱系对应的原生宿主转录位置。当前存储格式保留五个 `locator_origin` 枚举，但安全语义上只有四类：**操作者验证、系统提示词转述、模型探测/泛化模型报告、诚实未知**。`model_reported` 是模型来源不明或历史数据无法细分时的保守 fallback，不是比 `model_probed` 更强的独立可信等级。

| `locator_origin` | 来源说明 | 权限与可达性处理 |
| --- | --- | --- |
| `operator_verified` | 本机操作者经 CLI/Web 显式提供，或由本机 `thp locate` 命中标记核验 | **唯一**允许触发本机 `fs.existsSync` 可达性检查与 `host_bindings` 绑定的来源 |
| `system_prompt_provided` | 模型转述宿主系统提示词给出的路径/ID | 标为 `SYSTEM_PROMPT_PATH_UNVERIFIED`，不自动打开或绑定 |
| `model_probed` | 模型声称在本机通过只读工具探测到的路径 | 标为 `MODEL_PROBED_PATH_UNVERIFIED`，不自动打开或绑定 |
| `model_reported` | 模型报告但无法细分来源，或历史兼容数据 | 标为 `MODEL_REPORTED_PATH_UNVERIFIED`，不自动打开或绑定；合并排序低于 `model_probed` |
| `unknown_null` | 纯云端/网页/沙箱等确实无本地路径可读时诚实留空 | 标为 `NO_TRANSCRIPT_FILE / UNKNOWN_NULL` 或 `CLOUD_ONLY` |

- **防越权声明**：模型 JSON 无论如何声明 `operator_verified`，入库解析一律降级为 `model_reported` 并告警。
- **强制机器归属**：每条定位符入库均打上 `recorded_by_machine_fingerprint`、`recorded_by_hostname` 与 `recorded_by_device_id`；操作者提供的输入严格拒绝控制字符与 Markdown 注入换行。

## 3. 三层正交会话身份与唯一信标协议（Session Beacon & `thp locate`）

为彻底解决同流多窗口撞车、DAG 引用误污染、野生会话缺路标，以及换机/换格式导致内容前缀哈希失效的问题，ThreadPass 采用**工作流（Stream）— 会话窗口（Session Beacon）— 原生别名与位置（Native ID & Locator）**三层正交身份模型，并严格限定在应用壳层（`Application Shell`）演进，零改动 `Pure Core` 与 SQLite DDL：

### 3.1 三层正交身份模型与无感红线

| 层级 | 核心标识 | 粒度与不变性 | 职责边界 |
| --- | --- | --- | --- |
| **1. 工作流身份** | `stream_id`（如 `main`、`sub_a`） | ThreadPass 内部逻辑分支 | 一条流可先后由多个 AI 会话窗口接力；一个窗口也可在不同阶段参与多条流（按锚点阶段关联，不强行锁死 1:1）。 |
| **2. 会话实例身份** | `session_beacon`（`thp-sid-<32hex>`） | **单个具体 AI 聊天窗口**；128-bit CSPRNG 随机签发，永久不变 | ThreadPass 主动签发，不从聊天内容计算；跨双日志（`transcript.jsonl` / `transcript_full.jsonl`）、`.md` 导出、异机拷贝与网页重复导出保持同一身份。 |
| **3. 原生别名与物理位置** | `HostTranscriptLocator`（内嵌原生别名 `{ provider, host_kind, account_scope?, native_session_id }` + 物理定位） | 同一会话下 `1..N` 个平台别名与存储位置 | 在 `HostTranscriptLocator` 内直接记录 `{ provider, host_kind, account_scope?, native_session_id }`、`machine_fingerprint` 及磁盘路径、上传切片 Blob 或云端 URL；`account_scope` 为可选脱敏账号/租户域标识，防止跨账号原生 ID 碰撞。 |

- **非授权红线（防过度防御）**：信标只是身份与定位线索，**不是**安全授权凭证；签发、复制、粘贴、扫描、副本归并与克隆消歧全程 **0 额外人工确认弹窗、0 签名/挑战确认步骤**，任何冲突仅诚实标注状态并列候选，绝不阻断 `save` / `adopt` / `ingest` / `reconcile` / `out` 正常流转。

### 3.2 注入语法与三重防串味防线

1. **唯一合法的归属声明框**：仅在发给目标窗口自身粘贴的 Prompt 元数据区输出独立单行（不要求模型理解、复述或维护）：
   - 已有目标流（`handoff` / `reconcile` / `fork` / `checkpoint`）：`[THP_SESSION_BEACON: thp-sid-<32hex> | stream=<stream_id>]`；
   - 尚未建流的野生提取（`prompt adopt-extract`）：`[THP_SESSION_BEACON: thp-sid-<32hex>]`。
2. **引用与列表只印裸 ID**：在谱系 DAG、定位符表、折叠占位符与查忆指南中引用任何窗口时，只印裸 `thp-sid-<32hex>`（严禁附带 `[THP_SESSION_BEACON:` 前缀，也不再在 DAG 中印上游流 `locate_marker`）。
3. **归档脱敏与工具块排除（防查忆自污染）**：`renderNonInstructionFence` 自动将进入历史摘录围栏的任何 `[THP_SESSION_BEACON: thp-sid-...]` 转义为 `[escaped_beacon_ref: thp-sid-...]`；同时日志扫描器严格排除 `tool_call` / `tool_use` / `function_response` 等工具块（包含外层 `role: "user"` 包裹的 `tool_result`），确保接手 AI 读取或搜索旧窗口日志时不会污染自身会话身份。

### 3.3 零旁路台账、签发规则与来源复用

不引入额外 `issued-beacons.jsonl` 旁路台账与独立四态状态机：
- **只读生成不落盘**：`handoff pack`、`reconcile pack`、`prompt adopt-extract`、`prompt checkpoint` 等只读入口按需现场签发/复用 `thp-sid-<32hex>`，仅写入外发 Prompt（以及既有 `emitted-artifacts` 内容哈希表），不修改谱系或旁路文件；用户未发送直接丢弃时库内零幽灵状态。一旦用户粘贴发送，Prompt 自身携带的 `[THP_SESSION_BEACON: thp-sid-<32hex> | stream=<stream_id>]` 写入宿主日志，即使在 `ingest` 前直接运行 `thp locate` 也能凭其中的 `stream=<stream_id>` 直接对号入座。
- **各入口签发与复用规则**：
  - **显式目标信标语义（`--session-beacon`）**：`--session-beacon <thp-sid>` 明确指代**目标 Prompt 对应的会话窗口身份**（而非发起命令的窗口）；批量派发（`fork batch` / `relay`）支持每个 worker 任务书独立指定或各自新签 `sessionBeacon`。
  - **`handoff pack` / `handoff migrate`**：默认签发新 `thp-sid-<32hex>`；传 `--session-beacon` 或 `--reuse-session` 时复用指定/当前流活跃信标；`migrate` 同时关联目标 `host_session_id`。
  - **`fork` / `fork batch` / `relay` 派发**：为每个新建 worker 子流分别签发（或使用任务书显式指定的）独立 `thp-sid-<32hex>` 并嵌入对应 worker Prompt。
  - **`reconcile pack`**：默认签发新 `thp-sid-<32hex>`（或复用 `--session-beacon`）记入 `ReconcilePackManifest.synthesizer_beacon`。
  - **`prompt checkpoint`**：按优先级复用当前窗口信标：显式 `--session-beacon` > 目标流当前活跃定位符的 `session_beacon` > 同线程内匹配 `--host-session-id` 的已绑定 `session_beacon` > 新签补齐；同一窗口先后参与多条流时显式沿用原信标即可。
  - **`prompt adopt-extract`**：顶部注入新签（或显式指定）声明框并在 JSON 模板预填 `"session_beacon": "thp-sid-..."` 供辅助核对。
- **核心不变量与 `locator_origin` 边界**：**签发 ≠ 会话已存在；模型回传（`model_reported`）≠ 已核实绑定；仅纯文本匹配（`raw_text_pattern`）≠ 人类输入证明**。仅当结构化宿主原始日志中真实 `user`/`human` 角色消息（非助手回复、非工具结果、非引用摘录）命中有效声明并结合原生 ID 核验（或操作者显式提供 `--transcript-file`）时，才升级为 `operator_verified`；遇冲突时标为 `AMBIGUOUS_CLONED`。

### 3.4 扫描校验与统一副本/冲突消歧

`thp locate` 扫描本机默认已知目录（`~/.claude/projects`、`~/.codex/sessions`、`~/.codex/archived_sessions`、`~/.gemini`、`~/.grok`）以及 `THREADPASS_TRANSCRIPT_ROOTS` / `--roots` 目录（支持 `~` 展开，跳过 `node_modules` / `.git`，单文件 256 MiB / 总文件数 20,000 上限，1 MiB 分块流式扫描）：

1. **精确跳过自身产物**：命中 `emitted-artifacts` 内容哈希台账的 ThreadPass 自身外发信封与附件直接跳过。
2. **分级声明校验**：
   - 已知结构化日志（Claude Code / Codex / Gemini CLI / Antigravity `.jsonl` 及 ChatGPT / Claude 网页导出 JSON）：仅当独立声明 `[THP_SESSION_BEACON: thp-sid-<32hex>(?:\s*\|\s*stream=[^\]]+)?]` 出现在**真实人类文本输入块**（`role` 为 `user`/`human`，且非 `tool_result` / `tool_use` / `function_response` 等工具块）中时判定为命中（`beacon_match_mode = 'user_turn_verified'`），并提取 `{ provider, host_kind, native_session_id }`；
   - 未知纯文本（`.txt` / `.md`）：仅匹配行首独立声明框 `^\[THP_SESSION_BEACON: thp-sid-[0-9a-f]{32}(?:\s*\|\s*stream=[^\]]+)?\]$`（避免误认 `rg -n` 回显），标 `beacon_match_mode = 'raw_text_pattern'`。
3. **副本合并、多流复用与冲突消歧**：
   - **强证据自动归并副本**：仅当命中同一 `thp-sid` 的定位线索具备相同的 `{ provider, host_kind, account_scope, native_session_id }` 四元组时，才自动归并为同一会话窗口的物理副本（双日志、异机备份、网页重复导出），保留当前机器最可读副本为主路径，其余标 `SUPERSEDED_LOCATION` 或 `COMPANION_VIEW`；
   - **无原生 ID 纯文本绝不自动合并**：仅凭纯文本自开头至声明框末尾的前缀哈希相同，**不能**证明同一窗口（两个独立窗口粘贴同一份初始 Prompt 时前缀完全一致）；无原生 ID 的多份纯文本候选一律并列保留并标 `AMBIGUOUS_CLONED`，绝不静默合并；
   - **不同原生 ID / 不同 `account_scope` → 并列标 `AMBIGUOUS_CLONED`**：同一 `thp-sid` 撞上不同的 `{ provider, host_kind, account_scope, native_session_id }` 时保留全部候选，绝不静默覆盖既有绑定，也不阻断正常 `save` / `adopt` / `out`；
   - **同文件多声明规则**：同一宿主日志内出现**相同 `thp-sid`、不同 `| stream=<S>`** 声明框属于合法的同窗口多流复用，按 `(session_beacon, stream_id)` 分别建立工作流关联，不构成冲突；同一文件内出现**不同 `thp-sid`** 时，除非宿主记录边界与原生 ID 明确分离（如账号级导出 JSON），否则保留歧义标记不盲目归并。
4. **网页账号级导出与旧数据回退**：账号级导出 JSON（如 `conversations.json`）仅抽取命中目标信标（或旧流 `thp-loc-*`）的单条对话，脱敏归档为独立 Blob 并记录原生 `conversation_id`；没有任何新信标的旧流无缝回退扫描 `thp-loc-<20hex>` 与前缀稳定 `sfid_<32hex>`。

## 4. 动态可达性标注与投影

打包 `reconcile` / `handoff` / `fork` 信封时，`formatTranscriptLocatorsSection` 依据当前执行环境的 `machine_fingerprint`、`hostname`、`device_id` 与本地文件存在性动态标注每条定位符状态，并优先按 `session_beacon`（旧记录回退 `session_file_id`）聚合同一会话的多副本位置：
- `LOCAL_GREPPABLE` / `LOCAL_FILE_MISSING` / `OTHER_MACHINE` / `SUPERSEDED_LOCATION` / `COMPANION_VIEW` / `AMBIGUOUS_CLONED`
- `UPLOADED_TRANSCRIPT_BLOB` / `UPLOADED_BLOB_MISSING`
- `CLOUD_ONLY / NO_LOCAL_FILE`
- `SYSTEM_PROMPT_PATH_UNVERIFIED` / `MODEL_PROBED_PATH_UNVERIFIED` / `MODEL_REPORTED_PATH_UNVERIFIED`
- `NO_TRANSCRIPT_FILE / UNKNOWN_NULL` / `NO_TRANSCRIPT_FILE / PLACEHOLDER`

当存在不可在当前机器直接 `grep` 的来源（如云端会话、异机文件或缺失文件）时，信封顶部明确提示当前接手 AI 仅具备部分原始转录可见性，应以规范归档摘要与事件为准。全部定位符同时导出至同空间 `transcript-index.json`，并可由 `thp fsck --rebuild` 完整重建。

## 5. 可选旁路采集与原生写回外挂门禁

本地只读旁路采集与原生写回（`Native Resume`）均为非必需可选外挂，接入时须满足：
1. **只读旁路采集**：遵守“只旁听不插嘴、只读不抢锁、事件驱动低频增量同步”，永不修改宿主私有库或抢占宿主进程锁。
2. **原生写回门禁**：写回前必须通过宿主版本验证、预算预检、运行态锁冲突检测及事务前验证；任一项不满足立即安全回退至通用 Prompt 路径，避免损坏宿主原生会话库。

### 5.1 `HostDescriptor` 与 `HostExtensionDescriptor` 的分工

- `HostDescriptor` 是宿主级、版本化的通用路由声明，回答“这个宿主理论上能怎么读、怎么写、预算多少、隔离边界是什么”。
- `HostExtensionDescriptor` 是具体可选外挂适配器的执行契约，回答“用哪种只读采集源、锁探针、游标、写回原子事务与回滚协议来实现其中一部分能力”。
- 路由层必须先验证 `HostDescriptor`，再选择匹配的外挂描述符；任一字段冲突、版本指纹不吻合、锁/隔离状态未知或外挂 contract 不支持当前宿主时，均 fail-closed 回退 manual prompt/attachment。`HostExtensionDescriptor` 不得反向提升 `HostDescriptor` 中未声明或未动态验证的能力。

以上外挂的完整 `HostExtensionDescriptor`、采集游标、空洞检测、Native Resume 原子写回、备份回滚、并发冲突与 CLI/Web 验收要求见 `docs/specs/host-extensions-and-native-resume.md`；本文只定义宿主描述与能力路由入口。

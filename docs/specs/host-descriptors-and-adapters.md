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

## 3. 会话身份与位置分离（`thp locate` 协议）

为解决云电脑换机、目录迁移、路径变化或跨设备同步导致路径失效的问题，ThreadPass 将“是否同一会话文件”与“当前位于哪台机器哪个路径”彻底解耦：

### 3.1 确定性定位标记

- `transcriptLocateMarker(projectId, threadId, streamId)` 生成按命名空间、空间、谱系隔离的确定性标记：
  `thp-loc-<sha256("threadpass-locate|projectId|threadId|streamId").slice(0, 20)>`。
- `handoff pack` 与 `prompt checkpoint` 自动将该标记与对应 `thp locate` 命令嵌入 Prompt；用户粘贴进宿主窗口后，宿主自身的转录文件必然落盘该标记。

### 3.2 扫描与前缀稳定身份（`session_file_id`）

`thp locate` 扫描本机默认已知目录（`~/.claude/projects`、`~/.codex/sessions`、`~/.codex/archived_sessions`、`~/.gemini`、`~/.grok`）以及 `THREADPASS_TRANSCRIPT_ROOTS` 或 `--roots` 指定的目录（支持 `~` 展开，跳过 `node_modules` / `.git`，受单文件 256 MiB 与扫描数 20,000 上限保护，采用 1 MiB 流式分块读取）：

1. **精确跳过自身产物**：ThreadPass 为每份外发信封、分片与 checkpoint prompt 登记内容哈希台账；`thp locate` 仅跳过与台账哈希精确匹配的文件，不依赖文件头字样等启发式规则，避免误伤开头恰好是粘贴 prompt 的真实转录日志。
2. **前缀稳定 `session_file_id`**：命中首个标记后，对“文件开头至首个标记末尾”的字节前缀计算 SHA-256 派生 `session_file_id`。只要宿主继续向该文件追加后续对话，前缀不变，`session_file_id` 保持恒定（标记恰好跨 1 MiB 读取块边界时同样正确计算）。
3. **跨机器/换路径追踪**：同一 `session_file_id` 在新路径或新机器被重新定位时，追加新的位置观察记录；打包信封时，同一 `session_file_id` 优先展示当前机器可读的最新位置，旧观察诚实标注为 `SUPERSEDED_LOCATION`。
4. **网页 AI 账号级导出切片**：遇到 ChatGPT / Claude.ai 等账号级导出 JSON（包含大量无关对话）时，`thp locate` 仅抽取包含当前流标记的单条对话，经全量流式脱敏后以内容寻址 Blob 归档（以平台对话 ID 作为 `session_file_id`，重新导出后仍识别为同一会话）。

## 4. 动态可达性标注与投影

打包 `reconcile` / `handoff` / `fork` 信封时，`formatTranscriptLocatorsSection` 依据当前执行环境的 `machine_fingerprint`、`hostname`、`device_id` 与本地文件存在性动态标注每条定位符状态：
- `LOCAL_GREPPABLE` / `LOCAL_FILE_MISSING` / `OTHER_MACHINE` / `SUPERSEDED_LOCATION`
- `UPLOADED_TRANSCRIPT_BLOB` / `UPLOADED_BLOB_MISSING`
- `CLOUD_ONLY / NO_LOCAL_FILE`
- `SYSTEM_PROMPT_PATH_UNVERIFIED` / `MODEL_PROBED_PATH_UNVERIFIED` / `MODEL_REPORTED_PATH_UNVERIFIED`
- `NO_TRANSCRIPT_FILE / UNKNOWN_NULL` / `NO_TRANSCRIPT_FILE / PLACEHOLDER`

当存在不可在当前机器直接 `grep` 的来源（如云端会话、异机文件或缺失文件）时，信封顶部明确提示当前接手 AI 仅具备部分原始转录可见性，应以规范归档摘要与事件为准。全部定位符同时导出至同空间 `transcript-index.json`，并可由 `thp fsck --rebuild` 完整重建。

## 5. 可选旁路采集与原生写回外挂门禁

本地只读旁路采集与原生写回（`Native Resume`）均为非必需可选外挂，接入时须满足：
1. **只读旁路采集**：遵守“只旁听不插嘴、只读不抢锁、事件驱动低频增量同步”，永不修改宿主私有库或抢占宿主进程锁。
2. **原生写回门禁**：写回前必须通过宿主版本验证、预算预检、运行态锁冲突检测及事务前验证；任一项不满足立即安全回退至通用 Prompt 路径，绝不损坏宿主原生会话库。

### 5.1 `HostDescriptor` 与 `HostExtensionDescriptor` 的分工

- `HostDescriptor` 是宿主级、版本化的通用路由声明，回答“这个宿主理论上能怎么读、怎么写、预算多少、隔离边界是什么”。
- `HostExtensionDescriptor` 是具体可选外挂适配器的执行契约，回答“用哪种只读采集源、锁探针、游标、写回原子事务与回滚协议来实现其中一部分能力”。
- 路由层必须先验证 `HostDescriptor`，再选择匹配的外挂描述符；任一字段冲突、版本指纹不吻合、锁/隔离状态未知或外挂 contract 不支持当前宿主时，均 fail-closed 回退 manual prompt/attachment。`HostExtensionDescriptor` 不得反向提升 `HostDescriptor` 中未声明或未动态验证的能力。

以上外挂的完整 `HostExtensionDescriptor`、采集游标、空洞检测、Native Resume 原子写回、备份回滚、并发冲突与 CLI/Web 验收要求见 `docs/specs/host-extensions-and-native-resume.md`；本文只定义宿主描述与能力路由入口。

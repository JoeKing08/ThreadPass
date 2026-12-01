# 宿主描述符、转录定位与适配器规范

归属层级：`ThreadPass Application Shell`（`src/apps/threadpass/shell/locate.ts`、`src/apps/threadpass/shell/prompts.ts`、`src/apps/threadpass/projections.ts`、`src/apps/threadpass/shell/service.ts`）。
适用范围：定义五维结构化宿主描述符与能力路由、四档会话转录定位符来源分级、`thp locate` 会话身份与位置分离协议、网页账号导出切片以及可选原生外挂的准入门禁。

## 1. 五维结构化宿主描述符与能力路由

ThreadPass 以**通用粘贴 Prompt 往返路径**作为所有异构宿主（本地 CLI、桌面 IDE、云端沙盒、网页聊天）的一等默认基线，不把任何单一宿主私有协议当作核心前提。接入特定宿主增强能力时，适配器须显式暴露五维 `Host Descriptor`：

| 维度 | 声明内容 |
| --- | --- |
| **`Identity`** | 宿主类别（CLI / 桌面端 / 网页端 / 云端沙盒）、产品标识与探测到的客户端版本 |
| **`Source Capabilities`** | 支持的读取方式（通用粘贴、本地只读文件扫描、账号导出文件切片、只读旁路采集） |
| **`Target Capabilities`** | 单次粘贴上限、附件上传能力与体积上限、是否通过原生写回（`native_write`）与运行态锁冲突检测门禁 |
| **`Budget Profile`** | `effective_context_budget`、`per_turn_input_limit` 与 `budget_confidence` |
| **`Isolation & Lock Profile`** | 宿主是否持有本地文件/数据库排他锁、所在机器/云端隔离边界及本机文件系统可见性 |

当目标宿主不支持原生写回、客户端版本未通过门禁或检测到宿主进程正在持锁运行时，路由层自动安全回退至通用 Prompt 粘贴/附件路径。

## 2. 宿主会话转录定位符与四档来源分级

`HostTranscriptLocator` 记录某条规范谱系对应的原生宿主转录位置，按路径可信度严格分为四档（兼容历史别名 `model_reported`）：

| `locator_origin` | 来源说明 | 权限与可达性处理 |
| --- | --- | --- |
| `operator_verified` | 本机操作者经 CLI/Web 显式提供，或由本机 `thp locate` 命中标记核验 | **唯一**允许触发本机 `fs.existsSync` 可达性检查与 `host_bindings` 绑定的来源 |
| `system_prompt_provided` | 模型转述宿主系统提示词给出的路径/ID | 标为 `SYSTEM_PROMPT_PATH_UNVERIFIED`，不自动打开或绑定 |
| `model_probed` | 模型声称在本机通过只读工具探测到的路径 | 标为 `MODEL_PROBED_PATH_UNVERIFIED`，不自动打开或绑定 |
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

以上外挂的完整 `HostExtensionDescriptor`、采集游标、空洞检测、Native Resume 原子写回、备份回滚、并发冲突与 CLI/Web 验收要求见 `docs/specs/host-extensions-and-native-resume.md`；本文只定义宿主描述与能力路由入口。

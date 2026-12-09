# 信息完整性下限与宿主预算分片规范

归属层级：`ThreadPass Application Shell`（`src/apps/threadpass/shell/budget.ts`、`src/apps/threadpass/shell/prompts.ts`）。
适用范围：定义交接信封的五要素完整性下限、保守跨分词器计量、双层宿主预算裁决优先级、确定性折叠与去重策略以及安全 XML 分片协议。

## 1. 五要素完整性下限（Five-Element Completeness Floor）

任意有效交接信封（`handoff pack` / `reconcile pack` / `fork`）在进入目标宿主前，必须完整包含五项核心要素（对应 `priority = 1` 不可丢弃段）：

1. **当前角色简报与连续性等级**：`Current Role Briefing`（`thread_id`、`stream_id`、`working_role`、`task_goal`、`expected_output_format`）及显式标注的 `continuity_level`（`Native Resume` / `Prompt Reconstruction` / `Evidence Recovery`）。
2. **谱系锚点与阶段摘要**：当前 `stream_id @ anchor_id` 及最新核准摘要（`summary`）。
3. **近期错误与阻断项**：近期未解决的工具错误（`tool_result` 中 `is_error = true`）与显式冲突清单（单条超长报错在核心底线段展示有界预览并指向下方完整事件记忆块，不靠固定字数硬截断丢弃正文）。
4. **工作区状态与漂移告警**：`WorkspaceManifest` 摘要（`workspace_kind`、`vcs`、`branch`、`head_commit`、脏文件/未跟踪文件数量及跨工作区漂移提示）。
5. **输出契约与追踪标记**：要求模型回传的 JSON 结构模板、活跃窗口 `host_window_epoch`（如有）及当前窗口唯一会话信标 `[THP_SESSION_BEACON: thp-sid-<32hex> | stream=<stream_id>]`（兼容旧流 `thp-loc-<20hex>`）。

## 2. 三尺度计量与保守 Token 估算

每份打包结果 `PackedEnvelopeResult` 同时记录三项指标：
- `utf8_bytes`：精确 UTF-8 字节数；
- 字符长度：用于按单次粘贴上限切分；
- `estimated_tokens`：由 `estimateConservativeTokens(text)` 计算的保守跨分词器估算值：

```text
estimated_tokens = ceil(cjk_chars * 1.6 + non_cjk_chars * 0.4 + 32)
```

同时在 `HostBudgetSpec` 中显式声明 `budget_confidence`（`exact` / `estimated` / `heuristic`），默认配置 `DEFAULT_HOST_BUDGET` 为：
- `effective_context_budget`: `120_000`
- `per_turn_input_limit`: `24_000`
- `budget_confidence`: `'heuristic'`
- `supports_attachments`: `true`

## 3. 双层预算模型与刚性裁决优先级

系统区分两层互相独立的上限：
- **总有效上下文预算（`effective_context_budget`）**：目标宿主单会话窗口可安全承载的总量上限。
- **单次输入上限（`per_turn_input_limit`）**：用户单次粘贴或单附件可提交的长度上限。

**裁决优先级：`effective_context_budget > 完整性下限 > 详细历史原文`**

1. **内容去重**：按各段 `content_hash` 去重，重复段记录至 `deduplicated_sections`，避免同一上下文反复占用预算。
2. **按优先级确定性折叠**：当总长度超出 `effective_context_budget` 时，按 `priority` 从低到高（`5 → 4 → 3 → 2`）依次将详细段落折叠为紧凑指针引用（`pointer_ref`，提示可通过 `thp peek` / `thp grep` 或索引文件查阅），并将被折叠段名记入 `folded_sections`。低优先级记忆/历史段必须先折叠；`memory_lookup_guide` 置于 `priority = 2`，确保折叠出现时查忆指南仍优先保留不被折走；只有低优先级段折完仍超预算时，才允许裁切或折叠较高优先级段，禁止为了保留低优先级全文而牺牲较新/较高优先级记忆。
3. **底线拒收（`fail-closed`）**：`priority = 1` 的核心要素段永不静默截断；若仅保留 `priority = 1` 仍超出 `effective_context_budget`，直接抛出 `BudgetExceededError`。
4. **分片不绕过总预算**：当总长度符合 `effective_context_budget`、但超过 `per_turn_input_limit` 时，才触发多片拆分；分片只解决单次输入限制，不通过分片绕过总窗口上限。
5. **三类交接出口统一取消固定滚动窗口**：无论续聊交棒（`handoff pack`）、多源合并（`reconcile pack`）还是派发子流（`fork` / `relay`），相关流及因果祖先/合并输入的已提交事件都必须先按完整正文分块进入统一预算器；禁止把“只保留最近 8 条事件”或“每条固定截断若干字符”当作默认策略。只有总长度超出 `effective_context_budget` 时，才由本文件的统一预算器按优先级折叠或裁切，并保留精确范围、哈希与指针。
6. **新近优先、旧块先折、留清指针**：事件按流内序号（`seq`）顺序切分为确定性记忆块；预算吃紧时先折合并来源证据（`priority = 5`），再折因果祖先与较早历史块（`priority = 4`），最后才动当前流或各合并源的最新事件块（`priority = 3`）；被折叠块必须留下流名、事件起止范围、内容哈希与 `thp peek` / 会话文件指针。`thp peek` 与 Web `/api/peek` 均支持 `fromEventId` / `toEventId`（CLI 为 `--from-event` / `--to-event`）闭区间精确补查（缺失或倒置时报错），折叠占位符直接给出对应恢复命令；定位符和 `thp peek` 是补查通道，不能拿来当默认省略正文的理由。
7. **核心摘要有界性**：进入 `priority = 1` 核心简报或 `task_goal` 的 anchor summary 按确定性字符上界（核心底线段 `4000` 字符、`task_goal` `1200` 字符）截断并附原文 SHA-256 与 `SUMMARY_TRUNCATED_IN_CORE_FLOOR` 标记，防止单个异常超长摘要把交接永远卡死在 `BudgetExceededError`。

## 4. 安全分片协议与 `.md` 附件导出

### 4.1 行感知、代理对安全与 XML 围栏闭合

- 切分点通过 `safeSurrogateSliceEnd` 避开 UTF-16 代理对中间（防止拆断中文/Emoji 字符），并优先在换行边界切分。
- 若切分点恰好落在 `<archived_reference_xxxxxxxx>` 非指令围栏内部，分片器在当前片末尾显式闭合该标签，并在下一片开头以相同属性重新打开，确保每一片都是结构自洽的合法围栏块。
- 每片包裹在 `<handoff_chunk envelope_id="..." part="i/N" part_sha256="...">` 中，并附带分片接收协议说明（前 `N-1` 片提示模型仅回复简短确认等待收齐，最后一片开始正式执行）。

### 4.2 双向分片方向与附件形态

- **发往模型（ThreadPass → 模型）**：由 ThreadPass 依据 `per_turn_input_limit` 决定是否分片。CLI 支持 `--limit <chars>`、`--attachment`（单份完整 `.md`）与 `--attachment-parts`（按片输出 `*.part01ofNN.md`）；`thp web` 提供同等的一键导出完整 `.md`、批量或逐片导出分片 `.md`。
- **回传落盘（模型 → ThreadPass）**：是否分片由模型依据自身单轮输出上限自行决定，按 `part_group_id` / `part_index` / `total_parts` / `is_final` 输出完整独立 JSON 片段，由 `assembleMultipartObjects` 统一拼装。
- **内联定位符上限**：信封中内联展示的 `HostTranscriptLocator` 默认上限为 `MAX_INLINE_TRANSCRIPT_LOCATORS = 12` 条（优先保留最新记录与云端/上传副本线索），超出部分统一指向同空间 `transcript-index.json`，防止定位清单撑爆窗口。

## 5. 模型输出侧高保真打包契约（防偷懒缩水）

为了达到主流本地编程助手压缩后“换窗口也能无缝续作”的效果，发给模型提取或输出的全部 5 类提示词（`adopt-extract`、`checkpoint`、`reconcile`、`handoff`、`fork` worker）必须遵守高保真压缩规范：

1. **宁全勿短**：提示词应明确要求高密度、完整还原上下文，禁止使用“简明概括”“尽量简短（Concise）”之类措辞诱导模型删减技术细节。
2. **必留信息维度**：模型输出须尽量完整留住以下要素——
   - 问题背景与当前状态（显式区分已完成与未完成）；
   - 已拍板决定与原因（避免下个窗口重复争论）；
   - **踩过的坑、定位到的根因与已排除方案（`pitfalls_and_lessons`，防止下家再走弯路）**；
   - 精确的文件路径、符号名、提交 SHA、命令参数与实测数值；
   - 用户原话约束、验收标准与**明确禁止项（不准做什么）**；
   - 近期关键对话轮次、剩余待办、硬阻塞与未解决报错。
3. **多源合并不磨平细节**：整理多源 `reconcile` 回执时，禁止为了省字数把上游具体条目揉成空泛套话；尚未实测的假设须继续标为待核实。
4. **写不下就主动分片，不删细节**：当输出接近模型单轮回复或单文件写入上限时，优先按 `part_group_id` / `part_index` / `total_parts` / `is_final` 拆成多片完整 JSON 输出，不得为了塞进单轮回复而砍掉关键事实——直接聊天回复时逐轮发片并提示用户回复 `continue`，导出为 `.md` 文件时按 `.part1ofN.md`、`.part2ofN.md` 顺序分片输出。

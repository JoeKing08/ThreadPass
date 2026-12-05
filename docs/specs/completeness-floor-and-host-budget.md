# 信息完整性下限与宿主预算分片规范

归属层级：`ThreadPass Application Shell`（`src/apps/threadpass/shell/budget.ts`、`src/apps/threadpass/shell/prompts.ts`）。
适用范围：定义交接信封的五要素完整性下限、保守跨分词器计量、双层宿主预算裁决优先级、确定性折叠与去重策略以及安全 XML 分片协议。

## 1. 五要素完整性下限（Five-Element Completeness Floor）

任意有效交接信封（`handoff pack` / `reconcile pack` / `fork`）在进入目标宿主前，必须完整包含五项核心要素（对应 `priority = 1` 不可丢弃段）：

1. **当前角色简报与连续性等级**：`Current Role Briefing`（`thread_id`、`stream_id`、`working_role`、`task_goal`、`expected_output_format`）及显式标注的 `continuity_level`（`Native Resume` / `Prompt Reconstruction` / `Evidence Recovery`）。
2. **谱系锚点与阶段摘要**：当前 `stream_id @ anchor_id` 及最新核准摘要（`summary`）。
3. **近期错误与阻断项**：近期未解决的工具错误（`tool_result` 中 `is_error = true`）与显式冲突清单。
4. **工作区状态与漂移告警**：`WorkspaceManifest` 摘要（`workspace_kind`、`vcs`、`branch`、`head_commit`、脏文件/未跟踪文件数量及跨工作区漂移提示）。
5. **输出契约与追踪标记**：要求模型回传的 JSON 结构模板、活跃窗口 `host_window_epoch`（如有）及会话定位标记 `thp-loc-<20hex>`。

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
2. **按优先级确定性折叠**：当总长度超出 `effective_context_budget` 时，按 `priority` 从低到高（`5 → 4 → 3 → 2`）依次将详细段落折叠为紧凑指针引用（`pointer_ref`，提示可通过 `thp peek` 或索引文件查阅），并将被折叠段名记入 `folded_sections`。低优先级记忆/历史段必须先折叠；只有低优先级段折完仍超预算时，才允许裁切或折叠较高优先级段，禁止为了保留低优先级全文而牺牲较新/较高优先级记忆。
3. **底线拒收（`fail-closed`）**：`priority = 1` 的核心要素段永不静默截断；若仅保留 `priority = 1` 仍超出 `effective_context_budget`，直接抛出 `BudgetExceededError`。
4. **分片不绕过总预算**：当总长度符合 `effective_context_budget`、但超过 `per_turn_input_limit` 时，才触发多片拆分；分片只解决单次输入限制，不通过分片绕过总窗口上限。
5. **分派记忆继承不适用固定滚动窗口**：`fork` / `relay` 派生 worker 时，因果父流及合并输入的 canonical memory 必须先按完整内容进入预算裁决；禁止把“固定最近 N 条”或“每条固定截断若干字符”当作默认记忆策略。确需压缩时，只能由本文件的统一预算器按确定性优先级折叠/裁切，并保留精确范围、哈希与指针。
6. **记忆折叠须新近优先且可审计**：canonical memory 应按确定性序号/时间分块，越旧的分块越早折叠；任何被折叠、裁切或未内联的记忆块都必须在信封中留下可审计的范围、哈希与 `thp peek` / transcript 指针。 locator 与 `thp peek` 是补偿通道，不得反过来成为默认省略记忆的理由。

## 4. 安全分片协议与 `.md` 附件导出

### 4.1 行感知、代理对安全与 XML 围栏闭合

- 切分点通过 `safeSurrogateSliceEnd` 避开 UTF-16 代理对中间（防止拆断中文/Emoji 字符），并优先在换行边界切分。
- 若切分点恰好落在 `<archived_reference_xxxxxxxx>` 非指令围栏内部，分片器在当前片末尾显式闭合该标签，并在下一片开头以相同属性重新打开，确保每一片都是结构自洽的合法围栏块。
- 每片包裹在 `<handoff_chunk envelope_id="..." part="i/N" part_sha256="...">` 中，并附带分片接收协议说明（前 `N-1` 片提示模型仅回复简短确认等待收齐，最后一片开始正式执行）。

### 4.2 双向分片方向与附件形态

- **发往模型（ThreadPass → 模型）**：由 ThreadPass 依据 `per_turn_input_limit` 决定是否分片。CLI 支持 `--limit <chars>`、`--attachment`（单份完整 `.md`）与 `--attachment-parts`（按片输出 `*.part01ofNN.md`）；`thp web` 提供同等的一键导出完整 `.md`、批量或逐片导出分片 `.md`。
- **回传落盘（模型 → ThreadPass）**：是否分片由模型依据自身单轮输出上限自行决定，按 `part_group_id` / `part_index` / `total_parts` / `is_final` 输出完整独立 JSON 片段，由 `assembleMultipartObjects` 统一拼装。
- **内联定位符上限**：信封中内联展示的 `HostTranscriptLocator` 默认上限为 `MAX_INLINE_TRANSCRIPT_LOCATORS = 12` 条（优先保留最新记录与云端/上传副本线索），超出部分统一指向同空间 `transcript-index.json`，防止定位清单撑爆窗口。

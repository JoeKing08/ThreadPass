# 规范中间会话表示（Canonical Session IR）规范

归属层级：`ThreadPass Application Shell`（`src/apps/threadpass/types.ts`、`src/apps/threadpass/registry.ts`、`src/apps/threadpass/shell/ir.ts`、`src/apps/threadpass/shell/workspace.ts`）。
适用范围：定义 ThreadPass 通过 `RecordTypeRegistry` 注册的会话三层记录（`event` / `invocation` / `control`）、多片 JSON 输入重组、三态工作区状态清单、去重指纹与未知块保真规则。

## 1. 三层正交记录模型

为解耦“发生了什么交互”与“单次模型调用实际看到了什么”，会话分片中的每条记录属于以下三类之一（`ThreadPassShardLine`）：

### 1.1 事件记录（`ThreadPassEventRecord`）

每条记录携带 `schema_version`、`kind: 'event'`、`event_id`、`lineage_id`、`seq`、`commit_txn_id`、`trust_tier`、`provenance`、`created_at` 与载荷 `ThreadPassEventPayload`：

| 载荷 `type` | 归属 | 语义与脱敏字段 |
| --- | --- | --- |
| `threadpass:human_message` | `threadpass` | 用户消息（`text`、`attachments?`）；入库前对 `text` 脱敏 |
| `threadpass:assistant_part` | `threadpass` | 模型输出片段（`part_type: 'thinking' \| 'text' \| 'tool_call'`、`text?`、`opaque_signature?`、`call_id?`、`tool_name?`、`args_json?`、`redacted?`）；对 `text` 与 `args_json` 脱敏 |
| `threadpass:tool_result` | `threadpass` | 工具执行结果（`call_id`、`status`、`is_error`、`text?`、`blob_ref?`）；对 `text` 脱敏，超长或二进制转存 Blob |
| `threadpass:coordinator_inject` | `threadpass` | 交棒/派发简报（`handoff_mode`、`continuity_level`、`envelope_hash`、`summary_text`、`conflict_manifest_ref?`）；对 `summary_text` 脱敏 |
| `core:cross_stream_message` | `core` | 跨谱系异步信箱消息（`message_id`、`from_lineage_id`、`from_anchor_id?`、`target_lineage_id`、`text?`、`blob_ref?`） |

### 1.2 调用记录（`InvocationRecord`）

记录单次模型调用的实际输入投影与输出集合：
- `invocation_id`、`lineage_id`、`commit_txn_id`、`invocation_env_ref`；
- `input_refs[]`、`output_refs[]`、`observable_payload_hash?`；
- `input_scope`（`exact` / `inferred` / `partial` / `unobservable`）与 `projection_fidelity`（`exact_observable_payload` / `structured_projection` / `reconstructed` / `unobservable`）；
- `input_projection: InputProjectionSegment[]`，逐段标注 `source_event_id`、`projected_role`、`modality`、`order_index`、`transform`（`verbatim` / `trimmed` / `summarized` / `role_mapped` / `omitted`）及 `omitted_reason?`。

### 1.3 控制记录（`ThreadPassControlRecord`）

在 Core 内置控制类型（`core:anchor`、`core:blob_manifest`、`core:input_dependency_manifest`、`core:provenance_ref`、`core:dispatch_recovery_capsule`、`core:notify_receipt`、`core:session_lifecycle`、`core:recovery_record`、`core:durability_evidence`、`core:unknown`）之外，ThreadPass 经 `THREADPASS_RECORD_TYPES` 注册应用专属控制载荷与 Journal 事件（策略表见 `THREADPASS_CONTROL_POLICIES` 与 `THREADPASS_JOURNAL_POLICIES`）。所有新写入记录在线格式上必须使用全限定 `namespace:type`：

| 控制载荷 `type` | 一致性策略 | 职责 |
| --- | --- | --- |
| `threadpass:workspace_manifest` | `monotonic` | 独立记录工作区状态快照并脱敏路径与远端凭据 |
| `threadpass:host_binding` | `certified`（`owner_lease`） | 登记 `host_session_id` 到规范谱系的初始绑定（`binding_epoch = 0`） |
| `threadpass:transcript_locator` | `monotonic` | 记录宿主原生转录文件路径、`session_beacon`、`account_scope`、机器指纹、上传 Blob 或云端引用并投影至 `transcript-index.json` |
| `threadpass:host_window_migration` | `certified`（`human`，`requires_certificate: true`） | 经人工确认与仲裁证书推进活跃宿主窗口世代并隔离旧窗口 |
| `threadpass:native_write_audit` | `monotonic` | 记录可选 `Native Resume` 原生写回的备份、前后哈希与校验审计 |
| `threadpass:adopted_source_manifest` | `monotonic` | 记录野生收编外部来源集合及其不可变快照 Blob 引用 |
| `threadpass:reconciliation_record` | `certified`（`human`） | 记录多源重协调的输入锚点、采纳/排除列表、冲突裁决与确认证书 |
| `threadpass:baton_handoff` | `monotonic` | 记录跨设备接力接棒提示记录 |

同时 `THREADPASS_RECORD_TYPES` 配套注册应用专属 Journal 事件：`threadpass:adoption_committed`（`provisional` + `human`）、`threadpass:reconciliation_committed`（`certified` + `human`）与 `threadpass:baton_handoff`（`monotonic`），确保 `Pure Core` 与默认 Profile 零 ThreadPass 业务词泄漏。

## 2. 确定性事件 ID 与跨空间去重

- 所有导入事件通过 `deterministicEventId(lineageId, sourceFingerprint)` 生成稳定的 `evt_<24hex>`，保证同一来源重复导入时的幂等去重。
- 去重索引 `event_fingerprints(event_id, namespace_id, space_id, lineage_id)` 区分两种命中：
  - 同空间重入：按幂等或重复野生收编拦截处理；
  - 跨空间命中：触发 `ForeignCanonicalDetectedError`，防止把另一规范流隐式当作外部来源复制。

## 3. 结构化 JSON 提取与多片输入重组（`ir.ts`）

- **提取器（`extractStructuredJsonObjects`）**：支持从模型回复的 Markdown 中按括号平衡与代码围栏隔离提取合法 RFC-8259 JSON 对象，容忍外围解释文字并防止正文内的伪三反引号截断。
- **多片输出重组（`assembleMultipartObjects`）**：当模型单轮输出受限时，允许拆分输出多个独立合法 JSON 片段，每个片段携带 `part_group_id`、`part_index`、`total_parts`（或 `null`）与 `is_final`。
  - 重组器强制校验单组上限（最多 64 片、总计不超过 4 MiB）、片号连续性与 `is_final` 终结完整性；缺片、重复冲突片或未终结组一律抛出 `IncompleteMultipartOutputError`（`fail-closed`）。
  - 直接粘贴、CLI 重复 `--file` 与 Web 多 `.md` 上传共用同一重组管道。
  - 跨片标量身份/定位字段（`source_label`、`session_beacon`、`host_session_id`、`transcript_file_path`、`transcript_path_origin`、`machine_hostname`、`machine_fingerprint`、`cloud_provider`、`remote_uri`、`base_anchor_id`、`host_window_epoch`、`mailbox_ack.batch_id`）必须一致，冲突时抛出 `IncompleteMultipartOutputError`；`host_window_epoch` 若出现则必须是非负整数。
  - `remote_uri` 仅在明确知道云端/远端会话地址时填写，未知时保持 `null`；结构化收编/存档包可选附带 `"session_beacon"`（`thp-sid-<32hex>`）供回传辅助核对，写前统一校验与脱敏。
  - 结构化列表字段以数组为规范形式，兼容单字符串/对象输入。
- **结构化教训与坑点字段（`pitfalls_and_lessons`）**：结构化 `model_authored` 交接与存档包除 `decisions_made`、`files_and_artifacts`、`claimed_user_quotes`、`pending_tasks`、`blockers`、`open_questions`、`tool_errors` 外，还支持 `pitfalls_and_lessons`（兼容别名 `errors_and_pitfalls`），用于留存试错踩坑、已否决方案与根因教训，写入前统一走脱敏；该字段串行化写入 `[STRUCTURED_HANDOFF_STATE]` 的 `Pitfalls & Rejected Approaches` 小节，并登记在 `ADOPT_CONTINUATION_KEYS` 与 `TEMPLATE_PLACEHOLDER_TEXTS` 中，旧版包省略该字段时默认为空数组 `[]` 保持既有兼容性。
- **原始对话兜底（`Evidence Recovery`）**：当输入不包含结构化交棒 JSON（例如直接粘贴原始聊天记录）时，回退到确定性文本切片与角色启发式解析，并诚实标注 `handoff_mode = 'evidence_based'`、`trust_tier = 'unverified_import'`。

## 4. 三态工作区状态清单（`WorkspaceManifest`）

`captureWorkspaceManifest(workspaceDir?)` 在不要求安装 Git 的前提下统一产出三种形态：
1. **`git_repo`（`vcs = 'git'`）**：记录仓库根路径提示、脱敏后的 `remote_url`、当前 `branch`、`head_commit`、`dirty_files`、`untracked_files` 与确定性 `status_hash`，并在 `blind_spots` 中注明未纳入哈希的忽略文件/子模块。
2. **`plain_dir`（`vcs = 'none'`）**：对非 Git 普通目录执行有界遍历（深度上限 2、条目上限 200，跳过 `.git`/`node_modules`/`dist`），记录相对路径与文件大小摘要。
3. **`none`（`vcs = 'none'`）**：纯对话或目录不可达场景（目录缺失时标 `completeness = 'partial'` 并记录盲区）。

默认派生的 `workspace_id` 绑定当前设备 `machine_fingerprint` 与 `realpath` 规范化后的物理根路径：同一设备的符号链接别名不得分裂身份，不同设备上的相同路径也不得碰撞；调用方显式传入 `workspace_id` 时按显式逻辑身份保留。该 v2 派生规则不假装兼容旧纯路径哈希，升级后旧授权/漂移比较按身份变化 fail-closed。

## 5. 未知块保真契约

本地导入时若遇到当前应用未建模的外部宿主结构或扩展块，适配器可显式封装为 `{ type: 'core:unknown', original_type, raw_json, blob_ref? }`，默认 `trust_tier = 'untrusted_unknown'`：归档层完整留存不丢弃，但永不自动作为可信指令投喂给接手模型。该包装只适用于本地导入决策；接收端处理外部已提交 artifact 的未知 Event/Control/Journal 类型时，必须按原 domain/原 wire type 保真，不得自动改写为 `core:unknown`（见 `docs/specs/offline-sync-and-trust-propagation.md` 第 8 章）。

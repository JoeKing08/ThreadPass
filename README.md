# ThreadPass

跨宿主 AI 会话连续性内核与参考应用薄壳（`Pure Core ← Local-Offline Profile ← Application Shell`），支持纯 Node.js（`>= 22.18.0`）跨平台运行；Core/Profile 零第三方运行时依赖，WebAuthn 服务端验证是唯一批准的应用壳依赖例外（Windows / macOS / Linux）。

- **核心概念区分（避免混淆）：**
  - **逻辑主会话（`thp` Main）**：ThreadPass 内核中由 `coordinator_designated`（应用层称 `main_designated`）锚定的唯一权威逻辑主线。**任何时候，任何外部 Agent 框架里的原生会话文件都不是主会话。**
  - **宿主原生会话**：IDE/CLI/Web 里的具体窗口或本地/云端对话记录，只是临时承载逻辑流的工作载体。
  - **当前主 Agent**：此时此刻正在替逻辑主会话值班干活的那一个 AI 实例（哪怕全场只有 1 个 AI，它也只是“当前主 Agent”，换窗口/换模型不换主会话）。
- **宿主会话日志定位、四档来源分级与 OS 机器指纹：** 支持在 `adopt` / `ingest` / `reconcile commit` / `fork` 时按四档路径来源（`operator_verified` / `system_prompt_provided` / `model_probed` / `unknown_null`）记录带可靠 OS 安装级机器指纹（`mach_<12hex>` + `hostname` + `device_id`，跨 `THREADPASS_HOME` 稳定且强制写入 `recorded_by_machine_fingerprint`）的原生会话文件路径（`--transcript-file`）、从 Web 上传并自动脱敏归档会话副本（`--upload-transcript`）或标注纯云端来源（`--cloud-host` / `--host-session-id`）。打包信封时以**阶段压缩 DAG 视图（`lineage_dag_locators`）**按流与会话文件阶段内联路径、`session_file_id`、`thp-loc-...` 定位标记及本机可达性，溢出时指向 `lineage.json` 与 `transcript-index.json`。
- **双端交互闭环与全量功能齐平（`thp` CLI / `thp web`）：** 支持统一粘贴往返闭环，并提供按需唤起、用完即退的本机临时图形壳 `thp web`（仅监听 `127.0.0.1`、高熵会话 Token），与 CLI 保持参数级齐平，提供面向日常协作的两动词顶层入口（**入 `save`** / **出 `out`**），并完整覆盖 `init` / `status` / `adopt` / `reconcile`（含单事务原子 `batch-pack`）/ `handoff` / `ingest` / `fork`（含单事务原子 `batch`）/ `mailbox` / `grant` / `lifecycle` / `recover` / `harvest` / `host` / `native-resume` / `profile` / `sync` / `disaster` / `migrate` / `peek` / `gc` / `device` / `fsck` 全部工作流与运维能力。
- **双向分片（含分片 `.md` 传收）、身份保持与严格确认闭环：** 支持超大 `reconcile pack` / `handoff pack` / `fork` 信封按完整 XML `<archived_reference_...>` 围栏与 `<handoff_chunk>` 分片输出：CLI 支持 `--limit <chars>`、`--attachment`（完整 `.md`）与 `--attachment-parts`（按片输出 `*.part01ofNN.md`），Web 端支持一键导出完整 `.md`、批量或逐片导出分片 `.md`；输入端支持多 `.md` 文件多选/拖放/追加（Web）或重复 `--file`（CLI）并自动拼装对象级多片 JSON（强制携带 `part_group_id`、`part_index`、`is_final`，内置 64 片 / 4 MiB 上限）。`reconcile commit` 强制绑定 `packReconcile` 发布的不可变来源快照（`--pack`），已发布流上的结构化 `ingest` 强制核对 `base_anchor_id` 防过期基线覆盖；`init` / `adopt` / `ingest` / `reconcile` / `fork` / `mailbox` 默认不授予真人授权等级，`human_authority` 与冲突确认（`human_confirmed`）必须经过本机一次性挑战防重放签发（CLI 走交互式 Ed25519 签名，Web 端默认走 WebAuthn Passkey），不采信模型自声明、调用参数或未验证定位符路径。
- **设备级一次性确认凭证防重放：** 已消费确认凭证记录于本机 Thread 库 `consumed_confirmation_nonces` 与设备级 `confirmation-nonces.sqlite`（`BEGIN IMMEDIATE` 原子占位，防并发与跨 Thread / Project 重放）。恢复提示：`fsck --rebuild` 按单个 `thread_id` 执行，若设备级 `confirmation-nonces.sqlite` 丢失，须对相关各个 `thread_id` 分别执行 `fsck --rebuild` 以回填全部历史凭证。

## 三层目录结构

- `src/core/` — **无偏向纯核心（`Pure Core`）**：三层 IR 类型、规范化 JSON 与 SHA-256、抽象端口、CALM 单调/冲突 Journal 投影、`Escrow` 配额与不可逆撤销、因果生命周期投影、三态异步信箱、祖先预分析（不导入 `node:fs` / `node:sqlite` / `node:http` 或上层模块）。
- `src/profile/local-offline/` — **默认离线配置档（`Local-Offline Profile`）**：跨平台独占 ACL（POSIX `0700`/`0600` 与 Windows `icacls`）、硬链接启动探针、`PublishImmutable`（同盘临时文件 + `fsync` + `no-replace` `fs.linkSync`）、`node:sqlite`（`WAL` + `BEGIN IMMEDIATE`）、Ed25519 `trusted_device_keys`、跨块滑动窗口脱敏与出站门禁、5 步事务引擎（证书即提交）、4 步 `fsck` 校验与删库重建（含 `divergent_heads` 检测）。
- `src/apps/threadpass/shell/` — **ThreadPass 应用薄壳（`thp` CLI + `thp web`）**：三层 IR 导入解析、来源信任分级与哈希绑定确认凭证、三态 `Workspace State Manifest`（Git 严格可选）、双层预算与分片投喂、`Current Role Briefing` 身份重框定、`adopt` / `reconcile` / `handoff` / `ingest` / `fork` / `mailbox` / `fsck` 全链路，以及仅监听 `127.0.0.1` 的临时本机交互网页 `thp web`。
- `test/` — 核心状态机、故障注入与 `fsck` 恢复、7-AI 合并与三阶段 `thp web` 端到端测试。

## 环境要求与构建测试

- **Node.js**：`>= 22.18.0`（覆盖 LTS `22.x`、`24.x`、`26.x`）
- **运行时依赖**：受控最小化；唯一批准的 runtime dependency 是 Web 端真人确认所需的 `@simplewebauthn/server`，且不得进入 Core/Profile

```bash
npm install
npm run typecheck
npm run build
npm test
node dist/src/apps/threadpass/shell/cli.js --help
```

## 快速用法（两动词：入 `save` / 出 `out`）

日常操作只有两个入口：**入（`save`）** 把外部对话或进度存入档案，**出（`out`）** 从档案导出续聊包、合并多条流或拆分派发子任务；传参矛盾会直接拦截：

```bash
# 入（save）：导入一个外部 AI 对话（多个 .md 分片直接重复 --file）
node dist/src/apps/threadpass/shell/cli.js save --project ThreadPass --thread main_dev --source ai_1 --file ai_1.part1.md --file ai_1.part2.md

# 出·续聊 / 派发（out）：导出现有流去新窗口续聊，或拆出子任务（合并来源请重复传 --source）
node dist/src/apps/threadpass/shell/cli.js out --project ThreadPass --thread main_dev
node dist/src/apps/threadpass/shell/cli.js out --project ThreadPass --thread main_dev --brief "实现模块 A" --brief "补充测试 B"
node dist/src/apps/threadpass/shell/cli.js out --project ThreadPass --thread main_dev --source s1 --source s2 --target-stream <stream> [--new-target-stream <new_stream>]

# 出·合并与分叉修复（reconcile）：给外部 AI 打包合成 / 单条吸收 / 修复同流分叉头
node dist/src/apps/threadpass/shell/cli.js reconcile pack --project ThreadPass --thread main_dev --sources s1,s2 --target-stream <stream> [--new-target-stream <new_stream>] [--absorb]
node dist/src/apps/threadpass/shell/cli.js reconcile pack --project ThreadPass --thread main_dev --target-stream <divergent_stream> --heal-divergence

# 出·直接汇总并拆活（relay）：支持混入野生 --item 文件与已有 --source 流，单源加 --absorb
node dist/src/apps/threadpass/shell/cli.js relay prepare --project ThreadPass --thread main_dev --source s1,s2 --brief "任务书"
node dist/src/apps/threadpass/shell/cli.js relay commit --project ThreadPass --thread main_dev --pack <env_id> --brief "任务书" --authorize

# 治理动作：标记支线结案（废弃/验收/驳回）或把主线权限切换（禅让）给指定流
node dist/src/apps/threadpass/shell/cli.js decide --project ThreadPass --thread main_dev --decision branch_abandoned --stream <stream> --reason "不再采用" --authorize
node dist/src/apps/threadpass/shell/cli.js abdicate --project ThreadPass --thread main_dev --to <successor_stream> --authorize
```

以下为底层完整流程（7-AI 合并 → 备份回 Main → 拆 Subagent）——`adopt` / `ingest` / `reconcile` / `fork` 是 `save` / `out` 的分解原语，高级场景与脚本化使用：

启动按需本机临时交互台（仅监听 `127.0.0.1`、带一次性高熵 Token、无后台守护进程）：

```bash
node dist/src/apps/threadpass/shell/cli.js web --project ThreadPass --thread main_dev
```

或使用纯 CLI：

```bash
# 1. 初始化项目与 Main（可选 --authorize 需在交互式终端手动确认目标）
node dist/src/apps/threadpass/shell/cli.js init --project ThreadPass --thread main_dev --workspace .

# 2. 复制提取模板并收编外部 AI（亦支持重复 --file 传入多份分片 .md 或直接粘贴原始对话兜底）
node dist/src/apps/threadpass/shell/cli.js prompt adopt-extract --source ai_1
node dist/src/apps/threadpass/shell/cli.js adopt --project ThreadPass --thread main_dev --source ai_1 --file ai_1.part1.md --file ai_1.part2.md --transcript-file /path/to/log.jsonl

# 3. 多源 Reconcile 打包（可按 --limit 切分完整/分片 .md）与回执落盘
node dist/src/apps/threadpass/shell/cli.js reconcile pack --project ThreadPass --thread main_dev --limit 12000 --attachment --attachment-parts
node dist/src/apps/threadpass/shell/cli.js reconcile commit --project ThreadPass --thread main_dev --pack <env_id> --file receipt.json --authorize

# 4. 跨宿主续聊打包与阶段备份回 Main（结构化 checkpoint 强制携带 --base-anchor 或 payload.base_anchor_id）
node dist/src/apps/threadpass/shell/cli.js handoff pack --project ThreadPass --thread main_dev --limit 12000 --attachment --attachment-parts
node dist/src/apps/threadpass/shell/cli.js prompt checkpoint --project ThreadPass --thread main_dev
node dist/src/apps/threadpass/shell/cli.js ingest --project ThreadPass --thread main_dev --stream <main_stream_id> --base-anchor <anchor_id> --file ckpt.json --authorize --workspace .
# 在 AI 所在机器上定位其宿主会话文件：搜索 Prompt 中的 thp-loc-… 标记，命中即登记为 operator_verified 并记录 session_file_id（换机器/换路径后仍识别为同一会话文件）
node dist/src/apps/threadpass/shell/cli.js locate --project ThreadPass --thread main_dev --stream <stream_id> [--roots <dir1>:<dir2>] [--dry-run]
# 网页 AI（ChatGPT / Claude.ai 等）：把账号导出的 zip 解压到 --roots 指向的目录，locate 只会把含标记的那一条对话切出来存成脱敏 blob（以平台对话 ID 作为 session_file_id，重新导出后仍识别为同一会话）

# 5. 原子派发独立 Subagent（同样支持 --limit / --attachment / --attachment-parts）与 Escrow 授权管理
node dist/src/apps/threadpass/shell/cli.js fork --project ThreadPass --thread main_dev --worker sub_a --task "Subtask A" --workspace ./wt-a --attachment-parts
node dist/src/apps/threadpass/shell/cli.js grant issue --project ThreadPass --thread main_dev --grantee sub_a --max-spawns 2

# 6. 只读查阅、设备密钥管理、清理与四步校验重建
node dist/src/apps/threadpass/shell/cli.js peek --project ThreadPass --thread main_dev --stream <main_stream_id>
node dist/src/apps/threadpass/shell/cli.js device show
node dist/src/apps/threadpass/shell/cli.js gc --project ThreadPass --thread main_dev --grace-ms 0
node dist/src/apps/threadpass/shell/cli.js fsck --project ThreadPass --thread main_dev --rebuild
```

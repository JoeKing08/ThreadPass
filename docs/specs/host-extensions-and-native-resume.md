# 宿主旁路采集与 Native Resume 外挂规范

归属层级：`ThreadPass Application Shell` 可选外挂契约；不得进入 `Pure Core` 或默认 `Local-Offline Profile` 的必需路径。
适用范围：定义本地宿主日志旁路采集（harvest）、增量游标、空洞检测、宿主版本/锁门禁、Native Resume 原生写回、备份回滚、失败恢复与 CLI/Web 安全交互。本文补充 `docs/specs/host-descriptors-and-adapters.md` 第 5 节；通用粘贴 Prompt 永远是一等默认路径。

## 1. 设计目标与非目标

目标：

- 在宿主支持且安全许可时，减少手工复制粘贴成本；
- 对本地转录文件/数据库做只读、增量、可恢复的采集；
- 在严格门禁通过时，将规范会话状态写回宿主原生格式以支持原生 resume；
- 任何失败都能安全回退到通用粘贴路径。

非目标：

- 不逆向或绕过宿主认证、加密、DRM、远端权限模型；
- 不抢占宿主数据库写锁，不在宿主进程运行时强行修改其活跃文件；
- 不把外挂采集到的文本自动视为 `human_authority`；
- 不要求所有宿主支持外挂；不支持不是功能缺陷。

## 2. 外挂描述与注册

每个外挂必须注册版本化 `HostExtensionDescriptor`：

```ts
interface HostExtensionDescriptor {
  descriptor_version: string;
  host_kind: string;
  host_product: string;
  supported_versions: Array<{ min?: string; max?: string; fingerprint_rules: string[] }>;
  source_capabilities: Array<'transcript_file_scan' | 'sqlite_readonly_copy' | 'account_export_slice' | 'framework_hook'>;
  target_capabilities: Array<'none' | 'native_resume_write'>;
  lock_profile: {
    kind: 'none' | 'file_lock' | 'sqlite_writer' | 'process_exclusive' | 'unknown';
    probe: string;
    safe_while_host_running: boolean;
  };
  isolation_profile: {
    machine_scope: 'local' | 'remote' | 'cloud';
    requires_operator_confirmation: boolean;
    may_contain_secrets: boolean;
  };
  budget_profile_ref?: string;
  adapter_version: string;
}
```

描述符只声明能力，不证明安全。每次执行前仍须做动态探测、操作者确认和回退决策。描述符解析失败、版本不符或字段缺失时按 `unknown` 处理。`HostExtensionDescriptor` 是某个外挂实现的细化声明；若它与通用 `HostDescriptor` 的 source/target/lock/budget 声明不一致，路由必须取更保守结果，不得用外挂自述覆盖通用描述符的安全门禁。

## 3. 旁路采集（Passive Harvest）

### 3.1 安全红线

1. 只读：不得修改宿主转录文件、索引、数据库或锁文件。
2. 不插嘴：不得向宿主进程注入输入、按键、剪贴板或调试命令。
3. 不抢锁：宿主持排他锁时不得直接打开可被破坏的写路径；必要时先复制快照再只读解析。
4. 低频增量：文件监听/轮询必须有退避与上限，不得形成持续高 CPU/IO 守护。
5. 默认脱敏：采集文本进入 ThreadPass 前与粘贴路径一样经过流式脱敏和出站复核。

### 3.2 采集流程

每次 `thp harvest <host>` 按固定顺序执行：

1. **定位宿主与版本**：读取 Host Descriptor、宿主版本指纹、数据目录与进程状态。
2. **采集快照**：对小文件直接流式读；对 SQLite/多文件存储优先制作一致性快照或只读副本；无法得到一致快照时标 `partial_observation`。
3. **增量游标**：每个 source 维护 `(source_id, cursor_kind, cursor_value, last_seen_sha256, last_observed_size)`。游标只是优化，不是正确性权威；重启后必须能通过内容哈希和事件 fingerprint 幂等去重。游标必须记录本轮实际扫描到的位置而非文件总行数；达到事件上限时未扫描部分必须保留给后续轮次，任何情况下不得跳过未读记录造成永久性数据遗漏。
4. **分页与空洞检测**：按宿主原生分页/行号/时间桶扫描。若页码、sequence 或文件 offset 出现空缺，记录 `harvest_gap`；空洞覆盖范围内的数据不得标 complete。
5. **规范化与入库**：转换为 Canonical Session IR，`verification_method` 通常为 `unverified_text_import` 或宿主结构化能力对应的更可验证方法；信任级默认 `untrusted_observation` / `unverified_import`。
6. **审计输出**：列出新增事件数、重复跳过数、空洞、被脱敏计数与未扫描二进制/附件。

### 3.3 增量正确性

- 事件去重依赖 `event_fingerprints` 与稳定 source fingerprint，不依赖文件路径或游标唯一性。
- 宿主重写/压缩/轮转日志时，优先按 `session_beacon`（`thp-sid-<32hex>`）与带命名空间原生会话 ID 识别同一会话（历史记录回退 `session_file_id` 与内容前缀）；无法识别时创建新 source observation，不得覆盖旧历史。
- 对账号级导出，空洞检测以平台 conversation/message ID 与分页 token 为准；不得把“本次导出不含”解释为“远端已删除”。
- 采集中断后重新执行必须幂等；不得以补扫为由重复追加同一事件。

## 4. Native Resume 原生写回

### 4.1 写回前置门禁

Native Resume 只有全部满足才可执行：

1. `HostExtensionDescriptor.target_capabilities` 明确声明 `native_resume_write`，且对应的通用 `HostDescriptor.target_capabilities.native_write.supported=true`；二者版本指纹、adapter contract 与锁门禁一致并匹配当前宿主；
2. 目标宿主未持有运行态写锁，或描述符声明 `safe_while_host_running = true` 且探针实际通过；
3. 写前预算预检通过，目标宿主能容纳拟写入内容；
4. 已生成规范会话锚点/交接内容，且写回文本通过出站脱敏门禁；
5. 操作者通过绑定规范化操作文本的一次性确认凭证授权；
6. 已创建可回滚备份与写前校验哈希。

任一条件失败必须自动回退到通用粘贴/附件路径，并输出具体原因。

### 4.2 写回事务协议

推荐写回步骤：

1. **Preflight snapshot**：复制目标宿主会话库/文件到 ThreadPass 管理的备份区，记录原始 SHA-256、大小、mtime 与宿主版本指纹。
2. **Dry-run transform**：在备份副本上执行格式转换/插入，验证 schema、外键、索引、长度限制与宿主特有不变量。
3. **Lock admission**：再次探测宿主进程/锁；若状态变化则 abort。
4. **Atomic write**：优先使用宿主支持的事务；文件写入必须使用同盘临时文件 + fsync + atomic rename，禁止半写覆盖。
5. **Post-verify**：重读目标，验证写入记录存在、序列化格式可解析、关键 ID/内容哈希匹配；必要时执行宿主自带的 integrity check。
6. **Commit audit**：写入 ThreadPass control/audit record，绑定输入锚点、目标宿主、写前/写后哈希、备份引用、操作者 proof 与结果。
7. **Rollback on failure**：任一步失败时优先执行宿主安全回滚/备份恢复；若回滚也不确定，明确标记 `native_write_unknown`，提示用户不要继续打开宿主直到人工检查。

### 4.3 并发与冲突

- 写回前后若宿主文件哈希变化，说明宿主或另一进程并发写入；必须 abort 或重新 base，不得覆盖。
- 原生会话 ID 与 ThreadPass `stream_id` 绑定仍受单一活跃窗口规则约束；写回不自动迁移 active host window。
- 同一宿主目标并发两个 Native Resume 操作必须使用本机互斥与目标资源 CAS；跨机器并发不在默认 Profile 内承诺互斥。
- 宿主升级或格式迁移后，旧 descriptor 一律失效，直到重新验证版本指纹。

## 5. 失败矩阵

| 失败 | 行为 |
| --- | --- |
| 宿主版本未知 | 禁止 Native Resume；允许只读 harvest（若只读能力明确）或回退粘贴 |
| 宿主正在运行且锁状态未知 | 禁止写回；harvest 只能读取安全快照 |
| 备份失败 | 禁止写回 |
| dry-run schema 失败 | 禁止写回，保留错误与最小诊断 |
| 写入中途崩溃 | 恢复器先检查临时文件/备份；能确定未完成则回滚，不能确定则标 `native_write_unknown` |
| post-verify 不匹配 | 尝试回滚；无论成功与否都写审计记录并提示人工检查 |
| 脱敏门禁命中 | 不写回，不改出站文本，提示重新脱敏或改用本地-only |

## 6. CLI / Web 交互契约

### 6.1 CLI

建议命令面：

```text
thp harvest --host <descriptor> --stream <id> [--roots <dirs>] [--max-events N]
thp harvest status --host <descriptor> --stream <id>
thp native-resume plan --host <descriptor> --stream <id> --anchor <id>
thp native-resume write --host <descriptor> --stream <id> --anchor <id> --authorize
```

`plan` 只输出规范化操作文本、预算、目标文件、备份策略和风险，不写宿主；`write` 必须要求 `--authorize` 或等价 WebAuthn 确认。

### 6.2 Web

Web 面板必须把外挂操作与普通粘贴路径明确区分：

- harvest 仅显示来源、游标、空洞与新增/重复计数，不自动把宿主日志标为人工权威；
- Native Resume 写回前展示完整规范化操作文本、宿主版本指纹、目标路径、备份位置与回滚策略；
- WebAuthn 确认通过前不得执行 mutation；
- 失败必须提供“回退到复制 Prompt/附件”的一键路径。

## 7. 验收要求

外挂接入至少通过以下测试：

1. 原始宿主文件在 harvest 前后字节完全一致；
2. 中断/重复执行 harvest 不产生重复事件；
3. 分页空洞被显式报告，不误标 complete；
4. 宿主持锁/版本不符时 Native Resume fail-closed；
5. 写回中途故障不会留下半写 JSON/SQLite；
6. post-verify 失败触发回滚或 `native_write_unknown`；
7. 未授权 proof、重放 proof 或操作文本任一字段变化时拒绝写回；
8. 所有失败路径都能回到通用粘贴 Prompt 流程。

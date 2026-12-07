# 脱敏、独占权限、内容寻址 Blob 与离线同步规范

归属层级：`Local-Offline Profile` 安全与存储底盘规范（`src/profile/local-offline/redaction.ts`、`src/profile/local-offline/acl-and-fs.ts`、`src/profile/local-offline/crypto-keys.ts`、`src/profile/local-offline/txn-engine.ts`）。
适用范围：定义入站流式脱敏与出站门禁、跨平台独占文件系统 ACL、不可变硬链接发布、内容寻址 Blob 存储与垃圾回收、设备身份与机器指纹及介质无关离线同步白名单。

## 1. 跨块滑动窗口脱敏与出站门禁

### 1.1 `SlidingWindowRedactor`

所有文本负载与可序列化元数据在进入暂存区之前，必须在内存中完成脱敏，未脱敏明文不落盘：

- **内置凭据模式（`BUILTIN_PATTERNS`）**：覆盖 GitHub PAT（`github_pat_*`、`gh[pousr]_*`）、OpenAI/Anthropic 风格密钥（`sk-*`）、Stripe 密钥、Slack Token、AWS Access Key（`AKIA*`）、Google API Key（`AIza*`）、多行 PEM 私钥块、`Bearer` 令牌以及带引号/无引号的 `kv_secret`（`password` / `api_key` / `secret_key` / `access_token` / `auth_token` 等）。支持追加用户自定义敏感词列表。
- **跨块滑动窗口（`sanitizeStreamChunks`）**：默认 1024 字符分块、至少 256 字符重叠窗口；遇到未闭合的 `-----BEGIN ` 私钥头时暂缓刷出（上限 64 KiB），合并后再执行一次全量接缝二次扫描，防止跨缓冲区边界漏检。
- **URL 凭据剥离（`redactRemoteUrlCredentials`）**：解析远程 Git 或云端 URI 中的内联用户名/密码并替换为 `REDACTED`。
- **递归结构化脱敏**：`LocalOfflineEngine` 对各记录类型调用其注册的 `sanitize(payload, scrub)`，并对锚点附属元数据执行递归字符串字段脱敏 `scrubJsonValue`。

### 1.2 不透明二进制与出站门禁（`assertOutboundEgressSafe`）

- `isOpaqueBinary(bytes)` 抽样前 4 KiB 字节：含 `0x00` 或控制字节占比超 15% 即判为不透明二进制，默认标记 `redaction_status = 'unscannable_binary'`、`isolation_level = 'local_only'`、`sync_policy = 'unscannable_binary'`。
- 所有外发信封或导出文本须经过 `assertOutboundEgressSafe(redactor, text, referencedBlobs)`：
  - 文本命中任何敏感模式时抛出 `EgressBlockedError`（或按策略重新脱敏）。
  - 引用任何 `sync_policy !== 'approved'` 的 Blob 时直接阻断并抛出 `EgressBlockedError`。

## 2. 跨平台独占 ACL 与不可变发布

### 2.1 `ensureExclusiveAcl(targetPath, kind)`

主目录、设备密钥、SQLite 数据库与事务归档均强制收紧为当前用户独占访问：
- **POSIX（Linux / macOS）**：目录 `0o700`，文件 `0o600`。
- **Windows**：通过 `icacls` 移除继承权限（`/inheritance:r`）、仅授予当前登录用户完全控制权（目录 `(OI)(CI)F`，文件 `F`），并将 ThreadPass 自有敏感对象的 Windows object owner 规范化为当前登录用户 SID；否则原 owner 可借隐含 `WRITE_DAC` 控制能力绕过独占 DACL。验证时只接受已证明绑定当前 SID 的 SDDL alias，不得把任意别名主体当作当前用户。

### 2.2 硬链接探针与 `PublishImmutable`

- 启动时通过 `probeHardLinkSupport` 探测目标卷是否支持同盘硬链接。
- `publishImmutable` / `linkPreparedImmutable` 写入流程：
  1. 在目标所在同盘临时位置写入完整字节并执行 `fsync`。
  2. 以 `fs.linkSync(stagingPath, targetPath)` 执行原子无覆盖发布（`no-replace`）。
  3. 若目标已存在（`EEXIST`）：读取已存在文件内容并比对 SHA-256——**哈希一致则视为幂等成功**；**哈希不一致则判定介质损坏或篡改，按 `fail-closed` 抛出错误**，不覆盖已有不可变对象。

## 3. 内容寻址 Blob 存储与垃圾回收（GC）

### 3.1 对象布局与清单

- 所有大块文本、上传的脱敏转录副本、协调快照与差异补丁均以内容 SHA-256 寻址存入 `blobs/objects/<sha256[0:2]>/<sha256>`。
- 每个 Blob 伴随 `BlobManifestEntry`（`sha256`、`byte_length`、`redaction_status`、`isolation_level`、`sync_policy`、`media_type`），写入控制记录 `blob_manifest` 与 `state.sqlite` 的 `blobs_index`。

### 3.2 孤儿回收（`runGc`）

- 仅回收同时满足以下条件的 Blob：① 不被任何已提交事务 Manifest 或存活锚点/胶囊引用；② 不在活跃 `preparing` 租约引用集合内；③ `orphan_since` 超过配置的宽限期（`graceMs`）。
- 永不直接删除活跃 `staging/<txn_id>/` 中的暂存文件（暂存清理由事务完成或崩溃恢复统一管理）。

## 4. 设备身份、受信任密钥与机器指纹

- **设备身份（`loadOrCreateDeviceIdentity`）**：首次启动在 `<homeDir>/device-identity/device-key.json` 生成 Ed25519 密钥对与 `dev_<16hex>` 设备 ID，用于签发 `CommitIntentProof` 与一次性人工确认凭证。
- **带外公钥钉扎（`trusted-device-keys.json`）**：跨设备同步场景下，通过 `pinTrustedDeviceKey` / `updateTrustedDeviceKeyStatus` 管理设备公钥状态（`active` / `retired` / `revoked`）及历史审计白名单 `pinned_txn_ids`；重复钉入不得替换既有设备身份的公钥材料，生命周期只允许 `active -> retired -> revoked` 前向迁移。
- **OS 安装级机器指纹（`resolveMachineFingerprint`）**：基于操作系统安装唯一标识（Windows `MachineGuid`、Linux `/etc/machine-id`、macOS `IOPlatformUUID`；测试可由 `THREADPASS_MACHINE_ID_SEED` 覆写）做单向 SHA-256 截断派生 `mach_<12hex>`，同一物理机跨不同 `THREADPASS_HOME` 保持稳定。

## 5. 介质无关离线同步白名单

`SyncTransportPort.collectSyncableWhitelist(spaceId)` 输出可安全跨设备复制（Git、网盘、移动硬盘、共享目录）的对象集合 `SyncPackageDescriptor`：
- **允许同步（白名单）**：`transactions/committed/*.manifest.json`、`transactions/committed/*.finalized.json`、`history/committed/**`、`coordination/journal/committed/**`，以及 `blobs/objects/**` 中 `sync_policy === 'approved'` 的对象。
- **禁止同步（排除）**：`state.sqlite`（含 `-wal`/`-shm`）、`staging/**`、`device-identity/**`、`confirmation-nonces.sqlite` 及所有 `sync_policy !== 'approved'` 的 Blob。
- 对端拉取不可变分片后，必须执行 `fsck --rebuild` 独立校验签名、清单与依赖闭包并重建本地 `state.sqlite`。

端到端 `SyncPackageManifest`、原子导出/导入、partial transfer、设备信任传播、pinned txn 证据与未知远端类型保真规则见 `docs/specs/offline-sync-and-trust-propagation.md`；本节只定义对象级白名单边界。

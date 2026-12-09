# Shell 层废弃执行方案（§12.2 落地）

状态：待用户拍板。纲领依据：baseline §12。核心事实核查结论：**记忆层（src/memory）对 shell 层零依赖**——import 只触达 core+profile。这决定了废弃不是动词级外科手术而是**整树移除**。

## 1. 精确移除清单

### 1.1 整树删除
- `src/apps/threadpass/shell/` 全部 20 文件（22,678 行）：cli/web/service/ir/prompts/locate/budget/trust/arbiters/harvest/native-resume/disaster-recovery/host-*/migration-drill/operation-auth/core-vocabulary/workspace
  - 注：shell/trust.ts 是信封工作流的来源分级，与 memory/trust.ts（记忆信任推导）是两个东西，后者不动
- `src/apps/` 目录若清空则整目录移除

### 1.2 测试删除（shell 工作流专属）
two-verbs / unified-workflows / relay-composite / relay-shell / web-lifecycle-host-alignment / web-profile-sync-alignment / shell-hardening / bootstrap-7ai-e2e / reconciliation-matrix / host-routing-probe / host-window-migration / transcript-locate / session-beacon-and-grep / dag-prompt-view / profile-cli（shell 动词测试）/ worker-memory（若是 shell 派发测试——复核后定）

### 1.3 测试保留（core/profile/memory 层）
batch-attestation-core / canonical-ir / core-state-machine / fault-injection-and-fsck / degradation-tiers / heterogeneous-conformance / low-latency-directory-profile / online-consensus-profile / shared-log-cloud-object-profile / wavevm-pasm-acceptance / registry-and-format / memory-*（全部 6 个）/ certified-and-batch-atomicity / profile-migration（engine 层迁移——复核后定）

### 1.4 文档
- README.md 全量重写（产品=记忆库，shell 用法章节移除）
- baseline §1/§3.1/§5/§6/§7 的应用层表述按 §12 优先原则标注或精简（core 语义章不动）
- memory-bank-usage.md 升为首要使用文档

## 2. 保留不动的面

`src/core/`（永冻）+ `src/profile/`（含 local-offline/low-latency-directory/online-consensus/shared-log-cloud-object 全部引擎）+ `src/memory/` 全部 + arch-check 机器。CI 矩阵与零依赖约束不变。

## 3. 暴露的缺口（删除前必须补齐）

记忆侧运维工具目前**只有库函数没有 CLI**：
1. **memory 同步 CLI**：exportSyncPackage/importSyncPackage/密钥包裹在 profile+memory 层全是 API，用户手动 sync 需要薄 CLI 包装（`memory-sync export/import`）——黑板模型的多机前提
2. **memory fsck/灾备入口**：engine 有 fsck 机器但记忆 home 无操作入口文档
3. 这两个补齐物归属应用层（src/memory/ 内新增薄文件），core/profile 零改动

## 4. 执行顺序

1. 用户拍板本方案 → 2. 补缺口（sync CLI+文档）→ 3. 整树删除+测试剪枝+文档重写（单批 commit 系列）→ 4. 全套件绿+arch 绿 → 5. 进入十轮对抗

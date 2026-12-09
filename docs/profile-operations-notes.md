# Profile 运维纪律与已知边界（ledger-12 文档化项）

本文档汇总对抗审查系列产出的运维纪律与 API 语义标注，面向操作者与后续真实 backend 实现者。条目均非代码缺陷——是机制使用的纪律边界或刻意的语义声明。

## L3: gcOrphans 与 in-flight 提交的竞争（运维纪律）

shared-log profile 的 `gcOrphans` 按 log 中已 finalize 的 txn 计算对象可达性。提交管道在 intent 入 log 与 finalize 入 log 之间存在窗口：窗口内对象已发布但尚不可达于 GC 的视角。**纪律：不要在对同一 space 可能有进行中提交时运行 gcOrphans**——跨进程/跨设备并发是真实形状（内存模拟件的同步语义内不可达，真实 backend 下成立）。被误收的对象会导致对应 txn 永久 `incomplete_closure`。真实实现的方向是带 grace period 的代际收集（按对象写入时间而非纯可达性），需要 backend 侧时间戳或代际编号支持。

## L11: pid 存活检查与 pid 重用（可用性方向）

local-offline 租约恢复以 `isPidAlive` 判定属主存活性，这是 pid 存活而非身份校验：同一 boot 内 pid 被回收重用后，原属主已死但租约看似仍被持有，合法写者会被误拒（可用性方向，非安全性方向——绝不会因此放行错误写者）。跨重启的 pid 重用由 `boot_epoch` 变更检测正确覆盖。完全缓解需要 pid+进程启动时间绑定（Windows/Linux 机制不同），当前权衡为接受误拒成本：操作者可通过等待租约过期或手动恢复解除。

## L5: cloud profile 查询表面的 cache-only 语义标注

shared-log / online-consensus profile 的以下查询方法目前是**为尚不存在的消费者预备的 API 表面**（唯一现存消费者是测试）：`readShardLines`、`readBlob`、`listJournalEvents`、`collectSyncableWhitelist`。其中 `readShardLines`/`readBlob`/`listJournalEvents` 只读内存中已激活 bundle——重启后的新实例对这些查询返回空结果，这不表示复制态缺失。当真实消费者落地时，应按 `getLineageHead`/`isActivated` 已建立的范式（内存 fast path + 复制态重建）重构。`collectSyncableWhitelist` 同理且需注意其输出语义依赖完整的激活集。

## 迁移与导出纪律

- `exportConsensusArtifacts` 系列对非权威读取 fail-closed（10r2-r8）：quorum 不可用或对象未达到副本阈值时拒绝导出。操作者遇到拒绝时应先愈合复制（恢复成员可达性）而非寻找绕过——绕过的代价是迁移输入静默丢失已提交事务。
- migration import 路径本身不做 sync package 完整性校验——这是声明的调用方纪律边界：先 `verifyRoundTripArtifacts` / 校验来源再 import。

# Memory Sub-Delegation Provenance — 设计文档 v1

状态：DESIGN，未实现。作者：小C。对抗审查：小B（放行前不得动码）。
承接：docs/memory-provenance-trust-design.md v2、charter §11.6 F2 修宪（owner-local 场景
路径一/路径二 scan 时不可区分——写入路径不是密码学可验证事实）。本设计是那个缺口的
验证级修复。

## 1. 问题陈述

charter §11.6 路径二要求提炼产物的信任层级**必须低于**用户直述。v2 tier 机器在联邦
场景承载此区分（外籍设备天然低），但在 owner-local 场景失效：distiller 与用户的
实时写入都由**同一 owner 设备密钥**签名提交，commit_intent_proof 的形状完全相同，
scan 时推导器无任何可验证事实可将二者分开。修宪后的现状是约定级（distilled tag +
检索层降权，依赖 distiller 自律）。约定级的失败模式：distiller 实现 bug、配置漂移、
或被攻击者控制的提炼端点，都能让模型推断物以 owner_self 全帽注入——而这类内容
恰恰是信任语义上最该降权的（二手推理，非用户陈述）。

## 2. 设计目标与约束

- tier 推导依旧**零存储自声明**：全部输入为 scan 时可密码学验证的事实
- 零新密码机器种类（复用 Ed25519 签名验证，无新原语）
- **Pure Core 零改动**；改动面限于 profile 层（txn-engine）与 memory 层
- owner 设备被攻陷=TCB 全失，不在防御范围（沿用 v2 threat model）
- 不破坏既有五档 tier 语义与 downgraded_from 机器

## 3. 关键设计抉择：为什么 payload 内声明路径不可行

最直接的方案——mem:write payload 携带可选 delegation 自声明字段——**被否决**：
声明是自愿的，distiller 省略它即与用户直述不可区分， Enforcement 依旧靠自律，
与约定级 tag 相比毫无验证级进展。自声明只能降权不能维权（downward-only 原则下
添加声明无害），而我们需要的是**不可省略的区分**。

推论（定理形状）：在同一签名密钥下，scan 时区分两个写入路径**信息论上不可能**。
验证级区分的唯一通路是**让两条路径用不同的密钥签名**。这驱动了本设计的核心机制。

## 4. 机制：委托子身份（delegated sub-identity）

### 4.1 委托证书（delegation certificate）

owner 设备签发的 Ed25519 签名证书：

```
interface DelegationCertificate {
  schema_version: 1;
  cert_id: string;                    // delg_*
  delegate_device_id: string;         // 子身份 id（如 distiller 实例）
  delegate_public_key_spki_b64: string;
  owner_device_id: string;
  owner_public_key_spki_b64: string;
  scope: {
    namespaces: string[];             // 如 ['memory']
    operation_kinds: string[];        // 如 ['mem:write', 'mem:update']
    tier_ceiling: MemoryTrustTier;    // 签发时宣告的帽值上限（如 'owner_delegated'）
  };
  issued_at: string;                  // ISO
  expires_at: string | null;          // null = 不过期（不推荐但允许）
  revocation_check: 'trusted-keys-presence';  // v1 唯一支持模式，见 §6
  signature_b64: string;              // owner 设备密钥对以上全部 canonicalJson 的签名
}
```

scan 时验证：owner 签名有效 + owner 公钥匹配 trusted keys 中 active 的 owner 设备 +
scope 覆盖该写入的 operation kind + 未过期。**证书本身随同步包传播**（存放位置见 §7）。

### 4.2 子身份密钥对

distiller 进程持独立 Ed25519 密钥对（delegate_device_id + 私钥）。私钥生成于
distiller 安装/首跑时刻，存于 distiller 自己的 home/配置目录，**不存于 owner 的
密钥树**（物理隔离即语义隔离：owner 设备上不跑 distiller 时该私钥不在场）。

### 4.3 commit 签名覆盖（profile 层改动，core 零改动）

`executeTransaction` 增加可选 `signer_override` 参数：

```
signer_override?: {
  device_id: string;
  private_key_spki_or_seed: ...;      // delegate 私钥
  delegation_cert: DelegationCertificate;
}
```

存在时 commit_intent_proof 以 delegate 密钥签名，signer_device_id=delegate_device_id，
proof 附加 `delegation_cert` 字段（嵌入全证书——cert 是 commit 证据的一部分，
随 finalized cert 天然传播，无需独立分发通道！）。签名形状、nonce、证书格式完全
不变——core 的类型已经是 device-agnostic 的，**这正是 device 粒度签名机器设计的
预期回报：子身份只是另一个"设备"**。

### 4.4 tier 推导扩展

`deriveMemoryTrustTier` 新逻辑（在既有链条最前置检查）：

1. commit proof 无 delegation_cert → 既有逻辑不变（owner_self/human_authority/...）
2. 有 delegation_cert：
   a. 证书签名无效/过期/scope 不覆盖/owner 密钥不匹配 active trusted key →
      **unverified_import**（伪造或失效委托=不可验证导入，向下语义）
   b. 证书有效 → tier = min(按 signer 正常推导, **证书 scope.tier_ceiling**)
   c. signer 与 delegate_device_id 不匹配的混合形状 → unverified_import
      （proof 字段互相矛盾=证据损坏）

### 4.5 新 tier：owner_delegated

TIER_STRENGTH 插入位置：`device_verified < owner_delegated < owner_self`。

帽值建议：owner_delegated 帽 **800**（关键重要性地板 850 之下——distiller 提炼物
永不骑地板，这正是 F2 修宪要的旗舰性质：花生过敏这类致命细节必须来自用户直述
或 operator 仪式才骑地板，模型推断物永不够用）。user 直述 owner_self 帽 1000
不变。downgraded_from 机器免费继承（owner_self 直述被 distiller 覆写→tip 降档
owner_delegated+注解上表面——而且这正是语义正确的：覆写确实降低了信任）。

## 5. 威胁与对抗分析（自捅十刀）

**A1 私钥盗窃=身份盗窃，但爆炸半径受帽值限制。** delegate 私钥泄露后攻击者可以
distiller 身份写任意内容——但全部帽 800 骑不了地板，且 cert 可吊销。与 owner
密钥泄露（TCB 全失）严格分区。这是子身份设计的核心收益：**blast radius 分层**。

**A2 distiller 不用子身份直接用 owner 引擎写怎么办？** 这是配置/实现纪律问题不是
密码学问题——但有一个结构性缓解：distiller 运行在自己进程，其引擎实例用
signer_override 是唯一方便的接入路径；要作弊需要刻意修改 distiller 代码。威胁
模型内（distiller 非对抗方，只是不可信其推理质量）足够。对抗性 distiller 在
owner 设备上=设备已失，出模型。

**A3 证书过期后历史写入的 tier？** 时点事实语义（继承 retire 裁决）：推导用
**写入时刻**有效性——expired_at 与该 revision 的 commit 时间比较，非 scan 时刻。
否则一次过期让全部历史提炼物 retroactively 降档=历史重写。证书有效期信息在 cert
内自带，commit 时间在 commit proof 内——推导输入已在手，零新机器。

**A3b 诚实边界（round-3 裁决补记）：时点比较对抗性 delegate 下不可执行。** commit
时间是**签名者自写**的——过期或被吊销后的对抗性 delegate 可以把 committedAt 回填进
有效期窗，scan 侧无从证伪（offline 账本无可信时间源，这是物理不是实现疏漏）。因此
expires_at/吊销的时点执行只能保护**诚实但逾期的 delegate**（写时拒绝=把静默降档变成
响亮续期提醒，bank.write 已实施），不能构成对抗性 delegate 的屏障。真正的时间锚只有
两条：(1) owner 主动吊销 key 后，scan 侧**新抵达**的写入不再可能混入已 scan 历史
（但迟到的诚实同步与回填攻击不可区分——offline-first 固有）；(2) 人类操作员的
续期/吊销纪律。A4 吊销语义继承同一边界：时点事实保护诚实历史不被 retroactive 降档，
不承诺挡住会回填时间的攻击者。

**A4 吊销语义（revocation_check: 'trusted-keys-presence'）**。v1 简化：吊销=
owner 从 trusted keys 移除/吊销该 delegate 的注册条目（delegate 作为一个特殊
trusted key 条目登记）。时点语义同 A3：写入时刻 delegate 条目 active 则有效。
scan 侧验证需要**历史** trusted-key 状态——现有机器已有 retire 时点事实先例
（L10），照用。诚实边界：吊销不能 retroactive 抹杀已提交内容（immutable），
只能降权未来 scan 的 tier——已注入过的内容无法召回，这是 publish 的固有性质。

**A5 证书嵌入 commit proof 的体积成本。** 每 commit 多 ~500 字节。记忆库写入频率
低，可忽略。嵌入的回报：证书随 finalized cert 天然跨设备传播，sync 机器免费携带，
零新分发通道——这是本设计最便宜的正确性来源。

**A6 跨设备形状。** 设备 B scan 设备 A 上 distiller 的写入：cert 在 commit proof 内
在场，owner 公钥在 trusted keys（跨设备 pin 机器已存在）——验证链完整，tier
正确导出 owner_delegated。联邦场景无新洞。

**A7 多重嵌套委托（distiller 再委托子进程）？** v1 禁止——证书 scope 无再委托
能力位，验证时 delegation_cert 内嵌套的 delegation_cert 视为证据损坏
（unverified_import）。委托链深度=1 是刻意的爆炸半径控制。

**A8 expires_at null 的风险。** 不过期证书=永久爆破半径。建议 distiller 安装流程
默认 90 天+续期仪式，但这是操作纪律非机器强制——诚实记账，不伪造保证。

**A9 与 human_authority 的关系。** delegated 写入可以**同时**携带 operator
confirmation proof 吗？语义上荒谬——operator 仪式确认的是人读的内容，如果内容
经过 distiller 推理再打包，仪式的对象已经不是原始事实。v1 裁决：delegated 写入
的 confirmation proof 被 tier 推导**忽略**（certificate 在场时 delegation 支配），
防止仪式信任被批发洗入提炼物。此裁决需对抗审查确认。

**A10 推导性能。** scan 每 revision 增加一次证书签名验证——per-txn proof cache
已有，证书验证按 cert_id memoize，增量成本可忽略。

## 6. 实施计划（放行后）

1. profile 层：executeTransaction signer_override 参数+commit proof 嵌入 cert
   （txn-engine 改动，core types 仅 CommitIntentProof 增可选字段——这是 type 扩展
   非 core 逻辑改动，若裁决这也算碰 core 则改为 cert 放 payload 证据位）
2. memory 层：trust.ts 推导扩展+owner_delegated tier+TIER_STRENGTH 插入
3. MemoryBank.write/update 增可选 delegation 参数（透传 signer_override）
4. distiller 安装仪式工具：生成子身份密钥对+owner 签发证书+登记 trusted keys
   （CLI 子命令，operator 在场的一次性操作）
5. 测试矩阵：valid delegation 推导 owner_delegated/过期/吊销时点/伪造证书/
   跨设备/骑地板不可能实证/distiller 覆写 owner 直述的 downgrade 注解

## 7. 开放问题（需小B 对抗裁决）

Q1: scope.tier_ceiling 由证书携带是否构成"存储自声明"违反？论证：不是——cert 是
owner 签名的可验证事实，ceiling 是 owner 的意志声明（人授权的最高信任），与记忆
条目的自声明元数据不同类。但反方可论证：ceiling 应该是推导器的常量而非证书字段，
防止 owner 被社工签发高 ceiling 证书。我倾向保留字段（灵活性）+默认模板低值。
Q2: A9 裁决（delegated 写入忽略 ceremony）是否过强？反方：operator 当场确认
distiller 的具体提炼产物是合法的升级路径——仪式对象是该 revision 明文，
内容绑定机器已经保证"确认的就是写入的"。我倾向 A9 维持（仪式 UX 不该发生在
distiller 流水线内），但承认反方论证有力。

## Addendum (r4 containment, implemented in cf8b194-followup)

Probe-empiricized critical escalation: a delegate (or any trusted-active device) could
self-mint a certificate — `owner_device_id` naming itself, `tier_ceiling` claiming
`human_authority` — and scan verification accepted it, because verification checked only
that the issuer key is trusted-active, not that the issuer is the actual authority root.
Any trusted key signs validly; scan has no root-of-authority fact to check against.

Containment (downward-only, implemented):
1. `owner_device_id === delegate_device_id` invalidates the chain — the self-mint shape
   itself is evidence-corrupted.
2. `tier_ceiling` is hard-capped at `owner_delegated` regardless of what the cert claims.
   Delegation is authority REDUCTION, never full transfer; full transfer is key copying
   and must be done as key copying. Consequence: the `--confirm-high-ceiling` escape
   hatch in the init tool mints certs that now derive no higher than owner_delegated —
   the hatch is dead weight and should be removed or re-scoped (open design ruling).

Endorsement ruling (xiaob, implemented): the residual hole is closed by self-rooted
certificate pinning — scan accepts a delegation cert ONLY when a mem:endorse record
embedding its cert_id exists in committed history, signed by the cert's owner key itself
(signer facts derived from the commit-intent proof, never payload self-claims). Minting
the endorsement without the owner key is cryptographically impossible; a self-endorsed
attacker cert delegates only authority the attacker already had (zero incremental grant).
mem:endorse is a new control record type carrying no memory content — never enters recall,
projections or the live bank view. initDelegate commits the endorsement as part of the
ceremony. Residual bounded shape (accepted): a colluding foreign device can inflate its
writes from device_verified (700) to owner_delegated (800) via self-issued certs — capped
below the critical floor, documented honestly.

Earlier residual-hole note preserved below for the record:

Residual hole (open, design-level): a foreign trusted device minting certs naming the
REAL owner as issuer — or itself as issuer for another delegate — still validates at up
to owner_delegated (800). Scan cannot distinguish legit owner-issued certs in transit
from attacker-minted ones, because the ledger records no root-of-authority fact. The
critical floor (850) is unreachable through this path, so blast radius is bounded to
non-floor injection influence — but the correct fix needs a scan-verifiable authority
root fact (design ruling pending).

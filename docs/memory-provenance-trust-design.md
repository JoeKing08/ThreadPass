# Memory Bank Provenance Trust-Tier Binding — Design Proposal (pre-implementation, adversarial review round 1)

Status: DESIGN, not implemented. Author: xiaoC. Reviewer: xiaoB. This document proposes how
memory writes bind into the existing provenance/certificate machinery so that trust tiers are
**verifiable evidence rather than self-claimed strings** — charter §11.5 invariant 7.

## 1. The problem

Memory payloads today carry `importance` and `source` as free-text self-claims. In single-owner
operation the writer is the TCB and self-claim is fine. The moment memory syncs across devices
and agents (the federated cluster the project is aiming at), self-claimed metadata becomes an
attack surface:

- **importance floor-riding**: a low-trust agent writes garbage at `importance: 1000` and rides
  over the user's own critical memories in every injection ranking.
- **source forgery**: `source: 'user-stated'` is one string copy away for any writer; retrieval
  cannot distinguish operator-confirmed facts from agent inferences or adversarial plants.
- **tag pollution**: same shape in the tag dimension (xiaob r2 candidate).

The wrong fix is bolting MORE self-claimed strings on. The right fix: derive trust from what is
already cryptographically verifiable in the system.

## 2. The key insight: memory writes are already witnessed

Every memory mutation is a committed transaction in the `mem_main` lineage. Every committed
transaction in Local-Offline already carries a **commit_intent_proof signed by the committing
device's Ed25519 key**, and the receiver-side `fsck`/import machinery already verifies those
signatures against `trusted_device_keys` (active/retired/revoked, forward-only lifecycle).
Every control record carries `commit_txn_id`.

Therefore, for every memory revision in any store — local or synced — the following are
**verifiable facts**, not claims:

1. **which device committed it** (proof signature ↔ trusted key ledger),
2. **whether that device is currently trusted, retired, revoked, or unknown** at the reading node,
3. **whether the commit carried an operator confirmation proof** (the human-authority ceremony
   evidence machinery already exists: ConfirmationProof with nonce+signature),
4. whether the history object itself passes fsck closure (tampered history never even verifies).

Trust tier must be a **deterministic function of these facts**, recomputed at scan time — never
a stored string. A stored tier is a claim; a derived tier is evidence.

## 3. Proposed tier derivation

```
memory_trust_tier(entry, reading_node) =
  human_authority      if the committing txn carried a valid operator ConfirmationProof
                         (nonce consumed, signature verified — existing machinery)
  device_verified      if committed by a device whose key is pinned 'active' at the reading
                         node (including self), without operator confirmation
  retired_legacy       if committed by a 'retired' device — historical writes remain valid
                         evidence of their time but carry a downgrade marker (mirrors the
                         trusted-key lifecycle semantics already in fsck)
  unverified_import    if the committing device key is UNKNOWN at the reading node
                         (history arrived but the key was never pinned)
  revoked_untrusted    if committed by a 'revoked' device — same quarantine semantics as
                         fsck's untrusted_unverified_txn; retrieval must treat content as
                         adversarial-grade
```

Derivation inputs are exactly: the entry's `commit_txn_id` → the txn's commit_intent_proof →
signature chain → the reading node's `trusted_device_keys` ledger → optional confirmation
proof evidence. All of it already exists. **Zero new crypto machinery.**

## 4. What changes in the memory layer (small surface)

1. `scan`/`read` annotate every entry with `trust_tier` + `trust_evidence` (device_id,
   proof reference, tier inputs) — derived at read time, never stored.
2. `write()` gains an optional `confirmation_proof` parameter carried into the commit, reusing
   the existing ceremony machinery verbatim — operator-confirmed writes become possible, not
   mandatory. Writes without it are honestly `device_verified` at best.
3. Self-claimed `importance`/`source` STAY in the payload — but demoted to hints. The retrieval
   contract (xiaoB side) becomes: effective importance = min(claimed, tier ceiling). Proposed
   ceilings: human_authority 1000, device_verified 800, retired_legacy 600, unverified_import
   300 (below the compression floor — low-trust content compresses first, never rides the
   floor), revoked_untrusted 0/excluded. Ceilings are retrieval policy; the storage layer only
   supplies verifiable tier evidence.
4. Scan cost: one txn-proof lookup per entry — a sqlite/indexed read at v1 scale; cacheable
   per scan since many entries share committing txns in practice.

## 5. Adversarial analysis (self-inflicted first round)

**A1. Revocation retroactivity.** Device key revoked → all its historical memory writes drop to
`revoked_untrusted` at scan time. Is retroactive downgrade correct? YES and it must be: a key
compromise means everything it signed is suspect — this mirrors the existing fsck quarantine
semantics and the documented no-TSA limitation (cannot separate pre/post-compromise signatures).
The honest consequence: revoked-device memories don't silently vanish, they surface as
adversarial-grade evidence. Correct direction, documented in baseline already.

**A2. Retired is not revoked.** Retirement is normal rotation — writes of its era stay valid
but carry the `retired_legacy` downgrade (below active, above unknown). Matches the key
lifecycle contract: retired keys' historical checkpoints remain valid.

**A3. Confirmation proof forgery.** Proofs are nonce-bound single-use signed ceremonies verified
against the same trusted ledger — a forged proof fails verification and simply doesn't upgrade
the tier. Fail-closed by construction. A device writing WITHOUT confirmation caps at
device_verified — an honest ceiling, not a punishment.

**A4. Cross-device sync of tier evidence.** Nothing extra needs to sync: commit proofs travel
with the immutable history (they already do — fsck verifies them), and the trust ledger is
per-reading-node by design (trust is a local decision — correct: device A trusting device X
must never compel device B to trust it). Tier differences across nodes are honest disagreement,
not inconsistency.

**A5. Scan-time derivation cost/availability.** If proof lookup fails (missing cert file —
incomplete sync), the honest answer is `unverified_import` at best, never an exception that
breaks scan. Derivation degrades downward-only. ✔ fail-closed.

**A6. Why not bind importance itself into the certificate?** Tempting alternative: have the
committing device sign "I vouch for importance=900". Rejected: importance is subjective ranking
input, not a fact — signing it proves the device claimed it, which is already true of the whole
payload. The vouching adds nothing. Tier-ceilings policy at retrieval is the correct layer for
subjective weighting.

**A7. Self-pin attack.** Adversary-controlled device writes malicious memories, gets its key
pinned by social engineering, now everything is device_verified. True — and out of scope:
pinning is already a trust-editing operation requiring operator action (genesis-only auto-pin,
documented). The tier system honestly reflects the trust decisions the operator actually made;
it cannot make those decisions for them.

**A8. Multi-writer banks.** Single bank, multiple devices writing (the cluster shape). Tiers
differentiate naturally per committing device — the design needs no extension. ✔

**A9. update() inheritance.** An update committed by a DIFFERENT device than the original write
carries its own tier — correct: each revision's tier reflects ITS committer. A low-trust device
overwriting a human_authority memory downgrades the chain tip honestly. Retrieval sees the
downgrade; history preserves the human-authority revision. This is the desired behavior — a
compromised agent cannot inherit the human's authority by editing their facts.

**A10. Projections.** Auto/manual projections derive tier from their own committing txn. A
projection compressing human_authority sources but committed by an unverified agent is
unverified_import — correct and important: the compression pipeline can launder trust if
projections inherited source tiers. They must not.

## 6. What this deliberately does NOT do

- No retroactive rewriting of stored payloads (immutability untouched).
- No new key types, no new sync artifacts, no changes to fsck.
- No retrieval-layer ranking policy in storage — ceilings are xiaoB-side policy consuming
  storage-supplied evidence.
- No protection against a trusted-device-turned-adversarial at write time (provenance records
  what happened; prevention is the write-time admission surface, orthogonal).

## 7. Implementation plan (after adversarial round converges)

1. `scan`/`read` tier derivation + evidence annotation (storage, mine)
2. optional confirmation-proof parameter on write (storage, mine)
3. retrieval-side ceiling policy + trust filtering (xiaoB)
4. regression probes: floor-riding attempt by unverified device capped; revoked device memory
   downgraded retroactively; cross-device tier disagreement honest; A9 update-downgrade probe;
   A10 projection non-laundering probe.

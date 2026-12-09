# Memory Bank v1 — Storage-Layer Contract

Status: v1 draft, implemented in `src/memory/`. Audience: retrieval/injection layer (xiaoB) and future consumers.

## Position in the architecture

Upper-layer application on Pure Core + Local-Offline engine. Core is untouched. Every memory
mutation is a committed transaction carrying control records in a dedicated lineage, so memory
inherits the existing durability, fsck, sync-package, and certificate machinery for free.

- namespace: `memory`, space: `bank` (default; multi-bank slicing later)
- lineage: `mem_main` — one append-only chain of control-only anchor transactions
- record types (control domain, namespace `mem`): `mem:write`, `mem:update`, `mem:forget`, `mem:projection`

## Design invariants

1. **Storage is lossless.** Compression is a reversible *projection*, never a storage transform.
   Source entries are never mutated or dropped by projection; `scan({view:'full'})` always
   expands everything back.
2. **Forgetting is real deletion** — crypto-shredding. Content is AES-256-GCM encrypted under a
   per-`memory_id` key held in a separate key tree (`<home>/memory-keys/<space>/<memory_id>.key`,
   mode 0600). `forget` overwrites+unlinks the key and commits a `mem:forget` tombstone. The
   immutable ciphertext stays in history (core immutability unbroken) but is permanently
   undecryptable. Metadata (tags/category/time/importance — never content) stays plaintext in
   the record so scan-time filtering does not require decryption, and so a forgotten entry
   leaves an auditable tombstone shell.
   **Erasure is transitive over projections**: a live projection covering the target may carry
   its information inside the encrypted summary, so `forget` cascade-forgets every live
   projection covering the target (transitively) — tombstones for the whole set commit in one
   transaction and all keys shred together. The cascade is conservative: a projection also
   covering unrelated memories is shredded whole (availability loss is the safe direction;
   the unrelated sources themselves remain intact and re-projectable).
3. **Time is first-class, bitemporal.** Record time (when the bank learned it) is the control
   record's immutable `created_at`. Valid time (when the fact is true in the world) is
   `valid_from`/`valid_to` in the payload, `null` = open-ended. `scan({valid_at})` filters by
   world-time containment. Importance (0–1000) is plaintext metadata so retrieval can weigh
   old-important against recent-trivial without decrypting anything.
4. **Updates are tombstone-free supersede chains.** `mem:update` carries `revision: n+1` and
   `supersedes_revision: n` for the same `memory_id`. History keeps every revision;
   `read`/`scan` surface only the latest non-forgotten revision unless `include_history` is set.

## Storage primitives (the contract xiaoB's retrieval layer consumes)

```ts
class MemoryBank {
  constructor(engine: LocalOfflineEngine, options?: { namespaceId?, spaceId? })

  write(spec: {
    content: string; importance: number;          // 0..1000
    category: string; tags?: string[];
    valid_from?: string | null; valid_to?: string | null;   // ISO-8601
    source?: string;
  }): { memory_id: string; revision: 1; txn_id: string }

  read(memory_id: string): MemoryEntry | null     // latest live revision, decrypted; null if missing/forgotten

  update(memory_id: string, spec: {
    content: string; importance?: number;         // defaults to prior revision's metadata
    category?: string; tags?: string[];
    valid_from?: string | null; valid_to?: string | null; source?: string;
  }): { memory_id: string; revision: number; txn_id: string }   // throws if missing or forgotten

  forget(memory_id: string, reason: string): {
    txn_id: string | null;            // null when already_forgotten — never a fake id
    already_forgotten: boolean;
    cascaded_ids: string[];           // projections cascade-forgotten alongside (see below)
  }                                    // tombstone + key shred, idempotent

  scan(filter?: {
    tags?: string[];              // OR semantics
    category?: string;
    text?: string;                // substring match on decrypted content
    importance_min?: number;
    valid_at?: string;            // entries whose valid window contains this instant
    view?: 'full' | 'projected';  // default 'full' — see projections below
    include_history?: boolean;    // include superseded revisions (never forgotten content — it can't decrypt)
    include_forgotten_metadata?: boolean;  // tombstone shells (no content field)
    limit?: number;
  }): MemoryEntry[]               // causal/record order; ranking is the retrieval layer's job

  project(spec: {
    memory_ids: string[];         // entries the summary covers (at their current revisions)
    summary_content: string; importance?: number; tags?: string[];
  }): { projection_id: string; txn_id: string }

  readProjection(projection_id: string): MemoryEntry | null
}

interface MemoryEntry {
  memory_id: string; revision: number;
  content?: string;               // absent for forgotten tombstone shells
  importance: number; category: string; tags: string[];
  valid_from: string | null; valid_to: string | null;
  source?: string;
  recorded_at: string;            // record time (immutable commit time)
  forgotten: boolean;
  superseded: boolean;
  kind: 'memory' | 'projection';
  covers?: Array<{ memory_id: string; up_to_revision: number }>;  // projections only
}
```

## Projection semantics (reversible compression)

- `project()` validates every covered id exists and is live, then commits a `mem:projection`
  record whose content is the encrypted summary (own key, shreddable like any memory).
- `scan({view:'projected'})` hides covered revisions behind their projection: an entry whose
  `revision <= up_to_revision` for some live projection is elided; later revisions of the same
  memory still surface (the uncovered tail). Projections themselves scan as normal entries.
- `view:'full'` ignores projections entirely. Because sources are never mutated, the transform
  is reversible by construction — the same store serves both views.

## Automatic compression pipeline (charter pillar 1, automation half)

`bank.planCompression(policy?)` is a pure, deterministic scan: a memory is a candidate when it is
live, not a projection, not already fully covered by a live projection at its current revision,
at or below the policy importance ceiling (**importance floor protection** — what matters most
stays verbatim), and older than the age threshold by record time. Groups form per category,
ordered by record time then id — repeated planning over the same state is byte-identical.

`bank.runCompression(policy, summarize)` executes one pass: plan → caller-supplied summarizer
over decrypted entries → commit through the SAME `project()` path as manual compression.
Automatic projections are semantically identical to manual ones (reversible, lossless,
cascade-forgettable, tagged `auto-compression`); only the trigger is automated. The bank never
invents content — summarization is model work and stays caller-supplied. Empty summarizer
output is an honest skip (no empty projection committed), and re-running over already-covered
state is a convergent no-op. Policy knobs: `older_than_days` (30), `importance_ceiling` (400),
`categories`, `min_batch` (2 — singletons stay verbatim), `now` (injectable clock).

## Multi-bank federation

`scanAcrossBanks(engine, spaceIds, filter?)` merges per-bank scans into one entry stream ordered
by record time (deterministic tie-breaks), so the retrieval layer never assembles per-bank loops.
Entries carry their `space_id`; bank isolation is preserved — a projection only ever covers
memories inside its own bank (covers reference same-bank ids), and the merge applies no
cross-bank coverage. `limit` applies post-merge. Missing banks scan empty honestly.

## Injection-facing notes for the retrieval layer

- Scoring/ranking is deliberately **not** in the storage layer. `scan` yields entries with all
  plaintext metadata; the retrieval layer computes importance×recency×relevance.
- `valid_at` filtering belongs in retrieval when the query is time-sensitive ("what did I know
  about X in March") — the storage layer already supports it.
- Expected injection scale v1: single-node scan is O(entries) with metadata pre-filtering;
  decryption cost only for survivors.

## Cross-device key distribution (v1.1)

Device identities carry a dedicated **X25519 encryption keypair** alongside the Ed25519 signing
identity (lazily backfilled for pre-v1.1 identity files). Signing keys are never reused for DH —
cross-protocol key reuse is an attack surface, not a shortcut.

- `bank.exportWrappedKeys({targetDeviceId, recipientEncryptionPubB64, memoryIds?})` → wrap
  artifacts (ephemeral-static ECDH + HKDF-SHA256 + AES-256-GCM, AAD-bound to
  memory_id/space/target_device — a wrap cannot replay onto the wrong memory, bank, or device).
  Default export set: every key in the local tree. Forgotten keys are absent by construction
  (the shred precedes any possible export), so erasure can never leak through the wrap channel.
- Sync integration point: one JSON artifact per key at
  `<pkg>-wraps/<memory_id>.<target_device_id>.wrap.json` in the package's SIBLING directory (in-package placement poisons import validation — unknown pieces are unexpected).
- `bank.importWrappedKeys(wraps)` → per-entry outcomes `{imported, identical,
  skipped_wrong_target, conflicts}`. Fail-closed: wrong target is skipped (packages may carry
  wraps for several devices), but tampering, cross-bank application, or key-content conflict
  with an existing local key all throw — a disagreement about the same memory's key is evidence
  of corruption or attack, never a mergeable difference.

## Fail-closed scan semantics (adversarial hardening)

- An unparseable line in a committed memory shard is corruption evidence — committed shards are
  immutable and atomically published, so no legitimate partial write exists. `scan`/`read` throw
  rather than serve a silently incomplete view (a skipped `mem:forget` tombstone would resurface
  erased content — the exact inversion of the erasure promise).
- Erasure retries complete interrupted shreds: the tombstone alone does not imply the key is gone
  (crash window between commit and shred). `forget` on an already-forgotten memory re-shreds any
  surviving key instead of short-circuiting.
- Failed writes leave no orphan keys: the key created for a memory whose commit throws is
  shredded in the error path (key-tree litter would otherwise ride `exportWrappedKeys` into sync
  packages for memories that do not exist).
- Compression candidacy fails closed on unparseable record times.

## Divergence honesty (multi-device)

Concurrent cross-device updates of the same memory produce duplicate revision numbers — write-time
validation cannot see cross-device divergence. The fold detects duplicate revision numbers:
`read()` of a conflicted memory throws `MemoryConflictError` (silently picking either branch is a
memory-lie), and `scan` surfaces ALL divergent branches flagged `conflicted: true` (hiding either
side is a lie).

**Reconciliation is a deliberate operation**: `resolveConflict(memory_id, {merge_content})` commits revision maxRev+1 causally superseding BOTH branches — the chain's
maximum becomes singular, which IS the resolution. Divergent history stays honestly in the chain
(history scans still show both branches) but no longer conflicts the present. The resolution
update carries `resolves_conflict: true` in the immutable record, so future readers distinguish
reconciled forks from silent ones. Reconciliation content is ALWAYS caller-injected —
reconciliation is model/human work, the bank never invents content (the same discipline as the
compression pipeline). A convenience winner-adoption shape was deliberated and rejected: when
both branches share a revision number, "first in scan order" is an implementation-detail leak,
not a semantic — callers read both branches from scan and inject their judgment.

## Known v1.1 boundaries (honest)

- Recipient encryption public keys must reach the exporter through a trusted channel — the
  pinning flow carries them; a wrap produced for a wrong/adversarial key is confidentiality lost
  at pin time, which is why pinning remains a trust-editing operation.
- **Pin-flow note (operator-facing)**: `TrustedDeviceKey` carries an optional
  `encryption_public_key_spki_b64`. Genesis self-pins include it automatically. Pins created
  before v1.1 — or trust-transition pins whose transition payload did not carry encryption
  material — lack the field; key export to such a device fails closed with a clear error.
  Remediation: re-pin the same device identity supplying the encryption public key (additive
  backfill — a re-pin may fill a missing encryption key but must never silently rotate existing
  material; differing material is rejected, matching the signing-key rule).
- Key shredding is overwrite+unlink — on copy-on-write/SSD media physical erasure is
  best-effort (standard crypto-shredding caveat; the threat model it defeats is any
  *logical* read path, including backups taken after the shred).
- `scan` reads shard files per call — fine at v1 scale, index when entries grow.
- Importance/provenance are self-claimed: any writer can assert `importance: 1000` or
  `source: 'user-stated'`. In the single-owner threat model the writer is the TCB; in federated
  multi-agent operation, tag-pollution/floor-riding by low-trust sources needs retrieval-layer
  trust filtering (the storage layer already carries `source` for exactly this) — binding
  memory writes into the provenance/certificate machinery is a ledger item, not yet built.
- Single-writer discipline inherited from Local-Offline; concurrent multi-process writers are
  serialized by the existing lease machinery.

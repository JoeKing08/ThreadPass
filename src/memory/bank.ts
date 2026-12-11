/**
 * MemoryBank — storage engine for memory bank v1 (docs/memory-bank-contract.md).
 * CRUD + scan + projection over a LocalOfflineEngine whose registry includes the mem types.
 * Core is untouched: every mutation is a committed control-only anchor transaction in the
 * mem_main lineage, inheriting durability/fsck/sync for free.
 */
import fs from 'node:fs';
import path from 'node:path';
import { newId, sha256Hex } from '../core/canonical.js';
import { SCHEMA_VERSION, type ControlRecord, type LineageAnchor } from '../core/types.js';
import { CommitConflictError, FencingViolationError, type LocalOfflineEngine } from '../profile/local-offline/txn-engine.js';
import {
  MEMORY_DEFAULT_SPACE,
  MEMORY_LINEAGE,
  MEMORY_NAMESPACE,
  MEM_FORGET,
  MEM_PROJECTION,
  MEM_ENDORSE,
  MEM_UPDATE,
  MEM_WRITE,
  type MemControlPayload,
  type MemForgetPayload,
  type MemProjectionPayload,
  type MemEndorsePayload,
  type MemWritePayload,
} from './schema.js';
import {
  decryptMemoryContent,
  encryptMemoryContent,
  MemoryKeyMissingError,
  MemoryKeyStore,
} from './keys.js';
import { unwrapMemoryKey, wrapMemoryKey, type WrappedMemoryKey } from './keywrap.js';
import {
  deriveMemoryTrustTier,
  loadCommitIntentProof,
  TIER_STRENGTH,
  type MemoryTrustEvidence,
  type MemoryTrustTier,
} from './trust.js';
import { loadHardwareCredentials as hwcertLoadCredentials, consumeCeremony as hwcertConsumeCeremony, issueCeremony as hwcertIssueCeremony, verifyAssertion as hwcertVerifyAssertion, peekCeremony as hwcertPeekCeremony } from './hwcert.js';
import { loadTrustedDeviceKeys, verifyCanonicalObjectSignature } from '../profile/local-offline/crypto-keys.js';

export class MemoryConflictError extends Error {
  constructor(memoryId: string, revisions: number[]) {
    super(
      `memory ${memoryId} has divergent revision chains (duplicate revision numbers ${revisions.join(',')}) — concurrent cross-device updates must be reconciled explicitly; refusing to silently pick one`,
    );
    this.name = 'MemoryConflictError';
  }
}

export interface MemoryEntry {
  /** Bank space this entry lives in — set on every scan/read result (multi-bank federation primitive). */
  space_id?: string;
  /** True when the chain has divergent duplicate revisions — the entry is conflict evidence, not truth. */
  conflicted?: boolean;
  /** Derived-at-scan-time trust tier — evidence, never a stored claim (§11.5 inv.7 design). */
  trust_tier?: MemoryTrustTier;
  /** Ceremony strength annotation (xiaob Q1) — distinguishes hardware-proofed upgrades from typed YES. */
  evidence_kind?: 'hardware_webauthn' | 'typed_yes' | null;
  /** Federation quarantine evidence (r1-F1): hostile-charset memory_id, excluded from live view but surfaced. */
  quarantined_unsafe_id?: boolean;
  quarantined_oversized?: boolean;
  /** Present when the chain's historical maximum tier exceeds this entry's tier (xiaob F2 visibility). */
  downgraded_from?: MemoryTrustTier;
  memory_id: string;
  revision: number;
  content?: string;
  importance: number;
  category: string;
  tags: string[];
  /** Canonical entity names (P4 entity channel) — optional metadata, lossless. */
  entities?: string[];
  valid_from: string | null;
  valid_to: string | null;
  source?: string;
  recorded_at: string;
  forgotten: boolean;
  superseded: boolean;
  kind: 'memory' | 'projection';
  covers?: Array<{ memory_id: string; up_to_revision: number }>;
}

export interface MemoryWriteSpec {
  content: string;
  importance: number;
  category: string;
  tags?: string[];
  entities?: string[];
  valid_from?: string | null;
  valid_to?: string | null;
  source?: string;
  /**
   * Optional operator confirmation proof (human-authority ceremony). The proof's
   * content_sha256 MUST equal sha256(content) — the operator confirms the plaintext they
   * reviewed. Mismatched proofs are rejected at write time (fail-closed honest ceremony).
   */
  confirmation_proof?: import('../core/types.js').ConfirmationProof;
  /**
   * Delegated sub-identity write (docs/memory-sub-delegation-design.md): the commit is signed
   * by the delegate key and the cert rides the payload. scan-time tier caps at the cert ceiling
   * (owner_delegated) — distilled content can never ride the critical floor.
   */
  delegation?: {
    identity: import('../profile/local-offline/crypto-keys.js').LocalDeviceIdentity;
    cert: import('./trust.js').DelegationCertificate;
  };
  /** Hardware ceremony proof (memory-hardware-ceremony-design) — upgrade path evidence. */
  hardware_proof?: import('./hwcert.js').HardwareProof;
}

export interface MemoryScanFilter {
  tags?: string[];
  category?: string;
  text?: string;
  importance_min?: number;
  valid_at?: string;
  view?: 'full' | 'projected';
  include_history?: boolean;
  include_forgotten_metadata?: boolean;
  limit?: number;
}

export interface CompressionPolicy {
  /** compress entries whose record time is older than this many days (default 30) */
  older_than_days?: number;
  /** only compress entries at or below this importance (default 400) — the importance floor protection */
  importance_ceiling?: number;
  /** restrict compression to these categories (default: all) */
  categories?: string[];
  /** minimum group size to compress (default 2) — singletons stay verbatim */
  min_batch?: number;
  /** injectable clock override (ISO) for deterministic planning */
  now?: string;
}

export interface CompressionGroup {
  category: string;
  memory_ids: string[];
  entry_count: number;
  total_importance: number;
  oldest_recorded_at: string;
}

interface RawMemRecord {
  payload: MemControlPayload;
  control_id: string;
  created_at: string;
  commit_txn_id: string;
}

/**
 * Write-time delegation clock enforcement (xiaob round-3, physics-honest scope):
 * scan-time expiry checking compares the cert window against the SIGNER-CLAIMED commit
 * timestamp — an adversarial delegate can backdate commits into the validity window
 * forever, so scan-time expiry is unenforceable against the very adversary it exists
 * for (documented in memory-sub-delegation-design.md A3 honest boundary). What IS
 * enforceable is the write path on the delegate's own engine: an honest-but-expired
 * delegate (the everyday case — 90-day cert lapses, distiller keeps running) currently
 * writes memories that all scan as unverified_import cap-300, a SILENT quality collapse
 * with zero operator signal. Refusing the write turns silent degradation into a loud
 * renewal reminder. This is defense for the honest-delegate path, not a barrier to an
 * adversarial one — an adversarial delegate patches the check out, which is exactly
 * why scan-time derivation can never rely on it.
 */
function assertDelegationClockValid(cert: { issued_at: string; expires_at: string | null }): void {
  const now = Date.now();
  // garbage timestamps fail CLOSED (round-4): xiaob round-3's NaN-skips fail-open was
  // inconsistent with its own rationale — the future-issued case correctly calls
  // clock anomalies "evidence corruption deserving a loud stop", and an unparseable
  // expires_at is exactly that: the cert file is operator-ceremony-produced, so garbage
  // means tampering or corruption, never a legitimate configuration. Same spirit as
  // round-2 valid-time fail-closed.
  if (cert.expires_at !== null) {
    const parsed = Date.parse(cert.expires_at);
    if (Number.isNaN(parsed)) {
      throw new Error('delegation certificate expires_at is unparseable — evidence corruption, refusing to write');
    }
  }
  const issuedParsed = Date.parse(cert.issued_at);
  if (Number.isNaN(issuedParsed)) {
    throw new Error('delegation certificate issued_at is unparseable — evidence corruption, refusing to write');
  }
  const expires = cert.expires_at === null ? null : Date.parse(cert.expires_at);
  if (expires !== null && !Number.isNaN(expires) && now > expires) {
    throw new Error(
      `delegation certificate expired at ${cert.expires_at} — refusing to write. ` +
        'Renewal path: re-run memory-delegate-init (it retires the predecessor pin and issues a fresh cert). ' +
        'Writing through an expired cert would produce memories scanning as unverified_import regardless — silent quality collapse, never a shortcut',
    );
  }
  const issued = Date.parse(cert.issued_at);
  if (!Number.isNaN(issued) && now < issued - 5 * 60 * 1000) {
    // 5-minute clock-skew tolerance — a cert from the future is either a misconfigured
    // clock or evidence corruption; both deserve a loud stop, not silent cap-300 output
    throw new Error(
      `delegation certificate issued_at ${cert.issued_at} is in the future — clock skew or evidence corruption, refusing to write`,
    );
  }
}

/**
 * Tiers whose commits may take EFFECT on what is seen (round-16 unified visibility gate):
 * tip selection, forget tombstones, and projection coverage all consume this one set.
 * revoked_untrusted and unverified_import are excluded — evidence visible, effect denied.
 * retired_legacy is included: point-in-time doctrine says writes made while the key was
 * active age honestly; excluding them would make routine key rotation a recall freeze.
 */
/** round-8 size ceiling: generous for facts, fatal for file-storage abuse. */
export const MEMORY_CONTENT_CHAR_CAP = 256 * 1024;
/**
 * xiaoc 10+10 round-8 federation twin: the bank-layer char cap governs HONEST writers.
 * A pinned-but-hostile fleet member bypasses it trivially — pinning authenticates
 * authorship, not honesty of sizing — so the fold must quarantine oversized foreign
 * records at consumption, exactly as it quarantines hostile-charset ids (r1-F1).
 * Bound derivation: content is capped at 256Ki UTF-16 units; the worst-case UTF-8
 * expansion is 3 bytes/unit (BMP) plus the GCM tag, and base64 inflates 4/3 — anything
 * beyond ~1.06Mi base64 chars is unattainable for an honest writer, so the line is abuse
 * by construction, never a judgment call.
 */
export const MEMORY_CIPHERTEXT_B64_QUARANTINE_CAP = Math.ceil((MEMORY_CONTENT_CHAR_CAP * 3 + 16) / 3) * 4;

function assertMemoryContentSize(content: string): void {
  if (typeof content === 'string' && content.length > MEMORY_CONTENT_CHAR_CAP) {
    throw new Error(
      `memory content size ${content.length} exceeds the ${MEMORY_CONTENT_CHAR_CAP}-char ceiling — ` +
      'memory entries are facts, not file storage; oversized content permanently degrades every scan on every replica (lossless history)',
    );
  }
}

const EFFECTIVE_TRUST_TIERS = new Set(['retired_legacy', 'device_verified', 'owner_delegated', 'owner_self', 'human_authority']);

export class MemoryBank {
  private readonly keys: MemoryKeyStore;
  private readonly namespaceId: string;
  readonly spaceId: string;

  constructor(
    private readonly engine: LocalOfflineEngine,
    options: { namespaceId?: string; spaceId?: string } = {},
  ) {
    this.namespaceId = options.namespaceId ?? MEMORY_NAMESPACE;
    this.spaceId = options.spaceId ?? MEMORY_DEFAULT_SPACE;
    this.keys = new MemoryKeyStore(this.engine.homeDir);
  }

  // ─── write path ────────────────────────────────────────────────────────────

  private commitMemRecords(
    payloads: MemControlPayload[],
    opts?: { signer_override?: import('../profile/local-offline/crypto-keys.js').LocalDeviceIdentity },
  ): { txn_id: string } {
    if (payloads.length === 0) throw new Error('commitMemRecords requires at least one payload');
    // CAS retry loop: independent memory facts carry no causal dependency on the current
    // head, so a lost race against a concurrent writer (distiller hook process vs main
    // agent — the third write path makes this shape production-normal) is retried with a
    // freshly read head rather than surfaced as failure. Anything that is NOT a head race
    // (contract violations, corruption) still throws on first sight — the retry is scoped
    // to CommitConflictError exactly because retrying a deterministic failure is a lie.
    let lastErr: unknown;
    for (let attempt = 0; attempt < 40; attempt++) {
      if (attempt > 0) {
        // jittered backoff: the competing transaction needs wall-clock time to finish;
        // immediate retry just re-collides with the same in-flight commit. Atomics.wait is
        // the only true sleep available in fully-synchronous code.
        const waitMs = 15 + Math.floor(Math.random() * 35) + attempt * 5;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, waitMs);
      }
      try {
        const store = this.engine.openStore(this.namespaceId, this.spaceId);
        let headAnchorId: string | null;
        let isGenesis = false;
        try {
          const row = store.getLineage(MEMORY_LINEAGE);
          headAnchorId = row?.head_anchor_id ?? null;
          isGenesis = !row;
        } finally {
          store.close();
        }

        const nowIso = this.engine.clock.wallIso();
        const controls: ControlRecord[] = payloads.map((payload) => ({
          schema_version: SCHEMA_VERSION,
          kind: 'control',
          control_id: newId('ctrl', 8),
          lineage_id: MEMORY_LINEAGE,
          commit_txn_id: 'pending',
          created_at: nowIso,
          payload: payload as never,
        }));
        const anchor: LineageAnchor = {
          anchor_id: newId('anc', 8),
          space_id: this.spaceId,
          lineage_id: MEMORY_LINEAGE,
          parents: headAnchorId ? [headAnchorId] : [],
          workspace_manifest: { kind: 'memory_bank', version: 1 },
          summary: `memory bank ${payloads.map((p) => p.type).join(',')}`,
          head_event_ids: [],
          control_only_kind: payloads[0].type,
          created_at: nowIso,
        };
        return this.engine.executeTransaction(
          this.namespaceId,
          {
            space_id: this.spaceId,
            ...(isGenesis ? { is_new_space: true } : {}),
            affected_lineages: [
              {
                lineage_id: MEMORY_LINEAGE,
                expected_parent_head: headAnchorId,
                anchor,
                events: [],
                controls,
              },
            ],
          },
          undefined,
          opts?.signer_override ? { signer_override: opts.signer_override } : undefined,
        );
      } catch (err) {
        // Post-hoc commit absorption (xiaob Q1): before ANY retry, check whether this exact
        // logical write already landed in committed history. Retries are sequential within
        // one process, so at catch time the failed attempt's file effects are final — if it
        // committed, the shard records are visible now. Payload identity (memory_id/projection_id
        // + revision/up_to_revision) is collision-free by construction: the id is minted once
        // per logical write and only reused across its own retries. This converts even exotic
        // post-commit-point error shapes into correct idempotent absorption instead of
        // duplicate writes (stale-twin shape — the exact hazard the retry loop must not create).
        const identityOf = (pl: MemControlPayload): string => {
          const anyPl = pl as unknown as Record<string, unknown>;
          const id = String(anyPl.memory_id ?? anyPl.projection_id ?? '');
          const rev = String(anyPl.revision ?? anyPl.up_to_revision ?? '');
          return `${pl.type}:${id}:${rev}`;
        };
        const wanted = new Set(payloads.map(identityOf));
        const committed = this.scanRawRecords()
          .map((r) => r.payload as MemControlPayload)
          .filter((pl) => wanted.has(identityOf(pl)));
        if (committed.length === payloads.length) {
          // every payload of this logical commit is already in history — the "failure" was
          // post-commit-point noise; the write is a fact and must not be duplicated
          const txnIds = this.scanRawRecords()
            .filter((r) => wanted.has(identityOf(r.payload as MemControlPayload)))
            .map((r) => r.commit_txn_id)
            .filter((t) => t && t !== 'pending');
          return { txn_id: txnIds[0] ?? 'absorbed-post-commit' };
        }

        // Retryable races (all scoped narrow — a deterministic failure must never be retried):
        // - CommitConflictError: head CAS or stream lease held by a concurrent committer
        // - FencingViolationError carrying 'stale fencing_epoch': our staging snapshot was
        //   overtaken by a competitor's completed commit. This is NOT a genuine fencing
        //   violation in the memory domain: mem_main writes are causally independent
        //   commutative facts, so no recovery-takeover semantics apply to them — the epoch
        //   bump here only ever means "someone else committed first", and re-staging fresh
        //   is the correct response. A genuine fencing breach would re-occur identically on
        //   retry and exhaust the bounded loop into a loud throw.
        if (
          err instanceof CommitConflictError ||
          (err instanceof FencingViolationError && /stale fencing_epoch/.test(err.message)) ||
          // sqlite busy-timeout expiry under cross-process write contention — transient
          // by construction (a competitor holds the write lock), independent memory facts
          // carry no ordering requirement so waiting-and-restaging is always safe
          (err instanceof Error && /database is locked/.test(err.message))
        ) {
          lastErr = err;
          continue;
        }
        throw err;
      }
    }
    throw lastErr;
  }

  write(spec: MemoryWriteSpec): { memory_id: string; revision: 1; txn_id: string } {
    // round-8: size is physics, not ceremony — one oversized write enters immutable history
    // forever and every scan on every replica parses it for the lifetime of the bank;
    // even forget cannot remove the bytes. Memory entries are facts, not file storage.
    assertMemoryContentSize(spec.content);
    const memoryId = newId('mem', 12);
    const keyExistedBefore = this.keys.hasKey(this.spaceId, memoryId);
    const key = this.keys.getOrCreateKey(this.spaceId, memoryId);
    if (
      spec.confirmation_proof &&
      spec.confirmation_proof.content_sha256 !== sha256Hex(spec.content)
    ) {
      throw new Error(
        'confirmation proof content binding mismatch — the proof must bind the exact plaintext being written (sha256(content)); a ceremony for other content cannot upgrade this write',
      );
    }
    const enc = encryptMemoryContent(key, spec.content, [MEM_WRITE, memoryId, '1']);
    const payload: MemWritePayload = {
      type: MEM_WRITE,
      memory_id: memoryId,
      revision: 1,
      ...enc,
      encoding: 'utf8',
      importance: spec.importance,
      category: spec.category,
      tags: spec.tags ?? [],
      ...(spec.entities ? { entities: spec.entities } : {}),
      valid_from: spec.valid_from ?? null,
      valid_to: spec.valid_to ?? null,
      ...(spec.source ? { source: spec.source } : {}),
      ...(spec.confirmation_proof ? { confirmation_proof: spec.confirmation_proof } : {}),
    };
    if (spec.delegation) {
      if (spec.delegation.cert.delegate_device_id !== spec.delegation.identity.device_id) {
        throw new Error(
          'delegation cert/identity mismatch — the cert must bind the exact delegate device signing this write; mixed evidence is corruption, not configuration',
        );
      }
      assertDelegationClockValid(spec.delegation.cert);
      payload.delegation_cert = spec.delegation.cert;
    }
    let res: { txn_id: string };
    try {
      res = this.commitMemRecords(
        [payload],
        spec.delegation ? { signer_override: spec.delegation.identity } : undefined,
      );
    } catch (err) {
      // orphan-key hygiene: the commit failed, so this memory will never exist — the key
      // must not outlive it (key-tree litter rides exportWrappedKeys into sync packages)
      if (!keyExistedBefore) this.keys.shredKey(this.spaceId, memoryId);
      throw err;
    }
    return { memory_id: memoryId, revision: 1, txn_id: res.txn_id };
  }

  update(
    memoryId: string,
    spec: Partial<MemoryWriteSpec> & { content: string },
    internal?: { ceremonyCompletion?: boolean },
  ): { memory_id: string; revision: number; txn_id: string } {
    const current = this.read(memoryId);
    if (!current) {
      throw new Error(`cannot update ${memoryId} — memory is missing or forgotten`);
    }
    // revision numbers are STRUCTURAL chain positions, not effect positions (round-16
    // consequence): read() returns the visibility-gated tip, but the next revision number
    // must clear the chain's structural maximum — otherwise an untrusted trailing revision
    // the gate displaced would be duplicated, minting an accidental false conflict.
    // Content/metadata inheritance correctly follows the gated tip (never attacker content).
    const chainMax = (this.fold().revisions.get(memoryId) ?? []).reduce((m, n) => Math.max(m, n.payload.revision), 0);
    const revision = Math.max(chainMax, current.revision) + 1;
    const key = this.keys.getOrCreateKey(this.spaceId, memoryId);
    assertMemoryContentSize(spec.content);
    const enc = encryptMemoryContent(key, spec.content, [MEM_UPDATE, memoryId, String(revision)]);
    const payload: MemWritePayload = {
      type: MEM_UPDATE,
      memory_id: memoryId,
      revision,
      // strictly consecutive chain structure (schema-enforced): supersedes is always the
      // structural predecessor — even when that predecessor is untrusted trailing evidence.
      // Effect inheritance still follows the gated tip via `current`; the structure merely
      // chains positions. The trusted write displaces attacker effect by existing, not by
      // pretending the attacker revision is not in the chain.
      supersedes_revision: revision - 1,
      ...enc,
      encoding: 'utf8',
      importance: spec.importance ?? current.importance,
      category: spec.category ?? current.category,
      tags: spec.tags ?? current.tags,
      ...(spec.entities ?? current.entities ? { entities: [...(spec.entities ?? current.entities ?? [])] } : {}),
      valid_from: spec.valid_from !== undefined ? spec.valid_from : current.valid_from,
      valid_to: spec.valid_to !== undefined ? spec.valid_to : current.valid_to,
      ...(spec.source ?? current.source ? { source: (spec.source ?? current.source) as string } : {}),
    } as MemWritePayload;
    if (spec.delegation) {
      if (spec.delegation.cert.delegate_device_id !== spec.delegation.identity.device_id) {
        throw new Error(
          'delegation cert/identity mismatch — the cert must bind the exact delegate device signing this write; mixed evidence is corruption, not configuration',
        );
      }
      assertDelegationClockValid(spec.delegation.cert);
      payload.delegation_cert = spec.delegation.cert;
    }
    if (spec.hardware_proof) {
      if (spec.delegation) {
        throw new Error('hardware proof on a delegated write is a mixed-evidence shape — rejected');
      }
      // round-5 containment: hardware proofs may enter the immutable record ONLY through
      // completeHardwareUpgrade, which verifies the assertion cryptographically, binds it
      // to the exact plaintext, and consumes the single-use nonce BEFORE writing. The raw
      // update path previously carried ANY proof through unverified — junk evidence could
      // enter history, and worse, a legitimately minted proof could be replayed onto a
      // later identical-content resurrection revision without any fresh physical actuation
      // (the nonce consumption wall only ever guarded the ceremony path). Scan is stateless
      // and cannot enforce freshness — so the write path is the only wall, and it must be
      // total. Replay-on-identical-content at scan time remains a documented physics limit
      // for SYNCED history replication (which is ledger copy, not a new write — unaffected).
      if (!internal?.ceremonyCompletion) {
        throw new Error(
          'hardware_proof writes must go through completeHardwareUpgrade — the ceremony path is the only ' +
          'channel that verifies the assertion and consumes the nonce. Carrying proofs through raw update ' +
          'would let stale or junk evidence enter the immutable record without any physical actuation',
        );
      }
      payload.hardware_proof = spec.hardware_proof;
    }
    const res = this.commitMemRecords(
      [payload],
      spec.delegation ? { signer_override: spec.delegation.identity } : undefined,
    );
    return { memory_id: memoryId, revision, txn_id: res.txn_id };
  }

  /**
   * Forgetting is real deletion (contract §2) and it is transitive over projections
   * (xiaob adversarial F-projection-leak): a live projection covering the target may
   * carry its information in summary_content, so forgetting the source while leaving
   * the cover decryptable would bypass the erasure. Covering projections are
   * cascade-forgotten in the SAME transaction (atomic tombstone set) and their keys
   * shredded alongside. The cascade is conservative — a projection also covering
   * unrelated memories is shredded whole; availability loss is the safe direction.
   */
  forget(
    memoryId: string,
    reason: string,
    delegation?: {
      identity: import('../profile/local-offline/crypto-keys.js').LocalDeviceIdentity;
      cert: import('./trust.js').DelegationCertificate;
    },
  ): { txn_id: string | null; already_forgotten: boolean; cascaded_ids: string[]; shred_completed?: string } {
    const { revisions, forgotten, projections } = this.fold();
    const isProjection = projections.some((pr) => pr.payload.projection_id === memoryId);
    const chain = revisions.get(memoryId);
    if (!isProjection && (!chain || chain.length === 0)) {
      throw new Error(`cannot forget ${memoryId} — memory does not exist`);
    }
    if (forgotten.has(memoryId)) {
      // idempotent — but the shred is NOT implied by the tombstone: a crash between the
      // original commit and the key shred leaves the key file alive, and the ciphertext
      // stays decryptable forever. Retrying the forget must complete the erasure
      // (adversarial self-scan: the early-return previously made the gap permanent).
      const shredCompleted = !this.keys.shredKey(this.spaceId, memoryId) ? 'already-absent' : 'completed-now';
      return { txn_id: null, already_forgotten: true, cascaded_ids: [], shred_completed: shredCompleted };
    }

    // collect the transitive closure of live projections covering the target(s)
    const targets = new Set<string>([memoryId]);
    const cascaded: string[] = [];
    let grew = true;
    while (grew) {
      grew = false;
      for (const pr of projections) {
        const pid = pr.payload.projection_id;
        if (targets.has(pid) || forgotten.has(pid)) continue;
        if (pr.payload.covers.some((c) => targets.has(c.memory_id))) {
          targets.add(pid);
          cascaded.push(pid);
          grew = true;
        }
      }
    }

    // delegation plumbing (round-19 — the last unsigned-as-owner write path): forgets
    // mediated by the model previously signed with the owner device key, making
    // model-initiated erasure provenance-indistinguishable from operator-initiated
    // erasure. Same cert/identity/clock discipline as write/update/project (r7/r13).
    if (delegation) {
      if (delegation.cert.delegate_device_id !== delegation.identity.device_id) {
        throw new Error(
          'delegation cert/identity mismatch — the cert must bind the exact delegate device signing this forget; mixed evidence is corruption, not configuration',
        );
      }
      assertDelegationClockValid(delegation.cert);
    }
    const payloads: MemForgetPayload[] = [];
    for (const id of targets) {
      const isProj = projections.some((pr) => pr.payload.projection_id === id);
      const chainFor = revisions.get(id);
      const upTo = isProj ? 1 : (chainFor ? chainFor[chainFor.length - 1].payload.revision : 1);
      payloads.push({
        type: MEM_FORGET,
        memory_id: id,
        forget_up_to_revision: upTo,
        reason: id === memoryId ? reason : `cascade: covers forgotten ${memoryId} (${reason})`,
        key_shredded: true,
        ...(delegation ? { delegation_cert: delegation.cert } : {}),
      });
    }
    const res = this.commitMemRecords(
      payloads,
      delegation ? { signer_override: delegation.identity } : undefined,
    );
    for (const id of targets) {
      this.keys.shredKey(this.spaceId, id);
    }
    return { txn_id: res.txn_id, already_forgotten: false, cascaded_ids: cascaded };
  }

  project(spec: {
    memory_ids: string[];
    summary_content: string;
    importance?: number;
    tags?: string[];
    delegation?: {
      identity: import('../profile/local-offline/crypto-keys.js').LocalDeviceIdentity;
      cert: import('./trust.js').DelegationCertificate;
    };
  }): { projection_id: string; txn_id: string } {
    if (spec.memory_ids.length === 0) throw new Error('projection must cover at least one memory');
    const covers = spec.memory_ids.map((id) => {
      const entry = this.read(id);
      if (!entry) throw new Error(`cannot project over ${id} — memory is missing or forgotten`);
      return { memory_id: id, up_to_revision: entry.revision };
    });
    const projectionId = newId('proj', 12);
    const key = this.keys.getOrCreateKey(this.spaceId, projectionId);
    assertMemoryContentSize(spec.summary_content);
    const enc = encryptMemoryContent(key, spec.summary_content, [MEM_PROJECTION, projectionId, '1']);
    const maxImportance = Math.max(...covers.map((c) => this.read(c.memory_id)?.importance ?? 0));
    const payload: MemProjectionPayload = {
      type: MEM_PROJECTION,
      projection_id: projectionId,
      covers,
      ...enc,
      encoding: 'utf8',
      importance: spec.importance ?? maxImportance,
      category: 'projection',
      tags: spec.tags ?? [],
      valid_from: null,
      valid_to: null,
    };
    // delegation plumbing (round-7 — same structural hole class as r13 resolveConflict):
    // compression is the distiller's primary workflow by design; projections signed with
    // the owner key would mint owner_self-tier distiller-authored summaries that REPLACE
    // the owner_self originals they cover in the projected view — invisible trust laundering
    if (spec.delegation) {
      if (spec.delegation.cert.delegate_device_id !== spec.delegation.identity.device_id) {
        throw new Error(
          'delegation cert/identity mismatch — the cert must bind the exact delegate device signing this write; mixed evidence is corruption, not configuration',
        );
      }
      assertDelegationClockValid(spec.delegation.cert);
      payload.delegation_cert = spec.delegation.cert;
    }
    const res = this.commitMemRecords(
      [payload],
      spec.delegation ? { signer_override: spec.delegation.identity } : undefined,
    );
    return { projection_id: projectionId, txn_id: res.txn_id };
  }

  // ─── read path ─────────────────────────────────────────────────────────────

  private scanRawRecords(): RawMemRecord[] {
    // xiaob 10+10 round-5: the scan is a scan-time trust-issuing surface — it must consume
    // pin-contained lines only. Pre-fix this whole-file-read every .jsonl in the lineage dir
    // with zero verification: noise bytes were parsed as memory truth, and since segments
    // legitimately carry crash-orphan noise (a prepare-time append torn before txn_log
    // commit), one honest crash left an unparseable trailing fragment that THREW every scan
    // forever — total recall DoS with no attacker anywhere. Bytes that did parse were
    // consumed with zero cryptographic authority. Noise outside every pin does not exist at
    // the structural consumption level — orphan, foreign, forged bytes earn nothing here.
    // consumption level is STRUCTURAL, not current-trust-state verified: the memory trust
    // system derives tiers per line (revoked/retired/unverified signers must stay visible so
    // derivation can annotate and deny them effect) — gating consumption itself on current
    // key validity would make trust-tiered history invisible wholesale. What must never be
    // consumed is bytes outside every pin, and those simply do not exist at this level.
    const { lines, corruptTxnIds } = this.engine.readStructuralLineageLines(this.namespaceId, this.spaceId, MEMORY_LINEAGE);
    if (corruptTxnIds.length > 0) {
      // a committed certificate whose pinned reality does not verify is corruption evidence —
      // serving a scan with committed memory silently missing could hide a forget tombstone
      // (resurfacing erased content) or drop memories without a trace. Refuse loudly.
      throw new Error(
        `memory scan refuses a silently incomplete view: ${corruptTxnIds.length} committed transaction(s) fail structural verification (${corruptTxnIds.slice(0, 3).join(',')}) — corruption evidence, run fsck`,
      );
    }
    const out: RawMemRecord[] = [];
    for (const line of lines) {
      const rec = line as ControlRecord;
      if (rec.kind !== 'control') continue;
      const type = (rec.payload as { type?: string }).type ?? '';
      if (!type.startsWith('mem:')) continue;
      out.push({
        payload: rec.payload as unknown as MemControlPayload,
        control_id: rec.control_id,
        created_at: rec.created_at,
        commit_txn_id: rec.commit_txn_id,
      });
    }
    return out;
  }

  private latestRevisionOf(memoryId: string): number | null {
    let latest: number | null = null;
    for (const rec of this.scanRawRecords()) {
      const p = rec.payload;
      if ((p.type === MEM_WRITE || p.type === MEM_UPDATE) && p.memory_id === memoryId) {
        latest = Math.max(latest ?? 0, p.revision);
      }
    }
    return latest;
  }

  private isForgotten(memoryId: string): boolean {
    return this.scanRawRecords().some((rec) => rec.payload.type === MEM_FORGET && rec.payload.memory_id === memoryId);
  }

  private decryptEntry(p: MemWritePayload, recordedAt: string): MemoryEntry | null {
    if (!this.keys.hasKey(this.spaceId, p.memory_id)) return null;
    try {
      const key = this.keys.readKey(this.spaceId, p.memory_id);
      const content = decryptMemoryContent(key, p.memory_id, p, [p.type, p.memory_id, String(p.revision)]);
      return {
        memory_id: p.memory_id,
        revision: p.revision,
        content,
        importance: p.importance,
        category: p.category,
        tags: [...p.tags],
        ...(p.entities ? { entities: [...p.entities] } : {}),
        valid_from: p.valid_from,
        valid_to: p.valid_to,
        ...(p.source ? { source: p.source } : {}),
        recorded_at: recordedAt,
        forgotten: false,
        superseded: false,
        kind: 'memory',
      };
    } catch (err) {
      if (err instanceof MemoryKeyMissingError) return null;
      throw err;
    }
  }

  private decryptProjection(p: MemProjectionPayload, recordedAt: string): MemoryEntry | null {
    if (!this.keys.hasKey(this.spaceId, p.projection_id)) return null;
    const key = this.keys.readKey(this.spaceId, p.projection_id);
    const content = decryptMemoryContent(key, p.projection_id, p, [MEM_PROJECTION, p.projection_id, '1']);
    return {
      memory_id: p.projection_id,
      revision: 1,
      content,
      importance: p.importance,
      category: p.category,
      tags: [...p.tags],
        ...(p.entities ? { entities: [...p.entities] } : {}),
      valid_from: p.valid_from,
      valid_to: p.valid_to,
      ...(p.source ? { source: p.source } : {}),
      recorded_at: recordedAt,
      forgotten: false,
      superseded: false,
      kind: 'projection',
      covers: p.covers.map((c) => ({ ...c })),
    };
  }

  /**
   * Derive trust evidence for one entry. Downward-only: missing proofs degrade, never throw.
   * Cache scopes to one scan call — many entries share committing txns in practice.
   */
  /**
   * Resolve endorsement signer facts from commit proofs (r4 endorsement ruling). Facts are
   * scan-derived, never trusted from payload self-claims — the signer identity comes from
   * the commit-intent proof, not the endorsement record's own fields.
   */
  private endorsementFacts(
    raw: ReadonlyArray<{ payload: MemEndorsePayload; commit_txn_id: string; recorded_at: string }>,
    cache: Map<string, ReturnType<typeof loadCommitIntentProof>>,
  ): Array<{
    cert_id: string;
    delegate_device_id: string;
    owner_device_id: string;
    signer_device_id: string | null;
    signer_public_key_spki_b64: string | null;
    committedAt: string;
  }> {
    const layout = this.engine.getLayout(this.namespaceId, this.spaceId);
    return raw.map((r) => {
      let proof: ReturnType<typeof loadCommitIntentProof> = null;
      if (r.commit_txn_id && r.commit_txn_id !== 'pending') {
        if (!cache.has(r.commit_txn_id)) {
          cache.set(r.commit_txn_id, loadCommitIntentProof(layout.rootDir, r.commit_txn_id));
        }
        proof = cache.get(r.commit_txn_id) ?? null;
      }
      return {
        cert_id: r.payload.cert_id,
        delegate_device_id: r.payload.delegate_device_id,
        owner_device_id: r.payload.owner_device_id,
        signer_device_id: proof?.signer_device_id ?? null,
        signer_public_key_spki_b64: proof?.public_key_spki_b64 ?? null,
        committedAt: r.recorded_at,
      };
    });
  }

  /**
   * Hardware ceremony step 1 (memory-hardware-ceremony-design): issue the challenge. Serial
   * enforced — a second begin while one is pending throws, so the operator can never be
   * ambiguous about which memory a touch confirms (xiaob D2). Reads the CURRENT content:
   * the challenge binds what the operator will be shown in the ceremony UI.
   */
  beginHardwareUpgrade(memoryId: string): { nonce: string; issued_at: string; challenge: string; content: string } {
    const entry = this.read(memoryId);
    if (!entry || entry.content === undefined || entry.content === null) {
      throw new Error(`memory ${memoryId} not found or content unreadable — nothing to upgrade`);
    }
    const content_sha256 = sha256Hex(entry.content);
    const issued = hwcertIssueCeremony(this.engine.homeDir, { memory_id: memoryId, content_sha256 });
    return { ...issued, content: entry.content };
  }

  /**
   * Hardware ceremony step 2: consume the pending ceremony and rewrite the content VERBATIM
   * carrying the hardware proof. The proof's nonce/issued_at must equal the consumed ceremony
   * values — a mismatch means the assertion was minted for a different challenge. Write-time
   * consumption is the freshness wall; scan-time binding equality is the second, stateless wall.
   */
  completeHardwareUpgrade(
    memoryId: string,
    proof: import('./hwcert.js').HardwareProof,
  ): { memory_id: string; revision: number; txn_id: string } {
    // verify-before-consume (round-6): the previous consume-FIRST order was a nonce-burn
    // DoS — the model holds the ceremony URL+token (returned in the MCP tool result) and
    // could POST junk proofs that consumed the nonce without writing, burning the operator's
    // in-flight touch and making hardware upgrade impossible while the model is active.
    // Only a cryptographically VALID proof — which requires the physical touch — may consume.
    const pending = hwcertPeekCeremony(this.engine.homeDir, memoryId); // throws if none pending
    if (proof.nonce !== pending.nonce || proof.issued_at !== pending.issued_at) {
      throw new Error('hardware proof does not match the pending ceremony — wrong challenge');
    }
    const entry = this.read(memoryId);
    if (!entry || entry.content == null) {
      throw new Error(`memory ${memoryId} unreadable at completion time`);
    }
    // write-time verification (r6 self-scan): completion previously committed the rewrite
    // WITHOUT verifying the proof cryptographically — a garbage proof minted a junk revision
    // (scan-time downgrade visibility polluted, revision spam). The ceremony is fail-closed
    // honest: invalid assertions never enter the immutable record at all.
    const cred = this.hwCredentials().find((c) => c.credential_id === proof.credential_id);
    if (!cred) {
      throw new Error(`hardware proof references unenrolled credential ${proof.credential_id} — refusing to commit`);
    }
    const verdict = hwcertVerifyAssertion({
      proof,
      credential: cred,
      memory_id: memoryId,
      plaintext_sha256: sha256Hex(entry.content),
    });
    if (!verdict.ok) {
      throw new Error(`hardware proof invalid — refusing to commit junk revision: ${verdict.failure ?? 'verification failed'}`);
    }
    // consumption is the point of no return: everything verifiable has verified. A write
    // failure after this burns a valid ceremony (operator re-touches) — rare and honest,
    // the inverse ordering was exploitable.
    hwcertConsumeCeremony(this.engine.homeDir, memoryId);
    // verbatim rewrite WITHOUT delegation — the owner device signs, exactly like the typed-YES path
    return this.update(
      memoryId,
      {
        content: entry.content,
        hardware_proof: proof,
      },
      { ceremonyCompletion: true },
    );
  }

  /**
   * Owner-side endorsement write (r4 endorsement ruling): the operator's init ceremony
   * commits a mem:endorse record embedding the cert identity. Signed by the engine identity
   * — which IS the owner key on the operator's node — making the endorsement unforgeable.
   * Endorsements carry no memory content: they never enter recall or the live bank view.
   */
  endorseDelegation(cert: import('./trust.js').DelegationCertificate): void {
    const payload: MemEndorsePayload = {
      type: MEM_ENDORSE,
      cert_id: cert.cert_id,
      delegate_device_id: cert.delegate_device_id,
      owner_device_id: cert.owner_device_id,
      endorsed_at: new Date().toISOString(),
    };
    this.commitMemRecords([payload]);
  }

  /** All delegate device ids ever endorsed in memory history (r12 support surface). */
  endorsedDelegateIds(): string[] {
    const { endorsements } = this.fold();
    return [...new Set(endorsements.map((e) => e.payload.delegate_device_id))];
  }

  private hwCredsCache: import('./hwcert.js').HardwareCredential[] | null = null;
  private hwCredentials(): import('./hwcert.js').HardwareCredential[] {
    if (this.hwCredsCache === null) {
      this.hwCredsCache = hwcertLoadCredentials(this.engine.homeDir);
    }
    return this.hwCredsCache;
  }

  private deriveTrust(
    commitTxnId: string | undefined,
    confirmationProof: import('../core/types.js').ConfirmationProof | undefined,
    decryptedContent: string | null,
    cache: Map<string, ReturnType<typeof loadCommitIntentProof>>,
    trustedKeys: readonly import('../core/types.js').TrustedDeviceKey[],
    extra?: {
      delegationCert?: import('./trust.js').DelegationCertificate;
      hardwareProof?: import('./hwcert.js').HardwareProof;
      memoryId?: string;
      operationKind?: string;
      committedAt?: string;
      endorsements?: ReadonlyArray<{
        cert_id: string;
        delegate_device_id: string;
        owner_device_id: string;
        signer_device_id: string | null;
        signer_public_key_spki_b64: string | null;
        committedAt?: string;
      }>;
    },
  ): MemoryTrustEvidence {
    const layout = this.engine.getLayout(this.namespaceId, this.spaceId);
    let proof: ReturnType<typeof loadCommitIntentProof> = null;
    if (commitTxnId && commitTxnId !== 'pending') {
      if (!cache.has(commitTxnId)) {
        cache.set(commitTxnId, loadCommitIntentProof(layout.rootDir, commitTxnId));
      }
      proof = cache.get(commitTxnId) ?? null;
    }
    return deriveMemoryTrustTier({
      proof,
      confirmationProof,
      decryptedContent,
      trustedKeys,
      ...(extra?.hardwareProof ? { hardwareProof: extra.hardwareProof } : {}),
      hardwareCredentials: this.hwCredentials(),
      ...(extra?.memoryId ? { memoryId: extra.memoryId } : {}),
      namespaceId: this.namespaceId,
      spaceId: this.spaceId,
      ownDeviceId: this.engine.identity.device_id,
      ...(extra?.delegationCert ? { delegationCert: extra.delegationCert } : {}),
      ...(extra?.operationKind ? { operationKind: extra.operationKind } : {}),
      ...(extra?.committedAt ? { committedAt: extra.committedAt } : {}),
      ...(extra?.endorsements ? { endorsements: extra.endorsements } : {}),
    });
  }

  /**
   * Shared live-projection coverage map: memory_id → max covered up_to_revision.
   * THE single implementation of coverage semantics — scan's projected view and
   * compression planning both consume this so the two can never drift apart
   * (xiaob review observation: the logic existed in two independent copies).
   */
  private liveCoverage(folded: {
    forgotten: Map<string, MemForgetPayload>;
    projections: Array<{ payload: MemProjectionPayload; recorded_at: string; coverageTrusted?: boolean }>;
  }): Map<string, number> {
    const coverage = new Map<string, number>();
    for (const pr of folded.projections) {
      if (folded.forgotten.has(pr.payload.projection_id)) continue;
      // round-15: untrusted projections never hide anything — the entries stay visible
      // as trust-annotated evidence but their coverage effect is structural hiding,
      // which requires device_verified-or-better provenance (same class as forget)
      if (pr.coverageTrusted === false) continue;
      for (const c of pr.payload.covers) {
        coverage.set(c.memory_id, Math.max(coverage.get(c.memory_id) ?? 0, c.up_to_revision));
      }
    }
    return coverage;
  }

  /** Folded state of the bank: memory_id → revisions, forget tombstones, projections. */
  private fold(): {
    revisions: Map<string, Array<{ payload: MemWritePayload; control_id: string; commit_txn_id: string; recorded_at: string }>>;
    recordedAt: Map<string, string>;
    forgotten: Map<string, MemForgetPayload>;
    projections: Array<{ payload: MemProjectionPayload; recorded_at: string; commit_txn_id: string; coverageTrusted?: boolean }>;
    endorsements: Array<{ payload: MemEndorsePayload; commit_txn_id: string; recorded_at: string }>;
    quarantined: MemoryEntry[];
    commitTxns: Map<string, string>;
    conflicts: Map<string, number[]>;
  } {
    const revisions = new Map<string, Array<{ payload: MemWritePayload; control_id: string; commit_txn_id: string; recorded_at: string }>>();
    const recordedAt = new Map<string, string>();
    const commitTxns = new Map<string, string>();
    const forgotten = new Map<string, MemForgetPayload>();
    const rawForgets: Array<{ payload: MemForgetPayload; commit_txn_id: string; recorded_at: string }> = [];
    const projections: Array<{ payload: MemProjectionPayload; recorded_at: string; commit_txn_id: string; coverageTrusted?: boolean }> = [];
    const endorsements: Array<{ payload: MemEndorsePayload; commit_txn_id: string; recorded_at: string }> = [];
    const quarantined: MemoryEntry[] = [];
    for (const rec of this.scanRawRecords()) {
      const p = rec.payload;
      if (p.type === MEM_WRITE || p.type === MEM_UPDATE) {
        const chainKey = p.memory_id;
        // r1-F1 federation quarantine: a hostile memory_id (unsafe key-tree path charset)
        // can only arrive via sync from a malicious/compromised device — local writes are
        // schema-rejected. Such entries must NEVER reach key-tree lookups (the lookup throws
        // and would crash the whole scan — one evil id was a total recall DoS). Quarantine:
        // excluded from the live view but surfaced as evidence, never silently dropped.
        if (!/^[A-Za-z0-9_-]+$/.test(chainKey)) {
          quarantined.push({
            memory_id: chainKey,
            revision: p.revision,
            importance: p.importance,
            category: p.category,
            tags: [...p.tags],
        ...(p.entities ? { entities: [...p.entities] } : {}),
            valid_from: p.valid_from,
            valid_to: p.valid_to,
            recorded_at: rec.created_at,
            quarantined_unsafe_id: true,
            forgotten: false,
            superseded: false,
            kind: 'memory',
          });
          continue;
        }
        if (typeof p.ciphertext_b64 === 'string' && p.ciphertext_b64.length > MEMORY_CIPHERTEXT_B64_QUARANTINE_CAP) {
          // round-8 federation twin: oversized foreign records quarantine at the fold —
          // excluded from the live view (never decrypted, never ranked, never injected),
          // surfaced as metadata-only evidence. Lossless history still carries the bytes
          // honestly; the recall path simply refuses to keep paying for them.
          quarantined.push({
            memory_id: chainKey,
            revision: p.revision,
            importance: p.importance,
            category: p.category,
            tags: [...p.tags],
            ...(p.entities ? { entities: [...p.entities] } : {}),
            valid_from: p.valid_from,
            valid_to: p.valid_to,
            recorded_at: rec.created_at,
            quarantined_oversized: true,
            forgotten: false,
            superseded: false,
            kind: 'memory',
          } as MemoryEntry);
          continue;
        }
        if (!revisions.has(chainKey)) revisions.set(chainKey, []);
        revisions.get(chainKey)?.push({
          payload: p,
          control_id: rec.control_id,
          commit_txn_id: rec.commit_txn_id,
          recorded_at: rec.created_at,
        });
      } else if (p.type === MEM_FORGET) {
        rawForgets.push({ payload: p, commit_txn_id: rec.commit_txn_id, recorded_at: rec.created_at });
      } else if (p.type === MEM_PROJECTION) {
        if (!/^[A-Za-z0-9_-]+$/.test(p.projection_id)) {
          quarantined.push({
            memory_id: p.projection_id,
            revision: 1,
            importance: p.importance,
            category: p.category,
            tags: [...p.tags],
        ...(p.entities ? { entities: [...p.entities] } : {}),
            valid_from: p.valid_from,
            valid_to: p.valid_to,
            recorded_at: rec.created_at,
            quarantined_unsafe_id: true,
            forgotten: false,
            superseded: false,
            kind: 'projection',
          });
          continue;
        }
        if (typeof p.ciphertext_b64 === 'string' && p.ciphertext_b64.length > MEMORY_CIPHERTEXT_B64_QUARANTINE_CAP) {
          // round-8 federation twin — projections encrypt their summary under the same
          // shape; the compression workflow's summaries are strictly smaller than the
          // memories they compress, so oversize here is abuse by the same construction
          quarantined.push({
            memory_id: p.projection_id,
            revision: 1,
            importance: p.importance,
            category: p.category,
            tags: [...p.tags],
        ...(p.entities ? { entities: [...p.entities] } : {}),
            valid_from: p.valid_from,
            valid_to: p.valid_to,
            recorded_at: rec.created_at,
            quarantined_oversized: true,
            forgotten: false,
            superseded: false,
            kind: 'projection',
          } as MemoryEntry);
          continue;
        }
        projections.push({ payload: p, recorded_at: rec.created_at, commit_txn_id: rec.commit_txn_id });
      } else if (p.type === MEM_ENDORSE) {
        endorsements.push({ payload: p, recorded_at: rec.created_at, commit_txn_id: rec.commit_txn_id });
      }
    }
    const conflicts = new Map<string, number[]>();
    for (const [id, chain] of revisions.entries()) {
      chain.sort((a, b) => a.payload.revision - b.payload.revision);
      const dupes: number[] = [];
      for (let i = 1; i < chain.length; i++) {
        if (chain[i].payload.revision === chain[i - 1].payload.revision && !dupes.includes(chain[i].payload.revision)) {
          dupes.push(chain[i].payload.revision);
        }
      }
      // conflict semantics: a chain is conflicted iff its MAXIMUM revision is duplicated.
      // A singular later revision causally supersedes both branches and IS the resolution —
      // the divergent history stays honestly in the chain but no longer conflicts the present.
      const maxRev = chain[chain.length - 1].payload.revision;
      const activeDupes = dupes.filter((d) => d === maxRev);
      if (activeDupes.length > 0) conflicts.set(id, activeDupes);
    }
    // trust-gated tombstones (round-14 CRITICAL): mem:forget previously applied
    // UNCONDITIONALLY — any forget record in history, from any device at any trust level,
    // tombstoned its target everywhere the ledger syncs. Forgetting is the most
    // destructive operation in the bank and it had zero provenance gating at scan time:
    // a hostile pinned device (or unverified import) could mass-tombstone critical
    // memories across the federation while keys stay alive locally — silent mass
    // unavailability masquerading as erasure. The tombstone now applies only when the
    // forget commit itself derives device_verified-or-better: your own devices may
    // legitimately erase; unverified/revoked evidence may not.
    {
      const trustedKeys = loadTrustedDeviceKeys(this.engine.homeDir).keys;
      const proofCache = new Map<string, ReturnType<typeof loadCommitIntentProof>>();
      const endorseFacts = this.endorsementFacts(endorsements, proofCache);
      const ACCEPT = EFFECTIVE_TRUST_TIERS;
      for (const f of rawForgets) {
        const ev = this.deriveTrust(f.commit_txn_id, undefined, null, proofCache, trustedKeys, {
          operationKind: MEM_FORGET,
          memoryId: f.payload.memory_id,
          committedAt: f.recorded_at,
          endorsements: endorseFacts,
          ...(f.payload.delegation_cert ? { delegationCert: f.payload.delegation_cert } : {}),
        });
        if (ACCEPT.has(ev.tier)) {
          forgotten.set(f.payload.memory_id, f.payload);
        }
        // rejected forgets stay in history as evidence — they simply never take effect
      }
      // round-15: projection COVERAGE is the same structural-effect class as forget —
      // a hostile foreign device could write projections covering arbitrary victim
      // memory_ids with inflated up_to_revision, hiding victim originals from the
      // projected view (the recall path) behind attacker-authored summaries. The
      // projection entries themselves stay visible as trust-annotated evidence, but
      // their hiding effect applies only when the projection commit derives
      // device_verified-or-better — same acceptance set as the forget gate.
      for (const pr of projections) {
        const ev = this.deriveTrust(pr.commit_txn_id, undefined, null, proofCache, trustedKeys, {
          operationKind: MEM_PROJECTION,
          memoryId: pr.payload.projection_id,
          committedAt: pr.recorded_at,
          endorsements: endorseFacts,
          ...(pr.payload.delegation_cert ? { delegationCert: pr.payload.delegation_cert } : {}),
        });
        pr.coverageTrusted = ACCEPT.has(ev.tier);
      }
    }
    return { revisions, recordedAt, commitTxns, forgotten, projections, endorsements, quarantined, conflicts };
  }

  read(memoryId: string): MemoryEntry | null {
    if (!/^[A-Za-z0-9_-]+$/.test(memoryId)) return null; // hostile-charset id — quarantined, never readable
    const { revisions, recordedAt, forgotten, projections, conflicts, endorsements } = this.fold();
    if (conflicts.has(memoryId)) {
      throw new MemoryConflictError(memoryId, conflicts.get(memoryId) ?? []);
    }
    if (forgotten.has(memoryId)) return null;
    const stamp = (e: MemoryEntry | null): MemoryEntry | null => {
      if (e) e.space_id = this.spaceId;
      return e;
    };
    // projections are addressable memories too
    const proj = projections.find((pr) => pr.payload.projection_id === memoryId);
    if (proj) return stamp(this.decryptProjection(proj.payload, proj.recorded_at));
    const chain = revisions.get(memoryId);
    if (!chain || chain.length === 0) return null;
    // trust derivation precedes tip selection (round-16): the gated tip is the newest
    // revision clearing EFFECTIVE_TRUST_TIERS — untrusted trailing revisions are evidence
    // in history, never what read() returns. Fallback to the ungated tip only when NO
    // revision clears the bar (import-discovery shape — attenuated cap-300, never invisible).
    // trust annotation — same derivation contract as scan (downgrade visibility included)
    const trustedKeys = loadTrustedDeviceKeys(this.engine.homeDir).keys;
    const proofCache = new Map<string, ReturnType<typeof loadCommitIntentProof>>();
    const endorseFacts = this.endorsementFacts(endorsements, proofCache);
    const strengthOf = (t: MemoryTrustTier | undefined) => (t ? TIER_STRENGTH.indexOf(t) : -1);
    const tierOf = new Map<string, MemoryTrustTier>();
    for (const node of chain) {
      let nodeContent: string | null = null;
      try {
        if (this.keys.hasKey(this.spaceId, node.payload.memory_id)) {
          const key = this.keys.readKey(this.spaceId, node.payload.memory_id);
          nodeContent = decryptMemoryContent(key, node.payload.memory_id, node.payload, [node.payload.type, node.payload.memory_id, String(node.payload.revision)]);
        }
      } catch {
        nodeContent = null;
      }
      tierOf.set(
        node.control_id,
        this.deriveTrust(node.commit_txn_id, node.payload.confirmation_proof, nodeContent, proofCache, trustedKeys, {
          ...(node.payload.delegation_cert ? { delegationCert: node.payload.delegation_cert } : {}),
          ...(node.payload.hardware_proof ? { hardwareProof: node.payload.hardware_proof } : {}),
          memoryId: node.payload.memory_id,
          operationKind: node.payload.type,
          committedAt: node.recorded_at,
          endorsements: endorseFacts,
        }).tier,
      );
    }
    const trustedNode = [...chain].reverse().find((n) => {
      const t = tierOf.get(n.control_id);
      return t !== undefined && EFFECTIVE_TRUST_TIERS.has(t);
    });
    const latest = trustedNode ?? chain[chain.length - 1];
    const entry = stamp(this.decryptEntry(latest.payload, latest.recorded_at));
    if (!entry) return null;
    const evidence = this.deriveTrust(
      latest.commit_txn_id,
      latest.payload.confirmation_proof,
      entry.content ?? null,
      proofCache,
      trustedKeys,
      {
        ...(latest.payload.delegation_cert ? { delegationCert: latest.payload.delegation_cert } : {}),
        ...(latest.payload.hardware_proof ? { hardwareProof: latest.payload.hardware_proof } : {}),
        memoryId: latest.payload.memory_id,
        operationKind: latest.payload.type,
        committedAt: latest.recorded_at,
        endorsements: endorseFacts,
      },
    );
    entry.trust_tier = evidence.tier;
    entry.evidence_kind = evidence.evidence_kind ?? null;
    const strongest = chain.reduce<MemoryTrustTier | undefined>(
      (acc, n) => (strengthOf(tierOf.get(n.control_id)) > strengthOf(acc) ? tierOf.get(n.control_id) : acc),
      undefined,
    );
    if (strongest && strengthOf(strongest) > strengthOf(evidence.tier)) entry.downgraded_from = strongest;
    return entry;
  }

  readProjection(projectionId: string): MemoryEntry | null {
    return this.read(projectionId);
  }

  // ─── cross-device key distribution (v1.1, contract §7) ────────────────────

  /**
   * Wrap memory keys for a recipient device. Default: all keys present in this
   * bank's local key tree (live or not — sync carries full history ciphertexts,
   * so the recipient needs keys for every decryptable entry, including superseded
   * revisions; forgotten keys are absent by construction and cannot leak here).
   * Wire placement: serialize each wrap JSON into the `<out>-wraps/` SIBLING directory
   * (never inside the sync package — unknown pieces poison import validation).
   */
  /**
   * xiaoc 10+10 round-4: forgetting is real deletion, and deletion is a property of the
   * EVIDENCE, not of the device where forget() happened to run. Pre-fix the shred executed
   * only locally — replicas receiving MEM_FORGET through sync kept their key files forever,
   * and since the ciphertext is lossless pinned history, the memory stayed readable on every
   * replica: crypto-shredding was structurally reversible in any federation. Erasure must
   * follow forget evidence wherever it propagates. Returns the ids shredded this pass.
   */
  enforceForgetErasure(): string[] {
    const forgotten = this.forgottenIds();
    const shredded: string[] = [];
    // round-7: one id's shred failure must not freeze erasure of the remaining forgotten
    // set (nor wedge scan, the universal consumption point, before the rest are attempted).
    // Every id is attempted; failures aggregate loud AFTER the pass completes.
    const failures: string[] = [];
    for (const id of forgotten) {
      try {
        if (this.keys.shredKey(this.spaceId, id)) shredded.push(id);
      } catch (err) {
        failures.push(`${id}: ${(err as Error).message}`);
      }
    }
    if (failures.length > 0) {
      throw new Error(`forget erasure incomplete — ${failures.length} id(s) resist shredding: ${failures.join('; ')}`);
    }
    return shredded;
  }

  private forgottenIds(): Set<string> {
    // xiaoc 10+10 round-5: erasure is irreversible destruction — it must consume the SAME
    // trust-gated fold the scan path uses, never raw scan data. Pre-fix this set was built
    // from ungated scanRawRecords: a revoked device's forget evidence — cryptographically
    // valid, structurally present, but scan-time rejected — still shredded victim keys,
    // nullifying revocation as incident response exactly when it matters most.
    return new Set(this.fold().forgotten.keys());
  }

  exportWrappedKeys(params: {
    targetDeviceId: string;
    recipientEncryptionPubB64: string;
    memoryIds?: string[];
  }): WrappedMemoryKey[] {
    const ids = params.memoryIds ?? this.keys.listKeyIds(this.spaceId);
    const out: WrappedMemoryKey[] = [];
    const forgotten = this.forgottenIds();
    for (const id of ids) {
      if (!this.keys.hasKey(this.spaceId, id)) continue;
      // never export resurrection material: a forgotten memory's key leaving this device
      // re-arming every replica it reaches is the crypto-shredding reversal vector (round-4)
      if (forgotten.has(id)) continue;
      const rawKey = this.keys.readKey(this.spaceId, id);
      out.push(
        wrapMemoryKey({
          memoryId: id,
          spaceId: this.spaceId,
          targetDeviceId: params.targetDeviceId,
          recipientEncryptionPubB64: params.recipientEncryptionPubB64,
          rawKey,
          senderIdentity: this.engine.identity,
          createdAt: this.engine.clock.wallIso(),
        }),
      );
    }
    return out;
  }

  /**
   * Import wrapped keys targeted at this device. Fail-closed per entry: wrong-target,
   * tampered, or conflicting wraps throw rather than silently merging. Returns the
   * per-entry outcome for honestly reporting partial application to the caller.
   * Import path: after the sync package verifies and imports, call this with every
   * wrap artifact found under `<pkg>-wraps/` — wrong-target entries skip, never throw.
   */
  importWrappedKeys(wraps: WrappedMemoryKey[]): {
    imported: string[];
    identical: string[];
    skipped_wrong_target: string[];
    conflicts: string[];
    refused_unauthenticated: string[];
    refused_forgotten: string[];
  } {
    const identity = this.engine.identity;
    if (!identity.encryption_private_key_pkcs8_b64 || !identity.encryption_public_key_spki_b64) {
      throw new Error('device identity has no encryption keypair — cannot unwrap memory keys');
    }
    const imported: string[] = [];
    const identical: string[] = [];
    const skipped: string[] = [];
    const conflicts: string[] = [];
    const refusedUnauthenticated: string[] = [];
    const refusedForgotten: string[] = [];
    // round-4: erasure follows evidence — any forget already resident here completes its
    // shred before this batch, so no ordering of sync-import vs wrap-import leaves residue
    this.enforceForgetErasure();
    const forgotten = this.forgottenIds();
    for (const wrap of wraps) {
      // hostile-charset memory_id in a wrap artifact (r1-F1 family): the key-tree write
      // would throw mid-import — quarantine as skip evidence instead, never crash the batch
      if (typeof wrap.memory_id !== 'string' || !/^[A-Za-z0-9_-]+$/.test(wrap.memory_id)) {
        skipped.push(String(wrap.memory_id));
        continue;
      }
      // malformed-shape guard (r7 self-scan): import wraps are JSON.parsed with zero
      // validation — missing/garbled fields crashed the whole batch mid-unwrap.
      // Quarantine malformed artifacts as skip evidence instead; batch survives.
      const shapeOk =
        typeof wrap.target_device_id === 'string' &&
        typeof wrap.ephemeral_pub_b64 === 'string' &&
        typeof wrap.nonce_b64 === 'string' &&
        typeof wrap.wrapped_b64 === 'string' &&
        typeof wrap.aad_sha256 === 'string' &&
        typeof wrap.created_at === 'string';
      if (!shapeOk) {
        skipped.push(wrap.memory_id);
        continue;
      }
      // xiaob 10+10 round-4: sender authentication precedes everything else. The wrap channel
      // is sibling-of-package — outside the closure hash — so the Ed25519 sender signature is the
      // only thing binding the artifact to a pinned trusted device. An attacker-crafted wrap
      // passes GCM trivially (they authored the ciphertext); what they cannot do is sign as a
      // device the operator pinned out-of-band. Unsigned or untrusted-signer wraps refuse here.
      if (typeof wrap.signer_device_id !== 'string' || typeof wrap.signature_b64 !== 'string') {
        refusedUnauthenticated.push(wrap.memory_id);
        continue;
      }
      const trustedKeys = loadTrustedDeviceKeys(this.engine.homeDir).keys;
      const signerKey = trustedKeys.find(
        (k) => k.device_id === wrap.signer_device_id && k.namespace_id === 'memory' && (k.space_id === this.spaceId || k.space_id === undefined) && k.status === 'active',
      );
      if (!signerKey || !verifyCanonicalObjectSignature(wrap, signerKey.public_key_spki_b64)) {
        refusedUnauthenticated.push(wrap.memory_id);
        continue;
      }
      if (wrap.target_device_id !== identity.device_id) {
        skipped.push(wrap.memory_id);
        continue;
      }
      if (wrap.space_id !== this.spaceId) {
        // wrong bank — a wrap artifact cannot cross banks silently
        throw new Error(
          `wrap for ${wrap.memory_id} belongs to bank space ${wrap.space_id}, not ${this.spaceId} — refusing cross-bank application`,
        );
      }
      const unwrapped = unwrapMemoryKey({
        wrap,
        recipientDeviceId: identity.device_id,
        recipientEncryptionPrivB64: identity.encryption_private_key_pkcs8_b64,
        recipientEncryptionPubB64: identity.encryption_public_key_spki_b64,
      });
      if (forgotten.has(unwrapped.memory_id)) {
        // an honestly-signed but STALE wrap must never resurrect a shredded key — sender
        // authentication binds the artifact to its author, not to its freshness (round-4)
        refusedForgotten.push(unwrapped.memory_id);
        continue;
      }
      const outcome = this.keys.writeKeyIfAbsent(this.spaceId, unwrapped.memory_id, unwrapped.rawKey);
      if (outcome === 'written') imported.push(unwrapped.memory_id);
      else if (outcome === 'identical') identical.push(unwrapped.memory_id);
      else {
        conflicts.push(unwrapped.memory_id);
        throw new Error(
          `key conflict for ${unwrapped.memory_id} — local key tree disagrees with the wrapped key; refusing to overwrite (evidence of corruption or attack, not a mergeable difference)`,
        );
      }
    }
    return { imported, identical, skipped_wrong_target: skipped, conflicts, refused_unauthenticated: refusedUnauthenticated, refused_forgotten: refusedForgotten };
  }

  // ─── automatic compression pipeline (charter pillar 1: compression as a
  //      reversible projection — automation changes the trigger, never the semantics) ───

  /**
   * Plan compression groups without mutating anything. Pure scan over live entries:
   * a memory is a compression candidate when it is
   *   (a) not forgotten, not a projection itself, and not already fully covered by a
   *       live projection at its current revision (auto-compression never re-compresses
   *       what is already projected — re-running the pipeline is a convergent no-op),
   *   (b) at or below the policy importance ceiling (importance floor protection:
   *       what matters most stays uncompressed and fully detailed),
   *   (c) older than the policy age threshold by record time.
   * Groups are formed per category, deterministically ordered (record time then id),
   * so repeated planning over the same state is byte-identical.
   */
  planCompression(policy: CompressionPolicy = {}): CompressionGroup[] {
    const minBatch = policy.min_batch ?? 2;
    const ceiling = policy.importance_ceiling ?? 400;
    const nowMs = Date.parse(policy.now ?? this.engine.clock.wallIso());
    const ageMs = (policy.older_than_days ?? 30) * 24 * 3600 * 1000;

    const folded = this.fold();
    const coverage = this.liveCoverage(folded);

    const candidates = this.scan({ view: 'full' }).filter((e) => {
      if (e.kind !== 'memory' || e.forgotten || e.superseded) return false;
      // conflicted chains are evidence awaiting reconciliation — compressing them behind
      // a projection would hide the divergence exactly when it must stay visible
      if (e.conflicted) return false;
      if ((coverage.get(e.memory_id) ?? 0) >= e.revision) return false;
      if (e.importance > ceiling) return false;
      if (policy.categories && !policy.categories.includes(e.category)) return false;
      const recordedMs = Date.parse(e.recorded_at);
      // fail-closed: an unparseable record time is corruption evidence, not a compression
      // candidate — compressing on a broken clock risks hiding what should stay verbatim
      if (Number.isNaN(recordedMs)) return false;
      if (nowMs - recordedMs < ageMs) return false;
      return true;
    });
    candidates.sort((a, b) =>
      a.recorded_at === b.recorded_at
        ? a.memory_id < b.memory_id
          ? -1
          : 1
        : a.recorded_at < b.recorded_at
          ? -1
          : 1,
    );

    const byCategory = new Map<string, MemoryEntry[]>();
    for (const e of candidates) {
      if (!byCategory.has(e.category)) byCategory.set(e.category, []);
      byCategory.get(e.category)?.push(e);
    }
    const groups: CompressionGroup[] = [];
    for (const [category, entries] of [...byCategory.entries()].sort()) {
      if (entries.length < minBatch) continue;
      groups.push({
        category,
        memory_ids: entries.map((e) => e.memory_id),
        entry_count: entries.length,
        total_importance: entries.reduce((acc, e) => acc + e.importance, 0),
        oldest_recorded_at: entries[0].recorded_at,
      });
    }
    return groups;
  }

  /**
   * Run one compression pass: plan, then for each group invoke the caller's summarizer
   * over decrypted entries and commit the result through the SAME project() path as
   * manual compression — automatic projections are semantically identical to manual
   * ones (reversible, lossless, cascade-forgettable); only the trigger is automated.
   * The summarizer is caller-supplied because summarization is model work; the bank
   * is a storage layer and never invents content.
   */
  runCompression(
    policy: CompressionPolicy,
    summarize: (entries: MemoryEntry[]) => string,
  ): { compressed_groups: number; projected_ids: string[]; skipped_groups: string[] } {
    const groups = this.planCompression(policy);
    const projectedIds: string[] = [];
    const skipped: string[] = [];
    for (const group of groups) {
      const entries = group.memory_ids
        .map((id) => this.read(id))
        .filter((e): e is MemoryEntry => e !== null);
      if (entries.length < (policy.min_batch ?? 2)) {
        skipped.push(group.category);
        continue;
      }
      const summary = summarize(entries);
      if (!summary || !summary.trim()) {
        skipped.push(group.category);
        continue;
      }
      const proj = this.project({
        memory_ids: entries.map((e) => e.memory_id),
        summary_content: summary,
        tags: ['auto-compression', group.category],
      });
      projectedIds.push(proj.projection_id);
    }
    return { compressed_groups: projectedIds.length, projected_ids: projectedIds, skipped_groups: skipped };
  }

  /**
   * Reconcile a divergent-revision conflict — the deliberate operation F5 made necessary.
   * Semantics: commit revision maxRev+1 causally superseding BOTH branches (the chain's
   * maximum becomes singular, which IS the resolution — divergent history stays honestly
   * in the chain but no longer conflicts the present). Merge content is caller-injected
   * (model/human reconciliation work stays caller-side — the bank never invents content).
   * The resolution update carries resolves_conflict: true — explicit reconciliation evidence
   * in the immutable record, so future readers can distinguish resolved forks from silent ones.
   */
  resolveConflict(
    memoryId: string,
    resolution: {
      merge_content: string;
      importance?: number;
      delegation?: {
        identity: import('../profile/local-offline/crypto-keys.js').LocalDeviceIdentity;
        cert: import('./trust.js').DelegationCertificate;
      };
    },
  ): { memory_id: string; revision: number; txn_id: string } {
    // Reconciliation content is ALWAYS caller-injected (xiaob ruling, consistent with the
    // compression pipeline's never-invent-content discipline): a convenience winner_revision
    // shape was deliberated and rejected — when both branches share a revision number, picking
    // "the first in scan order" is an implementation-detail leak, not a semantic. Callers read
    // both branches from scan and inject their judgment.
    if (!resolution.merge_content || !resolution.merge_content.trim()) {
      throw new Error('resolveConflict requires non-empty merge_content — reconciliation content is always caller-injected');
    }
    // evidence validation precedes state checks: a corrupted/expired cert is a loud stop
    // regardless of whether the target memory happens to be conflicted right now
    if (resolution.delegation) {
      assertDelegationClockValid(resolution.delegation.cert);
    }
    const folded = this.fold();
    const dupes = folded.conflicts.get(memoryId);
    if (!dupes) {
      throw new Error(`memory ${memoryId} is not conflicted — nothing to resolve`);
    }
    const chain = folded.revisions.get(memoryId) ?? [];
    const maxRev = chain[chain.length - 1].payload.revision;
    const content: string = resolution.merge_content;
    const revision = maxRev + 1;
    const key = this.keys.getOrCreateKey(this.spaceId, memoryId);
    assertMemoryContentSize(content);
    const enc = encryptMemoryContent(key, content, [MEM_UPDATE, memoryId, String(revision)]);
    // inherit metadata from the first max-revision branch (both branches diverged from the
    // same parent, so metadata is the merge base unless the caller overrides importance)
    const baseNode = chain.find((n) => n.payload.revision === maxRev) ?? chain[chain.length - 1];
    const base = baseNode.payload;
    const payload: MemWritePayload = {
      type: MEM_UPDATE,
      memory_id: memoryId,
      revision,
      supersedes_revision: maxRev,
      ...enc,
      encoding: 'utf8',
      importance: resolution.importance ?? base.importance,
      category: base.category,
      tags: [...base.tags],
      valid_from: base.valid_from,
      valid_to: base.valid_to,
      resolves_conflict: true,
      // delegation must plumb here too (r13 self-catch): a model-driven resolution signed
      // as owner would be a trust-escalation bypass of the entire delegation machinery.
    } as MemWritePayload;
    if (resolution.delegation) {
      if (resolution.delegation.cert.delegate_device_id !== resolution.delegation.identity.device_id) {
        throw new Error(
          'delegation cert/identity mismatch — the cert must bind the exact delegate device signing this write; mixed evidence is corruption, not configuration',
        );
      }
      payload.delegation_cert = resolution.delegation.cert;
    }
    const res = this.commitMemRecords(
      [payload],
      resolution.delegation ? { signer_override: resolution.delegation.identity } : undefined,
    );
    return { memory_id: memoryId, revision, txn_id: res.txn_id };
  }

  scan(filter: MemoryScanFilter = {}): MemoryEntry[] {
    const { revisions, recordedAt, forgotten, projections, conflicts, endorsements, quarantined } = this.fold();
    // round-4: erasure is a continuously-enforced invariant, not an event local to the
    // forgetting device — any forget evidence visible to this fold shreds the residue key
    // at the bank's universal consumption point, regardless of how the evidence arrived.
    // Cost is one existsSync per forgotten id; the at-rest immediacy complement lives in
    // the memory-sync import wiring.
    for (const id of forgotten.keys()) this.keys.shredKey(this.spaceId, id);
    const view = filter.view ?? 'full';
    const out: MemoryEntry[] = [];

    // coverage map for the projected view, from the single shared implementation
    const coverage = this.liveCoverage({ forgotten, projections });
    const trustedKeys = loadTrustedDeviceKeys(this.engine.homeDir).keys;
    const proofCache = new Map<string, ReturnType<typeof loadCommitIntentProof>>();
    const endorseFacts = this.endorsementFacts(endorsements, proofCache);
    const liveProjections: MemoryEntry[] = [];
    for (const pr of projections) {
      if (forgotten.has(pr.payload.projection_id)) continue;
      const entry = this.decryptProjection(pr.payload, pr.recorded_at);
      if (!entry) continue;
      // trust annotation for projections too (r3 self-scan F1): the revision-chain loop
      // never touches projections, so a delegate-written compression summary previously
      // escaped ALL ceiling mechanics — unannotated is uncapped retrieval-side, and a
      // distiller-driven projection of a critical memory would ride full importance,
      // bypassing the owner_delegated ceiling the delegation machinery exists to enforce.
      // The derivation inputs are at hand (commit txn + decrypted content), zero excuse.
      const projEvidence = this.deriveTrust(
        pr.commit_txn_id,
        undefined,
        entry.content ?? null,
        proofCache,
        trustedKeys,
        {
          // round-7 completion: the projection derivation previously omitted BOTH the cert
          // and the endorsement facts — even a correctly plumbed delegated projection would
          // fall through to device_verified (cert evidence invisible to scan). The r3-fix
          // comment above described exactly this hole class for ceilings; the delegation
          // inputs were equally at hand
          ...(pr.payload.delegation_cert ? { delegationCert: pr.payload.delegation_cert } : {}),
          operationKind: pr.payload.type,
          committedAt: pr.recorded_at,
          endorsements: endorseFacts,
        },
      );
      entry.trust_tier = projEvidence.tier;
      liveProjections.push(entry);
    }

    for (const [memoryId, chain] of revisions) {
      const isForgotten = forgotten.has(memoryId);
      const conflicted = conflicts.has(memoryId);
      let latestRev = chain[chain.length - 1].payload.revision;
      // per-revision tier derivation for downgrade visibility (xiaob F2): historical maximum
      // tier vs each entry's own tier — evidence on the surface, not just in history
      const tierOf = new Map<string, MemoryTrustTier>();
      const strengthOf = (t: MemoryTrustTier | undefined) => (t ? TIER_STRENGTH.indexOf(t) : -1);
      const decryptNode = (n: { payload: MemWritePayload }): string | null => {
        try {
          if (!this.keys.hasKey(this.spaceId, n.payload.memory_id)) return null;
          const key = this.keys.readKey(this.spaceId, n.payload.memory_id);
          return decryptMemoryContent(key, n.payload.memory_id, n.payload, [n.payload.type, n.payload.memory_id, String(n.payload.revision)]);
        } catch {
          return null;
        }
      };
      for (const node of chain) {
        // real decrypted content per node — the human_authority plaintext binding cannot
        // validate without it, and a contentless pre-pass silently undercounts historical
        // tier strength, killing downgrade evidence (probe-caught)
        const ev = this.deriveTrust(
          node.commit_txn_id,
          node.payload.confirmation_proof,
          decryptNode(node),
          proofCache,
          trustedKeys,
          {
            ...(node.payload.delegation_cert ? { delegationCert: node.payload.delegation_cert } : {}),
            ...(node.payload.hardware_proof ? { hardwareProof: node.payload.hardware_proof } : {}),
            memoryId: node.payload.memory_id,
            operationKind: node.payload.type,
            committedAt: node.recorded_at,
            endorsements: endorseFacts,
          },
        );
        tierOf.set(node.control_id, ev.tier);
      }
      const chainMaxStrength = Math.max(...chain.map((n) => strengthOf(tierOf.get(n.control_id))), -1);
      // visibility-gated tip (round-16 — the third form of the trust-blind-effect hole):
      // an unverified/revoked revision may sit in history as evidence but must never
      // BECOME the tip — otherwise foreign content silently replaces the victim's own
      // words at recall time. Symmetric with the forget and coverage gates: effect on
      // what is seen requires EFFECTIVE_TRUST_TIERS provenance. Fallback when NO revision
      // clears the bar: the import-discovery shape (honest foreign chain not yet pinned)
      // keeps the ungated tip — attenuated at cap-300 as before, never invisible.
      {
        const trustedTip = [...chain].reverse().find((n) => {
          const t = tierOf.get(n.control_id);
          return t !== undefined && EFFECTIVE_TRUST_TIERS.has(t);
        });
        if (trustedTip) latestRev = trustedTip.payload.revision;
      }
      for (const node of chain) {
        const p = node.payload;
        // revisions trailing past the gated tip are necessarily the below-bar evidence the
        // gate displaced — for live-view purposes they are superseded (effect denied), while
        // include_history scan still shows them with their true tier annotation
        const superseded = p.revision !== latestRev;
        // conflict branches: never silently drop one side of a divergence —
        // a same-revision sibling is conflict evidence, not history
        const isConflictBranch = conflicted && chain.some((q) => q !== node && q.payload.revision === p.revision);
        if (superseded && !filter.include_history && !isConflictBranch) continue;
        if (isForgotten) {
          if (!filter.include_forgotten_metadata) continue;
          out.push({
            memory_id: p.memory_id,
            revision: p.revision,
            importance: p.importance,
            category: p.category,
            tags: [...p.tags],
        ...(p.entities ? { entities: [...p.entities] } : {}),
            valid_from: p.valid_from,
            valid_to: p.valid_to,
            recorded_at: recordedAt.get(`${p.memory_id}@${p.revision}`) ?? '',
            forgotten: true,
            superseded,
            kind: 'memory',
          });
          continue;
        }
        // round-8: coverage must NEVER hide a conflicted chain. The projection summarized
        // ONE pre-fork branch — hiding the original exactly when it diverged destroys the
        // blackboard's conflict visibility at the moment it matters most. Compression
        // planning already excludes conflicted chains for the same reason; the projected
        // view was inconsistent with its own doctrine.
        if (view === 'projected' && !conflicted && (coverage.get(memoryId) ?? 0) >= p.revision) continue;
        const entry = this.decryptEntry(p, node.recorded_at);
        if (!entry) continue;
        entry.superseded = superseded && !isConflictBranch;
        if (conflicted) entry.conflicted = true;
        // trust annotation — re-derive with decrypted content so the human_authority
        // plaintext-binding check (Q1) can pass for real ceremonies
        const evidence = this.deriveTrust(
          node.commit_txn_id,
          p.confirmation_proof,
          entry.content ?? null,
          proofCache,
          trustedKeys,
          {
            ...(p.delegation_cert ? { delegationCert: p.delegation_cert } : {}),
            ...(p.hardware_proof ? { hardwareProof: p.hardware_proof } : {}),
            memoryId: p.memory_id,
            operationKind: p.type,
            committedAt: node.recorded_at,
            endorsements: endorseFacts,
          },
        );
        entry.trust_tier = evidence.tier;
        entry.evidence_kind = evidence.evidence_kind ?? null;
        const ownStrength = strengthOf(evidence.tier);
        if (chainMaxStrength > ownStrength) {
          // the chain once reached a stronger tier than this entry carries — surface it
          const strongest = chain.reduce<MemoryTrustTier | undefined>(
            (acc, n) => (strengthOf(tierOf.get(n.control_id)) > strengthOf(acc) ? tierOf.get(n.control_id) : acc),
            undefined,
          );
          if (strongest && strengthOf(strongest) > ownStrength) entry.downgraded_from = strongest;
        }
        out.push(entry);
      }
    }

    if (view === 'projected') {
      out.push(...liveProjections);
    }

    // federation quarantine evidence (r1-F1): hostile-id entries surface as metadata-only
    // markers — attack evidence visible, live view unpolluted, scan uncrashed
    out.push(...quarantined);
    for (const e of out) e.space_id = this.spaceId;
    const filtered = out.filter((e) => {
      if (filter.category && e.category !== filter.category) return false;
      if (filter.tags && filter.tags.length > 0 && !filter.tags.some((t) => e.tags.includes(t))) return false;
      if (filter.importance_min !== undefined && e.importance < filter.importance_min) return false;
      if (filter.valid_at) {
        const t = Date.parse(filter.valid_at);
        if (e.valid_from && Date.parse(e.valid_from) > t) return false;
        if (e.valid_to && Date.parse(e.valid_to) < t) return false;
      }
      if (filter.text) {
        if (e.content === undefined) return false;
        if (!e.content.includes(filter.text)) return false;
      }
      return true;
    });
    return filter.limit !== undefined ? filtered.slice(0, filter.limit) : filtered;
  }
}

/**
 * Cross-bank federation scan primitive: the retrieval layer should never have to
 * assemble per-bank loops itself. Scans each listed bank space over one shared engine
 * and merges into a single entry stream ordered by record time (then bank, then id for
 * determinism). Bank isolation is preserved — entries carry their space_id and no
 * cross-bank projection coverage is applied (a projection only covers memories inside
 * its own bank by construction: covers reference same-bank ids).
 */
export function scanAcrossBanks(
  engine: LocalOfflineEngine,
  spaceIds: readonly string[],
  filter: MemoryScanFilter = {},
  options: { namespaceId?: string } = {},
): MemoryEntry[] {
  const merged: MemoryEntry[] = [];
  for (const spaceId of spaceIds) {
    const bank = new MemoryBank(engine, { ...(options.namespaceId ? { namespaceId: options.namespaceId } : {}), spaceId });
    // per-bank limit makes no sense before the merge — apply it after ordering
    const { limit: _limit, ...rest } = filter;
    merged.push(...bank.scan(rest));
  }
  merged.sort((a, b) =>
    a.recorded_at === b.recorded_at
      ? (a.space_id ?? '') === (b.space_id ?? '')
        ? a.memory_id < b.memory_id
          ? -1
          : 1
        : (a.space_id ?? '') < (b.space_id ?? '')
          ? -1
          : 1
      : a.recorded_at < b.recorded_at
        ? -1
        : 1,
  );
  return filter.limit !== undefined ? merged.slice(0, filter.limit) : merged;
}

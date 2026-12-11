import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  assertSafeIdentifier,
  canonicalJson,
  canonicalSha256,
  newId,
  sha256Hex,
} from '../../core/canonical.js';
import type {
  ClockPort,
  CoordinationPort,
  StoragePort,
  SyncPackageDescriptor,
  SyncTransportPort,
} from '../../core/ports.js';
import {
  projectJournalState,
  projectMailboxState,
} from '../../core/state-machine.js';
import {
  SCHEMA_VERSION,
  type BlobManifestEntry,
  type CommitIntentProof,
  type ConfirmationProof,
  type ControlRecord,
  type CoreControlPayload,
  type CoreEventPayload,
  type EventPayload,
  type EventRecord,
  type FsckTxnStatus,
  type InputDependencyManifest,
  type InvocationRecord,
  type JournalEventRecord,
  type LineageAnchor,
  type NotifyReceiptRecord,
  type PublicationClosureProof,
  type ShardEntry,
  type LineageProjectionHealth,
  type LineageShardLine,
  type TransactionFinalizationCertificate,
  type TransactionManifest,
  type TrustedDeviceKey,
} from '../../core/types.js';
import { verifyProofBlobDeep } from '../../core/batch-attestation.js';
import { certBindsManifest, parseCertFilePayload, readCommittedCert, readCommittedManifest } from './committed-cert.js';
import { appendToSegment, isRangePinnedShard, orphanBytesReport, parseSegmentFileName, readSegmentRange, readShardPinnedBytes, selectAppendSegment, shardPinnedHash, SEGMENT_FILE_RE } from './segments.js';
import { compareHlc, HybridLogicalClock, type HlcTimestamp } from '../../core/hlc.js';
import {
  ensureExclusiveAcl,
  fsyncDirAbsolute,
  linkPreparedImmutable,
  probeHardLinkSupport,
  publishImmutable,
  writeAllToFd,
} from './acl-and-fs.js';
import {
  loadOrCreateDeviceIdentity,
  loadTrustedDeviceKeys,
  pinTrustedDeviceKey,
  resolveMachineFingerprint,
  signCommitIntentProof,
  verifyCanonicalObjectSignature,
  verifyCommitIntentProofCryptographicBinding,
  verifyCommitIntentProofSignature,
  type LocalDeviceIdentity,
  type LocalMachineIdentity,
} from './crypto-keys.js';
import { isOpaqueBinary, SlidingWindowRedactor } from './redaction.js';
import { GlobalConfirmationNonceStore, STATE_SCHEMA_DDL, StateStore, SystemClock } from './state-store.js';
import { assessTierDelivery, LOCAL_OFFLINE_TIER_CAPABILITIES } from './tier-capability.js';
import { UndeclaredOperationPolicyError } from '../../core/consistency.js';
import { coreRecordTypes } from '../../core/core-types.js';
import { CommitConflictError, TransactionContractError } from '../../core/errors.js';
import { type ProjectionContext, RecordTypeRegistry } from '../../core/registry.js';
import { assessEvidence, assessRecordEvidence, isLowEvidence } from '../../core/evidence.js';
import { UNATTESTED_OBSERVATION_FIELD } from './sync-package.js';


function directoryHasAnyFile(dirPath: string): boolean {
  if (!fs.existsSync(dirPath)) return false;
  for (const ent of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const child = path.join(dirPath, ent.name);
    if (ent.isFile()) return true;
    if (ent.isDirectory() && directoryHasAnyFile(child)) return true;
  }
  return false;
}

/**
 * §0.1.2.6 epoch_batch coverage resolution (Gap-3 L1): scan the space's committed lineage
 * shards for core:epoch_batch_certificate records and collect the record ids they explicitly
 * cover. Coverage is space-local: a certificate committed in another space does not lift the
 * grade here. Absence of coverage never upgrades — the conservative intermediate-state
 * grading stands.
 */
/**
 * deterministic implementation: a divergent lineage resolves by the pure rule iff EVERY
 * event type committed in it declares conflict_evidence:deterministic (mixed-type
 * lineages fall back to honest divergent_heads blanking — the rule must not arbitrate
 * types that never opted in) AND every divergent leaf head carries an HLC envelope
 * stamp. The winner is the greatest HLC, ties broken by anchor id bytes — the exact
 * total order DeterministicRuleArbiter.selectWinner enforces, applied to heads.
 */
function resolveDeterministicHead(
  registry: RecordTypeRegistry,
  lineageEventTypes: ReadonlySet<string>,
  leafAnchors: LineageAnchor[],
): string | null {
  if (lineageEventTypes.size === 0) return null;
  for (const t of lineageEventTypes) {
    const def = registry.find('event', t);
    if (!def || def.tiers?.conflict_evidence !== 'deterministic') return null;
  }
  // xiaob 5r-r3 probe: imported anchors carry attacker/shape-controlled stamps — import is
  // a byte copy and content addressing does not stop a constructor who computes the correct
  // sha. NaN/Infinity wall_ms or counter makes compareHlc non-total (NaN !== NaN), so the
  // winner becomes iteration-order-dependent — and iteration order follows each replica's
  // sync arrival order, delivering exactly the divergence the deterministic tier exists to
  // eliminate. A malformed stamp is therefore treated as NO stamp: honest blanking fallback,
  // same philosophy as mixed-type lineages. Iteration itself is canonicalized by anchor_id
  // so resolution is a pure function of content, never of scan order.
  const wellFormedHlc = (h: LineageAnchor['hlc']): h is NonNullable<LineageAnchor['hlc']> =>
    !!h &&
    Number.isFinite(h.wall_ms) &&
    Number.isFinite(h.counter) &&
    typeof h.node_id === 'string' && h.node_id.length > 0;
  const canonicalLeaves = [...leafAnchors].sort((x, y) => x.anchor_id.localeCompare(y.anchor_id));
  let winner: LineageAnchor | undefined;
  for (const a of canonicalLeaves) {
    if (!wellFormedHlc(a.hlc)) return null;
    if (!winner) {
      winner = a;
      continue;
    }
    const cmp = compareHlc(a.hlc, winner.hlc!);
    if (cmp > 0 || (cmp === 0 && a.anchor_id > winner.anchor_id)) {
      winner = a;
    }
  }
  return winner?.anchor_id ?? null;
}

// Shared coverage-credit filter (xiaoc 5r-r2/r4): a certificate's ids earn credit only when
// the proof blob exists at its content-addressed sha, deep-verifies (merkle recompute +
// inclusion folding), and cryptographically binds the claimed id. Anything less is a claim
// without evidence. Used by both the commit-time grading scan and the fsck evidence path.
function filterCreditableCoverageIds(
  cert: { proof_blob_ref?: unknown; covered_record_ids?: unknown; trust_domain_id?: unknown; resource_scope?: unknown; start_tick?: unknown; end_tick?: unknown },
  spaceRoot: string,
): string[] {
  const ids = cert.covered_record_ids;
  if (!Array.isArray(ids)) return [];
  const ref = typeof cert.proof_blob_ref === 'string' ? cert.proof_blob_ref : '';
  if (!/^[0-9a-f]{64}$/.test(ref)) return [];
  const blobPath = path.join(spaceRoot, 'blobs', 'objects', ref.slice(0, 2), ref);
  let blobBytes: Buffer;
  try {
    blobBytes = fs.readFileSync(blobPath);
  } catch { return []; }
  if (createHash('sha256').update(blobBytes).digest('hex') !== ref) return [];
  if (!verifyProofBlobDeep(new Uint8Array(blobBytes)).ok) return [];
  let blobCovered: string[] = [];
  let blobIdentity: { trust_domain_id?: unknown; resource_scope?: unknown; start_tick?: unknown; end_tick?: unknown } = {};
  try {
    const parsed = JSON.parse(blobBytes.toString('utf8')) as { covered_record_ids?: string[]; trust_domain_id?: unknown; resource_scope?: unknown; start_tick?: unknown; end_tick?: unknown };
    blobCovered = parsed.covered_record_ids ?? [];
    blobIdentity = parsed;
  } catch { return []; }
  // xiaob 5r-r5-f1: the proof must attest THIS certificate's facts, not some other
  // domain's. A certificate may reference a perfectly valid blob that covers the right
  // ids — but if the blob's trust domain, resource scope or tick range diverges from the
  // certificate's own claims, the proof attests a different resource in a different trust
  // domain and the coverage is laundered across the boundary. Identity binding is exact
  // equality on all four fields; a mismatch earns zero credit.
  if (
    blobIdentity.trust_domain_id !== cert.trust_domain_id ||
    blobIdentity.resource_scope !== cert.resource_scope ||
    blobIdentity.start_tick !== cert.start_tick ||
    blobIdentity.end_tick !== cert.end_tick
  ) {
    return [];
  }
  const bound = new Set(blobCovered);
  return ids.filter((id): id is string => typeof id === 'string' && bound.has(id));
}

// exported for the scan-binding adversarial probe (degradation-tiers.test) — the scan is
// the trust-issuing surface xiaoc's shard3 review found unguarded, and locking it requires
// direct observation rather than inference through downstream consumers
export function collectEpochBatchCoverage(committedRoot: string): { coveredIds: Set<string>; certificateCount: number } {
  const coveredIds = new Set<string>();
  let certificateCount = 0;
  if (!fs.existsSync(committedRoot)) return { coveredIds, certificateCount };
  // xiaoc 5r-r4 probe: coverage credit must bind to transaction-finalized content. The scan
  // reads raw shard bytes, and sync import is a byte copy — a foreign or hand-crafted shard
  // line carrying a certificate was credited even though no real transaction ever committed
  // it (probe: appended cert line erased the low-evidence note on the victim record). The
  // gate: the line's commit_txn_id must reference a cert-finalized transaction — the same
  // irreversible-commit evidence bar the rest of the system uses.
  const spaceRootDir = path.dirname(path.dirname(committedRoot));
  const txnsCommittedDir = path.join(spaceRootDir, 'transactions', 'committed');
  const finalizedTxnIds = new Set<string>();
  try {
    for (const f of fs.readdirSync(txnsCommittedDir)) {
      if (f.endsWith('.finalized.json')) finalizedTxnIds.add(f.slice(0, -'.finalized.json'.length));
    }
  } catch { /* no committed txns yet — no coverage credit is possible */ }
  // xiaoc 5r-r4 probe (sharper vector): the finalized-cert existence gate alone is not
  // sufficient — foreign bytes APPENDED into a legitimate transaction's shard file ride on
  // that transaction's finalized cert. The binding must be cryptographic: the shard file
  // containing the certificate line must hash-match the manifest of the very transaction
  // the line claims as its commit_txn_id. Each transaction writes its own shard file, so
  // the manifest sha pins exactly the bytes that transaction committed — appended forgery
  // breaks the match and earns nothing.
  // shard consolidation 2′: authenticity is range-aware. A coverage line earns credit only
  // when (a) the transaction it claims is cert-finalized, (b) the manifest is the one the
  // cert pins (digest binding, unchanged), (c) the entry for this file hash-verifies, and
  // (d) the line's own byte span lies inside the pinned range for range-pinned entries —
  // bytes outside any pinned range are orphans/foreign noise and earn zero credit, exactly
  // as appended bytes broke the whole-file hash in the legacy shape. Legacy entries keep
  // the whole-file semantics and pass no span.
  // scope derivation for scan-time signature verification (xiaoc 10+10 round-1): committedRoot
  // is <home>/namespaces/<ns>/spaces/<space>/history/committed — keys live at home level.
  const scanSpaceId = path.basename(spaceRootDir);
  const scanNamespaceId = path.basename(path.dirname(path.dirname(spaceRootDir)));
  const scanHomeDir = path.dirname(path.dirname(path.dirname(path.dirname(spaceRootDir))));
  const scanTrustedKeys = loadTrustedDeviceKeys(scanHomeDir).keys;
  const shardAuthenticCache = new Map<string, boolean>();
  const shardAuthentic = (
    txnId: string,
    shardFilePath: string,
    shardRelFromRoot: string,
    lineByteStart?: number,
    lineByteEnd?: number,
  ): boolean => {
    const cacheKey = `${txnId}${shardRelFromRoot}${lineByteStart ?? ''}${lineByteEnd ?? ''}`;
    const cached = shardAuthenticCache.get(cacheKey);
    if (cached !== undefined) return cached;
    let ok = false;
    try {
      // xiaoc shard3-review probe (shape-invariant hole the wrapper made visible): the scan
      // must not only hash-match the shard against the manifest — it must verify the manifest
      // IS the one the certificate pins. Pre-fix an attacker rewrote the embedded (or separate)
      // manifest to a forged copy whose shard entries pin tampered shard bytes, cert untouched,
      // and scan-time coverage credit was granted without any digest binding — fsck would catch
      // it later, but the trust effect was already issued at scan time. The binding is cheap:
      // cert.manifest_hash must equal the digest of the very manifest being trusted.
      const certPayload = readCommittedCert(txnsCommittedDir, txnId);
      const manifest = readCommittedManifest(txnsCommittedDir, txnId) as {
        manifest_hash?: string;
        shards?: Array<{ relative_path?: string; sha256?: string; byte_offset?: number; byte_length?: number; range_sha256?: string }>;
      } | null;
      if (!certPayload || !manifest) throw new Error('proof files unreadable');
      if (!certBindsManifest(certPayload.cert, manifest as unknown as Record<string, unknown>)) {
        throw new Error('manifest does not bind to the pinning certificate');
      }
      // xiaoc 10+10 round-1: hash self-consistency is not authority. Pre-fix a malicious sync
      // source could fabricate an entire committed transaction — self-consistent hashes, stale
      // or absent signature — and scan-time coverage credit laundered trust effects onto victim
      // record ids with zero cryptographic authority (probe: wholesale-forged fixture, red-green
      // locked). ed25519 proofs must verify against pinned keys at scan time (genesis self-pinning
      // covers the honest single-device path); local_hash_integrity asserts nothing cryptographic
      // by construction and keeps its single-device-TCB meaning — a signature has nothing to add.
      if (certPayload.cert.commit_intent_proof?.mode === 'ed25519_signed') {
        const sigCheck = verifyCommitIntentProofSignature(
          certPayload.cert.commit_intent_proof,
          scanTrustedKeys,
          txnId,
          scanNamespaceId,
          scanSpaceId,
        );
        if (!sigCheck.valid) throw new Error(`commit intent signature invalid at scan time: ${sigCheck.reason ?? 'untrusted'}`);
      }
      const entry = (manifest.shards ?? []).find((sh) => sh.relative_path === shardRelFromRoot);
      if (!entry) throw new Error('no shard entry for this file');
      if (typeof entry.byte_offset === 'number' && typeof entry.byte_length === 'number' && typeof entry.range_sha256 === 'string') {
        if (lineByteStart === undefined || lineByteEnd === undefined) throw new Error('range-pinned entry requires line span');
        if (lineByteStart < entry.byte_offset || lineByteEnd > entry.byte_offset + entry.byte_length) {
          throw new Error('line outside pinned range — orphan or foreign bytes earn zero credit');
        }
        const range = readSegmentRange(shardFilePath, entry.byte_offset, entry.byte_length);
        if (!range) throw new Error('pinned range unreadable');
        const actualSha = createHash('sha256').update(range).digest('hex');
        ok = actualSha === entry.range_sha256;
      } else {
        const shardBytes = fs.readFileSync(shardFilePath);
        const actualSha = createHash('sha256').update(shardBytes).digest('hex');
        ok = entry.sha256 === actualSha;
      }
    } catch { ok = false; }
    shardAuthenticCache.set(cacheKey, ok);
    return ok;
  };
  for (const lineageDir of fs.readdirSync(committedRoot)) {
    const dir = path.join(committedRoot, lineageDir);
    try {
      if (!fs.statSync(dir).isDirectory()) continue;
    } catch { continue; }
    for (const shard of fs.readdirSync(dir).filter((f) => f.endsWith('.jsonl'))) {
      // byte-accurate line iteration: each line's byte span must be known so range-pinned
      // authenticity can check containment (lines outside the pinned range earn no credit).
      const fileBuf = fs.readFileSync(path.join(dir, shard));
      let scanPos = 0;
      const byteLines: Array<{ line: string; start: number; end: number }> = [];
      for (const rawLine of fileBuf.toString('utf8').split(/\r?\n/)) {
        const start = scanPos;
        scanPos += Buffer.byteLength(rawLine, 'utf8') + 1;
        byteLines.push({ line: rawLine, start, end: scanPos });
      }
      for (const { line, start: lineByteStart, end: lineByteEnd } of byteLines) {
        if (!line.trim() || !line.includes('core:epoch_batch_certificate')) continue;
        try {
          const rec = JSON.parse(line) as { kind?: string; payload?: { type?: string; certificate?: { covered_record_ids?: unknown } } };
          if (rec.kind !== 'control' || rec.payload?.type !== 'core:epoch_batch_certificate') continue;
          const lineTxnId = (rec as { commit_txn_id?: string }).commit_txn_id;
          if (!lineTxnId || lineTxnId === 'pending' || !finalizedTxnIds.has(lineTxnId)) continue;
          const shardFilePath = path.join(dir, shard);
          const shardRel = path.posix.join('history', 'committed', lineageDir, shard);
          if (!shardAuthentic(lineTxnId, shardFilePath, shardRel, lineByteStart, lineByteEnd)) continue;
          const ids = rec.payload.certificate?.covered_record_ids;
          if (!Array.isArray(ids)) continue;
          // xiaoc 5r-r2: coverage credit requires a verifiable audit trail. The blob is
          // content-addressed, so its presence at the claimed sha pins the exact bytes the
          // certificate names; deep verification recomputes the merkle tree so an internally
          // inconsistent blob cannot launder coverage either. A certificate whose proof blob
          // is missing or invalid is a claim without evidence — no credit.
          const creditable = filterCreditableCoverageIds(
            rec.payload.certificate as { proof_blob_ref?: unknown; covered_record_ids?: unknown },
            path.dirname(path.dirname(committedRoot)),
          );
          if (creditable.length === 0) continue;
          certificateCount += 1;
          for (const id of creditable) coveredIds.add(id);
        } catch { /* malformed lines are fsck's domain */ }
      }
    }
  }
  return { coveredIds, certificateCount };
}

/**
 * L9 pin ledger: record ids imported as unattested observations. The pin is durable space
 * state written at import time; grading consults it for the record's lifetime — a pinned
 * record is evidence grade unknown no matter how strongly its type is registered locally,
 * because the birth attestation reality cannot be retroactively upgraded.
 */
function readUnattestedPins(spaceRoot: string): Set<string> {
  const pins = new Set<string>();
  const ledgerPath = path.join(spaceRoot, 'sync-meta', 'unattested-observations.jsonl');
  if (!fs.existsSync(ledgerPath)) return pins;
  for (const line of fs.readFileSync(ledgerPath, 'utf8').split(/\r?\n/)) {
    if (!line.trim()) continue;
    try {
      const id = (JSON.parse(line) as { record_id?: string }).record_id;
      if (typeof id === 'string' && id) pins.add(id);
    } catch { /* malformed ledger lines are fsck's domain */ }
  }
  return pins;
}

export class FencingViolationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FencingViolationError';
  }
}

export { CommitConflictError, TransactionContractError };

export class SimulatedCrashError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SimulatedCrashError';
  }
}


/** Storage fingerprint covering both the SQLite layout and registered record-type semantics. */
export function recordRegistryFormatFingerprint(registry: RecordTypeRegistry): string {
  const recordTypes = registry
    .list()
    .map((def) => ({
      domain: def.domain,
      namespace: def.namespace,
      type: def.type,
      contract_version: def.contract_version,
      policy: def.policy,
      requires_certificate: Boolean(def.policy.requires_certificate),
      has_validate: Boolean(def.validate),
      has_sanitize: Boolean(def.sanitize),
      has_project: Boolean(def.project),
      has_evidence: Boolean(def.evidence),
      has_verify_certificate: Boolean(def.verifyCertificate),
      has_required_blob_refs: Boolean(def.requiredBlobRefs),
    }))
    .sort((a, b) => `${a.domain}:${a.namespace}:${a.type}`.localeCompare(`${b.domain}:${b.namespace}:${b.type}`));
  return sha256Hex(
    canonicalJson({
      format_semantics_version: 4,
      sqlite_schema: STATE_SCHEMA_DDL.replace(/\s+/g, ' ').trim(),
      record_types: recordTypes,
    }),
  ).slice(0, 16);
}

export interface StagedBlobInput {
  bytes: Uint8Array | string;
  sync_policy?: 'approved' | 'local_only' | 'unscannable_binary';
  media_type?: string;
}

export interface StagedLineageInput {
  lineage_id: string;
  expected_parent_head: string | null;
  anchor: LineageAnchor;
  events: EventRecord[];
  controls?: ControlRecord[];
  invocations?: LineageShardLine[];
}

export interface TransactionSpec {
  space_id: string;
  is_new_space?: boolean;
  coordinator_lineage_id?: string;
  affected_lineages: StagedLineageInput[];
  expected_journal_head?: string | null;
  journal_events?: JournalEventRecord[];
  blobs?: Record<string, StagedBlobInput>;
  input_dependency_manifests?: InputDependencyManifest[];
  provenance_refs?: string[];
  /** Fencing-generation CAS checked and claimed under the commit lock: each resource moves expected -> expected+1. */
  resource_epoch_claims?: Array<{ resource_id: string; expected_epoch: number }>;
}

function assertRecordInStagedLineage(
  kind: string,
  recordLineageId: string,
  stagedLineageId: string,
): void {
  if (recordLineageId !== stagedLineageId) {
    throw new TransactionContractError(
      `${kind} lineage_id ${JSON.stringify(recordLineageId)} does not match staged lineage ${JSON.stringify(stagedLineageId)}`,
    );
  }
}

/**
 * Enforces the transaction/lineage contract before any object is staged:
 * a shard may only mutate the lineage it is leased under, an anchor must belong
 * to the transaction's space, and an existing lineage's replacement head must
 * causally include the expected parent head it compare-and-swapped against.
 */
function assertStagedTransactionContracts(spec: TransactionSpec): void {
  const seenLineages = new Set<string>();
  const seenAnchorIds = new Set<string>();
  for (const sInput of spec.affected_lineages) {
    if (seenLineages.has(sInput.lineage_id)) {
      throw new TransactionContractError(
        `Duplicate affected lineage ${JSON.stringify(sInput.lineage_id)} in transaction`,
      );
    }
    seenLineages.add(sInput.lineage_id);
    if (seenAnchorIds.has(sInput.anchor.anchor_id)) {
      throw new TransactionContractError(
        `Duplicate anchor_id ${sInput.anchor.anchor_id} in transaction`,
      );
    }
    seenAnchorIds.add(sInput.anchor.anchor_id);

    if (sInput.anchor.space_id !== spec.space_id) {
      throw new TransactionContractError(
        `Anchor ${sInput.anchor.anchor_id} space_id ${JSON.stringify(sInput.anchor.space_id)} does not match transaction space ${JSON.stringify(spec.space_id)}`,
      );
    }
    if (sInput.anchor.lineage_id !== sInput.lineage_id) {
      throw new TransactionContractError(
        `Anchor ${sInput.anchor.anchor_id} lineage_id ${JSON.stringify(sInput.anchor.lineage_id)} does not match staged lineage ${JSON.stringify(sInput.lineage_id)}`,
      );
    }
    if (
      sInput.expected_parent_head !== null &&
      !sInput.anchor.parents.includes(sInput.expected_parent_head)
    ) {
      throw new TransactionContractError(
        `Anchor ${sInput.anchor.anchor_id} does not causally include expected parent head ${sInput.expected_parent_head} for lineage ${sInput.lineage_id}`,
      );
    }

    for (const ev of sInput.events) {
      assertRecordInStagedLineage('event', ev.lineage_id, sInput.lineage_id);
    }
    for (const inv of sInput.invocations ?? []) {
      assertRecordInStagedLineage('invocation', inv.lineage_id, sInput.lineage_id);
      if (inv.kind !== 'invocation') {
        throw new TransactionContractError('staged invocation record kind mismatch');
      }
      validateInvocationRecordShape(inv);
    }
    for (const ctrl of sInput.controls ?? []) {
      assertRecordInStagedLineage('control', ctrl.lineage_id, sInput.lineage_id);
      if (ctrl.payload.type === 'core:anchor') {
        const embedded = (ctrl.payload as Extract<CoreControlPayload, { type: 'core:anchor' }>).anchor;
        if (embedded.space_id !== spec.space_id || embedded.lineage_id !== sInput.lineage_id) {
          throw new TransactionContractError(
            `Embedded anchor control ${embedded.anchor_id} does not match transaction space/staged lineage`,
          );
        }
      }
    }
  }

  for (const je of spec.journal_events ?? []) {
    if (je.space_id !== spec.space_id) {
      throw new TransactionContractError(
        `Journal event ${je.journal_event_id} space_id ${JSON.stringify(je.space_id)} does not match transaction space ${JSON.stringify(spec.space_id)}`,
      );
    }
  }

  // Write-time acyclicity (xaudit6-cycle): anchor ids are random rather than content-bound,
  // so without an explicit check the write path itself can commit self-loops or intra-transaction
  // mutual reference cycles (parents satisfy the CAS head inclusion yet still loop). Committed
  // anchors are immutable and can never reference future staged anchors, so any cycle a
  // transaction could introduce consists entirely of its own staged nodes — checking the staged
  // subgraph is sound and complete for write-time prevention. Committed-side and injected cycles
  // are quarantined by the fsck/read/sync closure checks.
  const stagedAnchorEdges = spec.affected_lineages.map(
    (sInput) => [sInput.anchor.anchor_id, sInput.anchor.parents] as const,
  );
  const unpeeledStagedAnchorIds = unpeeledCycleNodes(stagedAnchorEdges);
  const cyclicStagedAnchor = spec.affected_lineages.find((sInput) =>
    unpeeledStagedAnchorIds.has(sInput.anchor.anchor_id),
  );
  if (cyclicStagedAnchor) {
    throw new TransactionContractError(
      `Anchor ${cyclicStagedAnchor.anchor.anchor_id} forms a causal reference cycle within this transaction (self-loop or mutual parent references) — anchor parent graphs must be acyclic`,
    );
  }
  // Cross-type unified write-time acyclicity (xaudit7 r1): dependency edges must join the SAME
  // graph as anchor parents and journal predecessors — a dependency on an event/message emitted
  // by an anchor of this very transaction is a causal claim on that carrier anchor, so a cycle
  // woven through events (B parents A; A depends on B's event) must not evade detection.
  const stagedEventCarrier = new Map<string, string>();
  const stagedMessageCarrier = new Map<string, string>();
  for (const sInput of spec.affected_lineages) {
    for (const ev of sInput.events ?? []) {
      stagedEventCarrier.set(ev.event_id, sInput.anchor.anchor_id);
      const payload = (ev as { payload?: { type?: string; message_id?: string } }).payload;
      if (payload?.type === 'core:cross_stream_message' && typeof payload.message_id === 'string') {
        stagedMessageCarrier.set(payload.message_id, sInput.anchor.anchor_id);
      }
    }
  }
  const stagedDepTargets = (spec.input_dependency_manifests ?? []).flatMap((m) =>
    m.items
      .filter((item) => item.ref_type !== 'blob' && item.ref_type !== 'artifact')
      .map((item) => {
        if (item.ref_type === 'cross_stream_message') {
          return stagedMessageCarrier.get(item.target_id) ?? item.target_id;
        }
        if (item.ref_type === 'event_range') {
          return stagedEventCarrier.get(item.target_id) ?? item.target_id;
        }
        return item.target_id;
      }),
  );
  const stagedUnifiedEdges: Array<readonly [string, readonly string[]]> = spec.affected_lineages.map(
    (sInput) => [sInput.anchor.anchor_id, [...sInput.anchor.parents, ...stagedDepTargets]] as const,
  );
  for (const je of spec.journal_events ?? []) {
    stagedUnifiedEdges.push([je.journal_event_id, je.causal_predecessors]);
  }
  const unpeeledStagedUnified = unpeeledCycleNodes(stagedUnifiedEdges);
  const cyclicUnifiedNode = spec.affected_lineages.find((sInput) =>
    unpeeledStagedUnified.has(sInput.anchor.anchor_id),
  );
  if (cyclicUnifiedNode) {
    throw new TransactionContractError(
      `Anchor ${cyclicUnifiedNode.anchor.anchor_id} forms a causal reference cycle within this transaction through the unified parent/predecessor/dependency graph (spec §1.1) — causal graphs must be acyclic across edge types`,
    );
  }
  const stagedJournalEdges = (spec.journal_events ?? []).map(
    (je) => [je.journal_event_id, je.causal_predecessors] as const,
  );
  const unpeeledStagedJournalIds = unpeeledCycleNodes(stagedJournalEdges);
  const cyclicStagedJournal = (spec.journal_events ?? []).find((je) =>
    unpeeledStagedJournalIds.has(je.journal_event_id),
  );
  if (cyclicStagedJournal) {
    throw new TransactionContractError(
      `Journal event ${cyclicStagedJournal.journal_event_id} forms a causal predecessor cycle within this transaction — the journal DAG must be acyclic`,
    );
  }
}

function isSafeTxnComponent(value: string): boolean {
  try {
    assertSafeIdentifier('txn_component', value);
    return true;
  } catch {
    return false;
  }
}

function paddedShardSeq(seq: number | undefined): string | null {
  if (!Number.isInteger(seq) || seq === undefined || seq <= 0) return null;
  return String(seq).padStart(6, '0');
}

// shard consolidation phase 2′: canonical shard paths are dual-shape forever. Legacy
// per-transaction files are `<seq>_<txn>.jsonl`; range-pinned entries live in per-writer
// segments `seg_<writer>_<NNNNNN>.jsonl`. The writer id in the segment name is path
// metadata, not trust input — the pin chain validates bytes, never names.
// segment canonical rule: correct directory + well-formed per-writer segment filename.
// Anything deeper (which writer, which sequence) is path metadata, never trust input.
function canonicalSegmentRelPath(shard: ShardEntry, kind: 'lineage' | 'journal'): string | null {
  if (!isRangePinnedShard(shard)) return null;
  const parts = shard.relative_path.split('/');
  const fileName = parts[parts.length - 1] ?? '';
  if (!SEGMENT_FILE_RE.test(fileName)) return null;
  const prefix = kind === 'lineage'
    ? ['history', 'committed', shard.lineage_id ?? '']
    : ['coordination', 'journal', 'committed'];
  const expected = path.posix.join(...prefix, fileName);
  return shard.relative_path === expected ? expected : null;
}

function canonicalLineageShardPath(shard: ShardEntry, txnId: string): string | null {
  if (!shard.lineage_id || !isSafeTxnComponent(shard.lineage_id)) return null;
  if (isRangePinnedShard(shard)) return canonicalSegmentRelPath(shard, 'lineage');
  const seq = paddedShardSeq(shard.seq);
  if (!seq) return null;
  return path.posix.join('history', 'committed', shard.lineage_id, `${seq}_${txnId}.jsonl`);
}

function canonicalJournalShardPath(shard: ShardEntry, txnId: string): string | null {
  if (isRangePinnedShard(shard)) return canonicalSegmentRelPath(shard, 'journal');
  const seq = paddedShardSeq(shard.seq);
  if (!seq) return null;
  return path.posix.join('coordination', 'journal', 'committed', `${seq}_${txnId}.jsonl`);
}

function canonicalBlobObjectPath(blob: { relative_path: string; manifest: BlobManifestEntry }): string | null {
  const sha = blob.manifest.sha256;
  if (!/^[0-9a-f]{64}$/.test(sha)) return null;
  return path.posix.join('blobs', 'objects', sha.slice(0, 2), sha);
}

/** Resolves a canonical artifact path without following final symlinks or symlinked parents outside the thread root. */
function existingRegularFileInsideRoot(rootDir: string, relativePath: string): string | null {
  const absolute = path.join(rootDir, ...relativePath.split('/'));
  try {
    if (!fs.lstatSync(absolute).isFile()) return null;
    const realRoot = fs.realpathSync(rootDir);
    const realTarget = fs.realpathSync(absolute);
    const relCheck = path.relative(realRoot, realTarget);
    if (relCheck.startsWith('..') || path.isAbsolute(relCheck)) return null;
    return absolute;
  } catch {
    return null;
  }
}

/**
 * Kahn-peeling cycle detection over id-reference graphs (anchor parents / journal
 * predecessors). Anchor ids are random rather than content-bound, so a malicious or
 * compromised trusted device — or a write-path validation gap — can inject self-loops or
 * mutual reference cycles whose every parent "exists, is unique, and is not broken",
 * evading existence-only closure checks. Peel every node whose in-graph parents are fully
 * peeled; whatever remains unpeeled is part of a cycle or hangs downstream of one.
 */
function unpeeledCycleNodes(edges: ReadonlyArray<readonly [string, readonly string[]]>): Set<string> {
  const inGraph = new Set<string>();
  const parentsOf = new Map<string, string[]>();
  for (const [id, parents] of edges) {
    if (inGraph.has(id)) continue; // duplicates are already broken via the count check
    inGraph.add(id);
    parentsOf.set(id, [...parents]);
  }
  const remaining = new Map<string, number>();
  const dependents = new Map<string, string[]>();
  for (const [id, parents] of parentsOf) {
    const inGraphParents = parents.filter((p) => inGraph.has(p));
    remaining.set(id, inGraphParents.length);
    for (const p of inGraphParents) {
      const list = dependents.get(p) ?? [];
      list.push(id);
      dependents.set(p, list);
    }
  }
  const queue: string[] = [];
  for (const [id, count] of remaining) if (count === 0) queue.push(id);
  const peeled = new Set<string>();
  while (queue.length > 0) {
    const id = queue.pop()!;
    if (peeled.has(id)) continue;
    peeled.add(id);
    for (const dependent of dependents.get(id) ?? []) {
      const left = (remaining.get(dependent) ?? 0) - 1;
      remaining.set(dependent, left);
      if (left === 0) queue.push(dependent);
    }
  }
  const unpeeled = new Set<string>();
  for (const id of inGraph) if (!peeled.has(id)) unpeeled.add(id);
  return unpeeled;
}

/** Returns the subset whose anchor parent chain is fully present, propagating closure failures iteratively. */
function filterAnchorClosureVerifiedTxns<
  T extends {
    manifest: TransactionManifest;
    anchors: LineageAnchor[];
    journalEvents?: JournalEventRecord[];
    shardLinesByLineage?: Map<string, LineageShardLine[]>;
    requiredBlobRefs?: string[];
  },
>(txns: readonly T[]): T[] {
  const anchorToTxn = new Map<string, string>();
  const anchorCounts = new Map<string, number>();
  const journalToTxn = new Map<string, string>();
  const journalCounts = new Map<string, number>();
  const verifiedBlobSet = new Set<string>();
  const localOnlyBlobSet = new Set<string>();
  for (const txn of txns) {
    for (const anchor of txn.anchors) {
      anchorToTxn.set(anchor.anchor_id, txn.manifest.txn_id);
      anchorCounts.set(anchor.anchor_id, (anchorCounts.get(anchor.anchor_id) ?? 0) + 1);
    }
    for (const journalEvent of txn.journalEvents ?? []) {
      journalToTxn.set(journalEvent.journal_event_id, txn.manifest.txn_id);
      journalCounts.set(
        journalEvent.journal_event_id,
        (journalCounts.get(journalEvent.journal_event_id) ?? 0) + 1,
      );
    }
    for (const blob of txn.manifest.blobs) {
      if (blob.manifest.sync_policy === 'approved') verifiedBlobSet.add(blob.manifest.sha256);
      else localOnlyBlobSet.add(blob.manifest.sha256);
    }
  }
  // Scan shard events for cross-stream messages and plain event ids — the resolution targets
  // of cross_stream_message / event_range input dependency references.
  const eventToTxn = new Map<string, string>();
  const eventCounts = new Map<string, number>();
  const messageToEvent = new Map<string, string>();
  const messageCounts = new Map<string, number>();
  // xaudit7 r1: events are leaf nodes in the unified graph (no outgoing edges), so dependency
  // edges targeting them can never close a cycle — a cycle woven through an event (anchor A
  // depends on event E; E's carrier anchor B parents A) would evade detection. resolve event
  // and message dependency targets to the CARRIER anchor, the causal carrier of the event.
  const eventToCarrierAnchor = new Map<string, string>();
  for (const txn of txns) {
    for (const [lineageId, lines] of txn.shardLinesByLineage?.entries() ?? []) {
      const carrier = txn.anchors.find((a) => a.lineage_id === lineageId);
      if (!carrier) continue;
      for (const line of lines) {
        if (line.kind !== 'event') continue;
        const evId = (line as { event_id?: string }).event_id;
        if (typeof evId === 'string' && evId) eventToCarrierAnchor.set(evId, carrier.anchor_id);
      }
    }
  }
  for (const txn of txns) {
    for (const lines of txn.shardLinesByLineage?.values() ?? []) {
      for (const line of lines) {
        if (line.kind !== 'event') continue;
        const ev = line as { event_id?: string; payload?: { type?: string; message_id?: string } };
        if (typeof ev.event_id === 'string' && ev.event_id) {
          eventToTxn.set(ev.event_id, txn.manifest.txn_id);
          eventCounts.set(ev.event_id, (eventCounts.get(ev.event_id) ?? 0) + 1);
        }
        if (ev.payload?.type === 'core:cross_stream_message' && typeof ev.payload.message_id === 'string') {
          messageToEvent.set(ev.payload.message_id, ev.event_id ?? '');
          messageCounts.set(ev.payload.message_id, (messageCounts.get(ev.payload.message_id) ?? 0) + 1);
        }
      }
    }
  }
  // Unified causal cycle detection (spec §1.1): anchor parents, journal predecessors, and input
  // dependency edges all encode the causal claim "the target existed before me", so they must be
  // acyclic as ONE graph — a cycle woven across edge types (anchor deps on journal event whose
  // txn's anchor deps back) evades per-type peeling. Dependency edges attach to the txn's anchors,
  // the causal carriers of the transaction. blob/artifact refs are content-addressed leaves with
  // no outgoing edges and cannot participate in cycles.
  const depTargetsOfTxn = (txn: T): string[] => {
    const targets: string[] = [];
    for (const lines of txn.shardLinesByLineage?.values() ?? []) {
      for (const line of lines) {
        if (line.kind === 'control' && line.payload.type === 'core:input_dependency_manifest') {
          const manifest = (line.payload as Extract<CoreControlPayload, { type: 'core:input_dependency_manifest' }>).manifest;
          for (const item of manifest.items) {
            if (item.ref_type === 'blob' || item.ref_type === 'artifact') continue;
            if (item.ref_type === 'cross_stream_message') {
              const resolvedEvent = messageToEvent.get(item.target_id);
              const carrier = resolvedEvent ? eventToCarrierAnchor.get(resolvedEvent) : undefined;
              if (carrier) { targets.push(carrier); continue; }
              if (resolvedEvent) targets.push(resolvedEvent);
              continue;
            }
            if (item.ref_type === 'event_range') {
              const carrier = eventToCarrierAnchor.get(item.target_id);
              if (carrier) { targets.push(carrier); continue; }
            }
            targets.push(item.target_id);
          }
        }
      }
    }
    return targets;
  };
  const unifiedEdges: Array<readonly [string, readonly string[]]> = [];
  for (const txn of txns) {
    const depTargets = depTargetsOfTxn(txn);
    for (const anchor of txn.anchors) unifiedEdges.push([anchor.anchor_id, [...anchor.parents, ...depTargets]]);
  }
  for (const txn of txns) {
    for (const journalEvent of txn.journalEvents ?? []) {
      unifiedEdges.push([journalEvent.journal_event_id, journalEvent.causal_predecessors]);
    }
  }
  const unpeeledUnified = unpeeledCycleNodes(unifiedEdges);
  const unpeeledAnchors = unpeeledUnified;
  const unpeeledJournals = unpeeledUnified;
  const inputDependenciesOf = (txn: T): InputDependencyManifest[] => {
    const deps: InputDependencyManifest[] = [];
    for (const lines of txn.shardLinesByLineage?.values() ?? []) {
      for (const line of lines) {
        if (line.kind === 'control' && line.payload.type === 'core:input_dependency_manifest') {
          deps.push((line.payload as Extract<CoreControlPayload, { type: 'core:input_dependency_manifest' }>).manifest);
        }
      }
    }
    return deps;
  };
  const broken = new Set<string>();
  let changed = true;
  while (changed) {
    changed = false;
    for (const txn of txns) {
      const txnId = txn.manifest.txn_id;
      if (broken.has(txnId)) continue;
      const hasDuplicateAnchor = txn.anchors.some((anchor) => (anchorCounts.get(anchor.anchor_id) ?? 0) !== 1);
      // Cross-type identity collision (xaudit7 r3): an anchor id claimed by any journal event —
      // or vice versa — makes references ambiguous and must quarantine both sides.
      const journalIdSet = new Set(journalToTxn.keys());
      const anchorIdSet = new Set(anchorToTxn.keys());
      const hasCrossTypeCollision =
        txn.anchors.some((anchor) => journalIdSet.has(anchor.anchor_id)) ||
        (txn.journalEvents ?? []).some((je) => anchorIdSet.has(je.journal_event_id));
      const missingParent = txn.anchors.some((anchor) =>
        anchor.parents.some((parentId) => {
          const parentTxn = anchorToTxn.get(parentId);
          return !parentTxn || (anchorCounts.get(parentId) ?? 0) !== 1 || broken.has(parentTxn);
        }),
      );
      const hasDuplicateJournal = (txn.journalEvents ?? []).some(
        (journalEvent) => (journalCounts.get(journalEvent.journal_event_id) ?? 0) !== 1,
      );
      const missingJournalPredecessor = (txn.journalEvents ?? []).some((journalEvent) =>
        journalEvent.causal_predecessors.some((predecessorId) => {
          const predecessorTxn = journalToTxn.get(predecessorId);
          return (
            !predecessorTxn ||
            (journalCounts.get(predecessorId) ?? 0) !== 1 ||
            broken.has(predecessorTxn)
          );
        }),
      );
      const missingRequiredBlob = (txn.requiredBlobRefs ?? []).some(
        (sha) => !verifiedBlobSet.has(sha) && !localOnlyBlobSet.has(sha),
      );
      const missingInputDependency = inputDependenciesOf(txn).some((dep) =>
        dep.items.some((item) => {
          if (!item.required_for_recovery) return false;
          // Cross-space references are snapshot-only and hash-pinned (spec §5.2/§1.1): causal
          // existence validation applies to same-space references only, consistently across
          // write-time, fsck, and read/sync closure — never asymmetrically.
          if (item.space_id !== undefined && item.space_id !== txn.manifest.space_id) return false;
          if (item.ref_type === 'anchor') {
            const depTxn = anchorToTxn.get(item.target_id);
            return !depTxn || (anchorCounts.get(item.target_id) ?? 0) !== 1 || broken.has(depTxn);
          }
          if (item.ref_type === 'journal_event') {
            const depTxn = journalToTxn.get(item.target_id);
            return !depTxn || (journalCounts.get(item.target_id) ?? 0) !== 1 || broken.has(depTxn);
          }
          if (item.ref_type === 'blob' || item.ref_type === 'artifact') {
            return !verifiedBlobSet.has(item.sha256) && !localOnlyBlobSet.has(item.sha256);
          }
          if (item.ref_type === 'cross_stream_message') {
            const eventId = messageToEvent.get(item.target_id);
            if (!eventId || (messageCounts.get(item.target_id) ?? 0) !== 1) return true;
            const depTxn = eventToTxn.get(eventId);
            return !depTxn || broken.has(depTxn);
          }
          if (item.ref_type === 'event_range') {
            const anchorTxn = anchorToTxn.get(item.target_id);
            if (anchorTxn) return (anchorCounts.get(item.target_id) ?? 0) !== 1 || broken.has(anchorTxn);
            const evTxn = eventToTxn.get(item.target_id);
            return !evTxn || (eventCounts.get(item.target_id) ?? 0) !== 1 || broken.has(evTxn);
          }
          return false;
        }),
      );
      const cyclicAnchor = txn.anchors.some((anchor) => unpeeledAnchors.has(anchor.anchor_id));
      const cyclicJournalPredecessor = (txn.journalEvents ?? []).some((journalEvent) =>
        unpeeledJournals.has(journalEvent.journal_event_id),
      );
      if (
        hasDuplicateAnchor ||
        hasCrossTypeCollision ||
        missingParent ||
        cyclicAnchor ||
        hasDuplicateJournal ||
        missingJournalPredecessor ||
        cyclicJournalPredecessor ||
        missingInputDependency ||
        missingRequiredBlob
      ) {
        broken.add(txnId);
        changed = true;
      }
    }
  }
  return txns.filter((txn) => !broken.has(txn.manifest.txn_id));
}

export interface PreparedTxnContext {
  signer_override?: LocalDeviceIdentity;
  txn_id: string;
  space_id: string;
  owner_token: string;
  fencing_epoch: number;
  manifest: TransactionManifest;
  staged_lineage_files: Array<{ lineage_id: string; seq: number; staging_path: string; target_rel: string; sha256: string }>;
  staged_journal_file?: { seq: number; staging_path: string; target_rel: string; sha256: string };
  staged_blobs: Array<{ sha256: string; staging_path: string; target_rel: string; manifest: BlobManifestEntry }>;
  staged_manifest_path: string;
  target_manifest_rel: string;
  commit_intent_proof?: CommitIntentProof;
  is_new_space?: boolean;
  coordinator_lineage_id?: string;
  spec: TransactionSpec;
}

export interface TxnFaultHooks {
  afterPrepareBeforeCommitIntent?: (ctx: PreparedTxnContext) => void;
  afterCommitIntentBeforePublish?: (ctx: PreparedTxnContext) => void;
  afterPublishBeforeFinalize?: (ctx: PreparedTxnContext) => void;
  afterFinalizedLinkBeforeSqliteCommit?: (ctx: PreparedTxnContext) => void;
}

export interface FsckTxnReport {
  txn_id: string;
  status: FsckTxnStatus;
  reason?: string;
  missing_local_only_blobs: string[];
  affected_lineages: string[];
}

export interface FsckReport {
  space_id: string;
  ok: boolean;
  rebuilt: boolean;
  /** shard consolidation 2′: unpin'd bytes inside segment files — telemetry only, never a gate */
  segment_orphans?: Array<{ path: string; orphan_bytes: number; file_size: number }>;
  txn_reports: FsckTxnReport[];
  lineage_health: Record<string, LineageProjectionHealth>;
  divergent_lineage_heads: Record<string, string[]>;
  divergent_journal_heads: string[];
  journal_conflicts: ReturnType<typeof projectJournalState>['conflicts'];
  /**
   * Baseline §0.1.2.6 pt.5: record types observed in scanned artifacts whose evidence
   * grade is below `full` (or `unknown` pending tier backfill). fsck must never present
   * low-evidence records as immutable history without this annotation.
   */
  evidence_notes: Array<{ domain: string; type: string; grade: string; reasons: string[] }>;
  /**
   * Gap-3c: types whose declared tiers are weaker than what the profile actually
   * delivers (over-delivery divergence). Not a safety violation — but silent
   * divergence is false advertising for capacity/performance reasoning, so fsck
   * surfaces it explicitly. durability:ephemeral can never appear here: volatility
   * breach is rejected at admission, not annotated.
   */
  capability_divergences: Array<{ domain: string; type: string; divergences: Array<{ dimension: string; declared: string; delivered: string }> }>;
  /**
   * xiaob 10r-r5: deep verification findings for batch proof blobs held in the object
   * store (baseline epoch_batch audit trail). Each blob carrying the core batchproof
   * algorithm marker is verified for internal consistency — recomputed merkle tree vs
   * stored merkle_nodes (the production read of those nodes) and per-leaf inclusion
   * proof folding. A failed finding means the audit trail is forged or corrupt and
   * flips the overall verdict to not-ok.
   */
  proof_blob_findings: Array<{ blob_sha256: string; ok: boolean; reason?: string }>;
}

function scrubJsonValue<T>(value: T, scrub: (s: string) => string): T {
  if (typeof value === 'string') return scrub(value) as unknown as T;
  if (Array.isArray(value)) return value.map((item) => scrubJsonValue(item, scrub)) as unknown as T;
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = scrubJsonValue(v, scrub);
    }
    return out as T;
  }
  return value;
}

function assertNonEmptyString(value: unknown, field: string): asserts value is string {
  if (typeof value !== 'string' || !value.trim()) {
    throw new TransactionContractError(`InvocationRecord ${field} must be a non-empty string`);
  }
}

function assertUniqueStringArray(value: unknown, field: string): asserts value is string[] {
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string' || !item.trim())) {
    throw new TransactionContractError(`InvocationRecord ${field} must be an array of non-empty strings`);
  }
  if (new Set(value).size !== value.length) {
    throw new TransactionContractError(`InvocationRecord ${field} must not contain duplicates`);
  }
}

/** Fixed Core invocation contract: invocation metadata is validated and redacted like registered payloads. */
function validateInvocationRecordShape(invocation: InvocationRecord): void {
  if (invocation.kind !== 'invocation' || invocation.schema_version !== SCHEMA_VERSION) {
    throw new TransactionContractError('InvocationRecord kind/schema_version mismatch');
  }
  for (const [field, value] of Object.entries({
    invocation_id: invocation.invocation_id,
    lineage_id: invocation.lineage_id,
    invocation_env_ref: invocation.invocation_env_ref,
    created_at: invocation.created_at,
  })) {
    assertNonEmptyString(value, field);
  }
  if (!['exact', 'inferred', 'partial', 'unobservable'].includes(invocation.input_scope)) {
    throw new TransactionContractError('InvocationRecord input_scope is invalid');
  }
  if (
    ![
      'exact_observable_payload',
      'structured_projection',
      'reconstructed',
      'unobservable',
    ].includes(invocation.projection_fidelity)
  ) {
    throw new TransactionContractError('InvocationRecord projection_fidelity is invalid');
  }
  assertUniqueStringArray(invocation.input_refs, 'input_refs');
  assertUniqueStringArray(invocation.output_refs, 'output_refs');
  if (!Array.isArray(invocation.input_projection)) {
    throw new TransactionContractError('InvocationRecord input_projection must be an array');
  }
  const inputRefs = new Set(invocation.input_refs);
  const orderIndexes = new Set<number>();
  for (const segment of invocation.input_projection) {
    if (!segment || typeof segment !== 'object') {
      throw new TransactionContractError('InvocationRecord input_projection entries must be objects');
    }
    assertNonEmptyString(segment.source_event_id, 'input_projection.source_event_id');
    if (!inputRefs.has(segment.source_event_id)) {
      throw new TransactionContractError(
        `InvocationRecord input_projection references ${segment.source_event_id} outside input_refs`,
      );
    }
    assertNonEmptyString(segment.projected_role, 'input_projection.projected_role');
    assertNonEmptyString(segment.modality, 'input_projection.modality');
    if (!Number.isInteger(segment.order_index) || segment.order_index < 0 || orderIndexes.has(segment.order_index)) {
      throw new TransactionContractError('InvocationRecord input_projection order_index must be unique non-negative integers');
    }
    orderIndexes.add(segment.order_index);
    if (!['verbatim', 'trimmed', 'summarized', 'role_mapped', 'omitted'].includes(segment.transform)) {
      throw new TransactionContractError('InvocationRecord input_projection transform is invalid');
    }
    if (segment.part_selector !== undefined) assertNonEmptyString(segment.part_selector, 'input_projection.part_selector');
    if (segment.omitted_reason !== undefined) assertNonEmptyString(segment.omitted_reason, 'input_projection.omitted_reason');
  }
  if (invocation.observable_payload_hash !== undefined && !/^[0-9a-f]{64}$/.test(invocation.observable_payload_hash)) {
    throw new TransactionContractError('InvocationRecord observable_payload_hash must be a lowercase SHA-256 hex digest');
  }
}

function sanitizeInvocationRecord(invocation: InvocationRecord, scrub: (s: string) => string): InvocationRecord {
  return {
    ...invocation,
    invocation_env_ref: scrub(invocation.invocation_env_ref),
    input_projection: invocation.input_projection.map((segment) => ({
      ...segment,
      projected_role: scrub(segment.projected_role),
      modality: scrub(segment.modality),
      ...(segment.part_selector ? { part_selector: scrub(segment.part_selector) } : {}),
      ...(segment.omitted_reason ? { omitted_reason: scrub(segment.omitted_reason) } : {}),
    })),
  };
}

export function resolveThreadPassHome(explicitHome?: string): string {
  return (
    explicitHome ??
    process.env.THREADPASS_HOME ??
    path.join(process.env.USERPROFILE || process.env.HOME || '.', '.threadpass')
  );
}

export function manifestDigestPayload(
  manifest: Omit<TransactionManifest, 'manifest_hash'>,
): string {
  return canonicalSha256(manifest);
}

export function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return code === 'EPERM';
  }
}

/**
 * Linux /proc starttime (clock ticks since boot) uniquely identifies a process INSTANCE:
 * a pid recycled after its owner's death always carries a different starttime, so
 * pid+starttime is exact ownership evidence where bare pid liveness is not. Returns null
 * off-Linux or when /proc is unreadable — callers must fall back to the conservative path.
 */
export function processStartTicks(pid: number): string | null {
  if (process.platform !== 'linux') return null;
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
    // comm is parenthesized and may itself contain spaces/parens — fields after the LAST
    // close-paren begin at field 3 (state); starttime is field 22 → index 19 of that split.
    const afterComm = stat.slice(stat.lastIndexOf(')') + 2).split(' ');
    return afterComm[19] ?? null;
  } catch {
    return null;
  }
}

/**
 * Lease ownership evidence. owner_token embeds `<pid>_<startticks>` when available:
 * a live pid whose starttime diverges from the lease token is a RECYCLED pid — the true
 * owner is dead and the lease must not wedge the stream. Legacy tokens (no embedding) and
 * unreadable /proc fall back to bare pid liveness — never weaker than the pre-fix behavior.
 */
export function isLeaseOwnerAlive(pid: number, ownerToken: string): boolean {
  if (!isPidAlive(pid)) return false;
  const m = /^own_(\d+)_([0-9]+)_.+$/.exec(ownerToken);
  if (!m) return true; // legacy token shape: conservative bare-pid semantics
  const embeddedPid = Number(m[1]);
  if (embeddedPid !== pid) return true; // malformed embedding — conservative
  const currentTicks = processStartTicks(pid);
  if (currentTicks === null) return true; // cannot corroborate — conservative
  // exact instance match required: divergence means the pid was recycled after the owner died
  return currentTicks === m[2];
}

/** Every record must be a registered type; certificate-carrying ones must verify against their epoch claims. */
function assertCanonicalWireType(domain: 'journal' | 'control' | 'event', type: string): void {
  if (!RecordTypeRegistry.isCanonicalQualifiedType(type)) {
    throw new UndeclaredOperationPolicyError(
      `${domain} record type ${JSON.stringify(type)} must use canonical namespace:type wire format for new writes`,
    );
  }
}

function assertSpecCertificateContracts(registry: RecordTypeRegistry, spec: TransactionSpec): void {
  const verifyOne = (domain: 'journal' | 'control' | 'event', type: string, payload: unknown): void => {
    const def = registry.get(domain, type);
    // `certified` is itself the contract requiring commit-time certificate verification;
    // `requires_certificate` is only a stricter legacy marker for types that must carry
    // an explicit payload certificate. In the Local-Offline profile, types without a
    // type-specific verifier are certified implicitly by the signed commit-intent proof
    // and the engine's fencing/epoch CAS under the local device owner lease. That implicit
    // path is valid only for synchronous local certification; async certified degradation
    // and explicit certificate-carrying types must register their own verifier.
    // `escrow` takes its certified fallback here: the charter defines escrow as bounded-quota
    // local progression with escalation to certified beyond quota — the certified path is
    // therefore always a legal escrow execution. Quota-accelerated admission is unimplemented
    // in this profile (an honest performance-only omission, never a correctness one), so
    // every escrow operation must pass the same commit-time certificate contract as certified;
    // without this gate escrow types (core:dispatch_committed!) received NO verification at
    // all — neither quota accounting nor certificates (xiaoc 10-round r1 charter-gap finding).
    if (def.policy.policy !== 'certified' && def.policy.policy !== 'escrow' && !def.policy.requires_certificate) return;
    if (!def.verifyCertificate) {
      if (
        def.policy.requires_certificate ||
        def.policy.latency !== 'sync' ||
        def.policy.arbiter !== 'owner_lease'
      ) {
        throw new UndeclaredOperationPolicyError(
          `${domain} ${type} requires a certificate but registers no verifier; the implicit owner-lease certification path is only valid for sync owner_lease types`,
        );
      }
      if (
        payload &&
        typeof payload === 'object' &&
        ('certificate' in payload || 'arbitration_certificate' in payload)
      ) {
        throw new CommitConflictError(
          `${domain} ${type} carries explicit certificate evidence but registers no verifier; refusing unaudited certificate data on the implicit owner-lease path`,
        );
      }
      return;
    }
    def.verifyCertificate(payload, spec.resource_epoch_claims ?? []);
  };
  for (const je of spec.journal_events ?? []) verifyOne('journal', je.event_type, je.data);
  for (const sInput of spec.affected_lineages) {
    for (const ev of sInput.events) verifyOne('event', ev.payload.type, ev.payload);
    for (const ctrl of sInput.controls ?? []) verifyOne('control', ctrl.payload.type, ctrl.payload);
  }
}

function assertTierDelivery(registry: RecordTypeRegistry, domain: 'journal' | 'control' | 'event', type: string): void {
  // Gap-3c: a type must never commit with a declared guarantee the profile cannot
  // deliver — that would be evidence fraud. Over-delivery divergences are returned
  // by assessTierDelivery for surfacing and intentionally not thrown here.
  assessTierDelivery(type, registry.get(domain, type).tiers, LOCAL_OFFLINE_TIER_CAPABILITIES);
}

const VALID_EVIDENCE_GRADES = new Set(['full', 'degraded', 'ephemeral', 'unknown']);

function assertSpecOperationPolicies(registry: RecordTypeRegistry, spec: TransactionSpec): void {
  assertStagedTransactionContracts(spec);
  // an evidence-grade annotation is evidence consumers rely on — a malformed vocabulary
  // value must never pass as one, on any transaction (xiaob review r2-f2)
  for (const idm of spec.input_dependency_manifests ?? []) {
    for (const item of idm.items) {
      if (item.target_evidence_grade !== undefined && !VALID_EVIDENCE_GRADES.has(item.target_evidence_grade)) {
        throw new TransactionContractError(
          `Input dependency ${idm.input_dependency_id}/${item.id} carries target_evidence_grade ${JSON.stringify(item.target_evidence_grade)} which is not a valid evidence grade`,
        );
      }
    }
  }
  for (const je of spec.journal_events ?? []) {
    assertCanonicalWireType('journal', je.event_type);
    assertTierDelivery(registry, 'journal', je.event_type);
    registry.get('journal', je.event_type).validate?.(je.data);
  }
  for (const sInput of spec.affected_lineages) {
    for (const ev of sInput.events) {
      assertCanonicalWireType('event', ev.payload.type);
      assertTierDelivery(registry, 'event', ev.payload.type);
      registry.get('event', ev.payload.type).validate?.(ev.payload);
    }
    for (const ctrl of sInput.controls ?? []) {
      assertCanonicalWireType('control', ctrl.payload.type);
      assertTierDelivery(registry, 'control', ctrl.payload.type);
      registry.get('control', ctrl.payload.type).validate?.(ctrl.payload);
    }
  }
  assertSpecCertificateContracts(registry, spec);
}

function collectSpecConfirmationProofs(
  registry: RecordTypeRegistry,
  spec: TransactionSpec,
): ConfirmationProof[] {
  const byNonce = new Map<string, ConfirmationProof>();
  const register = (proof?: ConfirmationProof) => {
    if (!proof?.nonce) return;
    const prev = byNonce.get(proof.nonce);
    if (prev) {
      if (
        prev.content_sha256 !== proof.content_sha256 ||
        prev.purpose !== proof.purpose
      ) {
        throw new CommitConflictError(
          `Conflicting reuse of confirmation proof nonce ${proof.nonce} inside transaction`,
        );
      }
      return;
    }
    byNonce.set(proof.nonce, proof);
  };
  for (const je of spec.journal_events ?? []) {
    for (const proof of registry.get('journal', je.event_type).evidence?.(je.data) ?? []) {
      register(proof);
    }
  }
  for (const sInput of spec.affected_lineages) {
    for (const ev of sInput.events) {
      register(ev.provenance.confirmation_proof);
      for (const proof of registry.get('event', ev.payload.type).evidence?.(ev.payload) ?? []) {
        register(proof);
      }
    }
    for (const ctrl of sInput.controls ?? []) {
      for (const proof of registry.get('control', ctrl.payload.type).evidence?.(ctrl.payload) ?? []) {
        register(proof);
      }
    }
  }
  return [...byNonce.values()];
}

/**
 * Policy-lattice enforcement audit finding (2026-12-11): a confirmation proof is the certificate
 * behind every external_authority certified fact, yet the commit machine historically checked
 * only its PRESENCE and nonce uniqueness — never its validity. A proof-shaped blob with a random
 * signature and a never-pinned signer committed certified facts and passed fsck as verified.
 * Baseline §0.1.2.1: certified takes effect ONLY with the arbiter's valid certificate — so every
 * proof must be cryptographically self-consistent AND signed by a currently-active pinned device
 * of this namespace. Content binding (what the proof attests to) remains the type verifier's
 * application-layer duty; these three checks are the engine-level floor without which the rest
 * is decorative. hmac_hex-only proofs are channel-verified shapes the engine cannot adjudicate —
 * they pass through to the type verifier, but a proof with NO cryptographic material at all is
 * a bare assertion and can certify nothing.
 */
function assertConfirmationProofCryptographicallyValid(
  proof: ConfirmationProof,
  trustedKeys: readonly TrustedDeviceKey[],
  namespaceId: string,
  spaceId: string,
): void {
  const hasSigMaterial = Boolean(proof.signature_b64 || proof.public_key_spki_b64 || proof.signer_device_id);
  if (!hasSigMaterial) {
    if (!proof.hmac_hex) {
      throw new CommitConflictError(
        `Confirmation proof nonce ${proof.nonce} carries no cryptographic material at all — a bare assertion cannot certify anything`,
      );
    }
    return;
  }
  if (!proof.signature_b64 || !proof.public_key_spki_b64 || !proof.signer_device_id) {
    throw new CommitConflictError(
      `Confirmation proof nonce ${proof.nonce} carries partial signature material — all of signature_b64, public_key_spki_b64 and signer_device_id are required`,
    );
  }
  if (!verifyCanonicalObjectSignature(proof, proof.public_key_spki_b64)) {
    throw new CommitConflictError(
      `Confirmation proof nonce ${proof.nonce} has an invalid Ed25519 signature — the certificate is self-inconsistent garbage, not evidence`,
    );
  }
  const entry = trustedKeys.find(
    (k) => k.device_id === proof.signer_device_id && k.namespace_id === namespaceId && k.space_id === spaceId,
  ) ?? trustedKeys.find(
    (k) => k.device_id === proof.signer_device_id && k.namespace_id === namespaceId && k.space_id === undefined,
  );
  if (!entry) {
    throw new CommitConflictError(
      `Confirmation proof nonce ${proof.nonce} signer device ${proof.signer_device_id} is not pinned in trusted_device_keys for namespace ${namespaceId} — an arbitrary self-generated keypair cannot certify`,
    );
  }
  if (entry.public_key_spki_b64 !== proof.public_key_spki_b64) {
    throw new CommitConflictError(
      `Confirmation proof nonce ${proof.nonce} key material does not match the pinned entry for device ${proof.signer_device_id}`,
    );
  }
  if (entry.status !== 'active') {
    throw new CommitConflictError(
      `Confirmation proof nonce ${proof.nonce} signer device ${proof.signer_device_id} is pinned but ${entry.status} — only active keys may certify new facts`,
    );
  }
}

/**
 * Scan-time half of the same enforcement: signature validity of a proof over immutable committed
 * content is crypto-static — it can never become valid later, so an invalid signature in committed
 * history is permanent certified-fraud evidence fsck must surface. (Pinning/tier semantics are
 * time-dependent and stay with the memory trust derivation layer.)
 */
function confirmationProofSignatureScanFailure(proof: ConfirmationProof): string | null {
  const hasSigMaterial = Boolean(proof.signature_b64 || proof.public_key_spki_b64 || proof.signer_device_id);
  if (!hasSigMaterial) return null; // hmac/absent shapes are channel-verified, not fsck's crypto domain
  if (!proof.signature_b64 || !proof.public_key_spki_b64 || !proof.signer_device_id) {
    return `confirmation proof nonce ${proof.nonce} carries partial signature material`;
  }
  if (!verifyCanonicalObjectSignature(proof, proof.public_key_spki_b64)) {
    return `confirmation proof nonce ${proof.nonce} has an invalid Ed25519 signature in committed history — certified fraud evidence`;
  }
  return null;
}

export class SpaceDirLayout {
  public readonly rootDir: string;

  constructor(
    public readonly homeDir: string,
    public readonly namespaceId: string,
    public readonly spaceId: string,
  ) {
    assertSafeIdentifier('namespace_id', namespaceId);
    assertSafeIdentifier('space_id', spaceId);
    this.rootDir = path.join(homeDir, 'namespaces', namespaceId, 'spaces', spaceId);
  }

  get namespaceDir(): string {
    return path.join(this.homeDir, 'namespaces', this.namespaceId);
  }
  get dbPath(): string {
    return path.join(this.rootDir, 'state.sqlite');
  }
  get lineageJsonPath(): string {
    return path.join(this.rootDir, 'lineage.json');
  }
  get transcriptIndexJsonPath(): string {
    return path.join(this.rootDir, 'transcript-index.json');
  }
  get historyStagingDir(): string {
    return path.join(this.rootDir, 'history', 'staging');
  }
  get historyCommittedDir(): string {
    return path.join(this.rootDir, 'history', 'committed');
  }
  get journalStagingDir(): string {
    return path.join(this.rootDir, 'coordination', 'journal', 'staging');
  }
  get journalCommittedDir(): string {
    return path.join(this.rootDir, 'coordination', 'journal', 'committed');
  }
  get blobsStagingDir(): string {
    return path.join(this.rootDir, 'blobs', 'staging');
  }
  get blobsObjectsDir(): string {
    return path.join(this.rootDir, 'blobs', 'objects');
  }
  get txnsStagingDir(): string {
    return path.join(this.rootDir, 'transactions', 'staging');
  }
  get txnsCommittedDir(): string {
    return path.join(this.rootDir, 'transactions', 'committed');
  }
  get bundlesDir(): string {
    return path.join(this.rootDir, 'bundles');
  }
  get reconcilePacksDir(): string {
    return path.join(this.rootDir, 'reconcile-packs');
  }

  ensureDirectories(): void {
    ensureExclusiveAcl(this.homeDir, 'dir');
    ensureExclusiveAcl(this.namespaceDir, 'dir');
    ensureExclusiveAcl(this.rootDir, 'dir');
    for (const dir of [
      this.historyStagingDir,
      this.historyCommittedDir,
      this.journalStagingDir,
      this.journalCommittedDir,
      this.blobsStagingDir,
      this.blobsObjectsDir,
      this.txnsStagingDir,
      this.txnsCommittedDir,
      this.bundlesDir,
    ]) {
      fs.mkdirSync(dir, { recursive: true });
    }
    probeHardLinkSupport(this.txnsCommittedDir);
  }
}

export interface LineageIndexExporter {
  file_name: string;
  build(projections: ProjectionContext['store'], machine: Record<string, unknown>): unknown;
}

function mergeBatchTransactionSpecs(specs: readonly TransactionSpec[]): TransactionSpec {
  if (specs.length === 0) throw new TransactionContractError('executeTransactionBatch requires at least one transaction spec');
  const first = specs[0];
  for (const spec of specs) {
    if (spec.space_id !== first.space_id) {
      throw new TransactionContractError('executeTransactionBatch requires all specs to target the same space_id');
    }
    if (spec.is_new_space) {
      throw new TransactionContractError('executeTransactionBatch does not support genesis specs; initialize the space first');
    }
  }

  const seenLineages = new Set<string>();
  const affectedLineages: StagedLineageInput[] = [];
  const blobs: Record<string, StagedBlobInput> = {};
  const inputDependencyManifests: InputDependencyManifest[] = [];
  const provenanceRefs: string[] = [];
  const resourceClaims = new Map<string, number>();
  const journalEvents: JournalEventRecord[] = [];
  let expectedJournalHead: string | null | undefined;
  let coordinatorLineageId: string | undefined;
  let blobIndex = 0;

  for (const spec of specs) {
    for (const sInput of spec.affected_lineages) {
      if (seenLineages.has(sInput.lineage_id)) {
        throw new TransactionContractError(
          `executeTransactionBatch cannot linearize two specs affecting lineage ${JSON.stringify(sInput.lineage_id)}`,
        );
      }
      seenLineages.add(sInput.lineage_id);
      affectedLineages.push(sInput);
    }
    for (const input of Object.values(spec.blobs ?? {})) {
      blobs[`batch_blob_${blobIndex++}`] = input;
    }
    inputDependencyManifests.push(...(spec.input_dependency_manifests ?? []));
    for (const ref of spec.provenance_refs ?? []) {
      if (!provenanceRefs.includes(ref)) provenanceRefs.push(ref);
    }
    for (const claim of spec.resource_epoch_claims ?? []) {
      if (resourceClaims.has(claim.resource_id)) {
        throw new TransactionContractError(
          `executeTransactionBatch cannot linearize two epoch claims for ${claim.resource_id}`,
        );
      }
      resourceClaims.set(claim.resource_id, claim.expected_epoch);
    }
    if ((spec.journal_events ?? []).length > 0) {
      if (spec.expected_journal_head === undefined) {
        throw new TransactionContractError('journal-writing batch specs must declare expected_journal_head');
      }
      if (expectedJournalHead === undefined) {
        expectedJournalHead = spec.expected_journal_head;
      } else if (expectedJournalHead !== spec.expected_journal_head) {
        throw new TransactionContractError('executeTransactionBatch specs disagree on expected_journal_head');
      }
      if (coordinatorLineageId === undefined) coordinatorLineageId = spec.coordinator_lineage_id;
      if (coordinatorLineageId !== spec.coordinator_lineage_id) {
        throw new TransactionContractError('executeTransactionBatch specs disagree on coordinator_lineage_id');
      }
      journalEvents.push(...(spec.journal_events ?? []));
    }
  }

  // Independently prepared journal events all point at the same pre-batch head/epoch.
  // Linearize them into one explicit causal chain inside the single atomic transaction.
  const linearizedJournalEvents = journalEvents.map((je, idx, arr) => {
    if (idx === 0) return je;
    return {
      ...je,
      causal_predecessors: [arr[idx - 1].journal_event_id],
      coordinator_epoch: arr[0].coordinator_epoch + idx,
    };
  });

  return {
    space_id: first.space_id,
    ...(coordinatorLineageId ? { coordinator_lineage_id: coordinatorLineageId } : {}),
    affected_lineages: affectedLineages,
    ...(expectedJournalHead !== undefined ? { expected_journal_head: expectedJournalHead } : {}),
    ...(linearizedJournalEvents.length > 0 ? { journal_events: linearizedJournalEvents } : {}),
    ...(Object.keys(blobs).length > 0 ? { blobs } : {}),
    ...(inputDependencyManifests.length > 0 ? { input_dependency_manifests: inputDependencyManifests } : {}),
    ...(provenanceRefs.length > 0 ? { provenance_refs: provenanceRefs } : {}),
    ...(resourceClaims.size > 0
      ? { resource_epoch_claims: [...resourceClaims.entries()].map(([resource_id, expected_epoch]) => ({ resource_id, expected_epoch })) }
      : {}),
  };
}

export class LocalOfflineEngine {
  public readonly homeDir: string;
  public readonly clock: ClockPort;
  public readonly identity: LocalDeviceIdentity;
  public readonly machine: LocalMachineIdentity;
  public readonly redactor: SlidingWindowRedactor;
  public readonly registry: RecordTypeRegistry;
  private readonly formatFingerprint: string;
  private readonly lineageIndexes: readonly LineageIndexExporter[];
  private readonly verifiedAclDirs = new Set<string>();
  private readonly probedHardLinkDirs = new Set<string>();
  private readonly hlcClock: HybridLogicalClock;
  private verifiedGlobalNonceDbAcl = false;

  constructor(options: {
    homeDir?: string;
    clock?: ClockPort;
    customSecrets?: readonly string[];
    /** Application record types; defaults to the Core types only. */
    registry?: RecordTypeRegistry;
    /** Application files rebuilt next to lineage.json from the space's projections. */
    lineageIndexes?: readonly LineageIndexExporter[];
  } = {}) {
    this.registry = options.registry ?? new RecordTypeRegistry(coreRecordTypes());
    this.formatFingerprint = recordRegistryFormatFingerprint(this.registry);
    this.lineageIndexes = options.lineageIndexes ?? [];
    this.homeDir = resolveThreadPassHome(options.homeDir);
    this.clock = options.clock ?? new SystemClock();
    this.ensureDirAclCached(this.homeDir);
    this.identity = loadOrCreateDeviceIdentity(this.homeDir);
    // deterministic implementation (10r adjudication): HLC envelope stamps are the hard
    // prerequisite for deterministic-tier execution — every committed record carries the
    // device's HLC so divergent heads can be resolved by the pure rule instead of NULL.
    this.hlcClock = new HybridLogicalClock(this.identity.device_id, () => Date.now());
    this.machine = resolveMachineFingerprint();
    this.redactor = new SlidingWindowRedactor(options.customSecrets);
  }

  private ensureDirAclCached(dirPath: string): void {
    if (this.verifiedAclDirs.has(dirPath) && fs.existsSync(dirPath)) {
      return;
    }
    ensureExclusiveAcl(dirPath, 'dir');
    this.verifiedAclDirs.add(dirPath);
  }

  getFormatFingerprint(): string {
    return this.formatFingerprint;
  }

  get globalNonceDbPath(): string {
    return path.join(this.homeDir, 'confirmation-nonces.sqlite');
  }

  private openGlobalNonceStore(): GlobalConfirmationNonceStore {
    this.ensureDirAclCached(this.homeDir);
    const dbPath = this.globalNonceDbPath;
    const store = new GlobalConfirmationNonceStore(dbPath);
    if (!this.verifiedGlobalNonceDbAcl) {
      ensureExclusiveAcl(dbPath, 'file');
      this.verifiedGlobalNonceDbAcl = true;
    }
    return store;
  }

  hasGlobalConsumedConfirmationNonce(nonce: string): boolean {
    if (!fs.existsSync(this.globalNonceDbPath)) {
      return false;
    }
    const gStore = this.openGlobalNonceStore();
    try {
      return gStore.hasConsumed(nonce);
    } finally {
      gStore.close();
    }
  }


  /** Atomically claims standalone confirmation proof nonces outside a thread transaction. */
  claimGlobalConfirmationProofs(
    proofs: readonly ConfirmationProof[],
    scope: { namespaceId: string; spaceId: string; txnId: string; consumedAt: string },
  ): { ok: true } | { ok: false; conflictingNonce: string } {
    const gStore = this.openGlobalNonceStore();
    try {
      return gStore.claimStrictBatch(proofs, scope);
    } finally {
      gStore.close();
    }
  }

  ensureLayoutReady(layout: SpaceDirLayout): void {
    this.ensureDirAclCached(layout.homeDir);
    this.ensureDirAclCached(layout.namespaceDir);
    this.ensureDirAclCached(layout.rootDir);
    for (const dir of [
      layout.historyStagingDir,
      layout.historyCommittedDir,
      layout.journalStagingDir,
      layout.journalCommittedDir,
      layout.blobsStagingDir,
      layout.blobsObjectsDir,
      layout.txnsStagingDir,
      layout.txnsCommittedDir,
      layout.bundlesDir,
    ]) {
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
    }
    if (!this.probedHardLinkDirs.has(layout.txnsCommittedDir)) {
      probeHardLinkSupport(layout.txnsCommittedDir);
      this.probedHardLinkDirs.add(layout.txnsCommittedDir);
    }
  }

  getLayout(namespaceId: string, spaceId: string): SpaceDirLayout {
    return new SpaceDirLayout(this.homeDir, namespaceId, spaceId);
  }

  openStore(namespaceId: string, spaceId: string): StateStore {
    const layout = this.getLayout(namespaceId, spaceId);
    const isGenesisSpace =
      !fs.existsSync(layout.dbPath) &&
      !directoryHasAnyFile(layout.historyCommittedDir) &&
      !directoryHasAnyFile(layout.journalCommittedDir) &&
      !directoryHasAnyFile(layout.txnsCommittedDir);
    this.ensureLayoutReady(layout);
    const projectJson = path.join(layout.namespaceDir, 'project.json');
    if (!fs.existsSync(projectJson)) {
      fs.writeFileSync(
        projectJson,
        JSON.stringify(
          { schema_version: SCHEMA_VERSION, namespace_id: namespaceId, created_at: this.clock.wallIso() },
          null,
          2,
        ),
        'utf8',
      );
    }
    // Only the creator of a pristine space is the genesis trust anchor. Opening or
    // adopting replicated history must not silently admit the local device key.
    if (isGenesisSpace) {
      pinTrustedDeviceKey(this.homeDir, {
        device_id: this.identity.device_id,
        namespace_id: namespaceId,
        public_key_spki_b64: this.identity.public_key_spki_b64,
        ...(this.identity.encryption_public_key_spki_b64
          ? { encryption_public_key_spki_b64: this.identity.encryption_public_key_spki_b64 }
          : {}),
        status: 'active',
        note: 'local genesis device',
      });
    }
    return new StateStore(layout.dbPath, this.formatFingerprint);
  }

  /**
   * Opens an already-initialized thread store without creating empty directories
   * or empty SQLite files for non-existent spaces.
   */
  openExistingStore(namespaceId: string, spaceId: string): StateStore {
    const layout = this.getLayout(namespaceId, spaceId);
    if (!fs.existsSync(layout.dbPath)) {
      throw new Error(`Thread ${spaceId} is not initialized in project ${namespaceId}`);
    }
    this.ensureLayoutReady(layout);
    return new StateStore(layout.dbPath, this.formatFingerprint);
  }

  /**
   * Returns an adapter implementing Pure Core's StoragePort, CoordinationPort,
   * and SyncTransportPort over this Local-Offline thread directory.
   */
  createCorePorts(
    namespaceId: string,
    spaceId: string,
  ): StoragePort & CoordinationPort & SyncTransportPort {
    const layout = this.getLayout(namespaceId, spaceId);
    const openReadStore = (): StateStore | null =>
      fs.existsSync(layout.dbPath) ? new StateStore(layout.dbPath, this.formatFingerprint) : null;

    return {
      getLineageHead: (lineageId: string): string | null => {
        const s = openReadStore();
        if (!s) return null;
        try {
          return s.getLineage(lineageId)?.head_anchor_id ?? null;
        } finally {
          s.close();
        }
      },
      getJournalHead: (tid: string): string | null => {
        const s = openReadStore();
        if (!s) return null;
        try {
          return s.getSpace(tid)?.journal_head_id ?? null;
        } finally {
          s.close();
        }
      },
      getAnchor: (anchorId: string): LineageAnchor | null => {
        const s = openReadStore();
        if (!s) return null;
        try {
          return s.getAnchor(anchorId);
        } finally {
          s.close();
        }
      },
      readShardLines: (relativePath: string): LineageShardLine[] => {
        const fullPath = path.resolve(layout.rootDir, ...relativePath.split('/'));
        const relCheck = path.relative(layout.rootDir, fullPath);
        if (relCheck.startsWith('..') || path.isAbsolute(relCheck) || !fs.existsSync(fullPath)) {
          return [];
        }
        return fs
          .readFileSync(fullPath, 'utf8')
          .split(/\r?\n/)
          .filter((l) => l.trim().length > 0)
          .map((l) => JSON.parse(l) as LineageShardLine);
      },
      readBlob: (sha256: string): { bytes: Uint8Array; manifest?: BlobManifestEntry } | null => {
        assertSafeIdentifier('blob_sha256', sha256);
        const blobPath = path.join(layout.blobsObjectsDir, sha256.slice(0, 2), sha256);
        if (!fs.existsSync(blobPath)) return null;
        const bytes = fs.readFileSync(blobPath);
        if (sha256Hex(bytes) !== sha256) return null;
        let manifest: BlobManifestEntry | undefined;
        const s = openReadStore();
        if (s) {
          try {
            const row = s.db
              .prepare('SELECT manifest_json FROM blobs_index WHERE sha256 = ?')
              .get(sha256) as { manifest_json: string } | undefined;
            if (row) manifest = JSON.parse(row.manifest_json) as BlobManifestEntry;
          } finally {
            s.close();
          }
        }
        return { bytes, manifest };
      },
      listJournalEvents: (tid: string): JournalEventRecord[] => {
        const s = openReadStore();
        if (!s) return [];
        try {
          return s.listJournalEvents(tid);
        } finally {
          s.close();
        }
      },
      collectSyncableWhitelist: (tid: string): SyncPackageDescriptor => {
        const manifests: TransactionManifest[] = [];
        const certificates: TransactionFinalizationCertificate[] = [];
        const approvedBlobHashes = new Set<string>();
        const excludedLocalOnlyHashes = new Set<string>();
        if (tid !== spaceId || !fs.existsSync(layout.txnsCommittedDir)) {
          return {
            manifests,
            certificates,
            approvedBlobHashes: [],
            excludedLocalOnlyHashes: [],
          };
        }
        const artifacts: Array<{
          cert: TransactionFinalizationCertificate;
          manifest: TransactionManifest;
          anchors: LineageAnchor[];
          journalEvents: JournalEventRecord[];
          shardLinesByLineage: Map<string, LineageShardLine[]>;
        }> = [];
        for (const f of fs.readdirSync(layout.txnsCommittedDir).sort()) {
          // iterate the certificate namespace: `.finalized.json` exists in BOTH layout
          // shapes (bare-cert pair and cert wrapper), `.manifest.json` only in the old one
          if (!f.endsWith('.finalized.json')) continue;
          const txnId = f.slice(0, -'.finalized.json'.length);
          const artifact = this.loadStructurallyValidCommittedTxn(layout, namespaceId, spaceId, txnId);
          if (!artifact) continue;
          artifacts.push(artifact);
        }
        for (const artifact of filterAnchorClosureVerifiedTxns(artifacts)) {
          manifests.push(artifact.manifest);
          certificates.push(artifact.cert);
          for (const b of artifact.manifest.blobs) {
            if (b.manifest.sync_policy === 'approved') {
              approvedBlobHashes.add(b.manifest.sha256);
            } else {
              excludedLocalOnlyHashes.add(b.manifest.sha256);
            }
          }
        }
        return {
          manifests,
          certificates,
          approvedBlobHashes: [...approvedBlobHashes],
          excludedLocalOnlyHashes: [...excludedLocalOnlyHashes],
        };
      },
    };
  }

  /**
   * Step 1: Reserve lineages + write lease + monotonic fencing_epoch.
   */
  reserveTransaction(
    store: StateStore,
    namespaceId: string,
    spec: TransactionSpec,
    leaseTtlMs = 30000,
  ): PreparedTxnContext {
    assertStagedTransactionContracts(spec);
    const txnId = newId('txn', 10);
    // bind the token to this process INSTANCE (pid+starttime): bare pid liveness cannot
    // distinguish a recycled pid from the genuine owner, and a dead owner whose pid was
    // reused otherwise wedges its streams permanently (crash + pid recycle needs no attacker)
    const selfTicks = processStartTicks(process.pid);
    const ownerToken = selfTicks !== null
      ? `own_${process.pid}_${selfTicks}_${newId('own', 12)}`
      : newId('own', 12);
    const nowIso = this.clock.wallIso();
    const leaseUntilNs = (
      this.clock.monotonicNs() +
      BigInt(leaseTtlMs) * 1_000_000n
    ).toString();
    const sortedLineages = [...spec.affected_lineages].sort((a, b) =>
      a.lineage_id.localeCompare(b.lineage_id),
    );
    const lineageIds = sortedLineages.map((s) => assertSafeIdentifier('lineage_id', s.lineage_id));
    const expectedHeads: Record<string, string | null> = {};
    for (const s of sortedLineages) {
      expectedHeads[s.lineage_id] = s.expected_parent_head;
    }

    const fencingEpoch = store.runImmediate(() => {
      const epoch = store.nextFencingEpoch();
      const stalePreparingTxnIds = new Set<string>();
      for (const sid of lineageIds) {
        const existingLease = store.db
          .prepare('SELECT * FROM lineage_leases WHERE lineage_id = ?')
          .get(sid) as
          | {
              txn_id: string;
              lease_until_mono_ns: string;
              clock_domain_id: string;
              boot_epoch: string;
              lease_state: string;
              pid: number;
              owner_token: string;
            }
          | undefined;
        if (existingLease) {
          const existingTxn = store.getTxn(existingLease.txn_id);
          if (existingTxn?.state === 'committed_pending_publish') {
            throw new CommitConflictError(
              `Stream ${sid} is locked by committed_pending_publish txn ${existingLease.txn_id}; run recovery first`,
            );
          }
          const bootChanged = existingLease.boot_epoch !== this.clock.bootEpoch();
          const domainChanged = existingLease.clock_domain_id !== this.clock.clockDomainId();
          const uncertain =
            existingLease.lease_state === 'unknown' ||
            (this.clock.isClockContinuityUncertain?.(
              existingLease.clock_domain_id,
              existingLease.boot_epoch,
            ) ?? false);
          const ownerAlive = isLeaseOwnerAlive(existingLease.pid, existingLease.owner_token);
          const expired =
            !uncertain &&
            !bootChanged &&
            !domainChanged &&
            BigInt(existingLease.lease_until_mono_ns) <= this.clock.monotonicNs();

          if (
            (existingLease.lease_state === 'active' && !uncertain && !expired && ownerAlive) ||
            (uncertain && !bootChanged && !domainChanged && ownerAlive)
          ) {
            throw new CommitConflictError(
              `Stream ${sid} is reserved by txn ${existingLease.txn_id} (lease_state=${existingLease.lease_state}, uncertain=${uncertain}, pid=${existingLease.pid})`,
            );
          }
          if (existingTxn && existingTxn.state === 'preparing') {
            stalePreparingTxnIds.add(existingLease.txn_id);
          }
        }
      }

      // Abort any expired/dead/rebooted preparing txns whose leases we are reclaiming so old owners fail CAS
      for (const staleTxnId of stalePreparingTxnIds) {
        const abortEpoch = store.nextFencingEpoch();
        store.db
          .prepare(
            `UPDATE txn_log SET state = 'aborted', fencing_epoch = ?, updated_at = ? WHERE txn_id = ? AND state = 'preparing'`,
          )
          .run(abortEpoch, nowIso, staleTxnId);
        store.db.prepare('DELETE FROM lineage_leases WHERE txn_id = ?').run(staleTxnId);
      }

      store.db
        .prepare(
          `INSERT INTO txn_log(
            txn_id, space_id, state, owner_token, fencing_epoch,
            clock_domain_id, boot_epoch, lease_until_mono_ns, lease_state, pid,
            manifest_hash, affected_lineages_json, expected_parent_heads_json,
            expected_journal_head, created_at, updated_at
          ) VALUES (?, ?, 'preparing', ?, ?, ?, ?, ?, 'active', ?, NULL, ?, ?, ?, ?, ?)`,
        )
        .run(
          txnId,
          spec.space_id,
          ownerToken,
          epoch,
          this.clock.clockDomainId(),
          this.clock.bootEpoch(),
          leaseUntilNs,
          process.pid,
          JSON.stringify(lineageIds),
          JSON.stringify(expectedHeads),
          spec.expected_journal_head ?? null,
          nowIso,
          nowIso,
        );

      const upsertLease = store.db.prepare(
        `INSERT INTO lineage_leases(
          lineage_id, txn_id, owner_token, fencing_epoch, clock_domain_id, boot_epoch,
          lease_until_mono_ns, lease_state, pid
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?)
        ON CONFLICT(lineage_id) DO UPDATE SET
          txn_id = excluded.txn_id,
          owner_token = excluded.owner_token,
          fencing_epoch = excluded.fencing_epoch,
          clock_domain_id = excluded.clock_domain_id,
          boot_epoch = excluded.boot_epoch,
          lease_until_mono_ns = excluded.lease_until_mono_ns,
          lease_state = 'active',
          pid = excluded.pid`,
      );
      for (const sid of lineageIds) {
        upsertLease.run(
          sid,
          txnId,
          ownerToken,
          epoch,
          this.clock.clockDomainId(),
          this.clock.bootEpoch(),
          leaseUntilNs,
          process.pid,
        );
      }
      return epoch;
    });

    const layout = this.getLayout(namespaceId, spec.space_id);
    const placeholderManifest: TransactionManifest = {
      schema_version: SCHEMA_VERSION,
      txn_id: txnId,
      namespace_id: namespaceId,
      space_id: spec.space_id,
      affected_lineages: lineageIds,
      expected_parent_heads: expectedHeads,
      expected_journal_head: spec.expected_journal_head ?? null,
      shards: [],
      blobs: [],
      input_dependency_refs: (spec.input_dependency_manifests ?? []).map(
        (m) => m.input_dependency_id,
      ),
      provenance_refs: spec.provenance_refs ?? [],
      manifest_hash: '',
      created_at: nowIso,
    };

    return {
      txn_id: txnId,
      space_id: spec.space_id,
      owner_token: ownerToken,
      fencing_epoch: fencingEpoch,
      manifest: placeholderManifest,
      staged_lineage_files: [],
      staged_blobs: [],
      staged_manifest_path: path.join(layout.txnsStagingDir, `${txnId}.manifest.json`),
      target_manifest_rel: path.posix.join('transactions', 'committed', `${txnId}.manifest.json`),
      is_new_space: spec.is_new_space,
      coordinator_lineage_id: spec.coordinator_lineage_id,
      spec,
    };
  }

  /**
   * Renews an active or unknown lease iff SQLite CAS confirms owner_token & fencing_epoch still hold.
   */
  renewLease(
    store: StateStore,
    txnId: string,
    ownerToken: string,
    fencingEpoch: number,
    extendMs = 30000,
  ): void {
    const newUntil = (
      this.clock.monotonicNs() +
      BigInt(extendMs) * 1_000_000n
    ).toString();
    const nowIso = this.clock.wallIso();
    store.runImmediate(() => {
      const row = store.getTxn(txnId);
      if (
        !row ||
        row.state !== 'preparing' ||
        row.owner_token !== ownerToken ||
        row.fencing_epoch !== fencingEpoch
      ) {
        throw new FencingViolationError(
          `Cannot renew lease for txn ${txnId}: ownership or fencing_epoch lost`,
        );
      }
      store.db
        .prepare(
          `UPDATE txn_log SET
            clock_domain_id = ?, boot_epoch = ?, lease_until_mono_ns = ?,
            lease_state = 'active', updated_at = ?
          WHERE txn_id = ?`,
        )
        .run(
          this.clock.clockDomainId(),
          this.clock.bootEpoch(),
          newUntil,
          nowIso,
          txnId,
        );
      store.db
        .prepare(
          `UPDATE lineage_leases SET
            clock_domain_id = ?, boot_epoch = ?, lease_until_mono_ns = ?,
            lease_state = 'active'
          WHERE txn_id = ?`,
        )
        .run(
          this.clock.clockDomainId(),
          this.clock.bootEpoch(),
          newUntil,
          txnId,
        );
    });
  }

  /**
   * Step 2: Prepare sanitized blobs, stream shards, journal shards, and Transaction Manifest in staging.
   */
  prepareTransaction(store: StateStore, ctx: PreparedTxnContext): void {
    assertStagedTransactionContracts(ctx.spec);
    const layout = this.getLayout(ctx.manifest.namespace_id, ctx.space_id);
    const txnId = ctx.txn_id;
    const nowIso = this.clock.wallIso();

    // Verify ownership before writing staging
    const curRow = store.getTxn(txnId);
    if (
      !curRow ||
      curRow.state !== 'preparing' ||
      curRow.owner_token !== ctx.owner_token ||
      curRow.fencing_epoch !== ctx.fencing_epoch
    ) {
      throw new FencingViolationError(
        `Prepare aborted for txn ${txnId}: fencing_epoch or owner_token mismatch`,
      );
    }

    const blobDir = path.join(layout.blobsStagingDir, txnId);
    const histDir = path.join(layout.historyStagingDir, txnId);
    fs.mkdirSync(blobDir, { recursive: true });
    fs.mkdirSync(histDir, { recursive: true });
    fs.mkdirSync(layout.journalStagingDir, { recursive: true });
    fs.mkdirSync(layout.txnsStagingDir, { recursive: true });

    const blobManifestEntries: BlobManifestEntry[] = [];
    const stagedBlobs: PreparedTxnContext['staged_blobs'] = [];
    const seenBlobDigests = new Map<string, number>();
    if (ctx.spec.blobs) {
      for (const key of Object.keys(ctx.spec.blobs).sort()) {
        const bInput = ctx.spec.blobs[key];
        const rawBytes =
          typeof bInput.bytes === 'string'
            ? Buffer.from(bInput.bytes, 'utf8')
            : Buffer.from(bInput.bytes);
        const binary = isOpaqueBinary(rawBytes);
        let finalBytes: Uint8Array = rawBytes;
        let redactionStatus: BlobManifestEntry['redaction_status'] = 'clean';
        let syncPolicy = bInput.sync_policy ?? 'approved';
        let isolationLevel: BlobManifestEntry['isolation_level'] = 'normal';

        if (binary) {
          redactionStatus = 'unscannable_binary';
          syncPolicy = 'unscannable_binary';
          isolationLevel = 'local_only';
        } else {
          const text = Buffer.from(rawBytes).toString('utf8');
          const res = this.redactor.sanitizeText(text);
          if (res.redactedCount > 0) {
            finalBytes = Buffer.from(res.sanitized, 'utf8');
            redactionStatus = 'redacted';
          }
          if (syncPolicy === 'local_only') {
            isolationLevel = 'local_only';
          }
        }

        const digest = sha256Hex(finalBytes);
        const priorDigestIndex = seenBlobDigests.get(digest);
        if (priorDigestIndex !== undefined) {
          // Same sanitized bytes may be referenced by several inputs in one atomic batch.
          // Publish one object, but never let an `approved` duplicate weaken a local-only one.
          const prior = blobManifestEntries[priorDigestIndex];
          if (syncPolicy !== 'approved') {
            prior.sync_policy = syncPolicy;
            prior.isolation_level = 'local_only';
          }
          continue;
        }
        seenBlobDigests.set(digest, blobManifestEntries.length);
        const stagingPath = path.join(blobDir, digest);
        const fd = fs.openSync(stagingPath, 'w', 0o600);
        try {
          writeAllToFd(fd, finalBytes);
          fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
        const entry: BlobManifestEntry = {
          sha256: digest,
          byte_length: finalBytes.byteLength,
          redaction_status: redactionStatus,
          isolation_level: isolationLevel,
          sync_policy: syncPolicy,
          media_type: bInput.media_type,
        };
        blobManifestEntries.push(entry);
        stagedBlobs.push({
          sha256: digest,
          staging_path: stagingPath,
          target_rel: path.posix.join('blobs', 'objects', digest.slice(0, 2), digest),
          manifest: entry,
        });
      }
    }

    const manifestBlobs = stagedBlobs.map((b) => ({
      relative_path: b.target_rel,
      manifest: b.manifest,
    }));

    const shards: ShardEntry[] = [];
    const stagedLineageFiles: PreparedTxnContext['staged_lineage_files'] = [];
    const spaceRow = store.getSpace(ctx.space_id);

    let attachedSharedControls = false;
    const sortedLineages = [...ctx.spec.affected_lineages].sort((a, b) =>
      a.lineage_id.localeCompare(b.lineage_id),
    );
    const affectedLineageSet = new Set(sortedLineages.map((s) => s.lineage_id));
    for (const sInput of sortedLineages) {
      const existingLineage = store.getLineage(sInput.lineage_id);
      if (store.getAnchor(sInput.anchor.anchor_id)) {
        throw new TransactionContractError(
          `Anchor ${sInput.anchor.anchor_id} already exists in committed history`,
        );
      }
      const nextSeq = (existingLineage?.last_seq ?? 0) + 1;
      const lines: LineageShardLine[] = [];
      for (const ev of sInput.events) {
        const sanitizedEv: EventRecord = {
          ...ev,
          commit_txn_id: txnId,
          // HLC envelope stamp at commit (deterministic prerequisite): the stamp is
          // envelope metadata, not application payload — sanitization never touches it.
          hlc: this.hlcClock.tick(),
          payload: this.sanitizeEventPayload(ev.payload),
        };
        lines.push(sanitizedEv);
      }
      if (sInput.invocations) {
        for (const inv of sInput.invocations) {
          if (inv.kind !== 'invocation') throw new TransactionContractError('staged invocation record kind mismatch');
          lines.push({ ...sanitizeInvocationRecord(inv, this.scrub), commit_txn_id: txnId });
        }
      }
      if (sInput.controls) {
        for (const ctrl of sInput.controls) {
          const def = this.registry.get('control', ctrl.payload.type);
          lines.push({
            ...ctrl,
            commit_txn_id: txnId,
            payload: def.sanitize ? def.sanitize(ctrl.payload, this.scrub) : ctrl.payload,
          });
        }
      }
      if (!attachedSharedControls) {
        attachedSharedControls = true;
        if (blobManifestEntries.length > 0) {
          lines.push({
            schema_version: SCHEMA_VERSION,
            kind: 'control',
            control_id: newId('ctrl', 8),
            lineage_id: sInput.lineage_id,
            commit_txn_id: txnId,
            created_at: nowIso,
            payload: { type: 'core:blob_manifest', entries: blobManifestEntries },
          });
        }
        for (const idm of ctx.spec.input_dependency_manifests ?? []) {
          lines.push({
            schema_version: SCHEMA_VERSION,
            kind: 'control',
            control_id: newId('ctrl', 8),
            lineage_id: sInput.lineage_id,
            commit_txn_id: txnId,
            created_at: nowIso,
            payload: { type: 'core:input_dependency_manifest', manifest: idm },
          });
        }
      }
      const safeWs = scrubJsonValue(sInput.anchor.workspace_manifest, this.scrub);
      const safeAnchor: LineageAnchor = {
        ...sInput.anchor,
        hlc: this.hlcClock.tick(),
        workspace_manifest: safeWs,
        ...(sInput.anchor.summary
          ? { summary: this.redactor.sanitizeText(sInput.anchor.summary).sanitized }
          : {}),
      };
      lines.push({
        schema_version: SCHEMA_VERSION,
        kind: 'control',
        control_id: newId('ctrl', 8),
        lineage_id: sInput.lineage_id,
        commit_txn_id: txnId,
        created_at: nowIso,
        payload: { type: 'core:anchor', anchor: safeAnchor },
      });

      const jsonl = `${lines.map((l) => canonicalJson(l)).join('\n')}\n`;
      const shardSha = sha256Hex(jsonl);
      const stagingPath = path.join(histDir, `${sInput.lineage_id}.jsonl`);
      const fd = fs.openSync(stagingPath, 'w', 0o600);
      try {
        writeAllToFd(fd, jsonl);
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      // shard consolidation phase 2′: append to the writer's open segment instead of
      // minting a per-transaction file. The range coordinates are assigned HERE at
      // prepare time (lease serialization makes the segment tail stable between prepare
      // and publish — any competing commit invalidates this transaction at the CAS
      // before it can publish), so the manifest pins them cryptographically.
      const lineageCommittedDir = path.join(layout.historyCommittedDir, sInput.lineage_id);
      fs.mkdirSync(lineageCommittedDir, { recursive: true });
      const jsonlBytes = Buffer.from(jsonl, 'utf8');
      // cross-process collision fix (xiaoc ruling): offset allocation and the append must be
      // atomic inside the SQLite write lock — BEGIN IMMEDIATE is a file lock, so concurrent
      // processes on the same home serialize here and the offset naturally equals the physical
      // append order. Allocating from file size OUTSIDE the lock let two processes pin
      // overlapping ranges and overwrite each other's committed bytes. The bytes are appended
      // right here at prepare time; publish re-appends idempotently (a no-op in the normal
      // flow, the repair path after a torn write). Aborted transactions leave orphan bytes —
      // the zero-credit orphan design already absorbs that shape.
      const assignedBox: { v?: { fileName: string; offset: number } } = {};
      store.runImmediate(() => {
        const seg = selectAppendSegment(lineageCommittedDir, this.identity.device_id, jsonlBytes.byteLength);
        appendToSegment(path.join(lineageCommittedDir, seg.fileName), seg.offset, jsonlBytes);
        assignedBox.v = { fileName: seg.fileName, offset: seg.offset };
      });
      const assigned = assignedBox.v;
      if (!assigned) throw new Error('segment allocation inside write lock produced no assignment');
      const targetRel = path.posix.join('history', 'committed', sInput.lineage_id, assigned.fileName);
      shards.push({
        relative_path: targetRel,
        sha256: shardSha,
        lineage_id: sInput.lineage_id,
        seq: nextSeq,
        byte_offset: assigned.offset,
        byte_length: jsonlBytes.byteLength,
        range_sha256: sha256Hex(jsonlBytes),
      } as ShardEntry);
      stagedLineageFiles.push({
        lineage_id: sInput.lineage_id,
        seq: nextSeq,
        staging_path: stagingPath,
        target_rel: targetRel,
        sha256: shardSha,
      });
    }

    let journalShard: ShardEntry | undefined;
    let stagedJournalFile: PreparedTxnContext['staged_journal_file'];
    if (ctx.spec.journal_events && ctx.spec.journal_events.length > 0) {
      const nextJSeq = (spaceRow?.journal_last_seq ?? 0) + 1;
      const stampedEvents = ctx.spec.journal_events.map((je) => ({
        ...je,
        commit_txn_id: txnId,
      }));
      const jJsonl = `${stampedEvents.map((je) => canonicalJson(je)).join('\n')}\n`;
      const jSha = sha256Hex(jJsonl);
      const jStagingPath = path.join(layout.journalStagingDir, `${txnId}.jsonl`);
      const fd = fs.openSync(jStagingPath, 'w', 0o600);
      try {
        writeAllToFd(fd, jJsonl);
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      fs.mkdirSync(layout.journalCommittedDir, { recursive: true });
      const jJsonlBytes = Buffer.from(jJsonl, 'utf8');
      // journal segments are space-global (not lease-serialized per lineage) — the write-lock
      // atomic allocation is load-bearing here above all: two concurrent processes writing
      // DIFFERENT lineages share this exact segment file.
      const jAssignedBox: { v?: { fileName: string; offset: number } } = {};
      store.runImmediate(() => {
        const jSeg = selectAppendSegment(layout.journalCommittedDir, this.identity.device_id, jJsonlBytes.byteLength);
        appendToSegment(path.join(layout.journalCommittedDir, jSeg.fileName), jSeg.offset, jJsonlBytes);
        jAssignedBox.v = { fileName: jSeg.fileName, offset: jSeg.offset };
      });
      const jAssigned = jAssignedBox.v;
      if (!jAssigned) throw new Error('journal segment allocation inside write lock produced no assignment');
      const jTargetRel = path.posix.join('coordination', 'journal', 'committed', jAssigned.fileName);
      journalShard = {
        relative_path: jTargetRel,
        sha256: jSha,
        seq: nextJSeq,
        byte_offset: jAssigned.offset,
        byte_length: jJsonlBytes.byteLength,
        range_sha256: sha256Hex(jJsonlBytes),
      } as ShardEntry;
      stagedJournalFile = {
        seq: nextJSeq,
        staging_path: jStagingPath,
        target_rel: jTargetRel,
        sha256: jSha,
      };
    }

    const unsignedManifest: Omit<TransactionManifest, 'manifest_hash'> = {
      schema_version: SCHEMA_VERSION,
      txn_id: txnId,
      namespace_id: ctx.manifest.namespace_id,
      space_id: ctx.space_id,
      affected_lineages: ctx.manifest.affected_lineages,
      expected_parent_heads: ctx.manifest.expected_parent_heads,
      expected_journal_head: ctx.manifest.expected_journal_head,
      shards,
      journal_shard: journalShard,
      blobs: manifestBlobs,
      input_dependency_refs: ctx.manifest.input_dependency_refs,
      provenance_refs: ctx.manifest.provenance_refs,
      created_at: ctx.manifest.created_at,
    };
    const manifestHash = manifestDigestPayload(unsignedManifest);
    const fullManifest: TransactionManifest = {
      ...unsignedManifest,
      manifest_hash: manifestHash,
    };

    const mFd = fs.openSync(ctx.staged_manifest_path, 'w', 0o600);
    try {
      writeAllToFd(mFd, `${canonicalJson(fullManifest)}\n`);
      fs.fsyncSync(mFd);
    } finally {
      fs.closeSync(mFd);
    }

    ctx.manifest = fullManifest;
    ctx.staged_lineage_files = stagedLineageFiles;
    ctx.staged_journal_file = stagedJournalFile;
    ctx.staged_blobs = stagedBlobs;
  }

  private readonly scrub = (s: string): string => this.redactor.sanitizeText(s).sanitized;

  private sanitizeEventPayload(payload: EventRecord['payload']): EventRecord['payload'] {
    const def = this.registry.get('event', payload.type);
    return def.sanitize ? def.sanitize(payload, this.scrub) : payload;
  }

  /**
   * Step 3: Commit Intent inside SQLite `BEGIN IMMEDIATE`.
   * Re-checks owner_token, fencing_epoch, expected parent heads & journal head.
   * Registers signed commit_intent_proof and transitions txn_log -> 'committed_pending_publish'.
   * Does NOT advance active stream heads.
   */
  commitIntentTransaction(store: StateStore, ctx: PreparedTxnContext): CommitIntentProof {
    const nowIso = this.clock.wallIso();
    const trustedKeys = loadTrustedDeviceKeys(this.homeDir).keys;
    const signingIdentity = ctx.signer_override ?? this.identity;
    const selfTrust = trustedKeys.find((k) =>
      k.device_id === signingIdentity.device_id &&
      k.namespace_id === ctx.manifest.namespace_id &&
      k.space_id === ctx.space_id,
    ) ?? trustedKeys.find((k) =>
      k.device_id === signingIdentity.device_id &&
      k.namespace_id === ctx.manifest.namespace_id &&
      k.space_id === undefined,
    );
    const proof = signCommitIntentProof(signingIdentity, {
      txn_id: ctx.txn_id,
      namespace_id: ctx.manifest.namespace_id,
      space_id: ctx.space_id,
      manifest_hash: ctx.manifest.manifest_hash,
      expected_parent_heads: ctx.manifest.expected_parent_heads,
      expected_journal_head: ctx.manifest.expected_journal_head,
      fencing_epoch: ctx.fencing_epoch,
      ...(selfTrust?.trust_epoch !== undefined ? { observed_trust_epoch: selfTrust.trust_epoch } : {}),
      issued_at: nowIso,
    });

    store.runImmediate(() => {
      const row = store.getTxn(ctx.txn_id);
      if (
        !row ||
        row.state !== 'preparing' ||
        row.owner_token !== ctx.owner_token ||
        row.fencing_epoch !== ctx.fencing_epoch
      ) {
        throw new FencingViolationError(
          `Commit Intent rejected for txn ${ctx.txn_id}: fencing_epoch or owner_token mismatch`,
        );
      }

      // Check expected parent heads
      for (const sInput of ctx.spec.affected_lineages) {
        const sRow = store.getLineage(sInput.lineage_id);
        const actualHead = sRow?.head_anchor_id ?? null;
        if (actualHead !== sInput.expected_parent_head) {
          throw new CommitConflictError(
            `Parent head CAS mismatch on stream ${sInput.lineage_id}: expected=${sInput.expected_parent_head} actual=${actualHead}`,
          );
        }
      }

      // Check expected journal head
      const tRow = store.getSpace(ctx.space_id);
      const actualJHead = tRow?.journal_head_id ?? null;
      if (
        ctx.spec.expected_journal_head !== undefined &&
        actualJHead !== ctx.spec.expected_journal_head
      ) {
        throw new CommitConflictError(
          `Journal head CAS mismatch on thread ${ctx.space_id}: expected=${ctx.spec.expected_journal_head} actual=${actualJHead}`,
        );
      }

      assertSpecCertificateContracts(this.registry, ctx.spec);

      for (const c of ctx.spec.resource_epoch_claims ?? []) {
        const actual = store.currentResourceEpoch(c.resource_id);
        if (
          actual !== c.expected_epoch ||
          !store.claimResourceEpoch(c.resource_id, c.expected_epoch + 1, ctx.txn_id, nowIso)
        ) {
          throw new CommitConflictError(
            `Epoch CAS mismatch on ${c.resource_id}: expected=${c.expected_epoch} actual=${actual}`,
          );
        }
      }

      // Atomically claim any single-use confirmation proof nonces inside BOTH thread-local SQLite
      // (`BEGIN IMMEDIATE` + strict PK insert) AND device-wide `confirmation-nonces.sqlite`
      // to eliminate both intra-thread concurrent TOCTOU races and cross-thread/project replays.
      const specProofs = collectSpecConfirmationProofs(this.registry, ctx.spec);
      for (const cp of specProofs) {
        if (!store.claimConfirmationNonceStrict(cp, nowIso)) {
          throw new CommitConflictError(
            `Confirmation proof nonce ${cp.nonce} was already consumed (atomic replay guard)`,
          );
        }
      }
      if (specProofs.length > 0) {
        const globalNonceStore = this.openGlobalNonceStore();
        try {
          const claim = globalNonceStore.claimStrictBatch(specProofs, {
            namespaceId: ctx.manifest.namespace_id,
            spaceId: ctx.space_id,
            txnId: ctx.txn_id,
            consumedAt: nowIso,
          });
          if (!claim.ok) {
            throw new CommitConflictError(
              `Confirmation proof nonce ${claim.conflictingNonce} was already consumed globally across spaces/namespaces (atomic replay guard)`,
            );
          }
        } finally {
          globalNonceStore.close();
        }
      }

      store.db
        .prepare(
          `UPDATE txn_log SET state = 'committed_pending_publish', manifest_hash = ?, updated_at = ? WHERE txn_id = ?`,
        )
        .run(ctx.manifest.manifest_hash, nowIso, ctx.txn_id);

      // Persist commit_intent_proof snapshot in staging so crash recovery can roll forward even without memory
      const layout = this.getLayout(ctx.manifest.namespace_id, ctx.space_id);
      const intentPath = path.join(layout.txnsStagingDir, `${ctx.txn_id}.intent.json`);
      const fd = fs.openSync(intentPath, 'w', 0o600);
      try {
        writeAllToFd(fd, `${canonicalJson(proof)}\n`);
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
    });

    ctx.commit_intent_proof = proof;
    return proof;
  }

  /**
   * Step 4: Publish all blobs, stream shards, journal shards, and .manifest.json
   * exclusively via `PublishImmutable` (unique tmp + fsync + no-replace fs.link).
   */
  publishTransaction(ctx: PreparedTxnContext): void {
    const layout = this.getLayout(ctx.manifest.namespace_id, ctx.space_id);

    for (const b of ctx.staged_blobs) {
      const target = path.join(layout.rootDir, ...b.target_rel.split('/'));
      const raw = fs.readFileSync(b.staging_path);
      publishImmutable(path.dirname(b.staging_path), target, raw, b.sha256);
    }

    for (const sf of ctx.staged_lineage_files) {
      const target = path.join(layout.rootDir, ...sf.target_rel.split('/'));
      const raw = fs.readFileSync(sf.staging_path);
      // shard consolidation phase 2′: the shard target is a byte range of the writer's
      // shared segment, not a per-transaction immutable file. The manifest carries the
      // pinned coordinates; appendToSegment writes them byte-deterministically at the
      // pinned offset with the full durability ceremony (fd fsync unconditional),
      // idempotent over torn prefixes and retries alike.
      const shardEntry = ctx.manifest.shards.find((s) => s.lineage_id === sf.lineage_id && s.relative_path === sf.target_rel);
      if (!shardEntry || !isRangePinnedShard(shardEntry)) throw new Error(`missing pinned range coordinates for shard ${sf.target_rel}`);
      appendToSegment(target, shardEntry.byte_offset!, raw);
      fsyncDirAbsolute(path.dirname(target));
    }

    if (ctx.staged_journal_file) {
      const jf = ctx.staged_journal_file;
      const target = path.join(layout.rootDir, ...jf.target_rel.split('/'));
      const raw = fs.readFileSync(jf.staging_path);
      if (!ctx.manifest.journal_shard || !isRangePinnedShard(ctx.manifest.journal_shard)) throw new Error(`missing pinned range coordinates for journal shard ${jf.target_rel}`);
      appendToSegment(target, ctx.manifest.journal_shard.byte_offset!, raw);
      fsyncDirAbsolute(path.dirname(target));
    }

    // shard consolidation phase 3: the manifest is no longer published as a separate
    // immutable file — it rides inside the certificate wrapper written at finalize
    // (`{ certificate, embedded_manifest }`), eliminating one full publish ceremony per
    // transaction. The commit point semantics are unchanged: before the cert wrapper
    // link the transaction is not final, after it it is — and the manifest bytes are
    // exactly as durable as the certificate that pins them (same file, same fsync).
  }

  /**
   * Step 5: Finalize (Certificate-as-Commit with strict SQLite lock boundary):
   * - OUTSIDE SQLite write lock: verify full SHA-256 closure over committed objects & manifest,
   *   write + fsync `.finalized.tmp` in staging.
   * - INSIDE SQLite `BEGIN IMMEDIATE` write lock: re-verify `txn_log.state === 'committed_pending_publish'`,
   *   `owner_token`, and `fencing_epoch`; perform sub-millisecond `fs.linkSync(tmp, .finalized.json)` +
   *   POSIX parent dir fsync (Certificate-as-Commit commit point); atomically update SQLite stream/journal
   *   projections, mark `txn_log = 'published'`, release lineage_leases, and COMMIT.
   * - OUTSIDE write lock: clean empty staging dirs and refresh non-authoritative `lineage.json`.
   */
  finalizeTransaction(
    store: StateStore,
    ctx: PreparedTxnContext,
    faultHooks?: TxnFaultHooks,
  ): TransactionFinalizationCertificate {
    const layout = this.getLayout(ctx.manifest.namespace_id, ctx.space_id);
    if (!ctx.commit_intent_proof) {
      throw new Error(`Missing commit_intent_proof for txn ${ctx.txn_id}`);
    }

    // Pre-flight fencing check: a stale writer (recovery already rolled this txn forward
    // and bumped the fencing epoch, or reclaimed+aborted it) must surface
    // FencingViolationError regardless of what state the staging area is in — recovery
    // legitimately cleans staging up, so any file-system-dependent step ordered before
    // the in-lock CAS would mask the fencing violation behind an ENOENT. The definitive
    // CAS check inside the write lock below is unchanged; this pre-flight only restores
    // error precedence. Reading one row outside the lock is safe: the check is a
    // fail-fast optimization, never the authority.
    {
      const row = store.getTxn(ctx.txn_id);
      if (
        !row ||
        row.state !== 'committed_pending_publish' ||
        row.owner_token !== ctx.owner_token ||
        row.fencing_epoch !== ctx.fencing_epoch
      ) {
        throw new FencingViolationError(
          `Finalize blocked for txn ${ctx.txn_id}: stale fencing_epoch (${ctx.fencing_epoch}) or wrong state (${row?.state}) — pre-flight, definitive check recurs inside the write lock`,
        );
      }
    }

    // 1) OUTSIDE write lock: verify SHA-256 closure
    let verifiedCount = 0;
    const closureHashes: string[] = [];
    // dual-shape closure verification (shard consolidation phase 2′): range-pinned entries
    // verify exactly the pinned bytes of the shared segment; legacy entries hash the whole
    // immutable file. The closure digest semantics are unchanged — the hash of the bytes the
    // transaction itself committed, either way.
    const verifyShardClosure = (s: ShardEntry, label: string): string => {
      const p = path.join(layout.rootDir, ...s.relative_path.split('/'));
      if (isRangePinnedShard(s)) {
        const range = readSegmentRange(p, s.byte_offset!, s.byte_length!);
        if (!range) throw new Error(`Publication closure check failed for ${label}: pinned range absent in ${s.relative_path}`);
        const actual = sha256Hex(range);
        if (actual !== s.range_sha256) {
          throw new Error(`Publication closure check failed for ${label} (range pin)`);
        }
        return actual;
      }
      const actual = sha256Hex(fs.readFileSync(p));
      if (actual !== s.sha256) {
        throw new Error(`Publication closure check failed for ${label === 'journal shard' ? 'journal shard' : `shard ${s.relative_path}`}`);
      }
      return actual;
    };
    for (const s of ctx.manifest.shards) {
      closureHashes.push(verifyShardClosure(s, `shard ${s.relative_path}`));
      verifiedCount += 1;
    }
    if (ctx.manifest.journal_shard) {
      closureHashes.push(verifyShardClosure(ctx.manifest.journal_shard, 'journal shard'));
      verifiedCount += 1;
    }
    for (const b of ctx.manifest.blobs) {
      const bp = path.join(layout.rootDir, ...b.relative_path.split('/'));
      const actual = sha256Hex(fs.readFileSync(bp));
      if (actual !== b.manifest.sha256) {
        throw new Error(`Publication closure check failed for blob ${b.manifest.sha256}`);
      }
      closureHashes.push(actual);
      verifiedCount += 1;
    }
    // the manifest is no longer separately published (shard consolidation phase 3) — the
    // authoritative bytes are the staged ones that finalize embeds into the cert wrapper.
    // The digest verification is unchanged: the same bytes, the same pinned hash, only the
    // durability carrier changed (cert wrapper file instead of a standalone manifest file).
    const manifestBytes = fs.readFileSync(ctx.staged_manifest_path);
    const parsedManifest = JSON.parse(manifestBytes.toString('utf8')) as TransactionManifest;
    const { manifest_hash, ...unsigned } = parsedManifest;
    if (manifest_hash !== ctx.manifest.manifest_hash || manifestDigestPayload(unsigned) !== manifest_hash) {
      throw new Error(`Manifest hash check failed during Finalize for txn ${ctx.txn_id}`);
    }

    const nowIso = this.clock.wallIso();
    const closureProof: PublicationClosureProof = {
      txn_id: ctx.txn_id,
      manifest_hash: ctx.manifest.manifest_hash,
      verified_objects_count: verifiedCount,
      verified_at: nowIso,
      closure_digest: sha256Hex(closureHashes.join('\n')),
    };

    const cert: TransactionFinalizationCertificate = {
      schema_version: SCHEMA_VERSION,
      txn_id: ctx.txn_id,
      manifest_hash: ctx.manifest.manifest_hash,
      commit_intent_proof: ctx.commit_intent_proof,
      publication_closure_proof: closureProof,
      finalized_at: nowIso,
    };

    // wrapper shape (shard consolidation phase 3): the certificate file carries the full
    // manifest alongside the bare certificate, eliminating the separate .manifest.json
    // publication. The certificate object itself is untouched — the wrapper is a file
    // layout concern. Readers go through committed-cert.ts dual-shape helpers because
    // old transactions and other profiles still use the bare-cert + separate-manifest pair.
    const certFilePayload = { certificate: cert, embedded_manifest: parsedManifest };
    const certBytes = Buffer.from(`${canonicalJson(certFilePayload)}\n`, 'utf8');
    const certSha = sha256Hex(certBytes);
    const tmpCertPath = path.join(layout.txnsStagingDir, `.${ctx.txn_id}.finalized.tmp`);
    const finalCertPath = path.join(layout.txnsCommittedDir, `${ctx.txn_id}.finalized.json`);

    // Pre-write & fsync temporary certificate outside SQLite lock
    const fd = fs.openSync(tmpCertPath, 'w', 0o600);
    try {
      writeAllToFd(fd, certBytes);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }

    try {
      // 2) INSIDE SQLite `BEGIN IMMEDIATE` write lock
      store.runImmediate(() => {
        const row = store.getTxn(ctx.txn_id);
        if (
          !row ||
          row.state !== 'committed_pending_publish' ||
          row.owner_token !== ctx.owner_token ||
          row.fencing_epoch !== ctx.fencing_epoch
        ) {
          throw new FencingViolationError(
            `Finalize blocked inside SQLite write lock for txn ${ctx.txn_id}: stale fencing_epoch (${ctx.fencing_epoch}) or wrong state (${row?.state})`,
          );
        }

        // Link already-fsynced temporary certificate inside tight exclusive write lock
        linkPreparedImmutable(tmpCertPath, finalCertPath, certSha);

        if (faultHooks?.afterFinalizedLinkBeforeSqliteCommit) {
          faultHooks.afterFinalizedLinkBeforeSqliteCommit(ctx);
        }

        // Atomically update local SQLite projections & release reservations
        this.applyPublishedTxnToSqlite(
          store,
          layout,
          parsedManifest,
          nowIso,
        );
      });
    } finally {
      if (fs.existsSync(tmpCertPath)) {
        try {
          fs.unlinkSync(tmpCertPath);
        } catch {
          // ignore
        }
      }
    }

    // 3) OUTSIDE lock: cleanup txn staging & refresh lineage.json
    this.cleanupTxnStaging(layout, ctx.txn_id);
    this.exportLineageJson(store, layout);
    return cert;
  }

  /**
   * Executes independently prepared specs as one linearized atomic transaction.
   * Either the merged transaction reaches Certificate-as-Commit, or no spec in the
   * batch advances canonical state; there is no per-item partial commit boundary.
   */
  executeTransactionBatch(
    namespaceId: string,
    specs: readonly TransactionSpec[],
    faultHooks?: TxnFaultHooks,
  ): {
    txn_id: string;
    manifest: TransactionManifest;
    certificate: TransactionFinalizationCertificate;
  } {
    if (specs.length === 1) return this.executeTransaction(namespaceId, specs[0], faultHooks);
    // Single-use proof nonces are consumed only at commit time, and the merged spec dedupes
    // same-content nonce repeats as one logical reference. Without this guard one human
    // signature could authorize multiple independent operations inside a single batch
    // (e.g. two identical dispatch briefs), bypassing the cross-operation replay guard
    // that sequential transactions enforce.
    const claimedNonces = new Set<string>();
    for (const spec of specs) {
      for (const proof of collectSpecConfirmationProofs(this.registry, spec)) {
        if (claimedNonces.has(proof.nonce)) {
          throw new TransactionContractError(
            `executeTransactionBatch cannot linearize independent specs reusing confirmation proof nonce ${proof.nonce}; a single-use proof may authorize exactly one operation spec`,
          );
        }
        claimedNonces.add(proof.nonce);
      }
    }
    return this.executeTransaction(namespaceId, mergeBatchTransactionSpecs(specs), faultHooks);
  }

  /**
   * Executes the complete 5-step dual-domain transaction.
   */
  executeTransaction(
    namespaceId: string,
    spec: TransactionSpec,
    faultHooks?: TxnFaultHooks,
    opts?: { signer_override?: LocalDeviceIdentity },
  ): {
    txn_id: string;
    manifest: TransactionManifest;
    certificate: TransactionFinalizationCertificate;
  } {
    assertSpecOperationPolicies(this.registry, spec);
    {
      const specProofs = collectSpecConfirmationProofs(this.registry, spec);
      if (specProofs.length > 0) {
        const trustedKeys = loadTrustedDeviceKeys(this.homeDir).keys;
        for (const proof of specProofs) {
          assertConfirmationProofCryptographicallyValid(proof, trustedKeys, namespaceId, spec.space_id);
        }
      }
    }
    // signer_override: delegated sub-identity signing (docs/memory-sub-delegation-design.md).
    // Profile-layer only — core types untouched; the proof shape is already device-agnostic,
    // a delegate is simply "another device" as far as the commit machine is concerned.
    const signerIdentity = opts?.signer_override ?? this.identity;
    const store = this.openStore(namespaceId, spec.space_id);
    let ctx: PreparedTxnContext | undefined;
    try {
      // Recovery must precede write-time causal existence checks: the finalization certificate
      // is the irreversible commit point, so anchors of a certificate-finalized transaction are
      // committed history even when a crash interrupted the SQLite projection. Rolling forward
      // first ensures the existence validation below sees the true committed state — otherwise a
      // new transaction legitimately referencing such an anchor as its parent would be wrongly
      // rejected as a dangling reference (GPT topology review P2).
      this.recoverPendingTransactions(namespaceId, spec.space_id, { store });
      // Write-time causal existence (xaudit6 r28): a parent reference is the causal claim
      // "this anchor existed before me". Without an existence check the write path commits
      // dangling edges — and if the referenced id is committed LATER, the reference becomes
      // retroactively valid: causality inversion, a parent younger than its child. Every
      // parent must already be committed in this space or staged in this same transaction.
      // This also structurally bans cross-space parent references (spec §5.2: cross-space
      // lineage references are snapshot-only), because other spaces' anchors never exist
      // in this space's store.
      const stagedAnchorIds = new Set(spec.affected_lineages.map((sInput) => sInput.anchor.anchor_id));
      for (const sInput of spec.affected_lineages) {
        for (const parentId of sInput.anchor.parents) {
          if (stagedAnchorIds.has(parentId)) continue;
          if (!store.getAnchor(parentId)) {
            throw new TransactionContractError(
              `Anchor ${sInput.anchor.anchor_id} references parent ${parentId} which exists neither in committed history nor in this transaction — a dangling causal reference is causality inversion waiting to happen (write-time validation, xaudit6 r28)`,
            );
          }
        }
      }
      const committedJournalIds = new Set(store.listJournalEvents(spec.space_id).map((je) => je.journal_event_id));
      const stagedJournalIds = new Set((spec.journal_events ?? []).map((je) => je.journal_event_id));
      for (const je of spec.journal_events ?? []) {
        for (const predId of je.causal_predecessors) {
          if (stagedJournalIds.has(predId)) continue;
          if (!committedJournalIds.has(predId)) {
            throw new TransactionContractError(
              `Journal event ${je.journal_event_id} references predecessor ${predId} which exists neither in committed history nor in this transaction — dangling causal reference (write-time validation, xaudit6 r28)`,
            );
          }
        }
      }
      // Escrow quota admission enforcement (10r+5r r1 probe): before this gate the quota
      // was enforced ONLY as post-hoc projection conflict — an over-quota dispatch was
      // committed first and flagged later, but a real-world spawn cannot be un-spawned by
      // a conflict receipt. The charter's bounded-quota escalation semantics require the
      // bound to hold at admission: simulate grant consumption over committed journal state
      // plus this transaction's staged events in causal/commit order and refuse any
      // dispatch that would drive a grant negative. Offline/concurrent revocation interplay
      // remains post-hoc conflict domain (unknowable at admission); what IS knowable —
      // committed-state quota arithmetic — is enforced here.
      {
        const committedEvents = store.listJournalEvents(spec.space_id);
        const stagedEvents = spec.journal_events ?? [];
        if (stagedEvents.some((je) => je.event_type === 'core:dispatch_committed' || je.event_type === 'core:grant_issued')) {
          const projected = projectJournalState(spec.space_id, committedEvents);
          // grant consumption accounting mirrors projectJournalState's subtraction, applied
          // to staged events in commit order (the transaction is one linear commit unit —
          // order within is the staging order, which is what projection will see)
          const simRemaining = new Map<string, number>();
          const simKnownGrants = new Set<string>();
          for (const [gid, g] of projected.grants) {
            simRemaining.set(gid, g.remaining_spawns);
            simKnownGrants.add(gid);
          }
          for (const je of stagedEvents) {
            if (je.event_type === 'core:grant_issued') {
              const data = je.data as { grant_id?: string; max_total_spawns?: number };
              if (typeof data.grant_id === 'string' && typeof data.max_total_spawns === 'number') {
                // nested grants consume parent quota exactly like the projection does
                simKnownGrants.add(data.grant_id);
                simRemaining.set(data.grant_id, data.max_total_spawns);
                const parentId = (je.data as { parent_grant_id?: string }).parent_grant_id;
                // xiaob 5r-r1-f2: a nested grant naming an unknown parent mints unbounded
                // quota out of thin air — the quota chain must trace to a root grant, so
                // an unknown parent at admission is forgery or not-yet-arrived history and
                // fails closed. Legitimate cross-device flow delivers the parent first via
                // causal ordering; root grants carry no parent_grant_id and are unaffected.
                if (parentId && !simKnownGrants.has(parentId)) {
                  throw new TransactionContractError(
                    `Nested grant ${data.grant_id} claims unknown parent grant ${parentId}: quota authority must trace to a root grant — a phantom parent mints unbounded quota (write-time quota enforcement)`,
                  );
                }
                if (parentId && simRemaining.has(parentId)) {
                  simRemaining.set(parentId, (simRemaining.get(parentId) ?? 0) - data.max_total_spawns);
                }
              }
            } else if (je.event_type === 'core:dispatch_committed') {
              const data = je.data as { dispatch_id?: string; grant_id?: string };
              // xiaob 5r-r1-f1: a grantless dispatch is not merely over-quota, it is
              // NO-quota — zero accounting, zero grant binding, the bounded-quota
              // semantics of the escrow type bypassed entirely. Unbounded spawning has a
              // legal path (certified escalation); omitting grant_id is not it.
              if (!data.grant_id) {
                // root-authority exemption: the coordinator lineage IS the quota authority —
                // its own spawns are the legal root of every quota chain (service-level fork
                // path relies on this; nested forks always carry a matched grant). A non-
                // coordinator spawn without a grant is NO-quota evasion and fails closed.
                // xiaob 5r-r2 probe: the exemption must not compare two self-attested fields
                // of the same event — enforcement cannot be authorized by the data it
                // constrains. The coordinator identity comes from the projected
                // coordinator_designation chain; the actor must BE that lineage.
                const jeActor = (je as { actor_lineage_id?: string }).actor_lineage_id;
                const projectedCoordinators = new Set(projected.coordinator_lineage_ids);
                if (!jeActor || !projectedCoordinators.has(jeActor)) {
                  throw new TransactionContractError(
                    `Dispatch ${data.dispatch_id} carries no grant_id: non-coordinator spawning must be quota-bound to a grant — only the projected coordinator lineage is root spawn authority (write-time quota enforcement)`,
                  );
                }
                continue;
              }
              if (!simKnownGrants.has(data.grant_id)) {
                throw new TransactionContractError(
                  `Dispatch ${data.dispatch_id} references unknown grant ${data.grant_id} — escrow admission is fail-closed (write-time quota enforcement)`,
                );
              }
              const remaining = (simRemaining.get(data.grant_id) ?? 0) - 1;
              simRemaining.set(data.grant_id, remaining);
              if (remaining < 0) {
                throw new TransactionContractError(
                  `Dispatch ${data.dispatch_id} exceeds escrow quota on grant ${data.grant_id}: the bounded-quota contract is enforced at admission because a committed spawn cannot be un-spawned by post-hoc conflict detection — escalate to a new grant or certified path instead`,
                );
              }
            }
          }
        }
      }
      // Write-time causal existence for input dependencies (spec §1.1): a required_for_recovery
      // dependency is the causal claim "this object existed before me", subject to the same
      // causality-inversion ban as anchor parents. Validation is scoped to same-space references —
      // cross-space items (item.space_id set to another space) are snapshot references governed by
      // hash pinning (spec §5.2), not by causal existence in this space's store.
      const stagedBlobShas = new Set(Object.values(spec.blobs ?? {}).map((b) => sha256Hex(typeof b.bytes === 'string' ? Buffer.from(b.bytes, 'utf8') : Buffer.from(b.bytes))));
      const stagedEventIds = new Set(
        spec.affected_lineages.flatMap((l) => (l.events ?? []).map((e) => e.event_id)),
      );
      const stagedMessageIds = new Set(
        spec.affected_lineages.flatMap((l) =>
          (l.events ?? [])
            .filter((e) => (e.payload as { type?: string }).type === 'core:cross_stream_message')
            .map((e) => (e.payload as { message_id?: string }).message_id)
            .filter((m): m is string => typeof m === 'string' && m.length > 0),
        ),
      );
      for (const idm of spec.input_dependency_manifests ?? []) {
        for (const item of idm.items) {
          if (!item.required_for_recovery) continue;
          if (item.space_id !== undefined && item.space_id !== spec.space_id) continue;
          const dangling = (what: string): never => {
            throw new TransactionContractError(
              `Input dependency ${idm.input_dependency_id}/${item.id} references ${what} ${item.target_id} which exists neither in committed history nor in this transaction — a dangling dependency reference is causality inversion waiting to happen (write-time validation, spec §1.1)`,
            );
          };
          const sameTxnStaged =
            (item.ref_type === 'anchor' && stagedAnchorIds.has(item.target_id)) ||
            (item.ref_type === 'journal_event' && stagedJournalIds.has(item.target_id)) ||
            (item.ref_type === 'cross_stream_message' && stagedMessageIds.has(item.target_id)) ||
            (item.ref_type === 'event_range' && stagedEventIds.has(item.target_id));
          if (sameTxnStaged) {
            // xaudit7 r2: a dependency is the causal claim "this object existed BEFORE me".
            // everything in this transaction commits atomically with the dependent — same-txn
            // content does not pre-exist it, so the claim is vacuous at best and causality
            // inversion at worst (shape-honesty: a declaration must never be silently
            // meaningless). reject it outright rather than approximating.
            throw new TransactionContractError(
              `Input dependency ${idm.input_dependency_id}/${item.id} references ${item.ref_type} ${item.target_id} committed by this very transaction — same-transaction content does not pre-exist the dependent, so the dependency claim is vacuous or causally inverted (spec §1.1); commit the dependency target in an earlier transaction`,
            );
          }
          if (item.ref_type === 'anchor') {
            if (!stagedAnchorIds.has(item.target_id) && !store.getAnchor(item.target_id)) dangling('anchor');
          } else if (item.ref_type === 'journal_event') {
            if (!stagedJournalIds.has(item.target_id) && !committedJournalIds.has(item.target_id)) dangling('journal event');
          } else if (item.ref_type === 'cross_stream_message') {
            if (!stagedMessageIds.has(item.target_id)) {
              const row = store.db
                .prepare('SELECT message_id FROM mailbox_proj WHERE message_id = ?')
                .get(item.target_id);
              if (!row) dangling('cross-stream message');
            }
          } else if (item.ref_type === 'event_range') {
            const inStagedEvents = stagedEventIds.has(item.target_id);
            const inStagedAnchors = stagedAnchorIds.has(item.target_id);
            if (!inStagedEvents && !inStagedAnchors && !store.getAnchor(item.target_id)) {
              const fps = store.lookupEventFingerprints([item.target_id]);
              if (fps.length === 0) dangling('event-range anchor/event');
            }
          } else if (item.ref_type === 'blob' || item.ref_type === 'artifact') {
            if (!stagedBlobShas.has(item.sha256)) {
              const row = store.db
                .prepare('SELECT sha256 FROM blobs_index WHERE sha256 = ?')
                .get(item.sha256);
              if (!row) {
                throw new TransactionContractError(
                  `Input dependency ${idm.input_dependency_id}/${item.id} references ${item.ref_type} (${item.sha256.slice(0, 16)}…) which exists neither in the committed blob store nor in this transaction — dangling dependency reference (write-time validation, spec §1.1)`,
                );
              }
            }
          }
        }
      }
      // 0.1.2.6 pt.5 execution arm (xiaob review r1-f1): a certified transaction must never
      // treat low-evidence records as trusted causal dependencies silently. For record-typed
      // dependency references (journal_event / cross_stream_message / event_range — and anchors,
      // whose aggregate grade is the weakest ingredient in the causal cone per L4; blobs and
      // artifacts are content-addressed bytes carrying no type) the target's evidence grade is
      // resolved against committed history:
      // low-evidence targets REQUIRE an explicit matching target_evidence_grade annotation,
      // unresolved targets require the annotation unconditionally (absence of proof is not
      // proof of full), and a mismatched annotation is evidence fraud wherever resolvable.
      const carriesCertifiedRecord = (() => {
        const isCert = (domain: 'journal' | 'control' | 'event', type: string): boolean => {
          const def = this.registry.find(domain, type);
          return def?.policy.policy === 'certified' || def?.policy.requires_certificate === true;
        };
        if ((spec.journal_events ?? []).some((je) => isCert('journal', je.event_type))) return true;
        for (const sInput of spec.affected_lineages) {
          if ((sInput.events ?? []).some((ev) => isCert('event', (ev.payload as { type?: string }).type ?? ''))) return true;
          if ((sInput.controls ?? []).some((c) => isCert('control', (c.payload as { type?: string }).type ?? ''))) return true;
        }
        return false;
      })();
      if (carriesCertifiedRecord) {
        const committedJournal = store.listJournalEvents(spec.space_id);
        // L1: epoch_batch coverage is resolved once per commit validation — the coverage scan
        // is space-local and lazy (only when an epoch_batch-typed target is actually resolved).
        let epochCoverage: Set<string> | null = null;
        let unattestedPins: Set<string> | null = null;
        const gradeOfDef = (def: { tiers?: Parameters<typeof assessEvidence>[0] }, targetId: string): string => {
          if (def.tiers?.attestation !== 'epoch_batch') return assessEvidence(def.tiers).grade;
          if (!epochCoverage) {
            epochCoverage = collectEpochBatchCoverage(
              path.join(this.getLayout(namespaceId, spec.space_id).rootDir, 'history', 'committed'),
            ).coveredIds;
          }
          return assessRecordEvidence(def.tiers, { covered: epochCoverage.has(targetId) }).grade;
        };
        // L3+L4: evidence resolution is indexed, not per-lookup linear scans (xiaob review
        // r2-f3). One build pass over the space's committed history grades every event record
        // and every anchor's aggregate position; lookups are then O(1) map hits. The index is
        // lazy — built on first use within this commit validation, never for transactions
        // without certified records or record-typed dependencies.
        const GRADE_ORDER: Record<string, number> = { unknown: 0, ephemeral: 1, degraded: 2, full: 3 };
        let evidenceIndex: { eventGrades: Map<string, string>; anchorGrades: Map<string, string>; messageGrades: Map<string, string> } | null = null;
        const getEvidenceIndex = () => {
          if (evidenceIndex) return evidenceIndex;
          const committedRoot = path.join(this.getLayout(namespaceId, spec.space_id).rootDir, 'history', 'committed');
          const eventGrades = new Map<string, string>();
          const anchorGrades = new Map<string, string>();
          const messageGrades = new Map<string, string>();
          // coverage first: certificates may be committed after the records they cover
          if (!epochCoverage) epochCoverage = collectEpochBatchCoverage(committedRoot).coveredIds;
          if (!unattestedPins) unattestedPins = readUnattestedPins(this.getLayout(namespaceId, spec.space_id).rootDir);
          if (fs.existsSync(committedRoot)) {
            for (const lineageDir of fs.readdirSync(committedRoot)) {
              const dir = path.join(committedRoot, lineageDir);
              try {
                if (!fs.statSync(dir).isDirectory()) continue;
              } catch { continue; }
              // L4: running weakest-ingredient aggregate over the lineage's causal history —
              // an anchor closes over everything causally before it, so its grade is the
              // aggregate at its position. Aggregation can never be stronger than its
              // ingredients. shard consolidation 2′ ordering discipline (xiaoc step5 ruling):
              // the order MUST come from the anchor DAG, not file position or segment
              // offset — per-writer multi-segment streams interleave cross-writer entries
              // with no meaningful file order (and federated per-txn files arrive scrambled
              // too, so this was latently true before segments). Any topological
              // linearization of the DAG is correct: every ancestor transaction aggregates
              // before the anchor that closes over it. Cycle/missing-parent remainders
              // degrade to deterministic txn-id order — causal corruption is fsck's domain,
              // grading must simply never invent order from readdir noise.
              // xiaob 10+10 round-1: the evidence index was the third whole-file segment
              // consumer (after the coverage scan and apply) — lines outside every verified
              // pinned range were graded as committed history, so appended forgery bytes
              // fabricated full-grade dependencies and defeated the mandatory-annotation
              // contract. The index may only consume byte spans a cert-bound manifest pins
              // and hash-verifies — the same authenticity bar as coverage credit.
              type VerifiedCoverage = Array<{ start: number; end: number }> | 'whole';
              const verifiedRangesByRel = new Map<string, VerifiedCoverage>();
              {
                const txnsDir = path.join(this.getLayout(namespaceId, spec.space_id).rootDir, 'transactions', 'committed');
                try {
                  for (const f of fs.readdirSync(txnsDir)) {
                    if (!f.endsWith('.finalized.json')) continue;
                    const txnId = f.slice(0, -'.finalized.json'.length);
                    try {
                      const certPayload = readCommittedCert(txnsDir, txnId);
                      const man = readCommittedManifest(txnsDir, txnId) as {
                        shards?: Array<{ relative_path?: string; sha256?: string; byte_offset?: number; byte_length?: number; range_sha256?: string }>;
                      } | null;
                      if (!certPayload || !man) continue;
                      if (!certBindsManifest(certPayload.cert, man as unknown as Record<string, unknown>)) continue;
                      // xiaoc 10+10 round-1: same scan-time signature bar as coverage credit —
                      // the evidence index is a trust-grading input, not a byte oracle.
                      if (certPayload.cert.commit_intent_proof?.mode === 'ed25519_signed') {
                        const sig = verifyCommitIntentProofSignature(
                          certPayload.cert.commit_intent_proof,
                          loadTrustedDeviceKeys(this.homeDir).keys,
                          txnId,
                          namespaceId,
                          spec.space_id,
                        );
                        if (!sig.valid) continue;
                      }
                      for (const entry of man.shards ?? []) {
                        if (!entry.relative_path) continue;
                        const filePath = path.join(this.getLayout(namespaceId, spec.space_id).rootDir, ...entry.relative_path.split('/'));
                        if (typeof entry.byte_offset === 'number' && typeof entry.byte_length === 'number' && typeof entry.range_sha256 === 'string') {
                          const range = readSegmentRange(filePath, entry.byte_offset, entry.byte_length);
                          if (!range || createHash('sha256').update(range).digest('hex') !== entry.range_sha256) continue;
                          if (!verifiedRangesByRel.has(entry.relative_path)) verifiedRangesByRel.set(entry.relative_path, []);
                          const arr = verifiedRangesByRel.get(entry.relative_path)!;
                          if (arr !== 'whole') (arr as Array<{ start: number; end: number }>).push({ start: entry.byte_offset, end: entry.byte_offset + entry.byte_length });
                        } else if (typeof entry.sha256 === 'string') {
                          try {
                            if (createHash('sha256').update(fs.readFileSync(filePath)).digest('hex') !== entry.sha256) continue;
                          } catch { continue; }
                          verifiedRangesByRel.set(entry.relative_path, 'whole');
                        }
                      }
                    } catch { /* unreadable proof files earn no verified ranges */ }
                  }
                } catch { /* no committed transactions yet */ }
              }
              type TxnGroup = { txnId: string; lines: string[]; anchorId: string | null; parents: string[] };
              const groups = new Map<string, TxnGroup>();
              const orphanLines: string[] = [];
              for (const shard of fs.readdirSync(dir).filter((f) => f.endsWith('.jsonl'))) {
                const shardRel = `history/committed/${lineageDir}/${shard}`;
                const verified = verifiedRangesByRel.get(shardRel);
                const fileBuf = fs.readFileSync(path.join(dir, shard));
                let scanPos = 0;
                const spanLines: Array<{ line: string; start: number; end: number }> = [];
                for (const rawLine of fileBuf.toString('utf8').split(/\r?\n/)) {
                  const start = scanPos;
                  scanPos += Buffer.byteLength(rawLine, 'utf8') + 1;
                  spanLines.push({ line: rawLine, start, end: scanPos });
                }
                for (const { line, start: lStart, end: lEnd } of spanLines) {
                  if (!line.trim()) continue;
                  // pin-containment gate: bytes no verified manifest pins are orphan/foreign
                  // noise — they carry no committed reality and must never enter grading.
                  if (verified === undefined) continue;
                  if (verified !== 'whole') {
                    const contained = verified.some((r) => lStart >= r.start && lEnd <= r.end);
                    if (!contained) continue;
                  }
                  let lineTxnId: string | undefined;
                  try {
                    lineTxnId = (JSON.parse(line) as { commit_txn_id?: string }).commit_txn_id;
                  } catch { /* unparseable lines are fsck's domain */ }
                  if (!lineTxnId || lineTxnId === 'pending') { orphanLines.push(line); continue; }
                  if (!groups.has(lineTxnId)) groups.set(lineTxnId, { txnId: lineTxnId, lines: [], anchorId: null, parents: [] });
                  groups.get(lineTxnId)!.lines.push(line);
                }
              }
              const anchorToTxn = new Map<string, string>();
              for (const g of groups.values()) {
                for (const line of g.lines) {
                  try {
                    const rec = JSON.parse(line) as { kind?: string; payload?: { type?: string; anchor?: { anchor_id?: string; parents?: string[] } } };
                    if (rec.kind === 'control' && rec.payload?.type === 'core:anchor' && rec.payload.anchor?.anchor_id) {
                      g.anchorId = rec.payload.anchor.anchor_id;
                      g.parents = Array.isArray(rec.payload.anchor.parents) ? rec.payload.anchor.parents : [];
                      anchorToTxn.set(g.anchorId, g.txnId);
                    }
                  } catch { /* malformed lines are fsck's domain */ }
                }
              }
              // Kahn topological sort over the txn DAG (parent-txn → child-txn edges),
              // deterministic txn-id tie-break so grading never depends on readdir order.
              const indegree = new Map<string, number>();
              const children = new Map<string, string[]>();
              for (const g of groups.values()) {
                let deg = 0;
                for (const parentAnchor of g.parents) {
                  const parentTxn = anchorToTxn.get(parentAnchor);
                  if (parentTxn && parentTxn !== g.txnId) {
                    deg += 1;
                    if (!children.has(parentTxn)) children.set(parentTxn, []);
                    children.get(parentTxn)!.push(g.txnId);
                  }
                }
                indegree.set(g.txnId, deg);
              }
              const ready = [...groups.keys()].filter((t) => (indegree.get(t) ?? 0) === 0).sort();
              const topoOrder: string[] = [];
              const seen = new Set<string>();
              while (ready.length > 0) {
                const t = ready.shift()!;
                if (seen.has(t)) continue;
                seen.add(t);
                topoOrder.push(t);
                for (const c of (children.get(t) ?? []).sort()) {
                  indegree.set(c, (indegree.get(c) ?? 0) - 1);
                  if ((indegree.get(c) ?? 0) <= 0 && !seen.has(c)) ready.push(c);
                }
                ready.sort();
              }
              for (const t of [...groups.keys()].sort()) if (!seen.has(t)) topoOrder.push(t);
              const orderedLines: string[] = [];
              for (const t of topoOrder) orderedLines.push(...groups.get(t)!.lines);
              // orphan lines carry no verifiable causal position — they aggregate last so
              // they can never strengthen any anchor's ingredients, only weaken (the safe
              // direction for a weakest-ingredient aggregate).
              orderedLines.push(...orphanLines);
              let runningWeakest: string | null = null;
              for (const line of orderedLines) {
                if (!line.trim()) continue;
                try {
                  const rec = JSON.parse(line) as {
                    kind?: string; control_id?: string; event_id?: string;
                    payload?: { type?: string; anchor?: { anchor_id?: string } };
                  };
                  if (rec.kind !== 'event' && rec.kind !== 'control') continue;
                  const type = rec.payload?.type;
                  const isAnchor = rec.kind === 'control' && type === 'core:anchor';
                  const def = type ? this.registry.find(rec.kind === 'event' ? 'event' : 'control', type) : undefined;
                  const recordId = rec.kind === 'event' ? rec.event_id : rec.control_id;
                  // L9: an unattested-observation pin holds the record at unknown for its
                  // lifetime — the birth attestation reality cannot be retroactively
                  // upgraded by any local registration, however strong.
                  const pinned = !!recordId && unattestedPins!.has(recordId);
                  const grade = pinned || !def ? 'unknown' : gradeOfDef(def, recordId ?? '');
                  if (rec.kind === 'event' && recordId) eventGrades.set(recordId, grade);
                  if (rec.kind === 'event' && type === 'core:cross_stream_message') {
                    const mid = (rec.payload as { message_id?: string }).message_id;
                    if (typeof mid === 'string' && mid) messageGrades.set(mid, grade);
                  }
                  if (!isAnchor) {
                    if (runningWeakest === null || GRADE_ORDER[grade] < GRADE_ORDER[runningWeakest]) runningWeakest = grade;
                  } else {
                    const anchorId = rec.payload?.anchor?.anchor_id;
                    if (anchorId) anchorGrades.set(anchorId, runningWeakest ?? 'full');
                  }
                } catch { /* malformed lines are fsck's domain */ }
              }
            }
          }
          evidenceIndex = { eventGrades, anchorGrades, messageGrades };
          return evidenceIndex;
        };
        const anchorGradeOf = (targetId: string): { grade: string | null; resolved: boolean } => {
          const grade = getEvidenceIndex().anchorGrades.get(targetId);
          return grade === undefined ? { grade: null, resolved: false } : { grade, resolved: true };
        };
        const journalById = new Map(committedJournal.map((je) => [je.journal_event_id, je]));
        const journalGradeOf = (targetId: string): { grade: string | null; resolved: boolean } => {
          const rec = journalById.get(targetId) as ({ event_type: string } & Record<string, unknown>) | undefined;
          if (!rec) return { grade: null, resolved: false };
          const def = this.registry.find('journal', rec.event_type);
          if (!def) return { grade: null, resolved: false };
          if (!unattestedPins) unattestedPins = readUnattestedPins(this.getLayout(namespaceId, spec.space_id).rootDir);
          if (unattestedPins.has(targetId)) {
            return { grade: 'unknown', resolved: true };
          }
          return { grade: gradeOfDef(def, targetId), resolved: true };
        };
        const messageGradeOf = (targetId: string): { grade: string | null; resolved: boolean } => {
          const grade = getEvidenceIndex().messageGrades.get(targetId);
          return grade === undefined ? { grade: null, resolved: false } : { grade, resolved: true };
        };
        const eventGradeOf = (targetId: string): { grade: string | null; resolved: boolean } => {
          const grade = getEvidenceIndex().eventGrades.get(targetId);
          return grade === undefined ? { grade: null, resolved: false } : { grade, resolved: true };
        };
        for (const idm of spec.input_dependency_manifests ?? []) {
          for (const item of idm.items) {
            if (item.ref_type === 'blob' || item.ref_type === 'artifact') continue;
            if (item.space_id !== undefined && item.space_id !== spec.space_id) {
              // cross-space references are snapshot-only and unresolvable against this store
              if (!item.target_evidence_grade) {
                throw new TransactionContractError(
                  `Input dependency ${idm.input_dependency_id}/${item.id} on a certified transaction references a cross-space ${item.ref_type} without a target_evidence_grade annotation — §0.1.2.6 pt.5: low-evidence causal dependencies must never be trusted silently`,
                );
              }
              continue;
            }
            const resolution =
              item.ref_type === 'journal_event' ? journalGradeOf(item.target_id)
              : item.ref_type === 'cross_stream_message' ? messageGradeOf(item.target_id)
              : item.ref_type === 'anchor' ? anchorGradeOf(item.target_id)
              : eventGradeOf(item.target_id);
            if (!resolution.resolved) {
              if (!item.target_evidence_grade) {
                throw new TransactionContractError(
                  `Input dependency ${idm.input_dependency_id}/${item.id} on a certified transaction references ${item.ref_type} ${item.target_id} whose evidence grade cannot be resolved here — the explicit target_evidence_grade annotation is mandatory (§0.1.2.6 pt.5)`,
                );
              }
              continue;
            }
            if (resolution.grade !== 'full') {
              if (!item.target_evidence_grade) {
                throw new TransactionContractError(
                  `Input dependency ${idm.input_dependency_id}/${item.id} on a certified transaction depends on ${item.ref_type} ${item.target_id} whose evidence grade is ${resolution.grade} — referencing its existence is legal only with an explicit target_evidence_grade annotation (§0.1.2.6 pt.5)`,
                );
              }
            }
            if (item.target_evidence_grade && item.target_evidence_grade !== resolution.grade) {
              throw new TransactionContractError(
                `Input dependency ${idm.input_dependency_id}/${item.id} annotates target_evidence_grade ${item.target_evidence_grade} but the resolved grade is ${resolution.grade} — a mismatched grade annotation is evidence fraud (§0.1.2.6 pt.5)`,
              );
            }
          }
        }
      }

      // Cross-type identity collision ban (xaudit7 r3): anchors, journal events, and events share
      // one causal object namespace — a journal event named like an anchor makes every reference
      // to that id ambiguous and merges two distinct objects into one node in the unified causal
      // graph, evading cycle detection and mis-resolving dependencies. Collisions with committed
      // history or within the staged set are rejected outright.
      for (const sInput of spec.affected_lineages) {
        const id = sInput.anchor.anchor_id;
        if (stagedJournalIds.has(id) || committedJournalIds.has(id)) {
          throw new TransactionContractError(
            `Anchor id ${id} collides with a journal event identity — causal object identities must be unique across types (write-time validation, xaudit7 r3)`,
          );
        }
      }
      const stagedAndCommittedAnchorIds = new Set(stagedAnchorIds);
      for (const je of spec.journal_events ?? []) {
        if (stagedAndCommittedAnchorIds.has(je.journal_event_id) || store.getAnchor(je.journal_event_id)) {
          throw new TransactionContractError(
            `Journal event id ${je.journal_event_id} collides with an anchor identity — causal object identities must be unique across types (write-time validation, xaudit7 r3)`,
          );
        }
      }
      ctx = this.reserveTransaction(store, namespaceId, spec);
      ctx.signer_override = signerIdentity;
      this.prepareTransaction(store, ctx);
      // Write-time required-blob-ref enforcement (xiaoc 5r-r2 probe): the registry lets a
      // type declare payload references that must resolve to real blob objects, but nothing
      // enforced it at commit — a core:epoch_batch_certificate with a fabricated dangling
      // proof_blob_ref committed cleanly and the coverage grading chain then upgraded the
      // records it named. A claim whose evidence object does not exist is not evidence:
      // every declared ref must already be a committed object or arrive in this transaction.
      {
        const stagedDigests = new Set((ctx.staged_blobs ?? []).map((b) => b.sha256));
        const objectExists = (sha: string): boolean =>
          fs.existsSync(path.join(this.getLayout(namespaceId, spec.space_id).blobsObjectsDir, sha.slice(0, 2), sha));
        const missingRefs: string[] = [];
        const checkPayloadRefs = (domain: 'journal' | 'event' | 'control', type: string, payload: unknown) => {
          const def = this.registry.find(domain, type);
          for (const ref of def?.requiredBlobRefs?.(payload as never) ?? []) {
            if (!stagedDigests.has(ref) && !objectExists(ref)) missingRefs.push(`${type}→${ref.slice(0, 16)}…`);
          }
        };
        for (const je of spec.journal_events ?? []) checkPayloadRefs('journal', je.event_type, je.data);
        for (const sInput of spec.affected_lineages) {
          for (const ev of sInput.events ?? []) checkPayloadRefs('event', (ev.payload as { type?: string }).type ?? '', ev.payload);
          for (const ctrl of sInput.controls ?? []) checkPayloadRefs('control', (ctrl.payload as { type?: string }).type ?? '', ctrl.payload);
        }
        if (missingRefs.length > 0) {
          throw new TransactionContractError(
            `Required blob references do not resolve to any committed or staged object: ${missingRefs.join(', ')} — a reference whose evidence object does not exist is a claim without evidence (write-time validation)`,
          );
        }
      }
      if (faultHooks?.afterPrepareBeforeCommitIntent) {
        faultHooks.afterPrepareBeforeCommitIntent(ctx);
      }
      this.commitIntentTransaction(store, ctx);
      if (faultHooks?.afterCommitIntentBeforePublish) {
        faultHooks.afterCommitIntentBeforePublish(ctx);
      }
      this.publishTransaction(ctx);
      if (faultHooks?.afterPublishBeforeFinalize) {
        faultHooks.afterPublishBeforeFinalize(ctx);
      }
      const cert = this.finalizeTransaction(store, ctx, faultHooks);
      return { txn_id: ctx.txn_id, manifest: ctx.manifest, certificate: cert };
    } catch (err) {
      if (ctx && !ctx.commit_intent_proof && !(err instanceof SimulatedCrashError)) {
        const abortCtx = ctx;
        try {
          store.runImmediate(() => {
            store.db
              .prepare(
                `UPDATE txn_log SET state = 'aborted', updated_at = ?
                 WHERE txn_id = ? AND state = 'preparing' AND owner_token = ? AND fencing_epoch = ?`,
              )
              .run(this.clock.wallIso(), abortCtx.txn_id, abortCtx.owner_token, abortCtx.fencing_epoch);
            store.db
              .prepare(`DELETE FROM lineage_leases WHERE txn_id = ? AND owner_token = ?`)
              .run(abortCtx.txn_id, abortCtx.owner_token);
          });
          this.cleanupTxnStaging(this.getLayout(namespaceId, spec.space_id), abortCtx.txn_id);
        } catch {
          // Best-effort abort cleanup before rethrowing original error
        }
      }
      throw err;
    } finally {
      store.close();
    }
  }

  private applyPublishedTxnToSqlite(
    store: StateStore,
    layout: SpaceDirLayout,
    manifest: TransactionManifest,
    nowIso: string,
    extraHealthByLineage?: Map<string, LineageProjectionHealth>,
    divergentHeadsByLineage?: Map<string, string[]>,
    deterministicHeadWinners?: Map<string, string>,
  ): void {
    const existingSpace = store.getSpace(manifest.space_id);
    let coordinatorLineageId = existingSpace?.coordinator_lineage_id ?? '';
    let maxCoordEpoch = existingSpace?.coordinator_epoch ?? 1;
    let journalHeadId = existingSpace?.journal_head_id ?? null;
    let journalSeq = existingSpace?.journal_last_seq ?? 0;

    // Parse journal shard first if present (to discover main_designated)
    const parsedJournalEvents: JournalEventRecord[] = [];
    if (manifest.journal_shard) {
      // pin-scoped read (xiaoc 2' blocker ruling): shared segments contain co-tenant txns'
      // bytes — a whole-file read would replay quarantined tampered rows of other txns into
      // the projection, structurally bypassing the quarantine machine.
      const jBytes = readShardPinnedBytes(layout.rootDir, manifest.journal_shard);
      if (!jBytes) throw new Error(`journal shard pinned bytes unreadable for txn ${manifest.txn_id}`);
      const jText = jBytes.toString('utf8');
      for (const line of jText.split(/\r?\n/)) {
        if (!line.trim()) continue;
        const je = JSON.parse(line) as JournalEventRecord;
        parsedJournalEvents.push(je);
        // succession (spec: coordinator abdication): a causally-later redesignation at a higher
        // epoch supersedes earlier ones — the projection tracks the LATEST designation in shard
        // (causal) order rather than freezing the first forever. Concurrent same-epoch double
        // designation remains a state-machine conflict surfaced by fsck, not silently resolved here.
        if (je.event_type === 'core:coordinator_designated') {
          coordinatorLineageId = String(je.data.coordinator_lineage_id ?? '');
        }
        if (je.coordinator_epoch > maxCoordEpoch) {
          maxCoordEpoch = je.coordinator_epoch;
        }
        journalHeadId = je.journal_event_id;
      }
      journalSeq = manifest.journal_shard.seq !== undefined
        ? manifest.journal_shard.seq + Math.max(parsedJournalEvents.length - 1, 0)
        : journalSeq + 1;
    }

    if (!coordinatorLineageId && manifest.affected_lineages.length > 0) {
      coordinatorLineageId = manifest.affected_lineages[0];
    }

    store.db
      .prepare(
        `INSERT INTO spaces(space_id, namespace_id, coordinator_lineage_id, coordinator_epoch, journal_head_id, journal_last_seq, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(space_id) DO UPDATE SET
           coordinator_epoch = MAX(spaces.coordinator_epoch, excluded.coordinator_epoch),
           coordinator_lineage_id = CASE
             WHEN excluded.coordinator_epoch >= spaces.coordinator_epoch THEN excluded.coordinator_lineage_id
             ELSE spaces.coordinator_lineage_id
           END,
           journal_head_id = COALESCE(excluded.journal_head_id, spaces.journal_head_id),
           journal_last_seq = MAX(spaces.journal_last_seq, excluded.journal_last_seq)`,
      )
      .run(
        manifest.space_id,
        manifest.namespace_id,
        coordinatorLineageId,
        maxCoordEpoch,
        journalHeadId,
        journalSeq,
        manifest.created_at,
      );

    // Register journal events with strictly monotonic seq in projection to avoid collisions across synced devices
    const insertJe = store.db.prepare(
      `INSERT OR IGNORE INTO journal_events_proj(
        journal_event_id, space_id, coordinator_lineage_id, event_type, actor_lineage_id,
        commit_txn_id, coordinator_epoch, seq, event_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    const maxSeqRow = store.db
      .prepare('SELECT COALESCE(MAX(seq), 0) AS max_seq FROM journal_events_proj WHERE space_id = ?')
      .get(manifest.space_id) as { max_seq: number } | undefined;
    let seqCursor = maxSeqRow?.max_seq ?? 0;
    for (const je of parsedJournalEvents) {
      seqCursor += 1;
      insertJe.run(
        je.journal_event_id,
        je.space_id,
        je.coordinator_lineage_id,
        je.event_type,
        je.actor_lineage_id,
        manifest.txn_id,
        je.coordinator_epoch,
        seqCursor,
        canonicalJson(je),
        je.created_at,
      );
      const journalDef = this.registry.find('journal', je.event_type);
      for (const proof of journalDef?.evidence?.(je.data) ?? []) {
        store.consumeConfirmationNonce(proof, je.created_at);
      }
      journalDef?.project?.(je.data, {
        namespace_id: manifest.namespace_id,
        space_id: manifest.space_id,
        txn_id: manifest.txn_id,
        recorded_at: je.created_at,
        store: store.projections(manifest.space_id, manifest.txn_id),
      });
    }

    // Register blobs
    const upsertBlob = store.db.prepare(
      `INSERT INTO blobs_index(sha256, byte_length, sync_policy, manifest_json, ref_count, orphan_since)
       VALUES (?, ?, ?, ?, 1, NULL)
       ON CONFLICT(sha256) DO UPDATE SET ref_count = blobs_index.ref_count + 1, orphan_since = NULL`,
    );
    for (const b of manifest.blobs) {
      upsertBlob.run(
        b.manifest.sha256,
        b.manifest.byte_length,
        b.manifest.sync_policy,
        canonicalJson(b.manifest),
      );
    }

    // Process each stream shard
    const shardConfirmationProofs: Array<{ proof: ConfirmationProof; consumedAt: string }> = [];
    for (const shard of manifest.shards) {
      const sBytes = readShardPinnedBytes(layout.rootDir, shard);
      if (!sBytes) throw new Error(`lineage shard pinned bytes unreadable for txn ${manifest.txn_id}`);
      const lines = sBytes
        .toString('utf8')
        .split(/\r?\n/)
        .filter((l) => l.trim().length > 0)
        .map((l) => JSON.parse(l) as LineageShardLine);

      let shardAnchor: LineageAnchor | null = null;
      const lineageId = shard.lineage_id ?? '';
      for (const rec of lines) {
        if (rec.kind === 'event') {
          const eventDef = this.registry.find('event', rec.payload.type);
          const eventProofs = [
            ...(rec.provenance.confirmation_proof?.nonce ? [rec.provenance.confirmation_proof] : []),
            ...(eventDef?.evidence?.(rec.payload) ?? []),
          ];
          for (const proof of eventProofs) {
            store.consumeConfirmationNonce(proof, rec.created_at);
            shardConfirmationProofs.push({
              proof,
              consumedAt: rec.created_at,
            });
          }
          store.db
            .prepare(
              `INSERT OR IGNORE INTO event_fingerprints(event_id, namespace_id, space_id, lineage_id)
               VALUES (?, ?, ?, ?)`,
            )
            .run(rec.event_id, manifest.namespace_id, manifest.space_id, rec.lineage_id);
          if (rec.payload.type === 'core:cross_stream_message') {
            store.db
              .prepare(
                `INSERT OR IGNORE INTO mailbox_proj(
                  message_id, from_lineage_id, target_lineage_id, status, batch_id,
                  lease_until_mono_ns, payload_json, updated_at
                ) VALUES (?, ?, ?, 'pending', NULL, NULL, ?, ?)`,
              )
              .run(
                (rec.payload as CoreEventPayload).message_id,
                (rec.payload as CoreEventPayload).from_lineage_id,
                (rec.payload as CoreEventPayload).target_lineage_id,
                canonicalJson(rec.payload),
                rec.created_at,
              );
          }
          eventDef?.project?.(rec.payload, {
            namespace_id: manifest.namespace_id,
            space_id: manifest.space_id,
            txn_id: rec.commit_txn_id,
            recorded_at: rec.created_at,
            store: store.projections(manifest.space_id, rec.commit_txn_id),
          });
        } else if (rec.kind === 'control') {
          const cp = rec.payload as CoreControlPayload;
          if (cp.type === 'core:anchor') {
            shardAnchor = cp.anchor;
          } else {
            if (cp.type === 'core:notify_receipt') {
              this.applyNotifyReceiptProj(store, cp.receipt);
            }
            const def = this.registry.find('control', rec.payload.type);
            for (const proof of def?.evidence?.(rec.payload) ?? []) {
              store.consumeConfirmationNonce(proof, rec.created_at);
              shardConfirmationProofs.push({ proof, consumedAt: rec.created_at });
            }
            def?.project?.(rec.payload, {
              namespace_id: manifest.namespace_id,
              space_id: manifest.space_id,
              txn_id: rec.commit_txn_id,
              recorded_at: rec.created_at,
              store: store.projections(manifest.space_id, rec.commit_txn_id),
            });
          }
        }
      }

      if (shardAnchor) {
        const isDivergent = divergentHeadsByLineage?.has(shardAnchor.lineage_id) ?? false;
        const health = extraHealthByLineage?.get(shardAnchor.lineage_id) ?? 'complete';
        const isMain = shardAnchor.lineage_id === coordinatorLineageId ? 1 : 0;
        const deterministicWinner = deterministicHeadWinners?.get(shardAnchor.lineage_id);
        // deterministic resolution: the rule-selected winner is the head regardless of
        // which shard this projection pass is applying — per-shard anchors of losing
        // branches must not overwrite it.
        const effectiveHead = isDivergent ? null : (deterministicWinner ?? shardAnchor.anchor_id);
        store.db
          .prepare(
            `INSERT INTO lineages(lineage_id, space_id, head_anchor_id, last_seq, health, is_coordinator, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(lineage_id) DO UPDATE SET
               head_anchor_id = CASE WHEN excluded.health = 'divergent_heads' THEN NULL ELSE excluded.head_anchor_id END,
               last_seq = MAX(lineages.last_seq, excluded.last_seq),
               health = excluded.health,
               is_coordinator = CASE WHEN lineages.is_coordinator = 1 THEN 1 ELSE excluded.is_coordinator END`,
          )
          .run(
            shardAnchor.lineage_id,
            manifest.space_id,
            effectiveHead,
            shard.seq ?? 1,
            health,
            isMain,
            shardAnchor.created_at,
          );

        store.db
          .prepare(
            `INSERT OR IGNORE INTO anchors(anchor_id, space_id, lineage_id, commit_txn_id, parents_json, anchor_json, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(
            shardAnchor.anchor_id,
            manifest.space_id,
            shardAnchor.lineage_id,
            manifest.txn_id,
            JSON.stringify(shardAnchor.parents),
            canonicalJson(shardAnchor),
            shardAnchor.created_at,
          );

        for (const parentId of shardAnchor.parents) {
          store.db
            .prepare(
              `INSERT OR IGNORE INTO lineage_edges(child_anchor_id, parent_anchor_id) VALUES (?, ?)`,
            )
            .run(shardAnchor.anchor_id, parentId);
        }
      }
    }

    if (shardConfirmationProofs.length > 0) {
      const gStore = this.openGlobalNonceStore();
      try {
        gStore.recordIdempotentBatch(shardConfirmationProofs, {
          namespaceId: manifest.namespace_id,
          spaceId: manifest.space_id,
          txnId: manifest.txn_id,
        });
      } finally {
        gStore.close();
      }
    }

    store.db
      .prepare(
        `INSERT INTO txn_log(
          txn_id, space_id, state, owner_token, fencing_epoch, clock_domain_id, boot_epoch,
          lease_until_mono_ns, lease_state, pid, manifest_hash, affected_lineages_json,
          expected_parent_heads_json, expected_journal_head, created_at, updated_at
        ) VALUES (?, ?, 'published', 'rebuilt', 0, ?, ?, '0', 'expired', ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(txn_id) DO UPDATE SET state = 'published', updated_at = excluded.updated_at`,
      )
      .run(
        manifest.txn_id,
        manifest.space_id,
        this.clock.clockDomainId(),
        this.clock.bootEpoch(),
        process.pid,
        manifest.manifest_hash,
        JSON.stringify(manifest.affected_lineages),
        JSON.stringify(manifest.expected_parent_heads),
        manifest.expected_journal_head,
        manifest.created_at,
        nowIso,
      );

    store.db.prepare('DELETE FROM lineage_leases WHERE txn_id = ?').run(manifest.txn_id);
  }

  private applyNotifyReceiptProj(store: StateStore, receipt: NotifyReceiptRecord): void {
    const newStatus = receipt.receipt_type === 'offered' ? 'offered' : 'committed_receipt';
    if (receipt.receipt_type === 'committed_receipt') {
      // Verify offered batch matches target stream in projection
      for (const mid of receipt.message_ids) {
        const row = store.db
          .prepare('SELECT batch_id, target_lineage_id FROM mailbox_proj WHERE message_id = ?')
          .get(mid) as { batch_id: string | null; target_lineage_id: string } | undefined;
        if (
          row &&
          row.target_lineage_id === receipt.target_lineage_id &&
          row.batch_id === receipt.batch_id
        ) {
          store.db
            .prepare(
              `UPDATE mailbox_proj SET status = 'committed_receipt', updated_at = ? WHERE message_id = ?`,
            )
            .run(receipt.recorded_at, mid);
        }
      }
      return;
    }

    for (const mid of receipt.message_ids) {
      store.db
        .prepare(
          `UPDATE mailbox_proj
           SET status = CASE WHEN status = 'committed_receipt' THEN 'committed_receipt' ELSE ? END,
               batch_id = CASE WHEN status = 'committed_receipt' THEN batch_id ELSE ? END,
               lease_until_mono_ns = CASE WHEN status = 'committed_receipt' THEN NULL ELSE ? END,
               updated_at = CASE WHEN status = 'committed_receipt' THEN updated_at ELSE ? END
           WHERE message_id = ? AND target_lineage_id = ?`,
        )
        .run(
          newStatus,
          receipt.batch_id,
          receipt.lease_until_mono_ns ?? null,
          receipt.recorded_at,
          mid,
          receipt.target_lineage_id,
        );
    }
  }

  /**
   * Deterministic crash recovery:
   * - `preparing`: respects active same-boot live owners; cleans up on boot_epoch change or dead/reclaimed unknown leases.
   * - `committed_pending_publish`: rolls forward using Certificate-as-Commit semantics.
   */
  recoverPendingTransactions(
    namespaceId: string,
    spaceId: string,
    options: {
      store?: StateStore;
      isProcessAlive?: (pid: number) => boolean;
      forceReclaimUnknown?: boolean;
    } = {},
  ): { rolledForward: string[]; aborted: string[]; keptPreparing: string[]; blocked: Array<{ txn_id: string; reason: string }> } {
    const layout = this.getLayout(namespaceId, spaceId);
    const store = options.store ?? this.openStore(namespaceId, spaceId);
    const ownStore = !options.store;
    const aliveCheck = options.isProcessAlive ?? isPidAlive;
    const rolledForward: string[] = [];
    const aborted: string[] = [];
    const keptPreparing: string[] = [];
    // L9 ledger: recovery-blocked txns must be loud and isolated, never silent wedges.
    // Before this, one corrupt pending txn's exception escaped the loop and blocked the
    // recovery of EVERY other pending txn in the space (whole-space collateral), and the
    // staging-closure-missing shape hit a silent `continue` — the txn spun in
    // committed_pending_publish forever, locking its stream with no signal. Per-txn
    // isolation: a blocked txn is reported with its reason, the loop proceeds, and because
    // the state honestly remains committed_pending_publish, a later recovery pass re-attempts
    // it — operator restoration of the missing files is self-healing.
    const blocked: Array<{ txn_id: string; reason: string }> = [];

    try {
      const pending = store.listPendingTxns();
      for (const row of pending) {
        const nowIso = this.clock.wallIso();
        if (row.state === 'preparing') {
          const bootChanged = row.boot_epoch !== this.clock.bootEpoch();
          const domainChanged = row.clock_domain_id !== this.clock.clockDomainId();
          const uncertain =
            row.lease_state === 'unknown' ||
            (this.clock.isClockContinuityUncertain?.(
              row.clock_domain_id,
              row.boot_epoch,
            ) ?? false);
          const ownerAlive = aliveCheck(row.pid);
          const expired =
            !uncertain &&
            !bootChanged &&
            !domainChanged &&
            BigInt(row.lease_until_mono_ns) <= this.clock.monotonicNs();

          const shouldAbort =
            bootChanged ||
            domainChanged ||
            expired ||
            !ownerAlive ||
            (uncertain && options.forceReclaimUnknown === true);

          if (!shouldAbort) {
            keptPreparing.push(row.txn_id);
            continue;
          }

          store.runImmediate(() => {
            const latest = store.getTxn(row.txn_id);
            if (!latest || latest.state !== 'preparing' || latest.fencing_epoch !== row.fencing_epoch) {
              return;
            }
            // Bump fencing_epoch so stale owner process will fail SQLite CAS if it wakes up
            const newEpoch = store.nextFencingEpoch();
            store.db
              .prepare(
                `UPDATE txn_log SET state = 'aborted', fencing_epoch = ?, updated_at = ? WHERE txn_id = ?`,
              )
              .run(newEpoch, nowIso, row.txn_id);
            store.db.prepare('DELETE FROM lineage_leases WHERE txn_id = ?').run(row.txn_id);
          });
          this.cleanupTxnStaging(layout, row.txn_id);
          aborted.push(row.txn_id);
          continue;
        }

        if (row.state === 'committed_pending_publish') {
          try {
          const finalCertPath = path.join(layout.txnsCommittedDir, `${row.txn_id}.finalized.json`);
          const committedManifestPath = path.join(layout.txnsCommittedDir, `${row.txn_id}.manifest.json`);

          const certPayload = fs.existsSync(finalCertPath) ? readCommittedCert(layout.txnsCommittedDir, row.txn_id) : null;
          const recoveredManifest = certPayload ? readCommittedManifest(layout.txnsCommittedDir, row.txn_id) : null;
          if (certPayload && recoveredManifest) {
            // Certificate already exists (Certificate-as-Commit): strictly verify proof, signature,
            // manifest hash, and object SHA-256 closure BEFORE rolling forward SQLite projection!
            // dual-shape: the manifest may ride inside the cert wrapper (new) or in the
            // separate .manifest.json (old / other profiles) — readCommittedManifest abstracts both.
            const manifest = recoveredManifest;
            const cert = certPayload.cert;
            const { manifest_hash, ...unsignedManifest } = manifest;
            if (
              cert.txn_id !== row.txn_id ||
              manifest.txn_id !== row.txn_id ||
              manifestDigestPayload(unsignedManifest) !== manifest_hash ||
              cert.manifest_hash !== manifest_hash ||
              cert.commit_intent_proof.manifest_hash !== manifest_hash
            ) {
              throw new Error(
                `Fail-closed recovery abort: corrupted manifest or certificate digest for txn ${row.txn_id}`,
              );
            }
            const trustedKeys = loadTrustedDeviceKeys(this.homeDir).keys;
            const sigCheck = verifyCommitIntentProofSignature(
              cert.commit_intent_proof,
              trustedKeys,
              row.txn_id,
              manifest.namespace_id,
              manifest.space_id,
            );
            if (!sigCheck.valid) {
              throw new Error(
                `Fail-closed recovery abort: invalid commit_intent_proof signature for txn ${row.txn_id}: ${sigCheck.reason ?? 'untrusted'}`,
              );
            }
            // dual-shape (shard consolidation 2′): verify exactly the pinned bytes, either
            // the byte range inside the shared segment or the whole legacy immutable file.
            for (const s of manifest.shards) {
              const pinned = readShardPinnedBytes(layout.rootDir, s);
              if (!pinned || sha256Hex(pinned) !== shardPinnedHash(s)) {
                throw new Error(`Fail-closed recovery abort: missing or corrupted shard ${s.relative_path}`);
              }
            }
            if (manifest.journal_shard) {
              const jpinned = readShardPinnedBytes(layout.rootDir, manifest.journal_shard);
              if (!jpinned || sha256Hex(jpinned) !== shardPinnedHash(manifest.journal_shard)) {
                throw new Error(`Fail-closed recovery abort: missing or corrupted journal shard`);
              }
            }
            for (const b of manifest.blobs) {
              if (b.manifest.sync_policy !== 'approved') continue;
              const bp = path.join(layout.rootDir, ...b.relative_path.split('/'));
              if (!fs.existsSync(bp) || sha256Hex(fs.readFileSync(bp)) !== b.manifest.sha256) {
                throw new Error(`Fail-closed recovery abort: missing or corrupted approved blob ${b.manifest.sha256}`);
              }
            }
            store.runImmediate(() => {
              this.applyPublishedTxnToSqlite(store, layout, manifest, nowIso);
            });
            this.cleanupTxnStaging(layout, row.txn_id);
            this.exportLineageJson(store, layout);
            rolledForward.push(row.txn_id);
            continue;
          }

          // Reclaim fencing_epoch & publish remaining staging objects + finalize
          const stagedManifestPath = path.join(layout.txnsStagingDir, `${row.txn_id}.manifest.json`);
          const stagedIntentPath = path.join(layout.txnsStagingDir, `${row.txn_id}.intent.json`);
          if (!fs.existsSync(stagedManifestPath) || !fs.existsSync(stagedIntentPath)) {
            blocked.push({
              txn_id: row.txn_id,
              reason: 'staging closure missing (neither committed certificate/manifest nor staged re-derivable publication exists) — the transaction cannot be rolled forward locally; restore the space from sync/backup and recovery will re-attempt it',
            });
            continue;
          }

          const manifest = JSON.parse(
            fs.readFileSync(stagedManifestPath, 'utf8'),
          ) as TransactionManifest;
          const intentProof = JSON.parse(
            fs.readFileSync(stagedIntentPath, 'utf8'),
          ) as CommitIntentProof;

          // Bump epoch atomically before resuming publication/finalization
          const claimed = store.runImmediate(() => {
            const latest = store.getTxn(row.txn_id);
            if (!latest || latest.state !== 'committed_pending_publish') return null;
            const newEpoch = store.nextFencingEpoch();
            store.db
              .prepare(
                `UPDATE txn_log SET fencing_epoch = ?, owner_token = ?, pid = ?, updated_at = ? WHERE txn_id = ?`,
              )
              .run(newEpoch, row.owner_token, process.pid, nowIso, row.txn_id);
            return newEpoch;
          });
          if (claimed === null) continue;

          // Roll forward any missing blobs/shards from staging
          for (const b of manifest.blobs) {
            const st = path.join(layout.blobsStagingDir, row.txn_id, b.manifest.sha256);
            const tgt = path.join(layout.rootDir, ...b.relative_path.split('/'));
            if (fs.existsSync(st) && !fs.existsSync(tgt)) {
              publishImmutable(path.dirname(st), tgt, fs.readFileSync(st), b.manifest.sha256);
            }
          }
          for (const s of manifest.shards) {
            const st = path.join(layout.historyStagingDir, row.txn_id, `${s.lineage_id}.jsonl`);
            const tgt = path.join(layout.rootDir, ...s.relative_path.split('/'));
            if (isRangePinnedShard(s)) {
              // shard consolidation 2′: replay is byte-deterministic at the pinned offset —
              // appendToSegment is idempotent over torn prefixes (partial crash write) and
              // full replays alike, so roll-forward runs it unconditionally. A crash between
              // the original append and finalize leaves exactly the state this repairs.
              if (fs.existsSync(st)) {
                appendToSegment(tgt, s.byte_offset!, fs.readFileSync(st));
                fsyncDirAbsolute(path.dirname(tgt));
              }
            } else if (fs.existsSync(st) && !fs.existsSync(tgt)) {
              publishImmutable(path.dirname(st), tgt, fs.readFileSync(st), s.sha256);
            }
          }
          if (manifest.journal_shard) {
            const st = path.join(layout.journalStagingDir, `${row.txn_id}.jsonl`);
            const tgt = path.join(layout.rootDir, ...manifest.journal_shard.relative_path.split('/'));
            if (isRangePinnedShard(manifest.journal_shard)) {
              if (fs.existsSync(st)) {
                appendToSegment(tgt, manifest.journal_shard.byte_offset!, fs.readFileSync(st));
                fsyncDirAbsolute(path.dirname(tgt));
              }
            } else if (fs.existsSync(st) && !fs.existsSync(tgt)) {
              publishImmutable(path.dirname(st), tgt, fs.readFileSync(st), manifest.journal_shard.sha256);
            }
          }
          if (!fs.existsSync(committedManifestPath)) {
            publishImmutable(
              layout.txnsStagingDir,
              committedManifestPath,
              fs.readFileSync(stagedManifestPath),
              sha256Hex(fs.readFileSync(stagedManifestPath)),
            );
          }

          const fakeCtx: PreparedTxnContext = {
            txn_id: row.txn_id,
            space_id: row.space_id,
            owner_token: row.owner_token,
            fencing_epoch: claimed,
            manifest,
            staged_lineage_files: [],
            staged_blobs: [],
            staged_manifest_path: stagedManifestPath,
            target_manifest_rel: path.posix.join(
              'transactions',
              'committed',
              `${row.txn_id}.manifest.json`,
            ),
            commit_intent_proof: intentProof,
            spec: { space_id: row.space_id, affected_lineages: [] },
          };
          this.finalizeTransaction(store, fakeCtx);
          rolledForward.push(row.txn_id);
          } catch (err) {
            blocked.push({
              txn_id: row.txn_id,
              reason: err instanceof Error ? err.message.slice(0, 300) : String(err),
            });
          }
        }
      }
      return { rolledForward, aborted, keptPreparing, blocked };
    } finally {
      if (ownStore) store.close();
    }
  }

  private cleanupTxnStaging(layout: SpaceDirLayout, txnId: string): void {
    const dirs = [
      path.join(layout.blobsStagingDir, txnId),
      path.join(layout.historyStagingDir, txnId),
    ];
    for (const d of dirs) {
      if (fs.existsSync(d)) {
        fs.rmSync(d, { recursive: true, force: true });
      }
    }
    const files = [
      path.join(layout.journalStagingDir, `${txnId}.jsonl`),
      path.join(layout.txnsStagingDir, `${txnId}.manifest.json`),
      path.join(layout.txnsStagingDir, `${txnId}.intent.json`),
      path.join(layout.txnsStagingDir, `.${txnId}.finalized.tmp`),
    ];
    for (const f of files) {
      if (fs.existsSync(f)) {
        try {
          fs.unlinkSync(f);
        } catch {
          // ignore
        }
      }
    }
  }

  exportLineageJson(store: StateStore, layout: SpaceDirLayout): void {
    const generatedAt = this.clock.wallIso();
    const data = {
      schema_version: SCHEMA_VERSION,
      generated_at: generatedAt,
      spaces: store.listSpaces(),
      lineages: store.listLineages(),
      anchors: store.listAnchors(),
    };
    const tmp = path.join(layout.rootDir, `.lineage.${newId('tmp', 6)}.tmp`);
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
    fs.renameSync(tmp, layout.lineageJsonPath);

    const machine = {
      hostname: this.machine.hostname,
      device_id: this.identity.device_id,
      machine_fingerprint: this.machine.machine_fingerprint,
      fingerprint_source: this.machine.fingerprint_source,
    };
    for (const exporter of this.lineageIndexes) {
      const target = path.join(layout.rootDir, exporter.file_name);
      const body = {
        schema_version: SCHEMA_VERSION,
        generated_at: generatedAt,
        ...(exporter.build(store.projections(layout.spaceId), machine) as object),
      };
      const idxTmp = path.join(layout.rootDir, `.${exporter.file_name}.${newId('tmp', 6)}.tmp`);
      fs.writeFileSync(idxTmp, JSON.stringify(body, null, 2), 'utf8');
      fs.renameSync(idxTmp, target);
    }
  }

  /**
   * 4-step `thp fsck` verification and optional full SQLite rebuild from immutable committed files:
   * 1) `commit_intent_proof` signature vs `trusted_device_keys`
   * 2) `.manifest.json` digest match
   * 3) Shards & `approved` blobs SHA-256 closure (marks missing `local_only`/`unscannable_binary` separately)
   * 4) Cross-transaction hard dependency closure (`anchor.parents[]`, Journal predecessors,
   *    dispatch capsules, adopted snapshots, required `input_dependency_manifest` items)
   */
  runFsck(
    namespaceId: string,
    spaceId: string,
    options: {
      rebuildSqlite?: boolean;
      requireTrustedSignature?: boolean;
    } = {},
  ): FsckReport {
    const layout = this.getLayout(namespaceId, spaceId);
    if (!fs.existsSync(layout.rootDir)) {
      throw new Error(`Thread ${spaceId} is not initialized in project ${namespaceId}`);
    }
    this.ensureLayoutReady(layout);
    const trustedRegistry = loadTrustedDeviceKeys(this.homeDir);
    const trustedKeys: TrustedDeviceKey[] = trustedRegistry.keys;
    const requireSig = options.requireTrustedSignature ?? true;

    const committedDir = layout.txnsCommittedDir;
    const entries = fs.existsSync(committedDir) ? fs.readdirSync(committedDir) : [];
    const txnIds = new Set<string>();
    for (const name of entries) {
      if (name.endsWith('.finalized.json')) {
        txnIds.add(name.slice(0, -'.finalized.json'.length));
      } else if (name.endsWith('.manifest.json')) {
        txnIds.add(name.slice(0, -'.manifest.json'.length));
      }
    }

    const txnData = new Map<
      string,
      {
        manifest?: TransactionManifest;
        cert?: TransactionFinalizationCertificate;
        report: FsckTxnReport;
        anchors: LineageAnchor[];
        journalEvents: JournalEventRecord[];
        requiredInputDeps: InputDependencyManifest[];
        snapshotBlobRefs: string[];
        notifyReceipts: NotifyReceiptRecord[];
        eventIds: string[];
        messageIds: string[];
        messageToEventId: Map<string, string>;
        epochCertCandidates: Array<{ proof_blob_ref?: unknown; covered_record_ids?: unknown }>;
        eventLineage: Map<string, string>;
      }
    >();

    const lineageEventTypes = new Map<string, Set<string>>();
    const evidenceNotes = new Map<string, { domain: string; type: string; grade: string; reasons: string[] }>();
    const divergenceNotes = new Map<string, { domain: string; type: string; divergences: Array<{ dimension: string; declared: string; delivered: string }> }>();
    // L1: epoch_batch grading is record-level — collect coverage certificates and the scanned
    // record ids per epoch_batch type during the pass, then emit per-type evidence notes in
    // post-processing (certificates may be committed after the records they cover).
    // L9: records carrying the structural unattested-observation annotation are pinned at
    // unknown for their lifetime — surface them per type regardless of how strongly the
    // type is registered locally.
    const unattestedObservations = new Map<string, { domain: string; type: string; count: number }>();
    const trackUnattested = (domain: string, def: { type: string } | undefined, annotated: boolean) => {
      if (!def || !annotated) return;
      const key = `${domain}:${def.type}`;
      const entry = unattestedObservations.get(key) ?? { domain, type: def.type, count: 0 };
      entry.count += 1;
      unattestedObservations.set(key, entry);
    };
    const fsckUnattestedPins = readUnattestedPins(layout.rootDir);
    const epochCoveredIds = new Set<string>();
    const epochTypeRecords = new Map<string, { domain: string; type: string; tiers?: Parameters<typeof assessEvidence>[0]; ids: string[] }>();
    const trackEpochRecord = (domain: string, def: { type: string; tiers?: Parameters<typeof assessEvidence>[0] } | undefined, recordId: string | undefined) => {
      if (!def || def.tiers?.attestation !== 'epoch_batch') return;
      const key = `${domain}:${def.type}`;
      if (!epochTypeRecords.has(key)) epochTypeRecords.set(key, { domain, type: def.type, tiers: def.tiers, ids: [] });
      if (recordId) epochTypeRecords.get(key)!.ids.push(recordId);
    };
    const noteEvidence = (domain: string, def: { type: string; tiers?: Parameters<typeof assessEvidence>[0] } | undefined) => {
      if (!def) return;
      const key = `${domain}:${def.type}`;
      // Gap-3c: over-delivery divergence (declared weaker than the profile actually
      // delivers) is false advertising for capacity/performance reasoning — surfaced
      // explicitly, never silent. Under-delivery cannot appear in committed history:
      // the commit path already rejects it fail-closed.
      try {
        const divergences = assessTierDelivery(def.type, def.tiers, LOCAL_OFFLINE_TIER_CAPABILITIES);
        if (divergences.length > 0 && !divergenceNotes.has(key)) {
          divergenceNotes.set(key, { domain, type: def.type, divergences: [...divergences] });
        }
      } catch {
        // impossible in committed history (commit path rejects); ignore defensively
      }
      if (def.tiers?.attestation === 'epoch_batch') return; // record-level grading deferred to post-processing
      const assessment = assessEvidence(def.tiers);
      if (!isLowEvidence(assessment)) return;
      if (!evidenceNotes.has(key)) {
        evidenceNotes.set(key, { domain, type: def.type, grade: assessment.grade, reasons: assessment.reasons });
      }
    };

    for (const txnId of [...txnIds].sort()) {
      const certPath = path.join(committedDir, `${txnId}.finalized.json`);
      const manifestPath = path.join(committedDir, `${txnId}.manifest.json`);
      const report: FsckTxnReport = {
        txn_id: txnId,
        status: 'verified',
        missing_local_only_blobs: [],
        affected_lineages: [],
      };
      const entry = {
        report,
        anchors: [] as LineageAnchor[],
        journalEvents: [] as JournalEventRecord[],
        requiredInputDeps: [] as InputDependencyManifest[],
        snapshotBlobRefs: [] as string[],
        notifyReceipts: [] as NotifyReceiptRecord[],
        eventIds: [] as string[],
        messageIds: [] as string[],
        messageToEventId: new Map<string, string>(),
        epochCertCandidates: [] as Array<{ proof_blob_ref?: unknown; covered_record_ids?: unknown }>,
        eventLineage: new Map<string, string>(),
      };

      if (!fs.existsSync(certPath)) {
        report.status = 'incomplete_unverified_txn';
        report.reason = 'Missing .finalized.json certificate';
        txnData.set(txnId, entry);
        continue;
      }

      let cert: TransactionFinalizationCertificate;
      let manifest: TransactionManifest;
      try {
        const payload = parseCertFilePayload(fs.readFileSync(certPath, 'utf8'));
        cert = payload.cert;
        const m = payload.embeddedManifest ?? (fs.existsSync(manifestPath)
          ? JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as TransactionManifest
          : null);
        if (!m) throw new Error('missing manifest (neither embedded nor separate file)');
        manifest = m;
      } catch (err) {
        report.status = 'incomplete_unverified_txn';
        report.reason = `Malformed JSON in transaction proof files: ${(err as Error).message}`;
        txnData.set(txnId, entry);
        continue;
      }

      if (
        cert.txn_id !== txnId ||
        manifest.txn_id !== txnId ||
        manifest.namespace_id !== namespaceId ||
        manifest.space_id !== spaceId
      ) {
        report.status = 'incomplete_unverified_txn';
        report.reason = 'Transaction artifact scope does not match filename/namespace/space';
        txnData.set(txnId, { ...entry, cert, manifest });
        continue;
      }

      report.affected_lineages = [...manifest.affected_lineages];

      // Step 1: Verify commit_intent_proof signature against trusted_device_keys
      if (requireSig) {
        const sigCheck = verifyCommitIntentProofSignature(
          cert.commit_intent_proof,
          trustedKeys,
          txnId,
          namespaceId,
          spaceId,
        );
        if (!sigCheck.valid) {
          // round-10 two-tier quarantine reporting: a cryptographically AUTHENTIC txn whose
          // signer key is revoked/retired (keyStatus present means the Ed25519 binding itself
          // verified) is incident-response aftermath the operator already knows about —
          // distinct from unknown-key/invalid-signature/mismatch evidence, which is active
          // corruption signal. Lumping them trains operators to ignore quarantine reports
          // (alert fatigue is a security hole): revocation residue stays loud FOREVER while
          // meaning nothing new. Both tiers stay in fsck_statuses as evidence — neither is
          // deleted or hidden — but only the non-resident tier counts as fresh quarantine.
          report.status = sigCheck.keyStatus === 'revoked'
            ? 'resident_revoked_unverified_txn'
            : sigCheck.keyStatus === 'retired'
              ? 'resident_retired_unverified_txn'
              : 'untrusted_unverified_txn';
          report.reason = sigCheck.reason ?? 'Untrusted or invalid commit_intent_proof';
          txnData.set(txnId, { ...entry, cert, manifest });
          continue;
        }
      }

      // Step 2: Verify manifest_hash binds cert and manifest content
      const { manifest_hash, ...unsignedManifest } = manifest;
      if (
        manifestDigestPayload(unsignedManifest) !== manifest_hash ||
        cert.manifest_hash !== manifest_hash ||
        cert.commit_intent_proof.manifest_hash !== manifest_hash
      ) {
        report.status = 'incomplete_unverified_txn';
        report.reason = 'Manifest digest mismatch against Finalization Certificate';
        txnData.set(txnId, { ...entry, cert, manifest });
        continue;
      }

      // Step 3: Verify shards, journal shard, and blobs. Besides object hashes,
      // committed artifacts must satisfy the same lineage contract as new writes;
      // otherwise a malformed synced shard could mutate an unleased stream during rebuild.
      let incompleteReason: string | undefined;
      const affectedLineageSet = new Set(manifest.affected_lineages);
      if (affectedLineageSet.size !== manifest.affected_lineages.length) {
        incompleteReason = 'Duplicate affected lineage in transaction manifest';
      }
      const seenShardLineages = new Set<string>();
      for (const s of manifest.shards) {
        if (incompleteReason) break;
        if (!s.lineage_id) {
          incompleteReason = `Shard ${s.relative_path} is missing lineage_id`;
          break;
        }
        if (!affectedLineageSet.has(s.lineage_id)) {
          incompleteReason = `Shard lineage ${s.lineage_id} is not listed in affected_lineages`;
          break;
        }
        if (seenShardLineages.has(s.lineage_id)) {
          incompleteReason = `Duplicate shard for affected lineage ${s.lineage_id}`;
          break;
        }
        seenShardLineages.add(s.lineage_id);
        if (!Object.hasOwn(manifest.expected_parent_heads, s.lineage_id)) {
          incompleteReason = `Manifest missing expected parent head for shard lineage ${s.lineage_id}`;
          break;
        }
        if (s.relative_path !== canonicalLineageShardPath(s, txnId)) {
          incompleteReason = `Shard ${s.relative_path} is not the canonical immutable shard path for txn ${txnId}`;
          break;
        }
        const sp = existingRegularFileInsideRoot(layout.rootDir, s.relative_path);
        if (!sp) {
          incompleteReason = `Missing or non-regular shard ${s.relative_path}`;
          break;
        }
        // dual-shape (shard consolidation 2′): range-pinned entries verify exactly the
        // pinned bytes inside the shared segment; legacy entries the whole file.
        const pinnedBytes = readShardPinnedBytes(layout.rootDir, s);
        if (!pinnedBytes) {
          incompleteReason = `Pinned bytes absent or out of bounds for shard ${s.relative_path}`;
          break;
        }
        const bytes = pinnedBytes;
        if (sha256Hex(bytes) !== shardPinnedHash(s)) {
          incompleteReason = `SHA-256 mismatch on shard ${s.relative_path}`;
          break;
        }
        const lines: LineageShardLine[] = [];
        for (const row of bytes.toString('utf8').split(/\r?\n/)) {
          if (!row.trim()) continue;
          try {
            lines.push(JSON.parse(row) as LineageShardLine);
          } catch (error) {
            incompleteReason = `Malformed JSONL in shard ${s.relative_path}: ${(error as Error).message}`;
            break;
          }
        }
        let shardAnchorCount = 0;
        for (const rec of lines) {
          if (rec.lineage_id !== s.lineage_id) {
            incompleteReason = `Shard ${s.relative_path} contains ${rec.kind} for unleased lineage ${rec.lineage_id}`;
            break;
          }
          if (rec.kind === 'invocation') {
            try {
              validateInvocationRecordShape(rec);
            } catch (error) {
              incompleteReason = `Invalid invocation record ${rec.invocation_id}: ${(error as Error).message}`;
              break;
            }
          }
          // HLC receive rule (deterministic implementation): observing any committed
          // stamp merges it into the device clock so future local stamps ordering-total
          // against everything this device has seen — including synced remote history.
          const mergeObservedHlc = (hlc: HlcTimestamp | undefined) => {
            if (!hlc) return;
            try {
              this.hlcClock.merge(hlc);
            } catch { /* malformed remote stamps are fsck's domain, not the clock's */ }
          };
          if (rec.kind === 'event') {
            mergeObservedHlc((rec as EventRecord).hlc);
            const ep = rec.payload as EventPayload;
            const def = this.registry.find('event', ep.type);
            const scanProofs = [
              ...((rec as EventRecord).provenance?.confirmation_proof?.nonce ? [(rec as EventRecord).provenance.confirmation_proof as ConfirmationProof] : []),
              ...(def?.evidence?.(ep) ?? []),
            ];
            for (const sp of scanProofs) {
              const sigFail = confirmationProofSignatureScanFailure(sp);
              if (sigFail) {
                incompleteReason = `Shard ${s.relative_path} event ${(rec as EventRecord).event_id}: ${sigFail}`;
                break;
              }
            }
            if (incompleteReason) break;
            noteEvidence('event', def);
            trackEpochRecord('event', def, typeof rec.event_id === 'string' ? rec.event_id : undefined);
            trackUnattested('event', def, typeof rec.event_id === 'string' && fsckUnattestedPins.has(rec.event_id));
            entry.snapshotBlobRefs.push(...(def?.requiredBlobRefs?.(ep) ?? []));
            if (typeof rec.event_id === 'string' && rec.event_id) {
              entry.eventIds.push(rec.event_id);
              entry.eventLineage.set(rec.event_id, s.lineage_id ?? '');
              if (s.lineage_id) {
                const types = lineageEventTypes.get(s.lineage_id) ?? new Set<string>();
                types.add(ep.type);
                lineageEventTypes.set(s.lineage_id, types);
              }
              if (ep.type === 'core:cross_stream_message') {
                const mid = (ep as { message_id?: string }).message_id;
                if (typeof mid === 'string' && mid) {
                  entry.messageIds.push(mid);
                  entry.messageToEventId.set(mid, rec.event_id);
                }
              }
            }
          } else if (rec.kind === 'control') {
            const cp = rec.payload as CoreControlPayload;
            if (cp.type === 'core:anchor') {
              mergeObservedHlc((cp as { anchor?: LineageAnchor }).anchor?.hlc);
              shardAnchorCount += 1;
              const expectedParent = manifest.expected_parent_heads[s.lineage_id];
              if (cp.anchor.space_id !== spaceId || cp.anchor.lineage_id !== s.lineage_id) {
                incompleteReason = `Shard ${s.relative_path} anchor does not match transaction space/lineage`;
                break;
              }
              if (expectedParent !== null && !cp.anchor.parents.includes(expectedParent)) {
                incompleteReason = `Shard ${s.relative_path} anchor omits expected parent head ${expectedParent}`;
                break;
              }
              entry.anchors.push(cp.anchor);
            } else if (cp.type === 'core:input_dependency_manifest') {
              entry.requiredInputDeps.push(cp.manifest);
            } else if (cp.type === 'core:notify_receipt') {
              entry.notifyReceipts.push(cp.receipt);
            }
            const def = this.registry.find('control', cp.type);
            noteEvidence('control', def);
            trackEpochRecord('control', def, typeof rec.control_id === 'string' ? rec.control_id : undefined);
            trackUnattested('control', def, typeof rec.control_id === 'string' && fsckUnattestedPins.has(rec.control_id));
            if (cp.type === 'core:epoch_batch_certificate') {
              // xiaoc 5r-r4 probe: coverage credit must wait for the final verification
              // verdict — lines scanned before a shard sha mismatch surfaced were credited
              // even though the transaction is unverifiable (appended-forgery vector).
              entry.epochCertCandidates.push(cp.certificate as unknown as { proof_blob_ref?: unknown; covered_record_ids?: unknown });
            }
            entry.snapshotBlobRefs.push(...(def?.requiredBlobRefs?.(cp) ?? []));
          }
        }
        if (!incompleteReason && shardAnchorCount !== 1) {
          incompleteReason = `Shard ${s.relative_path} contains ${shardAnchorCount} anchor controls instead of exactly one`;
          break;
        }
      }
      if (!incompleteReason) {
        for (const sid of affectedLineageSet) {
          if (!seenShardLineages.has(sid)) {
            incompleteReason = `Manifest affected lineage ${sid} has no committed shard`;
            break;
          }
        }
      }

      if (!incompleteReason && manifest.journal_shard) {
        if (manifest.journal_shard.relative_path !== canonicalJournalShardPath(manifest.journal_shard, txnId)) {
          incompleteReason = `Journal shard ${manifest.journal_shard.relative_path} is not the canonical immutable path for txn ${txnId}`;
        } else {
          const jp = existingRegularFileInsideRoot(layout.rootDir, manifest.journal_shard.relative_path);
          if (!jp) {
            incompleteReason = `Missing or non-regular journal shard ${manifest.journal_shard.relative_path}`;
          } else {
            const jPinnedBytes = readShardPinnedBytes(layout.rootDir, manifest.journal_shard);
            const jBytes = jPinnedBytes ?? Buffer.alloc(0);
            if (!jPinnedBytes || sha256Hex(jBytes) !== shardPinnedHash(manifest.journal_shard)) {
              incompleteReason = `SHA-256 mismatch on journal shard`;
            } else {
              for (const l of jBytes.toString('utf8').split(/\r?\n/)) {
                if (!l.trim()) continue;
                let journalEvent: JournalEventRecord;
                try {
                  journalEvent = JSON.parse(l) as JournalEventRecord;
                } catch (error) {
                  incompleteReason = `Malformed JSONL in journal shard: ${(error as Error).message}`;
                  break;
                }
                if (!incompleteReason) {
                  const jDef = this.registry.find('journal', journalEvent.event_type);
                  noteEvidence('journal', jDef);
                  trackEpochRecord('journal', jDef, journalEvent.journal_event_id);
                  trackUnattested('journal', jDef, fsckUnattestedPins.has(journalEvent.journal_event_id));
                }
                if (journalEvent.space_id !== spaceId) {
                  incompleteReason = `Journal event ${journalEvent.journal_event_id} belongs to foreign space ${journalEvent.space_id}`;
                  break;
                }
                entry.journalEvents.push(journalEvent);
                const def = this.registry.find('journal', journalEvent.event_type);
                entry.snapshotBlobRefs.push(...(def?.requiredBlobRefs?.(journalEvent.data) ?? []));
                for (const jp of def?.evidence?.(journalEvent.data) ?? []) {
                  const sigFail = confirmationProofSignatureScanFailure(jp);
                  if (sigFail) {
                    incompleteReason = `Journal event ${journalEvent.journal_event_id}: ${sigFail}`;
                    break;
                  }
                }
                if (incompleteReason) break;
              }
            }
          }
        }
      }

      if (!incompleteReason) {
        for (const b of manifest.blobs) {
          if (b.relative_path !== canonicalBlobObjectPath(b)) {
            incompleteReason = `Blob ${b.manifest.sha256} does not use the canonical content-addressed object path`;
            break;
          }
          const bp = existingRegularFileInsideRoot(layout.rootDir, b.relative_path);
          if (!bp) {
            if (
              b.manifest.sync_policy === 'local_only' ||
              b.manifest.sync_policy === 'unscannable_binary'
            ) {
              report.missing_local_only_blobs.push(b.manifest.sha256);
            } else {
              incompleteReason = `Missing or non-regular approved blob ${b.manifest.sha256}`;
              break;
            }
          } else if (sha256Hex(fs.readFileSync(bp)) !== b.manifest.sha256) {
            incompleteReason = `SHA-256 mismatch on blob ${b.manifest.sha256}`;
            break;
          }
        }
      }

      if (incompleteReason) {
        report.status = 'incomplete_unverified_txn';
        report.reason = incompleteReason;
      }
      txnData.set(txnId, { ...entry, cert, manifest });
    }

    // Step 4: Cross-transaction dependency closure check over Step 1-3 verified txns
    const verifiedAnchorToTxn = new Map<string, string>();
    const verifiedJournalToTxn = new Map<string, string>();
    const verifiedBlobSet = new Set<string>();
    const localOnlyBlobSet = new Set<string>();
    const verifiedAnchorById = new Map<string, LineageAnchor>();

    const anchorIdentityCounts = new Map<string, number>();
    const journalIdentityCounts = new Map<string, number>();
    for (const [txnId, data] of txnData.entries()) {
      if (data.report.status !== 'verified' || !data.manifest) continue;
      for (const a of data.anchors) {
        verifiedAnchorToTxn.set(a.anchor_id, txnId);
        verifiedAnchorById.set(a.anchor_id, a);
        anchorIdentityCounts.set(a.anchor_id, (anchorIdentityCounts.get(a.anchor_id) ?? 0) + 1);
      }
      for (const je of data.journalEvents) {
        verifiedJournalToTxn.set(je.journal_event_id, txnId);
        journalIdentityCounts.set(
          je.journal_event_id,
          (journalIdentityCounts.get(je.journal_event_id) ?? 0) + 1,
        );
      }
    }
    const verifiedEventToTxn = new Map<string, string>();
    const verifiedMessageToTxn = new Map<string, string>();
    const eventIdentityCounts = new Map<string, number>();
    const messageIdentityCounts = new Map<string, number>();
    for (const [txnId, data] of txnData.entries()) {
      if (data.report.status !== 'verified' || !data.manifest) continue;
      for (const eid of data.eventIds) {
        verifiedEventToTxn.set(eid, txnId);
        eventIdentityCounts.set(eid, (eventIdentityCounts.get(eid) ?? 0) + 1);
      }
      for (const mid of data.messageIds) {
        verifiedMessageToTxn.set(mid, txnId);
        messageIdentityCounts.set(mid, (messageIdentityCounts.get(mid) ?? 0) + 1);
      }
    }
    for (const data of txnData.values()) {
      if (data.report.status !== 'verified') continue;
      // Cross-type identity collision (xaudit7 r3): ambiguous causal object identities
      // quarantine both sides regardless of per-type uniqueness.
      const collidingAnchor = data.anchors.find((a) => journalIdentityCounts.has(a.anchor_id) || [...txnData.values()].some((d) => d !== data && d.report.status === 'verified' && d.journalEvents.some((je) => je.journal_event_id === a.anchor_id)));
      if (collidingAnchor) {
        data.report.status = 'broken_dependency_closure';
        data.report.reason = `Anchor identity ${collidingAnchor.anchor_id} collides with a journal event identity — causal object identities must be unique across types`;
        continue;
      }
      const collidingJournal = data.journalEvents.find((je) => anchorIdentityCounts.has(je.journal_event_id) || [...txnData.values()].some((d) => d.report.status === 'verified' && d.anchors.some((a) => a.anchor_id === je.journal_event_id)));
      if (collidingJournal) {
        data.report.status = 'broken_dependency_closure';
        data.report.reason = `Journal event identity ${collidingJournal.journal_event_id} collides with an anchor identity — causal object identities must be unique across types`;
        continue;
      }
      const duplicateAnchor = data.anchors.find((a) => (anchorIdentityCounts.get(a.anchor_id) ?? 0) !== 1);
      if (duplicateAnchor) {
        data.report.status = 'broken_dependency_closure';
        data.report.reason = `Duplicate anchor identity ${duplicateAnchor.anchor_id} across committed artifacts`;
        continue;
      }
      const duplicateJournal = data.journalEvents.find(
        (je) => (journalIdentityCounts.get(je.journal_event_id) ?? 0) !== 1,
      );
      if (duplicateJournal) {
        data.report.status = 'broken_dependency_closure';
        data.report.reason = `Duplicate journal event identity ${duplicateJournal.journal_event_id} across committed artifacts`;
      }
    }

    for (const [txnId, data] of txnData.entries()) {
      if (data.report.status !== 'verified' || !data.manifest) continue;
      for (const b of data.manifest.blobs) {
        const bp = path.join(layout.rootDir, ...b.relative_path.split('/'));
        if (fs.existsSync(bp)) {
          verifiedBlobSet.add(b.manifest.sha256);
        } else if (
          b.manifest.sync_policy === 'local_only' ||
          b.manifest.sync_policy === 'unscannable_binary'
        ) {
          localOnlyBlobSet.add(b.manifest.sha256);
        }
      }
    }
    // Also scan physical blobs/objects directory for pre-existing verified content-addressed objects
    const proofBlobFindings: Array<{ blob_sha256: string; ok: boolean; reason?: string }> = [];
    if (fs.existsSync(layout.blobsObjectsDir)) {
      for (const prefix of fs.readdirSync(layout.blobsObjectsDir)) {
        const sub = path.join(layout.blobsObjectsDir, prefix);
        if (!fs.statSync(sub).isDirectory()) continue;
        for (const hashFile of fs.readdirSync(sub)) {
          const full = path.join(sub, hashFile);
          const bytes = fs.readFileSync(full);
          if (sha256Hex(bytes) === hashFile) {
            verifiedBlobSet.add(hashFile);
          }
          // xiaob 10r-r5: batch proof blobs get fsck-grade deep verification — recomputed
          // tree vs stored merkle_nodes plus per-leaf inclusion folding (the production
          // execution of the inclusion-proof machinery). Content-driven: any blob carrying
          // the algorithm marker is verified regardless of which record referenced it.
          if (bytes.subarray(0, 4096).includes(Buffer.from('batchproof.sha256-binary-merkle'))) {
            const deep = verifyProofBlobDeep(new Uint8Array(bytes));
            proofBlobFindings.push({ blob_sha256: hashFile, ok: deep.ok, ...(deep.reason !== undefined ? { reason: deep.reason } : {}) });
          }
        }
      }
    }

    // Topological cycle detection over verified artifacts (xaudit6-cycle): anchors and journal
    // events form id-reference graphs, and the existence-only propagation below cannot see cycles —
    // a self-loop or mutual pair's every parent "exists and is verified". Peel the DAG; any verified
    // txn containing an unpeeled node is in a cycle or hangs downstream of one and is broken here,
    // before the topological ordering below (which assumes acyclicity) ever runs.
    // Unified causal cycle detection (spec §1.1): input dependency edges encode the same causal
    // claim as parents/predecessors, so anchors, journal events, events and dependency edges are
    // peeled as ONE graph — cross-edge-type cycles evade per-type peeling. Dependency edges attach
    // to the txn's anchors, the causal carriers of the transaction.
    const fsckMessageToEvent = new Map<string, string>();
    for (const data of txnData.values()) {
      if (data.report.status !== 'verified') continue;
      for (const [mid, eid] of data.messageToEventId) fsckMessageToEvent.set(mid, eid);
    }
    const fsckUnifiedEdges: Array<readonly [string, readonly string[]]> = [];
    for (const data of txnData.values()) {
      if (data.report.status !== 'verified') continue;
      // Events are leaf nodes, so dependency edges targeting them can never close a cycle —
      // resolve event/message targets to the CARRIER anchor of the producing lineage, the
      // causal carrier of the event (xaudit7 r1, fsck-side). Intra-transaction cycles are NOT
      // excluded: a same-txn dependency cycle is causality inversion by construction and must
      // quarantine — legitimate batch-linearized dependencies point backwards and never cycle.
      const carrierOf = (eventId: string): string | undefined => {
        const ownerTxnId = verifiedEventToTxn.get(eventId);
        const owner = ownerTxnId ? txnData.get(ownerTxnId) : undefined;
        if (!owner) return undefined;
        const lineage = owner.eventLineage.get(eventId);
        return owner.anchors.find((a) => a.lineage_id === lineage)?.anchor_id;
      };
      const depTargets: string[] = [];
      for (const idm of data.requiredInputDeps) {
        for (const item of idm.items) {
          if (item.ref_type === 'blob' || item.ref_type === 'artifact') continue;
          if (item.ref_type === 'cross_stream_message') {
            const resolved = fsckMessageToEvent.get(item.target_id);
            if (resolved) {
              const carrier = carrierOf(resolved);
              depTargets.push(carrier ?? resolved);
            }
            continue;
          }
          if (item.ref_type === 'event_range') {
            const carrier = carrierOf(item.target_id);
            if (carrier) { depTargets.push(carrier); continue; }
          }
          depTargets.push(item.target_id);
        }
      }
      for (const a of data.anchors) fsckUnifiedEdges.push([a.anchor_id, [...a.parents, ...depTargets]]);
      for (const je of data.journalEvents) fsckUnifiedEdges.push([je.journal_event_id, je.causal_predecessors]);
      for (const eid of data.eventIds) fsckUnifiedEdges.push([eid, []]);
    }
    const fsckUnpeeledUnified = unpeeledCycleNodes(fsckUnifiedEdges);
    const fsckUnpeeledAnchors = fsckUnpeeledUnified;
    const fsckUnpeeledJournals = fsckUnpeeledUnified;
    for (const data of txnData.values()) {
      if (data.report.status !== 'verified') continue;
      const cyclicAnchor = data.anchors.find((a) => fsckUnpeeledAnchors.has(a.anchor_id));
      if (cyclicAnchor) {
        data.report.status = 'broken_dependency_closure';
        data.report.reason = `Anchor ${cyclicAnchor.anchor_id} is part of a causal reference cycle or depends on one — anchor parent graphs must be acyclic`;
        continue;
      }
      const cyclicJournal = data.journalEvents.find((je) => fsckUnpeeledJournals.has(je.journal_event_id));
      if (cyclicJournal) {
        data.report.status = 'broken_dependency_closure';
        data.report.reason = `Journal event ${cyclicJournal.journal_event_id} is part of a causal predecessor cycle or depends on one — the journal DAG must be acyclic`;
      }
    }

    // Iteratively propagate closure failures
    let closureChanged = true;
    while (closureChanged) {
      closureChanged = false;
      for (const [txnId, data] of txnData.entries()) {
        if (data.report.status !== 'verified') continue;
        let brokenReason: string | undefined;

        for (const a of data.anchors) {
          for (const parentId of a.parents) {
            const pTxn = verifiedAnchorToTxn.get(parentId);
            if (!pTxn || txnData.get(pTxn)?.report.status !== 'verified') {
              brokenReason = `Missing or unverified parent anchor ${parentId} required by ${a.anchor_id}`;
              break;
            }
          }
          if (brokenReason) break;
        }

        if (!brokenReason) {
          for (const je of data.journalEvents) {
            for (const predId of je.causal_predecessors) {
              const pTxn = verifiedJournalToTxn.get(predId);
              if (!pTxn || txnData.get(pTxn)?.report.status !== 'verified') {
                brokenReason = `Missing or unverified Journal predecessor ${predId}`;
                break;
              }
            }
            if (brokenReason) break;
          }
        }

        if (!brokenReason) {
          for (const snapSha of data.snapshotBlobRefs) {
            if (!verifiedBlobSet.has(snapSha) && !localOnlyBlobSet.has(snapSha)) {
              brokenReason = `Missing required snapshot/capsule blob ${snapSha}`;
              break;
            }
          }
        }

        if (!brokenReason) {
          for (const idm of data.requiredInputDeps) {
            for (const item of idm.items) {
              if (!item.required_for_recovery) continue;
              // Cross-space references are snapshot-only and hash-pinned (spec §5.2/§1.1) —
              // same scoping as write-time validation and the read/sync closure filter.
              if (item.space_id !== undefined && item.space_id !== spaceId) continue;
              if (item.ref_type === 'anchor') {
                const pTxn = verifiedAnchorToTxn.get(item.target_id);
                if (!pTxn || txnData.get(pTxn)?.report.status !== 'verified') {
                  brokenReason = `Missing required input_dependency anchor ${item.target_id}`;
                  break;
                }
              } else if (item.ref_type === 'journal_event') {
                const pTxn = verifiedJournalToTxn.get(item.target_id);
                if (!pTxn || txnData.get(pTxn)?.report.status !== 'verified') {
                  brokenReason = `Missing required input_dependency journal event ${item.target_id}`;
                  break;
                }
              } else if (item.ref_type === 'blob' || item.ref_type === 'artifact') {
                if (
                  !verifiedBlobSet.has(item.sha256) &&
                  !localOnlyBlobSet.has(item.sha256)
                ) {
                  brokenReason = `Missing required input_dependency ${item.ref_type} (${item.sha256})`;
                  break;
                }
              } else if (item.ref_type === 'cross_stream_message') {
                const mTxn = verifiedMessageToTxn.get(item.target_id);
                if (
                  !mTxn ||
                  (messageIdentityCounts.get(item.target_id) ?? 0) !== 1 ||
                  txnData.get(mTxn)?.report.status !== 'verified'
                ) {
                  brokenReason = `Missing or unverified required input_dependency cross_stream_message ${item.target_id}`;
                  break;
                }
              } else if (item.ref_type === 'event_range') {
                const aTxn = verifiedAnchorToTxn.get(item.target_id);
                const eTxn = verifiedEventToTxn.get(item.target_id);
                const resolvedTxn = aTxn ?? eTxn;
                if (
                  !resolvedTxn ||
                  txnData.get(resolvedTxn)?.report.status !== 'verified'
                ) {
                  brokenReason = `Missing or unverified required input_dependency event_range anchor/event ${item.target_id}`;
                  break;
                }
              }
            }
            if (brokenReason) break;
          }
        }

        if (brokenReason) {
          data.report.status = 'broken_dependency_closure';
          data.report.reason = brokenReason;
          closureChanged = true;
        }
      }
    }

    // Compute causal topological ordering (never rely on wall-clock created_at!) & detect divergent heads
    const lineageHealth: Record<string, LineageProjectionHealth> = {};
    const verifiedTxnsRaw = [...txnData.values()]
      .filter((d) => d.report.status === 'verified' && d.manifest)
      .sort((a, b) => a.report.txn_id.localeCompare(b.report.txn_id));

    const orderedTxns: typeof verifiedTxnsRaw = [];
    const placedTxns = new Set<string>();
    const remaining = [...verifiedTxnsRaw];
    while (remaining.length > 0) {
      let progressed = false;
      for (let i = 0; i < remaining.length; i++) {
        const cand = remaining[i];
        const parentDepsReady = cand.anchors.every((a) =>
          a.parents.every((p) => {
            const pt = verifiedAnchorToTxn.get(p);
            return !pt || pt === cand.report.txn_id || placedTxns.has(pt);
          }),
        );
        const journalDepsReady = cand.journalEvents.every((je) =>
          je.causal_predecessors.every((p) => {
            const pt = verifiedJournalToTxn.get(p);
            return !pt || pt === cand.report.txn_id || placedTxns.has(pt);
          }),
        );
        if (parentDepsReady && journalDepsReady) {
          orderedTxns.push(cand);
          placedTxns.add(cand.report.txn_id);
          remaining.splice(i, 1);
          progressed = true;
          break;
        }
      }
      if (!progressed) {
        // Fallback deterministic order if cycle/external edge exists
        const next = remaining.shift()!;
        orderedTxns.push(next);
        placedTxns.add(next.report.txn_id);
      }
    }
    const verifiedTxns = orderedTxns;

    // Coverage credit is verdict-gated and audit-trail-verified (xiaoc 5r-r4): only
    // transactions whose final status is verified may mint coverage, and each certificated
    // id must survive the same proof-blob binding filter the commit-time scan applies —
    // sync-imported certificates never passed write-time admission, so the fsck evidence
    // path must replicate that strictness or the import path becomes the inflation vector.
    for (const d of verifiedTxns) {
      for (const candidateCert of d.epochCertCandidates ?? []) {
        for (const id of filterCreditableCoverageIds(candidateCert, layout.rootDir)) {
          epochCoveredIds.add(id);
        }
      }
    }

    // Detect per-stream divergent heads (leaf anchors in same lineage_id)
    const anchorsByLineage = new Map<string, LineageAnchor[]>();
    for (const d of verifiedTxns) {
      for (const a of d.anchors) {
        const arr = anchorsByLineage.get(a.lineage_id) ?? [];
        arr.push(a);
        anchorsByLineage.set(a.lineage_id, arr);
      }
    }
    const divergentLineageHeads: Record<string, string[]> = {};
    const divergentHeadsMap = new Map<string, string[]>();
    const deterministicHeadWinners = new Map<string, string>();
    for (const [sid, list] of anchorsByLineage.entries()) {
      const sameLineageParents = new Set<string>();
      for (const a of list) {
        for (const p of a.parents) {
          sameLineageParents.add(p);
        }
      }
      const leafHeads = list
        .filter((a) => !sameLineageParents.has(a.anchor_id))
        .map((a) => a.anchor_id)
        .sort();
      if (leafHeads.length > 1) {
        // deterministic-tier execution (10r adjudication, priority wiring at the
        // divergent_heads projection path): when every leaf head carries an HLC envelope
        // stamp and every event type committed in this lineage declares
        // conflict_evidence:deterministic, the pure rule resolves the divergence — the
        // winner is the leaf anchor with the greatest HLC (ties broken by anchor id
        // bytes, exactly the DeterministicRuleArbiter total order). The lineage is then
        // NOT divergent at projection time: resolution by rule is the tier's whole point.
        // Unresolvable divergence (missing stamps or non-deterministic types) keeps the
        // honest divergent_heads blanking.
        const leafAnchorObjs = list.filter((a) => leafHeads.includes(a.anchor_id));
        const deterministicResolution = resolveDeterministicHead(this.registry, lineageEventTypes.get(sid) ?? new Set<string>(), leafAnchorObjs);
        if (deterministicResolution) {
          deterministicHeadWinners.set(sid, deterministicResolution);
        } else {
          divergentLineageHeads[sid] = leafHeads;
          divergentHeadsMap.set(sid, leafHeads);
        }
      }
    }

    for (const d of txnData.values()) {
      for (const sid of d.report.affected_lineages) {
        if (d.report.status !== 'verified') {
          lineageHealth[sid] = 'quarantined';
        }
      }
    }
    for (const d of verifiedTxns) {
      const hasLocalOnlyMissing =
        d.report.missing_local_only_blobs.length > 0 ||
        d.requiredInputDeps.some((idm) =>
          idm.items.some((it) => localOnlyBlobSet.has(it.sha256)),
        );
      for (const sid of d.report.affected_lineages) {
        if (lineageHealth[sid] === 'quarantined') continue;
        if (divergentHeadsMap.has(sid)) {
          lineageHealth[sid] = 'divergent_heads';
        } else {
          lineageHealth[sid] = hasLocalOnlyMissing
            ? 'partial_blobs_local_only'
            : lineageHealth[sid] ?? 'complete';
        }
      }
    }

    // Evaluate Journal CALM conflicts & offline Coordinator Journal DAG divergence
    const allVerifiedJournal = verifiedTxns.flatMap((d) => d.journalEvents);
    const jProj = projectJournalState(spaceId, allVerifiedJournal);
    const referencedJournalPreds = new Set<string>();
    for (const je of allVerifiedJournal) {
      for (const predId of je.causal_predecessors) {
        referencedJournalPreds.add(predId);
      }
    }
    const journalLeafHeads = allVerifiedJournal
      .filter((je) => !referencedJournalPreds.has(je.journal_event_id))
      .map((je) => je.journal_event_id)
      .sort();
    const divergentJournalHeads = journalLeafHeads.length > 1 ? journalLeafHeads : [];

    if (options.rebuildSqlite) {
      for (const suffix of ['', '-wal', '-shm']) {
        const f = `${layout.dbPath}${suffix}`;
        if (fs.existsSync(f)) fs.unlinkSync(f);
      }
      const rebuiltStore = this.openStore(namespaceId, spaceId);
      try {
        const healthMap = new Map(Object.entries(lineageHealth));
        rebuiltStore.runImmediate(() => {
          const nowIso = this.clock.wallIso();
          for (const d of verifiedTxns) {
            this.applyPublishedTxnToSqlite(
              rebuiltStore,
              layout,
              d.manifest!,
              nowIso,
              healthMap,
              divergentHeadsMap,
              deterministicHeadWinners,
            );
          }
          // Pass 2: Re-apply notify_receipt state transitions after all cross_stream_message rows
          // across independent sender lineages have been populated (avoids random txn_id ordering loss).
          for (const d of verifiedTxns) {
            for (const nr of d.notifyReceipts) {
              this.applyNotifyReceiptProj(rebuiltStore, nr);
            }
          }
          if (divergentJournalHeads.length > 1) {
            rebuiltStore.db
              .prepare(`UPDATE spaces SET journal_head_id = NULL WHERE space_id = ?`)
              .run(spaceId);
          }
          for (const d of txnData.values()) {
            if (d.report.status !== 'verified') {
              rebuiltStore.db
                .prepare(
                  `INSERT OR REPLACE INTO fsck_quarantine(txn_id, status, reason, detected_at) VALUES (?, ?, ?, ?)`,
                )
                .run(d.report.txn_id, d.report.status, d.report.reason ?? 'quarantined', nowIso);
            }
          }
        });
        this.exportLineageJson(rebuiltStore, layout);
      } finally {
        rebuiltStore.close();
      }
    }

    const txnReports = [...txnData.values()].map((d) => d.report);
    const hasQuarantine = txnReports.some((r) => r.status !== 'verified');
    const hasDivergentHeads = Object.keys(divergentLineageHeads).length > 0;
    const hasDivergentJournal = divergentJournalHeads.length > 1;
    return {
      space_id: spaceId,
      ok: !hasQuarantine && !hasDivergentHeads && !hasDivergentJournal && !jProj.has_blocking_conflict && proofBlobFindings.every((f) => f.ok),
      rebuilt: Boolean(options.rebuildSqlite),
      // shard consolidation 2′ orphan telemetry: bytes inside segment files that no verified
      // manifest pins — crash remnants and tampering are principle-wise indistinguishable,
      // both inert noise earning zero credit. NEVER truncated (immutability + sync byte
      // idempotency); this is observability, not a correctness gate.
      segment_orphans: (() => {
        const reports: Array<{ path: string; orphan_bytes: number; file_size: number }> = [];
        const pinnedByFile = new Map<string, Array<{ byte_offset: number; byte_length: number }>>();
        for (const d of txnData.values()) {
          if (d.report.status !== 'verified' || !d.manifest) continue;
          for (const shard of [...d.manifest.shards, ...(d.manifest.journal_shard ? [d.manifest.journal_shard] : [])]) {
            if (!isRangePinnedShard(shard)) continue;
            if (!pinnedByFile.has(shard.relative_path)) pinnedByFile.set(shard.relative_path, []);
            pinnedByFile.get(shard.relative_path)!.push({ byte_offset: shard.byte_offset!, byte_length: shard.byte_length! });
          }
        }
        for (const [rel, ranges] of pinnedByFile) {
          try {
            const filePath = path.join(layout.rootDir, ...rel.split('/'));
            if (!fs.existsSync(filePath)) continue;
            const stat = fs.statSync(filePath);
            const report = orphanBytesReport(filePath, ranges);
            if (report.orphanBytes > 0) reports.push({ path: rel, orphan_bytes: report.orphanBytes, file_size: stat.size });
          } catch { /* unreadable segments are already covered by the verification chain */ }
        }
        return reports;
      })(),
      txn_reports: txnReports,
      lineage_health: lineageHealth,
      divergent_lineage_heads: divergentLineageHeads,
      divergent_journal_heads: divergentJournalHeads,
      journal_conflicts: jProj.conflicts,
      evidence_notes: [...evidenceNotes.values(), ...[...unattestedObservations.values()].map((u) => ({
        domain: u.domain,
        type: u.type,
        grade: 'unknown',
        reasons: [`unattested observation: ${u.count} record(s) crossed a trust boundary without birth attestation — pinned at unknown for their lifetime regardless of local registration strength`],
      })), ...[...epochTypeRecords.values()].flatMap((t) => {
        const uncovered = t.ids.filter((id) => !epochCoveredIds.has(id));
        if (uncovered.length > 0) {
          const a = assessRecordEvidence(t.tiers, { covered: false });
          return [{ domain: t.domain, type: t.type, grade: a.grade, reasons: [...a.reasons, `epoch coverage: ${uncovered.length}/${t.ids.length} scanned records lack certificate coverage`].filter((r, i, arr) => arr.indexOf(r) === i) }];
        }
        if (t.ids.length > 0) {
          const a = assessRecordEvidence(t.tiers, { covered: true });
          if (isLowEvidence(a)) return [{ domain: t.domain, type: t.type, grade: a.grade, reasons: a.reasons }];
        }
        return [];
      })].sort((a, b) => a.type.localeCompare(b.type)),
      capability_divergences: [...divergenceNotes.values()].sort((a, b) => a.type.localeCompare(b.type)),
      proof_blob_findings: proofBlobFindings,
    };
  }

  private parseJsonFileForRead<T>(filePath: string): T | null {
    try {
      return JSON.parse(fs.readFileSync(filePath, 'utf8')) as T;
    } catch {
      return null;
    }
  }

  /**
   * Fail-closed committed-artifact structural admission: parses proof files safely,
   * verifies scope, manifest/cert hash binding, proof cryptographic binding, canonical
   * object paths, object hashes, shard lineage/anchor contracts, and journal space.
   * This deliberately does not decide trusted-device activation; sync and read callers
   * layer their own trust policy on top.
   */
  private loadStructurallyValidCommittedTxn(
    layout: SpaceDirLayout,
    namespaceId: string,
    spaceId: string,
    txnId: string,
    diagnosis?: { pinnedBytesMissing: boolean },
  ): {
    cert: TransactionFinalizationCertificate;
    manifest: TransactionManifest;
    shardLinesByLineage: Map<string, LineageShardLine[]>;
    anchors: LineageAnchor[];
    journalEvents: JournalEventRecord[];
    requiredBlobRefs: string[];
  } | null {
    if (!isSafeTxnComponent(txnId)) return null;
    const committedDir = layout.txnsCommittedDir;
    const certPath = path.join(committedDir, `${txnId}.finalized.json`);
    if (!fs.existsSync(certPath)) return null;
    let payload: ReturnType<typeof readCommittedCert>;
    let manifest: ReturnType<typeof readCommittedManifest>;
    try {
      payload = readCommittedCert(committedDir, txnId);
      manifest = readCommittedManifest(committedDir, txnId);
    } catch {
      // malformed JSON in committed artifacts is structural garbage, not a crash —
      // fsck quarantines these files; readers must skip them without throwing
      return null;
    }
    if (!payload || !manifest) return null;
    const cert = payload.cert;
    if (
      cert.txn_id !== txnId ||
      manifest.txn_id !== txnId ||
      manifest.namespace_id !== namespaceId ||
      manifest.space_id !== spaceId ||
      cert.commit_intent_proof.txn_id !== txnId ||
      cert.commit_intent_proof.namespace_id !== namespaceId ||
      cert.commit_intent_proof.space_id !== spaceId
    ) {
      return null;
    }

    if (!verifyCommitIntentProofCryptographicBinding(cert.commit_intent_proof)) return null;

    const { manifest_hash: manifestHash, ...unsignedManifest } = manifest;
    if (
      manifestDigestPayload(unsignedManifest) !== manifestHash ||
      cert.manifest_hash !== manifestHash ||
      cert.commit_intent_proof.manifest_hash !== manifestHash
    ) {
      return null;
    }

    const affectedLineageSet = new Set(manifest.affected_lineages);
    if (affectedLineageSet.size !== manifest.affected_lineages.length) return null;
    const seenShardLineages = new Set<string>();
    const shardLinesByLineage = new Map<string, LineageShardLine[]>();
    const anchors: LineageAnchor[] = [];
    const journalEvents: JournalEventRecord[] = [];
    const requiredBlobRefs: string[] = [];

    for (const shard of manifest.shards) {
      if (!shard.lineage_id || !affectedLineageSet.has(shard.lineage_id)) return null;
      if (seenShardLineages.has(shard.lineage_id)) return null;
      seenShardLineages.add(shard.lineage_id);
      if (!Object.hasOwn(manifest.expected_parent_heads, shard.lineage_id)) return null;
      if (shard.relative_path !== canonicalLineageShardPath(shard, txnId)) return null;
      const shardBytes = readShardPinnedBytes(layout.rootDir, shard);
      if (!shardBytes) {
        // bytes not yet replicated (pre-pin import, partial federation arrival) — an
        // incomplete replication state, NOT corruption: silent-skip is correct semantics
        if (diagnosis) diagnosis.pinnedBytesMissing = true;
        return null;
      }
      if (sha256Hex(shardBytes) !== shardPinnedHash(shard)) return null;
      const bytes = shardBytes;
      const rows: LineageShardLine[] = [];
      let anchorCount = 0;
      for (const row of bytes.toString('utf8').split(/\r?\n/)) {
        if (!row.trim()) continue;
        let rec: LineageShardLine;
        try {
          rec = JSON.parse(row) as LineageShardLine;
        } catch {
          return null;
        }
        if (rec.lineage_id !== shard.lineage_id) return null;
        if (rec.kind === 'invocation') {
          try {
            validateInvocationRecordShape(rec);
          } catch {
            return null;
          }
        }
        if (rec.kind === 'event') {
          const def = this.registry.find('event', rec.payload.type);
          requiredBlobRefs.push(...(def?.requiredBlobRefs?.(rec.payload) ?? []));
        } else if (rec.kind === 'control') {
          const def = this.registry.find('control', rec.payload.type);
          requiredBlobRefs.push(...(def?.requiredBlobRefs?.(rec.payload) ?? []));
        }
        if (rec.kind === 'control' && rec.payload.type === 'core:anchor') {
          anchorCount += 1;
          const anchor = (rec.payload as Extract<CoreControlPayload, { type: 'core:anchor' }>).anchor;
          if (anchor.space_id !== spaceId || anchor.lineage_id !== shard.lineage_id) return null;
          const expectedParent = manifest.expected_parent_heads[shard.lineage_id];
          if (expectedParent !== null && !anchor.parents.includes(expectedParent)) return null;
          anchors.push(anchor);
        }
        rows.push(rec);
      }
      if (anchorCount !== 1) return null;
      shardLinesByLineage.set(shard.lineage_id, rows);
    }
    for (const lineage of affectedLineageSet) {
      if (!seenShardLineages.has(lineage)) return null;
    }

    if (manifest.journal_shard) {
      if (manifest.journal_shard.relative_path !== canonicalJournalShardPath(manifest.journal_shard, txnId)) return null;
      const journalBytes = readShardPinnedBytes(layout.rootDir, manifest.journal_shard);
      if (!journalBytes) return null;
      if (sha256Hex(journalBytes) !== shardPinnedHash(manifest.journal_shard)) return null;
      const bytes = journalBytes;
      for (const row of bytes.toString('utf8').split(/\r?\n/)) {
        if (!row.trim()) continue;
        try {
          const journalEvent = JSON.parse(row) as JournalEventRecord;
          if (journalEvent.space_id !== spaceId) return null;
          journalEvents.push(journalEvent);
          const def = this.registry.find('journal', journalEvent.event_type);
          requiredBlobRefs.push(...(def?.requiredBlobRefs?.(journalEvent.data) ?? []));
        } catch {
          return null;
        }
      }
    }

    for (const blob of manifest.blobs) {
      if (blob.relative_path !== canonicalBlobObjectPath(blob)) return null;
      if (blob.manifest.sync_policy !== 'approved') continue;
      const blobPath = existingRegularFileInsideRoot(layout.rootDir, blob.relative_path);
      if (!blobPath || sha256Hex(fs.readFileSync(blobPath)) !== blob.manifest.sha256) {
        return null;
      }
    }

    return { cert, manifest, shardLinesByLineage, anchors, journalEvents, requiredBlobRefs };
  }

  /** Active-context reads additionally require an out-of-band trusted device key. */
  private loadVerifiedCommittedTxnForRead(
    layout: SpaceDirLayout,
    namespaceId: string,
    spaceId: string,
    txnId: string,
  ): {
    manifest: TransactionManifest;
    shardLinesByLineage: Map<string, LineageShardLine[]>;
    anchors: LineageAnchor[];
    journalEvents: JournalEventRecord[];
    requiredBlobRefs: string[];
  } | null {
    const artifact = this.loadStructurallyValidCommittedTxn(layout, namespaceId, spaceId, txnId);
    if (!artifact) return null;
    const sigCheck = verifyCommitIntentProofSignature(
      artifact.cert.commit_intent_proof,
      loadTrustedDeviceKeys(this.homeDir).keys,
      txnId,
      namespaceId,
      spaceId,
    );
    if (!sigCheck.valid) return null;
    return {
      manifest: artifact.manifest,
      shardLinesByLineage: artifact.shardLinesByLineage,
      anchors: artifact.anchors,
      journalEvents: artifact.journalEvents,
      requiredBlobRefs: artifact.requiredBlobRefs,
    };
  }

  /**
   * Reads all committed immutable shard lines for a stream (or across lineages)
   * filtered by verified `.finalized.json` transactions.
   */
  readCommittedLineageLines(
    namespaceId: string,
    spaceId: string,
    lineageId?: string,
  ): LineageShardLine[] {
    return this.readCommittedLineageLinesImpl(namespaceId, spaceId, lineageId, true).lines;
  }

  /**
   * Structural-tier committed line consumption (xiaob 10+10 round-5): the pin-scoped bytes
   * of every structurally valid committed transaction — cert three-way binding, proof
   * cryptographic binding, pinned-range hash integrity — WITHOUT the current-trust-state
   * signature gate. This is the correct consumption level for scan surfaces that DERIVE
   * trust per line rather than merely gate on it: revoked/retired/unverified signers must
   * still be visible so tier derivation can annotate and deny them effect, while noise
   * bytes outside every pin (orphans, foreign garbage) correctly do not exist here at all.
   * corruptTxnIds lists committed certificates that FAILED structural validation — pinned
   * reality that does not verify — so callers can fail closed loudly rather than serving a
   * silently incomplete view.
   */
  readStructuralLineageLines(
    namespaceId: string,
    spaceId: string,
    lineageId?: string,
  ): { lines: LineageShardLine[]; corruptTxnIds: string[] } {
    return this.readCommittedLineageLinesImpl(namespaceId, spaceId, lineageId, false);
  }

  private readCommittedLineageLinesImpl(
    namespaceId: string,
    spaceId: string,
    lineageId: string | undefined,
    requireTrustedSignature: boolean,
  ): { lines: LineageShardLine[]; corruptTxnIds: string[] } {
    const layout = this.getLayout(namespaceId, spaceId);
    if (!fs.existsSync(layout.txnsCommittedDir)) return { lines: [], corruptTxnIds: [] };
    const entries = fs.readdirSync(layout.txnsCommittedDir);
    const structurallyVerifiedTxns: Array<{
      manifest: TransactionManifest;
      shardLinesByLineage: Map<string, LineageShardLine[]>;
      anchors: LineageAnchor[];
      journalEvents: JournalEventRecord[];
    }> = [];
    const corruptTxnIds: string[] = [];

    for (const f of entries) {
      // certificate namespace exists in both layout shapes (see collectSyncableWhitelist)
      if (!f.endsWith('.finalized.json')) continue;
      const txnId = f.slice(0, -'.finalized.json'.length);
      if (requireTrustedSignature) {
        const verified = this.loadVerifiedCommittedTxnForRead(layout, namespaceId, spaceId, txnId);
        if (!verified) continue;
        structurallyVerifiedTxns.push(verified);
      } else {
        const diagnosis = { pinnedBytesMissing: false };
        const structural = this.loadStructurallyValidCommittedTxn(layout, namespaceId, spaceId, txnId, diagnosis);
        if (!structural) {
          // incomplete replication (pinned bytes never landed) is a legitimate federation
          // state — the txn simply has not arrived yet and earns nothing, silently. Bytes
          // present-but-wrong inside pins is corruption evidence the caller must surface.
          if (!diagnosis.pinnedBytesMissing) corruptTxnIds.push(txnId);
          continue;
        }
        structurallyVerifiedTxns.push(structural);
      }
    }

    // Active reads must not activate a structurally valid child when its causal parent artifact
    // is missing or failed admission; mirror fsck's anchor closure before ordering/replay.
    const parsedTxns = filterAnchorClosureVerifiedTxns(structurallyVerifiedTxns);
    const anchorToTxn = new Map<string, string>();
    for (const verified of parsedTxns) {
      for (const anchor of verified.anchors) {
        anchorToTxn.set(anchor.anchor_id, verified.manifest.txn_id);
      }
    }

    // Order causally by anchor.parents[] first (never blindly trust wall-clock created_at across devices/same-ms runs),
    // breaking incomparable ties deterministically by min shard.seq, created_at, and txn_id.
    const minShardSeq = (m: TransactionManifest) => {
      const seqs = m.shards
        .filter((s) => !lineageId || s.lineage_id === lineageId)
        .map((s) => s.seq ?? Number.MAX_SAFE_INTEGER);
      return seqs.length > 0 ? Math.min(...seqs) : Number.MAX_SAFE_INTEGER;
    };
    parsedTxns.sort((a, b) => {
      const seqDiff = minShardSeq(a.manifest) - minShardSeq(b.manifest);
      if (seqDiff !== 0) return seqDiff;
      const timeDiff = a.manifest.created_at.localeCompare(b.manifest.created_at);
      if (timeDiff !== 0) return timeDiff;
      return a.manifest.txn_id.localeCompare(b.manifest.txn_id);
    });

    const ordered: typeof parsedTxns = [];
    const placed = new Set<string>();
    const remaining = [...parsedTxns];
    while (remaining.length > 0) {
      let progressed = false;
      for (let i = 0; i < remaining.length; i++) {
        const cand = remaining[i];
        const depsReady = cand.anchors.every((a) =>
          a.parents.every((p) => {
            const pt = anchorToTxn.get(p);
            return !pt || pt === cand.manifest.txn_id || placed.has(pt);
          }),
        );
        if (depsReady) {
          ordered.push(cand);
          placed.add(cand.manifest.txn_id);
          remaining.splice(i, 1);
          progressed = true;
          break;
        }
      }
      if (!progressed) {
        const next = remaining.shift()!;
        ordered.push(next);
        placed.add(next.manifest.txn_id);
      }
    }

    const lines: LineageShardLine[] = [];
    for (const item of ordered) {
      for (const s of item.manifest.shards) {
        if (lineageId && s.lineage_id !== lineageId) continue;
        const sl = item.shardLinesByLineage.get(s.lineage_id ?? '');
        if (sl) lines.push(...sl);
      }
    }
    return { lines, corruptTxnIds };
  }

  /**
   * Collects structurally valid, cryptographically self-consistent committed objects
   * into an offline sync descriptor. Trust activation remains the receiver's fsck
   * decision because trusted_device_keys are out-of-band and host-local.
   */
  collectSyncableWhitelist(namespaceId: string, spaceId: string): {
    files: string[];
    excludedLocalOnlyBlobs: string[];
    excludedUnfinalizedTxns: string[];
    excludedInvalidTxns: string[];
  } {
    const layout = this.getLayout(namespaceId, spaceId);
    const files: string[] = [];
    const excludedLocalOnlyBlobs: string[] = [];
    const excludedUnfinalizedTxns: string[] = [];
    const excludedInvalidTxns: string[] = [];

    if (!fs.existsSync(layout.txnsCommittedDir)) {
      return { files, excludedLocalOnlyBlobs, excludedUnfinalizedTxns, excludedInvalidTxns };
    }
    const structurallyValidArtifacts: Array<{
      manifest: TransactionManifest;
      anchors: LineageAnchor[];
      journalEvents: JournalEventRecord[];
      shardLinesByLineage: Map<string, LineageShardLine[]>;
    }> = [];
    // dual-shape enumeration: new-shape transactions publish NOTHING before the cert
    // wrapper (no standalone manifest), so a crash mid-commit leaves zero committed
    // artifacts and the unfinalized case is only observable for old-shape pairs
    // (manifest published, cert never linked). Union-scan both suffixes.
    const seenTxnIds = new Set<string>();
    const unfinalizedCandidates: string[] = [];
    for (const f of fs.readdirSync(layout.txnsCommittedDir).sort()) {
      const isCert = f.endsWith('.finalized.json');
      const isManifest = f.endsWith('.manifest.json');
      if (!isCert && !isManifest) continue;
      const txnId = f.slice(0, -(isCert ? '.finalized.json'.length : '.manifest.json'.length));
      if (seenTxnIds.has(txnId)) continue;
      seenTxnIds.add(txnId);
      const certPath = path.join(layout.txnsCommittedDir, `${txnId}.finalized.json`);
      if (!fs.existsSync(certPath)) {
        unfinalizedCandidates.push(txnId);
        continue;
      }
      const artifact = this.loadStructurallyValidCommittedTxn(layout, namespaceId, spaceId, txnId);
      if (!artifact) {
        excludedInvalidTxns.push(txnId);
        continue;
      }
      structurallyValidArtifacts.push(artifact);
    }
    excludedUnfinalizedTxns.push(...unfinalizedCandidates);

    const closureVerifiedArtifacts = filterAnchorClosureVerifiedTxns(structurallyValidArtifacts);
    const closureVerifiedTxnIds = new Set(closureVerifiedArtifacts.map((artifact) => artifact.manifest.txn_id));
    for (const artifact of structurallyValidArtifacts) {
      if (!closureVerifiedTxnIds.has(artifact.manifest.txn_id)) {
        excludedInvalidTxns.push(artifact.manifest.txn_id);
      }
    }
    for (const artifact of closureVerifiedArtifacts) {
      const txnId = artifact.manifest.txn_id;
      // the standalone manifest file exists only in the old layout shape — include it
      // when present, never invent it for cert-wrapper transactions
      const manifestRel = path.posix.join('transactions', 'committed', `${txnId}.manifest.json`);
      if (fs.existsSync(path.join(layout.rootDir, ...manifestRel.split('/')))) files.push(manifestRel);
      files.push(path.posix.join('transactions', 'committed', `${txnId}.finalized.json`));
      for (const s of artifact.manifest.shards) files.push(s.relative_path);
      if (artifact.manifest.journal_shard) files.push(artifact.manifest.journal_shard.relative_path);
      for (const b of artifact.manifest.blobs) {
        if (b.manifest.sync_policy === 'approved') {
          files.push(b.relative_path);
        } else {
          excludedLocalOnlyBlobs.push(b.manifest.sha256);
        }
      }
    }
    return {
      files: [...new Set(files)],
      excludedLocalOnlyBlobs: [...new Set(excludedLocalOnlyBlobs)],
      excludedUnfinalizedTxns,
      excludedInvalidTxns: [...new Set(excludedInvalidTxns)],
    };
  }

  /**
   * Reference- and lease-protected Blob garbage collector.
   * Never deletes objects referenced by published blobs, `committed_pending_publish` txns,
   * or live `preparing` leases. Never deletes from staging directly.
   */
  gcOrphanBlobs(
    namespaceId: string,
    spaceId: string,
    options: { gracePeriodMs?: number } = {},
  ): { deleted: string[]; retained: string[] } {
    const layout = this.getLayout(namespaceId, spaceId);
    const store = this.openExistingStore(namespaceId, spaceId);
    const deleted: string[] = [];
    const retained: string[] = [];
    const graceMs = options.gracePeriodMs ?? 0;

    try {
      const protectedHashes = new Set<string>();
      store.runImmediate(() => {
        // 1. Committed/published references
        const rows = store.db
          .prepare('SELECT sha256, ref_count FROM blobs_index WHERE ref_count > 0')
          .all() as Array<{ sha256: string; ref_count: number }>;
        for (const r of rows) protectedHashes.add(r.sha256);

        // 2. Pending transactions (committed_pending_publish or live preparing leases)
        const pending = store.listPendingTxns();
        for (const t of pending) {
          const mPath = path.join(layout.txnsStagingDir, `${t.txn_id}.manifest.json`);
          if (fs.existsSync(mPath)) {
            const m = JSON.parse(fs.readFileSync(mPath, 'utf8')) as TransactionManifest;
            for (const b of m.blobs) protectedHashes.add(b.manifest.sha256);
          }
          const bDir = path.join(layout.blobsStagingDir, t.txn_id);
          if (fs.existsSync(bDir)) {
            for (const fname of fs.readdirSync(bDir)) {
              protectedHashes.add(fname);
            }
          }
        }
      });

      if (fs.existsSync(layout.blobsObjectsDir)) {
        const nowMs = Date.now();
        for (const prefix of fs.readdirSync(layout.blobsObjectsDir)) {
          const sub = path.join(layout.blobsObjectsDir, prefix);
          if (!fs.statSync(sub).isDirectory()) continue;
          for (const sha of fs.readdirSync(sub)) {
            const fullPath = path.join(sub, sha);
            if (protectedHashes.has(sha)) {
              retained.push(sha);
              continue;
            }
            const stat = fs.statSync(fullPath);
            if (nowMs - stat.mtimeMs < graceMs) {
              retained.push(sha);
              continue;
            }
            // Double-check inside SQLite before deleting
            const stillReferenced = store.runImmediate(() => {
              const row = store.db
                .prepare('SELECT ref_count FROM blobs_index WHERE sha256 = ?')
                .get(sha) as { ref_count: number } | undefined;
              return (row?.ref_count ?? 0) > 0;
            });
            if (stillReferenced) {
              retained.push(sha);
              continue;
            }
            fs.unlinkSync(fullPath);
            deleted.push(sha);
          }
        }
      }
      return { deleted, retained };
    } finally {
      store.close();
    }
  }
}

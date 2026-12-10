import { canonicalJson, canonicalSha256, sha256Hex } from '../../core/canonical.js';
import type {
  BlobManifestEntry,
  ControlRecord,
  EventRecord,
  InputDependencyManifest,
  JournalEventRecord,
  LineageAnchor,
  LineageShardLine,
  TransactionFinalizationCertificate,
  TransactionManifest,
  TrustedDeviceKey,
} from '../../core/types.js';
import type { StoragePort, SyncPackageDescriptor, SyncTransportPort } from '../../core/ports.js';
import { manifestDigestPayload } from '../local-offline/txn-engine.js';
import { verifyCommitIntentProofSignature } from '../local-offline/crypto-keys.js';
import { CloudCasConflictError, CloudObjectExistsError, MemoryCloudBackend } from './backend.js';
import { parseCertFilePayload } from '../local-offline/committed-cert.js';
import { extentGapKeyFor, extentKeyFor, extentObjectFor, materializeSegmentObjects, parseExtentGapKey, parseExtentKey, txnPinnedBytesFromObject } from '../local-offline/segments.js';

export interface CloudTransactionBundle {
  manifest: TransactionManifest;
  certificate: TransactionFinalizationCertificate;
  /** Committed shard content keyed by manifest relative_path. */
  objects: Record<string, Uint8Array>;
  trustedKeys: readonly TrustedDeviceKey[];
  /** Resource claims carried alongside the certificate when the producing runtime exposes them. */
  resource_epoch_claims?: Array<{ resource_id: string; expected_epoch: number }>;
}

export type CloudDurabilityState =
  | 'active_committed'
  | 'provisional'
  | 'local_observed'
  | 'durable_replicated'
  | 'incomplete_closure'
  | 'untrusted_or_invalid'
  | 'backend_unavailable';

export const SHARED_LOG_CLOUD_OBJECT_PACELC = {
  monotonic: 'append-only artifacts may activate after closure validation; sync order evidence does not alter causal merge',
  certified: 'commit intent and finalize positions are conditional shared-log writes; backend unavailable or contested means fail-closed',
  provisional: 'caller-visible provisional state is explicit and never represented as remotely durable',
  escrow: 'resource claims remain Core semantics; cloud ordering only transports certified facts',
  sync: 'submitTransaction performs intent/publish/finalize in one operation unless a fault interrupts it',
  async_bounded: 'readers expose local_observed versus durable_replicated instead of treating eventual reads as authoritative',
} as const;

function textBytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(`${canonicalJson(value)}\n`);
}

function keyFor(manifest: TransactionManifest, rel: string): string {
  return `spaces/${manifest.namespace_id}/${manifest.space_id}/objects/${rel}`;
}
function headKey(manifest: TransactionManifest, lineageId: string): string {
  return `spaces/${manifest.namespace_id}/${manifest.space_id}/heads/${lineageId}`;
}
function journalHeadKey(namespaceId: string, spaceId: string): string {
  return `spaces/${namespaceId}/${spaceId}/heads/__journal__`;
}
function logIdFor(namespaceId: string, spaceId: string): string {
  return `spaces/${namespaceId}/${spaceId}/control-log`;
}

/**
 * Shared-Log / Cloud-Object Profile. The backend is untrusted transport plus conditional
 * ordering; activation still requires hash/signature/certificate/object-closure validation.
 */
export function validateTransactionArtifactBundle(bundle: CloudTransactionBundle): void {
const { manifest_hash: manifestHash, ...unsigned } = bundle.manifest;
  if (manifestDigestPayload(unsigned) !== manifestHash) throw new Error('manifest hash mismatch');
  const cert = bundle.certificate;
  const proof = cert.commit_intent_proof;
  const closureProof = cert.publication_closure_proof;
  if (cert.txn_id !== bundle.manifest.txn_id || cert.manifest_hash !== manifestHash) throw new Error('certificate does not bind manifest');
  if (proof.txn_id !== bundle.manifest.txn_id || proof.namespace_id !== bundle.manifest.namespace_id || proof.space_id !== bundle.manifest.space_id || proof.manifest_hash !== manifestHash) {
    throw new Error('commit intent proof does not bind transaction manifest');
  }
  if (closureProof.txn_id !== bundle.manifest.txn_id || closureProof.manifest_hash !== manifestHash) throw new Error('closure proof does not bind transaction manifest');
  const sig = verifyCommitIntentProofSignature(cert.commit_intent_proof, bundle.trustedKeys, bundle.manifest.txn_id, bundle.manifest.namespace_id, bundle.manifest.space_id);
  if (!sig.valid) throw new Error(`commit intent signature untrusted: ${sig.reason ?? 'invalid'}`);
  // dual-shape (shard consolidation 2′): range-pinned shard entries verify exactly the
  // pinned byte range inside the shared segment object; legacy entries hash the whole
  // immutable object. The closure digest semantics are unchanged either way — the pinned
  // hash is the hash of the bytes the transaction itself committed.
  const need: Array<{ rel: string; sha: string; entry: { byte_offset?: number; byte_length?: number; range_sha256?: string } }> = [
    ...bundle.manifest.shards.map((s) => ({ rel: s.relative_path, sha: s.sha256, entry: s as { byte_offset?: number; byte_length?: number; range_sha256?: string } })),
    ...(bundle.manifest.journal_shard ? [{ rel: bundle.manifest.journal_shard.relative_path, sha: bundle.manifest.journal_shard.sha256, entry: bundle.manifest.journal_shard as { byte_offset?: number; byte_length?: number; range_sha256?: string } }] : []),
  ];
  for (const { rel, sha, entry } of need) {
    const bytes = bundle.objects[rel];
    if (!bytes) throw new Error(`missing or corrupt closure object ${rel}`);
    if (typeof entry.byte_offset === 'number' && typeof entry.byte_length === 'number' && typeof entry.range_sha256 === 'string') {
      if (entry.byte_offset < 0 || entry.byte_length <= 0 || entry.byte_offset + entry.byte_length > bytes.length) {
        throw new Error(`missing or corrupt closure object ${rel} (pinned range out of bounds)`);
      }
      const range = bytes.slice(entry.byte_offset, entry.byte_offset + entry.byte_length);
      if (sha256Hex(Buffer.from(range)) !== entry.range_sha256) throw new Error(`missing or corrupt closure object ${rel} (range pin)`);
    } else if (sha256Hex(bytes) !== sha) {
      throw new Error(`missing or corrupt closure object ${rel}`);
    }
  }
  for (const blob of bundle.manifest.blobs) {
    const bytes = bundle.objects[blob.relative_path];
    if (!bytes || sha256Hex(bytes) !== blob.manifest.sha256) throw new Error(`missing or corrupt required blob ${blob.manifest.sha256}`);
  }
  const closureHashes = [
    ...bundle.manifest.shards.map((shard) => shard.sha256),
    ...(bundle.manifest.journal_shard ? [bundle.manifest.journal_shard.sha256] : []),
    ...bundle.manifest.blobs.map((blob) => blob.manifest.sha256),
  ];
  if (closureProof.verified_objects_count !== closureHashes.length || closureProof.closure_digest !== sha256Hex(closureHashes.join('\n'))) {
    throw new Error('publication closure proof mismatch');
  }
}

// L4 ledger: StoragePort's head queries are single-space-shaped (bound per-space by closure
// in the local-offline engine); this profile is multi-space and its head queries carry
// explicit namespace/space dimensions — dimensionally incompatible with the port, so the
// conformance clause omits them honestly rather than pretending the shapes match.
export class SharedLogCloudObjectProfile implements Omit<StoragePort, 'getLineageHead' | 'getJournalHead'>, SyncTransportPort {
  private activated = new Map<string, CloudTransactionBundle>();
  private lineageHeads = new Map<string, string>();
  private journalHeads = new Map<string, string>();
  constructor(public readonly backend: MemoryCloudBackend, private readonly hooks: { afterPublish?: () => void } = {}) {}

  /** Steps 1-4: Prepare validation, conditional Commit Intent, no-replace Publish, explicit Finalize. */
  submitTransaction(bundle: CloudTransactionBundle): { txn_id: string; intent_seq: number; finalize_seq: number; state: 'finalized' } {
    this.prepareValidate(bundle);
    const m = bundle.manifest;
    const logId = logIdFor(m.namespace_id, m.space_id);
    const logEntries = this.backend.readLog(logId);
    const next = logEntries.length + 1;
    const intent = {
      kind: 'commit_intent',
      txn_id: m.txn_id,
      manifest_hash: m.manifest_hash,
      expected_heads: m.expected_parent_heads,
      expected_journal_head: m.expected_journal_head,
      resource_epoch_claims: bundle.resource_epoch_claims ?? [],
      fencing_epoch: bundle.certificate.commit_intent_proof.fencing_epoch,
    };
    const parsedEntries = logEntries.map((entry) => {
      let parsed: { kind?: unknown; fencing_epoch?: unknown; txn_id?: unknown; manifest_hash?: unknown };
      try { parsed = JSON.parse(new TextDecoder().decode(entry.bytes)) as typeof parsed; }
      catch { parsed = {}; }
      return { seq: entry.seq, parsed };
    });
    const priorIntents = parsedEntries.map((e) => e.parsed).filter((entry) => entry.kind === 'commit_intent');
    // xiaob 10r2-r3 probe: exactly-once requires an idempotent retry short-circuit keyed by
    // transaction identity, evaluated BEFORE the fencing gate — otherwise a crash-recovery
    // resubmission of the very transaction that established the highest fencing epoch is
    // rejected by that epoch itself (probe-verified false positive, same class as the
    // online-consensus occupancy-scan false positive). Same txn_id + same manifest_hash is
    // the original submission succeeding again: return the existing sequencing without
    // re-appending. Same txn_id + different hash is conflicting content under one identity —
    // never a retry.
    const priorEntriesForTxn = parsedEntries.filter((e) => e.parsed.txn_id === m.txn_id);
    const existingIntent = priorEntriesForTxn.find((e) => e.parsed.kind === 'commit_intent');
    if (existingIntent) {
      if (existingIntent.parsed.manifest_hash !== m.manifest_hash) {
        throw new CloudCasConflictError(`${logId}/txn_identity:${m.txn_id}`);
      }
      const existingFinalize = priorEntriesForTxn.find((e) => e.parsed.kind === 'finalize' && e.parsed.manifest_hash === m.manifest_hash);
      if (!existingFinalize) {
        // incomplete closure: unreachable in the synchronous memory backend (intent+finalize
        // are one uninterrupted flow), fail closed rather than guess at recovery semantics
        throw new CloudCasConflictError(`${logId}/incomplete_closure:${m.txn_id}`);
      }
      return { txn_id: m.txn_id, intent_seq: existingIntent.seq, finalize_seq: existingFinalize.seq, state: 'finalized' };
    }
    // xiaoc 10r2-r3 probe: the fencing gate is the ONLY thing that was stopping divergent
    // continuations from both landing intents — and it is meaningless across independent
    // devices because fencing epochs are per-device local clocks. Probe construction: device
    // B clones post-genesis state, then honestly re-signs its divergent continuation with its
    // own key at a naturally-ahead epoch (the exact shape of an independent writer whose
    // clock advanced on other work before syncing in this lineage). Both intents landed in
    // the log; whichever activated first won and the loser was committed-to-log but
    // permanently unactivatable — the log itself contained the conflict it exists to
    // serialize. Mirror the online-consensus fix: positions claimed by pending intents count
    // as occupied, evaluated on the replicated log before any write.
    for (const [lineageId, expectedHead] of Object.entries(m.expected_parent_heads)) {
      const claimed = priorIntents.some((entry) => {
        const heads = (entry as { expected_heads?: Record<string, string | null> }).expected_heads;
        return heads?.[lineageId] === expectedHead;
      });
      if (claimed) {
        throw new CloudCasConflictError(
          `${logId}/claimed_position:${lineageId}:${expectedHead} — a pending intent already claims this head position; divergent continuations must never both enter the log`,
        );
      }
    }
    if (m.journal_shard) {
      const journalClaimed = priorIntents.some((entry) => {
        const ejh = (entry as { expected_journal_head?: string | null }).expected_journal_head;
        return ejh !== undefined && ejh === (m.expected_journal_head ?? null);
      });
      if (journalClaimed) {
        throw new CloudCasConflictError(
          `${logId}/claimed_journal_position:${m.expected_journal_head ?? 'null'} — a pending intent already claims this journal head position`,
        );
      }
    }
    const highestFenceEpoch = priorIntents.reduce((max, entry) => Math.max(max, Number(entry.fencing_epoch ?? 0)), 0);
    if (bundle.certificate.commit_intent_proof.fencing_epoch <= highestFenceEpoch) {
      throw new CloudCasConflictError(`${logId}/fencing_epoch`);
    }

    for (const [lineageId, expectedHead] of Object.entries(m.expected_parent_heads)) {
      const headObj = this.backend.get(headKey(m, lineageId));
      if (headObj) {
        try {
          const current = JSON.parse(new TextDecoder().decode(headObj.bytes)) as { head_anchor_id?: unknown };
          if ((current.head_anchor_id ?? null) !== expectedHead) throw new CloudCasConflictError(headKey(m, lineageId));
        } catch (error) {
          if (error instanceof CloudCasConflictError) throw error;
          throw new CloudCasConflictError(headKey(m, lineageId));
        }
      } else if (expectedHead !== null) {
        throw new CloudCasConflictError(headKey(m, lineageId));
      }
    }
    if (m.journal_shard) {
      const journalKey = journalHeadKey(m.namespace_id, m.space_id);
      const currentJournalObj = this.backend.get(journalKey);
      let currentJournalHead: string | null = null;
      if (currentJournalObj) {
        try {
          currentJournalHead = (JSON.parse(new TextDecoder().decode(currentJournalObj.bytes)) as { journal_head_id?: string }).journal_head_id ?? null;
        } catch {
          throw new CloudCasConflictError(journalKey);
        }
      }
      if (currentJournalHead !== m.expected_journal_head) throw new CloudCasConflictError(journalKey);
    }
    const intentSeq = this.backend.appendIfSeq(logId, next, textBytes(intent)).seq;

    // Publish is immutable no-replace. Identical re-publication is idempotent; different bytes fail closed.
    const publicationObjects = { ...bundle.objects };
    const manifestRel = `transactions/committed/${m.txn_id}.manifest.json`;
    const certRel = `transactions/committed/${m.txn_id}.finalized.json`;
    if (!publicationObjects[certRel]) {
      // cloud-native commit (no file-backed artifact bytes): synthesize the legacy pair.
      // file-backed migration input replicates source bytes verbatim — shape included —
      // so a post-consolidation wrapper cert must NOT sprout a separate manifest object
      // the source never carried (byte-for-byte round-trip doctrine, L8 bidirectional).
      publicationObjects[certRel] = textBytes(bundle.certificate);
      publicationObjects[manifestRel] ??= textBytes(m);
    }
    // migration-boundary extents (v2 ruling (C)): range-pinned shard entries live in
    // append-only segments which cannot replicate as single immutable objects — each
    // pinned RANGE replicates as an immutable extent object instead. Cloud-native commits
    // never produce segments, so this transform is migration-only by construction.
    for (const shard of [...m.shards, ...(m.journal_shard ? [m.journal_shard] : [])]) {
      if (typeof (shard as { byte_offset?: number }).byte_offset !== 'number') continue;
      const ranged = shard as unknown as { relative_path: string; byte_offset: number; byte_length: number };
      const source = publicationObjects[ranged.relative_path];
      if (!source) continue;
      delete publicationObjects[ranged.relative_path];
      const rangeBytes = source.slice(ranged.byte_offset, ranged.byte_offset + ranged.byte_length);
      const ext = extentObjectFor(ranged.relative_path, ranged.byte_offset, rangeBytes);
      publicationObjects[ext.key] = ext.bytes;
      // gap filler (xiaoc hard point): orphan bytes preceding this pin must travel too,
      // or a single crash holes the reassembly tiling and bars migration permanently.
      if (ranged.byte_offset > 0) {
        publicationObjects[extentGapKeyFor(ranged.relative_path, 0, ranged.byte_offset)] = source.slice(0, ranged.byte_offset);
      }
    }
    for (const [rel, bytes] of Object.entries(publicationObjects)) {
      const key = keyFor(m, rel);
      try {
        this.backend.putIfAbsent(key, bytes, sha256Hex(bytes));
      } catch (error) {
        if (!(error instanceof CloudObjectExistsError)) throw error;
        const existing = this.backend.get(key);
        if (!existing || sha256Hex(existing.bytes) !== sha256Hex(bytes)) throw error;
      }
    }
    this.hooks.afterPublish?.();
    const finalizeSeq = this.backend.appendIfSeq(logId, intentSeq + 1, textBytes({
      kind: 'finalize',
      txn_id: m.txn_id,
      manifest_hash: m.manifest_hash,
      certificate_sha256: canonicalSha256(bundle.certificate),
    })).seq;
    return { txn_id: m.txn_id, intent_seq: intentSeq, finalize_seq: finalizeSeq, state: 'finalized' };
  }

  /** Step 5: activate only after explicit finalize plus certificate/manifest/object closure validation. */
  activate(namespaceId: string, spaceId: string, txnId: string): {
    state: CloudDurabilityState;
    replication: Record<string, 'missing' | 'local_observed' | 'durable_replicated'>;
  } {
    const log = this.backend.readLog(logIdFor(namespaceId, spaceId));
    const parsedLog = log.map((e) => JSON.parse(new TextDecoder().decode(e.bytes)) as Record<string, unknown>);
    const finalize = parsedLog.find((e) => e.kind === 'finalize' && e.txn_id === txnId);
    if (!finalize) return { state: 'incomplete_closure', replication: {} };
    // xiaob 10r2-r4: activation is recorded in the log so that re-driving activation of an
    // already-activated (possibly superseded) transaction is an honest idempotent success
    // rather than a false CAS conflict — post-fix the chain can only advance through the txn
    // itself, so a recorded activation proves the commit decision held. Without the record a
    // crash-recovery re-drive of a superseded txn cannot be distinguished from a genuinely
    // lagging/conflicting activation, and the raw CAS throw lied about committed reality.
    const priorActivation = parsedLog.find((e) => e.kind === 'activation' && e.txn_id === txnId);
    if (priorActivation) {
      const replicationReplay: Record<string, 'missing' | 'local_observed' | 'durable_replicated'> = {};
      const probeReplay = this.bundleFromCloud(namespaceId, spaceId, txnId);
      if (probeReplay) {
        for (const rel of Object.keys(probeReplay.objects)) replicationReplay[rel] = this.replicationStateForRel(probeReplay.manifest, rel);
      }
      const allRep = Object.values(replicationReplay).length > 0 && Object.values(replicationReplay).every((st) => st === 'durable_replicated');
      return { state: allRep ? 'durable_replicated' : 'local_observed', replication: replicationReplay };
    }
    const probe = this.bundleFromCloud(namespaceId, spaceId, txnId);
    if (!probe) return { state: 'incomplete_closure', replication: {} };
    const requiredRels = [
      ...probe.manifest.shards.map((shard) => shard.relative_path),
      ...(probe.manifest.journal_shard ? [probe.manifest.journal_shard.relative_path] : []),
      ...probe.manifest.blobs.map((blob) => blob.relative_path),
    ];
    if (requiredRels.some((rel) => !probe.objects[rel])) return { state: 'incomplete_closure', replication: {} };
    try {
      this.prepareValidate(probe);
    } catch {
      return { state: 'untrusted_or_invalid', replication: {} };
    }
    if (!this.dependencyClosureComplete(probe)) return { state: 'incomplete_closure', replication: {} };
    const replication: Record<string, 'missing' | 'local_observed' | 'durable_replicated'> = {};
    for (const rel of Object.keys(probe.objects)) replication[rel] = this.replicationStateForRel(probe.manifest, rel);
    const incomplete = Object.values(replication).some((s) => s === 'missing');
    if (incomplete) return { state: 'incomplete_closure', replication };
    for (const [lineage, anchor] of this.anchorsInBundle(probe)) {
      const key = headKey(probe.manifest, lineage);
      const existing = this.backend.get(key);
      let currentHead: string | null = null;
      if (existing) {
        try {
          currentHead = (JSON.parse(new TextDecoder().decode(existing.bytes)) as { head_anchor_id?: string }).head_anchor_id ?? null;
        } catch {
          throw new CloudCasConflictError(key);
        }
      }
      const expectedParent = probe.manifest.expected_parent_heads[lineage] ?? null;
      const current = existing ? JSON.parse(new TextDecoder().decode(existing.bytes)) as { head_anchor_id?: string; txn_id?: string } : null;
      const idempotentReplay = current?.txn_id === txnId && current.head_anchor_id === anchor.anchor_id;
      if (!idempotentReplay && currentHead !== expectedParent) throw new CloudCasConflictError(key);
      const bytes = textBytes({ lineage_id: lineage, head_anchor_id: anchor.anchor_id, txn_id: txnId });
      if (!idempotentReplay) this.backend.cas(key, existing?.version ?? null, bytes);
      this.lineageHeads.set(`${namespaceId}/${spaceId}/${lineage}`, anchor.anchor_id);
    }
    if (probe.manifest.journal_shard) {
      const journalPinned = txnPinnedBytesFromObject(probe.objects[probe.manifest.journal_shard.relative_path], probe.manifest.journal_shard);
      if (!journalPinned) return { state: 'incomplete_closure', replication: {} };
      const journalEvents = new TextDecoder().decode(journalPinned)
        .trim().split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line) as JournalEventRecord);
      const lastJournal = journalEvents[journalEvents.length - 1];
      const journalKey = journalHeadKey(namespaceId, spaceId);
      const existingJournal = this.backend.get(journalKey);
      let currentJournalHead: string | null = null;
      let idempotentJournal = false;
      if (existingJournal) {
        try {
          const parsed = JSON.parse(new TextDecoder().decode(existingJournal.bytes)) as { journal_head_id?: string; txn_id?: string };
          currentJournalHead = parsed.journal_head_id ?? null;
          idempotentJournal = parsed.txn_id === txnId;
        } catch {
          throw new CloudCasConflictError(journalKey);
        }
      }
      if (!idempotentJournal && currentJournalHead !== probe.manifest.expected_journal_head) throw new CloudCasConflictError(journalKey);
      if (lastJournal && !idempotentJournal) {
        this.backend.cas(journalKey, existingJournal?.version ?? null, textBytes({ journal_head_id: lastJournal.journal_event_id, txn_id: txnId }));
      }
      if (lastJournal) this.journalHeads.set(`${namespaceId}/${spaceId}`, lastJournal.journal_event_id);
    }
    // Record the activation decision in the log AFTER all head CAS writes succeed, so a crash
    // before the record leaves activation re-drivable (head writes are idempotent replays) and
    // a crash after it is final. The record is what lets later re-drives and observers tell
    // committed-and-activated apart from committed-but-never-activated.
    const actLogId = logIdFor(namespaceId, spaceId);
    // L12 (symmetric binding): both profiles' activation records now carry the finalization
    // certificate hash, binding the decision record to the certified artifact it activates.
    // Honest asymmetry, documented rather than forced into false sameness: the online-consensus
    // record is appended under a quorum-issued certificate the backend verifies, while this
    // backend has no certificate concept — the record here is backed by the conditional-write
    // log itself (append authority IS the trust boundary in the shared-log model).
    this.backend.appendIfSeq(actLogId, this.backend.readLog(actLogId).length + 1, textBytes({
      kind: 'activation',
      txn_id: txnId,
      manifest_hash: probe.manifest.manifest_hash,
      certificate_sha256: canonicalSha256(probe.certificate),
      activated_anchor_ids: [...this.anchorsInBundle(probe)].map(([, a]) => a.anchor_id),
    }));
    this.activated.set(txnId, probe);
    const allReplicated = Object.values(replication).every((s) => s === 'durable_replicated');
    return { state: allReplicated ? 'durable_replicated' : 'local_observed', replication };
  }

  private closureFacts(bundle: CloudTransactionBundle): {
    anchors: Set<string>;
    journalEvents: Set<string>;
    artifactHashes: Set<string>;
    requiredInputDeps: InputDependencyManifest[];
  } {
    const facts = {
      anchors: new Set<string>(),
      journalEvents: new Set<string>(),
      artifactHashes: new Set<string>(),
      requiredInputDeps: [] as InputDependencyManifest[],
    };
    for (const shard of bundle.manifest.shards) {
      const bytes = bundle.objects[shard.relative_path];
      if (!bytes) continue;
      for (const line of new TextDecoder().decode(bytes).trim().split(/\r?\n/).filter(Boolean)) {
        const rec = JSON.parse(line) as EventRecord | ControlRecord;
        if ((rec.payload as { anchor?: LineageAnchor }).anchor?.anchor_id) {
          facts.anchors.add((rec.payload as { anchor: LineageAnchor }).anchor.anchor_id);
        }
        if (rec.kind === 'control' && rec.payload.type === 'core:input_dependency_manifest') {
          facts.requiredInputDeps.push((rec.payload as { manifest: InputDependencyManifest }).manifest);
        }
      }
    }
    if (bundle.manifest.journal_shard && bundle.objects[bundle.manifest.journal_shard.relative_path]) {
      for (const line of new TextDecoder().decode(bundle.objects[bundle.manifest.journal_shard.relative_path]).trim().split(/\r?\n/).filter(Boolean)) {
        facts.journalEvents.add((JSON.parse(line) as JournalEventRecord).journal_event_id);
      }
    }
    for (const entry of [...bundle.manifest.shards, ...(bundle.manifest.journal_shard ? [bundle.manifest.journal_shard] : [])]) facts.artifactHashes.add(entry.sha256);
    for (const blob of bundle.manifest.blobs) facts.artifactHashes.add(blob.manifest.sha256);
    return facts;
  }

  private dependencyClosureComplete(bundle: CloudTransactionBundle): boolean {
    const facts = this.closureFacts(bundle);
    for (const other of this.activated.values()) {
      if (other.manifest.namespace_id !== bundle.manifest.namespace_id || other.manifest.space_id !== bundle.manifest.space_id) continue;
      const otherFacts = this.closureFacts(other);
      for (const id of otherFacts.anchors) facts.anchors.add(id);
      for (const id of otherFacts.journalEvents) facts.journalEvents.add(id);
      for (const hash of otherFacts.artifactHashes) facts.artifactHashes.add(hash);
    }

    for (const shard of bundle.manifest.shards) {
      const bytes = bundle.objects[shard.relative_path];
      if (!bytes) return false;
      for (const line of new TextDecoder().decode(bytes).trim().split(/\r?\n/).filter(Boolean)) {
        const rec = JSON.parse(line) as EventRecord | ControlRecord;
        const anchor = (rec.payload as { anchor?: LineageAnchor }).anchor;
        if (anchor?.parents?.some((parent) => !facts.anchors.has(parent))) return false;
      }
    }
    if (bundle.manifest.journal_shard && bundle.objects[bundle.manifest.journal_shard.relative_path]) {
      for (const line of new TextDecoder().decode(bundle.objects[bundle.manifest.journal_shard.relative_path]).trim().split(/\r?\n/).filter(Boolean)) {
        const rec = JSON.parse(line) as JournalEventRecord;
        if (rec.causal_predecessors.some((pred) => !facts.journalEvents.has(pred))) return false;
      }
    }
    for (const inputDep of facts.requiredInputDeps) {
      for (const item of inputDep.items) {
        if (!item.required_for_recovery) continue;
        if (item.ref_type === 'anchor' && !facts.anchors.has(item.target_id)) return false;
        if (item.ref_type === 'journal_event' && !facts.journalEvents.has(item.target_id)) return false;
        if ((item.ref_type === 'blob' || item.ref_type === 'artifact') && !facts.artifactHashes.has(item.sha256)) return false;
      }
    }
    return true;
  }

  private prepareValidate(bundle: CloudTransactionBundle): void { validateTransactionArtifactBundle(bundle); }
  /**
   * Replication state of a relative artifact path, segment-aware (shard consolidation 2′):
   * range-pinned segment content replicates as immutable extent objects, so the segment
   * path itself has no direct object — its state is the weakest state of its extents
   * (missing anywhere means the range bytes are not durably replicated everywhere).
   */
  private replicationStateForRel(manifest: TransactionManifest, rel: string): 'missing' | 'local_observed' | 'durable_replicated' {
    const direct = this.backend.replicationState(keyFor(manifest, rel));
    if (direct !== 'missing') return direct;
    const prefix = `${keyFor(manifest, rel)}.extent_`;
    const extents = this.backend.list(prefix);
    if (extents.length === 0) return direct;
    let weakest: 'missing' | 'local_observed' | 'durable_replicated' = 'durable_replicated';
    for (const obj of extents) {
      const st = this.backend.replicationState(obj.key);
      if (st === 'missing') return 'missing';
      if (st === 'local_observed') weakest = 'local_observed';
    }
    return weakest;
  }

  private bundleFromCloud(namespaceId: string, spaceId: string, txnId: string): CloudTransactionBundle | null {
    const prefix = `spaces/${namespaceId}/${spaceId}/objects/`;
    const objects: Record<string, Uint8Array> = {};
    for (const obj of this.backend.list(prefix)) objects[obj.key.slice(prefix.length)] = obj.bytes;
    materializeSegmentObjects(objects);
    const mrel = `transactions/committed/${txnId}.manifest.json`;
    const crel = `transactions/committed/${txnId}.finalized.json`;
    if (!objects[crel]) return null;
    try {
      // dual-shape: post-consolidation txns embed the manifest in the cert wrapper file,
      // pre-consolidation artifacts ship the pair — both shapes persist forever in
      // immutable artifact closures, so reconstruction accepts either forever
      const certPayload = parseCertFilePayload(new TextDecoder().decode(objects[crel]));
      if (!certPayload.embeddedManifest && !objects[mrel]) return null;
      const manifest = certPayload.embeddedManifest ??
        (JSON.parse(new TextDecoder().decode(objects[mrel])) as TransactionManifest);
      const certificate = certPayload.cert;
      // Trust metadata is never read from the cloud. Activation supplies trusted keys out of band.
      const trustedKeys = this.trustedKeysForActivation;
      if (!trustedKeys) return null;
      return { manifest, certificate, objects, trustedKeys };
    } catch { return null; }
  }

  trustedKeysForActivation: readonly TrustedDeviceKey[] | undefined;
  setActivationTrustedKeys(keys: readonly TrustedDeviceKey[]): void { this.trustedKeysForActivation = keys; }

  private anchorsInBundle(bundle: CloudTransactionBundle): Array<[string, LineageAnchor]> {
    const out: Array<[string, LineageAnchor]> = [];
    for (const shard of bundle.manifest.shards) {
      // shard consolidation 2′: parse exactly this transaction's pinned bytes — the object
      // may be a reassembled segment carrying other transactions' records
      const pinned = txnPinnedBytesFromObject(bundle.objects[shard.relative_path], shard);
      if (!pinned) continue;
      const text = new TextDecoder().decode(pinned);
      for (const line of text.trim().split(/\r?\n/)) {
        const rec = JSON.parse(line) as LineageShardLine;
        if (rec.kind === 'control' && rec.payload.type === 'core:anchor' && shard.lineage_id) {
          out.push([shard.lineage_id, (rec.payload as { anchor: LineageAnchor }).anchor]);
        }
      }
    }
    return out;
  }

  isActivated(txnId: string): boolean {
    // xiaob 10r2-r5 probe: the memory map alone made the query restart-lying — post-restart a
    // committed+activated txn reported false. Activation records are the replicated truth;
    // memory is only a fast path.
    if (this.activated.has(txnId)) return true;
    let logIds: string[];
    try {
      logIds = this.backend.listLogIds();
    } catch {
      return false; // backend unavailable: cannot affirm activation — conservative false, never a lie
    }
    for (const id of logIds) {
      if (!id.endsWith('/control-log')) continue;
      for (const entry of this.backend.readLog(id)) {
        try {
          const parsed = JSON.parse(new TextDecoder().decode(entry.bytes)) as { kind?: string; txn_id?: string };
          if (parsed.kind === 'activation' && parsed.txn_id === txnId) return true;
        } catch { /* non-JSON entries are not activation records */ }
      }
    }
    return false;
  }

  getLineageHead(namespaceId: string, spaceId: string, lineageId: string): string | null {
    // L4 ledger: the query now carries its namespace/space dimensions — the pre-fix shape
    // scanned across ALL spaces and returned whatever matched the lineage suffix, so
    // identically-named lineages in different spaces (strm_main exists in every thread)
    // answered with an order-dependent foreign head. Exact scoping also collapses the
    // reconstruction to a single exact-key read instead of a full-store scan.
    const direct = this.lineageHeads.get(`${namespaceId}/${spaceId}/${lineageId}`);
    if (direct) return direct;
    // xiaoc 10r2-r5 probe: memory-only head queries lied post-restart — the head objects are
    // replicated truth in the cloud store, memory is a fast path only. Reconstruct on miss.
    try {
      const obj = this.backend.get(`spaces/${namespaceId}/${spaceId}/heads/${lineageId}`);
      if (!obj) return null;
      try {
        const parsed = JSON.parse(new TextDecoder().decode(obj.bytes)) as { head_anchor_id?: string };
        return parsed.head_anchor_id ?? null;
      } catch { return null; }
    } catch { /* backend unavailable: conservative null, never a lie about availability itself */ }
    return null;
  }
  getJournalHead(namespaceId: string, spaceId: string): string | null {
    // L4 ledger: exact-scoped like getLineageHead — see the rationale there.
    const direct = this.journalHeads.get(`${namespaceId}/${spaceId}`);
    if (direct) return direct;
    try {
      const obj = this.backend.get(journalHeadKey(namespaceId, spaceId));
      if (!obj) return null;
      try {
        const parsed = JSON.parse(new TextDecoder().decode(obj.bytes)) as { journal_head_id?: string };
        return parsed.journal_head_id ?? null;
      } catch { return null; }
    } catch { /* backend unavailable: conservative null */ }
    return null;
  }
  getAnchor(anchorId: string): LineageAnchor | null {
    const fromLines = (lines: string[]): LineageAnchor | null => {
      for (const line of lines) {
        try {
          const rec = JSON.parse(line) as LineageShardLine;
          if (rec.kind === 'control' && rec.payload.type === 'core:anchor') {
            const anchor = (rec.payload as { anchor: LineageAnchor }).anchor;
            if (anchor.anchor_id === anchorId) return anchor;
          }
        } catch { /* malformed lines are not anchors */ }
      }
      return null;
    };
    for (const bundle of this.activated.values()) {
      for (const shard of bundle.manifest.shards) {
        const hit = fromLines(new TextDecoder().decode(bundle.objects[shard.relative_path]).trim().split(/\r?\n/));
        if (hit) return hit;
      }
    }
    // post-restart reconstruction: shards are immutable replicated objects — scan the store
    try {
      for (const obj of this.backend.list('spaces/')) {
        if (!obj.key.includes('/history/committed/')) continue;
        // shard consolidation 2′: extent objects carry whole-transaction JSONL line sets
        if (!obj.key.endsWith('.jsonl') && !/\.extent_\d+$/.test(obj.key)) continue;
        const hit = fromLines(new TextDecoder().decode(obj.bytes).trim().split(/\r?\n/));
        if (hit) return hit;
      }
    } catch { /* backend unavailable: conservative null */ }
    return null;
  }
  // L5 ledger: cache-only query surface — memory-of-activated-bundles only, no replicated
  // reconstruction. Consumers are currently test-only; see docs/profile-operations-notes.md.
  readShardLines(relativePath: string): LineageShardLine[] {
    for (const bundle of this.activated.values()) {
      const bytes = bundle.objects[relativePath];
      if (bytes) return new TextDecoder().decode(bytes).trim().split(/\r?\n/).filter(Boolean).map((l) => JSON.parse(l) as LineageShardLine);
    }
    return [];
  }
  readBlob(sha256: string): { bytes: Uint8Array; manifest?: BlobManifestEntry } | null {
    for (const bundle of this.activated.values()) {
      for (const blob of bundle.manifest.blobs) if (blob.manifest.sha256 === sha256) return { bytes: bundle.objects[blob.relative_path], manifest: blob.manifest };
    }
    return null;
  }
  listJournalEvents(spaceId: string): JournalEventRecord[] {
    const events: JournalEventRecord[] = [];
    for (const bundle of this.activated.values()) {
      if (bundle.manifest.space_id !== spaceId || !bundle.manifest.journal_shard) continue;
      for (const line of new TextDecoder().decode(bundle.objects[bundle.manifest.journal_shard.relative_path]).trim().split(/\r?\n/)) {
        events.push(JSON.parse(line) as JournalEventRecord);
      }
    }
    return events;
  }
  collectSyncableWhitelist(spaceId: string): SyncPackageDescriptor {
    const manifests = [...this.activated.values()].filter((b) => b.manifest.space_id === spaceId).map((b) => b.manifest);
    const certificates = [...this.activated.values()].filter((b) => b.manifest.space_id === spaceId).map((b) => b.certificate);
    return { manifests, certificates, approvedBlobHashes: manifests.flatMap((m) => m.blobs.filter((b) => b.manifest.sync_policy === 'approved').map((b) => b.manifest.sha256)), excludedLocalOnlyHashes: [] };
  }

  getHonestState(namespaceId: string, spaceId: string): {
    backend: 'reachable' | 'unavailable';
    activated_txn_count: number;
    objects: Record<string, 'missing' | 'local_observed' | 'durable_replicated'>;
  } {
    let backendState: 'reachable' | 'unavailable' = 'reachable';
    let objects: Record<string, 'missing' | 'local_observed' | 'durable_replicated'> = {};
    try {
      for (const obj of this.backend.list(`spaces/${namespaceId}/${spaceId}/objects/`)) objects[obj.key] = this.backend.replicationState(obj.key);
    } catch {
      backendState = 'unavailable';
      objects = {};
    }
    return {
      backend: backendState,
      activated_txn_count: [...this.activated.values()].filter((bundle) => bundle.manifest.namespace_id === namespaceId && bundle.manifest.space_id === spaceId).length,
      objects,
    };
  }

  /** Unlinked published objects are garbage; linked closure objects are never collected. */
  gcOrphans(namespaceId: string, spaceId: string): string[] {
    const prefix = `spaces/${namespaceId}/${spaceId}/objects/`;
    const log = this.backend.readLog(logIdFor(namespaceId, spaceId));
    const finalized = new Set(
      log.map((e) => JSON.parse(new TextDecoder().decode(e.bytes)) as Record<string, unknown>)
        .filter((e) => e.kind === 'finalize')
        .map((e) => String(e.txn_id)),
    );
    const linkedRel = new Set<string>();
    for (const txnId of finalized) {
      const mrel = `transactions/committed/${txnId}.manifest.json`;
      const crel2 = `transactions/committed/${txnId}.finalized.json`;
      // dual-shape: post-consolidation txns carry the manifest embedded in the cert wrapper —
      // keying linkage off the separate manifest object alone would treat every
      // post-consolidation artifact as unlinked and collect the entire committed history
      const certObj = this.backend.get(`${prefix}${crel2}`);
      const manifestObj = this.backend.get(`${prefix}${mrel}`);
      if (!certObj && !manifestObj) continue;
      try {
        let manifest: TransactionManifest | null = null;
        if (certObj) {
          const payload = parseCertFilePayload(new TextDecoder().decode(certObj.bytes));
          manifest = payload.embeddedManifest;
        }
        if (!manifest && manifestObj) {
          manifest = JSON.parse(new TextDecoder().decode(manifestObj.bytes)) as TransactionManifest;
        }
        if (!manifest) continue;
        if (manifestObj) linkedRel.add(mrel);
        linkedRel.add(crel2);
        // GC linkage is extent-aware (xiaoc migration-extent ruling hard point 3): a
        // range-pinned shard's live objects are its extent keys, not the segment path —
        // keying linkage off the segment path alone would collect every migrated segment
        // artifact as garbage (same hole shape as the shard3 cert-wrapper GC miss).
        const linkShard = (shard: { relative_path: string; byte_offset?: number }) => {
          if (typeof shard.byte_offset === 'number') {
            linkedRel.add(extentKeyFor(shard.relative_path, shard.byte_offset));
          } else {
            linkedRel.add(shard.relative_path);
          }
        };
        for (const shard of manifest.shards) linkShard(shard);
        if (manifest.journal_shard) linkShard(manifest.journal_shard);
        for (const blob of manifest.blobs) linkedRel.add(blob.relative_path);
      } catch {
        // Corrupt manifests are not evidence of linkage; their objects remain collectible.
      }
    }
    // gap fillers travel with their segment: any live pin on a segment retains every
    // filler for that segment — collecting them would hole the reassembly tiling exactly
    // like collecting the pins themselves.
    const liveSegPaths = new Set<string>();
    for (const rel of linkedRel) {
      const parsed = parseExtentKey(rel);
      if (parsed) liveSegPaths.add(parsed.segPath);
    }
    const removed: string[] = [];
    for (const obj of this.backend.list(prefix)) {
      const rel = obj.key.slice(prefix.length);
      const gap = parseExtentGapKey(rel);
      if (gap && liveSegPaths.has(gap.segPath)) continue;
      if (!linkedRel.has(rel) && this.backend.delete(obj.key)) removed.push(obj.key);
    }
    return removed;
  }

}

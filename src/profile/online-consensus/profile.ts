import { canonicalJson, canonicalSha256 } from '../../core/canonical.js';
import type { JournalEventRecord, LineageAnchor, LineageShardLine, TrustedDeviceKey } from '../../core/types.js';
import type { StoragePort } from '../../core/ports.js';
import { CloudCasConflictError } from '../shared-log-cloud-object/backend.js';
import { validateTransactionArtifactBundle, type CloudTransactionBundle } from '../shared-log-cloud-object/profile.js';
import { MemoryQuorumBackend, QuorumCertificateError, QuorumConflictError, QuorumUnavailableError, type QuorumCertificate, type QuorumRead } from './backend.js';
import { parseCertFilePayload } from '../local-offline/committed-cert.js';
import { extentGapKeyFor, extentObjectFor, materializeSegmentObjects, txnPinnedBytesFromObject } from '../local-offline/segments.js';

export type ConsensusTransactionBundle = CloudTransactionBundle;
export type OnlineConsensusState = 'active_committed' | 'provisional' | 'certified_pending_publish' | 'incomplete_closure' | 'untrusted_or_invalid' | 'quorum_unavailable' | 'stale_read';

export const ONLINE_CONSENSUS_PACELC = {
  monotonic: 'monotonic records may merge asynchronously; quorum order is not used as causal order',
  certified: 'certified writes require a threshold-signed quorum certificate before commit intent and publication',
  provisional: 'provisional/compensable state may be visible only while its declared partition policy permits it',
  escrow: 'pre-split escrow may proceed within quota; exhaustion requires a new certified quorum decision',
  sync: 'sync latency tier waits for certificate and quorum replication before activation',
  async_bounded: 'async_bounded is an orthogonal latency tier and never converts a certified type into pre-certificate active state',
} as const;

function textBytes(value: unknown): Uint8Array { return new TextEncoder().encode(`${canonicalJson(value)}\n`); }
function objectKey(namespaceId: string, spaceId: string, rel: string): string { return `spaces/${namespaceId}/${spaceId}/objects/${rel}`; }
function headKey(namespaceId: string, spaceId: string, lineageId: string): string { return `spaces/${namespaceId}/${spaceId}/heads/${lineageId}`; }
function journalHeadKey(namespaceId: string, spaceId: string): string { return `spaces/${namespaceId}/${spaceId}/heads/__journal__`; }
function logId(namespaceId: string, spaceId: string): string { return `spaces/${namespaceId}/${spaceId}/consensus-log`; }

/** Online-Consensus Profile. Safety is threshold-signed quorum certificates; leader lease only optimizes proposal. */
// L4 ledger: multi-space profile — head queries carry explicit dimensions, only getAnchor
// (content-addressed, space-agnostic) conforms to the single-space port shape.
export class OnlineConsensusProfile implements Pick<StoragePort, 'getAnchor'> {
  private activated = new Map<string, ConsensusTransactionBundle>();
  private certificates = new Map<string, QuorumCertificate>();
  private lineageHeads = new Map<string, string>();
  private journalHeads = new Map<string, string>();
  trustedKeysForActivation: readonly TrustedDeviceKey[] | undefined;

  constructor(public readonly backend: MemoryQuorumBackend) {}
  setActivationTrustedKeys(keys: readonly TrustedDeviceKey[]): void { this.trustedKeysForActivation = keys; }

  submitTransaction(bundle: ConsensusTransactionBundle): { txn_id: string; certificate: QuorumCertificate; intent_seq: number; finalize_seq: number } {
    validateTransactionArtifactBundle(bundle);
    const m = bundle.manifest;
    const log = logId(m.namespace_id, m.space_id);
    // xiaob 10r2-r2 probe: precondition gates without an idempotency short-circuit kill
    // exactly-once semantics — a crash-recovery/network retry of the SAME transaction was
    // rejected as a conflict both pre-activation (its own first intent read as a claimed
    // position) and post-activation (the head has moved past it). Retries are the normal
    // flow of distributed commit, not an edge case: after a submit whose outcome is unknown
    // the client must retry. The retry is recognized by txn identity, not position:
    // same txn_id + same manifest_hash in the log = the original commit succeeded, return
    // its certificate and sequence positions idempotently; same txn_id + different hash =
    // genuine conflicting evidence under one identity, which is never idempotent.
    const parsedLog = this.backend.readLog(log).value.map((bytes) => {
      try {
        return JSON.parse(new TextDecoder().decode(bytes)) as {
          kind?: string; txn_id?: string; manifest_hash?: string;
          expected_parent_heads?: Record<string, string | null>; expected_journal_head?: string | null;
          quorum_certificate?: QuorumCertificate;
        };
      } catch { return {}; }
    });
    const priorIntentIndex = parsedLog.findIndex((entry) => entry.kind === 'commit_intent' && entry.txn_id === m.txn_id);
    if (priorIntentIndex >= 0) {
      const priorIntent = parsedLog[priorIntentIndex];
      if (priorIntent.manifest_hash !== m.manifest_hash) {
        throw new QuorumConflictError(
          `txn ${m.txn_id} already certified with manifest ${priorIntent.manifest_hash} but retry carries ${m.manifest_hash} — same identity with different content is conflict evidence, never a retry`,
        );
      }
      const priorFinalizeIndex = parsedLog.findIndex((entry, idx) => idx > priorIntentIndex && entry.kind === 'finalize' && entry.txn_id === m.txn_id);
      if (priorFinalizeIndex >= 0 && priorIntent.quorum_certificate) {
        return { txn_id: m.txn_id, certificate: priorIntent.quorum_certificate, intent_seq: priorIntentIndex + 1, finalize_seq: priorFinalizeIndex + 1 };
      }
    }
    // xiaoc 10r2-r1 probe: certification without precondition validation certifies conflicts.
    // Two divergent continuations of the same head were BOTH quorum-certified and appended;
    // whichever activated first won and the loser was certified-but-permanently-unactivatable —
    // yet certification IS the commit decision in this profile, so a certified transaction
    // that can never commit breaks certified-as-commit semantics. Preconditions must hold at
    // certification time: the expected lineage/journal heads are checked against the replicated
    // state before the quorum is even asked, exactly like the shared-log profile's intent gate.
    // Positions already claimed by pending intents count too: head objects only move at
    // activation, so without this a pipeline of two divergent submits (neither yet
    // activated) both pass the strict head check. Scanning the replicated log makes the
    // claim visible at certification time. Serialization consequence (honest, documented):
    // a continuation can only certify after its predecessor has activated — consensus
    // state-machine application order, not a pipeline.
    const intentEntries = parsedLog.filter((entry) => entry.kind === 'commit_intent');
    for (const [lineageId, expectedHead] of Object.entries(m.expected_parent_heads)) {
      const key = headKey(m.namespace_id, m.space_id, lineageId);
      const read = this.backend.readObject(key);
      const current = read.value
        ? (JSON.parse(new TextDecoder().decode(read.value)) as { head_anchor_id?: string }).head_anchor_id ?? null
        : null;
      if (current !== expectedHead) {
        throw new QuorumConflictError(
          `certification precondition failed on ${lineageId}: expected parent head ${expectedHead} but replicated head is ${current} — a conflict must be rejected before certification, not after`,
        );
      }
      const alreadyClaimed = intentEntries.some((entry) => entry.expected_parent_heads?.[lineageId] === expectedHead);
      if (alreadyClaimed) {
        throw new QuorumConflictError(
          `certification precondition failed on ${lineageId}: head position ${expectedHead} is already claimed by a pending certified intent — divergent continuations must never both certify`,
        );
      }
    }
    if (m.journal_shard) {
      const key = journalHeadKey(m.namespace_id, m.space_id);
      const read = this.backend.readObject(key);
      const current = read.value
        ? (JSON.parse(new TextDecoder().decode(read.value)) as { journal_head_id?: string }).journal_head_id ?? null
        : null;
      if (current !== (m.expected_journal_head ?? null)) {
        throw new QuorumConflictError(
          `certification precondition failed on journal head: expected ${m.expected_journal_head ?? null} but replicated head is ${current}`,
        );
      }
      const journalClaimed = intentEntries.some((entry) => entry.expected_journal_head !== undefined && entry.expected_journal_head === (m.expected_journal_head ?? null));
      if (journalClaimed) {
        throw new QuorumConflictError(
          `certification precondition failed on journal head: position ${m.expected_journal_head ?? null} is already claimed by a pending certified intent`,
        );
      }
    }
    const subject = {
      kind: 'consensus_commit_intent',
      txn_id: m.txn_id,
      namespace_id: m.namespace_id,
      space_id: m.space_id,
      manifest_hash: m.manifest_hash,
      expected_parent_heads: m.expected_parent_heads,
      expected_journal_head: m.expected_journal_head,
      resource_epoch_claims: bundle.resource_epoch_claims ?? [],
      fencing_epoch: bundle.certificate.commit_intent_proof.fencing_epoch,
    };
    const cert = this.backend.requestCertificate(subject, this.backend.getLeaderLease());
    if (!this.backend.verifyCertificate(cert, subject)) throw new QuorumCertificateError();
    const intentEntry = { ...subject, kind: 'commit_intent' as const, quorum_certificate: cert };
    const nextSeq = this.backend.readLog(log).value.length + 1;
    const intent = this.backend.appendIfSeq(log, nextSeq, textBytes(intentEntry), cert);
    // migration-boundary extents (v2 ruling (C)): range-pinned shard entries live in
    // append-only segments, which cannot replicate as single immutable objects. The
    // replication boundary stores each pinned RANGE as an immutable extent object
    // (idempotent by putIfAbsent — a conflict means already migrated, bytes identical).
    // Legacy whole-file entries replicate as-is. Cloud-native commits never produce
    // segments, so this branch is migration-only by construction.
    const replicateShardObject = (shard: { relative_path: string; byte_offset?: number; byte_length?: number }) => {
      const source = bundle.objects[shard.relative_path];
      if (!source) throw new QuorumConflictError(`missing shard object bytes for ${shard.relative_path}`);
      if (typeof shard.byte_offset === 'number' && typeof shard.byte_length === 'number') {
        const rangeBytes = source.slice(shard.byte_offset, shard.byte_offset + shard.byte_length);
        const ext = extentObjectFor(shard.relative_path, shard.byte_offset, rangeBytes);
        this.backend.putIfAbsent(objectKey(m.namespace_id, m.space_id, ext.key), ext.bytes, cert);
        // gap filler (xiaoc hard point): orphan bytes before this pin would otherwise hole
        // the reassembly tiling — one crash would permanently bar cloud migration. The
        // filler honestly carries the full preceding bytes; overlaps with other pins/fillers
        // are byte-consistent by construction (same append-only source) and reassembly is
        // overlap-tolerant.
        if (shard.byte_offset > 0) {
          const filler = source.slice(0, shard.byte_offset);
          const gapKey = extentGapKeyFor(shard.relative_path, 0, shard.byte_offset);
          this.backend.putIfAbsent(objectKey(m.namespace_id, m.space_id, gapKey), filler, cert);
        }
      } else {
        this.backend.putIfAbsent(objectKey(m.namespace_id, m.space_id, shard.relative_path), source, cert);
      }
    };
    for (const shard of m.shards) replicateShardObject(shard);
    if (m.journal_shard) replicateShardObject(m.journal_shard);
    for (const blob of m.blobs) this.backend.putIfAbsent(objectKey(m.namespace_id, m.space_id, blob.relative_path), bundle.objects[blob.relative_path], cert);
    const certRelPath = `transactions/committed/${m.txn_id}.finalized.json`;
    const manifestRelPath = `transactions/committed/${m.txn_id}.manifest.json`;
    if (bundle.objects[certRelPath]) {
      // file-backed migration input: replicate the exact artifact bytes, shape included —
      // never synthesize a separate manifest the post-consolidation source never carried
      this.backend.putIfAbsent(objectKey(m.namespace_id, m.space_id, certRelPath), bundle.objects[certRelPath], cert);
      if (bundle.objects[manifestRelPath]) {
        this.backend.putIfAbsent(objectKey(m.namespace_id, m.space_id, manifestRelPath), bundle.objects[manifestRelPath], cert);
      }
    } else {
      // cloud-native commit: synthesize the legacy pair
      this.backend.putIfAbsent(objectKey(m.namespace_id, m.space_id, manifestRelPath), textBytes(m), cert);
      this.backend.putIfAbsent(objectKey(m.namespace_id, m.space_id, certRelPath), textBytes(bundle.certificate), cert);
    }
    const finalizeEntry = {
      kind: 'finalize', txn_id: m.txn_id, manifest_hash: m.manifest_hash,
      certificate_sha256: canonicalSha256(bundle.certificate), quorum_certificate_hash: this.backend.certificateHash(cert),
    };
    const finalize = this.backend.appendIfSeq(log, intent.seq + 1, textBytes(finalizeEntry), cert);
    this.certificates.set(m.txn_id, cert);
    return { txn_id: m.txn_id, certificate: cert, intent_seq: intent.seq, finalize_seq: finalize.seq };
  }

  activate(namespaceId: string, spaceId: string, txnId: string): { state: OnlineConsensusState; stale_read: boolean; as_of_certificate?: string } {
    if (!this.backend.quorumAvailable()) return { state: 'quorum_unavailable', stale_read: true };
    const logEntries = this.backend.readLog(logId(namespaceId, spaceId)).value.map((bytes) => {
      try { return JSON.parse(new TextDecoder().decode(bytes)) as { kind?: string; txn_id?: string; quorum_certificate?: QuorumCertificate }; } catch { return {}; }
    });
    const intentIndex = logEntries.findIndex((entry) => entry.kind === 'commit_intent' && entry.txn_id === txnId);
    const finalizeIndex = logEntries.findIndex((entry) => entry.kind === 'finalize' && entry.txn_id === txnId);
    if (intentIndex < 0 || finalizeIndex <= intentIndex) return { state: 'incomplete_closure', stale_read: false };
    // xiaoc 10r2-r4 probe (mirrors xiaob's shared-log finding, same family): re-driving
    // activation of an already-activated superseded txn escaped as a raw CloudCasConflictError
    // even though the activation is committed history, and worse — the certificate feeding
    // every head CAS lived only in the in-memory submit-time map, so activating anything
    // after a profile restart crashed with a bare TypeError. Both are fixed together:
    // activation is recorded in the log (re-drive short-circuits honestly, and the chain can
    // only advance through the txn itself so a recorded activation proves the decision held),
    // and the certificate is sourced from the log's own intent entry, which is quorum-signed
    // replicated state — restart-safe by construction.
    const priorActivation = logEntries.find((entry) => entry.kind === 'activation' && entry.txn_id === txnId);
    if (priorActivation) return { state: 'active_committed', stale_read: false };
    const intentCertificate = logEntries[intentIndex]?.quorum_certificate;
    if (!intentCertificate) return { state: 'untrusted_or_invalid', stale_read: false };
    const probe = this.bundleFromQuorum(namespaceId, spaceId, txnId);
    if (!probe) return { state: 'incomplete_closure', stale_read: false };
    try { validateTransactionArtifactBundle(probe); } catch { return { state: 'untrusted_or_invalid', stale_read: false }; }
    for (const [lineageId, anchor] of this.anchorsInBundle(probe)) {
      const key = headKey(namespaceId, spaceId, lineageId);
      const read = this.backend.readObject(key);
      const current = read.value ? JSON.parse(new TextDecoder().decode(read.value)) as { head_anchor_id?: string; txn_id?: string } : null;
      const expected = probe.manifest.expected_parent_heads[lineageId] ?? null;
      const idempotent = current?.txn_id === txnId && current.head_anchor_id === anchor.anchor_id;
      if (!idempotent && (current?.head_anchor_id ?? null) !== expected) throw new CloudCasConflictError(key);
      if (!idempotent) this.backend.casObject(key, read.value ?? null, textBytes({ lineage_id: lineageId, head_anchor_id: anchor.anchor_id, txn_id: txnId }), intentCertificate);
      this.lineageHeads.set(`${namespaceId}/${spaceId}/${lineageId}`, anchor.anchor_id);
    }
    if (probe.manifest.journal_shard) {
      const journalKey = journalHeadKey(namespaceId, spaceId);
      const journalRaw = probe.objects[probe.manifest.journal_shard.relative_path];
      const journalBytes = journalRaw ? txnPinnedBytesFromObject(journalRaw, probe.manifest.journal_shard) : null;
      if (!journalBytes) return { state: 'incomplete_closure', stale_read: true };
      const events = new TextDecoder().decode(journalBytes).trim().split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line) as JournalEventRecord);
      const last = events[events.length - 1];
      const read = this.backend.readObject(journalKey);
      const current = read.value ? JSON.parse(new TextDecoder().decode(read.value)) as { journal_head_id?: string; txn_id?: string } : null;
      const idempotent = current?.txn_id === txnId;
      if (!idempotent && (current?.journal_head_id ?? null) !== probe.manifest.expected_journal_head) throw new CloudCasConflictError(journalKey);
      if (last && !idempotent) this.backend.casObject(journalKey, read.value ?? null, textBytes({ journal_head_id: last.journal_event_id, txn_id: txnId }), intentCertificate);
      if (last) this.journalHeads.set(`${namespaceId}/${spaceId}`, last.journal_event_id);
    }
    // Record the activation decision in the log AFTER all head CAS writes succeed, so a crash
    // before the record leaves activation re-drivable (head writes are idempotent replays) and
    // a crash after it is final — same crash semantics as the shared-log profile's record.
    const actLog = logId(namespaceId, spaceId);
    // L12: certificate_sha256 binds the record to the certified artifact (see the mirrored
    // note in the shared-log profile for the documented backing asymmetry).
    this.backend.appendIfSeq(actLog, this.backend.readLog(actLog).value.length + 1, textBytes({
      kind: 'activation',
      txn_id: txnId,
      manifest_hash: probe.manifest.manifest_hash,
      certificate_sha256: canonicalSha256(probe.certificate),
      activated_anchor_ids: [...this.anchorsInBundle(probe)].map(([, a]) => a.anchor_id),
    }), intentCertificate);
    this.activated.set(txnId, probe);
    return { state: 'active_committed', stale_read: false };
  }

  readSnapshot(namespaceId: string, spaceId: string): QuorumRead<{ keys: string[]; activated_txn_count: number }> {
    const listed = this.backend.listObjects(`spaces/${namespaceId}/${spaceId}/objects/`);
    return {
      ...listed,
      value: {
        keys: listed.value.map((row) => row.key),
        activated_txn_count: this.backend.readLog(logId(namespaceId, spaceId)).value
          .map((bytes) => { try { return JSON.parse(new TextDecoder().decode(bytes)) as { kind?: string }; } catch { return null; } })
          .filter((entry) => entry?.kind === 'activation').length,
      },
    };
  }

  private bundleFromQuorum(namespaceId: string, spaceId: string, txnId: string): ConsensusTransactionBundle | null {
    if (!this.trustedKeysForActivation) return null;
    const prefix = objectKey(namespaceId, spaceId, '');
    const listed = this.backend.listObjects(prefix);
    const objects: Record<string, Uint8Array> = {};
    for (const row of listed.value) objects[row.key.slice(prefix.length)] = row.bytes;
    materializeSegmentObjects(objects);
    const manifestRel = `transactions/committed/${txnId}.manifest.json`;
    const certRel = `transactions/committed/${txnId}.finalized.json`;
    if (!objects[certRel]) return null;
    try {
      // dual-shape — see the mirrored note in the shared-log profile's bundleFromCloud
      const certPayload = parseCertFilePayload(new TextDecoder().decode(objects[certRel]));
      if (!certPayload.embeddedManifest && !objects[manifestRel]) return null;
      return {
        manifest: certPayload.embeddedManifest ?? JSON.parse(new TextDecoder().decode(objects[manifestRel])),
        certificate: certPayload.cert,
        objects,
        trustedKeys: this.trustedKeysForActivation,
      } as ConsensusTransactionBundle;
    } catch { return null; }
  }

  private anchorsInBundle(bundle: ConsensusTransactionBundle): Array<[string, LineageAnchor]> {
    const out: Array<[string, LineageAnchor]> = [];
    for (const shard of bundle.manifest.shards) {
      const rawBytes = bundle.objects[shard.relative_path];
      if (!rawBytes) continue;
      // shard consolidation 2′: parse exactly this transaction's pinned bytes — the object
      // may be a reassembled segment carrying other transactions' records
      const bytes = txnPinnedBytesFromObject(rawBytes, shard);
      if (!bytes) continue;
      for (const line of new TextDecoder().decode(bytes).trim().split(/\r?\n/).filter(Boolean)) {
        const rec = JSON.parse(line) as LineageShardLine;
        if (rec.kind === 'control' && rec.payload.type === 'core:anchor' && shard.lineage_id) {
          out.push([shard.lineage_id, (rec.payload as { anchor: LineageAnchor }).anchor]);
        }
      }
    }
    return out;
  }

  isActivated(txnId: string): boolean {
    // xiaob 10r2-r5 probe: memory-only query lied post-restart; activation records in the
    // replicated quorum log are the truth, memory is a fast path.
    if (this.activated.has(txnId)) return true;
    let logIds: string[];
    try {
      logIds = this.backend.listLogIds();
    } catch {
      return false; // backend unavailable: cannot affirm activation — conservative false, never a lie
    }
    for (const id of logIds) {
      if (!id.endsWith('/consensus-log')) continue;
      // L6: indexed lookup instead of full-log scan — same access shape a production backend offers
      if (this.backend.findLogEntries(id, 'activation', txnId).length > 0) return true;
    }
    return false;
  }
  getLineageHead(namespaceId: string, spaceId: string, lineageId: string): string | null {
    // L4 ledger: exact-scoped query — pre-fix cross-space suffix matching returned
    // order-dependent foreign heads for identically-named lineages (see shared-log twin).
    const direct = this.lineageHeads.get(`${namespaceId}/${spaceId}/${lineageId}`);
    if (direct) return direct;
    // xiaoc 10r2-r5 probe: memory-lie class — reconstruct from replicated head objects on miss.
    try {
      const read = this.backend.readObject(headKey(namespaceId, spaceId, lineageId));
      if (!read.value) return null;
      try {
        const parsed = JSON.parse(new TextDecoder().decode(read.value)) as { head_anchor_id?: string };
        return parsed.head_anchor_id ?? null;
      } catch { return null; }
    } catch { /* quorum unavailable: conservative null */ }
    return null;
  }
  getJournalHead(namespaceId: string, spaceId: string): string | null {
    // L4 ledger: exact-scoped like getLineageHead — see the rationale there.
    const direct = this.journalHeads.get(`${namespaceId}/${spaceId}`);
    if (direct) return direct;
    try {
      const read = this.backend.readObject(journalHeadKey(namespaceId, spaceId));
      if (!read.value) return null;
      try {
        const parsed = JSON.parse(new TextDecoder().decode(read.value)) as { journal_head_id?: string };
        return parsed.journal_head_id ?? null;
      } catch { return null; }
    } catch { /* quorum unavailable: conservative null */ }
    return null;
  }
  getAnchor(anchorId: string): LineageAnchor | null {
    const fromBytes = (bytes: Uint8Array): LineageAnchor | null => {
      for (const line of new TextDecoder().decode(bytes).trim().split(/\r?\n/).filter(Boolean)) {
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
        const bytes = bundle.objects[shard.relative_path];
        if (!bytes) continue;
        const hit = fromBytes(bytes);
        if (hit) return hit;
      }
    }
    // post-restart reconstruction: shards are immutable replicated objects — scan the store
    try {
      for (const row of this.backend.listObjects('spaces/').value) {
        // shard consolidation 2′: migrated segment content lives in extent objects
        // (`.extent_<offset>`), each carrying whole-transaction JSONL line sets — lines
        // never span extents, so scanning them is as sound as scanning whole shards.
        if (!row.key.includes('/history/committed/')) continue;
        if (!row.key.endsWith('.jsonl') && !/\.extent_\d+$/.test(row.key)) continue;
        const hit = fromBytes(row.bytes);
        if (hit) return hit;
      }
    } catch { /* quorum unavailable: conservative null */ }
    return null;
  }
}

import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

import { HotPathSequencer, verifyProofBlobDeep, type MicroTransition } from '../../core/batch-attestation.js';
import { certBindsManifest, readCommittedCert, readCommittedManifest } from '../local-offline/committed-cert.js';
import { readSegmentRange } from '../local-offline/segments.js';
import { loadTrustedDeviceKeys, verifyCommitIntentProofSignature } from '../local-offline/crypto-keys.js';

/**
 * Hot-path session recovery — the production wiring of the epoch_batch machinery's
 * crash-recovery semantics (xiaob 10r deterministic/hot-path implementation item).
 *
 * A session is process-scoped by design: pending micro-transitions are never durable,
 * because uncovered intermediate states are never recoverable facts — the honest tail
 * loss IS the design. Recovery therefore means exactly one thing: the next session
 * resumes strictly after the end_tick of the latest committed certificate for the
 * scope, so re-produced transitions are regeneration rather than fork. Opening scans
 * the space's committed lineage shards for `core:epoch_batch_certificate` control
 * records carrying the scope.
 */
export function recoverCommittedCheckpointTick(
  committedRoot: string,
  resourceScope: string,
  trustDomainId: string,
): { end_tick: number; certificate_count: number } {
  let endTick = -1;
  let count = 0;
  if (!fs.existsSync(committedRoot)) return { end_tick: endTick, certificate_count: count };
  // xiaoc 5r-r5 probe (watermark poisoning): this scan feeds the resume waterline, so a
  // certificate line here is not mere grading input — it decides which future transitions
  // are legal. A hand-crafted or foreign-domain shard line (sync import is a byte copy,
  // and appended forgery rides legitimate shard files) could jump the waterline arbitrarily
  // and permanently reject honest transitions as sequencing faults. The credit bar is the
  // same chain the coverage scan uses (txn-engine filterCreditableCoverageIds — twin logic
  // mirrored here because cross-profile imports are worse than duplication):
  //   1. the line's commit_txn_id must reference a cert-finalized transaction;
  //   2. the shard file bytes must hash-match that very transaction's manifest;
  //   3. the proof blob must exist, hash-pin, and deep-verify;
  //   4. blob identity (trust domain / scope / tick range) must exactly equal the
  //      certificate's claims — and the trust domain must be THIS sequencer's domain,
  //      since cross-domain ordering never exists by design.
  const spaceRootDir = path.dirname(path.dirname(committedRoot));
  const txnsCommittedDir = path.join(spaceRootDir, 'transactions', 'committed');
  const finalizedTxnIds = new Set<string>();
  try {
    for (const f of fs.readdirSync(txnsCommittedDir)) {
      if (f.endsWith('.finalized.json')) finalizedTxnIds.add(f.slice(0, -'.finalized.json'.length));
    }
  } catch { return { end_tick: endTick, certificate_count: count }; }
  // twin of the txn-engine coverage scan — same xiaoc shard3-review binding requirement:
  // the waterline is a scan-time trust effect (it decides what a resumed session treats
  // as committed), so the manifest must prove it is the cert-pinned one before any
  // hash-match credit is granted. shard consolidation 2′: range-aware — a certificate
  // line earns waterline credit only when its own byte span lies inside the pinned
  // range of the claiming transaction; orphan/foreign bytes earn nothing.
  const shardAuthenticCache = new Map<string, boolean>();
  const shardAuthentic = (
    txnId: string,
    shardFilePath: string,
    shardRelFromRoot: string,
    lineByteStart?: number,
    lineByteEnd?: number,
  ): boolean => {
    const cacheKey = `${txnId} ${shardRelFromRoot} ${lineByteStart ?? ''} ${lineByteEnd ?? ''}`;
    const cached = shardAuthenticCache.get(cacheKey);
    if (cached !== undefined) return cached;
    let ok = false;
    try {
      const certPayload = readCommittedCert(txnsCommittedDir, txnId);
      const manifest = readCommittedManifest(txnsCommittedDir, txnId) as {
        shards?: Array<{ relative_path?: string; sha256?: string; byte_offset?: number; byte_length?: number; range_sha256?: string }>;
      } | null;
      if (!certPayload || !manifest) throw new Error('proof files unreadable');
      if (!certBindsManifest(certPayload.cert, manifest as unknown as Record<string, unknown>)) {
        throw new Error('manifest does not bind to the pinning certificate');
      }
      // xiaoc 10+10 round-1: the waterline is a scan-time trust effect — it decides what a
      // resumed session treats as committed — so ed25519 proofs must verify against pinned
      // keys here exactly as in coverage credit. Hash self-consistency without signature is
      // wholesale-forgeable by a malicious sync source.
      if (certPayload.cert.commit_intent_proof?.mode === 'ed25519_signed') {
        const wlSpaceId = path.basename(spaceRootDir);
        const wlNamespaceId = path.basename(path.dirname(path.dirname(spaceRootDir)));
        const wlHomeDir = path.dirname(path.dirname(path.dirname(path.dirname(spaceRootDir))));
        const sigCheck = verifyCommitIntentProofSignature(
          certPayload.cert.commit_intent_proof,
          loadTrustedDeviceKeys(wlHomeDir).keys,
          txnId,
          wlNamespaceId,
          wlSpaceId,
        );
        if (!sigCheck.valid) throw new Error(`commit intent signature invalid at scan time: ${sigCheck.reason ?? 'untrusted'}`);
      }
      const entry = (manifest.shards ?? []).find((sh) => sh.relative_path === shardRelFromRoot);
      if (!entry) throw new Error('no shard entry for this file');
      if (typeof entry.byte_offset === 'number' && typeof entry.byte_length === 'number' && typeof entry.range_sha256 === 'string') {
        if (lineByteStart === undefined || lineByteEnd === undefined) throw new Error('range-pinned entry requires line span');
        if (lineByteStart < entry.byte_offset || lineByteEnd > entry.byte_offset + entry.byte_length) {
          throw new Error('line outside pinned range');
        }
        const range = readSegmentRange(shardFilePath, entry.byte_offset, entry.byte_length);
        if (!range) throw new Error('pinned range unreadable');
        ok = createHash('sha256').update(range).digest('hex') === entry.range_sha256;
      } else {
        const shardBytes = fs.readFileSync(shardFilePath);
        ok = entry.sha256 === createHash('sha256').update(shardBytes).digest('hex');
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
      const shardFilePath = path.join(dir, shard);
      const fileBuf = fs.readFileSync(shardFilePath);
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
          const rec = JSON.parse(line) as {
            kind?: string;
            commit_txn_id?: string;
            payload?: {
              type?: string;
              certificate?: {
                resource_scope?: string; end_tick?: number; start_tick?: number;
                trust_domain_id?: string; proof_blob_ref?: unknown;
              };
            };
          };
          if (rec.kind !== 'control' || rec.payload?.type !== 'core:epoch_batch_certificate') continue;
          const cert = rec.payload.certificate;
          if (!cert || cert.resource_scope !== resourceScope || typeof cert.end_tick !== 'number') continue;
          if (cert.trust_domain_id !== trustDomainId) continue;
          const lineTxnId = rec.commit_txn_id;
          if (!lineTxnId || lineTxnId === 'pending' || !finalizedTxnIds.has(lineTxnId)) continue;
          const shardRel = path.posix.join('history', 'committed', lineageDir, shard);
          if (!shardAuthentic(lineTxnId, shardFilePath, shardRel, lineByteStart, lineByteEnd)) continue;
          const ref = typeof cert.proof_blob_ref === 'string' ? cert.proof_blob_ref : '';
          if (!/^[0-9a-f]{64}$/.test(ref)) continue;
          const blobPath = path.join(spaceRootDir, 'blobs', 'objects', ref.slice(0, 2), ref);
          let blobBytes: Buffer;
          try {
            blobBytes = fs.readFileSync(blobPath);
          } catch { continue; }
          if (createHash('sha256').update(blobBytes).digest('hex') !== ref) continue;
          if (!verifyProofBlobDeep(new Uint8Array(blobBytes)).ok) continue;
          let blobIdentity: { trust_domain_id?: string; resource_scope?: string; start_tick?: number; end_tick?: number };
          try {
            blobIdentity = JSON.parse(blobBytes.toString('utf8')) as typeof blobIdentity;
          } catch { continue; }
          if (
            blobIdentity.trust_domain_id !== cert.trust_domain_id ||
            blobIdentity.resource_scope !== cert.resource_scope ||
            blobIdentity.start_tick !== cert.start_tick ||
            blobIdentity.end_tick !== cert.end_tick
          ) continue;
          count += 1;
          if (cert.end_tick > endTick) endTick = cert.end_tick;
        } catch { /* malformed lines are fsck's domain */ }
      }
    }
  }
  return { end_tick: endTick, certificate_count: count };
}

/**
 * Opens a sequencer resumed after the latest committed checkpoint for the scope.
 * Any micro-transitions produced but never checkpointed before the previous process
 * ended are honestly gone — they were never recoverable facts; re-production below
 * the resumed waterline is rejected as a sequencing fault exactly because regeneration
 * must restart above the committed checkpoint.
 */
export function openResumedSequencer(params: {
  committedRoot: string;
  trustDomainId: string;
  resourceScope: string;
}): { sequencer: HotPathSequencer; resumed_from_tick: number; certificate_count: number } {
  const recovered = recoverCommittedCheckpointTick(params.committedRoot, params.resourceScope, params.trustDomainId);
  const sequencer = new HotPathSequencer(params.trustDomainId, params.resourceScope);
  if (recovered.end_tick >= 0) {
    sequencer.resumeFromCommittedCheckpoint(recovered.end_tick);
  }
  return { sequencer, resumed_from_tick: recovered.end_tick, certificate_count: recovered.certificate_count };
}

export type { MicroTransition };

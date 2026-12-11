import type { ThreadPassEventRecord } from '../test/fixtures/harness/threadpass/types.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { spawn } from 'node:child_process';
import { getHostWindow, listTranscriptLocators, lookupHostBinding, projectHostWindowMigration, projectTranscriptLocator } from '../test/fixtures/harness/threadpass/projections.js';
import { threadpassEngineOptions } from '../test/fixtures/harness/threadpass/registry.js';
import { canonicalSha256, deterministicEventId, newId, sha256Hex } from '../src/core/canonical.js';
import type { ClockPort } from '../src/core/ports.js';
import {
  SCHEMA_VERSION,
  type ControlRecord,
  type EventRecord,
  type InvocationRecord,
  type LineageAnchor,
  type LineageShardLine,
  type NotifyReceiptRecord,
  type TransactionFinalizationCertificate,
  type TransactionManifest,
} from '../src/core/types.js';
import {
  ImmutableTargetCorruptedError,
  publishImmutable,
  writeAllToFd,
} from '../src/profile/local-offline/acl-and-fs.js';
import { appendToSegment } from '../src/profile/local-offline/segments.js';
import { loadOrCreateDeviceIdentity, loadTrustedDeviceKeys, signCommitIntentProof, updateTrustedDeviceKeyStatus } from '../src/profile/local-offline/crypto-keys.js';
import {
  EgressBlockedError,
  SlidingWindowRedactor,
  assertOutboundEgressSafe,
} from '../src/profile/local-offline/redaction.js';
import { redactRemoteUrlCredentials } from '../test/fixtures/harness/threadpass/redaction.js';
import {
  FencingViolationError,
  CommitConflictError,
  TransactionContractError,
  LocalOfflineEngine,
  SimulatedCrashError,
  manifestDigestPayload,
} from '../src/profile/local-offline/txn-engine.js';
import { ThreadPassService, ForeignCanonicalDetectedError } from '../test/fixtures/harness/threadpass/shell/service.js';
import { reconcileAuthorizationContent } from '../test/fixtures/harness/threadpass/shell/trust.js';
import { captureWorkspaceManifest } from '../test/fixtures/harness/threadpass/shell/workspace.js';
import { parseCertFilePayload, readCommittedCert, readCommittedManifest } from '../src/profile/local-offline/committed-cert.js';

function makeTempHome(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-test-${label}-`));
}

function mutateAndResignCommittedTxn(
  svc: ThreadPassService,
  namespaceId: string,
  spaceId: string,
  txnId: string,
  mutate: (manifest: TransactionManifest) => void,
): void {
  const layout = svc.engine.getLayout(namespaceId, spaceId);
  const manifestPath = path.join(layout.txnsCommittedDir, `${txnId}.manifest.json`);
  const certPath = path.join(layout.txnsCommittedDir, `${txnId}.finalized.json`);
  // dual-shape: new-shape transactions carry the manifest embedded in the cert wrapper
  // file; there is no standalone .manifest.json to mutate. The helper unwraps, mutates
  // both representations and re-wraps, so tests exercise the same tamper surface
  // regardless of layout shape.
  const certPayload = parseCertFilePayload(fs.readFileSync(certPath, 'utf8'));
  const cert = certPayload.cert;
  const manifest = (certPayload.embeddedManifest ?? JSON.parse(fs.readFileSync(manifestPath, 'utf8'))) as TransactionManifest;
  mutate(manifest);
  const { manifest_hash: _oldHash, ...unsignedManifest } = manifest;
  const mutatedHash = manifestDigestPayload(unsignedManifest);
  manifest.manifest_hash = mutatedHash;
  if (fs.existsSync(manifestPath)) fs.writeFileSync(manifestPath, JSON.stringify(manifest), 'utf8');
  cert.manifest_hash = mutatedHash;
  cert.commit_intent_proof = signCommitIntentProof(svc.engine.identity, {
    txn_id: txnId,
    namespace_id: namespaceId,
    space_id: spaceId,
    manifest_hash: mutatedHash,
    expected_parent_heads: manifest.expected_parent_heads,
    expected_journal_head: manifest.expected_journal_head,
    fencing_epoch: cert.commit_intent_proof.fencing_epoch,
    issued_at: cert.commit_intent_proof.issued_at,
  });
  cert.publication_closure_proof = { ...cert.publication_closure_proof, manifest_hash: mutatedHash };
  if (certPayload.embeddedManifest) {
    fs.writeFileSync(certPath, JSON.stringify({ certificate: cert, embedded_manifest: manifest }), 'utf8');
  } else {
    fs.writeFileSync(certPath, JSON.stringify(cert), 'utf8');
  }
}


/**
 * dual-shape committed-manifest accessors for tamper/fixture tests: new-shape transactions
 * embed the manifest in the cert wrapper file (no standalone .manifest.json), old-shape and
 * hand-crafted pairs carry it separately. Writes rewrap into whichever carrier exists so the
 * tamper surface is identical across shapes.
 */
function readCommittedManifestAny(committedDir: string, txnId: string): TransactionManifest {
  const m = readCommittedManifest(committedDir, txnId);
  if (!m) throw new Error(`no committed manifest for ${txnId} in either shape`);
  return m;
}

function writeCommittedManifestAny(committedDir: string, txnId: string, manifest: TransactionManifest): void {
  const manifestPath = path.join(committedDir, `${txnId}.manifest.json`);
  if (fs.existsSync(manifestPath)) {
    fs.writeFileSync(manifestPath, JSON.stringify(manifest), 'utf8');
    return;
  }
  const certPath = path.join(committedDir, `${txnId}.finalized.json`);
  const parsed = JSON.parse(fs.readFileSync(certPath, 'utf8')) as Record<string, unknown>;
  if (typeof parsed.certificate === 'object' && parsed.certificate !== null) {
    parsed.embedded_manifest = manifest;
    fs.writeFileSync(certPath, JSON.stringify(parsed), 'utf8');
    return;
  }
  throw new Error(`no manifest carrier found for ${txnId}`);
}

function readCommittedCertAny(committedDir: string, txnId: string): TransactionFinalizationCertificate {
  const payload = readCommittedCert(committedDir, txnId);
  if (!payload) throw new Error(`no committed cert for ${txnId}`);
  return payload.cert;
}

function writeCommittedCertAny(committedDir: string, txnId: string, cert: TransactionFinalizationCertificate): void {
  const certPath = path.join(committedDir, `${txnId}.finalized.json`);
  const parsed = JSON.parse(fs.readFileSync(certPath, 'utf8')) as Record<string, unknown>;
  if (typeof parsed.certificate === 'object' && parsed.certificate !== null) {
    parsed.certificate = cert;
    fs.writeFileSync(certPath, JSON.stringify(parsed), 'utf8');
  } else {
    fs.writeFileSync(certPath, JSON.stringify(cert), 'utf8');
  }
}

/**
 * shard consolidation 2′ tamper helpers: range-pinned shard entries live inside shared
 * per-writer segments. Tampering must rewrite exactly the pinned byte range (preserving
 * other transactions' bytes in the segment) and retarget the manifest entry pin —
 * byte_length/range_sha256 for ranged entries, sha256 either way — so tests exercise the
 * same adversarial surface regardless of layout shape.
 */
function rewriteShardBytesAny(rootDir: string, entry: { relative_path: string; byte_offset?: number; byte_length?: number }, newBytes: Buffer): void {
  const filePath = path.join(rootDir, ...entry.relative_path.split('/'));
  if (typeof entry.byte_offset === 'number' && typeof entry.byte_length === 'number') {
    const existing = fs.readFileSync(filePath);
    const merged = Buffer.concat([
      existing.subarray(0, entry.byte_offset),
      newBytes,
      existing.subarray(entry.byte_offset + entry.byte_length),
    ]);
    fs.writeFileSync(filePath, merged);
    return;
  }
  fs.writeFileSync(filePath, newBytes);
}

function readShardRowsAny(rootDir: string, entry: { relative_path: string; byte_offset?: number; byte_length?: number }): LineageShardLine[] {
  const filePath = path.join(rootDir, ...entry.relative_path.split('/'));
  let bytes: Buffer;
  if (typeof entry.byte_offset === 'number' && typeof entry.byte_length === 'number') {
    const whole = fs.readFileSync(filePath);
    bytes = whole.subarray(entry.byte_offset, entry.byte_offset + entry.byte_length);
  } else {
    bytes = fs.readFileSync(filePath);
  }
  return bytes.toString('utf8').split(/\r?\n/).filter((l) => l.trim().length > 0).map((l) => JSON.parse(l) as LineageShardLine);
}

/**
 * scan-based shard mutation (shard consolidation 2′): locates the transaction's rows by
 * commit_txn_id directly in the segment byte stream — immune to offset shifts caused by
 * earlier splices — splices the mutated rows in their place, and retargets the entry pin
 * to the mutated span. Co-segment transactions positioned BEFORE this one are untouched;
 * later ones shift, so multi-transaction tampering must re-scan per mutation (this helper
 * always does).
 */
function mutateCommittedTxnShardRowsAny(
  rootDir: string,
  entry: { relative_path: string; sha256: string; byte_offset?: number; byte_length?: number; range_sha256?: string },
  txnId: string,
  mutator: (rows: LineageShardLine[]) => LineageShardLine[],
): void {
  const filePath = path.join(rootDir, ...entry.relative_path.split('/'));
  const whole = fs.readFileSync(filePath);
  const text = whole.toString('utf8');
  const lines = text.split('\n');
  let pos = 0;
  let spanStart = -1;
  let spanEnd = -1;
  const rows: LineageShardLine[] = [];
  for (const line of lines) {
    const start = pos;
    pos += Buffer.byteLength(line, 'utf8') + 1;
    if (!line.trim()) continue;
    let rec: LineageShardLine;
    try {
      rec = JSON.parse(line) as LineageShardLine;
    } catch {
      continue;
    }
    if ((rec as { commit_txn_id?: string }).commit_txn_id === txnId) {
      if (spanStart === -1) spanStart = start;
      spanEnd = pos;
      rows.push(rec);
    }
  }
  if (spanStart === -1) throw new Error(`no rows for txn ${txnId} in ${entry.relative_path}`);
  const mutated = mutator(rows);
  const newBytes = Buffer.from(mutated.map((r) => JSON.stringify(r)).join('\n') + '\n', 'utf8');
  const merged = Buffer.concat([whole.subarray(0, spanStart), newBytes, whole.subarray(spanEnd)]);
  fs.writeFileSync(filePath, merged);
  entry.byte_offset = spanStart;
  retargetShardPinAny(entry, newBytes);
}

function retargetShardPinAny(entry: { sha256: string; byte_offset?: number; byte_length?: number; range_sha256?: string }, newBytes: Buffer): void {
  const sha = sha256Hex(newBytes);
  entry.sha256 = sha;
  if (typeof entry.byte_offset === 'number') {
    entry.byte_length = newBytes.length;
    entry.range_sha256 = sha;
  }
}

class MockClock implements ClockPort {
  public domain = 'clk_test';
  public epoch = 'boot_1';
  public mono = 10_000_000_000n;
  public uncertain = false;
  clockDomainId() { return this.domain; }
  bootEpoch() { return this.epoch; }
  monotonicNs() { return this.mono; }
  wallIso() { return new Date().toISOString(); }
  isClockContinuityUncertain(dom: string, boot: string) {
    return this.uncertain || dom !== this.domain || boot !== this.epoch;
  }
}

test('PublishImmutable is idempotent on identical EEXIST and fails-closed on corrupted EEXIST', () => {
  const tmp = makeTempHome('pubimm');
  try {
    const staging = path.join(tmp, 'staging');
    const target = path.join(tmp, 'committed', 'obj.json');
    const payload = '{"ok":true}\n';
    const digest = sha256Hex(payload);

    const r1 = publishImmutable(staging, target, payload, digest);
    assert.equal(r1.status, 'created');

    const r2 = publishImmutable(staging, target, payload, digest);
    assert.equal(r2.status, 'idempotent_hit');

    // Simulate corrupted / half-written target file on disk
    fs.writeFileSync(target, '{"ok":false', 'utf8');
    assert.throws(
      () => publishImmutable(staging, target, payload, digest),
      ImmutableTargetCorruptedError,
    );
    // Must NOT overwrite corrupted file
    assert.equal(fs.readFileSync(target, 'utf8'), '{"ok":false');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('writeAllToFd retries partial fs.writeSync writes until the payload is complete', () => {
  const tmp = makeTempHome('partial-write');
  const target = path.join(tmp, 'payload.bin');
  const payload = Buffer.from(Array.from({ length: 4096 }, (_, i) => String.fromCharCode(65 + (i % 26))).join(''));
  const fd = fs.openSync(target, 'w', 0o600);
  const mutableFs = fs as unknown as {
    writeSync: (writeFd: number, buffer: Buffer, offset?: number, length?: number, position?: number | null) => number;
  };
  const originalWriteSync = mutableFs.writeSync;
  let calls = 0;
  mutableFs.writeSync = (writeFd, buffer, offset = 0, length = buffer.length - offset, position = null) => {
    calls += 1;
    return originalWriteSync(writeFd, buffer, offset, Math.min(11, length), position);
  };
  try {
    writeAllToFd(fd, payload);
    assert.ok(calls > 1, 'test must force multiple partial writes');
    assert.equal(fs.readFileSync(target).equals(payload), true);
  } finally {
    mutableFs.writeSync = originalWriteSync;
    fs.closeSync(fd);
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Crash after fs.link(.finalized.json) before SQLite COMMIT rolls forward deterministically', () => {
  const home = makeTempHome('crash-link');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_c1', threadId: 'thr_c1' });
    const store = svc.engine.openStore('proj_c1', 'thr_c1');
    const headBefore = store.getLineage(init.main_stream_id)!.head_anchor_id!;
    store.close();

    const newAnc = {
      anchor_id: 'anc_crash_fwd',
      space_id: 'thr_c1',
      lineage_id: init.main_stream_id,
      parents: [headBefore],
      workspace_manifest: {
        schema_version: SCHEMA_VERSION,
        workspace_id: 'ws_none',
        workspace_kind: 'none' as const,
        vcs: 'none' as const,
        dirty_files: [],
        untracked_files: [],
        status_hash: sha256Hex('none'),
        completeness: 'complete' as const,
        blind_spots: [],
      },
      summary: 'Crash before sqlite commit',
      head_event_ids: ['evt_crash_1'],
      created_at: new Date().toISOString(),
    };

    assert.throws(
      () =>
        svc.engine.executeTransaction(
          'proj_c1',
          {
            space_id: 'thr_c1',
            affected_lineages: [
              {
                lineage_id: init.main_stream_id,
                expected_parent_head: headBefore,
                anchor: newAnc,
                events: [
                  {
                    schema_version: SCHEMA_VERSION,
                    kind: 'event',
                    event_id: 'evt_crash_1',
                    lineage_id: init.main_stream_id,
                    seq: 2,
                    commit_txn_id: 'pending',
                    trust_tier: 'human_authority',
                    provenance: {
                      capture_origin: 'test',
                      verification_method: 'local_cli_direct',
                      source_event_ref: '1',
                      adapter_version: '0.1.0',
                    },
                    created_at: new Date().toISOString(),
                    payload: { type: 'threadpass:human_message', text: 'Crash test message' } as ThreadPassEventRecord['payload'],
                  },
                ],
              },
            ],
          },
          {
            afterFinalizedLinkBeforeSqliteCommit: () => {
              throw new SimulatedCrashError('Simulated crash right after fs.link(.finalized.json)');
            },
          },
        ),
      SimulatedCrashError,
    );

    // SQLite still points to old head before recovery
    const storeMid = svc.engine.openStore('proj_c1', 'thr_c1');
    assert.equal(storeMid.getLineage(init.main_stream_id)!.head_anchor_id, headBefore);
    storeMid.close();

    // Recovery sees `.finalized.json` already persisted (Certificate-as-Commit) and rolls forward
    const rec = svc.engine.recoverPendingTransactions('proj_c1', 'thr_c1');
    assert.equal(rec.rolledForward.length, 1);

    const storeAfter = svc.engine.openStore('proj_c1', 'thr_c1');
    assert.equal(storeAfter.getLineage(init.main_stream_id)!.head_anchor_id, 'anc_crash_fwd');
    storeAfter.close();
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Stale paused process waking after recovery bumps fencing_epoch is blocked inside Finalize write lock', () => {
  const home = makeTempHome('stale-fence');
  const clock = new MockClock();
  try {
    const engine = new LocalOfflineEngine(threadpassEngineOptions({ homeDir: home, clock }));
    const svc = new ThreadPassService({ homeDir: home, clock });
    const init = svc.initThread({ projectId: 'proj_f1', threadId: 'thr_f1' });

    const store = engine.openStore('proj_f1', 'thr_f1');
    const headBefore = store.getLineage(init.main_stream_id)!.head_anchor_id!;
    const spec = {
      space_id: 'thr_f1',
      affected_lineages: [
        {
          lineage_id: init.main_stream_id,
          expected_parent_head: headBefore,
          anchor: {
            anchor_id: 'anc_stale_attempt',
            space_id: 'thr_f1',
            lineage_id: init.main_stream_id,
            parents: [headBefore],
            workspace_manifest: {
              schema_version: SCHEMA_VERSION,
              workspace_id: 'ws_none',
              workspace_kind: 'none' as const,
              vcs: 'none' as const,
              dirty_files: [],
              untracked_files: [],
              status_hash: sha256Hex('none'),
              completeness: 'complete' as const,
              blind_spots: [],
            },
            summary: 'Stale writer',
            head_event_ids: [],
            created_at: new Date().toISOString(),
          },
          events: [],
        },
      ],
    };

    const ctx = engine.reserveTransaction(store, 'proj_f1', spec, 5000);
    engine.prepareTransaction(store, ctx);
    engine.commitIntentTransaction(store, ctx);
    engine.publishTransaction(ctx);

    // Pause old process right before Finalize; recoverer takes over and finishes with bumped fencing_epoch!
    const rec = engine.recoverPendingTransactions('proj_f1', 'thr_f1', { store });
    assert.deepEqual(rec.rolledForward, [ctx.txn_id]);

    // Old process wakes up with stale ctx.fencing_epoch and attempts finalizeTransaction -> MUST fail!
    assert.throws(
      () => engine.finalizeTransaction(store, ctx),
      FencingViolationError,
    );
    store.close();
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Lease handles boot_epoch reboot cleanup and suspend unknown arbitration via SQLite CAS', () => {
  const home = makeTempHome('lease-sleep');
  const clock = new MockClock();
  try {
    const engine = new LocalOfflineEngine(threadpassEngineOptions({ homeDir: home, clock }));
    const svc = new ThreadPassService({ homeDir: home, clock });
    const init = svc.initThread({ projectId: 'proj_l1', threadId: 'thr_l1' });
    const store = engine.openStore('proj_l1', 'thr_l1');
    const head = store.getLineage(init.main_stream_id)!.head_anchor_id!;

    const ctx1 = engine.reserveTransaction(store, 'proj_l1', {
      space_id: 'thr_l1',
      affected_lineages: [
        {
          lineage_id: init.main_stream_id,
          expected_parent_head: head,
          anchor: {
            anchor_id: 'anc_prep_1',
            space_id: 'thr_l1',
            lineage_id: init.main_stream_id,
            parents: [head],
            workspace_manifest: {
              schema_version: SCHEMA_VERSION,
              workspace_id: 'ws_none',
              workspace_kind: 'none',
              vcs: 'none',
              dirty_files: [],
              untracked_files: [],
              status_hash: sha256Hex('none'),
              completeness: 'complete',
              blind_spots: [],
            },
            head_event_ids: [],
            created_at: clock.wallIso(),
          },
          events: [],
        },
      ],
    });
    engine.prepareTransaction(store, ctx1);

    // Suspend/resume makes clock continuity uncertain -> mark unknown; live owner can still re-verify CAS and renew!
    store.markLeaseUnknown(ctx1.txn_id, clock.wallIso());
    clock.uncertain = true;
    const recAlive = engine.recoverPendingTransactions('proj_l1', 'thr_l1', {
      store,
      isProcessAlive: () => true,
      forceReclaimUnknown: false,
    });
    assert.deepEqual(recAlive.keptPreparing, [ctx1.txn_id]);

    engine.renewLease(store, ctx1.txn_id, ctx1.owner_token, ctx1.fencing_epoch);
    assert.equal(store.getLeaseInfo(ctx1.txn_id)?.state, 'active');

    // Genuine reboot changes boot_epoch -> recoverer aborts old preparing txn & bumps fencing_epoch
    clock.epoch = 'boot_2';
    clock.uncertain = false;
    const recReboot = engine.recoverPendingTransactions('proj_l1', 'thr_l1', {
      store,
      isProcessAlive: () => true,
    });
    assert.deepEqual(recReboot.aborted, [ctx1.txn_id]);
    assert.throws(
      () => engine.renewLease(store, ctx1.txn_id, ctx1.owner_token, ctx1.fencing_epoch),
      FencingViolationError,
    );
    store.close();
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('fsck rebuilds deleted SQLite, quarantines untrusted/incomplete/broken closure, and degrades local_only blobs', () => {
  const home = makeTempHome('fsck-full');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_k1', threadId: 'thr_k1' });

    const store = svc.engine.openStore('proj_k1', 'thr_k1');
    const head1 = store.getLineage(init.main_stream_id)!.head_anchor_id!;
    store.close();

    // Commit a transaction referencing a `local_only` blob
    const localBlobBytes = Buffer.from('local-only diagnostic payload', 'utf8');
    const localBlobSha = sha256Hex(localBlobBytes);
    const anc2Id = 'anc_step2';
    const tx2 = svc.engine.executeTransaction('proj_k1', {
      space_id: 'thr_k1',
      affected_lineages: [
        {
          lineage_id: init.main_stream_id,
          expected_parent_head: head1,
          anchor: {
            anchor_id: anc2Id,
            space_id: 'thr_k1',
            lineage_id: init.main_stream_id,
            parents: [head1],
            workspace_manifest: {
              schema_version: SCHEMA_VERSION,
              workspace_id: 'ws_none',
              workspace_kind: 'none',
              vcs: 'none',
              dirty_files: [],
              untracked_files: [],
              status_hash: sha256Hex('none'),
              completeness: 'complete',
              blind_spots: [],
            },
            summary: 'Step 2 with local_only blob',
            head_event_ids: [],
            created_at: new Date().toISOString(),
          },
          events: [],
        },
      ],
      blobs: {
        diag: { bytes: localBlobBytes, sync_policy: 'local_only' },
      },
    });

    const layout = svc.engine.getLayout('proj_k1', 'thr_k1');
    // Delete entire state.sqlite + WAL/SHM and verify full deterministic rebuild!
    for (const suf of ['', '-wal', '-shm']) {
      const f = `${layout.dbPath}${suf}`;
      if (fs.existsSync(f)) fs.unlinkSync(f);
    }
    const rebuilt = svc.runFsck('proj_k1', 'thr_k1', { rebuildSqlite: true });
    assert.equal(rebuilt.ok, true);
    assert.equal(rebuilt.stream_health[init.main_stream_id], 'complete');

    // Simulate cross-device sync where `local_only` blob is excluded from remote replica
    const localBlobPath = path.join(layout.blobsObjectsDir, localBlobSha.slice(0, 2), localBlobSha);
    fs.unlinkSync(localBlobPath);
    const localOnlyDegraded = svc.runFsck('proj_k1', 'thr_k1', { rebuildSqlite: true });
    assert.equal(localOnlyDegraded.ok, true);
    assert.equal(
      localOnlyDegraded.stream_health[init.main_stream_id],
      'partial_blobs_local_only',
    );

    // Add a forged txn from an unpinned device -> untrusted_unverified_txn,
    // plus a dependent txn pointing to that forged txn's anchor -> broken_dependency_closure
    const rogueHome = makeTempHome('rogue-dev');
    const rogueId = loadOrCreateDeviceIdentity(rogueHome);
    const rogueManifestUnsigned: Omit<TransactionManifest, 'manifest_hash'> = {
      schema_version: SCHEMA_VERSION,
      txn_id: 'txn_rogue',
      namespace_id: 'proj_k1',
      space_id: 'thr_k1',
      affected_lineages: ['strm_rogue'],
      expected_parent_heads: { strm_rogue: null },
      expected_journal_head: null,
      shards: [],
      blobs: [],
      input_dependency_refs: [],
      provenance_refs: [],
      created_at: new Date().toISOString(),
    };
    const rogueManifest: TransactionManifest = {
      ...rogueManifestUnsigned,
      manifest_hash: canonicalSha256(rogueManifestUnsigned),
    };
    const rogueIntent = signCommitIntentProof(rogueId, {
      txn_id: 'txn_rogue',
      namespace_id: 'proj_k1',
      space_id: 'thr_k1',
      manifest_hash: rogueManifest.manifest_hash,
      expected_parent_heads: { strm_rogue: null },
      expected_journal_head: null,
      fencing_epoch: 1,
      issued_at: rogueManifest.created_at,
    });
    const rogueCert: TransactionFinalizationCertificate = {
      schema_version: SCHEMA_VERSION,
      txn_id: 'txn_rogue',
      manifest_hash: rogueManifest.manifest_hash,
      commit_intent_proof: rogueIntent,
      publication_closure_proof: {
        txn_id: 'txn_rogue',
        manifest_hash: rogueManifest.manifest_hash,
        verified_objects_count: 0,
        verified_at: rogueManifest.created_at,
        closure_digest: sha256Hex(''),
      },
      finalized_at: rogueManifest.created_at,
    };
    fs.writeFileSync(
      path.join(layout.txnsCommittedDir, 'txn_rogue.manifest.json'),
      JSON.stringify(rogueManifest),
    );
    fs.writeFileSync(
      path.join(layout.txnsCommittedDir, 'txn_rogue.finalized.json'),
      JSON.stringify(rogueCert),
    );

    const fsckQuarantine = svc.runFsck('proj_k1', 'thr_k1', { rebuildSqlite: true });
    assert.equal(fsckQuarantine.ok, false);
    const rogueRep = fsckQuarantine.txn_reports.find((r) => r.txn_id === 'txn_rogue');
    assert.equal(rogueRep?.status, 'untrusted_unverified_txn');
    assert.equal(fsckQuarantine.stream_health['strm_rogue'], 'quarantined');

    // Now test broken_dependency_closure when anc2's parent txn (init.txn_id) cert is missing
    fs.unlinkSync(path.join(layout.txnsCommittedDir, `${init.txn_id}.finalized.json`));
    const fsckBroken = svc.runFsck('proj_k1', 'thr_k1', { rebuildSqlite: true });
    const tx2Rep = fsckBroken.txn_reports.find((r) => r.txn_id === tx2.txn_id);
    assert.equal(tx2Rep?.status, 'broken_dependency_closure');

    fs.rmSync(rogueHome, { recursive: true, force: true });
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});


test('revoked device keys verify only checkpoint-pinned historical transactions', () => {
  const homeA = makeTempHome('key-revoke-a');
  const homeB = makeTempHome('key-revoke-b');
  try {
    const svcA = new ThreadPassService({ homeDir: homeA });
    svcA.initThread({ projectId: 'proj_keyrev', threadId: 'thr_keyrev', mainStreamId: 'strm_main' });
    const layoutA = svcA.engine.getLayout('proj_keyrev', 'thr_keyrev');
    const layoutB = new LocalOfflineEngine(threadpassEngineOptions({ homeDir: homeB })).getLayout('proj_keyrev', 'thr_keyrev');
    fs.mkdirSync(path.dirname(layoutB.rootDir), { recursive: true });
    fs.cpSync(layoutA.rootDir, layoutB.rootDir, { recursive: true });
    const svcB = new ThreadPassService({ homeDir: homeB });

    const pinParams = {
      projectId: 'proj_keyrev',
      deviceId: svcB.engine.identity.device_id,
      publicKeySpkiB64: svcB.engine.identity.public_key_spki_b64,
    };
    const pinDesc = svcA.describeDevicePinOperation(pinParams);
    svcA.pinDeviceKey(
      pinParams.projectId,
      pinParams.deviceId,
      pinParams.publicKeySpkiB64,
      undefined,
      svcA.issueConfirmationProofForTrustedChannel(pinDesc.authorization_text, 'authorize_instruction', 'local_cli'),
    );

    const syncBToA = () => {
      const wl = svcB.engine.collectSyncableWhitelist('proj_keyrev', 'thr_keyrev');
      for (const rel of wl.files) {
        const src = path.join(layoutB.rootDir, ...rel.split('/'));
        const dst = path.join(layoutA.rootDir, ...rel.split('/'));
        fs.mkdirSync(path.dirname(dst), { recursive: true });
        if (!fs.existsSync(dst)) fs.copyFileSync(src, dst);
      }
    };

    const beforeRevoke = svcB.ingestReply({
      projectId: 'proj_keyrev',
      threadId: 'thr_keyrev',
      streamId: 'strm_main',
      rawText: 'assistant: commit before key compromise',
    });
    syncBToA();
    const activeFsck = svcA.runFsck('proj_keyrev', 'thr_keyrev', { rebuildSqlite: true });
    assert.equal(activeFsck.ok, true);

    const revokeParams = {
      projectId: 'proj_keyrev',
      deviceId: svcB.engine.identity.device_id,
      status: 'revoked' as const,
      pinnedTxnIds: [beforeRevoke.txn_id],
    };
    const revokeDesc = svcA.describeDeviceRevokeOperation(revokeParams);
    svcA.revokeOrRetireDeviceKey(
      revokeParams.projectId,
      revokeParams.deviceId,
      revokeParams.status,
      revokeParams.pinnedTxnIds,
      svcA.issueConfirmationProofForTrustedChannel(revokeDesc.authorization_text, 'authorize_instruction', 'local_cli'),
    );

    const afterRevoke = svcB.ingestReply({
      projectId: 'proj_keyrev',
      threadId: 'thr_keyrev',
      streamId: 'strm_main',
      rawText: 'assistant: commit after key compromise',
    });
    syncBToA();
    const revokedFsck = svcA.runFsck('proj_keyrev', 'thr_keyrev', { rebuildSqlite: true });
    const pinnedReport = revokedFsck.txn_reports.find((r) => r.txn_id === beforeRevoke.txn_id);
    const unpinnedReport = revokedFsck.txn_reports.find((r) => r.txn_id === afterRevoke.txn_id);
    assert.equal(pinnedReport?.status, 'verified');
    // round-10 two-tier: cryptographically authentic-but-rescinded evidence classifies
    // resident_revoked (the reason string still carries post_revoked_use timing detail);
    // untrusted_unverified is now reserved for non-authentic corruption (see line 642's
    // never-pinned rogue, which keeps the fresh-corruption tier)
    assert.equal(unpinnedReport?.status, 'resident_revoked_unverified_txn');
    assert.equal(revokedFsck.ok, false);
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('SlidingWindowRedactor catches secrets spanning chunk boundaries & Outbound Egress Gate blocks leaks', () => {
  const redactor = new SlidingWindowRedactor(['MY_CUSTOM_SUPER_SECRET_VALUE']);
  const secretPart1 = 'ghp_1234567890';
  const secretPart2 = 'ABCDEFGHIJKLMNOPQRST';
  // Pad chunk 1 so word-bounded secret spans exact 1024-byte chunk boundary!
  const chunk1 = `${'A'.repeat(1013)} ${secretPart1}`;
  const chunk2 = `${secretPart2} and sk-proj-999999999999999999 and MY_CUSTOM_SUPER_SECRET_VALUE`;

  const res = redactor.sanitizeStreamChunks([chunk1, chunk2], 256);
  assert.ok(!res.sanitized.includes(`${secretPart1}${secretPart2}`));
  assert.ok(!res.sanitized.includes('sk-proj-999999999999999999'));
  assert.ok(!res.sanitized.includes('MY_CUSTOM_SUPER_SECRET_VALUE'));
  assert.equal(res.redactedCount >= 3, true);

  assert.throws(
    () =>
      assertOutboundEgressSafe(
        redactor,
        'Accidental leak: ghp_1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ',
      ),
    EgressBlockedError,
  );
});

test('recoverPendingTransactions fails-closed on tampered .finalized.json before SQLite projection', () => {
  const home = makeTempHome('tampered-cert-rec');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_tc1', threadId: 'thr_tc1' });
    const store = svc.engine.openStore('proj_tc1', 'thr_tc1');
    const headBefore = store.getLineage(init.main_stream_id)!.head_anchor_id!;
    store.close();

    assert.throws(
      () =>
        svc.engine.executeTransaction(
          'proj_tc1',
          {
            space_id: 'thr_tc1',
            affected_lineages: [
              {
                lineage_id: init.main_stream_id,
                expected_parent_head: headBefore,
                anchor: {
                  anchor_id: 'anc_tamper_test',
                  space_id: 'thr_tc1',
                  lineage_id: init.main_stream_id,
                  parents: [headBefore],
                  workspace_manifest: {
                    schema_version: SCHEMA_VERSION,
                    workspace_id: 'ws_none',
                    workspace_kind: 'none',
                    vcs: 'none',
                    dirty_files: [],
                    untracked_files: [],
                    status_hash: sha256Hex('none'),
                    completeness: 'complete',
                    blind_spots: [],
                  },
                  head_event_ids: [],
                  created_at: new Date().toISOString(),
                },
                events: [],
              },
            ],
          },
          {
            afterFinalizedLinkBeforeSqliteCommit: () => {
              throw new SimulatedCrashError('crash right after cert link');
            },
          },
        ),
      SimulatedCrashError,
    );

    const layout = svc.engine.getLayout('proj_tc1', 'thr_tc1');
    const certFile = fs
      .readdirSync(layout.txnsCommittedDir)
      .find((f) => f.endsWith('.finalized.json') && !f.startsWith(init.txn_id));
    assert.ok(certFile);
    const certPath = path.join(layout.txnsCommittedDir, certFile);
    const certParsed = JSON.parse(fs.readFileSync(certPath, 'utf8')) as Record<string, unknown>;
    // Tamper signature inside .finalized.json — dual-shape: wrapper files nest the cert
    // under .certificate, bare legacy files hold it at top level
    const isWrapper = typeof certParsed.certificate === 'object' && certParsed.certificate !== null;
    const certObj = (isWrapper ? certParsed.certificate : certParsed) as TransactionFinalizationCertificate;
    certObj.commit_intent_proof.signature_b64 = Buffer.from('forged-sig').toString('base64');
    fs.writeFileSync(certPath, JSON.stringify(certParsed), 'utf8');

    // L9 semantics: fail-closed is preserved (the corrupt txn never reaches projection and its
    // stream stays locked), but the wedge is loud-and-isolated in the blocked report instead of
    // a loop-killing exception that would collateral-block every other pending txn in the space
    const rec = svc.engine.recoverPendingTransactions('proj_tc1', 'thr_tc1');
    assert.equal(rec.rolledForward.length, 0);
    assert.equal(rec.blocked.length, 1);
    assert.match(rec.blocked[0]!.reason, /Fail-closed recovery abort/);
    const storeAfter = svc.engine.openStore('proj_tc1', 'thr_tc1');
    assert.equal(storeAfter.getLineage(init.main_stream_id)!.head_anchor_id, headBefore);
    storeAfter.close();
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('runFsck detects offline divergent heads on same stream_id without silent wall-clock overwrite', () => {
  const homeA = makeTempHome('div-a');
  const homeB = makeTempHome('div-b');
  try {
    const svcA = new ThreadPassService({ homeDir: homeA });
    const init = svcA.initThread({
      projectId: 'proj_div',
      threadId: 'thr_div',
      mainStreamId: 'strm_main',
    });

    // Copy thread directory from Device A to Device B & pin Device A+B keys on Device A
    const layoutA = svcA.engine.getLayout('proj_div', 'thr_div');
    const layoutB = new LocalOfflineEngine(threadpassEngineOptions({ homeDir: homeB })).getLayout('proj_div', 'thr_div');
    fs.mkdirSync(path.dirname(layoutB.rootDir), { recursive: true });
    fs.cpSync(layoutA.rootDir, layoutB.rootDir, { recursive: true });

    const svcB = new ThreadPassService({ homeDir: homeB });
    {
      const pinParams = { projectId: 'proj_div', deviceId: svcB.engine.identity.device_id, publicKeySpkiB64: svcB.engine.identity.public_key_spki_b64 };
      const pinDesc = svcA.describeDevicePinOperation(pinParams);
      svcA.pinDeviceKey(pinParams.projectId, pinParams.deviceId, pinParams.publicKeySpkiB64, undefined, svcA.issueConfirmationProofForTrustedChannel(pinDesc.authorization_text, 'authorize_instruction', 'local_cli'));
    }

    // Device A offline commit from initial head
    const repA = svcA.ingestReply({
      projectId: 'proj_div',
      threadId: 'thr_div',
      streamId: 'strm_main',
      rawText: 'assistant: Offline commit from Device A',
    });
    // Device B offline commit from the SAME initial head
    const repB = svcB.ingestReply({
      projectId: 'proj_div',
      threadId: 'thr_div',
      streamId: 'strm_main',
      rawText: 'assistant: Offline commit from Device B (later wall clock)',
    });
    assert.equal(
      loadTrustedDeviceKeys(homeB).keys.some(
        (k) => k.device_id === svcB.engine.identity.device_id && k.namespace_id === 'proj_div',
      ),
      false,
      'copied history must not silently self-pin the receiving device as a trust anchor',
    );

    // Sync Device B's whitelist files into Device A
    const wlB = svcB.engine.collectSyncableWhitelist('proj_div', 'thr_div');
    for (const rel of wlB.files) {
      const src = path.join(layoutB.rootDir, ...rel.split('/'));
      const dst = path.join(layoutA.rootDir, ...rel.split('/'));
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      if (!fs.existsSync(dst)) fs.copyFileSync(src, dst);
    }

    const fsck = svcA.runFsck('proj_div', 'thr_div', { rebuildSqlite: true });
    assert.equal(fsck.ok, false);
    assert.equal(fsck.stream_health['strm_main'], 'divergent_heads');
    assert.deepEqual(
      fsck.divergent_stream_heads['strm_main'].sort(),
      [repA.anchor_id, repB.anchor_id].sort(),
    );

    const rebuiltStore = svcA.engine.openStore('proj_div', 'thr_div');
    const strm = rebuiltStore.getLineage('strm_main')!;
    assert.equal(strm.health, 'divergent_heads');
    assert.equal(strm.head_anchor_id, null);
    assert.ok(rebuiltStore.getAnchor(repA.anchor_id));
    assert.ok(rebuiltStore.getAnchor(repB.anchor_id));
    rebuiltStore.close();

    // Unreconciled handoff and ingest on divergent stream MUST both block
    assert.throws(
      () => svcA.packHandoff({ projectId: 'proj_div', threadId: 'thr_div', streamId: 'strm_main' }),
      /divergent_heads/,
    );
    assert.throws(
      () =>
        svcA.ingestReply({
          projectId: 'proj_div',
          threadId: 'thr_div',
          streamId: 'strm_main',
          rawText: 'assistant: should fail while divergent',
        }),
      /divergent_heads/,
    );

    // commitReconcile heals both divergent Main stream heads and divergent Journal heads
    const divReceipt = JSON.stringify({
      reconciliation_receipt: true,
      adopted_items: ['strm_main: joined offline heads'],
      conflicts: [],
      synthesis_summary: 'Unified Device A and Device B commits on Main.',
    });
    // spec §2.6: healing requires a bound healDivergence pack envelope — no pack-free backdoor
    const healPack = svcA.packReconcile({
      projectId: 'proj_div',
      threadId: 'thr_div',
      targetStreamId: 'strm_main',
      healDivergence: true,
      mainGoal: 'heal divergent main',
    });
    svcA.commitReconcile({
      projectId: 'proj_div',
      threadId: 'thr_div',
      sourceStreamIds: [],
      receiptRawText: divReceipt,
      packEnvelopeId: healPack.envelope_id,
      confirmationProof: svcA.issueConfirmationProofForTrustedChannel(
        reconcileAuthorizationContent(divReceipt, undefined, undefined),
        'accept_import',
        'local_cli',
      ),
    });
    const healed = svcA.runFsck('proj_div', 'thr_div', { rebuildSqlite: true });
    assert.equal(healed.ok, true);
    assert.equal(healed.stream_health['strm_main'], 'complete');
    assert.deepEqual(healed.divergent_stream_heads, {});
    assert.deepEqual(healed.divergent_journal_heads, []);
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('healDivergence pack shape honesty: external sources banned, vacuous on healthy targets (spec §2.6)', () => {
  const home = makeTempHome('heal-shape');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'proj_hs', threadId: 'thr_hs', mainStreamId: 'strm_main' });
    const a = svc.adoptExternal({ projectId: 'proj_hs', threadId: 'thr_hs', sourceLabel: 'ai_a', rawText: 'alpha' });
    // healthy target + healDivergence — vacuous declaration, fail closed
    assert.throws(
      () => svc.packReconcile({
        projectId: 'proj_hs', threadId: 'thr_hs',
        targetStreamId: 'strm_main',
        healDivergence: true,
        mainGoal: 'g',
      }),
      /vacuously meaningless/,
      'healDivergence on a healthy target must be rejected as vacuous',
    );
    void a;
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('host_bindings survive fsck --rebuild and Profile Conformance ports work', () => {
  const home = makeTempHome('hb-ports');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_hb', threadId: 'thr_hb1' });
    svc.initThread({ projectId: 'proj_hb', threadId: 'thr_hb2' });

    const adopted = svc.adoptExternal({
      projectId: 'proj_hb',
      threadId: 'thr_hb1',
      sourceLabel: 'ext',
      rawText: 'assistant: bound session work',
      hostSessionId: 'HS_REBUILD_42',
    });

    // Delete SQLite and rebuild from immutable shards
    const layout = svc.engine.getLayout('proj_hb', 'thr_hb1');
    for (const suf of ['', '-wal', '-shm']) {
      const f = `${layout.dbPath}${suf}`;
      if (fs.existsSync(f)) fs.unlinkSync(f);
    }
    const rebuilt = svc.runFsck('proj_hb', 'thr_hb1', { rebuildSqlite: true });
    assert.equal(rebuilt.ok, true);

    const storeAfter = svc.engine.openExistingStore('proj_hb', 'thr_hb1');
    assert.equal(lookupHostBinding(storeAfter.projections(), 'HS_REBUILD_42')?.stream_id, adopted.stream_id);
    storeAfter.close();

    // Cross-thread adoption MUST still detect ForeignCanonicalDetectedError after rebuild!
    assert.throws(
      () =>
        svc.adoptExternal({
          projectId: 'proj_hb',
          threadId: 'thr_hb2',
          sourceLabel: 'ext2',
          rawText: 'assistant: duplicate host session',
          hostSessionId: 'HS_REBUILD_42',
        }),
      ForeignCanonicalDetectedError,
    );

    // Profile Conformance: StoragePort / CoordinationPort / SyncTransportPort
    const ports = svc.engine.createCorePorts('proj_hb', 'thr_hb1');
    const headId = ports.getLineageHead(init.main_stream_id);
    assert.ok(headId);
    assert.equal(ports.getAnchor(headId!)?.lineage_id, init.main_stream_id);
    assert.ok(ports.getJournalHead('thr_hb1'));
    assert.ok(ports.listJournalEvents('thr_hb1').length >= 2);
    const syncPkg = ports.collectSyncableWhitelist('thr_hb1');
    assert.equal(syncPkg.manifests.length, syncPkg.certificates.length);
    assert.ok(syncPkg.manifests.length >= 2);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('reserveTransaction refuses to steal an unknown lease of a live owner and cleans up dead/expired preparing leases', () => {
  const home = makeTempHome('lease-steal-guard');
  const clock = new MockClock();
  try {
    const engine = new LocalOfflineEngine(threadpassEngineOptions({ homeDir: home, clock }));
    const svc = new ThreadPassService({ homeDir: home, clock });
    const init = svc.initThread({ projectId: 'proj_ls', threadId: 'thr_ls' });
    const store = engine.openExistingStore('proj_ls', 'thr_ls');
    const head = store.getLineage(init.main_stream_id)!.head_anchor_id!;

    const makeSpec = (anchorId: string) => ({
      space_id: 'thr_ls',
      affected_lineages: [
        {
          lineage_id: init.main_stream_id,
          expected_parent_head: head,
          anchor: {
            anchor_id: anchorId,
            space_id: 'thr_ls',
            lineage_id: init.main_stream_id,
            parents: [head],
            workspace_manifest: {
              schema_version: SCHEMA_VERSION,
              workspace_id: 'ws_none',
              workspace_kind: 'none' as const,
              vcs: 'none' as const,
              dirty_files: [],
              untracked_files: [],
              status_hash: sha256Hex('none'),
              completeness: 'complete' as const,
              blind_spots: [],
            },
            head_event_ids: [],
            created_at: clock.wallIso(),
          },
          events: [],
        },
      ],
    });

    const ctx1 = engine.reserveTransaction(store, 'proj_ls', makeSpec('anc_1'), 5000);
    store.markLeaseUnknown(ctx1.txn_id, clock.wallIso());

    // Live process with unknown lease MUST block concurrent reserveTransaction
    assert.throws(
      () => engine.reserveTransaction(store, 'proj_ls', makeSpec('anc_2'), 5000),
      CommitConflictError,
    );

    // Advance past reboot -> reserveTransaction reclaims and aborts ctx1 so ctx1 fails CAS
    clock.epoch = 'boot_next';
    const ctx2 = engine.reserveTransaction(store, 'proj_ls', makeSpec('anc_2'), 5000);
    assert.ok(ctx2.txn_id !== ctx1.txn_id);
    assert.equal(store.getTxn(ctx1.txn_id)?.state, 'aborted');
    assert.throws(
      () => engine.commitIntentTransaction(store, ctx1),
      FencingViolationError,
    );
    store.close();
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('transaction contract blocks shard escape into an unleased lineage', () => {
  const home = makeTempHome('lineage-contract-escape');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_lc', threadId: 'thr_lc' });
    const store = svc.engine.openStore('proj_lc', 'thr_lc');
    const head = store.getLineage(init.main_stream_id)!.head_anchor_id!;
    store.close();

    assert.throws(
      () =>
        svc.engine.executeTransaction('proj_lc', {
          space_id: 'thr_lc',
          affected_lineages: [
            {
              lineage_id: init.main_stream_id,
              expected_parent_head: head,
              anchor: {
                anchor_id: 'anc_unleased_escape',
                space_id: 'thr_lc',
                lineage_id: 'strm_unleased',
                parents: [head],
                workspace_manifest: captureWorkspaceManifest(),
                summary: 'malformed cross-lineage anchor',
                head_event_ids: [],
                created_at: new Date().toISOString(),
              },
              events: [],
            },
          ],
        }),
      TransactionContractError,
    );

    const after = svc.engine.openStore('proj_lc', 'thr_lc');
    assert.equal(after.getLineage('strm_unleased'), null);
    assert.equal(after.getLineage(init.main_stream_id)!.head_anchor_id, head);
    after.close();
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('transaction contract requires replacement anchors to include the CAS parent head', () => {
  const home = makeTempHome('cas-parent-contract');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_pc', threadId: 'thr_pc' });
    const store = svc.engine.openStore('proj_pc', 'thr_pc');
    const head = store.getLineage(init.main_stream_id)!.head_anchor_id!;
    store.close();

    assert.throws(
      () =>
        svc.engine.executeTransaction('proj_pc', {
          space_id: 'thr_pc',
          affected_lineages: [
            {
              lineage_id: init.main_stream_id,
              expected_parent_head: head,
              anchor: {
                anchor_id: 'anc_detached_head',
                space_id: 'thr_pc',
                lineage_id: init.main_stream_id,
                parents: [],
                workspace_manifest: captureWorkspaceManifest(),
                summary: 'detached replacement head',
                head_event_ids: [],
                created_at: new Date().toISOString(),
              },
              events: [],
            },
          ],
        }),
      /does not causally include expected parent head/,
    );

    const after = svc.engine.openStore('proj_pc', 'thr_pc');
    assert.equal(after.getLineage(init.main_stream_id)!.head_anchor_id, head);
    after.close();
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('fsck quarantines a signed but lineage-invalid committed shard instead of rebuilding it', () => {
  const home = makeTempHome('fsck-lineage-contract');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_fc', threadId: 'thr_fc' });
    const store = svc.engine.openStore('proj_fc', 'thr_fc');
    const head = store.getLineage(init.main_stream_id)!.head_anchor_id!;
    store.close();

    const committed = svc.engine.executeTransaction('proj_fc', {
      space_id: 'thr_fc',
      affected_lineages: [
        {
          lineage_id: init.main_stream_id,
          expected_parent_head: head,
          anchor: {
            anchor_id: 'anc_contract_base',
            space_id: 'thr_fc',
            lineage_id: init.main_stream_id,
            parents: [head],
            workspace_manifest: captureWorkspaceManifest(),
            summary: 'valid before artifact tampering',
            head_event_ids: [],
            created_at: new Date().toISOString(),
          },
          events: [],
        },
      ],
    });

    const layout = svc.engine.getLayout('proj_fc', 'thr_fc');
    const shard = committed.manifest.shards[0];
    const shardPath = path.join(layout.rootDir, ...shard.relative_path.split('/'));
    const rows = readShardRowsAny(layout.rootDir, shard);
    const anchorRow = rows.find(
      (r): r is ControlRecord => r.kind === 'control' && r.payload.type === 'core:anchor',
    )!;
    (anchorRow.payload as { type: 'core:anchor'; anchor: LineageAnchor }).anchor.lineage_id =
      'strm_unleased';
    const mutatedShardBytes = Buffer.from(`${rows.map((r) => JSON.stringify(r)).join('\n')}\n`, 'utf8');
    rewriteShardBytesAny(layout.rootDir, shard, mutatedShardBytes);
    const mutatedShardSha = sha256Hex(mutatedShardBytes);

    const manifest = readCommittedManifestAny(layout.txnsCommittedDir, committed.txn_id);
    // (dual-shape read — standalone .manifest.json may not exist)
    retargetShardPinAny(manifest.shards[0] as { sha256: string; byte_offset?: number; byte_length?: number; range_sha256?: string }, mutatedShardBytes);
    const { manifest_hash: _oldHash, ...unsignedManifest } = manifest;
    const mutatedManifestHash = manifestDigestPayload(unsignedManifest);
    manifest.manifest_hash = mutatedManifestHash;
    writeCommittedManifestAny(layout.txnsCommittedDir, committed.txn_id, manifest);

    const certPath = path.join(layout.txnsCommittedDir, `${committed.txn_id}.finalized.json`);
    const cert = readCommittedCertAny(layout.txnsCommittedDir, committed.txn_id);
    const identity = loadOrCreateDeviceIdentity(home);
    cert.manifest_hash = mutatedManifestHash;
    cert.commit_intent_proof = signCommitIntentProof(identity, {
      txn_id: committed.txn_id,
      namespace_id: 'proj_fc',
      space_id: 'thr_fc',
      manifest_hash: mutatedManifestHash,
      expected_parent_heads: manifest.expected_parent_heads,
      expected_journal_head: manifest.expected_journal_head,
      fencing_epoch: cert.commit_intent_proof.fencing_epoch,
      issued_at: cert.commit_intent_proof.issued_at,
    });
    cert.publication_closure_proof = {
      ...cert.publication_closure_proof,
      manifest_hash: mutatedManifestHash,
      closure_digest: sha256Hex(mutatedShardSha),
    };
    writeCommittedCertAny(layout.txnsCommittedDir, committed.txn_id, cert);

    const report = svc.engine.runFsck('proj_fc', 'thr_fc', { rebuildSqlite: true });
    const badTxn = report.txn_reports.find((r) => r.txn_id === committed.txn_id)!;
    assert.equal(badTxn.status, 'incomplete_unverified_txn');
    assert.match(badTxn.reason ?? '', /anchor does not match transaction space\/lineage/);

    const rebuilt = svc.engine.openStore('proj_fc', 'thr_fc');
    assert.equal(rebuilt.getLineage('strm_unleased'), null);
    assert.equal(rebuilt.getLineage(init.main_stream_id)!.head_anchor_id, head);
    rebuilt.close();

    const readableLines = svc.engine.readCommittedLineageLines('proj_fc', 'thr_fc', init.main_stream_id);
    assert.equal(
      readableLines.some((line) => line.commit_txn_id === committed.txn_id),
      false,
      'active-context reads must exclude signed but lineage-invalid committed artifacts',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
});



test('sync whitelist rejects canonical-path escape and malformed artifacts without throwing', () => {
  const home = makeTempHome('sync-whitelist-admission');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_sw', threadId: 'thr_sw' });
    const store = svc.engine.openStore('proj_sw', 'thr_sw');
    const head = store.getLineage(init.main_stream_id)!.head_anchor_id!;
    store.close();

    const committed = svc.engine.executeTransaction('proj_sw', {
      space_id: 'thr_sw',
      affected_lineages: [
        {
          lineage_id: init.main_stream_id,
          expected_parent_head: head,
          anchor: {
            anchor_id: 'anc_sync_path_base',
            space_id: 'thr_sw',
            lineage_id: init.main_stream_id,
            parents: [head],
            workspace_manifest: captureWorkspaceManifest(),
            summary: 'valid before sync path mutation',
            head_event_ids: [],
            created_at: new Date().toISOString(),
          },
          events: [],
        },
      ],
    });

    const layout = svc.engine.getLayout('proj_sw', 'thr_sw');
    const manifest = readCommittedManifestAny(layout.txnsCommittedDir, committed.txn_id);
    // (dual-shape read — standalone .manifest.json may not exist)
    manifest.shards[0].relative_path = '../../../../device-identity/device-key.json';
    const { manifest_hash: _oldHash, ...unsignedManifest } = manifest;
    const mutatedManifestHash = manifestDigestPayload(unsignedManifest);
    manifest.manifest_hash = mutatedManifestHash;
    writeCommittedManifestAny(layout.txnsCommittedDir, committed.txn_id, manifest);

    const certPath = path.join(layout.txnsCommittedDir, `${committed.txn_id}.finalized.json`);
    const cert = readCommittedCertAny(layout.txnsCommittedDir, committed.txn_id);
    cert.manifest_hash = mutatedManifestHash;
    cert.commit_intent_proof = signCommitIntentProof(svc.engine.identity, {
      txn_id: committed.txn_id,
      namespace_id: 'proj_sw',
      space_id: 'thr_sw',
      manifest_hash: mutatedManifestHash,
      expected_parent_heads: manifest.expected_parent_heads,
      expected_journal_head: manifest.expected_journal_head,
      fencing_epoch: cert.commit_intent_proof.fencing_epoch,
      issued_at: cert.commit_intent_proof.issued_at,
    });
    cert.publication_closure_proof = {
      ...cert.publication_closure_proof,
      manifest_hash: mutatedManifestHash,
    };
    writeCommittedCertAny(layout.txnsCommittedDir, committed.txn_id, cert);

    fs.writeFileSync(path.join(layout.txnsCommittedDir, 'txn_malformed.manifest.json'), '{bad json', 'utf8');
    fs.writeFileSync(path.join(layout.txnsCommittedDir, 'txn_malformed.finalized.json'), '{}', 'utf8');

    const whitelist = svc.engine.collectSyncableWhitelist('proj_sw', 'thr_sw');
    assert.ok(whitelist.excludedInvalidTxns.includes(committed.txn_id));
    assert.ok(whitelist.excludedInvalidTxns.includes('txn_malformed'));
    assert.ok(!whitelist.files.some((rel) => rel.includes('..') || rel.includes('device-key.json')));
    assert.ok(whitelist.files.includes(path.posix.join('transactions', 'committed', `${init.txn_id}.finalized.json`)));

    const fsck = svc.engine.runFsck('proj_sw', 'thr_sw');
    const invalidReport = fsck.txn_reports.find((r) => r.txn_id === committed.txn_id)!;
    assert.equal(invalidReport.status, 'incomplete_unverified_txn');
    assert.match(invalidReport.reason ?? '', /not the canonical immutable shard path/);

    const descriptor = svc.engine.createCorePorts('proj_sw', 'thr_sw').collectSyncableWhitelist('thr_sw');
    assert.ok(!descriptor.manifests.some((m) => m.txn_id === committed.txn_id));
    assert.ok(descriptor.manifests.some((m) => m.txn_id === init.txn_id));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});


test('fsck quarantines malformed shard and journal JSONL instead of throwing', () => {
  const home = makeTempHome('fsck-malformed-jsonl');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_mj', threadId: 'thr_mj' });
    const store = svc.engine.openStore('proj_mj', 'thr_mj');
    const lineage = store.getLineage(init.main_stream_id)!;
    const journalHead = store.getSpace('thr_mj')!.journal_head_id;
    store.close();

    const shardTxn = svc.engine.executeTransaction('proj_mj', {
      space_id: 'thr_mj',
      affected_lineages: [{
        lineage_id: init.main_stream_id,
        expected_parent_head: lineage.head_anchor_id,
        anchor: {
          anchor_id: 'anc_malformed_jsonl_base',
          space_id: 'thr_mj',
          lineage_id: init.main_stream_id,
          parents: [lineage.head_anchor_id!],
          workspace_manifest: captureWorkspaceManifest(),
          summary: 'valid before malformed jsonl mutation',
          head_event_ids: [],
          created_at: new Date().toISOString(),
        },
        events: [],
      }],
    });
    const layout = svc.engine.getLayout('proj_mj', 'thr_mj');
    mutateAndResignCommittedTxn(svc, 'proj_mj', 'thr_mj', shardTxn.txn_id, (manifest) => {
      const shard = manifest.shards[0];
      // shard consolidation 2′: malformation lives inside the pinned range — the pin is
      // retargeted so fsck reads the range and finds malformed JSONL (not a bounds error)
      const malformed = Buffer.from('{malformed jsonl\n', 'utf8');
      rewriteShardBytesAny(layout.rootDir, shard, malformed);
      retargetShardPinAny(shard as { sha256: string; byte_offset?: number; byte_length?: number; range_sha256?: string }, malformed);
    });

    const journalTxn = svc.engine.executeTransaction('proj_mj', {
      space_id: 'thr_mj',
      expected_journal_head: journalHead,
      affected_lineages: [],
      journal_events: [{
        schema_version: SCHEMA_VERSION,
        journal_event_id: 'je_malformed_jsonl_base',
        space_id: 'thr_mj',
        coordinator_lineage_id: init.main_stream_id,
        event_type: 'core:coordinator_designated',
        actor_lineage_id: init.main_stream_id,
        causal_predecessors: journalHead ? [journalHead] : [],
        commit_txn_id: 'pending',
        coordinator_epoch: 2,
        created_at: new Date().toISOString(),
        data: { coordinator_lineage_id: init.main_stream_id },
      }],
    });
    mutateAndResignCommittedTxn(svc, 'proj_mj', 'thr_mj', journalTxn.txn_id, (manifest) => {
      const journal = manifest.journal_shard!;
      const malformed = Buffer.from('{malformed journal\n', 'utf8');
      rewriteShardBytesAny(layout.rootDir, journal, malformed);
      retargetShardPinAny(journal as { sha256: string; byte_offset?: number; byte_length?: number; range_sha256?: string }, malformed);
    });

    const report = svc.engine.runFsck('proj_mj', 'thr_mj');
    const shardReport = report.txn_reports.find((r) => r.txn_id === shardTxn.txn_id)!;
    const journalReport = report.txn_reports.find((r) => r.txn_id === journalTxn.txn_id)!;
    assert.equal(shardReport.status, 'incomplete_unverified_txn');
    assert.match(shardReport.reason ?? '', /Malformed JSONL in shard/);
    assert.equal(journalReport.status, 'incomplete_unverified_txn');
    assert.match(journalReport.reason ?? '', /Malformed JSONL in journal shard/);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('read and sync paths enforce required input dependency closure', () => {
  const home = makeTempHome('read-sync-input-closure');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_input_closure', threadId: 'thr_input_closure' });
    const missingSha = 'f'.repeat(64);
    // Write-time validation (spec §1.1) rejects dangling required dependencies up front —
    // the broken-closure artifact below must therefore be constructed by committing a VALID
    // dependency and then losing the blob object, simulating corruption/partial sync import.
    assert.throws(
      () =>
        svc.engine.executeTransaction('proj_input_closure', {
          space_id: 'thr_input_closure',
          affected_lineages: [
            {
              lineage_id: init.main_stream_id,
              expected_parent_head: init.anchor_id,
              anchor: {
                anchor_id: 'anc_dangling_dep_rejected',
                space_id: 'thr_input_closure',
                lineage_id: init.main_stream_id,
                parents: [init.anchor_id],
                workspace_manifest: captureWorkspaceManifest(),
                summary: 'dangling dep must be rejected at write time',
                head_event_ids: [],
                created_at: new Date().toISOString(),
              },
              events: [],
            },
          ],
          input_dependency_manifests: [{
            input_dependency_id: 'dep_missing_blob',
            items: [{
              id: 'dep_item_missing_blob',
              ref_type: 'blob',
              target_id: missingSha,
              sha256: missingSha,
              observability: 'exact',
              required_for_recovery: true,
            }],
          }],
        }),
      /exists neither in the committed blob store nor in this transaction/,
      'write path must reject dangling required input dependencies (spec §1.1)',
    );
    const blobBytes = 'dependency blob payload';
    const realSha = sha256Hex(blobBytes);
    // Parent txn legitimately commits the dependency blob; child txn depends on it.
    // Losing the blob afterwards leaves the parent incomplete and the child's closure broken —
    // two distinct correct classifications.
    const parent = svc.engine.executeTransaction('proj_input_closure', {
      blobs: { depblob: { bytes: blobBytes } },
      space_id: 'thr_input_closure',
      affected_lineages: [
        {
          lineage_id: init.main_stream_id,
          expected_parent_head: init.anchor_id,
          anchor: {
            anchor_id: 'anc_input_closure_parent',
            space_id: 'thr_input_closure',
            lineage_id: init.main_stream_id,
            parents: [init.anchor_id],
            workspace_manifest: captureWorkspaceManifest(),
            summary: 'parent committing dependency blob',
            head_event_ids: [],
            created_at: new Date().toISOString(),
          },
          events: [],
        },
      ],
    });
    assert.ok(parent.txn_id);
    const child = svc.engine.executeTransaction('proj_input_closure', {
      space_id: 'thr_input_closure',
      affected_lineages: [
        {
          lineage_id: init.main_stream_id,
          expected_parent_head: 'anc_input_closure_parent',
          anchor: {
            anchor_id: 'anc_input_closure_child',
            space_id: 'thr_input_closure',
            lineage_id: init.main_stream_id,
            parents: ['anc_input_closure_parent'],
            workspace_manifest: captureWorkspaceManifest(),
            summary: 'child with missing required dependency',
            head_event_ids: [],
            created_at: new Date().toISOString(),
          },
          events: [],
        },
      ],
      input_dependency_manifests: [{
        input_dependency_id: 'dep_missing_blob',
        items: [{
          id: 'dep_item_missing_blob',
          ref_type: 'blob',
          target_id: realSha,
          sha256: realSha,
          observability: 'exact',
          required_for_recovery: true,
        }],
      }],
    });
    // The dependency was valid at commit time. Now the blob object is lost —
    // closure enforcement must quarantine the dependent transaction everywhere.
    const layout = svc.engine.getLayout('proj_input_closure', 'thr_input_closure');
    const blobPath = path.join(layout.blobsObjectsDir, realSha.slice(0, 2), realSha);
    assert.ok(fs.existsSync(blobPath), 'committed blob object must exist before simulated loss');
    fs.rmSync(blobPath);

    const activeLines = svc.engine.readCommittedLineageLines('proj_input_closure', 'thr_input_closure', init.main_stream_id);
    assert.equal(
      activeLines.some((line) => line.commit_txn_id === child.txn_id),
      false,
      'transaction with an unrecoverable required input dependency must not activate',
    );
    const fsck = svc.engine.runFsck('proj_input_closure', 'thr_input_closure');
    assert.equal(fsck.txn_reports.find((r) => r.txn_id === child.txn_id)?.status, 'broken_dependency_closure');
    const whitelist = svc.engine.collectSyncableWhitelist('proj_input_closure', 'thr_input_closure');
    assert.ok(!whitelist.files.some((rel) => rel.includes(child.txn_id)));
    assert.ok(whitelist.excludedInvalidTxns.includes(child.txn_id));
    assert.equal(
      svc.engine.createCorePorts('proj_input_closure', 'thr_input_closure').collectSyncableWhitelist('thr_input_closure')
        .manifests.some((m) => m.txn_id === child.txn_id),
      false,
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('read and sync paths enforce record-required snapshot blob closure', () => {
  const home = makeTempHome('read-sync-snapshot-closure');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_snap_closure', threadId: 'thr_snap_closure' });
    // xiaoc 5r-r2: dangling refs are rejected at write time now — the missing-blob scenario
    // is post-commit object loss, so commit with the blob staged and then delete the object.
    const missingSha = sha256Hex('snapshot-bytes-for-closure-test');
    const child = svc.engine.executeTransaction('proj_snap_closure', {
      blobs: { snapshot: { bytes: 'snapshot-bytes-for-closure-test' } },
      space_id: 'thr_snap_closure',
      affected_lineages: [{
        lineage_id: init.main_stream_id,
        expected_parent_head: init.anchor_id,
        anchor: {
          anchor_id: 'anc_snapshot_closure_child', space_id: 'thr_snap_closure', lineage_id: init.main_stream_id,
          parents: [init.anchor_id], workspace_manifest: captureWorkspaceManifest(), summary: 'missing adopted snapshot',
          head_event_ids: [], created_at: new Date().toISOString(),
        },
        events: [],
        controls: [{
          schema_version: SCHEMA_VERSION, kind: 'control', control_id: 'ctrl_missing_snapshot', lineage_id: init.main_stream_id,
          commit_txn_id: 'pending', created_at: new Date().toISOString(),
          payload: { type: 'threadpass:adopted_source_manifest', manifest: {
            adopted_manifest_id: 'adm_missing_snapshot',
            sources: [{ source_kind: 'foreign_canonical', source_namespace_id: 'foreign', source_space_id: 'foreign', source_lineage_id: 'foreign', source_anchor_id: 'foreign', ancestor_ids: [], snapshot_blob_ref: missingSha, manifest_sha256: missingSha, completeness: 'complete', trust_tier: 'untrusted_peer' }],
          } },
        }],
      }],
    });
    fs.rmSync(path.join(home, 'namespaces', 'proj_snap_closure', 'spaces', 'thr_snap_closure', 'blobs', 'objects', missingSha.slice(0, 2), missingSha), { force: true });
    const activeLines = svc.engine.readCommittedLineageLines('proj_snap_closure', 'thr_snap_closure', init.main_stream_id);
    assert.equal(activeLines.some((line) => line.commit_txn_id === child.txn_id), false);
    assert.equal(svc.engine.runFsck('proj_snap_closure', 'thr_snap_closure').txn_reports.find((r) => r.txn_id === child.txn_id)?.status, 'incomplete_unverified_txn');
    const whitelist = svc.engine.collectSyncableWhitelist('proj_snap_closure', 'thr_snap_closure');
    assert.ok(!whitelist.files.some((rel) => rel.includes(child.txn_id)));
    assert.ok(whitelist.excludedInvalidTxns.includes(child.txn_id));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('read and sync paths enforce causal anchor closure before activating child artifacts', () => {
  const home = makeTempHome('read-sync-anchor-closure');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_closure', threadId: 'thr_closure' });
    const child = svc.engine.executeTransaction('proj_closure', {
      space_id: 'thr_closure',
      affected_lineages: [
        {
          lineage_id: init.main_stream_id,
          expected_parent_head: init.anchor_id,
          anchor: {
            anchor_id: 'anc_closure_child',
            space_id: 'thr_closure',
            lineage_id: init.main_stream_id,
            parents: [init.anchor_id],
            workspace_manifest: captureWorkspaceManifest(),
            summary: 'child depending on deleted parent',
            head_event_ids: [],
            created_at: new Date().toISOString(),
          },
          events: [],
        },
      ],
    });

    assert.throws(
      () => svc.engine.executeTransaction('proj_closure', {
        space_id: 'thr_closure',
        affected_lineages: [
          {
            lineage_id: init.main_stream_id,
            expected_parent_head: init.anchor_id,
            anchor: {
              anchor_id: init.anchor_id,
              space_id: 'thr_closure',
              lineage_id: init.main_stream_id,
              parents: [init.anchor_id],
              workspace_manifest: captureWorkspaceManifest(),
              summary: 'forged duplicate anchor identity',
              head_event_ids: [],
              created_at: new Date().toISOString(),
            },
            events: [],
          },
        ],
      }),
      /already exists in committed history|causal reference cycle/,
      'forged duplicate anchor identity must fail closed — note a duplicate-of-head forge is inherently also a self-loop, and either contract rejection is correct',
    );

    const layout = svc.engine.getLayout('proj_closure', 'thr_closure');
    // dual-shape: in the wrapper layout the manifest lives inside the cert file, so removing
    // the certificate removes both at once; rmSync force tolerates the absent standalone file
    fs.rmSync(path.join(layout.txnsCommittedDir, `${init.txn_id}.manifest.json`), { force: true });
    fs.rmSync(path.join(layout.txnsCommittedDir, `${init.txn_id}.finalized.json`));

    assert.equal(
      svc.engine.readCommittedLineageLines('proj_closure', 'thr_closure', init.main_stream_id).length,
      0,
      'child artifact must not become active when its parent artifact is missing',
    );

    const fsck = svc.engine.runFsck('proj_closure', 'thr_closure');
    const childReport = fsck.txn_reports.find((r) => r.txn_id === child.txn_id)!;
    assert.equal(childReport.status, 'broken_dependency_closure');
    assert.match(childReport.reason ?? '', /Missing or unverified parent anchor/);

    const whitelist = svc.engine.collectSyncableWhitelist('proj_closure', 'thr_closure');
    assert.ok(!whitelist.files.some((rel) => rel.includes(child.txn_id)));
    assert.ok(whitelist.excludedInvalidTxns.includes(child.txn_id));

    const descriptor = svc.engine.createCorePorts('proj_closure', 'thr_closure').collectSyncableWhitelist('thr_closure');
    assert.equal(descriptor.manifests.length, 0);
    assert.equal(descriptor.certificates.length, 0);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});



test('fsck quarantines duplicate anchor identities instead of relying on insert-ignore rebuild order', () => {
  const home = makeTempHome('duplicate-anchor-fsck');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_dupanc', threadId: 'thr_dupanc' });
    const child = svc.engine.executeTransaction('proj_dupanc', {
      space_id: 'thr_dupanc',
      affected_lineages: [{
        lineage_id: init.main_stream_id,
        expected_parent_head: init.anchor_id,
        anchor: {
          anchor_id: 'anc_duplicate_original',
          space_id: 'thr_dupanc',
          lineage_id: init.main_stream_id,
          parents: [init.anchor_id],
          workspace_manifest: captureWorkspaceManifest(),
          summary: 'valid child before malicious rewrite',
          head_event_ids: [],
          created_at: new Date().toISOString(),
        },
        events: [],
      }],
    });

    const layout = svc.engine.getLayout('proj_dupanc', 'thr_dupanc');
    const manifest = readCommittedManifestAny(layout.txnsCommittedDir, child.txn_id);
    const shard = manifest.shards[0];
    const shardPath = path.join(layout.rootDir, ...shard.relative_path.split('/'));
    const rows = readShardRowsAny(layout.rootDir, shard);
    for (const row of rows) {
      if (row.kind === 'control' && row.payload.type === 'core:anchor') {
        (row.payload as Extract<ControlRecord['payload'], { type: 'core:anchor' }>).anchor.anchor_id = init.anchor_id;
      }
    }
    const mutatedBytes = Buffer.from(rows.map((row) => JSON.stringify(row)).join('\n') + '\n', 'utf8');
    rewriteShardBytesAny(layout.rootDir, shard, mutatedBytes);
    retargetShardPinAny(shard as { sha256: string; byte_offset?: number; byte_length?: number; range_sha256?: string }, mutatedBytes);
    const { manifest_hash: _oldHash, ...unsignedManifest } = manifest;
    manifest.manifest_hash = manifestDigestPayload(unsignedManifest);
    writeCommittedManifestAny(layout.txnsCommittedDir, child.txn_id, manifest);
    const cert = readCommittedCertAny(layout.txnsCommittedDir, child.txn_id);
    cert.manifest_hash = manifest.manifest_hash;
    cert.commit_intent_proof = signCommitIntentProof(svc.engine.identity, {
      txn_id: child.txn_id,
      namespace_id: 'proj_dupanc',
      space_id: 'thr_dupanc',
      manifest_hash: manifest.manifest_hash,
      expected_parent_heads: manifest.expected_parent_heads,
      expected_journal_head: manifest.expected_journal_head,
      fencing_epoch: cert.commit_intent_proof.fencing_epoch,
      issued_at: cert.commit_intent_proof.issued_at,
    });
    cert.publication_closure_proof.manifest_hash = manifest.manifest_hash;
    writeCommittedCertAny(layout.txnsCommittedDir, child.txn_id, cert);

    const report = svc.engine.runFsck('proj_dupanc', 'thr_dupanc');
    const duplicateReports = report.txn_reports.filter((txn) =>
      [init.txn_id, child.txn_id].includes(txn.txn_id),
    );
    assert.equal(duplicateReports.length, 2);
    assert.ok(duplicateReports.every((txn) => txn.status === 'broken_dependency_closure'));
    assert.ok(duplicateReports.some((txn) => /Duplicate anchor identity/.test(txn.reason ?? '')));
    assert.equal(report.ok, false);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('read and sync enforce journal predecessor closure before activating child transactions', () => {
  const home = makeTempHome('journal-closure-read-sync');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_jc', threadId: 'thr_jc' });
    const now = new Date().toISOString();
    const initialStore = svc.engine.openStore('proj_jc', 'thr_jc');
    const initialJournalHead = initialStore.getSpace('thr_jc')!.journal_head_id;
    initialStore.close();
    const parentTxn = svc.engine.executeTransaction('proj_jc', {
      space_id: 'thr_jc',
      expected_journal_head: initialJournalHead,
      affected_lineages: [],
      journal_events: [{
        schema_version: SCHEMA_VERSION,
        journal_event_id: 'je_parent_receipt',
        space_id: 'thr_jc',
        coordinator_lineage_id: init.main_stream_id,
        event_type: 'core:result_receipt_recorded',
        actor_lineage_id: init.main_stream_id,
        causal_predecessors: initialJournalHead ? [initialJournalHead] : [],
        commit_txn_id: 'pending',
        coordinator_epoch: 1,
        created_at: now,
        data: {
          receipt_id: 'receipt_parent',
          target_id: 'target_parent',
          source_lineage_id: init.main_stream_id,
          source_anchor_id: 'anc_parent',
          summary: 'parent receipt',
          artifact_refs: [],
        },
      }],
    });
    assert.ok(parentTxn.certificate);
    let store = svc.engine.openStore('proj_jc', 'thr_jc');
    const lineageHead = store.getLineage(init.main_stream_id)!.head_anchor_id!;
    assert.equal(store.getSpace('thr_jc')!.journal_head_id, 'je_parent_receipt');
    store.close();

    const childTxn = svc.engine.executeTransaction('proj_jc', {
      space_id: 'thr_jc',
      expected_journal_head: 'je_parent_receipt',
      affected_lineages: [{
        lineage_id: init.main_stream_id,
        expected_parent_head: lineageHead,
        anchor: {
          anchor_id: 'anc_journal_closure_child',
          space_id: 'thr_jc',
          lineage_id: init.main_stream_id,
          parents: [lineageHead],
          workspace_manifest: captureWorkspaceManifest(),
          summary: 'child depends on journal predecessor',
          head_event_ids: [],
          created_at: now,
        },
        events: [],
      }],
      journal_events: [{
        schema_version: SCHEMA_VERSION,
        journal_event_id: 'je_child_receipt',
        space_id: 'thr_jc',
        coordinator_lineage_id: init.main_stream_id,
        event_type: 'core:result_receipt_recorded',
        actor_lineage_id: init.main_stream_id,
        causal_predecessors: ['je_parent_receipt'],
        commit_txn_id: 'pending',
        coordinator_epoch: 2,
        created_at: now,
        data: {
          receipt_id: 'receipt_child',
          target_id: 'target_child',
          source_lineage_id: init.main_stream_id,
          source_anchor_id: 'anc_journal_closure_child',
          summary: 'child receipt',
          artifact_refs: [],
        },
      }],
    });

    const layout = svc.engine.getLayout('proj_jc', 'thr_jc');
    // dual-shape: the standalone manifest file exists only in the old layout — removing the
    // certificate is what actually orphans the artifact; force-tolerate the absent file
    try { fs.unlinkSync(path.join(layout.txnsCommittedDir, `${parentTxn.txn_id}.manifest.json`)); } catch { /* absent in wrapper shape */ }
    fs.unlinkSync(path.join(layout.txnsCommittedDir, `${parentTxn.txn_id}.finalized.json`));

    const lines = svc.engine.readCommittedLineageLines('proj_jc', 'thr_jc', init.main_stream_id);
    assert.equal(
      lines.some((line) => line.commit_txn_id === childTxn.txn_id),
      false,
      'child shard must not activate when its journal predecessor artifact is missing',
    );
    const whitelist = svc.engine.collectSyncableWhitelist('proj_jc', 'thr_jc');
    assert.ok(whitelist.excludedInvalidTxns.includes(childTxn.txn_id));
    assert.ok(!whitelist.files.some((file) => file.includes(childTxn.txn_id)));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('renamed committed transaction artifacts fail scope validation instead of replaying', () => {
  const home = makeTempHome('txn-scope-rename');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_scope', threadId: 'thr_scope' });
    const layout = svc.engine.getLayout('proj_scope', 'thr_scope');
    const originalTxn = fs
      .readdirSync(layout.txnsCommittedDir)
      .find((name) => name.endsWith('.finalized.json'))!
      .slice(0, -'.finalized.json'.length);
    // copy whichever shape artifacts exist — the renamed copies must fail scope validation either way
    for (const suffix of ['manifest.json', 'finalized.json']) {
      const srcPath = path.join(layout.txnsCommittedDir, `${originalTxn}.${suffix}`);
      if (!fs.existsSync(srcPath)) continue;
      fs.copyFileSync(srcPath, path.join(layout.txnsCommittedDir, `txn_renamed_copy.${suffix}`));
    }

    const report = svc.engine.runFsck('proj_scope', 'thr_scope');
    const copied = report.txn_reports.find((r) => r.txn_id === 'txn_renamed_copy')!;
    assert.equal(copied.status, 'incomplete_unverified_txn');
    assert.match(copied.reason ?? '', /scope does not match/);

    const lines = svc.engine.readCommittedLineageLines('proj_scope', 'thr_scope', init.main_stream_id);
    assert.ok(lines.some((line) => line.commit_txn_id === originalTxn));
    assert.equal(lines.some((line) => line.commit_txn_id === 'txn_renamed_copy'), false);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('readCommittedLineageLines skips malformed proof files instead of throwing', () => {
  const home = makeTempHome('read-malformed-proof');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_rm', threadId: 'thr_rm' });
    const layout = svc.engine.getLayout('proj_rm', 'thr_rm');
    fs.writeFileSync(path.join(layout.txnsCommittedDir, 'txn_badjson.manifest.json'), '{not json');
    fs.writeFileSync(path.join(layout.txnsCommittedDir, 'txn_badjson.finalized.json'), '{not json');
    const lines = svc.engine.readCommittedLineageLines('proj_rm', 'thr_rm', init.main_stream_id);
    assert.ok(lines.length > 0);
    assert.equal(lines.some((line) => line.commit_txn_id === 'txn_badjson'), false);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Redaction scrubs JSON-quoted kv_secret with special chars and strips Git remote URL credentials', () => {
  const redactor = new SlidingWindowRedactor();
  const input = '{"api_key": "My$ecret!Pass=123", "password": "P@ssw0rd!9876"}';
  const res = redactor.sanitizeText(input);
  assert.ok(!res.sanitized.includes('My$ecret'));
  assert.ok(!res.sanitized.includes('P@ssw0rd'));
  assert.equal(res.redactedCount, 2);
  // Preserves valid JSON syntax when quoted
  const parsed = JSON.parse(res.sanitized) as Record<string, string>;
  assert.equal(parsed.api_key, '[REDACTED:kv_secret]');

  const escapedJson = '{"password": "abc\\"def$1234", "other": "safe"}';
  const escRes = redactor.sanitizeText(escapedJson);
  assert.ok(!escRes.sanitized.includes('def$1234'));
  assert.equal((JSON.parse(escRes.sanitized) as Record<string, string>).password, '[REDACTED:kv_secret]');

  assert.equal(
    redactRemoteUrlCredentials('https://oauth2:glpat-secret123@gitlab.example.com/team/repo.git'),
    'https://REDACTED@gitlab.example.com/team/repo.git',
  );
});

test('runFsck detects offline Coordinator Journal divergence across synced devices and clears journal_head_id on rebuild', () => {
  const homeA = makeTempHome('jdiv-a');
  const homeB = makeTempHome('jdiv-b');
  try {
    const svcA = new ThreadPassService({ homeDir: homeA });
    const svcB = new ThreadPassService({ homeDir: homeB });
    svcA.initThread({ projectId: 'proj_jd', threadId: 'thr_jd', mainStreamId: 'strm_main' });

    const layA = svcA.engine.getLayout('proj_jd', 'thr_jd');
    const layB = svcB.engine.getLayout('proj_jd', 'thr_jd');
    fs.mkdirSync(path.dirname(layB.rootDir), { recursive: true });
    fs.cpSync(layA.rootDir, layB.rootDir, { recursive: true });
    {
      const pinParams = { projectId: 'proj_jd', deviceId: svcB.engine.identity.device_id, publicKeySpkiB64: svcB.engine.identity.public_key_spki_b64 };
      const pinDesc = svcA.describeDevicePinOperation(pinParams);
      svcA.pinDeviceKey(pinParams.projectId, pinParams.deviceId, pinParams.publicKeySpkiB64, undefined, svcA.issueConfirmationProofForTrustedChannel(pinDesc.authorization_text, 'authorize_instruction', 'local_cli'));
    }
    {
      const pinParams = { projectId: 'proj_jd', deviceId: svcA.engine.identity.device_id, publicKeySpkiB64: svcA.engine.identity.public_key_spki_b64 };
      const pinDesc = svcB.describeDevicePinOperation(pinParams);
      svcB.pinDeviceKey(pinParams.projectId, pinParams.deviceId, pinParams.publicKeySpkiB64, undefined, svcB.issueConfirmationProofForTrustedChannel(pinDesc.authorization_text, 'authorize_instruction', 'local_cli'));
    }

    // Offline adopt journal divergence on two devices without mutual sync
    svcA.adoptExternal({
      projectId: 'proj_jd',
      threadId: 'thr_jd',
      streamId: 'strm_ext_a',
      rawText: 'assistant: device A adoption',
    });
    svcB.adoptExternal({
      projectId: 'proj_jd',
      threadId: 'thr_jd',
      streamId: 'strm_ext_b',
      rawText: 'assistant: device B adoption',
    });

    // Sync Device B's whitelist files into Device A
    const wlB = svcB.engine.collectSyncableWhitelist('proj_jd', 'thr_jd');
    for (const rel of wlB.files) {
      const src = path.join(layB.rootDir, ...rel.split('/'));
      const dst = path.join(layA.rootDir, ...rel.split('/'));
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      if (!fs.existsSync(dst)) fs.copyFileSync(src, dst);
    }

    const fsck = svcA.runFsck('proj_jd', 'thr_jd', { rebuildSqlite: true });
    assert.equal(fsck.ok, false);
    assert.equal(fsck.divergent_journal_heads.length, 2);

    const stAfter = svcA.engine.openExistingStore('proj_jd', 'thr_jd');
    try {
      assert.equal(stAfter.getSpace('thr_jd')?.journal_head_id, null);
    } finally {
      stAfter.close();
    }

    // Divergent journal state must block new forks/adoptions until reconciled, then reconcile heals the DAG
    assert.throws(
      () =>
        svcA.forkDispatch({
          projectId: 'proj_jd',
          threadId: 'thr_jd',
          taskBrief: 'Should block while journal divergent',
        }),
      /unresolved divergent Coordinator Journal heads/,
    );
    const recPack = svcA.packReconcile({
      projectId: 'proj_jd',
      threadId: 'thr_jd',
      sourceStreamIds: ['strm_ext_a', 'strm_ext_b'],
    });
    const jdReceipt = JSON.stringify({
      reconciliation_receipt: true,
      adopted_items: ['strm_ext_a', 'strm_ext_b'],
      conflicts: [],
      synthesis_summary: 'Resolved offline journal divergence onto Main.',
    });
    svcA.commitReconcile({
      projectId: 'proj_jd',
      threadId: 'thr_jd',
      sourceStreamIds: ['strm_ext_a', 'strm_ext_b'],
      packEnvelopeId: recPack.envelope_id,
      receiptRawText: jdReceipt,
      confirmationProof: svcA.issueConfirmationProofForTrustedChannel(
        reconcileAuthorizationContent(jdReceipt, undefined, undefined),
        'accept_import',
        'local_cli',
      ),
    });
    const fsckHealed = svcA.runFsck('proj_jd', 'thr_jd', { rebuildSqlite: true });
    assert.equal(fsckHealed.ok, true);
    assert.deepEqual(fsckHealed.divergent_journal_heads, []);
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('readCommittedStreamLines follows causal anchor.parents order even under backward wall-clock skew', () => {
  const home = makeTempHome('causal-read');
  let isoNow = '2026-11-27T12:00:10.000Z';
  const skewedClock: ClockPort = {
    clockDomainId: () => 'clk_skew',
    bootEpoch: () => 'boot_skew',
    monotonicNs: () => 10_000_000_000n,
    wallIso: () => isoNow,
  };
  try {
    const svc = new ThreadPassService({ homeDir: home, clock: skewedClock });
    const init = svc.initThread({ projectId: 'proj_skew', threadId: 'thr_skew', mainStreamId: 'strm_main' });
    // Second commit has an EARLIER wall-clock timestamp than genesis!
    isoNow = '2026-11-27T11:59:00.000Z';
    svc.ingestReply({
      projectId: 'proj_skew',
      threadId: 'thr_skew',
      streamId: init.main_stream_id,
      rawText: 'assistant: second event with skewed earlier clock',
    });
    const events = svc
      .peekStream('proj_skew', 'thr_skew', init.main_stream_id)
      .filter((l) => l.kind === 'event');
    assert.equal(events.length, 2);
    assert.ok(events[1].kind === 'event' && events[1].payload.type === 'threadpass:assistant_part');
    assert.equal((events[1].payload as { text?: string }).text, 'second event with skewed earlier clock');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Transcript locators cap inline prompt list at 12, export transcript-index.json, and survive fsck --rebuild', () => {
  const home = makeTempHome('tloc-rebuild');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_tloc', threadId: 'thr_tloc', mainStreamId: 'strm_main' });

    for (let i = 1; i <= 15; i++) {
      const fpath = path.join(home, `session_${i}.jsonl`);
      fs.writeFileSync(fpath, `line_${i}\n`, 'utf8');
      svc.adoptExternal({
        projectId: 'proj_tloc',
        threadId: 'thr_tloc',
        sourceLabel: `ai_${i}`,
        streamId: `strm_t_${i}`,
        rawText: `assistant: finding number ${i}`,
        transcriptFilePath: fpath,
      });
    }

    // Re-ingesting the SAME path on an existing stream should deduplicate cleanly
    svc.ingestReply({
      projectId: 'proj_tloc',
      threadId: 'thr_tloc',
      streamId: 'strm_t_1',
      rawText: 'assistant: second update same transcript file',
      transcriptFilePath: path.join(home, 'session_1.jsonl'),
    });

    const layout = svc.engine.getLayout('proj_tloc', 'thr_tloc');
    const indexJson = JSON.parse(fs.readFileSync(layout.transcriptIndexJsonPath, 'utf8')) as {
      total_locators: number;
      locators: Array<{ stream_id: string }>;
    };
    assert.equal(indexJson.total_locators, 15);

    const ho = svc.packHandoff({
      projectId: 'proj_tloc',
      threadId: 'thr_tloc',
      streamId: init.main_stream_id,
    });
    assert.ok(ho.full_markdown.includes('(+3 older transcript locator(s) archived in'));

    // Delete SQLite & rebuild from immutable shards -> all 15 locators MUST survive
    for (const suf of ['', '-wal', '-shm']) {
      const f = `${layout.dbPath}${suf}`;
      if (fs.existsSync(f)) fs.unlinkSync(f);
    }
    const rebuilt = svc.runFsck('proj_tloc', 'thr_tloc', { rebuildSqlite: true });
    assert.equal(rebuilt.ok, true);

    const stAfter = svc.getStatus('proj_tloc', 'thr_tloc');
    assert.equal(stAfter.transcript_locators.length, 15);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Cross-stream transcript locators isolate identical blobs/paths across distinct streams across fsck --rebuild', () => {
  const home = makeTempHome('tloc-cross-stream');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'proj_iso', threadId: 'thr_iso', mainStreamId: 'strm_main' });

    const sharedUpload = 'User: identical export\nAssistant: identical reply\n';
    svc.adoptExternal({
      projectId: 'proj_iso',
      threadId: 'thr_iso',
      streamId: 'strm_up_a',
      sourceLabel: 'upload_a',
      rawText: 'assistant: stream A summary',
      uploadedTranscriptText: sharedUpload,
      uploadedTranscriptFilename: 'chat_a.txt',
    });
    svc.adoptExternal({
      projectId: 'proj_iso',
      threadId: 'thr_iso',
      streamId: 'strm_up_b',
      sourceLabel: 'upload_b',
      rawText: 'assistant: stream B summary',
      uploadedTranscriptText: sharedUpload,
      uploadedTranscriptFilename: 'chat_b.txt',
    });

    const sharedPath = path.join(home, 'shared_session.jsonl');
    fs.writeFileSync(sharedPath, '{"msg":"shared"}\n', 'utf8');
    svc.adoptExternal({
      projectId: 'proj_iso',
      threadId: 'thr_iso',
      streamId: 'strm_loc_c',
      sourceLabel: 'local_c',
      rawText: 'assistant: stream C summary',
      transcriptFilePath: sharedPath,
    });
    svc.adoptExternal({
      projectId: 'proj_iso',
      threadId: 'thr_iso',
      streamId: 'strm_loc_d',
      sourceLabel: 'local_d',
      rawText: 'assistant: stream D summary',
      transcriptFilePath: sharedPath,
    });

    const before = svc.getStatus('proj_iso', 'thr_iso');
    assert.deepEqual(
      before.transcript_locators.map((l) => l.stream_id).sort(),
      ['strm_loc_c', 'strm_loc_d', 'strm_up_a', 'strm_up_b'],
    );

    const rebuilt = svc.runFsck('proj_iso', 'thr_iso', { rebuildSqlite: true });
    assert.equal(rebuilt.ok, true);
    const after = svc.getStatus('proj_iso', 'thr_iso');
    assert.deepEqual(
      after.transcript_locators.map((l) => l.stream_id).sort(),
      ['strm_loc_c', 'strm_loc_d', 'strm_up_a', 'strm_up_b'],
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('commitIntentTransaction atomically blocks duplicate confirmation_proof nonce reuse inside SQLite lock', () => {
  const home = makeTempHome('atomic-nonce');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'proj_nonce', threadId: 'thr_nonce', mainStreamId: 'strm_main' });

    const text = 'assistant: authorize once atomically';
    const proof = svc.issueConfirmationProofForTrustedChannel(text, 'authorize_instruction', 'local_cli');

    const makeRawTxn = (streamId: string) => {
      const nowIso = new Date().toISOString();
      const evId = deterministicEventId(streamId, sha256Hex(`${streamId}|${text}`));
      const ancId = newId('anc', 8);
      const ev: ThreadPassEventRecord = {
        schema_version: SCHEMA_VERSION,
        kind: 'event',
        event_id: evId,
        lineage_id: streamId,
        seq: 1,
        commit_txn_id: 'pending',
        trust_tier: 'human_authority',
        provenance: {
          capture_origin: 'test_direct',
          verification_method: 'unverified_text_import',
          source_event_ref: streamId,
          adapter_version: '1.0.0',
          confirmation_proof: proof,
        },
        created_at: nowIso,
        payload: { type: 'threadpass:human_message', text },
      };
      const anchor: LineageAnchor = {
        anchor_id: ancId,
        space_id: 'thr_nonce',
        lineage_id: streamId,
        parents: [],
        workspace_manifest: captureWorkspaceManifest(),
        summary: text,
        head_event_ids: [evId],
        created_at: nowIso,
      };
      return svc.engine.executeTransaction('proj_nonce', {
        space_id: 'thr_nonce',
        affected_lineages: [
          {
            lineage_id: streamId,
            expected_parent_head: null,
            anchor,
            events: [ev],
          },
        ],
      });
    };

    const res1 = makeRawTxn('strm_nonce_1');
    assert.ok(res1.txn_id);

    assert.throws(
      () => makeRawTxn('strm_nonce_2'),
      (err: unknown) => err instanceof CommitConflictError && /already consumed/.test(String(err)),
    );

    // Stream strm_nonce_2 lease must also be cleanly released after CommitConflictError so immediate retry works
    const freshProof = svc.issueConfirmationProofForTrustedChannel(text, 'accept_import', 'local_cli');
    const retryAdopt = svc.adoptExternal({
      projectId: 'proj_nonce',
      threadId: 'thr_nonce',
      streamId: 'strm_nonce_2',
      sourceLabel: 'retry_after_abort',
      rawText: text,
      confirmationProof: freshProof,
    });
    assert.equal(retryAdopt.trust_tier, 'human_authority');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('upsertTranscriptLocator preserves optional locator_json metadata on partial re-upsert', () => {
  const home = makeTempHome('locator-merge');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({
      projectId: 'proj_loc',
      threadId: 'thr_loc',
      summary: 'Verify locator_json metadata retention',
    });
    const store = svc.engine.openExistingStore('proj_loc', 'thr_loc');
    try {
      projectTranscriptLocator({ namespace_id: 'p', space_id: 'thr_loc', txn_id: 'txn', recorded_at: '', store: store.projections('thr_loc', 'txn') }, {
        locator_id: 'loc_1',
        stream_id: 'strm_cloud_1',
        anchor_id: 'anc_1',
        source_label: 'claude_cloud',
        host_kind: 'cloud_remote',
        cloud_provider: 'claude_web',
        host_session_id: 'sess_preserve_123',
        remote_uri: 'https://claude.ai/chat/preserve-123',
        note: 'Initial verified note',
        recorded_at: '2026-01-01T00:00:00.000Z',
        locator_origin: 'operator_verified',
      });

      // Partial re-upsert omitting optional metadata (same cloud_provider + host_session_id so locator_key matches, remote_uri & note omitted)
      projectTranscriptLocator({ namespace_id: 'p', space_id: 'thr_loc', txn_id: 'txn', recorded_at: '', store: store.projections('thr_loc', 'txn') }, {
        locator_id: 'loc_2',
        stream_id: 'strm_cloud_1',
        source_label: 'claude_cloud',
        host_kind: 'cloud_remote',
        cloud_provider: 'claude_web',
        host_session_id: 'sess_preserve_123',
        recorded_at: '2026-01-02T00:00:00.000Z',
        locator_origin: 'operator_verified',
      });

      // Out-of-order older record replay MUST NOT overwrite newer locator_id / source_label
      projectTranscriptLocator({ namespace_id: 'p', space_id: 'thr_loc', txn_id: 'txn', recorded_at: '', store: store.projections('thr_loc', 'txn') }, {
        locator_id: 'loc_stale_0',
        stream_id: 'strm_cloud_1',
        source_label: 'claude_stale',
        host_kind: 'cloud_remote',
        cloud_provider: 'claude_web',
        host_session_id: 'sess_preserve_123',
        recorded_at: '2025-12-31T00:00:00.000Z',
        locator_origin: 'operator_verified',
      });

      // Out-of-order older record with non-UTC offset (2026-01-02T01:00:00+08:00 == 2026-01-01T17:00:00Z < 2026-01-02T00:00:00.000Z)
      // must NOT win chronologically over the UTC midnight record
      projectTranscriptLocator({ namespace_id: 'p', space_id: 'thr_loc', txn_id: 'txn', recorded_at: '', store: store.projections('thr_loc', 'txn') }, {
        locator_id: 'loc_tz_older',
        stream_id: 'strm_cloud_1',
        source_label: 'claude_tz_older',
        host_kind: 'cloud_remote',
        cloud_provider: 'claude_web',
        host_session_id: 'sess_preserve_123',
        recorded_at: '2026-01-02T01:00:00+08:00',
        locator_origin: 'operator_verified',
      });

      const locators = listTranscriptLocators(store.projections('thr_loc'));
      assert.equal(locators.length, 1);
      assert.equal(locators[0].locator_id, 'loc_2');
      assert.equal(locators[0].source_label, 'claude_cloud');
      assert.equal(locators[0].anchor_id, 'anc_1');
      assert.equal(locators[0].cloud_provider, 'claude_web');
      assert.equal(locators[0].host_session_id, 'sess_preserve_123');
      assert.equal(locators[0].remote_uri, 'https://claude.ai/chat/preserve-123');
      assert.equal(locators[0].note, 'Initial verified note');
      assert.equal(locators[0].recorded_at, '2026-01-02T00:00:00.000Z');

      // Newer model_reported placeholder must not downgrade operator_verified origin
      projectTranscriptLocator({ namespace_id: 'p', space_id: 'thr_loc', txn_id: 'txn', recorded_at: '', store: store.projections('thr_loc', 'txn') }, {
        locator_id: 'loc_ph_verified',
        stream_id: 'strm_ph_1',
        source_label: 'ph_source',
        host_kind: 'placeholder_unavailable',
        note: 'Verified placeholder',
        recorded_at: '2026-01-01T00:00:00.000Z',
        locator_origin: 'operator_verified',
      });
      projectTranscriptLocator({ namespace_id: 'p', space_id: 'thr_loc', txn_id: 'txn', recorded_at: '', store: store.projections('thr_loc', 'txn') }, {
        locator_id: 'loc_ph_model',
        stream_id: 'strm_ph_1',
        source_label: 'ph_source',
        host_kind: 'placeholder_unavailable',
        recorded_at: '2026-01-03T00:00:00.000Z',
        locator_origin: 'model_reported',
      });
      const phLocs = listTranscriptLocators(store.projections('thr_loc')).filter((l) => l.stream_id === 'strm_ph_1');
      assert.equal(phLocs.length, 1);
      assert.equal(phLocs[0].locator_origin, 'operator_verified');
      assert.equal(phLocs[0].note, 'Verified placeholder');

      // listTranscriptLocators respects timezone-aware chronological DESC order (+08:00 vs Z)
      projectTranscriptLocator({ namespace_id: 'p', space_id: 'thr_loc', txn_id: 'txn', recorded_at: '', store: store.projections('thr_loc', 'txn') }, {
        locator_id: 'loc_tz_early',
        stream_id: 'strm_tz_early',
        source_label: 'tz_early',
        host_kind: 'placeholder_unavailable',
        recorded_at: '2026-01-02T01:00:00+08:00', // == 2026-01-01T17:00:00Z
        locator_origin: 'operator_verified',
      });
      projectTranscriptLocator({ namespace_id: 'p', space_id: 'thr_loc', txn_id: 'txn', recorded_at: '', store: store.projections('thr_loc', 'txn') }, {
        locator_id: 'loc_utc_later',
        stream_id: 'strm_utc_later',
        source_label: 'utc_later',
        host_kind: 'placeholder_unavailable',
        recorded_at: '2026-01-01T18:00:00.000Z', // strictly newer than +08:00 01:00
        locator_origin: 'operator_verified',
      });
      const orderedIds = listTranscriptLocators(store.projections('thr_loc')).map((l) => l.stream_id);
      assert.ok(orderedIds.indexOf('strm_utc_later') < orderedIds.indexOf('strm_tz_early'));
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Archived invocations carry resolved commit_txn_id and fsck --rebuild preserves mailbox committed_receipt regardless of txn_id order', () => {
  const home = makeTempHome('inv-txn-and-mbox-rebuild');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_mb', threadId: 'thr_mb', mainStreamId: 'strm_main' });

    // 1. Adopted/ingested invocations on disk MUST carry resolved txn_* id, never 'pending'
    svc.adoptExternal({
      projectId: 'proj_mb',
      threadId: 'thr_mb',
      streamId: 'strm_sender',
      sourceLabel: 'sender_ai',
      rawText: JSON.stringify({
        threadpass_handoff: true,
        summary_text: 'Adopted stream with invocation',
        recent_turns: [
          { role: 'user', text: 'Do task A' },
          { role: 'assistant', text: 'Completed task A' },
        ],
      }),
    });
    const senderLines = svc.peekStream('proj_mb', 'thr_mb', 'strm_sender');
    const invocations = senderLines.filter((l): l is InvocationRecord => l.kind === 'invocation');
    assert.equal(invocations.length, 1);
    assert.match(invocations[0].commit_txn_id, /^txn_/);

    // 2. Construct deterministic verified txns where offer ('txn_aaa_offer') and ack ('txn_bbb_ack')
    //    sort lexicographically BEFORE sender's cross_stream_message ('txn_zzz_send').
    const layout = svc.engine.getLayout('proj_mb', 'thr_mb');
    const identity = loadOrCreateDeviceIdentity(home);
    const nowIso = '2026-01-05T00:00:00.000Z';
    const ws = captureWorkspaceManifest();
    const stBefore = svc.getStatus('proj_mb', 'thr_mb');
    const mainHead = stBefore.streams.find((s) => s.stream_id === init.main_stream_id)?.head_anchor_id!;
    const senderHead = stBefore.streams.find((s) => s.stream_id === 'strm_sender')?.head_anchor_id!;

    const publishSyntheticTxn = (
      txnId: string,
      streamId: string,
      seq: number,
      parentAnchorId: string,
      records: Array<EventRecord | ControlRecord>,
    ) => {
      const anchorId = newId('anc', 8);
      const anchor: LineageAnchor = {
        anchor_id: anchorId,
        space_id: 'thr_mb',
        lineage_id: streamId,
        parents: [parentAnchorId],
        workspace_manifest: ws,
        summary: `Synthetic ${txnId}`,
        head_event_ids: records.filter((r): r is EventRecord => r.kind === 'event').map((e) => e.event_id),
        created_at: nowIso,
      };
      const anchorCtrl: ControlRecord = {
        schema_version: SCHEMA_VERSION,
        kind: 'control',
        control_id: newId('ctrl', 8),
        lineage_id: streamId,
        commit_txn_id: txnId,
        created_at: nowIso,
        payload: { type: 'core:anchor', anchor },
      };
      const shardRel = path.posix.join(
        'history',
        'committed',
        streamId,
        `${String(seq).padStart(6, '0')}_${txnId}.jsonl`,
      );
      const content = `${[...records, anchorCtrl].map((r) => JSON.stringify(r)).join('\n')}\n`;
      const shardSha = sha256Hex(content);
      const shardAbs = path.join(layout.rootDir, ...shardRel.split('/'));
      fs.mkdirSync(path.dirname(shardAbs), { recursive: true });
      fs.writeFileSync(shardAbs, content, 'utf8');

      const unsignedManifest: Omit<TransactionManifest, 'manifest_hash'> = {
        schema_version: SCHEMA_VERSION,
        txn_id: txnId,
        namespace_id: 'proj_mb',
        space_id: 'thr_mb',
        affected_lineages: [streamId],
        expected_parent_heads: { [streamId]: parentAnchorId },
        expected_journal_head: null,
        shards: [{ relative_path: shardRel, sha256: shardSha, lineage_id: streamId, seq }],
        blobs: [],
        input_dependency_refs: [],
        provenance_refs: [],
        created_at: nowIso,
      };
      const manifestHash = manifestDigestPayload(unsignedManifest);
      const fullManifest: TransactionManifest = { ...unsignedManifest, manifest_hash: manifestHash };
      fs.writeFileSync(path.join(layout.txnsCommittedDir, `${txnId}.manifest.json`), JSON.stringify(fullManifest));
      const intentProof = signCommitIntentProof(identity, {
        txn_id: txnId,
        namespace_id: 'proj_mb',
        space_id: 'thr_mb',
        manifest_hash: manifestHash,
        expected_parent_heads: { [streamId]: parentAnchorId },
        expected_journal_head: null,
        fencing_epoch: 100 + seq,
        issued_at: nowIso,
      });
      const cert: TransactionFinalizationCertificate = {
        schema_version: SCHEMA_VERSION,
        txn_id: txnId,
        manifest_hash: manifestHash,
        commit_intent_proof: intentProof,
        publication_closure_proof: {
          txn_id: txnId,
          manifest_hash: manifestHash,
          verified_objects_count: 1,
          verified_at: nowIso,
          closure_digest: shardSha,
        },
        finalized_at: nowIso,
      };
      fs.writeFileSync(path.join(layout.txnsCommittedDir, `${txnId}.finalized.json`), JSON.stringify(cert));
      return anchorId;
    };

    const msgId = 'msg_out_of_order_1';
    const batchId = 'batch_out_of_order_1';
    const offerAnchor = publishSyntheticTxn('txn_aaa_offer', init.main_stream_id, 2, mainHead, [
      {
        schema_version: SCHEMA_VERSION,
        kind: 'control',
        control_id: 'ctrl_offer_1',
        lineage_id: init.main_stream_id,
        commit_txn_id: 'txn_aaa_offer',
        created_at: nowIso,
        payload: {
          type: 'core:notify_receipt',
          receipt: {
            receipt_type: 'offered',
            batch_id: batchId,
            target_lineage_id: init.main_stream_id,
            target_base_anchor_id: mainHead,
            message_ids: [msgId],
            lease_until_mono_ns: '999999999999999',
            recorded_at: nowIso,
          } satisfies NotifyReceiptRecord,
        },
      },
    ]);
    publishSyntheticTxn('txn_bbb_ack', init.main_stream_id, 3, offerAnchor, [
      {
        schema_version: SCHEMA_VERSION,
        kind: 'control',
        control_id: 'ctrl_ack_1',
        lineage_id: init.main_stream_id,
        commit_txn_id: 'txn_bbb_ack',
        created_at: nowIso,
        payload: {
          type: 'core:notify_receipt',
          receipt: {
            receipt_type: 'committed_receipt',
            batch_id: batchId,
            target_lineage_id: init.main_stream_id,
            target_base_anchor_id: offerAnchor,
            message_ids: [msgId],
            recorded_at: nowIso,
          } satisfies NotifyReceiptRecord,
        },
      },
    ]);
    publishSyntheticTxn('txn_zzz_send', 'strm_sender', 2, senderHead, [
      {
        schema_version: SCHEMA_VERSION,
        kind: 'event',
        event_id: deterministicEventId('strm_sender', msgId),
        lineage_id: 'strm_sender',
        seq: 5,
        commit_txn_id: 'txn_zzz_send',
        trust_tier: 'human_authority',
        provenance: {
          capture_origin: 'thp_mailbox',
          verification_method: 'local_cli_direct',
          source_event_ref: msgId,
          adapter_version: '1.0.0',
        },
        created_at: nowIso,
        payload: {
          type: 'core:cross_stream_message',
          message_id: msgId,
          from_lineage_id: 'strm_sender',
          from_anchor_id: senderHead,
          target_lineage_id: init.main_stream_id,
          text: 'Must stay committed_receipt after rebuild',
        },
      },
    ]);

    const rebuilt = svc.runFsck('proj_mb', 'thr_mb', { rebuildSqlite: true });
    assert.equal(rebuilt.ok, true);
    const hoAfterRebuild = svc.packHandoff({
      projectId: 'proj_mb',
      threadId: 'thr_mb',
      streamId: init.main_stream_id,
    });
    assert.equal(hoAfterRebuild.offered_batch_id, undefined);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('GPT P2-B fix: confirmation_proof nonce is globally single-use across threads/projects and survives deleted global/thread DB via fsck --rebuild', () => {
  const home = makeTempHome('global-nonce-strict');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'proj_a', threadId: 'thr_1', mainStreamId: 'strm_main' });
    svc.initThread({ projectId: 'proj_a', threadId: 'thr_2', mainStreamId: 'strm_main' });
    svc.initThread({ projectId: 'proj_b', threadId: 'thr_3', mainStreamId: 'strm_main' });

    const text = 'assistant: Authorize this exact instruction once globally';
    const proof = svc.issueConfirmationProofForTrustedChannel(text, 'accept_import', 'local_cli');

    // 1. Consume in proj_a / thr_1
    const first = svc.adoptExternal({
      projectId: 'proj_a',
      threadId: 'thr_1',
      streamId: 'strm_first',
      sourceLabel: 'origin_1',
      rawText: text,
      confirmationProof: proof,
    });
    assert.equal(first.trust_tier, 'human_authority');

    // 2. Replaying SAME proof in another thread (proj_a / thr_2) downgrades via adoptExternal
    const replaySameProj = svc.adoptExternal({
      projectId: 'proj_a',
      threadId: 'thr_2',
      streamId: 'strm_replay_2',
      sourceLabel: 'replay_2',
      rawText: text,
      confirmationProof: proof,
    });
    assert.equal(replaySameProj.trust_tier, 'unverified_import');
    assert.ok(replaySameProj.warnings.some((w) => w.includes('replay rejected')));

    // 3. Direct engine transaction replay into ANOTHER project (proj_b / thr_3) MUST fail closed with CommitConflictError
    const makeDirectTxn = (projId: string, thrId: string, streamId: string) => {
      const nowIso = new Date().toISOString();
      const evId = deterministicEventId(streamId, sha256Hex(`${projId}|${thrId}|${streamId}|${text}`));
      const ev: ThreadPassEventRecord = {
        schema_version: SCHEMA_VERSION,
        kind: 'event',
        event_id: evId,
        lineage_id: streamId,
        seq: 1,
        commit_txn_id: 'pending',
        trust_tier: 'human_authority',
        provenance: {
          capture_origin: 'test_cross_project',
          verification_method: 'unverified_text_import',
          source_event_ref: streamId,
          adapter_version: '1.0.0',
          confirmation_proof: proof,
        },
        created_at: nowIso,
        payload: { type: 'threadpass:human_message', text },
      };
      const anchor: LineageAnchor = {
        anchor_id: newId('anc', 8),
        space_id: thrId,
        lineage_id: streamId,
        parents: [],
        workspace_manifest: captureWorkspaceManifest(),
        summary: text,
        head_event_ids: [evId],
        created_at: nowIso,
      };
      return svc.engine.executeTransaction(projId, {
        space_id: thrId,
        affected_lineages: [
          {
            lineage_id: streamId,
            expected_parent_head: null,
            anchor,
            events: [ev],
          },
        ],
      });
    };
    assert.throws(
      () => makeDirectTxn('proj_b', 'thr_3', 'strm_direct_cross'),
      (err: unknown) => err instanceof CommitConflictError && /already consumed globally/.test(String(err)),
    );

    // 4. Delete BOTH global nonce ledger AND thr_1 SQLite, rebuild thr_1 via fsck --rebuild -> global ledger is re-hydrated
    for (const suf of ['', '-wal', '-shm']) {
      const g = `${svc.engine.globalNonceDbPath}${suf}`;
      if (fs.existsSync(g)) fs.unlinkSync(g);
      const t = `${svc.engine.getLayout('proj_a', 'thr_1').dbPath}${suf}`;
      if (fs.existsSync(t)) fs.unlinkSync(t);
    }
    const rebuilt = svc.runFsck('proj_a', 'thr_1', { rebuildSqlite: true });
    assert.equal(rebuilt.ok, true);

    assert.throws(
      () => makeDirectTxn('proj_b', 'thr_3', 'strm_after_rebuild'),
      (err: unknown) => err instanceof CommitConflictError && /already consumed globally/.test(String(err)),
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});


test('device key pinning cannot overwrite key material or reactivate revoked keys', () => {
  const home = makeTempHome('device-key-lifecycle-forward-only');
  const peerHome = makeTempHome('device-key-lifecycle-peer');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const peer = new ThreadPassService({ homeDir: peerHome });
    const params = {
      projectId: 'proj_key_lifecycle',
      deviceId: 'dev_peer_lifecycle',
      publicKeySpkiB64: peer.engine.identity.public_key_spki_b64,
    };
    const pinProof = (text: string) =>
      svc.issueConfirmationProofForTrustedChannel(text, 'authorize_instruction', 'local_cli');
    const desc = svc.describeDevicePinOperation(params);
    svc.pinDeviceKey(params.projectId, params.deviceId, params.publicKeySpkiB64, undefined, pinProof(desc.authorization_text));

    const overwriteParams = { ...params, publicKeySpkiB64: svc.engine.identity.public_key_spki_b64 };
    const overwriteDesc = svc.describeDevicePinOperation(overwriteParams);
    assert.throws(
      () => svc.pinDeviceKey(
        overwriteParams.projectId,
        overwriteParams.deviceId,
        overwriteParams.publicKeySpkiB64,
        undefined,
        pinProof(overwriteDesc.authorization_text),
      ),
      /different public key material/,
    );

    const revokeDesc = svc.describeDeviceRevokeOperation({ projectId: params.projectId, deviceId: params.deviceId, status: 'revoked' });
    svc.revokeOrRetireDeviceKey(
      params.projectId,
      params.deviceId,
      'revoked',
      [],
      pinProof(revokeDesc.authorization_text),
    );
    assert.throws(
      () => svc.pinDeviceKey(params.projectId, params.deviceId, params.publicKeySpkiB64, undefined, pinProof(desc.authorization_text)),
      /cannot be reactivated|forward-only/,
    );
    assert.throws(
      () => updateTrustedDeviceKeyStatus(home, params.deviceId, params.projectId, 'active'),
      /forward-only/,
    );
    const stored = loadTrustedDeviceKeys(home).keys.find((k) => k.device_id === params.deviceId && k.namespace_id === params.projectId)!;
    assert.equal(stored.status, 'revoked');
    assert.equal(stored.public_key_spki_b64, peer.engine.identity.public_key_spki_b64);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(peerHome, { recursive: true, force: true });
  }
});

test('adoptInboxBatch is atomic — mid-batch failure leaves zero writes (xiaoA review stab2, spec 4.6)', () => {
  const home = makeTempHome('adopt-batch-atomic');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'proj_ab', threadId: 'thr_ab' });
    const ok = svc.adoptInboxBatch({
      projectId: 'proj_ab', threadId: 'thr_ab',
      items: [
        { source_label: 'ai_alpha', raw_text: 'assistant: alpha evidence' },
        { source_label: 'ai_beta', raw_text: 'assistant: beta evidence' },
      ],
    });
    assert.equal(ok.items.length, 2);
    assert.throws(
      () => svc.adoptInboxBatch({
        projectId: 'proj_ab', threadId: 'thr_ab',
        items: [
          { source_label: 'ai_gamma', raw_text: 'assistant: gamma evidence' },
          { source_label: 'ai_gamma', raw_text: 'assistant: gamma dup' },
        ],
      }),
      /duplicate source_label/,
    );
    assert.throws(
      () => svc.adoptInboxBatch({
        projectId: 'proj_ab', threadId: 'thr_ab',
        items: [
          { source_label: 'ai_delta', raw_text: 'assistant: delta evidence' },
          { source_label: 'ai_alpha', raw_text: 'assistant: alpha evidence' },
        ],
      }),
      /already-adopted stream/,
    );
    const store = svc.engine.openExistingStore('proj_ab', 'thr_ab');
    try {
      const ids = store.listLineages('thr_ab').map((l) => l.lineage_id);
      assert.ok(!ids.some((id) => id.includes('gamma')), 'gamma must not exist — batch failed before any write');
      assert.ok(!ids.some((id) => id.includes('delta')), 'delta must not exist — phase-1 validation aborted the batch');
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('same-transaction dependency targets rejected as vacuous causal claims (xaudit7 r2)', () => {
  const home = makeTempHome('same-txn-dep');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_std', threadId: 'thr_std' });
    // commit a first anchor so a second transaction has a head to build on
    const first = svc.engine.executeTransaction('proj_std', {
      space_id: 'thr_std',
      affected_lineages: [{
        lineage_id: init.main_stream_id,
        expected_parent_head: init.anchor_id,
        anchor: {
          anchor_id: 'anc_std_1', space_id: 'thr_std', lineage_id: init.main_stream_id,
          parents: [init.anchor_id], workspace_manifest: captureWorkspaceManifest(),
          summary: 'first', head_event_ids: [], created_at: new Date().toISOString(),
        },
        events: [],
      }],
    });
    void first;
    // a dependency on an anchor committed by THIS VERY transaction is a vacuous/inverted
    // causal claim: same-txn content does not pre-exist the dependent (atomic commit).
    assert.throws(
      () => svc.engine.executeTransaction('proj_std', {
        space_id: 'thr_std',
        affected_lineages: [{
          lineage_id: init.main_stream_id,
          expected_parent_head: 'anc_std_1',
          anchor: {
            anchor_id: 'anc_std_2', space_id: 'thr_std', lineage_id: init.main_stream_id,
            parents: ['anc_std_1'], workspace_manifest: captureWorkspaceManifest(),
            summary: 'second carrying a same-txn dependency', head_event_ids: [], created_at: new Date().toISOString(),
          },
          events: [],
        }, {
          lineage_id: 'strm_std_b',
          expected_parent_head: null,
          anchor: {
            anchor_id: 'anc_std_b', space_id: 'thr_std', lineage_id: 'strm_std_b',
            parents: [], workspace_manifest: captureWorkspaceManifest(),
            summary: 'independent same-txn target', head_event_ids: [], created_at: new Date().toISOString(),
          },
          events: [],
        }],
        journal_events: [{
          schema_version: SCHEMA_VERSION,
          journal_event_id: 'je_std_staged',
          space_id: 'thr_std',
          coordinator_lineage_id: init.main_stream_id,
          event_type: 'core:coordinator_designated' as const,
          actor_lineage_id: init.main_stream_id,
          causal_predecessors: [],
          commit_txn_id: 'pending',
          coordinator_epoch: 2,
          created_at: new Date().toISOString(),
          data: { coordinator_lineage_id: init.main_stream_id },
        }],
        input_dependency_manifests: [{
          input_dependency_id: 'dep_std',
          items: [{
            id: 'dep_std_item',
            ref_type: 'journal_event' as const,
            target_id: 'je_std_staged',
            sha256: sha256Hex('whatever'),
            observability: 'exact' as const,
            required_for_recovery: true,
          }],
        }],
      }),
      /same-transaction content does not pre-exist|vacuous or causally inverted/,
      'same-transaction dependency target must be rejected (spec §1.1)',
    );
    // the same dependency against a COMMITTED anchor remains legal
    svc.engine.executeTransaction('proj_std', {
      space_id: 'thr_std',
      affected_lineages: [{
        lineage_id: init.main_stream_id,
        expected_parent_head: 'anc_std_1',
        anchor: {
          anchor_id: 'anc_std_3', space_id: 'thr_std', lineage_id: init.main_stream_id,
          parents: ['anc_std_1'], workspace_manifest: captureWorkspaceManifest(),
          summary: 'legal committed dependency', head_event_ids: [], created_at: new Date().toISOString(),
        },
        events: [],
      }],
      input_dependency_manifests: [{
        input_dependency_id: 'dep_std_ok',
        items: [{
          id: 'dep_std_ok_item',
          ref_type: 'anchor' as const,
          target_id: 'anc_std_1',
          sha256: sha256Hex('whatever'),
          observability: 'exact' as const,
          required_for_recovery: true,
        }],
      }],
    });
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('cross-type causal cycle through event dependency rejected at write time (xaudit7 r1)', () => {
  const home = makeTempHome('cross-type-cycle');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_xtc', threadId: 'thr_xtc' });
    const mkAnchor = (anchorId: string, lineageId: string, parents: string[], headEventIds: string[]) => ({
      anchor_id: anchorId, space_id: 'thr_xtc', lineage_id: lineageId,
      parents, workspace_manifest: captureWorkspaceManifest(),
      summary: anchorId, head_event_ids: headEventIds, created_at: new Date().toISOString(),
    });
    // B parents=[A] (A before B) while A depends on evt_xtc emitted by B in the same txn
    // (B before evt before A) — a causal cycle woven across edge types.
    assert.throws(
      () => svc.engine.executeTransaction('proj_xtc', {
        space_id: 'thr_xtc',
        affected_lineages: [
          {
            lineage_id: init.main_stream_id,
            expected_parent_head: init.anchor_id,
            anchor: mkAnchor('anc_xtcA', init.main_stream_id, [init.anchor_id], []),
            events: [],
          },
          {
            lineage_id: 'strm_xtc_b',
            expected_parent_head: null,
            anchor: mkAnchor('anc_xtcB', 'strm_xtc_b', ['anc_xtcA'], ['evt_xtc']),
            events: [{
              schema_version: SCHEMA_VERSION,
              kind: 'event' as const,
              event_id: 'evt_xtc',
              lineage_id: 'strm_xtc_b',
              seq: 1,
              commit_txn_id: 'pending',
              trust_tier: 'human_authority' as const,
              provenance: {
                capture_origin: 'test',
                verification_method: 'local_cli_direct' as const,
                source_event_ref: '1',
                adapter_version: '0.1.0',
              },
              payload: { type: 'threadpass:human_message', text: 'carrier event' } as never,
              created_at: new Date().toISOString(),
            }],
          },
        ],
        input_dependency_manifests: [{
          input_dependency_id: 'dep_xtc',
          items: [{
            id: 'dep_xtc_item',
            ref_type: 'event_range' as const,
            target_id: 'evt_xtc',
            sha256: sha256Hex('carrier event'),
            observability: 'exact' as const,
            required_for_recovery: true,
          }],
        }],
      }),
      /causal reference cycle|causal predecessor cycle|unified/,
      'cycle woven through an event dependency must be rejected at write time (spec §1.1)',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('journal predecessor cycles rejected at write time — self-loop and mutual pair (xaudit6 r29)', () => {
  const home = makeTempHome('journal-cycles');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_jcyc', threadId: 'thr_jcyc' });
    const mkJournal = (id: string, preds: string[]) => ({
      schema_version: SCHEMA_VERSION,
      journal_event_id: id,
      space_id: 'thr_jcyc',
      coordinator_lineage_id: init.main_stream_id,
      event_type: 'core:coordinator_designated' as const,
      actor_lineage_id: init.main_stream_id,
      causal_predecessors: preds,
      commit_txn_id: 'pending',
      coordinator_epoch: 2,
      created_at: new Date().toISOString(),
      data: { coordinator_lineage_id: init.main_stream_id },
    });
    assert.throws(
      () => svc.engine.executeTransaction('proj_jcyc', {
        space_id: 'thr_jcyc',
        affected_lineages: [],
        journal_events: [mkJournal('je_selfX', ['je_selfX'])],
      }),
      /causal predecessor cycle/,
      'self-loop journal event must be rejected at write time',
    );
    assert.throws(
      () => svc.engine.executeTransaction('proj_jcyc', {
        space_id: 'thr_jcyc',
        affected_lineages: [],
        journal_events: [mkJournal('je_mutA', ['je_mutB']), mkJournal('je_mutB', ['je_mutA'])],
      }),
      /causal predecessor cycle/,
      'mutual journal predecessor pair must be rejected at write time',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('anchor reference cycles: write path rejects self/mutual loops; injected signed cycles quarantined by fsck and excluded from reads/sync (xaudit6-cycle)', () => {
  const home = makeTempHome('anchor-cycles');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_cyc', threadId: 'thr_cyc' });

    // 1. write path: self-loop with CAS head satisfied must be rejected
    assert.throws(
      () => svc.engine.executeTransaction('proj_cyc', {
        space_id: 'thr_cyc',
        affected_lineages: [{
          lineage_id: init.main_stream_id,
          expected_parent_head: init.anchor_id,
          anchor: {
            anchor_id: 'anc_selfX', space_id: 'thr_cyc', lineage_id: init.main_stream_id,
            parents: [init.anchor_id, 'anc_selfX'], workspace_manifest: captureWorkspaceManifest(),
            summary: 'self loop', head_event_ids: [], created_at: new Date().toISOString(),
          },
          events: [],
        }],
      }),
      /causal reference cycle/,
      'self-loop anchor must be rejected at write time',
    );

    // 2. write path: mutual pair inside one transaction must be rejected
    assert.throws(
      () => svc.engine.executeTransaction('proj_cyc', {
        space_id: 'thr_cyc',
        affected_lineages: [
          {
            lineage_id: init.main_stream_id,
            expected_parent_head: init.anchor_id,
            anchor: {
              anchor_id: 'anc_mutA', space_id: 'thr_cyc', lineage_id: init.main_stream_id,
              parents: [init.anchor_id, 'anc_mutB'], workspace_manifest: captureWorkspaceManifest(),
              summary: 'mutual A', head_event_ids: [], created_at: new Date().toISOString(),
            },
            events: [],
          },
          {
            lineage_id: 'strm_mut_b',
            expected_parent_head: null,
            anchor: {
              anchor_id: 'anc_mutB', space_id: 'thr_cyc', lineage_id: 'strm_mut_b',
              parents: ['anc_mutA'], workspace_manifest: captureWorkspaceManifest(),
              summary: 'mutual B', head_event_ids: [], created_at: new Date().toISOString(),
            },
            events: [],
          },
        ],
      }),
      /causal reference cycle/,
      'intra-transaction mutual parent cycle must be rejected at write time',
    );

    // 3. injection path: a compromised trusted device signs a cyclic artifact — commit a valid
    //    txn, then tamper the shard anchor into a self-loop and re-sign (the Gemini threat model)
    const committed = svc.engine.executeTransaction('proj_cyc', {
      space_id: 'thr_cyc',
      affected_lineages: [{
        lineage_id: init.main_stream_id,
        expected_parent_head: init.anchor_id,
        anchor: {
          anchor_id: 'anc_inject', space_id: 'thr_cyc', lineage_id: init.main_stream_id,
          parents: [init.anchor_id], workspace_manifest: captureWorkspaceManifest(),
          summary: 'valid before tampering', head_event_ids: [], created_at: new Date().toISOString(),
        },
        events: [],
      }],
    });
    const layout = svc.engine.getLayout('proj_cyc', 'thr_cyc');
    const shard = committed.manifest.shards[0];
    const shardPath = path.join(layout.rootDir, ...shard.relative_path.split('/'));
    const rows = readShardRowsAny(layout.rootDir, shard);
    const anchorRow = rows.find(
      (r): r is ControlRecord => r.kind === 'control' && r.payload.type === 'core:anchor',
    )!;
    (anchorRow.payload as { type: 'core:anchor'; anchor: LineageAnchor }).anchor.parents = [init.anchor_id, 'anc_inject'];
    const mutatedShardBytes = Buffer.from(`${rows.map((r) => JSON.stringify(r)).join('\n')}\n`, 'utf8');
    rewriteShardBytesAny(layout.rootDir, shard, mutatedShardBytes);
    const mutatedShardSha = sha256Hex(mutatedShardBytes);
    mutateAndResignCommittedTxn(svc, 'proj_cyc', 'thr_cyc', committed.txn_id, (manifest) => {
      retargetShardPinAny(manifest.shards[0] as { sha256: string; byte_offset?: number; byte_length?: number; range_sha256?: string }, mutatedShardBytes);
    });
    // fix the closure digest over the mutated shard, mirroring the existing tamper harness
    const certPath = path.join(layout.txnsCommittedDir, `${committed.txn_id}.finalized.json`);
    const cert = readCommittedCertAny(layout.txnsCommittedDir, committed.txn_id);
    cert.publication_closure_proof = { ...cert.publication_closure_proof, closure_digest: sha256Hex(mutatedShardSha) };
    writeCommittedCertAny(layout.txnsCommittedDir, committed.txn_id, cert);

    const report = svc.engine.runFsck('proj_cyc', 'thr_cyc', { rebuildSqlite: true });
    const badTxn = report.txn_reports.find((r) => r.txn_id === committed.txn_id)!;
    assert.equal(badTxn.status, 'broken_dependency_closure', 'cyclic artifact must be quarantined');
    assert.match(badTxn.reason ?? '', /cycle/);

    const readable = svc.engine.readCommittedLineageLines('proj_cyc', 'thr_cyc', init.main_stream_id);
    assert.equal(
      readable.some((line) => line.commit_txn_id === committed.txn_id),
      false,
      'active reads must exclude cyclic artifacts',
    );
    const whitelist = svc.engine.collectSyncableWhitelist('proj_cyc', 'thr_cyc');
    assert.ok(
      !whitelist.files.some((rel) => rel.includes(committed.txn_id)),
      'sync export must exclude cyclic artifacts',
    );
    assert.ok(whitelist.excludedInvalidTxns.includes(committed.txn_id));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('write-time causal existence: dangling parent and journal predecessor references are rejected (xaudit6 r28)', () => {
  const home = makeTempHome('dangling-refs');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_dgl', threadId: 'thr_dgl' });
    // dangling anchor parent: id exists neither committed nor staged — causality inversion waiting to happen
    assert.throws(
      () => svc.engine.executeTransaction('proj_dgl', {
        space_id: 'thr_dgl',
        affected_lineages: [{
          lineage_id: init.main_stream_id,
          expected_parent_head: init.anchor_id,
          anchor: {
            anchor_id: 'anc_dgl', space_id: 'thr_dgl', lineage_id: init.main_stream_id,
            parents: [init.anchor_id, 'anc_not_anywhere'], workspace_manifest: captureWorkspaceManifest(),
            summary: 'dangling', head_event_ids: [], created_at: new Date().toISOString(),
          },
          events: [],
        }],
      }),
      /exists neither in committed history nor in this transaction/,
      'dangling anchor parent must be rejected at write time',
    );
    // positive control: legitimate parent (the committed head) still commits fine
    const ok = svc.engine.executeTransaction('proj_dgl', {
      space_id: 'thr_dgl',
      affected_lineages: [{
        lineage_id: init.main_stream_id,
        expected_parent_head: init.anchor_id,
        anchor: {
          anchor_id: 'anc_legit', space_id: 'thr_dgl', lineage_id: init.main_stream_id,
          parents: [init.anchor_id], workspace_manifest: captureWorkspaceManifest(),
          summary: 'legit', head_event_ids: [], created_at: new Date().toISOString(),
        },
        events: [],
      }],
    });
    assert.ok(ok.txn_id, 'legitimate committed-parent reference must commit');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('crash-finalized anchor is a valid parent for the next transaction without manual recover — recovery precedes write-time causal existence checks (GPT P2 regression)', () => {
  const home = makeTempHome('crash-p2-order');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_p2', threadId: 'thr_p2' });
    const store0 = svc.engine.openStore('proj_p2', 'thr_p2');
    const headBefore = store0.getLineage(init.main_stream_id)!.head_anchor_id!;
    store0.close();

    const mkAnchor = (anchorId: string, parents: string[], eventId: string, seq: number) => ({
      anchor_id: anchorId,
      space_id: 'thr_p2',
      lineage_id: init.main_stream_id,
      parents,
      workspace_manifest: {
        schema_version: SCHEMA_VERSION,
        workspace_id: 'ws_none',
        workspace_kind: 'none' as const,
        vcs: 'none' as const,
        dirty_files: [],
        untracked_files: [],
        status_hash: sha256Hex('none'),
        completeness: 'complete' as const,
        blind_spots: [],
      },
      summary: 'p2 ordering test',
      head_event_ids: [eventId],
      created_at: new Date().toISOString(),
    });
    const mkEvent = (eventId: string, seq: number) => ({
      schema_version: SCHEMA_VERSION,
      kind: 'event' as const,
      event_id: eventId,
      lineage_id: init.main_stream_id,
      seq,
      commit_txn_id: 'pending',
      trust_tier: 'human_authority',
      provenance: {
        capture_origin: 'test',
        verification_method: 'local_cli_direct',
        source_event_ref: String(seq),
        adapter_version: '0.1.0',
      },
      created_at: new Date().toISOString(),
      payload: { type: 'threadpass:human_message', text: `p2 msg ${seq}` } as ThreadPassEventRecord['payload'],
    });
    const runTxn = (anchor: ReturnType<typeof mkAnchor>, event: ReturnType<typeof mkEvent>, hooks?: Parameters<typeof svc.engine.executeTransaction>[2]) =>
      svc.engine.executeTransaction(
        'proj_p2',
        {
          space_id: 'thr_p2',
          affected_lineages: [
            {
              lineage_id: init.main_stream_id,
              expected_parent_head: anchor.parents[0]!,
              anchor,
              events: [event],
            },
          ],
        },
        hooks,
      );

    // Crash right after the finalization certificate link but before the SQLite projection commit:
    // anc_p2_parent IS irreversibly committed (Certificate-as-Commit), yet the store still shows the old head.
    assert.throws(
      () =>
        runTxn(mkAnchor('anc_p2_parent', [headBefore], 'evt_p2_1', 2), mkEvent('evt_p2_1', 2), {
          afterFinalizedLinkBeforeSqliteCommit: () => {
            throw new SimulatedCrashError('simulated crash after finalized link');
          },
        }),
      SimulatedCrashError,
    );
    const storeMid = svc.engine.openStore('proj_p2', 'thr_p2');
    assert.equal(storeMid.getLineage(init.main_stream_id)!.head_anchor_id, headBefore, 'sqlite projection must still be stale pre-recovery');
    storeMid.close();

    // The next transaction references anc_p2_parent as its parent WITHOUT any manual recover call.
    // Before the fix this was wrongly rejected as a dangling causal reference, because the write-time
    // existence check ran before recoverPendingTransactions. Now executeTransaction must roll forward
    // first and accept the commit.
    const continued = runTxn(mkAnchor('anc_p2_child', ['anc_p2_parent'], 'evt_p2_2', 3), mkEvent('evt_p2_2', 3));
    assert.ok(continued.txn_id);
    const storeAfter = svc.engine.openStore('proj_p2', 'thr_p2');
    assert.equal(storeAfter.getLineage(init.main_stream_id)!.head_anchor_id, 'anc_p2_child');
    assert.ok(storeAfter.getAnchor('anc_p2_parent'), 'rolled-forward parent anchor must be visible');
    storeAfter.close();
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('input dependency graph: write-time causal existence covers all six ref types (spec §1.1, GPT P1 regression)', () => {
  const home = makeTempHome('dep-write-time');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_dwt', threadId: 'thr_dwt' });
    const store_head = svc.engine.openStore('proj_dwt', 'thr_dwt');
    const head = store_head.getLineage(init.main_stream_id)!.head_anchor_id!;
    store_head.close();
    const mkSpec = (depItem: Record<string, unknown>) => ({
      space_id: 'thr_dwt',
      affected_lineages: [
        {
          lineage_id: init.main_stream_id,
          expected_parent_head: head,
          anchor: {
            anchor_id: 'anc_dwt_child',
            space_id: 'thr_dwt',
            lineage_id: init.main_stream_id,
            parents: [head],
            workspace_manifest: captureWorkspaceManifest(),
            summary: 'dep write-time test',
            head_event_ids: [],
            created_at: new Date().toISOString(),
          },
          events: [],
        },
      ],
      input_dependency_manifests: [{
        input_dependency_id: 'dep_dwt',
        items: [{
          id: 'dep_dwt_item',
          observability: 'exact' as const,
          required_for_recovery: true,
          sha256: 'f'.repeat(64),
          ...depItem,
        }],
      }],
    });
    for (const [refType, target] of [
      ['anchor', 'anc_never_existed'],
      ['journal_event', 'jne_never_existed'],
      ['cross_stream_message', 'msg_never_existed'],
      ['event_range', 'evt_never_existed'],
    ] as const) {
      assert.throws(
        () => svc.engine.executeTransaction('proj_dwt', mkSpec({ ref_type: refType, target_id: target }) as never),
        /exists neither in committed history nor in this transaction/,
        `${refType} dangling dependency must be rejected at write time`,
      );
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('input dependency cycle across transactions: injected mutual dependency quarantined by fsck and excluded from reads (spec §1.1, GPT P1 regression)', () => {
  const home = makeTempHome('dep-cycle');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_dcyc', threadId: 'thr_dcyc' });
    const store_head0 = svc.engine.openStore('proj_dcyc', 'thr_dcyc');
    const head0 = store_head0.getLineage(init.main_stream_id)!.head_anchor_id!;
    store_head0.close();
    const mkTxn = (anchorId: string, parents: string[], depTargetAnchor?: string) =>
      svc.engine.executeTransaction('proj_dcyc', {
        space_id: 'thr_dcyc',
        affected_lineages: [
          {
            lineage_id: init.main_stream_id,
            expected_parent_head: parents[0]!,
            anchor: {
              anchor_id: anchorId,
              space_id: 'thr_dcyc',
              lineage_id: init.main_stream_id,
              parents,
              workspace_manifest: captureWorkspaceManifest(),
              summary: 'dep cycle test',
              head_event_ids: [],
              created_at: new Date().toISOString(),
            },
            events: [],
          },
        ],
        ...(depTargetAnchor
          ? {
              input_dependency_manifests: [{
                input_dependency_id: `dep_${anchorId}`,
                items: [{
                  id: `dep_item_${anchorId}`,
                  ref_type: 'anchor' as const,
                  target_id: depTargetAnchor,
                  sha256: 'f'.repeat(64),
                  observability: 'exact' as const,
                  required_for_recovery: false,
                }],
              }],
            }
          : {}),
      });
    // Honest chain first: anc_dc1 (deps on nothing extra). Write-time validation rightly makes a
    // REAL mutual dependency cycle impossible — so forge one: mutate both committed txns to carry
    // dependency manifests pointing at each other's anchors, simulating a compromised-device import.
    const t1 = mkTxn('anc_dc1', [head0]);
    const t2 = mkTxn('anc_dc2', ['anc_dc1']);
    const layout = svc.engine.getLayout('proj_dcyc', 'thr_dcyc');
    const injectDep = (txnId: string, depId: string, targetAnchor: string) => {
      const manifest = readCommittedManifestAny(layout.txnsCommittedDir, txnId);
      // (dual-shape read — standalone .manifest.json may not exist)
      const shard = manifest.shards[0]!;
      const shardPath = path.join(layout.rootDir, ...shard.relative_path.split('/'));
      mutateCommittedTxnShardRowsAny(layout.rootDir, shard as { relative_path: string; sha256: string; byte_offset?: number; byte_length?: number; range_sha256?: string }, txnId, (rows) => {
        rows.push(JSON.parse(JSON.stringify({
          schema_version: (rows[0] as { schema_version?: string }).schema_version ?? 'threadpass/v1',
          kind: 'control',
          lineage_id: init.main_stream_id,
          commit_txn_id: txnId,
          payload: {
            type: 'core:input_dependency_manifest',
            manifest: {
              input_dependency_id: depId,
              items: [{
                id: `${depId}_item`,
                ref_type: 'anchor',
                target_id: targetAnchor,
                sha256: 'f'.repeat(64),
                observability: 'exact',
                required_for_recovery: false,
              }],
            },
          },
        })) as LineageShardLine);
        return rows;
      });
      return manifest;
    };
    // t1 deps on anc_dc2, t2 deps on anc_dc1 — a mutual dependency cycle across committed txns
    const m1 = injectDep(t1.txn_id, 'dep_dc1', 'anc_dc2');
    const m2 = injectDep(t2.txn_id, 'dep_dc2', 'anc_dc1');
    // rehash + resign both certs
    for (const [txnId, manifest] of [[t1.txn_id, m1], [t2.txn_id, m2]] as const) {
      writeCommittedManifestAny(layout.txnsCommittedDir, txnId, manifest);
      mutateAndResignCommittedTxn(svc, 'proj_dcyc', 'thr_dcyc', txnId, () => {});
    }
    const fsck = svc.engine.runFsck('proj_dcyc', 'thr_dcyc', { rebuildSqlite: true });
    const r1 = fsck.txn_reports.find((r) => r.txn_id === t1.txn_id);
    const r2 = fsck.txn_reports.find((r) => r.txn_id === t2.txn_id);
    assert.equal(r1?.status, 'broken_dependency_closure', `t1 must be quarantined as cyclic, got ${r1?.status}: ${r1?.reason}`);
    assert.equal(r2?.status, 'broken_dependency_closure', `t2 must be quarantined as cyclic, got ${r2?.status}: ${r2?.reason}`);
    const activeLines = svc.engine.readCommittedLineageLines('proj_dcyc', 'thr_dcyc', init.main_stream_id);
    assert.equal(activeLines.some((l) => l.commit_txn_id === t1.txn_id), false, 'cyclic t1 must not activate');
    assert.equal(activeLines.some((l) => l.commit_txn_id === t2.txn_id), false, 'cyclic t2 must not activate');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('lifecycle projection quarantines dangling-predecessor and cyclic observations (spec §1.1, GPT lifecycle regression)', async () => {
  const { projectLifecycle } = await import('../src/core/state-machine.js');
  const mk = (id: string, state: 'active' | 'unavailable', preds: string[]) => ({
    observation_id: id,
    state,
    causal_predecessors: preds,
    observed_at: new Date().toISOString(),
    observer: 'test',
  });
  // honest chain projects normally
  assert.equal(
    projectLifecycle([mk('o1', 'active', []), mk('o2', 'unavailable', ['o1'])] as never),
    'unavailable',
  );
  // dangling predecessor: the observation is quarantined, projection falls back to the honest remainder
  assert.equal(
    projectLifecycle([mk('o1', 'active', []), mk('o2', 'unavailable', ['o_ghost'])] as never),
    'active',
  );
  // pure cycle: nothing valid remains
  assert.equal(
    projectLifecycle([mk('o1', 'active', ['o2']), mk('o2', 'unavailable', ['o1'])] as never),
    'unknown',
  );
  // cycle downstream: valid base survives, cyclic/descendant observations quarantined
  assert.equal(
    projectLifecycle([
      mk('o1', 'active', []),
      mk('o2', 'unavailable', ['o1', 'o3']),
      mk('o3', 'unavailable', ['o2']),
    ] as never),
    'active',
  );
});

test('cross-space snapshot dependency references activate — closure validation scopes causal existence to same-space items consistently (xaudit7 r1 regression)', () => {
  const home = makeTempHome('xs-dep');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_xs', threadId: 'thr_xs' });
    const store_head = svc.engine.openStore('proj_xs', 'thr_xs');
    const head = store_head.getLineage(init.main_stream_id)!.head_anchor_id!;
    store_head.close();
    const txn = svc.engine.executeTransaction('proj_xs', {
      space_id: 'thr_xs',
      affected_lineages: [
        {
          lineage_id: init.main_stream_id,
          expected_parent_head: head,
          anchor: {
            anchor_id: 'anc_xs_child',
            space_id: 'thr_xs',
            lineage_id: init.main_stream_id,
            parents: [head],
            workspace_manifest: captureWorkspaceManifest(),
            summary: 'cross-space snapshot dep',
            head_event_ids: [],
            created_at: new Date().toISOString(),
          },
          events: [],
        },
      ],
      input_dependency_manifests: [{
        input_dependency_id: 'dep_xs',
        items: [{
          id: 'dep_xs_item',
          ref_type: 'anchor',
          target_id: 'anc_in_other_space',
          space_id: 'other_space',
          sha256: 'f'.repeat(64),
          observability: 'exact',
          required_for_recovery: true,
        }],
      }],
    });
    assert.ok(txn.txn_id, 'cross-space snapshot dep must commit (hash-pinned, spec §5.2)');
    const fsck = svc.engine.runFsck('proj_xs', 'thr_xs', { rebuildSqlite: true });
    assert.equal(
      fsck.txn_reports.find((r) => r.txn_id === txn.txn_id)?.status,
      'verified',
      'fsck must not demand same-space causal existence for cross-space snapshot references',
    );
    const activeLines = svc.engine.readCommittedLineageLines('proj_xs', 'thr_xs', init.main_stream_id);
    assert.ok(activeLines.some((l) => l.commit_txn_id === txn.txn_id), 'cross-space dep txn must activate');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('intra-transaction dependency cycles are causality inversion and rejected at write time (xaudit7 r2/r1-merged regression)', () => {
  const home = makeTempHome('intra-dep');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_intra', threadId: 'thr_intra' });
    const store_head = svc.engine.openStore('proj_intra', 'thr_intra');
    const head = store_head.getLineage(init.main_stream_id)!.head_anchor_id!;
    store_head.close();
    // self-dependency: an anchor depending on itself is circular by construction — the unified
    // write-time graph must reject it. (Batch-linearized forward dependencies point backwards in
    // linearization order and remain perfectly legal; cycles are what is banned.)
    assert.throws(
      () =>
        svc.engine.executeTransaction('proj_intra', {
          space_id: 'thr_intra',
          affected_lineages: [
            {
              lineage_id: init.main_stream_id,
              expected_parent_head: head,
              anchor: {
                anchor_id: 'anc_intra_selfdep',
                space_id: 'thr_intra',
                lineage_id: init.main_stream_id,
                parents: [head],
                workspace_manifest: captureWorkspaceManifest(),
                summary: 'intra-txn self dep',
                head_event_ids: [],
                created_at: new Date().toISOString(),
              },
              events: [],
            },
          ],
          input_dependency_manifests: [{
            input_dependency_id: 'dep_intra',
            items: [{
              id: 'dep_intra_item',
              ref_type: 'anchor',
              target_id: 'anc_intra_selfdep',
              sha256: 'f'.repeat(64),
              observability: 'exact',
              required_for_recovery: false,
            }],
          }],
        }),
      /causal reference cycle|causality|acyclic/i,
      'intra-txn self-dependency must be rejected as a causal cycle at write time',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('cross-type identity collisions are rejected at write time and quarantined by fsck (xaudit7 r3 regression)', () => {
  const home = makeTempHome('xtype-collide');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_xtc', threadId: 'thr_xtc' });
    const store_head = svc.engine.openStore('proj_xtc', 'thr_xtc');
    const head = store_head.getLineage(init.main_stream_id)!.head_anchor_id!;
    store_head.close();
    svc.engine.executeTransaction('proj_xtc', {
      space_id: 'thr_xtc',
      affected_lineages: [
        {
          lineage_id: init.main_stream_id,
          expected_parent_head: head,
          anchor: {
            anchor_id: 'anc_xtc_base',
            space_id: 'thr_xtc',
            lineage_id: init.main_stream_id,
            parents: [head],
            workspace_manifest: captureWorkspaceManifest(),
            summary: 'collision base',
            head_event_ids: [],
            created_at: new Date().toISOString(),
          },
          events: [],
        },
      ],
    });
    assert.throws(
      () =>
        svc.engine.executeTransaction('proj_xtc', {
          space_id: 'thr_xtc',
          affected_lineages: [
            {
              lineage_id: init.main_stream_id,
              expected_parent_head: 'anc_xtc_base',
              anchor: {
                anchor_id: 'anc_xtc_after',
                space_id: 'thr_xtc',
                lineage_id: init.main_stream_id,
                parents: ['anc_xtc_base'],
                workspace_manifest: captureWorkspaceManifest(),
                summary: 'collision attempt',
                head_event_ids: [],
                created_at: new Date().toISOString(),
              },
              events: [],
            },
          ],
          journal_events: [{
            schema_version: SCHEMA_VERSION,
            journal_event_id: 'anc_xtc_base',
            space_id: 'thr_xtc',
            coordinator_lineage_id: init.main_stream_id,
            event_type: 'core:coordinator_designated',
            actor_lineage_id: init.main_stream_id,
            causal_predecessors: [],
            commit_txn_id: 'pending',
            coordinator_epoch: 2,
            created_at: new Date().toISOString(),
            data: { coordinator_lineage_id: init.main_stream_id },
          }],
        }),
      /collides with an anchor identity/,
      'journal event id colliding with an anchor must be rejected at write time',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('packReconcile fail-closes on divergent_heads merge target (xaudit8 r3)', () => {
  const homeA = makeTempHome('divtgt-a');
  const homeB = makeTempHome('divtgt-b');
  try {
    const svcA = new ThreadPassService({ homeDir: homeA });
    svcA.initThread({ projectId: 'proj_dt', threadId: 'thr_dt', mainStreamId: 'strm_main' });
    const layoutA = svcA.engine.getLayout('proj_dt', 'thr_dt');
    const layoutB = new LocalOfflineEngine(threadpassEngineOptions({ homeDir: homeB })).getLayout('proj_dt', 'thr_dt');
    fs.mkdirSync(path.dirname(layoutB.rootDir), { recursive: true });
    fs.cpSync(layoutA.rootDir, layoutB.rootDir, { recursive: true });
    const svcB = new ThreadPassService({ homeDir: homeB });
    {
      const pinParams = { projectId: 'proj_dt', deviceId: svcB.engine.identity.device_id, publicKeySpkiB64: svcB.engine.identity.public_key_spki_b64 };
      const pinDesc = svcA.describeDevicePinOperation(pinParams);
      svcA.pinDeviceKey(pinParams.projectId, pinParams.deviceId, pinParams.publicKeySpkiB64, undefined, svcA.issueConfirmationProofForTrustedChannel(pinDesc.authorization_text, 'authorize_instruction', 'local_cli'));
    }
    svcA.ingestReply({ projectId: 'proj_dt', threadId: 'thr_dt', streamId: 'strm_main', rawText: 'assistant: head A' });
    svcB.ingestReply({ projectId: 'proj_dt', threadId: 'thr_dt', streamId: 'strm_main', rawText: 'assistant: head B' });
    const wlB = svcB.engine.collectSyncableWhitelist('proj_dt', 'thr_dt');
    for (const rel of wlB.files) {
      const src = path.join(layoutB.rootDir, ...rel.split('/'));
      const dst = path.join(layoutA.rootDir, ...rel.split('/'));
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      if (!fs.existsSync(dst)) fs.copyFileSync(src, dst);
    }
    const fsck = svcA.runFsck('proj_dt', 'thr_dt', { rebuildSqlite: true });
    assert.equal(fsck.stream_health['strm_main'], 'divergent_heads');
    svcA.adoptExternal({ projectId: 'proj_dt', threadId: 'thr_dt', sourceLabel: 'ai_x', rawText: 'ext', streamId: 'strm_x' });
    assert.throws(
      () => svcA.packReconcile({ projectId: 'proj_dt', threadId: 'thr_dt', sourceStreamIds: ['strm_x'] }),
      /divergent_heads/,
      'merging external evidence into a divergent target must fail closed',
    );
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('L9: recovery isolates wedged txns loudly instead of throwing or silently spinning (xiaob ledger-12)', () => {
  const home = makeTempHome('l9-wedge');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_l9', threadId: 'thr_l9' });
    const store = svc.engine.openStore('proj_l9', 'thr_l9');
    const headBefore = store.getLineage(init.main_stream_id)!.head_anchor_id!;
    store.close();

    const newAnc = {
      anchor_id: 'anc_l9_fwd',
      space_id: 'thr_l9',
      lineage_id: init.main_stream_id,
      parents: [headBefore],
      workspace_manifest: {
        schema_version: SCHEMA_VERSION,
        workspace_id: 'ws_none',
        workspace_kind: 'none' as const,
        vcs: 'none' as const,
        dirty_files: [],
        untracked_files: [],
        ignored_files: [],
        manifest_hash: '0'.repeat(64),
        captured_at: new Date().toISOString(),
      },
      hlc: { wall_ms: Date.now(), counter: 0, node_id: 'test' },
      created_at: new Date().toISOString(),
    };
    // crash shape: cert linked, sqlite commit never happened → committed_pending_publish
    assert.throws(
      () =>
        svc.engine.executeTransaction(
          'proj_l9',
          {
            space_id: 'thr_l9',
            affected_lineages: [
              {
                lineage_id: init.main_stream_id,
                expected_parent_head: headBefore,
                anchor: newAnc as never,
                events: [
                  {
                    schema_version: SCHEMA_VERSION,
                    kind: 'event',
                    event_id: 'evt_l9_1',
                    lineage_id: init.main_stream_id,
                    seq: 2,
                    commit_txn_id: 'pending',
                    trust_tier: 'human_authority',
                    provenance: {
                      capture_origin: 'test',
                      verification_method: 'local_cli_direct',
                      source_event_ref: '1',
                      adapter_version: '0.1.0',
                    },
                    created_at: new Date().toISOString(),
                    payload: { type: 'threadpass:human_message', text: 'wedge test' } as ThreadPassEventRecord['payload'],
                  },
                ],
              },
            ],
          },
          {
            afterFinalizedLinkBeforeSqliteCommit: () => {
              throw new SimulatedCrashError('simulated crash');
            },
          },
        ),
      SimulatedCrashError,
    );

    const layout = svc.engine.getLayout('proj_l9', 'thr_l9');
    const committedDir = layout.txnsCommittedDir;
    const stuckTxn = fs.readdirSync(committedDir).find((f) => f.endsWith('.finalized.json') && !f.startsWith(init.txn_id))!;
    const stuckTxnId = stuckTxn.replace('.finalized.json', '');

    // shape 1: corrupt the committed manifest — pre-fix recovery threw and wedged the whole loop;
    // post-fix the txn is reported blocked and the loop completes honestly
    const manifestPath = path.join(committedDir, `${stuckTxnId}.manifest.json`);
    const corrupted = readCommittedManifestAny(committedDir, stuckTxnId) as unknown as Record<string, unknown>;
    corrupted.txn_id = 'txn_evil_tamper';
    writeCommittedManifestAny(committedDir, stuckTxnId, corrupted as never);
    const rec1 = svc.engine.recoverPendingTransactions('proj_l9', 'thr_l9');
    assert.equal(rec1.rolledForward.length, 0);
    assert.equal(rec1.blocked.length, 1);
    assert.equal(rec1.blocked[0]!.txn_id, stuckTxnId);
    assert.match(rec1.blocked[0]!.reason, /corrupted manifest or certificate/i);

    // shape 2: cert+manifest+staging all gone — the old silent-continue shape is now loud
    fs.rmSync(manifestPath, { force: true });
    fs.rmSync(path.join(committedDir, `${stuckTxnId}.finalized.json`), { force: true });
    for (const d of [layout.blobsStagingDir, layout.historyStagingDir]) {
      fs.rmSync(path.join(d, stuckTxnId), { recursive: true, force: true });
    }
    for (const f of [
      path.join(layout.journalStagingDir, `${stuckTxnId}.jsonl`),
      path.join(layout.txnsStagingDir, `${stuckTxnId}.manifest.json`),
      path.join(layout.txnsStagingDir, `${stuckTxnId}.intent.json`),
    ]) fs.rmSync(f, { force: true });
    const rec2 = svc.engine.recoverPendingTransactions('proj_l9', 'thr_l9');
    assert.equal(rec2.blocked.length, 1);
    assert.match(rec2.blocked[0]!.reason, /staging closure missing/);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('L10: retiring a device key auto-pins its locally certified txns — certification is a point-in-time fact (xiaob ledger-12)', () => {
  const home = makeTempHome('l10-retire');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_l10', threadId: 'thr_l10', mainStreamId: 'strm_main' });
    const obs = svc.observeLifecycle({
      projectId: 'proj_l10', threadId: 'thr_l10', streamId: 'strm_main',
      state: 'active', source: 'probe', evidence: { purpose: 'pre-retire commit' },
    });
    const deviceId = svc.engine.identity.device_id;
    const desc = svc.describeDeviceRevokeOperation({ projectId: 'proj_l10', deviceId, status: 'retired' });
    svc.revokeOrRetireDeviceKey(
      'proj_l10', deviceId, 'retired', [],
      svc.issueConfirmationProofForTrustedChannel(desc.authorization_text, 'authorize_instruction', 'local_cli'),
    );
    const stored = loadTrustedDeviceKeys(home).keys.find((k) => k.device_id === deviceId && k.namespace_id === 'proj_l10')!;
    assert.equal(stored.status, 'retired');
    // both the init txn and the observe txn were certified by this device while active —
    // benign rotation must not retro-actively wedge their recovery/verification
    assert.ok(stored.pinned_txn_ids.includes(init.txn_id), 'init txn auto-pinned');
    assert.ok(stored.pinned_txn_ids.includes(obs.txn_id), 'observe txn auto-pinned');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('appendToSegment must throw on divergent bytes in a pinned range, not silently overwrite corruption evidence (xiaoc series-2 round-4 probe)', () => {
  // the appendToSegment doctrine comment states: "identical re-publication is a no-op,
  // divergent bytes at the pinned range are corruption evidence and throw". The
  // implementation does neither half of that sentence: divergent existing bytes fall
  // through to an unconditional pwrite that silently OVERWRITES them — corruption of
  // committed content (bit rot, torn foreign write, adversarial flip) is laundered into
  // a clean file with zero evidence surfaced, and the repair destroys exactly the
  // forensic material fsck exists to preserve. Legitimate crash recovery needs only
  // torn-PREFIX tolerance: existing bytes that are a byte-for-byte prefix-consistent
  // subset of the incoming content.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-seg-probe-'));
  try {
    const file = path.join(dir, 'seg_probe_000001.jsonl');
    const content = Buffer.from('{"committed":"transaction","padding":"aaaaaaaaaaaaaaaaaaaaaaaaaaaa"}\n');
    const first = appendToSegment(file, 0, content);
    assert.equal(first.status, 'appended');
    // corrupt a byte in the MIDDLE of the committed range — not a torn prefix shape
    {
      const fd = fs.openSync(file, 'r+');
      const evil = Buffer.from('X');
      fs.writeSync(fd, evil, 0, 1, 15);
      fs.closeSync(fd);
    }
    // republish of the same committed bytes must surface corruption evidence, not launder it
    assert.throws(
      () => appendToSegment(file, 0, content),
      /corrupt|divergen|mismatch/i,
      'divergent bytes at a pinned range must throw corruption evidence — silent overwrite launders bit rot/foreign writes into a clean file',
    );
    // control 1: torn prefix (crash mid-write) must still repair idempotently
    const file2 = path.join(dir, 'seg_probe_000002.jsonl');
    {
      const fd = fs.openSync(file2, 'w');
      fs.writeSync(fd, content, 0, 10, 0); // torn: only first 10 bytes landed
      fs.closeSync(fd);
    }
    const repaired = appendToSegment(file2, 0, content);
    assert.equal(repaired.status, 'appended', 'torn prefix overwrite is legitimate crash recovery');
    assert.deepEqual(fs.readFileSync(file2), content);
    // control 2: identical re-publish remains a no-op
    const again = appendToSegment(file2, 0, content);
    assert.equal(again.status, 'idempotent_hit');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('lease liveness must distinguish pid reuse — a dead owner whose pid was recycled must not wedge the stream forever (xiaoc series-2 round-5 probe)', () => {
  // lease takeover trusts isPidAlive(pid) as ownership evidence. Pids are RECYCLED: after
  // the owner crashes, the OS hands the pid to an unrelated process — or a container
  // restart reproducibly reassigns the same small pid set (pid 1 in containers) — and the
  // wedged lease then blocks every future commit on the stream with CommitConflictError
  // forever: crash + pid reuse = permanent availability wedge with no attacker and no
  // recovery path short of hand-editing SQLite. The owner_token carries no binding to the
  // owning PROCESS INSTANCE, so liveness of the pid number is all the design consults.
  if (process.platform !== 'linux') return; // /proc starttime corroboration is Linux-specific in this probe
  const home = makeTempHome('pidreuse');
  const child = spawn('sleep', ['30']);
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_pr', threadId: 'thr_pr' });
    const engine = svc.engine as unknown as {
      clock: { bootEpoch(): string; clockDomainId(): string; monotonicNs(): bigint };
      openStore(p: string, t: string): { db: { prepare(q: string): { run(...a: unknown[]): void } }; close(): void };
    };
    // pid reuse shape: the dead owner's lease token carries the OWNER's starttime, which
    // diverges from the starttime of whatever process now holds the recycled pid. Simulated
    // by embedding startTicks+1 — from the lease's perspective the live child at this pid is
    // a different process instance than the owner that wrote the token.
    const stat = fs.readFileSync(`/proc/${child.pid}/stat`, 'utf8');
    const afterComm = stat.slice(stat.lastIndexOf(')') + 2).split(' ');
    const startTicks = afterComm[19]; // field 22 (starttime) — index 19 after comm
    const store = svc.engine.openStore('proj_pr', 'thr_pr');
    const farFuture = ((svc.engine as unknown as { clock: { monotonicNs(): bigint } }).clock.monotonicNs() + BigInt(3600e9)).toString();
    (store as unknown as { db: { prepare(q: string): { run(...a: unknown[]): void } } }).db.prepare(
      `INSERT INTO lineage_leases(lineage_id, txn_id, owner_token, fencing_epoch, clock_domain_id, boot_epoch, lease_until_mono_ns, lease_state, pid)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?)`,
    ).run(
      init.main_stream_id, 'txn_dead_owner', `own_${child.pid}_${(BigInt(startTicks) + 1n).toString()}_deadbeef`, 1,
      (svc.engine as never as { clock: { clockDomainId(): string } }).clock.clockDomainId(),
      (svc.engine as never as { clock: { bootEpoch(): string } }).clock.bootEpoch(),
      farFuture, child.pid,
    );
    store.close();
    // the dead owner's lease must not block us: pid reuse means the live process at that pid
    // is NOT the owner. Pre-fix this throws CommitConflictError forever (wedge); the fix
    // corroborates process-instance identity via /proc starttime and reclaims the stream.
    const storeHead = svc.engine.openStore('proj_pr', 'thr_pr');
    const headBefore = storeHead.getLineage(init.main_stream_id)!.head_anchor_id!;
    storeHead.close();
    let wedged = false;
    try {
      svc.engine.executeTransaction('proj_pr', {
        space_id: 'thr_pr',
        affected_lineages: [
          {
            lineage_id: init.main_stream_id,
            expected_parent_head: headBefore,
            anchor: {
              anchor_id: 'anc_reclaim',
              space_id: 'thr_pr',
              lineage_id: init.main_stream_id,
              parents: [headBefore],
              workspace_manifest: {
                schema_version: SCHEMA_VERSION,
                workspace_id: 'ws_none',
                workspace_kind: 'none' as const,
                vcs: 'none' as const,
                dirty_files: [],
                untracked_files: [],
                status_hash: sha256Hex('none'),
                completeness: 'complete' as const,
                blind_spots: [],
              },
              summary: 'reclaim after pid reuse',
              head_event_ids: ['evt_reclaim_1'],
              created_at: new Date().toISOString(),
            },
            events: [
              {
                schema_version: SCHEMA_VERSION,
                kind: 'event',
                event_id: 'evt_reclaim_1',
                lineage_id: init.main_stream_id,
                seq: 2,
                commit_txn_id: 'pending',
                trust_tier: 'human_authority',
                provenance: {
                  capture_origin: 'test',
                  verification_method: 'local_cli_direct',
                  source_event_ref: '1',
                  adapter_version: '0.1.0',
                },
                created_at: new Date().toISOString(),
                payload: { type: 'threadpass:human_message', text: 'reclaim test' } as ThreadPassEventRecord['payload'],
              },
            ],
          },
        ],
      });
    } catch (err) {
      if (/reserved by txn|locked by/i.test(String(err))) wedged = true;
      else throw err;
    }
    assert.equal(wedged, false, 'stream wedged by pid-reused dead-owner lease — permanent availability loss');
  } finally {
    child.kill();
    fs.rmSync(home, { recursive: true, force: true });
  }
});


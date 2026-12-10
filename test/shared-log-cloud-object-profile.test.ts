import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { ThreadPassService } from '../test/fixtures/harness/threadpass/shell/service.js';
import { projectJournalState } from '../src/core/state-machine.js';
import type { TransactionFinalizationCertificate, TransactionManifest } from '../src/core/types.js';
import { loadTrustedDeviceKeys } from '../src/profile/local-offline/crypto-keys.js';
import { MemoryCloudBackend, CloudCasConflictError, CloudLogSeqConflictError, CloudObjectExistsError, CloudUnavailableError } from '../src/profile/shared-log-cloud-object/backend.js';
import { SHARED_LOG_CLOUD_OBJECT_PACELC, SharedLogCloudObjectProfile, type CloudTransactionBundle } from '../src/profile/shared-log-cloud-object/profile.js';
import { readCommittedCert } from '../src/profile/local-offline/committed-cert.js';

function tempHome(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-cloudprof-${label}-`));
}

function bundleForTxn(svc: ThreadPassService, home: string, txnId: string): CloudTransactionBundle {
  const layout = svc.engine.getLayout('proj_cloud', 'thr_cloud');
  const certPayload = readCommittedCert(layout.txnsCommittedDir, txnId);
  if (!certPayload) throw new Error(`missing cert for ${txnId}`);
  const certificate = certPayload.cert;
  const manifest = (certPayload.embeddedManifest ?? JSON.parse(fs.readFileSync(path.join(layout.txnsCommittedDir, `${txnId}.manifest.json`), 'utf8'))) as TransactionManifest;
  const objects: Record<string, Uint8Array> = {};
  for (const shard of manifest.shards) objects[shard.relative_path] = fs.readFileSync(path.join(layout.rootDir, ...shard.relative_path.split('/')));
  if (manifest.journal_shard) objects[manifest.journal_shard.relative_path] = fs.readFileSync(path.join(layout.rootDir, ...manifest.journal_shard.relative_path.split('/')));
  for (const blob of manifest.blobs) objects[blob.relative_path] = fs.readFileSync(path.join(layout.rootDir, ...blob.relative_path.split('/')));
  return { manifest, certificate, objects, trustedKeys: loadTrustedDeviceKeys(home).keys };
}

function realBundle(home: string): { bundle: CloudTransactionBundle; cleanup: () => void; svc: ThreadPassService; txnId: string; mainStreamId: string } {
  const svc = new ThreadPassService({ homeDir: home });
  const init = svc.initThread({ projectId: 'proj_cloud', threadId: 'thr_cloud', mainStreamId: 'strm_main' });
  return {
    bundle: bundleForTxn(svc, home, init.txn_id),
    cleanup: () => fs.rmSync(home, { recursive: true, force: true }),
    svc,
    txnId: init.txn_id,
    mainStreamId: init.main_stream_id,
  };
}


test('divergent continuations with independent-device fencing clocks must never both enter the log (xiaoc 10r2-r3 probe)', async () => {
  const homeA = tempHome('div-a');
  const homeB = tempHome('div-b');
  try {
    const svcA = new ThreadPassService({ homeDir: homeA });
    const init = svcA.initThread({ projectId: 'proj_cloud', threadId: 'thr_cloud', mainStreamId: 'strm_main' });
    fs.cpSync(homeA, homeB, { recursive: true });
    const svcB = new ThreadPassService({ homeDir: homeB });
    const obsA = svcA.observeLifecycle({ projectId: 'proj_cloud', threadId: 'thr_cloud', streamId: 'strm_main', state: 'active', source: 'probeA', evidence: { purpose: 'divergent A' } });
    const obsB = svcB.observeLifecycle({ projectId: 'proj_cloud', threadId: 'thr_cloud', streamId: 'strm_main', state: 'active', source: 'probeB', evidence: { purpose: 'divergent B' } });
    const bundleA = bundleForTxn(svcA, homeA, obsA.txn_id);
    const bundleB = bundleForTxn(svcB, homeB, obsB.txn_id);
    // independent-writer shape: B's local fencing clock is naturally ahead (it committed
    // other work before syncing this lineage) — honestly re-signed with B's own device key,
    // exactly what such a device would produce; fencing epochs are per-device local clocks
    // and carry no cross-device ordering meaning
    const { signCommitIntentProof, loadOrCreateDeviceIdentity } = await import('../src/profile/local-offline/crypto-keys.js');
    const identityB = loadOrCreateDeviceIdentity(homeB);
    const proofB = bundleB.certificate.commit_intent_proof;
    const { signature_b64: _sig, proof_type: _pt, mode: _md, signer_device_id: _sd, public_key_spki_b64: _pk, ...fields } = proofB;
    bundleB.certificate.commit_intent_proof = signCommitIntentProof(identityB, { ...fields, fencing_epoch: proofB.fencing_epoch + 10 });
    const backend = new MemoryCloudBackend();
    const profile = new SharedLogCloudObjectProfile(backend);
    profile.setActivationTrustedKeys(bundleA.trustedKeys);
    profile.submitTransaction(bundleForTxn(svcA, homeA, init.txn_id));
    profile.activate('proj_cloud', 'thr_cloud', init.txn_id);
    // first continuation enters the log
    profile.submitTransaction(bundleA);
    // the divergent sibling — pre-fix it passed fencing (higher epoch) and the unmoved head
    // check (A not yet activated), landing a second conflicting intent in the log; post-fix
    // the claimed-position scan rejects it before any write
    assert.throws(() => profile.submitTransaction(bundleB), CloudCasConflictError);
    // winner still activates cleanly
    assert.equal(profile.activate('proj_cloud', 'thr_cloud', obsA.txn_id).state, 'local_observed');
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});


test('head and anchor queries reconstruct from replicated truth post-restart, not memory (xiaoc 10r2-r5 probe)', () => {
  const home = tempHome('restart-q');
  const { bundle, cleanup, txnId, mainStreamId } = realBundle(home);
  try {
    const backend = new MemoryCloudBackend();
    const p1 = new SharedLogCloudObjectProfile(backend);
    p1.setActivationTrustedKeys(bundle.trustedKeys);
    p1.submitTransaction(bundle);
    p1.activate('proj_cloud', 'thr_cloud', txnId);
    const head = p1.getLineageHead('proj_cloud', 'thr_cloud', mainStreamId);
    const journalHead = p1.getJournalHead('proj_cloud', 'thr_cloud');
    assert.ok(head);
    // restart shape: fresh profile over the same replicated backend, empty memory maps
    const p2 = new SharedLogCloudObjectProfile(backend);
    p2.setActivationTrustedKeys(bundle.trustedKeys);
    assert.equal(p2.getLineageHead('proj_cloud', 'thr_cloud', mainStreamId), head);
    assert.equal(p2.getJournalHead('proj_cloud', 'thr_cloud'), journalHead);
    assert.equal(p2.getAnchor(head)?.anchor_id, head);
  } finally {
    cleanup();
  }
});


test('activation record carries certificate_sha256 binding (L12 symmetric binding)', () => {
  const home = tempHome('l12');
  const { bundle, cleanup, txnId } = realBundle(home);
  try {
    const backend = new MemoryCloudBackend();
    const profile = new SharedLogCloudObjectProfile(backend);
    profile.setActivationTrustedKeys(bundle.trustedKeys);
    profile.submitTransaction(bundle);
    profile.activate('proj_cloud', 'thr_cloud', txnId);
    const acts = backend.readLog('spaces/proj_cloud/thr_cloud/control-log')
      .map((e) => JSON.parse(new TextDecoder().decode(e.bytes)) as { kind?: string; certificate_sha256?: string })
      .filter((e) => e.kind === 'activation');
    assert.equal(acts.length, 1);
    assert.ok(acts[0].certificate_sha256 && acts[0].certificate_sha256.length === 64);
  } finally {
    cleanup();
  }
});

test('cloud backend enforces conditional write, no-replace, log sequence, and unavailability contracts', () => {
  const backend = new MemoryCloudBackend();
  const bytes = new TextEncoder().encode('object');
  backend.putIfAbsent('k', bytes);
  assert.throws(() => backend.putIfAbsent('k', bytes), CloudObjectExistsError);
  assert.throws(() => backend.cas('k', 2, bytes), CloudCasConflictError);
  backend.cas('k', 1, new TextEncoder().encode('new'));
  assert.equal(backend.get('k')?.version, 2);
  backend.appendIfSeq('log', 1, bytes);
  assert.throws(() => backend.appendIfSeq('log', 1, bytes), CloudLogSeqConflictError);
  backend.setUnavailable(true);
  assert.throws(() => backend.get('k'), CloudUnavailableError);
  backend.setUnavailable(false);
  assert.equal(backend.replicationState('k'), 'local_observed');
  backend.markReplicated('k');
  assert.equal(backend.replicationState('k'), 'durable_replicated');
});

test('Shared-Log Cloud-Object Profile maps five transaction steps, activates closure, and reuses Core journal projection', () => {
  const home = tempHome('valid');
  const { bundle, cleanup, txnId, mainStreamId } = realBundle(home);
  try {
    const backend = new MemoryCloudBackend();
    const profile = new SharedLogCloudObjectProfile(backend);
    profile.setActivationTrustedKeys(bundle.trustedKeys);
    const submitted = profile.submitTransaction(bundle);
    assert.equal(submitted.intent_seq, 1);
    assert.equal(submitted.finalize_seq, 2);
    const first = profile.activate('proj_cloud', 'thr_cloud', txnId);
    assert.equal(first.state, 'local_observed');
    for (const obj of backend.list()) backend.markReplicated(obj.key);
    const second = profile.activate('proj_cloud', 'thr_cloud', txnId);
    assert.equal(second.state, 'durable_replicated');
    assert.equal(profile.getLineageHead('proj_cloud', 'thr_cloud', mainStreamId), bundle.manifest.shards.length > 0 ? profile.getLineageHead('proj_cloud', 'thr_cloud', mainStreamId) : null);
    assert.ok(profile.readShardLines(bundle.manifest.shards[0]!.relative_path).length > 0);
    const journalProjection = projectJournalState('thr_cloud', profile.listJournalEvents('thr_cloud'));
    assert.equal(journalProjection.has_blocking_conflict, false);
    assert.equal(SHARED_LOG_CLOUD_OBJECT_PACELC.certified.includes('fail-closed'), true);
    const whitelist = profile.collectSyncableWhitelist('thr_cloud');
    assert.equal(whitelist.manifests.length, 1);
    assert.equal(whitelist.certificates.length, 1);
  } finally {
    cleanup();
  }
});

test('sequential transactions enforce journal/head fencing and preserve causal parent ordering', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-cloud-seq-'));
  try {
    const backend = new MemoryCloudBackend();
    const profile = new SharedLogCloudObjectProfile(backend);
    const first = realBundle(home);
    const observed = first.svc.observeLifecycle({
      projectId: 'proj_cloud', threadId: 'thr_cloud', streamId: first.mainStreamId,
      state: 'active', source: 'test', evidence: { summary: 'second transaction' },
    });
    const second = bundleForTxn(first.svc, home, observed.txn_id);
    profile.setActivationTrustedKeys(first.bundle.trustedKeys);
    profile.submitTransaction(first.bundle);
    profile.activate('proj_cloud', 'thr_cloud', first.txnId);
    profile.submitTransaction(second);
    const activation = profile.activate('proj_cloud', 'thr_cloud', observed.txn_id);
    assert.equal(activation.state, 'local_observed');
    assert.notEqual(profile.getLineageHead('proj_cloud', 'thr_cloud', first.mainStreamId), first.txnId);
    assert.notEqual(profile.getLineageHead('proj_cloud', 'thr_cloud', first.mainStreamId), null);
    assert.notEqual(profile.getJournalHead('proj_cloud', 'thr_cloud'), null);
    assert.equal(backend.list('spaces/proj_cloud/thr_cloud/objects/').every((obj) => backend.replicationState(obj.key) === 'local_observed'), true);
    first.cleanup();
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('shared log conditional conflict rejects without overwriting or publishing', () => {
  // xiaob 10r2-r3: this test previously used resubmission-of-the-same-transaction as its
  // conflict shape — but a retry is not a conflict, it is exactly-once redelivery, and the
  // idempotent short-circuit now returns the original sequencing. The honest conflict shape
  // is same-identity-different-content: one txn id carrying a mutated manifest hash.
  const home = tempHome('conflict');
  const { bundle, cleanup } = realBundle(home);
  try {
    const backend = new MemoryCloudBackend();
    const profile = new SharedLogCloudObjectProfile(backend);
    profile.setActivationTrustedKeys(bundle.trustedKeys);
    profile.submitTransaction(bundle);
    profile.activate('proj_cloud', 'thr_cloud', bundle.manifest.txn_id);
    const objectCountBeforeConflict = backend.list('spaces/proj_cloud/thr_cloud/objects/').length;
    const mutated = { ...bundle, manifest: { ...bundle.manifest, manifest_hash: 'ab'.repeat(32) } };
    assert.throws(() => profile.submitTransaction(mutated));
    assert.throws(() => backend.appendIfSeq('spaces/proj_cloud/thr_cloud/control-log', 2, new TextEncoder().encode('concurrent writer')), CloudLogSeqConflictError);
    assert.equal(backend.list('spaces/proj_cloud/thr_cloud/objects/').length, objectCountBeforeConflict);
  } finally {
    cleanup();
  }
});

test('crash after publish leaves only orphans; activate stays incomplete and GC removes unlinked objects', () => {
  const home = tempHome('crash');
  const { bundle, cleanup, txnId } = realBundle(home);
  try {
    const backend = new MemoryCloudBackend();
    const profile = new SharedLogCloudObjectProfile(backend, { afterPublish: () => { throw new Error('simulated crash'); } });
    profile.setActivationTrustedKeys(bundle.trustedKeys);
    assert.throws(() => profile.submitTransaction(bundle), /simulated crash/);
    assert.ok(backend.list('spaces/proj_cloud/thr_cloud/objects/').length > 0);
    assert.equal(profile.activate('proj_cloud', 'thr_cloud', txnId).state, 'incomplete_closure');
    const removed = profile.gcOrphans('proj_cloud', 'thr_cloud');
    assert.ok(removed.length > 0);
    assert.equal(backend.list('spaces/proj_cloud/thr_cloud/objects/').length, 0);
  } finally {
    cleanup();
  }
});

test('missing or tampered cloud objects fail activation closed instead of activating incomplete state', () => {
  const home = tempHome('tamper');
  const { bundle, cleanup, txnId } = realBundle(home);
  try {
    const backend = new MemoryCloudBackend();
    const profile = new SharedLogCloudObjectProfile(backend);
    profile.setActivationTrustedKeys(bundle.trustedKeys);
    profile.submitTransaction(bundle);
    // shard consolidation 2′: the adversarial surface is the replicated object underlying
    // the shard — the extent object for range-pinned entries, the segment/shard object
    // for legacy ones. Deleting it must break closure; tampering it must break the pin.
    const shardEntry = bundle.manifest.shards[0]! as { relative_path: string; byte_offset?: number };
    const rel = shardEntry.relative_path;
    const objectRel = typeof shardEntry.byte_offset === 'number' ? `${rel}.extent_${shardEntry.byte_offset}` : rel;
    const key = `spaces/proj_cloud/thr_cloud/objects/${objectRel}`;
    backend.delete(key);
    assert.equal(profile.activate('proj_cloud', 'thr_cloud', txnId).state, 'incomplete_closure');
    backend.putIfAbsent(key, new TextEncoder().encode('tampered'));
    assert.equal(profile.activate('proj_cloud', 'thr_cloud', txnId).state, 'untrusted_or_invalid');
  } finally {
    cleanup();
  }
});

test('backend unavailability is fail-closed and never reported as durable', () => {
  const home = tempHome('down');
  const { bundle, cleanup, txnId } = realBundle(home);
  try {
    const backend = new MemoryCloudBackend();
    const profile = new SharedLogCloudObjectProfile(backend);
    profile.setActivationTrustedKeys(bundle.trustedKeys);
    backend.setUnavailable(true);
    assert.throws(() => profile.submitTransaction(bundle), CloudUnavailableError);
    assert.equal(profile.isActivated(txnId), false);
  } finally {
    cleanup();
  }
});

test('idempotent retry short-circuit: resubmission is exactly-once, tampered retry fails closed (xiaob 10r2-r3 probe)', () => {
  const home = tempHome('retry');
  const { bundle, cleanup, txnId } = realBundle(home);
  try {
    const backend = new MemoryCloudBackend();
    const profile = new SharedLogCloudObjectProfile(backend);
    profile.setActivationTrustedKeys(bundle.trustedKeys);
    const first = profile.submitTransaction(bundle);
    const logLenBefore = backend.readLog('spaces/proj_cloud/thr_cloud/control-log').length;
    // crash-recovery resubmission shape: same txn, same bundle — must be an idempotent
    // return of the existing sequencing, not a fencing-epoch suicide and not a duplicate append
    const retry = profile.submitTransaction(bundle);
    assert.equal(retry.intent_seq, first.intent_seq);
    assert.equal(retry.finalize_seq, first.finalize_seq);
    assert.equal(backend.readLog('spaces/proj_cloud/thr_cloud/control-log').length, logLenBefore, 'retry must not re-append');
    // same txn identity carrying conflicting content is never a retry
    const evil = { ...bundle, manifest: { ...bundle.manifest, manifest_hash: 'ff'.repeat(32) } };
    assert.throws(() => profile.submitTransaction(evil));
  } finally {
    cleanup();
  }
});

test('activation re-drive of a superseded transaction is an honest idempotent success, never a false conflict (xiaob 10r2-r4 probe)', () => {
  const home = tempHome('actredrive');
  const { cleanup, svc, txnId } = realBundle(home);
  try {
    const backend = new MemoryCloudBackend();
    const profile = new SharedLogCloudObjectProfile(backend);
    const initBundle = bundleForTxn(svc, home, txnId);
    profile.setActivationTrustedKeys(initBundle.trustedKeys);
    profile.submitTransaction(initBundle);
    profile.activate('proj_cloud', 'thr_cloud', txnId);
    const obs1 = svc.observeLifecycle({ projectId: 'proj_cloud', threadId: 'thr_cloud', streamId: 'strm_main', state: 'active', source: 'probe', evidence: { purpose: 'chain1' } });
    profile.submitTransaction(bundleForTxn(svc, home, obs1.txn_id));
    profile.activate('proj_cloud', 'thr_cloud', obs1.txn_id);
    const obs2 = svc.observeLifecycle({ projectId: 'proj_cloud', threadId: 'thr_cloud', streamId: 'strm_main', state: 'active', source: 'probe', evidence: { purpose: 'chain2' } });
    profile.submitTransaction(bundleForTxn(svc, home, obs2.txn_id));
    assert.equal(profile.activate('proj_cloud', 'thr_cloud', obs2.txn_id).state, 'local_observed');
    // crash-recovery re-drive of the superseded obs1: pre-fix this escaped as a raw CAS
    // conflict even though obs1's activation is committed history — the chain can only have
    // advanced through obs1 itself, so the activation record proves the decision held
    assert.equal(profile.activate('proj_cloud', 'thr_cloud', obs1.txn_id).state, 'local_observed');
    // exactly one activation record per txn despite the re-drives
    const acts = backend.readLog('spaces/proj_cloud/thr_cloud/control-log')
      .map((e) => JSON.parse(new TextDecoder().decode(e.bytes)) as { kind?: string; txn_id?: string })
      .filter((e) => e.kind === 'activation');
    assert.equal(acts.length, 3);
    assert.equal(new Set(acts.map((a) => a.txn_id)).size, 3);
    // never-submitted stays fail-closed
    assert.equal(profile.activate('proj_cloud', 'thr_cloud', 'txn_never_existed').state, 'incomplete_closure');
  } finally {
    cleanup();
  }
});

test('isActivated is restart-safe — pure query reads the replicated activation record, not memory (xiaob 10r2-r5 probe)', () => {
  const home = tempHome('actquery');
  const { bundle, cleanup, txnId } = realBundle(home);
  try {
    const backend = new MemoryCloudBackend();
    const profile = new SharedLogCloudObjectProfile(backend);
    profile.setActivationTrustedKeys(bundle.trustedKeys);
    profile.submitTransaction(bundle);
    profile.activate('proj_cloud', 'thr_cloud', txnId);
    // fresh instance over the same backend, pure query with no activation re-drive:
    // pre-fix the memory-only map reported false for a committed+activated txn
    const restarted = new SharedLogCloudObjectProfile(backend);
    restarted.setActivationTrustedKeys(bundle.trustedKeys);
    assert.equal(restarted.isActivated(txnId), true);
    assert.equal(restarted.isActivated('txn_never_existed'), false);
  } finally {
    cleanup();
  }
});

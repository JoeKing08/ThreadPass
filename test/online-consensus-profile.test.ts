import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ThreadPassService } from '../test/fixtures/harness/threadpass/shell/service.js';
import { loadTrustedDeviceKeys } from '../src/profile/local-offline/crypto-keys.js';
import type { TransactionFinalizationCertificate, TransactionManifest } from '../src/core/types.js';
import { MemoryQuorumBackend, LeaderFencingError, QuorumCertificateError, QuorumConflictError, QuorumUnavailableError } from '../src/profile/online-consensus/backend.js';
import { ONLINE_CONSENSUS_PACELC, OnlineConsensusProfile, type ConsensusTransactionBundle } from '../src/profile/online-consensus/profile.js';
import { readCommittedCert } from '../src/profile/local-offline/committed-cert.js';

function makeHome(): string { return fs.mkdtempSync(path.join(os.tmpdir(), 'tp-online-consensus-')); }
function bundleForTxn(svc: ThreadPassService, home: string, txnId: string): ConsensusTransactionBundle {
  const layout = svc.engine.getLayout('proj_online', 'thr_online');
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
function realBundle(home: string): { bundle: ConsensusTransactionBundle; svc: ThreadPassService; txnId: string } {
  const svc = new ThreadPassService({ homeDir: home });
  const init = svc.initThread({ projectId: 'proj_online', threadId: 'thr_online', mainStreamId: 'strm_main' });
  return { bundle: bundleForTxn(svc, home, init.txn_id), svc, txnId: init.txn_id };
}





test('head and anchor queries reconstruct from replicated truth post-restart (xiaoc 10r2-r5 probe)', () => {
  const home = makeHome();
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_online', threadId: 'thr_online', mainStreamId: 'strm_main' });
    const backend = MemoryQuorumBackend.create(3);
    const p1 = new OnlineConsensusProfile(backend);
    const gb = bundleForTxn(svc, home, init.txn_id);
    p1.setActivationTrustedKeys(gb.trustedKeys);
    p1.submitTransaction(gb);
    p1.activate('proj_online', 'thr_online', init.txn_id);
    const head = p1.getLineageHead('proj_online', 'thr_online', 'strm_main');
    assert.ok(head);
    const p2 = new OnlineConsensusProfile(backend);
    p2.setActivationTrustedKeys(gb.trustedKeys);
    assert.equal(p2.getLineageHead('proj_online', 'thr_online', 'strm_main'), head);
    assert.equal(p2.getJournalHead('proj_online', 'thr_online'), p1.getJournalHead('proj_online', 'thr_online'));
    assert.equal(p2.getAnchor(head)?.anchor_id, head);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('activation re-drive of a superseded txn is honest idempotent success, not false conflict (xiaoc 10r2-r4 probe)', () => {
  const home = makeHome();
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_online', threadId: 'thr_online', mainStreamId: 'strm_main' });
    const backend = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(backend);
    const gb = bundleForTxn(svc, home, init.txn_id);
    profile.setActivationTrustedKeys(gb.trustedKeys);
    profile.submitTransaction(gb);
    profile.activate('proj_online', 'thr_online', init.txn_id);
    const obs = svc.observeLifecycle({ projectId: 'proj_online', threadId: 'thr_online', streamId: 'strm_main', state: 'active', source: 'probe', evidence: { purpose: 'cont' } });
    const cb = bundleForTxn(svc, home, obs.txn_id);
    profile.submitTransaction(cb);
    profile.activate('proj_online', 'thr_online', obs.txn_id);
    // genesis is superseded now; re-driving its activation is committed history, not a conflict
    assert.deepEqual(profile.activate('proj_online', 'thr_online', init.txn_id), { state: 'active_committed', stale_read: false });
    // exactly one activation record per txn — the re-drive appended nothing
    const acts = backend.readLog(`spaces/proj_online/thr_online/consensus-log`).value
      .map((b) => JSON.parse(new TextDecoder().decode(b)) as { kind?: string; txn_id?: string })
      .filter((e) => e.kind === 'activation' && e.txn_id === init.txn_id);
    assert.equal(acts.length, 1);
    // never-submitted still fails closed
    assert.equal(profile.activate('proj_online', 'thr_online', 'txn_never').state, 'incomplete_closure');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('activation is restart-safe — certificate sourced from the replicated log, not memory (xiaoc 10r2-r4 probe)', () => {
  const home = makeHome();
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_online', threadId: 'thr_online', mainStreamId: 'strm_main' });
    const backend = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(backend);
    const gb = bundleForTxn(svc, home, init.txn_id);
    profile.setActivationTrustedKeys(gb.trustedKeys);
    profile.submitTransaction(gb);
    profile.activate('proj_online', 'thr_online', init.txn_id);
    const obs = svc.observeLifecycle({ projectId: 'proj_online', threadId: 'thr_online', streamId: 'strm_main', state: 'active', source: 'probe', evidence: { purpose: 'post-restart' } });
    const cb = bundleForTxn(svc, home, obs.txn_id);
    profile.submitTransaction(cb);
    // a fresh profile over the same backend has an empty in-memory certificate map;
    // pre-fix activation crashed with a bare TypeError, post-fix the certificate comes
    // from the log's own quorum-signed intent entry
    const restarted = new OnlineConsensusProfile(backend);
    restarted.setActivationTrustedKeys(gb.trustedKeys);
    // pure query with no re-drive: activation truth comes from the replicated log,
    // not memory (xiaob 10r2-r5 probe)
    assert.equal(restarted.isActivated(init.txn_id), true, 'pure post-restart query must reflect the replicated activation record');
    assert.equal(restarted.isActivated('txn_never_existed'), false);
    assert.deepEqual(restarted.activate('proj_online', 'thr_online', obs.txn_id), { state: 'active_committed', stale_read: false });
    assert.equal(restarted.isActivated(obs.txn_id), true);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('idempotent retry of the same transaction survives precondition gates in both shapes (xiaob 10r2-r2 probe)', () => {
  const home = makeHome();
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_online', threadId: 'thr_online', mainStreamId: 'strm_main' });
    const bundle = bundleForTxn(svc, home, init.txn_id);
    const backend = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(backend);
    profile.setActivationTrustedKeys(bundle.trustedKeys);
    const first = profile.submitTransaction(bundle);
    // shape 1: pre-activation retry — crash-recovery/network retransmit of the SAME txn
    const retryPre = profile.submitTransaction(bundle);
    assert.equal(retryPre.intent_seq, first.intent_seq);
    assert.equal(retryPre.finalize_seq, first.finalize_seq);
    // the retry must not append duplicate entries
    assert.equal(backend.readLog(`spaces/proj_online/thr_online/consensus-log`).value.length, 2);
    profile.activate('proj_online', 'thr_online', init.txn_id);
    // activation appends its own decision record to the log (10r2-r4) — 2 intents/finalizes + 1 activation
    assert.equal(backend.readLog(`spaces/proj_online/thr_online/consensus-log`).value.length, 3);
    // shape 2: post-activation retry — the head has moved past it, still not a conflict
    const retryPost = profile.submitTransaction(bundle);
    assert.equal(retryPost.intent_seq, first.intent_seq);
    assert.equal(backend.readLog(`spaces/proj_online/thr_online/consensus-log`).value.length, 3);
    // legitimate continuation after activation still certifies, sequenced after the activation record
    const obs = svc.observeLifecycle({ projectId: 'proj_online', threadId: 'thr_online', streamId: 'strm_main', state: 'active', source: 'probe', evidence: { purpose: 'continuation after retry' } });
    const cont = bundleForTxn(svc, home, obs.txn_id);
    const r = profile.submitTransaction(cont);
    assert.equal(r.intent_seq, 4);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('divergent continuations must never both certify — certification is the commit decision (xiaoc 10r2-r1 probe)', () => {
  const homeA = makeHome();
  const homeB = makeHome();
  try {
    const svcA = new ThreadPassService({ homeDir: homeA });
    const init = svcA.initThread({ projectId: 'proj_online', threadId: 'thr_online', mainStreamId: 'strm_main' });
    fs.cpSync(homeA, homeB, { recursive: true });
    const svcB = new ThreadPassService({ homeDir: homeB });
    // probe construction: two writers continue the same thread from the same genesis head
    const obsA = svcA.observeLifecycle({ projectId: 'proj_online', threadId: 'thr_online', streamId: 'strm_main', state: 'active', source: 'probeA', evidence: { purpose: 'divergent A' } });
    const obsB = svcB.observeLifecycle({ projectId: 'proj_online', threadId: 'thr_online', streamId: 'strm_main', state: 'active', source: 'probeB', evidence: { purpose: 'divergent B' } });
    const bundleA = bundleForTxn(svcA, homeA, obsA.txn_id);
    const bundleB = bundleForTxn(svcB, homeB, obsB.txn_id);
    const backend = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(backend);
    profile.setActivationTrustedKeys(bundleA.trustedKeys);
    profile.submitTransaction(bundleForTxn(svcA, homeA, init.txn_id));
    profile.activate('proj_online', 'thr_online', init.txn_id);
    // first divergent continuation certifies and activates
    profile.submitTransaction(bundleA);
    assert.deepEqual(profile.activate('proj_online', 'thr_online', obsA.txn_id), { state: 'active_committed', stale_read: false });
    // the divergent sibling is rejected BEFORE certification, never reaching the log —
    // pre-fix it certified and then could never activate, breaking certified-as-commit semantics
    assert.throws(() => profile.submitTransaction(bundleB), QuorumConflictError);
    // and the certified winner remains activatable/consistent
    assert.equal(profile.isActivated(obsA.txn_id), true);
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('conflict rejection also fires pre-activation through claimed-position scan (pipeline attack shape)', () => {
  const homeA = makeHome();
  const homeB = makeHome();
  try {
    const svcA = new ThreadPassService({ homeDir: homeA });
    const init = svcA.initThread({ projectId: 'proj_online', threadId: 'thr_online', mainStreamId: 'strm_main' });
    fs.cpSync(homeA, homeB, { recursive: true });
    const svcB = new ThreadPassService({ homeDir: homeB });
    const obsA = svcA.observeLifecycle({ projectId: 'proj_online', threadId: 'thr_online', streamId: 'strm_main', state: 'active', source: 'probeA', evidence: { purpose: 'pipe A' } });
    const obsB = svcB.observeLifecycle({ projectId: 'proj_online', threadId: 'thr_online', streamId: 'strm_main', state: 'active', source: 'probeB', evidence: { purpose: 'pipe B' } });
    const bundleA = bundleForTxn(svcA, homeA, obsA.txn_id);
    const bundleB = bundleForTxn(svcB, homeB, obsB.txn_id);
    const backend = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(backend);
    profile.setActivationTrustedKeys(bundleA.trustedKeys);
    profile.submitTransaction(bundleForTxn(svcA, homeA, init.txn_id));
    profile.activate('proj_online', 'thr_online', init.txn_id);
    // submit A but do NOT activate — the head object has not moved, yet B must still be
    // rejected because A's pending intent already claims the same position
    profile.submitTransaction(bundleA);
    assert.throws(() => profile.submitTransaction(bundleB), QuorumConflictError);
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('quorum certificate requires threshold signatures and minority cannot certify writes', () => {
  const backend = MemoryQuorumBackend.create(3);
  const subject = { kind: 'test_subject', value: 1 };
  const cert = backend.requestCertificate(subject);
  assert.equal(backend.verifyCertificate(cert, subject), true);
  cert.signatures = cert.signatures.slice(0, 1);
  assert.equal(backend.verifyCertificate(cert, subject), false);
  backend.setReachableMembers(backend.memberIds().slice(0, 1));
  assert.throws(() => backend.requestCertificate(subject), QuorumUnavailableError);
});

test('Online-Consensus Profile certifies before commit intent, publishes closure, and activates', () => {
  const home = makeHome();
  try {
    const backend = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(backend);
    const { bundle, txnId } = realBundle(home);
    profile.setActivationTrustedKeys(bundle.trustedKeys);
    const submitted = profile.submitTransaction(bundle);
    assert.equal(submitted.intent_seq, 1);
    assert.equal(submitted.finalize_seq, 2);
    assert.equal(backend.verifyCertificate(submitted.certificate, {
      kind: 'consensus_commit_intent', txn_id: bundle.manifest.txn_id, namespace_id: bundle.manifest.namespace_id,
      space_id: bundle.manifest.space_id, manifest_hash: bundle.manifest.manifest_hash,
      expected_parent_heads: bundle.manifest.expected_parent_heads, expected_journal_head: bundle.manifest.expected_journal_head,
      resource_epoch_claims: [], fencing_epoch: bundle.certificate.commit_intent_proof.fencing_epoch,
    }), true);
    assert.deepEqual(profile.activate('proj_online', 'thr_online', txnId), { state: 'active_committed', stale_read: false });
    assert.equal(profile.isActivated(txnId), true);
    assert.notEqual(profile.getLineageHead('proj_online', 'thr_online', 'strm_main'), null);
    assert.notEqual(profile.getJournalHead('proj_online', 'thr_online'), null);
    const snapshot = profile.readSnapshot('proj_online', 'thr_online');
    assert.equal(snapshot.stale_read, false);
    assert.equal(snapshot.value.activated_txn_count, 1);
    assert.equal(ONLINE_CONSENSUS_PACELC.async_bounded.includes('orthogonal'), true);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('sequential quorum transactions advance lineage and journal heads through CAS', () => {
  const home = makeHome();
  try {
    const backend = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(backend);
    const first = realBundle(home);
    const observed = first.svc.observeLifecycle({
      projectId: 'proj_online', threadId: 'thr_online', streamId: 'strm_main',
      state: 'active', source: 'test', evidence: { purpose: 'second quorum transaction' },
    });
    const second = bundleForTxn(first.svc, home, observed.txn_id);
    profile.setActivationTrustedKeys(first.bundle.trustedKeys);
    profile.submitTransaction(first.bundle);
    profile.activate('proj_online', 'thr_online', first.txnId);
    profile.submitTransaction(second);
    assert.equal(profile.activate('proj_online', 'thr_online', observed.txn_id).state, 'active_committed');
    assert.equal(profile.isActivated(observed.txn_id), true);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('minority partition rejects certified transaction before any consensus mutation', () => {
  const home = makeHome();
  try {
    const backend = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(backend);
    const { bundle, txnId } = realBundle(home);
    profile.setActivationTrustedKeys(bundle.trustedKeys);
    backend.setReachableMembers(backend.memberIds().slice(0, 1));
    assert.throws(() => profile.submitTransaction(bundle), QuorumUnavailableError);
    assert.deepEqual(profile.activate('proj_online', 'thr_online', txnId), { state: 'quorum_unavailable', stale_read: true });
    assert.equal(profile.isActivated(txnId), false);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('quorum loss serves certified snapshot only as stale read/as-of evidence', () => {
  const home = makeHome();
  try {
    const backend = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(backend);
    const { bundle, txnId } = realBundle(home);
    profile.setActivationTrustedKeys(bundle.trustedKeys);
    profile.submitTransaction(bundle);
    profile.activate('proj_online', 'thr_online', txnId);
    backend.setReachableMembers(backend.memberIds().slice(0, 1));
    const snapshot = profile.readSnapshot('proj_online', 'thr_online');
    assert.equal(snapshot.authoritative, false);
    assert.equal(snapshot.stale_read, true);
    assert.equal(typeof snapshot.as_of_certificate, 'string');
    assert.equal(profile.activate('proj_online', 'thr_online', txnId).state, 'quorum_unavailable');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});



test('reconfiguration state transfer refuses entries whose certificate hashes were never quorum-issued (L1+L2)', () => {
  const home = makeHome();
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_online', threadId: 'thr_online', mainStreamId: 'strm_main' });
    const backend = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(backend);
    const gb = bundleForTxn(svc, home, init.txn_id);
    profile.setActivationTrustedKeys(gb.trustedKeys);
    profile.submitTransaction(gb);
    profile.activate('proj_online', 'thr_online', init.txn_id);
    // forge an uncertified object directly into every member replica (test harness reaches
    // into simulator internals — the shape of a minority member that accepted a write it
    // should never have accepted)
    const internals = backend as unknown as { objects: Map<string, Map<string, { bytes: Uint8Array; certificate_hash: string }>> };
    for (const memberObjects of internals.objects.values()) {
      memberObjects.set('spaces/proj_online/thr_online/objects/forged', { bytes: new TextEncoder().encode('forgery'), certificate_hash: 'never-issued' });
    }
    const candidate = backend.makeReconfiguration(3);
    const cert = backend.requestCertificate(candidate.subject);
    assert.throws(() => backend.applyReconfiguration(candidate, cert), QuorumCertificateError);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('indexed log lookup returns activation entries without full scans (L6)', () => {
  const home = makeHome();
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_online', threadId: 'thr_online', mainStreamId: 'strm_main' });
    const backend = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(backend);
    const gb = bundleForTxn(svc, home, init.txn_id);
    profile.setActivationTrustedKeys(gb.trustedKeys);
    profile.submitTransaction(gb);
    profile.activate('proj_online', 'thr_online', init.txn_id);
    const hits = backend.findLogEntries('spaces/proj_online/thr_online/consensus-log', 'activation', init.txn_id);
    assert.equal(hits.length, 1);
    assert.equal(backend.findLogEntries('spaces/proj_online/thr_online/consensus-log', 'commit_intent', init.txn_id).length, 1);
    assert.equal(backend.findLogEntries('spaces/proj_online/thr_online/consensus-log', 'activation', 'txn_nope').length, 0);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('reconfiguration preserves committed replicated state — no amnesia, no history rewrite (xiaoc 10r2-r6 probe)', () => {
  const home = makeHome();
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_online', threadId: 'thr_online', mainStreamId: 'strm_main' });
    const backend = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(backend);
    const gb = bundleForTxn(svc, home, init.txn_id);
    profile.setActivationTrustedKeys(gb.trustedKeys);
    profile.submitTransaction(gb);
    profile.activate('proj_online', 'thr_online', init.txn_id);
    const headBefore = profile.getLineageHead('proj_online', 'thr_online', 'strm_main');
    // certified reconfiguration — new members must catch up with the union of prior replicas
    const candidate = backend.makeReconfiguration(3);
    backend.applyReconfiguration(candidate, backend.requestCertificate(candidate.subject));
    // fresh reader over the reconfigured quorum: committed truth must survive
    const fresh = new OnlineConsensusProfile(backend);
    fresh.setActivationTrustedKeys(gb.trustedKeys);
    assert.equal(fresh.isActivated(init.txn_id), true);
    assert.equal(fresh.getLineageHead('proj_online', 'thr_online', 'strm_main'), headBefore);
    // resubmitting the original genesis is an idempotent retry, not a fork: no duplicate entries
    const logBefore = backend.readLog('spaces/proj_online/thr_online/consensus-log').value.length;
    const retry = fresh.submitTransaction(gb);
    assert.equal(retry.intent_seq, 1);
    assert.equal(backend.readLog('spaces/proj_online/thr_online/consensus-log').value.length, logBefore);
    // re-activation is the honest recorded-activation short-circuit
    assert.deepEqual(fresh.activate('proj_online', 'thr_online', init.txn_id), { state: 'active_committed', stale_read: false });
    // and new certified work still sequences after the preserved history
    const obs = svc.observeLifecycle({ projectId: 'proj_online', threadId: 'thr_online', streamId: 'strm_main', state: 'active', source: 'probe', evidence: { purpose: 'post-reconfig continuation' } });
    const cont = bundleForTxn(svc, home, obs.txn_id);
    const r = fresh.submitTransaction(cont);
    assert.ok(r.intent_seq > logBefore);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('reconfiguration requires old quorum certificate chain and old epoch certificates stop verifying', () => {
  const backend = MemoryQuorumBackend.create(3);
  const candidate = backend.makeReconfiguration(3);
  const cert = backend.requestCertificate(candidate.subject);
  backend.applyReconfiguration(candidate, cert);
  assert.equal(backend.getConfig().quorum_epoch, 2);
  assert.equal(backend.verifyCertificate(cert, candidate.subject), false);
  const badCandidate = backend.makeReconfiguration(3);
  const badCert = { ...backend.requestCertificate(badCandidate.subject), subject_hash: '0'.repeat(64) };
  assert.throws(() => backend.applyReconfiguration(badCandidate, badCert), QuorumCertificateError);
});

test('leader lease is only an optimization and stale fencing epochs are rejected', () => {
  const backend = MemoryQuorumBackend.create(3);
  const lease = backend.getLeaderLease();
  backend.advanceFencingEpoch();
  assert.throws(() => backend.requestCertificate({ kind: 'x' }, lease), LeaderFencingError);
  const unknown = { ...backend.getLeaderLease(), state: 'unknown' as const };
  assert.throws(() => backend.requestCertificate({ kind: 'x' }, unknown), LeaderFencingError);
});

test('certificate-required artifacts never activate before quorum-certified publication', () => {
  const home = makeHome();
  try {
    const backend = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(backend);
    const { bundle, txnId } = realBundle(home);
    profile.setActivationTrustedKeys(bundle.trustedKeys);
    assert.equal(profile.activate('proj_online', 'thr_online', txnId).state, 'incomplete_closure');
    assert.equal(profile.isActivated(txnId), false);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

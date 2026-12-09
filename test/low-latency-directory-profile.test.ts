import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { sha256Hex } from '../src/core/canonical.js';
import { threadpassRegistry } from '../test/fixtures/harness/threadpass/registry.js';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { SCHEMA_VERSION } from '../src/core/types.js';
import {
  BATCH_PROOF_ALGORITHM,
  HotPathSequencer,
  buildCheckpointArtifact,
  releaseBarrierCheck,
  verifyBatchProofBlob,
} from '../src/profile/low-latency-directory/hot-path.js';
import { wavevmHotPathCheckpointType } from './fixtures/heterogeneous-records.js';

function tmp(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-lld-${label}-`));
}

test('hot path sequencer enforces strict tick ordering within one trust domain', () => {
  const seq = new HotPathSequencer('dom_1', 'wavevm:pages:scope_a');
  seq.record(0, sha256Hex('s0'));
  seq.record(1, sha256Hex('s1'));
  assert.throws(() => seq.record(1, sha256Hex('s1b')), /sequencing fault/);
  assert.throws(() => seq.record(0, sha256Hex('s0b')), /sequencing fault/);
  assert.throws(() => seq.record(2, 'not-a-hash'), /sha256/);
  seq.record(2, sha256Hex('s2'));
  assert.equal(seq.pendingTransitions().length, 3);
});

test('batch proof covers ten thousand micro-states in one checkpoint artifact', () => {
  const seq = new HotPathSequencer('dom_1', 'wavevm:pages:scope_b');
  const count = 10000;
  for (let tick = 0; tick < count; tick++) {
    seq.record(tick, sha256Hex(`state-${tick}`));
  }
  const sealed = seq.sealPending();
  assert.ok(sealed);
  assert.equal(sealed.transitions.length, count);
  const artifact = buildCheckpointArtifact({
    trust_domain_id: 'dom_1',
    resource_scope: 'wavevm:pages:scope_b',
    start_tick: sealed.start_tick,
    end_tick: sealed.end_tick,
    transitions: sealed.transitions,
  });
  assert.equal(artifact.end_tick, count - 1);
  assert.equal(artifact.proof_algorithm, BATCH_PROOF_ALGORITHM);
  const verification = verifyBatchProofBlob(artifact.proof_blob_bytes, {
    trust_domain_id: 'dom_1', resource_scope: artifact.resource_scope,
    start_tick: artifact.start_tick,
    end_tick: artifact.end_tick,
    state_root_sha256: artifact.state_root_sha256,
  });
  assert.equal(verification.ok, true);
  // Sealing no longer consumes: the pending tail stays until the persisted checkpoint
  // is acknowledged — a destructive seal would make persistence failure silent (xiaoc rev-r2).
  assert.equal(seq.pendingTransitions().length, count);
  seq.acknowledgeCheckpoint(sealed.end_tick);
  assert.equal(seq.pendingTransitions().length, 0);
  assert.equal(seq.lastCheckpointedTick, count - 1);
});

test('tampered or wrong-algorithm proof blobs fail verification closed', () => {
  const seq = new HotPathSequencer('dom_1', 'scope_x');
  seq.record(0, sha256Hex('a'));
  seq.record(1, sha256Hex('b'));
  const sealed = seq.sealPending()!;
  const artifact = buildCheckpointArtifact({
    trust_domain_id: 'dom_1',
    resource_scope: 'scope_x',
    start_tick: sealed.start_tick,
    end_tick: sealed.end_tick,
    transitions: sealed.transitions,
  });
  seq.acknowledgeCheckpoint(sealed.end_tick);
  const tampered = new Uint8Array(artifact.proof_blob_bytes);
  tampered[Math.floor(tampered.length / 2)] ^= 0x01;
  const bad = verifyBatchProofBlob(tampered, {
    trust_domain_id: 'dom_1', resource_scope: 'scope_x',
    start_tick: sealed.start_tick,
    end_tick: sealed.end_tick,
    state_root_sha256: artifact.state_root_sha256,
  });
  assert.equal(bad.ok, false);

  const wrongAlgo = JSON.parse(new TextDecoder().decode(artifact.proof_blob_bytes));
  wrongAlgo.algorithm = 'threadpass.batchproof.experimental.0';
  const wrongAlgoBytes = new TextEncoder().encode(JSON.stringify(wrongAlgo));
  const algoResult = verifyBatchProofBlob(wrongAlgoBytes, {
    trust_domain_id: 'dom_1', resource_scope: 'scope_x',
    start_tick: sealed.start_tick,
    end_tick: sealed.end_tick,
    state_root_sha256: artifact.state_root_sha256,
  });
  assert.equal(algoResult.ok, false);
  assert.match(algoResult.ok ? '' : algoResult.reason, /unsupported proof algorithm/);
});

test('crash drops un-checkpointed tail honestly and reports the loss', () => {
  const seq = new HotPathSequencer('dom_1', 'scope_crash');
  for (let tick = 0; tick < 5; tick++) seq.record(tick, sha256Hex(`pre-${tick}`));
  seq.acknowledgeCheckpoint(seq.sealPending()!.end_tick);
  for (let tick = 5; tick < 9; tick++) seq.record(tick, sha256Hex(`tail-${tick}`));
  const crash = seq.crashDropUncheckpointedTail();
  assert.equal(crash.dropped, 4, 'uncheckpointed tail micro-states are honestly lost, not recovered');
  assert.equal(crash.resumed_from_tick, 4, 'recovery resumes from the last complete checkpoint');
  assert.equal(seq.pendingTransitions().length, 0);
});

test('sealed-but-unacknowledged transitions count as honestly lost on crash (xiaoc rev-r2)', () => {
  const seq = new HotPathSequencer('dom_1', 'scope_sealcrash');
  for (let tick = 0; tick < 3; tick++) seq.record(tick, sha256Hex(`s-${tick}`));
  const sealed = seq.sealPending()!;
  assert.equal(sealed.end_tick, 2);
  // the artifact is built but its persistence fails / never completes: without acknowledgment
  // the seal must NOT consume anything — otherwise the loss becomes silent and unaccountable
  const crash = seq.crashDropUncheckpointedTail();
  assert.equal(crash.dropped, 3, 'unacknowledged seals are uncheckpointed tail and must be counted as lost');
  assert.equal(crash.resumed_from_tick, -1, 'nothing was ever durably checkpointed');
});

test('release barrier blocks consumption without certified fact, blob closure, or valid proof', () => {
  const seq = new HotPathSequencer('dom_1', 'scope_barrier');
  seq.record(0, sha256Hex('x'));
  const sealed = seq.sealPending()!;
  const artifact = buildCheckpointArtifact({
    trust_domain_id: 'dom_1',
    resource_scope: 'scope_barrier',
    start_tick: sealed.start_tick,
    end_tick: sealed.end_tick,
    transitions: sealed.transitions,
  });
  const base = {
    trust_domain_id: 'dom_1', resource_scope: 'scope_barrier',
    start_tick: artifact.start_tick,
    end_tick: artifact.end_tick,
    state_root_sha256: artifact.state_root_sha256,
  };
  assert.deepEqual(
    releaseBarrierCheck({ checkpoint_present: false, proof_blob_bytes: artifact.proof_blob_bytes, ...base }),
    { release: false, reason: 'checkpoint fact is not certified/present' },
  );
  assert.deepEqual(
    releaseBarrierCheck({ checkpoint_present: true, proof_blob_bytes: null, ...base }),
    { release: false, reason: 'proof blob missing: dependency closure is broken' },
  );
  assert.deepEqual(
    releaseBarrierCheck({ checkpoint_present: true, proof_blob_bytes: artifact.proof_blob_bytes, ...base }),
    { release: true },
  );
});

function checkpointTxSpec(artifact: ReturnType<typeof buildCheckpointArtifact>, includeBlob: boolean): any {
  const now = new Date().toISOString();
  return {
    space_id: 'space_hot', is_new_space: true,
    affected_lineages: [{
      lineage_id: 'hot_lineage', expected_parent_head: null,
      anchor: {
        anchor_id: 'anc_hot_1', space_id: 'space_hot', lineage_id: 'hot_lineage', parents: [],
        workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
        head_event_ids: [], created_at: now,
      },
      events: [{
        schema_version: SCHEMA_VERSION, kind: 'event' as const, event_id: 'evt_hot_0', lineage_id: 'hot_lineage', seq: 1,
        commit_txn_id: 'pending', trust_tier: 'untrusted_observation' as const,
        provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
        created_at: now,
        payload: {
          type: 'wavevm:hot_path_checkpoint',
          batch_id: artifact.batch_id,
          start_tick: artifact.start_tick,
          end_tick: artifact.end_tick,
          state_root_sha256: artifact.state_root_sha256,
          proof_blob_ref: artifact.proof_blob_ref,
        },
      }],
    }],
    ...(includeBlob ? { blobs: { proof: { bytes: Buffer.from(artifact.proof_blob_bytes).toString('utf8'), sync_policy: 'approved', media_type: 'application/octet-stream' } } } : {}),
  };
}

test('end-to-end: checkpoint enters recovery closure and release barrier consumes only verified artifacts', () => {
  const home = tmp('e2e');
  try {
    const engine = new LocalOfflineEngine({
      homeDir: home,
      registry: threadpassRegistry().register(wavevmHotPathCheckpointType),
    });
    const seq = new HotPathSequencer('dom_1', 'wavevm:pages:scope_e2e');
    for (let tick = 0; tick < 1000; tick++) seq.record(tick, sha256Hex(`e2e-${tick}`));
    const sealed = seq.sealPending()!;
    const artifact = buildCheckpointArtifact({
      trust_domain_id: 'dom_1',
      resource_scope: 'wavevm:pages:scope_e2e',
      start_tick: sealed.start_tick,
      end_tick: sealed.end_tick,
      transitions: sealed.transitions,
    });

    // Core only ever perceives the single checkpoint — never the 1000 micro-states.
    engine.executeTransaction('hot_ns', checkpointTxSpec(artifact, true));
    const fsck = engine.runFsck('hot_ns', 'space_hot', { requireTrustedSignature: false });
    assert.equal(fsck.ok, true, 'checkpoint with proof blob in closure must validate');

    const barrier = releaseBarrierCheck({
      checkpoint_present: true,
      trust_domain_id: 'dom_1',
      proof_blob_bytes: artifact.proof_blob_bytes,
      resource_scope: artifact.resource_scope,
      start_tick: artifact.start_tick,
      end_tick: artifact.end_tick,
      state_root_sha256: artifact.state_root_sha256,
    });
    assert.deepEqual(barrier, { release: true });
    const foreignBarrier = releaseBarrierCheck({
      checkpoint_present: true,
      trust_domain_id: 'dom_foreign',
      proof_blob_bytes: artifact.proof_blob_bytes,
      resource_scope: artifact.resource_scope,
      start_tick: artifact.start_tick,
      end_tick: artifact.end_tick,
      state_root_sha256: artifact.state_root_sha256,
    });
    assert.equal(foreignBarrier.release, false, 'proof minted in another trust domain must not release the barrier');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('end-to-end: missing proof blob breaks fsck closure and the release barrier', () => {
  const home = tmp('e2e-missing');
  try {
    const engine = new LocalOfflineEngine({
      homeDir: home,
      registry: threadpassRegistry().register(wavevmHotPathCheckpointType),
    });
    const seq = new HotPathSequencer('dom_1', 'wavevm:pages:scope_missing');
    seq.record(0, sha256Hex('only'));
    const sealed = seq.sealPending()!;
    const artifact = buildCheckpointArtifact({
      trust_domain_id: 'dom_1',
      resource_scope: 'wavevm:pages:scope_missing',
      start_tick: sealed.start_tick,
      end_tick: sealed.end_tick,
      transitions: sealed.transitions,
    });
    // xiaoc 5r-r2: a dangling proof blob ref is rejected at write time now — the missing-blob
    // scenario is post-commit object loss, so commit with the blob and then delete the object.
    engine.executeTransaction('hot_ns', checkpointTxSpec(artifact, true));
    const blobSha = sha256Hex(artifact.proof_blob_bytes);
    fs.rmSync(path.join(home, 'namespaces', 'hot_ns', 'spaces', 'space_hot', 'blobs', 'objects', blobSha.slice(0, 2), blobSha), { force: true });
    const fsck = engine.runFsck('hot_ns', 'space_hot', { requireTrustedSignature: false });
    assert.equal(fsck.ok, false, 'uncovered proof blob must break the recovery closure');
    assert.equal(fsck.txn_reports[0]?.status, 'incomplete_unverified_txn');
    const barrier = releaseBarrierCheck({
      checkpoint_present: true,
      trust_domain_id: 'dom_1',
      proof_blob_bytes: null,
      resource_scope: artifact.resource_scope,
      start_tick: artifact.start_tick,
      end_tick: artifact.end_tick,
      state_root_sha256: artifact.state_root_sha256,
    });
    assert.equal(barrier.release, false, 'checkpoint without proof closure is never a recoverable fact');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});


test('checkpoint builder rejects transitions that do not match the claimed tick range (xiaob s2-r1-f2)', () => {
  const hash = (v: string) => sha256Hex(v);
  const base = { trust_domain_id: 'dom_1', resource_scope: 'scope_x' };
  // fail-before proof: start=1,end=3 with transitions at ticks 7,2 built and verified fine
  assert.throws(
    () => buildCheckpointArtifact({ ...base, start_tick: 1, end_tick: 3, transitions: [{ tick: 7, state_root_sha256: hash('a') }, { tick: 2, state_root_sha256: hash('b') }] }),
    /strictly increasing|outside the claimed range/,
  );
  // out-of-range content
  assert.throws(
    () => buildCheckpointArtifact({ ...base, start_tick: 1, end_tick: 3, transitions: [{ tick: 1, state_root_sha256: hash('a') }, { tick: 9, state_root_sha256: hash('b') }] }),
    /outside the claimed range/,
  );
  // endpoints must match exactly even when interior is sparse
  assert.throws(
    () => buildCheckpointArtifact({ ...base, start_tick: 1, end_tick: 3, transitions: [{ tick: 1, state_root_sha256: hash('a') }] }),
    /endpoints must match/,
  );
  // sparse interior ticks are legal by design (micro-states need not exist at every tick)
  const sparse = buildCheckpointArtifact({ ...base, start_tick: 1, end_tick: 5, transitions: [{ tick: 1, state_root_sha256: hash('a') }, { tick: 3, state_root_sha256: hash('b') }, { tick: 5, state_root_sha256: hash('c') }] });
  const verified = verifyBatchProofBlob(sparse.proof_blob_bytes, {
    trust_domain_id: 'dom_1', resource_scope: 'scope_x', start_tick: 1, end_tick: 5, state_root_sha256: sparse.state_root_sha256,
  });
  assert.equal(verified.ok, true);
});

import assert from 'node:assert/strict';
import test from 'node:test';
import {
  BATCH_PROOF_ALGORITHM,
  HotPathSequencer,
  buildCheckpointArtifact,
  buildInclusionProof,
  releaseBarrierCheck,
  verifyBatchProofBlob,
  verifyInclusionProof,
  verifyProofBlobDeep,
} from '../src/core/batch-attestation.js';
import { canonicalJson, sha256Hex as canonicalSha256ForProbe } from '../src/core/canonical.js';
import * as profileReexport from '../src/profile/low-latency-directory/hot-path.js';
import { assessEvidence, assessRecordEvidence } from '../src/core/evidence.js';
import type { DegradationTiers } from '../src/core/types.js';

test('batch attestation machinery lives in core with a core-namespaced algorithm id', () => {
  assert.equal(BATCH_PROOF_ALGORITHM, 'core.batchproof.sha256-binary-merkle.1');
  assert.ok(!BATCH_PROOF_ALGORITHM.includes('threadpass'), 'algorithm id must not carry application vocabulary');
});

test('the low-latency profile module is a pure re-export of the core machinery', () => {
  assert.equal(profileReexport.BATCH_PROOF_ALGORITHM, BATCH_PROOF_ALGORITHM);
  assert.equal(profileReexport.HotPathSequencer, HotPathSequencer);
  assert.equal(profileReexport.buildCheckpointArtifact, buildCheckpointArtifact);
  assert.equal(profileReexport.verifyBatchProofBlob, verifyBatchProofBlob);
  assert.equal(profileReexport.releaseBarrierCheck, releaseBarrierCheck);
});

test('record-level coverage lifts the epoch intermediate-state reason when covered', () => {
  const tiers: DegradationTiers = { attestation: 'epoch_batch', conflict_evidence: 'preserve_receipt', durability: 'certified_durable' };
  // type-level static grade: conservative degraded
  assert.equal(assessEvidence(tiers).grade, 'degraded');
  // record-level, no coverage information: must NOT upgrade
  assert.equal(assessRecordEvidence(tiers).grade, 'degraded');
  assert.equal(assessRecordEvidence(tiers, { covered: false }).grade, 'degraded');
  // covered by a verified batch certificate: the epoch reason lifts
  const covered = assessRecordEvidence(tiers, { covered: true, proof_ref: 'a'.repeat(64) });
  assert.equal(covered.grade, 'full');
  assert.equal(covered.reasons.length, 0);
});

test('coverage does not lift independent degradation causes', () => {
  const tiers: DegradationTiers = { attestation: 'epoch_batch', conflict_evidence: 'preserve_receipt', durability: 'async_buffered' };
  const covered = assessRecordEvidence(tiers, { covered: true });
  assert.equal(covered.grade, 'degraded');
  assert.equal(covered.reasons.length, 1);
  assert.match(covered.reasons[0], /async_buffered/);
});

test('coverage is irrelevant for non-epoch attestation tiers', () => {
  const tiers: DegradationTiers = { attestation: 'none', conflict_evidence: 'preserve_receipt', durability: 'certified_durable' };
  const covered = assessRecordEvidence(tiers, { covered: true });
  assert.equal(covered.grade, 'degraded');
});

test('end-to-end: sequencer seals, checkpoint verifies, release barrier gates', () => {
  const seq = new HotPathSequencer('dom', 'scope');
  seq.record(1, 'a'.repeat(64));
  seq.record(2, 'b'.repeat(64));
  const sealed = seq.sealPending();
  assert.ok(sealed);
  const art = buildCheckpointArtifact({
    trust_domain_id: 'dom', resource_scope: 'scope',
    start_tick: sealed.start_tick, end_tick: sealed.end_tick, transitions: sealed.transitions,
  });
  seq.acknowledgeCheckpoint(sealed.end_tick);
  const barrier = releaseBarrierCheck({
    checkpoint_present: true, proof_blob_bytes: art.proof_blob_bytes,
    trust_domain_id: 'dom', resource_scope: 'scope',
    start_tick: sealed.start_tick, end_tick: sealed.end_tick,
    state_root_sha256: art.state_root_sha256,
  });
  assert.deepEqual(barrier, { release: true });
  const blocked = releaseBarrierCheck({
    checkpoint_present: false, proof_blob_bytes: art.proof_blob_bytes,
    trust_domain_id: 'dom', resource_scope: 'scope',
    start_tick: sealed.start_tick, end_tick: sealed.end_tick,
    state_root_sha256: art.state_root_sha256,
  });
  assert.equal(blocked.release, false);
});

test('crash rewind: re-producer ticks below the crash waterline are accepted as regeneration (xiaoc r1)', () => {
  const seq = new HotPathSequencer('dom', 'scope');
  seq.record(1, 'a'.repeat(64));
  seq.acknowledgeCheckpoint(seq.sealPending()!.end_tick);
  seq.record(2, 'b'.repeat(64));
  seq.record(3, 'c'.repeat(64));
  const crash = seq.crashDropUncheckpointedTail();
  assert.equal(crash.dropped, 2);
  assert.equal(crash.resumed_from_tick, 1);
  // re-producing the dropped ticks must not be a sequencing fault — they never became facts
  seq.record(2, 'b'.repeat(64));
  seq.record(3, 'c'.repeat(64));
  // but re-writing checkpointed history is still a sequencing fault
  assert.throws(() => seq.record(1, 'a'.repeat(64)), /sequencing fault/);
  // and non-monotonic jumps are still faults
  assert.throws(() => seq.record(2, 'd'.repeat(64)), /sequencing fault/);
});

test('checkpoint acknowledgment consumes the sealed prefix while recording continues (xiaob r3 probe)', () => {
  const seq = new HotPathSequencer('dom', 'scope_ack');
  const h = 'a'.repeat(64);
  seq.record(0, h);
  seq.record(1, h);
  const sealed = seq.sealPending()!;
  // the artifact persists slowly; the hot path keeps recording — the reason this machinery exists
  seq.record(2, h);
  seq.record(3, h);
  seq.acknowledgeCheckpoint(sealed.end_tick);
  assert.equal(seq.lastCheckpointedTick, 1);
  assert.deepEqual(seq.pendingTransitions().map((t) => t.tick), [2, 3], 'trailing transitions form the next range');
  // stale acknowledgment below the waterline is rejected
  assert.throws(() => seq.acknowledgeCheckpoint(0), /below the already-acknowledged waterline/);
  // fabricated boundaries are rejected
  assert.throws(() => seq.acknowledgeCheckpoint(2 + 100), /not a tick boundary/);
  // exact-consumption still works: acknowledging the rest empties pending
  seq.acknowledgeCheckpoint(3);
  assert.equal(seq.pendingTransitions().length, 0);
  assert.equal(seq.lastCheckpointedTick, 3);
});

test('inclusion proof: single transition membership verifies against root alone; tampering fails closed', () => {
  const seq = new HotPathSequencer('dom', 'scope_inc');
  const hashes: string[] = [];
  for (let tick = 0; tick < 7; tick++) {
    const h = tick.toString(16).padStart(2, '0').repeat(32);
    hashes.push(h);
    seq.record(tick, h);
  }
  const sealed = seq.sealPending()!;
  const artifact = buildCheckpointArtifact({
    trust_domain_id: 'dom', resource_scope: 'scope_inc',
    start_tick: sealed.start_tick, end_tick: sealed.end_tick, transitions: sealed.transitions,
  });
  const blob = JSON.parse(new TextDecoder().decode(artifact.proof_blob_bytes));
  // every position verifies
  for (let i = 0; i < 7; i++) {
    const proof = buildInclusionProof(blob, i, i);
    const v = verifyInclusionProof(proof, { tick: i, state_root_sha256: hashes[i] }, artifact.state_root_sha256);
    assert.equal(v.ok, true, `leaf ${i}: ${v.reason ?? ''}`);
  }
  // wrong state root for a claimed tick fails
  const proof3 = buildInclusionProof(blob, 3, 3);
  assert.equal(verifyInclusionProof(proof3, { tick: 3, state_root_sha256: hashes[4] }, artifact.state_root_sha256).ok, false);
  // wrong expected root fails
  assert.equal(verifyInclusionProof(proof3, { tick: 3, state_root_sha256: hashes[3] }, 'f'.repeat(64)).ok, false);
  // tick mismatch between proof and transition fails
  assert.equal(verifyInclusionProof(proof3, { tick: 4, state_root_sha256: hashes[3] }, artifact.state_root_sha256).ok, false);
});

test('coverage binding: record ids ride the merkle leaves and inflated coverage claims fail deep verification (xiaob 5r-r4)', () => {
  const seq = new HotPathSequencer('dom', 'scope_cov');
  seq.record(0, 'aa'.repeat(32), ['evt_a', 'evt_b']);
  seq.record(1, 'bb'.repeat(32), ['evt_c']);
  const sealed = seq.sealPending()!;
  const artifact = buildCheckpointArtifact({
    trust_domain_id: 'dom', resource_scope: 'scope_cov',
    start_tick: sealed.start_tick, end_tick: sealed.end_tick, transitions: sealed.transitions,
  });
  const blob = JSON.parse(new TextDecoder().decode(artifact.proof_blob_bytes));
  // derived coverage is exactly the union, sorted
  assert.deepEqual(blob.covered_record_ids, ['evt_a', 'evt_b', 'evt_c']);
  // faithful blob deep-verifies
  assert.equal(verifyProofBlobDeep(artifact.proof_blob_bytes).ok, true);
  // inflation: claiming a record the transitions never bound fails closed
  const inflated = { ...blob, covered_record_ids: [...blob.covered_record_ids, 'evt_forged'].sort() };
  const inflatedBytes = new TextEncoder().encode(canonicalJson(inflated));
  assert.equal(verifyProofBlobDeep(inflatedBytes).ok, false);
  // substitution: plaintext transitions that do not recompute to the leaves fail closed
  const substituted = JSON.parse(JSON.stringify(blob));
  substituted.transitions[0].record_ids = ['evt_evil'];
  const subBytes = new TextEncoder().encode(canonicalJson(substituted));
  assert.equal(verifyProofBlobDeep(subBytes).ok, false);
  // legacy shape without plaintext/coverage binding fails closed (no silent grandfathering)
  const legacy = { ...blob };
  delete legacy.transitions;
  delete legacy.covered_record_ids;
  assert.equal(verifyProofBlobDeep(new TextEncoder().encode(canonicalJson(legacy))).ok, false);
});

test('batch proof tick structure is unbound: duplicate-pairing merkle collision enables coverage equivocation, tick range claims are decorative (xiaoc series-2 round-1 probe)', () => {
  const seq = new HotPathSequencer('dom', 'scope_eq');
  const hashes: string[] = [];
  for (let i = 0; i < 3; i++) {
    const h = (i.toString(16).padStart(2, '0')).repeat(32);
    hashes.push(h);
    seq.record(i, h, [`rec_${i}`]);
  }
  const sealed = seq.sealPending()!;
  const artifact = buildCheckpointArtifact({
    trust_domain_id: 'dom', resource_scope: 'scope_eq',
    start_tick: sealed.start_tick, end_tick: sealed.end_tick, transitions: sealed.transitions,
  });
  const blobX = JSON.parse(new TextDecoder().decode(artifact.proof_blob_bytes));

  // equivocation shape: the duplicate-pairing schedule pairs odd leaves with themselves —
  // appending an exact copy of the final leaf produces the IDENTICAL merkle root for a
  // DIFFERENT transition set (4 leaves vs 3). The merkle root therefore does not commit
  // to the batch's content: a malicious sequencer can show different coverage claims to
  // different verifiers under one root — cross-domain trust in the proof is the entire
  // reason the machinery exists.
  const dupTransition = blobX.transitions[2];
  const blobY = JSON.parse(JSON.stringify(blobX));
  blobY.transitions = [...blobX.transitions, dupTransition];
  blobY.transition_sha256s = [...blobX.transition_sha256s, blobX.transition_sha256s[2]];
  blobY.end_tick = 3;
  // the attacker recomputes tree artifacts honestly for their crafted leaf set — they are
  // the sequencer, merkle construction is public machinery
  // inline copy of the public pairing schedule (odd nodes pair with themselves) — the
  // attacker needs no private machinery to assemble a self-consistent crafted blob
  const sha = (x: string) => canonicalSha256ForProbe(x);
  const pair = (leaves: string[]): { root: string; nodes: string[] } => {
    let level = [...leaves];
    const nodes: string[] = [];
    while (level.length > 1) {
      const next: string[] = [];
      for (let i = 0; i < level.length; i += 2) {
        const left = level[i]!;
        const right = i + 1 < level.length ? level[i + 1]! : left;
        next.push(sha(`${left}${right}`));
      }
      nodes.push(...next);
      level = next;
    }
    return { root: level[0]!, nodes };
  };
  const recomputedY = pair(blobY.transition_sha256s);
  blobY.merkle_nodes = recomputedY.nodes;
  blobY.state_root_sha256 = recomputedY.root;
  assert.equal(
    recomputedY.root,
    blobX.state_root_sha256,
    'probe setup: duplicate-pairing must collide the two roots — if not, the analysis is wrong',
  );
  const yBytes = new TextEncoder().encode(canonicalJson(blobY));
  assert.equal(
    verifyProofBlobDeep(yBytes).ok,
    false,
    'equivocating blob (duplicated final transition, colliding root) must be rejected — tick structure is currently unbound',
  );

  // tick-range fraud shape: start/end ticks are decorative claims — nothing binds the
  // transitions' tick content to them, so a batch can claim arbitrary coverage ranges
  const blobZ = JSON.parse(JSON.stringify(blobX));
  blobZ.end_tick = 99;
  const zBytes = new TextEncoder().encode(canonicalJson(blobZ));
  assert.equal(
    verifyProofBlobDeep(zBytes).ok,
    false,
    'tick-range fraud (end_tick=99 over 3 transitions) must reject — range claims must bind leaf content',
  );

  // control: the honest blob still deep-verifies
  assert.equal(verifyProofBlobDeep(artifact.proof_blob_bytes).ok, true, 'honest blob must survive tick-structure validation');
});

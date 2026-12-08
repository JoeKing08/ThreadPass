import assert from 'node:assert/strict';
import test from 'node:test';
import {
  BATCH_PROOF_ALGORITHM,
  HotPathSequencer,
  buildCheckpointArtifact,
  releaseBarrierCheck,
  verifyBatchProofBlob,
} from '../src/core/batch-attestation.js';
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

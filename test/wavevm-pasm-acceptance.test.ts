import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { canonicalJson, canonicalSha256, sha256Hex } from '../src/core/canonical.js';
import { buildCheckpointArtifact } from '../src/core/batch-attestation.js';
import { threadpassRegistry } from '../test/fixtures/harness/threadpass/registry.js';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { SCHEMA_VERSION, type JournalEventRecord } from '../src/core/types.js';
import {
  fixtureCertificate,
  pasmAssetTransferType,
  pasmCellObservationType,
  pasmChunkWriteType,
  pasmSagaOutcomeContentSha256,
  pasmTerrainSagaOutcomeType,
  pasmTerrainSagaStepType,
  wavevmFailoverJournalType,
  wavevmHotPathCheckpointType,
  wavevmMigrationCommittedType,
  wavevmMigrationProposedType,
  wavevmPageOwnerCertifiedType,
  wavevmPageOwnerContentSha256,
  wavevmPageStatusType,
} from './fixtures/heterogeneous-records.js';

function engineFor(home: string) {
  return new LocalOfflineEngine({
    homeDir: home,
    registry: threadpassRegistry()
      .register(wavevmPageStatusType)
      .register(pasmCellObservationType)
      .register(wavevmPageOwnerCertifiedType)
      .register(wavevmFailoverJournalType)
      .register(wavevmMigrationProposedType)
      .register(wavevmMigrationCommittedType)
      .register(wavevmHotPathCheckpointType)
      .register(pasmChunkWriteType)
      .register(pasmAssetTransferType)
      .register(pasmTerrainSagaStepType)
      .register(pasmTerrainSagaOutcomeType),
  });
}

function spec(events: Array<Record<string, unknown>>): any {
  const now = new Date().toISOString();
  return {
    space_id: 'space_wavevm', is_new_space: true,
    affected_lineages: [{
      lineage_id: 'control_plane', expected_parent_head: null,
      anchor: {
        anchor_id: 'anc_cp_1', space_id: 'space_wavevm', lineage_id: 'control_plane', parents: [],
        workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
        head_event_ids: [], created_at: now,
      },
      events: events.map((payload, i) => ({
        schema_version: SCHEMA_VERSION, kind: 'event' as const, event_id: `evt_${i}`, lineage_id: 'control_plane', seq: i + 1,
        commit_txn_id: 'pending', trust_tier: 'untrusted_observation' as const,
        provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
        created_at: now, payload,
      })),
    }],
  };
}

function journalEvent(eventType: string, data: Record<string, unknown>, id: string): JournalEventRecord {
  return {
    schema_version: SCHEMA_VERSION,
    journal_event_id: id,
    space_id: 'space_wavevm',
    coordinator_lineage_id: 'control_plane',
    event_type: eventType,
    actor_lineage_id: 'control_plane',
    causal_predecessors: [],
    commit_txn_id: 'pending',
    coordinator_epoch: 1,
    created_at: new Date().toISOString(),
    data,
  };
}

function chainedSpec(
  events: Array<Record<string, unknown>>,
  step: number,
  parentHead: string | null,
): any {
  const base = spec(events.map((payload, i) => ({ ...payload })));
  base.is_new_space = parentHead === null;
  const lin = base.affected_lineages[0];
  lin.expected_parent_head = parentHead;
  lin.anchor.anchor_id = `anc_cp_${step}`;
  lin.anchor.parents = parentHead ? [parentHead] : [];
  lin.events = lin.events.map((evt: any, i: number) => ({ ...evt, event_id: `evt_${step}_${i}` }));
  return base;
}

function headOf(engine: LocalOfflineEngine, namespace: string): string {
  const store = engine.openExistingStore(namespace, 'space_wavevm');
  try {
    return store.getLineage('control_plane')!.head_anchor_id!;
  } finally {
    store.close();
  }
}

function pageOwnerEvent(input: { page_id: string; owner_node_id: string; epoch: number }) {
  return {
    type: 'wavevm:page_owner_certified',
    ...input,
    certificate: fixtureCertificate({
      resource_id: `wavevm:page:${input.page_id}`,
      epoch: input.epoch,
      fact_ids: [input.page_id, input.owner_node_id],
      outcome: 'assign_page_owner',
      content_sha256: wavevmPageOwnerContentSha256(input),
    }),
  };
}

test('wavevm acceptance: migration stays pending until certified commit resolves it', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-wavevm-migration-'));
  try {
    const engine = engineFor(home);
    const txSpec = spec([
      { type: 'wavevm:migration_proposed', migration_id: 'mig_1', vm_id: 'vm_1', source_node_id: 'node_a', target_node_id: 'node_b' },
    ]);
    const data = { migration_id: 'mig_1', vm_id: 'vm_1', result: 'completed', epoch: 1 };
    txSpec.resource_epoch_claims = [{ resource_id: 'wavevm:vm:vm_1', expected_epoch: 0 }];

    // Uncertified migration commit must be rejected even when proposed.
    txSpec.journal_events = [journalEvent('wavevm:migration_committed', data, 'je_mig_bad')];
    assert.throws(() => engine.executeTransaction('wavevm_pages', txSpec), /missing matching owner lease certificate/);

    // Certified commit resolves the provisional proposal.
    txSpec.journal_events = [journalEvent('wavevm:migration_committed', {
      ...data,
      certificate: fixtureCertificate({
        resource_id: 'wavevm:vm:vm_1',
        epoch: 1,
        fact_ids: ['mig_1', 'vm_1'],
        outcome: 'commit_migration',
        content_sha256: canonicalSha256({ type: 'wavevm:migration_committed', migration_id: 'mig_1', vm_id: 'vm_1', epoch: 1 }),
      }),
    }, 'je_mig_ok')];
    engine.executeTransaction('wavevm_pages', txSpec);
    const store = engine.openExistingStore('wavevm_pages', 'space_wavevm');
    try {
      const migration = store.projections().get<{ status: string }>('wavevm.migration', 'mig_1');
      assert.equal(migration?.status, 'completed', 'certified commit must resolve provisional migration');
      assert.notEqual(migration?.status, 'pending');
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('wavevm acceptance: hot path checkpoint proof blob is part of recovery closure', () => {
  const proofBlobContent = 'batch-proof-bytes';
  const proofRef = sha256Hex(proofBlobContent);
  // xiaoc 5r-r2: dangling refs are rejected at write time — the missing-blob case is now
  // post-commit object loss: commit with the blob, delete the object, then fsck.
  for (const includeBlob of [false, true]) {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), `thp-wavevm-hotpath-${includeBlob}-`));
    try {
      const engine = engineFor(home);
      const txSpec = spec([{
        type: 'wavevm:hot_path_checkpoint',
        batch_id: 'batch_1',
        start_tick: 0,
        end_tick: 9999,
        state_root_sha256: 'b'.repeat(64),
        proof_blob_ref: proofRef,
      }]);
      txSpec.blobs = { proof: { bytes: proofBlobContent, sync_policy: 'approved', media_type: 'application/octet-stream' } };
      engine.executeTransaction('wavevm_pages', txSpec);
      if (!includeBlob) {
        fs.rmSync(path.join(home, 'namespaces', 'wavevm_pages', 'spaces', 'space_wavevm', 'blobs', 'objects', proofRef.slice(0, 2), proofRef), { force: true });
      }
      const fsck = engine.runFsck('wavevm_pages', 'space_wavevm', { requireTrustedSignature: false });
      if (includeBlob) {
        assert.equal(fsck.ok, true, 'checkpoint with proof blob present must close cleanly');
      } else {
        assert.equal(fsck.ok, false, 'missing proof blob must break recovery closure');
        assert.equal(fsck.txn_reports[0]?.status, 'incomplete_unverified_txn');
      }
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  }
});

test('pasm acceptance: chunk conditional writes apply in version order and conflicts surface explicitly', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-pasm-chunk-'));
  try {
    const engine = engineFor(home);
    engine.executeTransaction('pasm_chunks', spec([
      { type: 'pasm:chunk_condition_write', chunk_id: 'chunk_1', expected_version: 1, content_sha256: 'c'.repeat(64) },
      { type: 'pasm:chunk_condition_write', chunk_id: 'chunk_1', expected_version: 2, content_sha256: 'd'.repeat(64) },
      { type: 'pasm:chunk_condition_write', chunk_id: 'chunk_1', expected_version: 5, content_sha256: 'e'.repeat(64) },
    ]));
    const store = engine.openExistingStore('pasm_chunks', 'space_wavevm');
    try {
      const state = store.projections().get<{ version: number }>('pasm.chunk_state', 'chunk_1');
      assert.equal(state?.version, 2, 'gap write at version 5 must not apply over version 2');
      const conflict = store.projections().get<{ conflict_at_version: number }>('pasm.chunk_conflict', 'chunk_1');
      assert.equal(conflict?.conflict_at_version, 5, 'out-of-order write must surface as explicit conflict, not silent adoption');
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('pasm acceptance: asset transfer requires certificate and projects certified ownership', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-pasm-asset-'));
  try {
    const engine = engineFor(home);
    const data = { asset_id: 'asset_1', to_owner: 'player_a', epoch: 1 };
    const txSpec = spec([{ type: 'pasm:cell_observation', cell_id: 'cell_x', tick: 1 }]);
    txSpec.resource_epoch_claims = [{ resource_id: 'pasm:asset:asset_1', expected_epoch: 0 }];
    txSpec.journal_events = [journalEvent('pasm:asset_transfer_committed', data, 'je_asset_bad')];
    assert.throws(() => engine.executeTransaction('pasm_chunks', txSpec), /missing matching owner lease certificate/);

    txSpec.journal_events = [journalEvent('pasm:asset_transfer_committed', {
      ...data,
      certificate: fixtureCertificate({
        resource_id: 'pasm:asset:asset_1',
        epoch: 1,
        fact_ids: ['asset_1', 'player_a'],
        outcome: 'commit_asset_transfer',
        content_sha256: canonicalSha256({ type: 'pasm:asset_transfer_committed', asset_id: 'asset_1', to_owner: 'player_a', epoch: 1 }),
      }),
    }, 'je_asset_ok')];
    engine.executeTransaction('pasm_chunks', txSpec);
    const store = engine.openExistingStore('pasm_chunks', 'space_wavevm');
    try {
      const owner = store.projections().get<{ owner: string; epoch: number }>('pasm.asset_owner', 'asset_1');
      assert.equal(owner?.owner, 'player_a');
      assert.equal(owner?.epoch, 1);
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('heterogeneous falsification: threadpass coexists with wavevm/pasm without core modification', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-hetero-coexist-'));
  try {
    const engine = engineFor(home);
    const out = engine.executeTransaction('wavevm_pages', spec([
      { type: 'wavevm:page_status', page_id: 'page_co', state: 'dirty' },
      { type: 'pasm:cell_observation', cell_id: 'cell_co', tick: 42 },
      { type: 'wavevm:hot_path_checkpoint', batch_id: 'batch_co', start_tick: 0, end_tick: 10, state_root_sha256: 'f'.repeat(64) },
    ]));
    assert.ok(out.certificate);
    const store = engine.openExistingStore('wavevm_pages', 'space_wavevm');
    try {
      assert.ok(store.projections().get('wavevm.page_state', 'page_co'));
      assert.ok(store.projections().get('pasm.cell_tick', 'cell_co'));
      assert.equal(store.projections().get<{ end_tick: number }>('wavevm.hotpath_latest', 'hotpath')?.end_tick, 10);
    } finally {
      store.close();
    }
    const fsck = engine.runFsck('wavevm_pages', 'space_wavevm', { rebuildSqlite: true, requireTrustedSignature: false });
    assert.equal(fsck.ok, true, 'heterogeneous space must survive fsck rebuild');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('wavevm acceptance: ownership transfer advances epochs and stale owner writes are fenced', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-wavevm-fencing-'));
  try {
    const engine = engineFor(home);
    const tx1 = chainedSpec([pageOwnerEvent({ page_id: 'page_1', owner_node_id: 'node_a', epoch: 1 })], 1, null);
    tx1.resource_epoch_claims = [{ resource_id: 'wavevm:page:page_1', expected_epoch: 0 }];
    engine.executeTransaction('wavevm_pages', tx1);
    const head1 = headOf(engine, 'wavevm_pages');

    const tx2 = chainedSpec([pageOwnerEvent({ page_id: 'page_1', owner_node_id: 'node_b', epoch: 2 })], 2, head1);
    tx2.resource_epoch_claims = [{ resource_id: 'wavevm:page:page_1', expected_epoch: 1 }];
    engine.executeTransaction('wavevm_pages', tx2);

    const store = engine.openExistingStore('wavevm_pages', 'space_wavevm');
    try {
      const owner = store.projections().get<{ owner_node_id: string; epoch: number }>('wavevm.page_owner', 'page_1');
      assert.equal(owner?.owner_node_id, 'node_b', 'epoch 2 transfer must win');
      assert.equal(owner?.epoch, 2);
    } finally {
      store.close();
    }

    // Stale owner replaying its epoch-1 claim is fenced at commit time by the resource epoch CAS.
    const head2 = headOf(engine, 'wavevm_pages');
    const txStale = chainedSpec([pageOwnerEvent({ page_id: 'page_1', owner_node_id: 'node_a', epoch: 1 })], 3, head2);
    txStale.resource_epoch_claims = [{ resource_id: 'wavevm:page:page_1', expected_epoch: 0 }];
    assert.throws(() => engine.executeTransaction('wavevm_pages', txStale), /Epoch CAS mismatch/);

    const storeAfter = engine.openExistingStore('wavevm_pages', 'space_wavevm');
    try {
      const owner = storeAfter.projections().get<{ owner_node_id: string; epoch: number }>('wavevm.page_owner', 'page_1');
      assert.equal(owner?.owner_node_id, 'node_b', 'fenced stale write must not regress the projection');
      assert.equal(owner?.epoch, 2);
    } finally {
      storeAfter.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('wavevm acceptance: same-epoch divergent certificates quarantine instead of silently picking a side', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-wavevm-conflict-'));
  try {
    const engine = engineFor(home);
    // Simulates the post-partition merge view: two divergent epoch-1 certificates for the same page
    // reach the projection layer in one replay. Neither may win silently.
    const evtA = pageOwnerEvent({ page_id: 'page_c', owner_node_id: 'node_a', epoch: 1 });
    const evtB = pageOwnerEvent({ page_id: 'page_c', owner_node_id: 'node_b', epoch: 1 });
    evtB.certificate = { ...evtB.certificate, certificate_id: 'cert_divergent_b' };
    const tx = chainedSpec([evtA, evtB], 1, null);
    tx.resource_epoch_claims = [{ resource_id: 'wavevm:page:page_c', expected_epoch: 0 }];
    engine.executeTransaction('wavevm_pages', tx);

    const store = engine.openExistingStore('wavevm_pages', 'space_wavevm');
    try {
      const owner = store.projections().get('wavevm.page_owner', 'page_c');
      assert.equal(owner, undefined, 'conflicted key must be quarantined out of the readable projection');
      const conflicts = store.projections().listCertifiedConflicts('wavevm.page_owner');
      assert.ok(conflicts.length > 0, 'divergent certificates must surface as explicit conflicts');
      assert.equal(conflicts[0].epoch, 1);
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('wavevm acceptance: failover commit without certificate evidence is rejected', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-wavevm-failover-'));
  try {
    const engine = engineFor(home);
    const tx = chainedSpec([{ type: 'wavevm:page_status', page_id: 'page_f', state: 'dirty' }], 1, null);
    tx.resource_epoch_claims = [{ resource_id: 'wavevm:vm:vm_f', expected_epoch: 0 }];
    tx.journal_events = [journalEvent('wavevm:failover_committed', {
      vm_id: 'vm_f',
      failed_owner_node_id: 'node_a',
      new_owner_node_id: 'node_b',
      epoch: 1,
      evidence_refs: ['node_a self-report only'],
    }, 'je_fo_bad')];
    assert.throws(() => engine.executeTransaction('wavevm_pages', tx), /missing matching owner lease certificate/);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('pasm acceptance: cell tick projection never regresses under out-of-order replay', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-pasm-tick-'));
  try {
    const engine = engineFor(home);
    const tx1 = chainedSpec([{ type: 'pasm:cell_observation', cell_id: 'cell_t', tick: 9 }], 1, null);
    engine.executeTransaction('pasm_chunks', tx1);
    const head1 = headOf(engine, 'pasm_chunks');
    const tx2 = chainedSpec([{ type: 'pasm:cell_observation', cell_id: 'cell_t', tick: 7 }], 2, head1);
    engine.executeTransaction('pasm_chunks', tx2);
    const store = engine.openExistingStore('pasm_chunks', 'space_wavevm');
    try {
      assert.equal(store.projections().get<{ tick: number }>('pasm.cell_tick', 'cell_t')?.tick, 9, 'later-arriving older tick must not regress the projection');
    } finally {
      store.close();
    }
    const fsck = engine.runFsck('pasm_chunks', 'space_wavevm', { rebuildSqlite: true, requireTrustedSignature: false });
    assert.equal(fsck.ok, true);
    const rebuilt = engine.openExistingStore('pasm_chunks', 'space_wavevm');
    try {
      assert.equal(rebuilt.projections().get<{ tick: number }>('pasm.cell_tick', 'cell_t')?.tick, 9, 'rebuild must preserve monotonic convergence');
    } finally {
      rebuilt.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('pasm acceptance: saga mid-crash stays pending and compensation preserves step history', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-pasm-saga-'));
  try {
    const engine = engineFor(home);
    const tx1 = chainedSpec([
      { type: 'pasm:terrain_saga_step', saga_id: 'saga_1', step_index: 0, chunk_id: 'chunk_a', idempotency_key: 'saga_1:0' },
      { type: 'pasm:terrain_saga_step', saga_id: 'saga_1', step_index: 1, chunk_id: 'chunk_b', idempotency_key: 'saga_1:1' },
    ], 1, null);
    engine.executeTransaction('pasm_chunks', tx1);

    const midStore = engine.openExistingStore('pasm_chunks', 'space_wavevm');
    try {
      const saga = midStore.projections().get<{ status: string }>('pasm.saga', 'saga_1');
      assert.equal(saga?.status, 'pending', 'crash mid-saga must not read as complete');
      assert.equal(midStore.projections().get<{ status: string }>('pasm.saga_step', 'saga_1/0')?.status, 'pending');
    } finally {
      midStore.close();
    }

    // Uncertified outcome is rejected even when steps exist.
    const head1 = headOf(engine, 'pasm_chunks');
    const txBad = chainedSpec([], 2, head1);
    txBad.resource_epoch_claims = [{ resource_id: 'pasm:saga:saga_1', expected_epoch: 0 }];
    txBad.journal_events = [journalEvent('pasm:terrain_saga_outcome', {
      saga_id: 'saga_1', outcome: 'compensated', compensated_steps: [0, 1], epoch: 1,
    }, 'je_saga_bad')];
    assert.throws(() => engine.executeTransaction('pasm_chunks', txBad), /missing matching owner lease certificate/);

    // Certified compensation resolves the saga while preserving original step history.
    const outcomeData = { saga_id: 'saga_1', outcome: 'compensated', completed_steps: [], compensated_steps: [0, 1], epoch: 1 };
    txBad.journal_events = [journalEvent('pasm:terrain_saga_outcome', {
      ...outcomeData,
      certificate: fixtureCertificate({
        resource_id: 'pasm:saga:saga_1',
        epoch: 1,
        fact_ids: ['saga_1', 'compensated'],
        outcome: 'commit_saga_outcome',
        content_sha256: pasmSagaOutcomeContentSha256({ saga_id: 'saga_1', outcome: 'compensated', epoch: 1 }),
      }),
    }, 'je_saga_ok')];
    engine.executeTransaction('pasm_chunks', txBad);

    const store = engine.openExistingStore('pasm_chunks', 'space_wavevm');
    try {
      const saga = store.projections().get<{ status: string; compensated_steps: number[] }>('pasm.saga', 'saga_1');
      assert.equal(saga?.status, 'compensated');
      assert.deepEqual(saga?.compensated_steps, [0, 1]);
      assert.ok(store.projections().get('pasm.saga_step', 'saga_1/0'), 'compensation is additive: original step history is preserved');
      assert.ok(store.projections().get('pasm.saga_step', 'saga_1/1'));
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('fsck deep-verifies batch proof blobs: faithful audit trail passes, forged merkle_nodes fail closed (xiaob 10r-r5)', () => {
  const transitions = Array.from({ length: 5 }, (_, i) => ({ tick: i, state_root_sha256: (i + 1).toString(16).padStart(2, '0').repeat(32) }));
  const artifact = buildCheckpointArtifact({ trust_domain_id: 'dom_test', resource_scope: 'scope_test', start_tick: 0, end_tick: 4, transitions });

  // positive: faithful blob passes deep verification through the live fsck path
  {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-fsck-proofblob-ok-'));
    try {
      const engine = engineFor(home);
      const txSpec = spec([{
        type: 'wavevm:hot_path_checkpoint',
        batch_id: artifact.batch_id,
        start_tick: 0,
        end_tick: 4,
        state_root_sha256: artifact.state_root_sha256,
        proof_blob_ref: artifact.proof_blob_ref,
      }]);
      txSpec.blobs = { proof: { bytes: Buffer.from(artifact.proof_blob_bytes).toString('utf8'), sync_policy: 'approved', media_type: 'application/json' } };
      engine.executeTransaction('wavevm_pages', txSpec);
      const fsck = engine.runFsck('wavevm_pages', 'space_wavevm', { requireTrustedSignature: false });
      assert.equal(fsck.ok, true, `faithful proof blob must not break fsck: ${JSON.stringify(fsck.proof_blob_findings)}`);
      assert.equal(fsck.proof_blob_findings.length, 1);
      assert.equal(fsck.proof_blob_findings[0].ok, true);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  }

  // negative: forged merkle_nodes (tree does not recompute to the stored nodes) fail closed
  {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-fsck-proofblob-bad-'));
    try {
      const engine = engineFor(home);
      const blob = JSON.parse(Buffer.from(artifact.proof_blob_bytes).toString('utf8'));
      assert.ok(blob.merkle_nodes.length > 0, 'fixture must carry merkle nodes');
      const forged = blob.merkle_nodes[0].startsWith('a') ? 'b' : 'a';
      blob.merkle_nodes[0] = forged + blob.merkle_nodes[0].slice(1);
      const forgedBytes = Buffer.from(canonicalJson(blob) + String.fromCharCode(10), 'utf8');
      const forgedRef = sha256Hex(forgedBytes);
      const txSpec = spec([{
        type: 'wavevm:hot_path_checkpoint',
        batch_id: 'batch_forged',
        start_tick: 0,
        end_tick: 4,
        state_root_sha256: artifact.state_root_sha256,
        proof_blob_ref: forgedRef,
      }]);
      txSpec.blobs = { proof: { bytes: forgedBytes.toString('utf8'), sync_policy: 'approved', media_type: 'application/json' } };
      engine.executeTransaction('wavevm_pages', txSpec);
      const fsck = engine.runFsck('wavevm_pages', 'space_wavevm', { requireTrustedSignature: false });
      assert.equal(fsck.proof_blob_findings.length, 1);
      assert.equal(fsck.proof_blob_findings[0].ok, false, 'forged merkle_nodes must fail deep verification');
      assert.match(fsck.proof_blob_findings[0].reason ?? '', /merkle_nodes/);
      assert.equal(fsck.ok, false, 'a forged audit trail must flip the overall fsck verdict');
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  }
});

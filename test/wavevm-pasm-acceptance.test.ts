import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { canonicalSha256, sha256Hex } from '../src/core/canonical.js';
import { threadpassRegistry } from '../src/apps/threadpass/registry.js';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { SCHEMA_VERSION, type JournalEventRecord } from '../src/core/types.js';
import {
  fixtureCertificate,
  pasmAssetTransferType,
  pasmCellObservationType,
  pasmChunkWriteType,
  wavevmFailoverJournalType,
  wavevmHotPathCheckpointType,
  wavevmMigrationCommittedType,
  wavevmMigrationProposedType,
  wavevmPageOwnerCertifiedType,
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
      .register(pasmAssetTransferType),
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
      if (includeBlob) {
        txSpec.blobs = { proof: { bytes: proofBlobContent, sync_policy: 'approved', media_type: 'application/octet-stream' } };
      }
      engine.executeTransaction('wavevm_pages', txSpec);
      const fsck = engine.runFsck('wavevm_pages', 'space_wavevm', { requireTrustedSignature: false });
      if (includeBlob) {
        assert.equal(fsck.ok, true, 'checkpoint with proof blob present must close cleanly');
      } else {
        assert.equal(fsck.ok, false, 'missing proof blob must break recovery closure');
        assert.equal(fsck.txn_reports[0]?.status, 'broken_dependency_closure');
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

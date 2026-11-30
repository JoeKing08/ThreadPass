import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { threadpassRegistry } from '../src/apps/threadpass/registry.js';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { SCHEMA_VERSION, type JournalEventRecord } from '../src/core/types.js';
import { pasmCellObservationType, wavevmPageStatusType } from './fixtures/heterogeneous-records.js';

const wavevmSnapshotJournalType = {
  domain: 'journal' as const,
  type: 'wavevm:snapshot_committed',
  namespace: 'wavevm',
  contract_version: 'wavevm.fixture.1',
  policy: { policy: 'monotonic' as const, latency: 'sync' as const },
  requiredBlobRefs(data: { snapshot_blob_ref?: string }) {
    return data.snapshot_blob_ref ? [data.snapshot_blob_ref] : [];
  },
};

function engineFor(home: string) {
  return new LocalOfflineEngine({
    homeDir: home,
    registry: threadpassRegistry()
      .register(wavevmPageStatusType)
      .register(pasmCellObservationType)
      .register(wavevmSnapshotJournalType),
  });
}

function spec(events: Array<Record<string, unknown>>): any {
  const now = new Date().toISOString();
  return {
    space_id: 'space_wavevm', is_new_space: true,
    affected_lineages: [{
      lineage_id: 'page_lineage_1', expected_parent_head: null,
      anchor: {
        anchor_id: 'anc_wavevm_1', space_id: 'space_wavevm', lineage_id: 'page_lineage_1', parents: [],
        workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
        head_event_ids: [], created_at: now,
      },
      events: events.map((payload, i) => ({
        schema_version: SCHEMA_VERSION, kind: 'event' as const, event_id: `evt_${i}`, lineage_id: 'page_lineage_1', seq: i + 1,
        commit_txn_id: 'pending', trust_tier: 'untrusted_observation' as const,
        provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
        created_at: now, payload,
      })),
    }],
  };
}

test('heterogeneous conformance: validation, sanitization, projection, and fsck rebuild', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-hetero-conf-'));
  try {
    const engine = engineFor(home);
    assert.throws(() => engine.executeTransaction('wavevm_pages', spec([{ type: 'wavevm:page_status', page_id: '', state: 'bad' }])), /page_id required/);
    const out = engine.executeTransaction('wavevm_pages', spec([
      { type: 'wavevm:page_status', page_id: 'page_1', state: 'clean', note: 'password=supersecret1' },
      { type: 'pasm:cell_observation', cell_id: 'cell_1', tick: 7 },
    ]));
    assert.ok(out.certificate);
    const lines = engine.readCommittedLineageLines('wavevm_pages', 'space_wavevm', 'page_lineage_1');
    assert.equal(JSON.stringify(lines).includes('supersecret1'), false);
    let store = engine.openExistingStore('wavevm_pages', 'space_wavevm');
    assert.deepEqual(store.projections().get('wavevm.page_state', 'page_1'), { state: 'clean' });
    assert.deepEqual(store.projections().get('pasm.cell_tick', 'cell_1'), { tick: 7 });
    store.close();
    const fsck = engine.runFsck('wavevm_pages', 'space_wavevm', { rebuildSqlite: true, requireTrustedSignature: false });
    assert.equal(fsck.ok, true);
    store = engine.openExistingStore('wavevm_pages', 'space_wavevm');
    try {
      assert.deepEqual(store.projections().get('wavevm.page_state', 'page_1'), { state: 'clean' });
      assert.deepEqual(store.projections().get('pasm.cell_tick', 'cell_1'), { tick: 7 });
    } finally { store.close(); }
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});


test('heterogeneous conformance: fsck consumes requiredBlobRefs for event and journal domains', () => {
  const missingBlob = 'a'.repeat(64);
  for (const mode of ['event', 'journal'] as const) {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), `thp-hetero-blob-${mode}-`));
    try {
      const engine = engineFor(home);
      const now = new Date().toISOString();
      const txSpec = spec(
        mode === 'event'
          ? [{ type: 'wavevm:page_status', page_id: 'page_missing', state: 'clean', snapshot_blob_ref: missingBlob }]
          : [{ type: 'wavevm:page_status', page_id: 'page_base', state: 'clean' }],
      );
      if (mode === 'journal') {
        txSpec.journal_events = [{
          schema_version: SCHEMA_VERSION,
          journal_event_id: 'je_missing_blob',
          space_id: 'space_wavevm',
          coordinator_lineage_id: 'page_lineage_1',
          event_type: 'wavevm:snapshot_committed',
          actor_lineage_id: 'page_lineage_1',
          causal_predecessors: [],
          commit_txn_id: 'pending',
          coordinator_epoch: 1,
          created_at: now,
          data: { snapshot_blob_ref: missingBlob },
        } satisfies JournalEventRecord];
      }
      engine.executeTransaction('wavevm_pages', txSpec);
      const fsck = engine.runFsck('wavevm_pages', 'space_wavevm', { requireTrustedSignature: false });
      assert.equal(fsck.ok, false);
      assert.equal(fsck.txn_reports[0]?.status, 'broken_dependency_closure');
      assert.match(fsck.txn_reports[0]?.reason ?? '', new RegExp(`Missing required snapshot/capsule blob ${missingBlob}`));
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  }
});

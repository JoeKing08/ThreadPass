import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { threadpassRegistry } from '../test/fixtures/harness/threadpass/registry.js';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { sha256Hex } from '../src/core/canonical.js';
import { SCHEMA_VERSION, type JournalEventRecord } from '../src/core/types.js';
import {
  fixtureCertificate,
  pasmCellObservationType,
  wavevmFailoverContentSha256,
  wavevmFailoverJournalType,
  wavevmPageOwnerCertifiedType,
  wavevmPageOwnerContentSha256,
  wavevmPageStatusType,
} from './fixtures/heterogeneous-records.js';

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
      .register(wavevmSnapshotJournalType)
      .register(wavevmPageOwnerCertifiedType)
      .register(wavevmFailoverJournalType),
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
  // xiaoc 5r-r2: dangling refs are rejected at write time — commit with the blob staged,
  // then simulate post-commit object loss for the fsck closure scenario.
  const missingBlob = sha256Hex('hetero-snapshot-bytes');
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
      txSpec.blobs = { snap: { bytes: 'hetero-snapshot-bytes' } };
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
      fs.rmSync(path.join(home, 'namespaces', 'wavevm_pages', 'spaces', 'space_wavevm', 'blobs', 'objects', missingBlob.slice(0, 2), missingBlob), { force: true });
      const fsck = engine.runFsck('wavevm_pages', 'space_wavevm', { requireTrustedSignature: false });
      assert.equal(fsck.ok, false);
      assert.equal(fsck.txn_reports[0]?.status, 'incomplete_unverified_txn');
      assert.match(fsck.txn_reports[0]?.reason ?? '', new RegExp(`Missing or non-regular approved blob ${missingBlob}`));
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  }
});


test('certified Event and Journal types enforce certificates uniformly before commit', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-hetero-cert-'));
  try {
    const engine = engineFor(home);
    const ownerInput = { page_id: 'page_certified', owner_node_id: 'node_a', epoch: 1 };
    const ownerCert = fixtureCertificate({
      resource_id: 'wavevm:page:page_certified',
      epoch: 1,
      fact_ids: ['page_certified', 'node_a'],
      outcome: 'assign_page_owner',
      content_sha256: wavevmPageOwnerContentSha256(ownerInput),
    });
    const missingEventSpec = spec([{ type: 'wavevm:page_owner_certified', ...ownerInput }]);
    missingEventSpec.resource_epoch_claims = [{ resource_id: 'wavevm:page:page_certified', expected_epoch: 0 }];
    assert.throws(() => engine.executeTransaction('wavevm_pages', missingEventSpec), /missing matching owner lease certificate/);

    const validEventSpec = spec([{ type: 'wavevm:page_owner_certified', ...ownerInput, certificate: ownerCert }]);
    validEventSpec.resource_epoch_claims = [{ resource_id: 'wavevm:page:page_certified', expected_epoch: 0 }];
    const out = engine.executeTransaction('wavevm_pages', validEventSpec);
    assert.ok(out.certificate);
    const store = engine.openExistingStore('wavevm_pages', 'space_wavevm');
    try {
      assert.deepEqual(store.projections().get('wavevm.page_owner', 'page_certified'), {
        owner_node_id: 'node_a',
        epoch: 1,
        certificate_id: ownerCert.certificate_id,
      });
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }

  const journalHome = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-hetero-cert-journal-'));
  try {
    const engine = engineFor(journalHome);
    const txSpec = spec([{ type: 'wavevm:page_status', page_id: 'page_base', state: 'clean' }]);
    const data = { vm_id: 'vm_1', new_owner_node_id: 'node_b', epoch: 1 };
    txSpec.resource_epoch_claims = [{ resource_id: 'wavevm:vm:vm_1', expected_epoch: 0 }];
    txSpec.journal_events = [{
      schema_version: SCHEMA_VERSION,
      journal_event_id: 'je_failover_missing_cert',
      space_id: 'space_wavevm',
      coordinator_lineage_id: 'page_lineage_1',
      event_type: 'wavevm:failover_committed',
      actor_lineage_id: 'page_lineage_1',
      causal_predecessors: [],
      commit_txn_id: 'pending',
      coordinator_epoch: 1,
      created_at: new Date().toISOString(),
      data,
    } satisfies JournalEventRecord];
    assert.throws(() => engine.executeTransaction('wavevm_pages', txSpec), /missing matching owner lease certificate/);

    txSpec.journal_events[0].journal_event_id = 'je_failover_certified';
    txSpec.journal_events[0].data = {
      ...data,
      certificate: fixtureCertificate({
        resource_id: 'wavevm:vm:vm_1',
        epoch: 1,
        fact_ids: ['vm_1', 'node_b'],
        outcome: 'commit_failover',
        content_sha256: wavevmFailoverContentSha256(data),
      }),
    };
    const journalOut = engine.executeTransaction('wavevm_pages', txSpec);
    assert.ok(journalOut.certificate);
  } finally {
    fs.rmSync(journalHome, { recursive: true, force: true });
  }
});

test('certified projection writes quarantine same-epoch divergence deterministically and resolve at a later epoch', async () => {
  const { StateStore } = await import('../src/profile/local-offline/state-store.js');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-certified-projection-'));
  try {
    const makePayload = (owner: string, epoch: number) => {
      const input = { page_id: 'page_conflict', owner_node_id: owner, epoch };
      const certificate = fixtureCertificate({
        resource_id: 'wavevm:page:page_conflict',
        epoch,
        fact_ids: ['page_conflict', owner],
        outcome: 'assign_page_owner',
        content_sha256: wavevmPageOwnerContentSha256(input),
      });
      return { type: 'wavevm:page_owner_certified' as const, ...input, certificate };
    };
    const scenarios = [
      ['node_a', 'node_b'],
      ['node_b', 'node_a'],
    ].map((order, idx) => {
      const store = new StateStore(path.join(dir, `${idx}.sqlite`));
      try {
        for (const owner of order) {
          const payload = makePayload(owner, 1);
          wavevmPageOwnerCertifiedType.project(payload, {
            namespace_id: 'wavevm_pages',
            space_id: 'space_wavevm',
            txn_id: `txn_${owner}`,
            recorded_at: 't',
            store: store.projections('space_wavevm', `txn_${owner}`),
          });
        }
        const conflictedValue = store.projections().get('wavevm.page_owner', 'page_conflict');
        const conflictsBefore = store.projections().listCertifiedConflicts('wavevm.page_owner');
        const resolution = makePayload('node_c', 2);
        wavevmPageOwnerCertifiedType.project(resolution, {
          namespace_id: 'wavevm_pages',
          space_id: 'space_wavevm',
          txn_id: 'txn_node_c',
          recorded_at: 't',
          store: store.projections('space_wavevm', 'txn_node_c'),
        });
        return {
          conflictedValue,
          conflictsBefore,
          resolved: store.projections().get('wavevm.page_owner', 'page_conflict'),
          conflictsAfter: store.projections().listCertifiedConflicts('wavevm.page_owner'),
        };
      } finally {
        store.close();
      }
    });
    assert.equal(scenarios[0].conflictedValue, undefined);
    assert.equal(scenarios[0].conflictsBefore.length, 1);
    assert.deepEqual(scenarios[0], scenarios[1]);
    assert.equal((scenarios[0].resolved as { owner_node_id?: string } | undefined)?.owner_node_id, 'node_c');
    assert.equal(scenarios[0].conflictsAfter.length, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

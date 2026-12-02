import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { coreRecordTypes } from '../src/core/core-types.js';
import { RecordTypeRegistry, type RecordTypeDefinition } from '../src/core/registry.js';
import { SCHEMA_VERSION, type EventRecord, type LineageAnchor } from '../src/core/types.js';
import { CommitConflictError } from '../src/core/errors.js';
import { LocalOfflineEngine, type TransactionSpec } from '../src/profile/local-offline/txn-engine.js';

function tempHome(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-cert-batch-${label}-`));
}

function customEventType(calls: string[]): RecordTypeDefinition {
  return {
    domain: 'event',
    type: 'testcert:certified_fact',
    namespace: 'testcert',
    contract_version: 'testcert.record.1',
    policy: { policy: 'certified', latency: 'sync', arbiter: 'owner_lease' },
    verifyCertificate: (payload: { approved?: boolean; fact_id?: string }) => {
      calls.push(String(payload.fact_id ?? ''));
      if (payload.approved !== true) {
        throw new CommitConflictError(`certified fact ${payload.fact_id} lacks test arbiter approval`);
      }
    },
  };
}

function spec(spaceId: string, streamId: string, anchorId: string, factId: string, approved: boolean, parentHead: string | null = null): TransactionSpec {
  const anchor: LineageAnchor = {
    anchor_id: anchorId,
    space_id: spaceId,
    lineage_id: streamId,
    parents: parentHead ? [parentHead] : [],
    workspace_manifest: {},
    summary: `fact ${factId}`,
    head_event_ids: [`evt_${factId}`],
    created_at: new Date().toISOString(),
  };
  const event: EventRecord = {
    schema_version: SCHEMA_VERSION,
    kind: 'event',
    event_id: `evt_${factId}`,
    lineage_id: streamId,
    seq: 1,
    commit_txn_id: 'pending',
    trust_tier: 'untrusted_unknown',
    provenance: {
      capture_origin: 'certified-policy-test',
      verification_method: 'test',
      source_event_ref: factId,
      adapter_version: 'test',
    },
    created_at: anchor.created_at,
    payload: { type: 'testcert:certified_fact', fact_id: factId, approved },
  };
  return {
    space_id: spaceId,
    is_new_space: parentHead === null,
    coordinator_lineage_id: streamId,
    affected_lineages: [
      {
        lineage_id: streamId,
        expected_parent_head: parentHead,
        anchor,
        events: [event],
      },
    ],
  };
}

test('policy certified alone invokes the registered certificate verifier', () => {
  const home = tempHome('certified');
  try {
    const calls: string[] = [];
    const registry = new RecordTypeRegistry([...coreRecordTypes(), customEventType(calls)]);
    const engine = new LocalOfflineEngine({ homeDir: home, registry });

    assert.throws(
      () => engine.executeTransaction('proj_cert', spec('thr_cert', 'strm_cert', 'anc_bad', 'bad_fact', false)),
      /lacks test arbiter approval/,
    );
    assert.deepEqual(calls, ['bad_fact'], 'certified policy must be sufficient to invoke verifyCertificate');

    const ok = engine.executeTransaction('proj_cert', spec('thr_cert', 'strm_cert', 'anc_good', 'good_fact', true));
    assert.ok(ok.txn_id);
    assert.deepEqual(calls, ['bad_fact', 'good_fact', 'good_fact'], 'pre-staging and commit-lock verification may both invoke the idempotent verifier');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('executeTransactionBatch rolls back the whole batch when commit-time CAS fails mid-commit', () => {
  const home = tempHome('atomic');
  try {
    const calls: string[] = [];
    const registry = new RecordTypeRegistry([...coreRecordTypes(), customEventType(calls)]);
    const engine = new LocalOfflineEngine({ homeDir: home, registry });

    engine.executeTransaction('proj_batch', spec('thr_batch', 'strm_existing', 'anc_base', 'base_fact', true));

    const validNewSpec = spec('thr_batch', 'strm_new_valid', 'anc_new_valid', 'new_valid_fact', true);
    delete validNewSpec.is_new_space;
    const staleContinuationSpec = spec('thr_batch', 'strm_existing', 'anc_stale_child', 'stale_fact', true, 'anc_missing_parent');
    assert.throws(
      () => engine.executeTransactionBatch('proj_batch', [validNewSpec, staleContinuationSpec]),
      /Parent head CAS mismatch/,
    );

    const store = engine.openExistingStore('proj_batch', 'thr_batch');
    try {
      assert.equal(store.getLineage('strm_new_valid') ?? undefined, undefined, 'earlier batch item must not become canonical');
      assert.equal(store.getLineage('strm_existing')?.head_anchor_id, 'anc_base', 'pre-existing stream head must remain unchanged');
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

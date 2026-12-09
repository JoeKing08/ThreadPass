import { threadpassEngineOptions } from '../test/fixtures/harness/threadpass/registry.js';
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
    // advance the stream so anc_base is an existing-but-STALE head: the CAS mismatch test then
    // exercises genuine staleness rather than a dangling parent reference (dangling references
    // are now rejected earlier by write-time causal-existence validation, xaudit6 r28)
    engine.executeTransaction('proj_batch', spec('thr_batch', 'strm_existing', 'anc_tip', 'tip_fact', true, 'anc_base'));

    const validNewSpec = spec('thr_batch', 'strm_new_valid', 'anc_new_valid', 'new_valid_fact', true, 'anc_tip');
    delete validNewSpec.is_new_space;
    const staleContinuationSpec = spec('thr_batch', 'strm_existing', 'anc_stale_child', 'stale_fact', true, 'anc_base');
    assert.throws(
      () => engine.executeTransactionBatch('proj_batch', [validNewSpec, staleContinuationSpec]),
      /Parent head CAS mismatch/,
    );

    const store = engine.openExistingStore('proj_batch', 'thr_batch');
    try {
      assert.equal(store.getLineage('strm_new_valid') ?? undefined, undefined, 'earlier batch item must not become canonical');
      assert.equal(store.getLineage('strm_existing')?.head_anchor_id, 'anc_tip', 'pre-existing stream head must remain unchanged');
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});


test('implicit owner-lease certified payloads reject unaudited certificate fields', () => {
  const home = tempHome('implicit-cert-field');
  try {
    const registry = new RecordTypeRegistry([
      ...coreRecordTypes(),
      {
        domain: 'event',
        type: 'testcert:implicit_fact',
        namespace: 'testcert',
        contract_version: 'testcert.record.1',
        policy: { policy: 'certified', latency: 'sync', arbiter: 'owner_lease' },
      },
    ]);
    const engine = new LocalOfflineEngine({ homeDir: home, registry });
    const forged = spec('thr_implicit', 'strm_implicit', 'anc_implicit', 'implicit_fact', true);
    forged.affected_lineages[0].events[0].payload = {
      type: 'testcert:implicit_fact',
      fact_id: 'implicit_fact',
      certificate: {
        kind: 'arbitration_certificate',
        arbiter_kind: 'human',
        outcome: 'totally_not_forged',
      },
    } as never;

    assert.throws(
      () => engine.executeTransaction('proj_implicit', forged),
      /registers no verifier|unaudited certificate/,
    );
    const clean = spec('thr_implicit', 'strm_implicit', 'anc_implicit', 'implicit_fact', true);
    clean.affected_lineages[0].events[0].payload = {
      type: 'testcert:implicit_fact',
      fact_id: 'implicit_fact',
    } as never;
    assert.ok(
      engine.executeTransaction('proj_implicit', clean).txn_id,
      'the forged write must fail before transaction initialization so the same genesis spec remains committable',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

function reconciliationControlSpec(mutate?: (record: any) => void): TransactionSpec {
  const createdAt = new Date().toISOString();
  const proof = {
    nonce: 'nonce-test-1',
    content_sha256: 'a'.repeat(64),
    purpose: 'accept_import',
    channel: 'test',
    confirmed_at: createdAt,
    hmac_hex: 'proof',
  };
  const record: any = {
    reconciliation_id: 'rec_test',
    space_id: 'thr_reconcile',
    output_lineage_id: 'strm_main',
    output_anchor_id: 'anc_reconcile',
    input_sources: [],
    adopted_items: [],
    partial_items: [],
    excluded_items: [],
    provenance_only_refs: [],
    conflicts: [
      {
        topic: 'TopicA',
        kind: 'semantic',
        positions: [],
        resolution: 'resolved',
        human_confirmed: true,
      },
    ],
    next_actions: [],
    strategy_id: 'test',
    strategy_version: SCHEMA_VERSION,
    input_manifest_hash: 'b'.repeat(64),
    confirmation_proof: proof,
    arbitration_certificate: {
      kind: 'arbitration_certificate',
      certificate_id: 'acert_test',
      arbiter_kind: 'human',
      arbiter_id: 'device_test',
      resource_id: 'reconcile:strm_main',
      epoch: 0,
      fact_ids: ['TopicA'],
      outcome: 'conflicts_confirmed',
      content_sha256: proof.content_sha256,
      proof_nonce: proof.nonce,
      issued_at: createdAt,
    },
    created_at: createdAt,
  };
  mutate?.(record);
  return {
    space_id: 'thr_reconcile',
    is_new_space: true,
    coordinator_lineage_id: 'strm_main',
    affected_lineages: [
      {
        lineage_id: 'strm_main',
        expected_parent_head: null,
        anchor: {
          anchor_id: 'anc_reconcile',
          space_id: 'thr_reconcile',
          lineage_id: 'strm_main',
          parents: [],
          workspace_manifest: {},
          summary: 'reconcile test',
          head_event_ids: [],
          created_at: createdAt,
        },
        events: [],
        controls: [
          {
            schema_version: SCHEMA_VERSION,
            kind: 'control',
            control_id: 'ctrl_reconcile_test',
            lineage_id: 'strm_main',
            commit_txn_id: 'pending',
            created_at: createdAt,
            payload: { type: 'threadpass:reconciliation_record', record },
          },
        ],
      },
    ],
  };
}

test('reconciliation arbitration certificates are verified against confirmed facts and proof', () => {
  const home = tempHome('reconcile-cert');
  try {
    const engine = new LocalOfflineEngine(threadpassEngineOptions({ homeDir: home }));

    assert.throws(
      () => engine.executeTransaction(
        'proj_reconcile_bad',
        reconciliationControlSpec((record) => {
          record.arbitration_certificate.fact_ids = ['TopicB'];
        }),
      ),
      /mismatched ArbitrationCertificate/,
    );
    assert.throws(
      () => engine.executeTransaction(
        'proj_reconcile_bad_proof',
        reconciliationControlSpec((record) => {
          record.arbitration_certificate.proof_nonce = 'other-nonce';
        }),
      ),
      /mismatched ArbitrationCertificate/,
    );

    const ok = engine.executeTransaction('proj_reconcile_ok', reconciliationControlSpec());
    assert.ok(ok.txn_id, 'a structurally matching certificate must remain committable');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

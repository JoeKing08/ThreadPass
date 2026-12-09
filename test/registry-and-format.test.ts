import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { THREADPASS_RECORD_TYPES, threadpassRegistry } from '../test/fixtures/harness/threadpass/registry.js';
import { ThreadPassService } from '../test/fixtures/harness/threadpass/shell/service.js';
import { UndeclaredOperationPolicyError } from '../src/core/consistency.js';
import { coreRecordTypes } from '../src/core/core-types.js';
import { RecordTypeRegistry } from '../src/core/registry.js';
import {
  STATE_FORMAT_FINGERPRINT,
  StateStore,
  StorageFormatMismatchError,
} from '../src/profile/local-offline/state-store.js';
import { LocalOfflineEngine, recordRegistryFormatFingerprint } from '../src/profile/local-offline/txn-engine.js';
import { SCHEMA_VERSION } from '../src/core/types.js';
import { pasmCellObservationType, wavevmPageStatusType } from './fixtures/heterogeneous-records.js';

test('record registry rejects unregistered and duplicate types; apps extend the Core set', () => {
  const core = new RecordTypeRegistry(coreRecordTypes());
  assert.throws(() => core.get('control', 'threadpass:transcript_locator'), UndeclaredOperationPolicyError);
  assert.throws(() => core.get('event', 'threadpass:human_message'), UndeclaredOperationPolicyError);
  assert.equal(core.get('journal', 'core:result_accepted').namespace, 'core');
  assert.throws(() => core.register(coreRecordTypes()[0]!), /already registered/);

  const tp = threadpassRegistry();
  assert.equal(tp.get('control', 'threadpass:transcript_locator').namespace, 'threadpass');
  assert.equal(tp.get('control', 'threadpass:transcript_locator').namespace, 'threadpass');
  for (const def of THREADPASS_RECORD_TYPES) {
    assert.ok(def.validate, `${def.type} needs a structural validator`);
    if (def.policy.requires_certificate) assert.ok(def.verifyCertificate, `${def.type} needs a verifier`);
  }
  assert.throws(
    () => tp.get('event', 'threadpass:human_message').validate?.({ type: 'threadpass:human_message', text: '' }),
    /human_message\.text/,
  );
});

test('record type identity includes namespace and ambiguous bare names fail closed', () => {
  const policy = { policy: 'monotonic', latency: 'sync' } as const;
  const registry = new RecordTypeRegistry([
    { domain: 'event', type: 'threadpass:status', namespace: 'threadpass', contract_version: 'test.1', policy },
    { domain: 'event', type: 'wavevm:status', namespace: 'wavevm', contract_version: 'test.1', policy },
  ]);
  assert.equal(registry.get('event', 'threadpass:status').namespace, 'threadpass');
  assert.equal(registry.get('event', 'wavevm:status').namespace, 'wavevm');
  assert.equal(registry.get('event', 'status', 'wavevm').namespace, 'wavevm');
  assert.throws(() => registry.get('event', 'status'), /ambiguous across namespaces/);
});


test('registry rejects non-canonical type grammar and requires contract versions', () => {
  const policy = { policy: 'monotonic', latency: 'sync' } as const;
  const base = { domain: 'event' as const, namespace: 'wavevm', contract_version: 'test.1', policy };
  assert.throws(() => new RecordTypeRegistry([{ ...base, type: 'status' }]), /canonical namespace:type/);
  assert.throws(() => new RecordTypeRegistry([{ ...base, type: 'wavevm:bad:name' }]), /canonical namespace:type/);
  assert.throws(() => new RecordTypeRegistry([{ ...base, namespace: 'bad:ns', type: 'bad:ns:status' }]), /Record namespace/);
  assert.throws(
    () => new RecordTypeRegistry([{ ...base, type: 'wavevm:status', contract_version: '' }]),
    /contract_version/,
  );
});

test('projection store is space-scoped; writes need a space and a transaction', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-proj-'));
  const store = new StateStore(path.join(dir, 's.sqlite'));
  try {
    store.projections('s1', 'tx1').put('app.p', 'k', { b: 1, a: 2 });
    store.projections('s2', 'tx2').put('app.p', 'k', { a: 3 });
    assert.deepEqual(store.projections('s1').get('app.p', 'k'), { a: 2, b: 1 });
    assert.equal(store.projections().list('app.p').length, 2);
    assert.throws(() => store.projections('s1').put('app.p', 'k', 1), /require a space and a transaction/);
    store.projections('s1', 'tx3').claimEpoch('r', 4);
    assert.equal(store.currentResourceEpoch('r'), 4);
  } finally {
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('storage root with a different format fingerprint is refused, not migrated', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-fmt-'));
  try {
    const ok = path.join(dir, 'ok.sqlite');
    new StateStore(ok).close();
    new StateStore(ok).close();

    const changed = path.join(dir, 'changed.sqlite');
    new StateStore(changed).close();
    const raw = new DatabaseSync(changed);
    raw.prepare("UPDATE meta SET value = 'other' WHERE key = 'format_fingerprint'").run();
    raw.close();
    assert.throws(() => new StateStore(changed), StorageFormatMismatchError);

    const legacy = path.join(dir, 'legacy.sqlite');
    const db = new DatabaseSync(legacy);
    db.exec('CREATE TABLE host_bindings (host_session_id TEXT PRIMARY KEY)');
    db.close();
    assert.throws(() => new StateStore(legacy), (e: Error) => e instanceof StorageFormatMismatchError && e.message.includes(STATE_FORMAT_FINGERPRINT));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('format fingerprint covers registered record semantics and new writes use qualified wire types', () => {
  const coreOnly = recordRegistryFormatFingerprint(new RecordTypeRegistry(coreRecordTypes()));
  const withThreadPass = recordRegistryFormatFingerprint(threadpassRegistry());
  assert.notEqual(coreOnly, withThreadPass);
  const extended = new RecordTypeRegistry([
    ...coreRecordTypes(),
    { domain: 'event', type: 'wavevm:status', namespace: 'wavevm', contract_version: 'test.1', policy: { policy: 'monotonic', latency: 'sync' } },
  ]);
  assert.notEqual(coreOnly, recordRegistryFormatFingerprint(extended));
  const changedContract = new RecordTypeRegistry(extended.list().map((def) => def.type === 'wavevm:status' ? { ...def, contract_version: 'test.2' } : def));
  assert.notEqual(recordRegistryFormatFingerprint(extended), recordRegistryFormatFingerprint(changedContract));

  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-qualified-wire-'));
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'proj_wire', threadId: 'thr_wire' });
    const layout = svc.engine.getLayout('proj_wire', 'thr_wire');
    const journalText = fs
      .readdirSync(layout.journalCommittedDir)
      .filter((f) => f.endsWith('.jsonl'))
      .map((f) => fs.readFileSync(path.join(layout.journalCommittedDir, f), 'utf8'))
      .join('');
    assert.ok(journalText.includes('core:coordinator_designated'));

    const shardTexts: string[] = [];
    const walk = (dir: string) => {
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, ent.name);
        if (ent.isDirectory()) walk(p);
        else if (ent.name.endsWith('.jsonl')) shardTexts.push(fs.readFileSync(p, 'utf8'));
      }
    };
    walk(layout.historyCommittedDir);
    assert.ok(shardTexts.length > 0);
    for (const text of shardTexts) {
      for (const line of text.split(/\r?\n/)) {
        if (!line.trim()) continue;
        const rec = JSON.parse(line) as { kind: string; payload?: { type?: string } };
        if ((rec.kind === 'event' || rec.kind === 'control') && rec.payload?.type) {
          assert.ok(rec.payload.type.includes(':'), `unqualified wire type ${rec.payload.type}`);
        }
      }
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('heterogeneous ThreadPass/WaveVM/PASM-style records coexist through the same Core engine', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-wavevm-hetero-'));
  try {
    const wavevmType = wavevmPageStatusType;
    const pasmType = pasmCellObservationType;
    const registry = threadpassRegistry().register(wavevmType).register(pasmType);
    const engine = new LocalOfflineEngine({ homeDir: home, registry });
    const now = new Date().toISOString();
    assert.throws(() => engine.executeTransaction('wavevm_pages', {
      space_id: 'space_wavevm',
      is_new_space: true,
      affected_lineages: [{
        lineage_id: 'page_lineage_1',
        expected_parent_head: null,
        anchor: {
          anchor_id: 'anc_wavevm_1', space_id: 'space_wavevm', lineage_id: 'page_lineage_1', parents: [],
          workspace_manifest: {
            schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none',
            dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [],
          },
          head_event_ids: [], created_at: now,
        },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event', event_id: 'evt_wavevm_bad', lineage_id: 'page_lineage_1', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation',
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now,
          payload: { type: 'wavevm:page_status', page_id: '', state: 'clean' },
        }],
      }],
    }), /page_id required/);

    const out = engine.executeTransaction('wavevm_pages', {
      space_id: 'space_wavevm',
      is_new_space: true,
      affected_lineages: [{
        lineage_id: 'page_lineage_1',
        expected_parent_head: null,
        anchor: {
          anchor_id: 'anc_wavevm_1', space_id: 'space_wavevm', lineage_id: 'page_lineage_1', parents: [],
          workspace_manifest: {
            schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none',
            dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [],
          },
          head_event_ids: [], created_at: now,
        },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event', event_id: 'evt_wavevm_1', lineage_id: 'page_lineage_1', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation',
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now,
          payload: { type: 'wavevm:page_status', page_id: 'page_1', state: 'clean', note: 'password=supersecret1' },
        }, {
          schema_version: SCHEMA_VERSION, kind: 'event', event_id: 'evt_pasm_1', lineage_id: 'page_lineage_1', seq: 2,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation',
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now,
          payload: { type: 'pasm:cell_observation', cell_id: 'cell_1', tick: 7 },
        }],
      }],
    });
    assert.ok(out.certificate);
    const lines = engine.readCommittedLineageLines('wavevm_pages', 'space_wavevm', 'page_lineage_1');
    assert.ok(lines.some((l) => l.kind === 'event' && l.payload.type === 'wavevm:page_status'));
    assert.ok(lines.some((l) => l.kind === 'event' && l.payload.type === 'pasm:cell_observation'));
    const waveLine = lines.find((l) => l.kind === 'event' && l.payload.type === 'wavevm:page_status');
    assert.ok(waveLine && waveLine.kind === 'event');
    assert.equal(JSON.stringify(waveLine.payload).includes('supersecret1'), false);
    const store = engine.openExistingStore('wavevm_pages', 'space_wavevm');
    try {
      assert.deepEqual(store.projections().get('wavevm.page_state', 'page_1'), { state: 'clean' });
      assert.deepEqual(store.projections().get('pasm.cell_tick', 'cell_1'), { tick: 7 });
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('registry rejects invalid policy/latency combinations at registration time (spec orthogonality, xaudit r8)', () => {
  const base = { domain: 'event' as const, namespace: 'wavevm', contract_version: 'test.1', type: 'wavevm:combo' };
  // certified + async_bounded: certificate-before-activation is a hard contract
  assert.throws(
    () => new RecordTypeRegistry([{ ...base, policy: { policy: 'certified' as const, latency: 'async_bounded' as const, arbiter: 'human' as const }, verifyCertificate: () => {} }]),
    /certified \+ async_bounded/,
  );
  // requires_certificate + async_bounded: certificate precedence must not be weakened
  assert.throws(
    () => new RecordTypeRegistry([{ ...base, policy: { policy: 'monotonic' as const, latency: 'async_bounded' as const, requires_certificate: true, compensation_evidence: 'x' }, verifyCertificate: () => {} }]),
    /requires_certificate \+ async_bounded/,
  );
  // monotonic + async_bounded without compensation declaration
  assert.throws(
    () => new RecordTypeRegistry([{ ...base, policy: { policy: 'monotonic' as const, latency: 'async_bounded' as const } }]),
    /without a compensation_evidence declaration/,
  );
  // monotonic + async_bounded WITH compensation declaration registers fine
  const ok = new RecordTypeRegistry([{ ...base, policy: { policy: 'monotonic' as const, latency: 'async_bounded' as const, compensation_evidence: 'batch_proof_blob' } }]);
  assert.equal(ok.get('event', 'wavevm:combo').policy.compensation_evidence, 'batch_proof_blob');
  // sync latency combinations are all unaffected
  const sync = new RecordTypeRegistry([{ ...base, type: 'wavevm:combo_sync', policy: { policy: 'certified' as const, latency: 'sync' as const, arbiter: 'owner_lease' as const } }]);
  assert.equal(sync.get('event', 'wavevm:combo_sync').policy.policy, 'certified');
});

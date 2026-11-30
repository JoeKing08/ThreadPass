import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { THREADPASS_RECORD_TYPES, threadpassRegistry } from '../src/apps/threadpass/registry.js';
import { UndeclaredOperationPolicyError } from '../src/core/consistency.js';
import { coreRecordTypes } from '../src/core/core-types.js';
import { RecordTypeRegistry } from '../src/core/registry.js';
import {
  STATE_FORMAT_FINGERPRINT,
  StateStore,
  StorageFormatMismatchError,
} from '../src/profile/local-offline/state-store.js';

test('record registry rejects unregistered and duplicate types; apps extend the Core set', () => {
  const core = new RecordTypeRegistry(coreRecordTypes());
  assert.throws(() => core.get('control', 'transcript_locator'), UndeclaredOperationPolicyError);
  assert.throws(() => core.get('event', 'human_message'), UndeclaredOperationPolicyError);
  assert.equal(core.get('journal', 'result_accepted').namespace, 'core');
  assert.throws(() => core.register(coreRecordTypes()[0]!), /already registered/);

  const tp = threadpassRegistry();
  assert.equal(tp.get('control', 'transcript_locator').namespace, 'threadpass');
  for (const def of THREADPASS_RECORD_TYPES) {
    if (def.policy.requires_certificate) assert.ok(def.verifyCertificate, `${def.type} needs a verifier`);
  }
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

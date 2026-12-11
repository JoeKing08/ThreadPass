import test from 'node:test';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import url from 'node:url';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank, scanAcrossBanks } from '../src/memory/bank.js';
import { memoryRegistry, MEMORY_RECORD_TYPES, MEM_FORGET } from '../src/memory/schema.js';
import { coreRecordTypes } from '../src/core/core-types.js';
import { RecordTypeRegistry } from '../src/core/registry.js';
import { MemoryKeyStore } from '../src/memory/keys.js';
import { pinTrustedDeviceKey, loadTrustedDeviceKeys, saveTrustedDeviceKeys, updateTrustedDeviceKeyStatus } from '../src/profile/local-offline/crypto-keys.js';
import { exportSyncPackage, importSyncPackage } from '../src/profile/local-offline/sync-package.js';
import { initDelegate } from '../src/memory/delegate-init.js';
import { encryptMemoryContent } from '../src/memory/keys.js';
import { issueConfirmationProof } from '../test/fixtures/harness/threadpass/shell/trust.js';
import { canonicalJson, sha256Hex } from '../src/core/canonical.js';
import { loadCommitIntentProof } from '../src/memory/trust.js';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath, pathToFileURL } from 'node:url';

const execFileAsync = promisify(execFile);

function homeOf(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-membank-${label}-`));
}

function openBank(home: string): { engine: LocalOfflineEngine; bank: MemoryBank } {
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  return { engine, bank: new MemoryBank(engine) };
}

test('memory bank write/read round-trip with full metadata', () => {
  const home = homeOf('write-read');
  const { bank } = openBank(home);
  const w = bank.write({
    content: '用户喜欢花生酱饼干',
    importance: 800,
    category: 'preference',
    tags: ['food', 'user-preference'],
    valid_from: '2026-01-01T00:00:00Z',
    source: 'user-stated',
  });
  assert.equal(w.revision, 1);
  const entry = bank.read(w.memory_id);
  assert.ok(entry);
  assert.equal(entry.content, '用户喜欢花生酱饼干');
  assert.equal(entry.importance, 800);
  assert.equal(entry.category, 'preference');
  assert.deepEqual(entry.tags, ['food', 'user-preference']);
  assert.equal(entry.valid_from, '2026-01-01T00:00:00Z');
  assert.equal(entry.valid_to, null);
  assert.equal(entry.kind, 'memory');
  assert.equal(entry.forgotten, false);
});

test('update builds supersede chain; read returns latest; scan hides superseded by default', () => {
  const home = homeOf('update');
  const { bank } = openBank(home);
  const w = bank.write({ content: 'v1 fact', importance: 500, category: 'fact' });
  const u = bank.update(w.memory_id, { content: 'v2 corrected fact', importance: 700 });
  assert.equal(u.revision, 2);
  const entry = bank.read(w.memory_id);
  assert.equal(entry?.content, 'v2 corrected fact');
  assert.equal(entry?.revision, 2);
  assert.equal(entry?.importance, 700);
  // metadata inheritance: category carried over
  assert.equal(entry?.category, 'fact');

  const defaultScan = bank.scan().filter((e) => e.memory_id === w.memory_id);
  assert.equal(defaultScan.length, 1);
  assert.equal(defaultScan[0].revision, 2);
  const historyScan = bank.scan({ include_history: true }).filter((e) => e.memory_id === w.memory_id);
  assert.equal(historyScan.length, 2);
  assert.ok(historyScan.find((e) => e.revision === 1)?.superseded);
  assert.equal(historyScan.find((e) => e.revision === 1)?.content, 'v1 fact');
});

test('update on forgotten memory throws; forget is crypto-shredding not just tombstone', () => {
  const home = homeOf('forget');
  const { bank } = openBank(home);
  const w = bank.write({ content: 'secret to forget', importance: 100, category: 'sensitive' });
  const keyFile = path.join(home, 'memory-keys', 'bank', `${w.memory_id}.key`);
  assert.ok(fs.existsSync(keyFile), 'key file exists after write');

  bank.forget(w.memory_id, 'user requested deletion');
  assert.equal(fs.existsSync(keyFile), false, 'key file shredded after forget');
  assert.equal(bank.read(w.memory_id), null, 'read returns null after forget');
  assert.equal(bank.scan().filter((e) => e.memory_id === w.memory_id).length, 0, 'scan excludes forgotten');
  assert.throws(() => bank.update(w.memory_id, { content: 'x' }), /missing or forgotten/);
  // idempotent forget — honest sentinel shape, no fake txn id
  const again = bank.forget(w.memory_id, 'duplicate');
  assert.equal(again.txn_id, null);
  assert.equal(again.already_forgotten, true);

  // tombstone metadata shell survives for audit, without content
  const shells = bank.scan({ include_forgotten_metadata: true }).filter((e) => e.memory_id === w.memory_id);
  assert.ok(shells.length > 0);
  assert.equal(shells[0].forgotten, true);
  assert.equal(shells[0].content, undefined);

  // crypto-shredding proof: the ciphertext is still in committed history (immutability)
  // but undecryptable — scan with history finds no content for this id
  const hist = bank.scan({ include_history: true }).filter((e) => e.memory_id === w.memory_id && e.content !== undefined);
  assert.equal(hist.length, 0, 'no decryptable revision survives the shred');
});

test('scan filters: tags, category, importance_min, valid_at, text', () => {
  const home = homeOf('scan');
  const { bank } = openBank(home);
  bank.write({ content: 'peanut butter preference', importance: 900, category: 'preference', tags: ['food'] });
  bank.write({ content: 'meeting tuesday', importance: 200, category: 'episode', tags: ['work'], valid_from: '2026-03-01T00:00:00Z', valid_to: '2026-03-31T00:00:00Z' });
  bank.write({ content: 'minor trivia', importance: 50, category: 'episode', tags: ['misc'] });

  assert.equal(bank.scan({ tags: ['food'] }).length, 1);
  assert.equal(bank.scan({ category: 'episode' }).length, 2);
  assert.equal(bank.scan({ importance_min: 500 }).length, 1);
  assert.equal(bank.scan({ text: 'peanut' }).length, 1);
  // valid_at inside the window matches only the ranged entry; open-ended entries always match
  const inWindow = bank.scan({ valid_at: '2026-03-15T00:00:00Z', category: 'episode' });
  assert.equal(inWindow.length, 2);
  const outWindow = bank.scan({ valid_at: '2026-06-01T00:00:00Z', tags: ['work'] });
  assert.equal(outWindow.length, 0, 'valid_to expired entry filtered out');
});

test('projection collapses covered entries in projected view; full view is lossless', () => {
  const home = homeOf('projection');
  const { bank } = openBank(home);
  const a = bank.write({ content: 'detail A', importance: 300, category: 'episode' });
  const b = bank.write({ content: 'detail B', importance: 400, category: 'episode' });
  const c = bank.write({ content: 'detail C', importance: 500, category: 'episode' });

  const proj = bank.project({
    memory_ids: [a.memory_id, b.memory_id],
    summary_content: 'summary of A and B',
  });
  assert.ok(proj.projection_id);

  const projected = bank.scan({ view: 'projected', category: 'episode' });
  assert.equal(projected.length, 1, 'covered entries elided, only C remains');
  assert.equal(projected[0].memory_id, c.memory_id);

  const projEntries = bank.scan({ view: 'projected' }).filter((e) => e.kind === 'projection');
  assert.equal(projEntries.length, 1);
  assert.equal(projEntries[0].content, 'summary of A and B');
  assert.equal(projEntries[0].importance, 400, 'projection inherits max covered importance by default');
  assert.equal(projEntries[0].covers?.length, 2);

  // reversibility: full view shows everything, projection never destroyed sources
  const full = bank.scan({ view: 'full', category: 'episode' });
  assert.equal(full.length, 3);

  // uncovered tail: updating a covered memory surfaces the new revision even in projected view
  bank.update(a.memory_id, { content: 'detail A revised' });
  const after = bank.scan({ view: 'projected', category: 'episode' });
  assert.ok(after.some((e) => e.memory_id === a.memory_id && e.revision === 2), 'post-projection revision not hidden');
  assert.ok(!after.some((e) => e.memory_id === a.memory_id && e.revision === 1), 'covered revision still hidden');
});

test('persistence across engine restart (fresh instance, no memory fast-path lies)', () => {
  const home = homeOf('restart');
  const first = openBank(home);
  const w = first.bank.write({ content: 'durable memory', importance: 600, category: 'fact', tags: ['durable'] });
  first.bank.write({ content: 'second memory', importance: 300, category: 'fact' });

  // fresh engine + bank instance over the same home — simulates process restart
  const second = openBank(home);
  const entry = second.bank.read(w.memory_id);
  assert.equal(entry?.content, 'durable memory');
  assert.equal(second.bank.scan().length, 2);
  assert.equal(second.bank.scan({ tags: ['durable'] }).length, 1);
});

test('forget cascades to covering projections — projection leak cannot bypass erasure (xiaob F-projection-leak)', () => {
  const home = homeOf('cascade');
  const { bank } = openBank(home);
  const peanut = bank.write({ content: '用户对花生过敏', importance: 950, category: 'health', tags: ['allergy'] });
  const other = bank.write({ content: 'unrelated detail', importance: 100, category: 'episode' });
  const proj = bank.project({
    memory_ids: [peanut.memory_id, other.memory_id],
    summary_content: 'summary mentioning 花生过敏 among other things',
  });
  // projection is independently decryptable before the forget
  assert.equal(bank.readProjection(proj.projection_id)?.content, 'summary mentioning 花生过敏 among other things');

  const res = bank.forget(peanut.memory_id, 'user demanded erasure');
  assert.deepEqual(res.cascaded_ids, [proj.projection_id], 'covering projection cascade-forgotten');
  assert.equal(bank.read(peanut.memory_id), null);
  assert.equal(bank.readProjection(proj.projection_id), null, 'projection no longer decryptable');
  // the leak path is closed: no scan view can surface the allergy information
  const leakProbe = bank.scan({ view: 'projected', text: '花生' });
  assert.equal(leakProbe.length, 0);
  const leakProbeFull = bank.scan({ view: 'full', text: '花生' });
  assert.equal(leakProbeFull.length, 0);
  // unrelated memory survives (its own content intact) even though its covering projection is gone
  assert.equal(bank.read(other.memory_id)?.content, 'unrelated detail');
  // key files for both targets shredded
  assert.equal(fs.existsSync(path.join(home, 'memory-keys', 'bank', `${peanut.memory_id}.key`)), false);
  assert.equal(fs.existsSync(path.join(home, 'memory-keys', 'bank', `${proj.projection_id}.key`)), false);
});

test('projection itself is forgettable directly', () => {
  const home = homeOf('proj-forget');
  const { bank } = openBank(home);
  const a = bank.write({ content: 'detail', importance: 100, category: 'episode' });
  const proj = bank.project({ memory_ids: [a.memory_id], summary_content: 'summary' });
  bank.forget(proj.projection_id, 'stale summary');
  assert.equal(bank.readProjection(proj.projection_id), null);
  assert.equal(bank.read(a.memory_id)?.content, 'detail', 'source memory unaffected by projection forget');
});

test('projection over forgotten memory fails; malformed metadata rejected at write-time', () => {
  const home = homeOf('validation');
  const { bank } = openBank(home);
  const w = bank.write({ content: 'x', importance: 100, category: 'fact' });
  bank.forget(w.memory_id, 'cleanup');
  assert.throws(() => bank.project({ memory_ids: [w.memory_id], summary_content: 's' }), /missing or forgotten/);

  // invalid importance rejected by registry validation
  assert.throws(
    () => bank.write({ content: 'bad', importance: 1001, category: 'fact' }),
    /memory payload|importance|valid/i,
  );
  // inverted valid-time window rejected
  assert.throws(
    () =>
      bank.write({
        content: 'bad',
        importance: 10,
        category: 'fact',
        valid_from: '2026-06-01T00:00:00Z',
        valid_to: '2026-01-01T00:00:00Z',
      }),
    /memory payload|valid/i,
  );
});

test('cross-device key wrap round-trip: A wraps for B, B unwraps and decrypts (v1.1)', () => {
  // two independent devices = two homes with independent identities
  const homeA = homeOf('wrap-a');
  const homeB = homeOf('wrap-b');
  const a = openBank(homeA);
  const b = openBank(homeB);
  assert.notEqual(a.engine.identity.device_id, b.engine.identity.device_id, 'independent device identities');
  assert.ok(a.engine.identity.encryption_public_key_spki_b64, 'A has encryption keypair');
  assert.ok(b.engine.identity.encryption_public_key_spki_b64, 'B has encryption keypair');

  const w = a.bank.write({ content: '花生酱偏好跨设备', importance: 800, category: 'preference' });
  a.bank.write({ content: 'second', importance: 100, category: 'fact' });

  // A wraps all keys for B's device
  const wraps = a.bank.exportWrappedKeys({
    targetDeviceId: b.engine.identity.device_id,
    recipientEncryptionPubB64: b.engine.identity.encryption_public_key_spki_b64 as string,
  });
  assert.equal(wraps.length, 2);
  assert.ok(wraps.every((x) => x.target_device_id === b.engine.identity.device_id));
  // raw key material is nowhere in the wrap artifact
  const keysA = new MemoryKeyStore(homeA);
  const keysB = new MemoryKeyStore(homeB);
  const keyA = keysA.readKey('bank', w.memory_id);
  const serialized = JSON.stringify(wraps);
  assert.ok(!serialized.includes(keyA.toString('base64')), 'wrap artifact never carries plaintext key');
  assert.ok(!serialized.includes(keyA.toString('hex')), 'wrap artifact never carries plaintext key hex');

  // round-4 sender authentication: the recipient must have the sender's key pinned out-of-band
  pinTrustedDeviceKey(homeB, {
    device_id: a.engine.identity.device_id, namespace_id: 'memory', space_id: 'bank',
    public_key_spki_b64: a.engine.identity.public_key_spki_b64, status: 'active',
  });
  const result = b.bank.importWrappedKeys(wraps);
  assert.equal(result.imported.length, 2);
  assert.equal(result.conflicts.length, 0);
  // key landed in B's key tree byte-identical — B can decrypt anything synced from A
  const keyOnB = keysB.readKey('bank', w.memory_id);
  assert.ok(keyOnB.equals(keyA), 'unwrapped key is byte-identical to the original');
});

test('wrap import fail-closed: wrong target skipped, tampered refused, conflict refused', () => {
  const homeA = homeOf('wrapfail-a');
  const homeB = homeOf('wrapfail-b');
  const homeC = homeOf('wrapfail-c');
  const a = openBank(homeA);
  const b = openBank(homeB);
  const c = openBank(homeC);

  for (const h of [homeB, homeC]) {
    pinTrustedDeviceKey(h, {
      device_id: a.engine.identity.device_id, namespace_id: 'memory', space_id: 'bank',
      public_key_spki_b64: a.engine.identity.public_key_spki_b64, status: 'active',
    });
  }
  const w = a.bank.write({ content: 'targeted', importance: 100, category: 'fact' });
  const wraps = a.bank.exportWrappedKeys({
    targetDeviceId: b.engine.identity.device_id,
    recipientEncryptionPubB64: b.engine.identity.encryption_public_key_spki_b64 as string,
  });

  // wrong device: C skips (target mismatch is not an error — packages may carry wraps for several devices)
  const cResult = c.bank.importWrappedKeys(wraps);
  assert.deepEqual(cResult.skipped_wrong_target, [w.memory_id]);
  assert.equal(cResult.imported.length, 0);
  assert.equal(new MemoryKeyStore(homeC).hasKey('bank', w.memory_id), false);

  // tampered ciphertext: the sender signature no longer matches (it covers wrapped_b64) —
  // refusal is unauthenticated-quarantine, never a partial import (round-4: the signature IS
  // the authentication; GCM failure remains as defense-in-depth for signed-then-decayed bytes)
  const tampered = wraps.map((x) => ({
    ...x,
    wrapped_b64: Buffer.from(Buffer.from(x.wrapped_b64, 'base64').map((v, i) => (i === 0 ? v ^ 1 : v))).toString('base64'),
  }));
  const tamperReport = b.bank.importWrappedKeys(tampered);
  assert.equal(tamperReport.imported.length, 0, 'tampered wrap must never import');
  assert.deepEqual(tamperReport.refused_unauthenticated, [w.memory_id]);
  assert.equal(new MemoryKeyStore(homeB).hasKey('bank', w.memory_id), false);
  assert.equal(new MemoryKeyStore(homeB).hasKey('bank', w.memory_id), false, 'tampered key never landed');

  // honest import works, and re-import is idempotent-identical
  const first = b.bank.importWrappedKeys(wraps);
  assert.equal(first.imported.length, 1);
  const second = b.bank.importWrappedKeys(wraps);
  assert.deepEqual(second.identical, [w.memory_id]);
  assert.equal(second.imported.length, 0);

  // conflict: overwrite B's key file with different bytes, re-import must refuse
  const keyFile = `${homeB}/memory-keys/bank/${w.memory_id}.key`;
  fs.writeFileSync(keyFile, Buffer.alloc(32, 0xff), { mode: 0o600 });
  assert.throws(() => b.bank.importWrappedKeys(wraps), /key conflict/);
});

test('forgotten keys cannot leak through export — shred precedes any wrap by construction', () => {
  const home = homeOf('noleak');
  const { bank } = openBank(home);
  const keep = bank.write({ content: 'keep', importance: 100, category: 'fact' });
  const drop = bank.write({ content: 'drop me', importance: 100, category: 'fact' });
  bank.forget(drop.memory_id, 'erasure');
  const other = openBank(homeOf('noleak-b'));
  const wraps = bank.exportWrappedKeys({
    targetDeviceId: other.engine.identity.device_id,
    recipientEncryptionPubB64: other.engine.identity.encryption_public_key_spki_b64 as string,
  });
  assert.deepEqual(wraps.map((x) => x.memory_id), [keep.memory_id], 'only live keys are exportable');
});

test('pin encryption-key backfill: missing fills, matching idempotent, differing rejected', () => {
  const home = homeOf('pin-backfill');
  // legacy-style pin without encryption material
  pinTrustedDeviceKey(home, {
    device_id: 'dev_peer1',
    namespace_id: 'memory',
    public_key_spki_b64: 'c2lnbmluZy1rZXk=',
    status: 'active',
  });
  assert.equal(
    loadTrustedDeviceKeys(home).keys[0].encryption_public_key_spki_b64,
    undefined,
    'legacy pin lacks encryption key',
  );
  // additive backfill through re-pin
  pinTrustedDeviceKey(home, {
    device_id: 'dev_peer1',
    namespace_id: 'memory',
    public_key_spki_b64: 'c2lnbmluZy1rZXk=',
    encryption_public_key_spki_b64: 'ZW5jcnlwdGlvbi1rZXk=',
    status: 'active',
  });
  assert.equal(
    loadTrustedDeviceKeys(home).keys[0].encryption_public_key_spki_b64,
    'ZW5jcnlwdGlvbi1rZXk=',
    'backfill persisted — not silently dropped by the unchanged early-return',
  );
  // matching re-pin is idempotent
  pinTrustedDeviceKey(home, {
    device_id: 'dev_peer1',
    namespace_id: 'memory',
    public_key_spki_b64: 'c2lnbmluZy1rZXk=',
    encryption_public_key_spki_b64: 'ZW5jcnlwdGlvbi1rZXk=',
    status: 'active',
  });
  // differing material rejected — never a silent rotation
  assert.throws(
    () =>
      pinTrustedDeviceKey(home, {
        device_id: 'dev_peer1',
        namespace_id: 'memory',
        public_key_spki_b64: 'c2lnbmluZy1rZXk=',
        encryption_public_key_spki_b64: 'ZGlmZmVyZW50LWtleQ==',
        status: 'active',
      }),
    /different encryption key material/,
  );
});

test('auto-compression pipeline: policy scan groups aged low-importance entries, compression is reversible', () => {
  const home = homeOf('compress');
  const { bank } = openBank(home);
  // aged low-importance cluster in one category
  const ids: string[] = [];
  for (let i = 0; i < 4; i++) {
    ids.push(bank.write({ content: `old episode detail ${i}`, importance: 200, category: 'episode' }).memory_id);
  }
  // high-importance entry must survive uncompressed (importance floor protection)
  const vip = bank.write({ content: 'critical allergy fact', importance: 950, category: 'episode' });
  // young entry must survive (age threshold)
  const young = bank.write({ content: 'fresh note', importance: 100, category: 'episode' });

  // fake aging: compression policy with now far in the future makes everything "old"
  const futureNow = new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString();
  const plan = bank.planCompression({ now: futureNow, importance_ceiling: 400, min_batch: 2 });
  assert.equal(plan.length, 1);
  assert.equal(plan[0].category, 'episode');
  assert.equal(plan[0].entry_count, 5, 'vip is below ceiling? no — vip is 950, excluded. young IS included by age-simulated clock');
  assert.ok(!plan[0].memory_ids.includes(vip.memory_id), 'importance floor protection: vip never a candidate');

  const result = bank.runCompression(
    { now: futureNow, importance_ceiling: 400, min_batch: 2 },
    (entries) => `compressed summary of ${entries.length} episodes`,
  );
  assert.equal(result.compressed_groups, 1);
  assert.equal(result.projected_ids.length, 1);

  // compressed entries hidden in projected view; vip + young still visible
  const projected = bank.scan({ view: 'projected', kind: undefined } as never).filter((e) => e.kind === 'memory');
  const projIds = projected.map((e) => e.memory_id);
  assert.ok(projIds.includes(vip.memory_id));
  assert.equal(projected.length, 1, 'only vip survives uncompressed in projected view');
  // reversibility: full view lossless
  const full = bank.scan({ view: 'full' });
  assert.equal(full.filter((e) => e.kind === 'memory' && !e.superseded).length, 6);
  // auto-projection is semantically identical to manual: readable, tagged, cascade-forgettable
  const autoProj = bank.read(result.projected_ids[0]);
  assert.equal(autoProj?.content, 'compressed summary of 5 episodes');
  assert.ok(autoProj?.tags.includes('auto-compression'));

  // convergent no-op: re-running compression finds nothing new to compress
  const second = bank.runCompression(
    { now: futureNow, importance_ceiling: 400, min_batch: 2 },
    () => 'should never be called',
  );
  assert.equal(second.compressed_groups, 0, 'already-covered entries never re-compress');
});

test('compression planning: min_batch protects singletons, category restriction honored', () => {
  const home = homeOf('compress-policy');
  const { bank } = openBank(home);
  bank.write({ content: 'lone episode', importance: 100, category: 'episode' });
  bank.write({ content: 'work 1', importance: 100, category: 'work' });
  bank.write({ content: 'work 2', importance: 100, category: 'work' });
  const futureNow = new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString();
  // singleton episode group below min_batch — not planned
  const plan = bank.planCompression({ now: futureNow, importance_ceiling: 400, min_batch: 2 });
  assert.equal(plan.length, 1);
  assert.equal(plan[0].category, 'work');
  // category restriction
  const restricted = bank.planCompression({ now: futureNow, importance_ceiling: 400, categories: ['episode'] });
  assert.equal(restricted.length, 0, 'episode singleton filtered by min_batch even when category-selected');
});

test('compression never touches forgotten entries and summarizer empty-output skips honestly', () => {
  const home = homeOf('compress-forget');
  const { bank } = openBank(home);
  const a = bank.write({ content: 'a', importance: 100, category: 'episode' });
  const b = bank.write({ content: 'b', importance: 100, category: 'episode' });
  bank.forget(a.memory_id, 'erased');
  const futureNow = new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString();
  // only b remains — below min_batch, no compression; forgotten a never surfaces
  const plan = bank.planCompression({ now: futureNow, importance_ceiling: 400 });
  assert.equal(plan.length, 0);
  void b;
  // empty summarizer output = honest skip, no empty projection committed
  const c = bank.write({ content: 'c', importance: 100, category: 'work' });
  const d = bank.write({ content: 'd', importance: 100, category: 'work' });
  void c; void d;
  const res = bank.runCompression({ now: futureNow, importance_ceiling: 400 }, () => '');
  assert.equal(res.compressed_groups, 0);
  assert.deepEqual(res.skipped_groups, ['work']);
});

test('adversarial F1: crash between tombstone and shred — retried forget completes the erasure', () => {
  const home = homeOf('shred-crash');
  const { bank } = openBank(home);
  const w = bank.write({ content: 'must be erased', importance: 100, category: 'sensitive' });
  bank.forget(w.memory_id, 'erasure');
  // simulate the crash window: tombstone committed but the key survived
  // (attacker/operator restores a key file post-forget, or the original shred crashed)
  const keyFile = path.join(home, 'memory-keys', 'bank', `${w.memory_id}.key`);
  fs.writeFileSync(keyFile, Buffer.alloc(32, 7), { mode: 0o600 });
  assert.ok(fs.existsSync(keyFile), 'key resurrected in the crash window');
  // the idempotent retry must NOT short-circuit past the shred
  const retry = bank.forget(w.memory_id, 'erasure');
  assert.equal(retry.already_forgotten, true);
  assert.equal(fs.existsSync(keyFile), false, 'retried forget completes the interrupted shred');
});

test('adversarial F2: corrupt shard line fails the scan closed — never a silent partial view', () => {
  const home = homeOf('corrupt-shard');
  const { bank } = openBank(home);
  bank.write({ content: 'x', importance: 100, category: 'fact' });
  const dir = path.join(home, 'namespaces', 'memory', 'spaces', 'bank', 'history', 'committed', 'mem_main');
  assert.ok(fs.existsSync(dir), 'shard dir exists');
  const file = fs.readdirSync(dir).find((f) => f.endsWith('.jsonl'));
  assert.ok(file);
  const filePath = path.join(dir, file);
  // doctrine update (xiaob 10+10 round-5): in the segment world bytes OUTSIDE every pin are
  // noise by design (crash remnants and tampering are indistinguishable — both earn zero
  // credit, never scan attention). A garbage suffix is exactly that noise and must NOT kill
  // the scan; what must fail closed is corruption INSIDE pinned bytes — committed reality
  // itself no longer verifying. Flip one byte inside the pinned range instead.
  fs.appendFileSync(filePath, '{corrupt-json-line\n');
  assert.doesNotThrow(() => bank.scan(), 'noise suffixes outside every pin earn nothing — not even scan attention');
  const bytes = fs.readFileSync(filePath);
  bytes[10] = bytes[10] ^ 1;
  fs.writeFileSync(filePath, bytes);
  assert.throws(() => bank.scan(), /corruption evidence|refusing|fails structural/);
  assert.throws(() => bank.read('anything'), /corruption evidence|refusing|fails structural/);
});

test('adversarial F3: failed write leaves no orphan key in the tree', () => {
  const home = homeOf('orphan-key');
  const { bank } = openBank(home);
  // invalid importance makes the commit throw AFTER key creation
  assert.throws(() => bank.write({ content: 'bad', importance: 1001, category: 'fact' }));
  const keysDir = path.join(home, 'memory-keys', 'bank');
  const leftovers = fs.existsSync(keysDir) ? fs.readdirSync(keysDir).filter((f) => f.endsWith('.key')) : [];
  assert.equal(leftovers.length, 0, 'no orphan key survives a failed write');
});

function commitDivergentSibling(home: string, engine: InstanceType<typeof LocalOfflineEngine>, memoryId: string, revision: number, content: string): void {
  const store = engine.openStore('memory', 'bank');
  let head: string | null = null;
  try {
    head = store.getLineage('mem_main')?.head_anchor_id ?? null;
  } finally {
    store.close();
  }
  const key = new MemoryKeyStore(home).readKey('bank', memoryId);
  const enc = encryptMemoryContent(key, content, ['mem:update', memoryId, String(revision)]);
  const nowIso = new Date().toISOString();
  engine.executeTransaction('memory', {
    space_id: 'bank',
    affected_lineages: [
      {
        lineage_id: 'mem_main',
        expected_parent_head: head,
        anchor: {
          anchor_id: `anc_div_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
          space_id: 'bank',
          lineage_id: 'mem_main',
          parents: head ? [head] : [],
          workspace_manifest: { kind: 'memory_bank', version: 1 },
          summary: 'divergent sibling commit',
          head_event_ids: [],
          control_only_kind: 'mem:update',
          created_at: nowIso,
        },
        events: [],
        controls: [
          {
            schema_version: '1.0.0',
            kind: 'control',
            control_id: `ctrl_div_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
            lineage_id: 'mem_main',
            commit_txn_id: 'pending',
            created_at: nowIso,
            payload: {
              type: 'mem:update',
              memory_id: memoryId,
              revision,
              supersedes_revision: revision - 1,
              ...enc,
              encoding: 'utf8',
              importance: 500,
              category: 'fact',
              tags: [],
              valid_from: null,
              valid_to: null,
            },
          } as never,
        ],
      },
    ],
  });
}

test('resolveConflict: winner adoption and caller merge both singularize the chain — history preserved honestly', () => {
  const home = homeOf('resolve');
  const { bank, engine } = openBank(home);
  const w = bank.write({ content: 'original', importance: 500, category: 'fact' });
  bank.update(w.memory_id, { content: 'device A revision' });
  commitDivergentSibling(home, engine, w.memory_id, 2, 'device B CONCURRENT revision');
  assert.throws(() => bank.read(w.memory_id), /divergent revision chains/);

  // merge-content shape: caller reconciles (model/human work stays caller-side)
  const res = bank.resolveConflict(w.memory_id, { merge_content: 'reconciled: A and B both partially right' });
  assert.equal(res.revision, 3);
  const entry = bank.read(w.memory_id);
  assert.equal(entry?.content, 'reconciled: A and B both partially right');
  assert.equal(entry?.revision, 3);
  assert.equal(entry?.conflicted, undefined, 'resolution cleared the conflict');
  // divergent history preserved honestly — both branches still visible in history scan
  const hist = bank.scan({ include_history: true }).filter((e) => e.memory_id === w.memory_id);
  assert.ok(hist.some((e) => e.content === 'device A revision'));
  assert.ok(hist.some((e) => e.content === 'device B CONCURRENT revision'));
  // memory becomes compression-eligible again only as its resolved self
  // (conflicted flag no longer blocks candidacy)

  // misuse shapes refuse honestly
  const y = bank.write({ content: 'no conflict here', importance: 100, category: 'fact' });
  assert.throws(() => bank.resolveConflict(y.memory_id, { merge_content: 'x' }), /not conflicted/);
  assert.throws(() => bank.resolveConflict(w.memory_id, {} as never), /merge_content/);
  assert.throws(() => bank.resolveConflict(w.memory_id, { merge_content: '' }), /merge_content/);
});

test('adversarial F5: divergent cross-device revisions surface as conflict — never silently resolved', () => {
  const home = homeOf('divergent');
  const { bank, engine } = openBank(home);
  const w = bank.write({ content: 'original fact', importance: 500, category: 'fact' });
  bank.update(w.memory_id, { content: 'device A revision' });
  commitDivergentSibling(home, engine, w.memory_id, 2, 'device B CONCURRENT revision');

  // read() must fail closed — silently picking either branch is a memory-lie
  assert.throws(() => bank.read(w.memory_id), /divergent revision chains/);
  // scan surfaces BOTH branches flagged as conflict evidence
  const entries = bank.scan({ include_history: false }).filter((e) => e.memory_id === w.memory_id);
  assert.equal(entries.length, 2, 'both divergent branches surface — hiding either is a lie');
  assert.ok(entries.every((e) => e.conflicted === true));
  const contents = entries.map((e) => e.content).sort();
  assert.deepEqual(contents, ['device A revision', 'device B CONCURRENT revision'].sort());
});

test('provenance tiers: owner_self baseline, human_authority ceremony upgrade, downgrade visibility (§11.5 inv.7)', () => {
  const home = homeOf('tiers');
  const { bank, engine } = openBank(home);

  // baseline: owner-device write without ceremony → owner_self
  const plain = bank.write({ content: 'normal fact', importance: 500, category: 'fact' });
  const plainEntry = bank.read(plain.memory_id);
  assert.equal(plainEntry?.trust_tier, 'owner_self', 'own-device write is owner_self (human-authority proxy)');

  // ceremony: operator proof bound to the exact plaintext upgrades to human_authority
  const secret = bank.write({
    content: 'operator-confirmed critical fact',
    importance: 900,
    category: 'health',
    confirmation_proof: issueConfirmationProof(
      'operator-confirmed critical fact',
      'authorize_instruction',
      'local_cli',
      { identity: engine.identity },
    ),
  });
  const secretEntry = bank.read(secret.memory_id);
  assert.equal(secretEntry?.trust_tier, 'human_authority', 'valid ceremony upgrades tier');

  // write-time binding enforcement: proof over OTHER content rejected fail-closed
  assert.throws(
    () =>
      bank.write({
        content: 'different content',
        importance: 100,
        category: 'fact',
        confirmation_proof: issueConfirmationProof(
          'operator-confirmed critical fact',
          'authorize_instruction',
          'local_cli',
          { identity: engine.identity },
        ),
      }),
    /content binding mismatch/,
  );

  // downgrade visibility: owner overwrite of human-memory drops tip tier, annotation surfaces it.
  // (simulating the shape: revision 2 carries no ceremony — its tier is owner_self while the
  // chain historically reached human_authority)
  bank.update(secret.memory_id, { content: 'edited without ceremony' });
  const edited = bank.scan({ include_history: true }).filter((e) => e.memory_id === secret.memory_id);
  const tip = edited.find((e) => e.revision === 2);
  assert.equal(tip?.trust_tier, 'owner_self');
  assert.equal(tip?.downgraded_from, 'human_authority', 'attack/downgrade evidence surfaces, not just exists in history');
  const original = edited.find((e) => e.revision === 1);
  assert.equal(original?.trust_tier, 'human_authority');
  assert.equal(original?.downgraded_from, undefined, 'the strong revision itself carries no downgrade marker');
});

test('cross-process concurrent writers: CAS retry serializes independent facts, zero loss (distiller-path precondition)', async () => {
  const home = homeOf('xproc');
  // seed the space first so init itself is not the raced variable
  const seed = openBank(home);
  seed.bank.write({ content: 'seed', importance: 1, category: 'probe' });

  const writerScript = [
    "import { LocalOfflineEngine } from 'threadpass/txn-engine.js';",
    "import { MemoryBank } from 'threadpass/memory/bank.js';",
    "import { memoryRegistry } from 'threadpass/memory/schema.js';",
    "const [home, worker, count] = process.argv.slice(2);",
    "const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });",
    "const bank = new MemoryBank(engine);",
    "const out = [];",
    "for (let i = 0; i < Number(count); i++) {",
    "  try { bank.write({ content: `worker-${worker}-fact-${i}`, importance: 400, category: 'xproc' }); out.push(1); }",
    "  catch (e) { out.push(0); console.error(String(e && e.message || e).slice(0, 120)); }",
    "}",
    "console.log('okcount', out.filter(Boolean).length);",
  ].join('\n');

  const dist = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'src');
  const scriptPath = path.join(home, 'xproc-writer.mjs');
  // ESM on Windows requires file:// URLs for absolute module paths — a bare
  // C:\ path fails with ERR_UNSUPPORTED_ESM_URL_SCHEME in the spawned worker
  const asFileUrl = (p: string) => url.pathToFileURL(p).href;
  fs.writeFileSync(
    scriptPath,
    writerScript
      .replaceAll('threadpass/txn-engine.js', pathToFileURL(path.join(dist, 'profile/local-offline/txn-engine.js')).href)
      .replaceAll('threadpass/memory/bank.js', pathToFileURL(path.join(dist, 'memory/bank.js')).href)
      .replaceAll('threadpass/memory/schema.js', pathToFileURL(path.join(dist, 'memory/schema.js')).href),
  );

  const N = 10;
  const runWriter = (w: number) =>
    execFileAsync(process.execPath, [scriptPath, home, String(w), String(N)], { timeout: 120000 });
  const results = await Promise.all([runWriter(0), runWriter(1)]);
  for (const r of results) {
    const m = /okcount (\d+)/.exec(r.stdout);
    assert.equal(m?.[1], String(N), `every write in the worker must land — retries absorb the races: ${r.stderr.slice(0, 200)}`);
  }
  const verify = openBank(home);
  const contents = new Set(verify.bank.scan({}).map((e) => e.content));
  for (let w = 0; w < 2; w++) {
    for (let i = 0; i < N; i++) {
      assert.ok(contents.has(`worker-${w}-fact-${i}`), `worker-${w}-fact-${i} must survive both processes committing concurrently`);
    }
  }
});

test('cross-process forget x write race: loser fails loud, no silent loss, no resurrection', async () => {
  const home = homeOf('xprobe-fw');
  const seed = openBank(home);
  const ids: string[] = [];
  for (let i = 0; i < 8; i++) {
    ids.push(seed.bank.write({ content: `shared-fact-${i}`, importance: 300, category: 'xprobe' }).memory_id);
  }

  const distSrc = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'src');
  const mk = (name: string, body: string) => {
    const p = path.join(home, name);
    fs.writeFileSync(
      p,
      body
        .replaceAll('LIBTXN', pathToFileURL(path.join(distSrc, 'profile/local-offline/txn-engine.js')).href)
        .replaceAll('LIBBANK', pathToFileURL(path.join(distSrc, 'memory/bank.js')).href)
        .replaceAll('LIBSCHEMA', pathToFileURL(path.join(distSrc, 'memory/schema.js')).href),
    );
    return p;
  };
  const prelude = [
    "import { LocalOfflineEngine } from 'LIBTXN';",
    "import { MemoryBank } from 'LIBBANK';",
    "import { memoryRegistry } from 'LIBSCHEMA';",
    "const engine = new LocalOfflineEngine({ homeDir: process.argv[2], registry: memoryRegistry() });",
    "const bank = new MemoryBank(engine);",
    "const ids = JSON.parse(process.argv[3]);",
    "const errs = [];",
  ].join('\n');
  const forgetter = mk('fw-forget.mjs', prelude + [
    "for (const id of ids.slice(0, 4)) { try { bank.forget(id, 'race'); } catch (e) { errs.push('forget:' + String(e && e.message || e).slice(0, 100)); } }",
    "console.log(JSON.stringify({ errs }));",
  ].join('\n'));
  const writer = mk('fw-write.mjs', prelude + [
    "for (let i = 0; i < 8; i++) { try { bank.write({ content: 'racing-write-' + i, importance: 300, category: 'xprobe' }); } catch (e) { errs.push('write:' + String(e && e.message || e).slice(0, 100)); } }",
    "for (const id of ids) { try { bank.update(id, { content: 'racing-update' }); } catch (e) { errs.push('update:' + id.slice(0, 12) + ':' + String(e && e.message || e).slice(0, 60)); } }",
    "console.log(JSON.stringify({ errs }));",
  ].join('\n'));

  const args = (script: string) => [script, home, JSON.stringify(ids)];
  const [fRes, wRes] = await Promise.all([
    execFileAsync(process.execPath, args(forgetter), { timeout: 120000 }),
    execFileAsync(process.execPath, args(writer), { timeout: 120000 }),
  ]);
  const fErrs = JSON.parse(fRes.stdout.trim()).errs as string[];
  const wErrs = JSON.parse(wRes.stdout.trim()).errs as string[];
  assert.equal(fErrs.length, 0, `forgets must all land (retries absorb races): ${fErrs[0] ?? ''}`);
  const writeErrs = wErrs.filter((e) => e.startsWith('write:'));
  assert.equal(writeErrs.length, 0, `independent writes must all land: ${writeErrs[0] ?? ''}`);

  const verify = openBank(home);
  const entries = verify.bank.scan({});
  for (const id of ids.slice(0, 4)) {
    assert.ok(
      !entries.some((e) => e.memory_id === id && !e.forgotten),
      `forgotten ${id} must not be live after the race`,
    );
  }
  for (let i = 0; i < 8; i++) {
    assert.ok(entries.some((e) => e.content === `racing-write-${i}`), `racing-write-${i} must survive`);
  }
  const forgottenIdsUpdated = entries.filter(
    (e) => ids.slice(0, 4).includes(e.memory_id) && e.content === 'racing-update' && !e.forgotten,
  );
  assert.equal(
    forgottenIdsUpdated.length,
    0,
    'an update must never resurrect or post-date a forget tombstone silently',
  );
});

test('sub-delegation: distilled writes cap at owner_delegated, forged cert fails closed, overwrite downgrade visible', () => {
  const home = homeOf('subdel');
  const { bank, engine } = openBank(home);

  // build a delegate sub-identity + owner-signed certificate
  const delegatePair = crypto.generateKeyPairSync('ed25519');
  const delegatePub = delegatePair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const delegatePriv = delegatePair.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
  const delegateIdentity = {
    device_id: 'dev_distiller_test',
    public_key_spki_b64: delegatePub,
    private_key_pkcs8_b64: delegatePriv,
    created_at: new Date().toISOString(),
  };
  // delegate registers in trusted keys (revocation machine = existing lifecycle, design A4)
  pinTrustedDeviceKey(home, {
    device_id: delegateIdentity.device_id,
    namespace_id: 'memory',
    public_key_spki_b64: delegatePub,
    status: 'active',
  });
  const owner = engine.identity;
  const unsignedCert = {
    schema_version: 1 as const,
    cert_id: 'delg_test1',
    delegate_device_id: delegateIdentity.device_id,
    delegate_public_key_spki_b64: delegatePub,
    owner_device_id: owner.device_id,
    owner_public_key_spki_b64: owner.public_key_spki_b64,
    scope: {
      namespaces: ['memory'],
      operation_kinds: ['mem:write', 'mem:update'],
      tier_ceiling: 'owner_delegated' as const,
    },
    issued_at: '2020-01-01T00:00:00Z',
    expires_at: null,
    revocation_check: 'trusted-keys-presence' as const,
  };
  const ownerPriv = crypto.createPrivateKey({
    key: Buffer.from(owner.private_key_pkcs8_b64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const certSig = crypto.sign(null, Buffer.from(canonicalJson(unsignedCert), 'utf8'), ownerPriv).toString('base64');
  const cert = { ...unsignedCert, signature_b64: certSig };
  bank.endorseDelegation(cert);
  const delegation = { identity: delegateIdentity, cert };

  // distilled write → capped at owner_delegated, NEVER owner_self despite running on owner device
  const distilled = bank.write({
    content: 'distilled inference: user prefers concise answers',
    importance: 900,
    category: 'inference',
    tags: ['distilled'],
    delegation,
  });
  const dEntry = bank.read(distilled.memory_id);
  assert.equal(dEntry?.trust_tier, 'owner_delegated', 'delegated write derives the cert ceiling tier');

  // owner direct write on same device stays owner_self — paths are now scan-time distinguishable
  const direct = bank.write({ content: 'user-stated fact', importance: 900, category: 'fact' });
  assert.equal(bank.read(direct.memory_id)?.trust_tier, 'owner_self');

  // forged cert (owner signature over OTHER content) → unverified_import, fail closed
  const forged = { ...cert, cert_id: 'delg_forged', signature_b64: certSig };
  const badWrite = bank.write({
    content: 'attacker-crafted inference',
    importance: 900,
    category: 'inference',
    delegation: { identity: delegateIdentity, cert: forged },
  });
  assert.equal(
    bank.read(badWrite.memory_id)?.trust_tier,
    'unverified_import',
    'a cert whose signature does not cover its own fields is evidence corruption',
  );

  // cert/identity mismatch rejected at write time
  assert.throws(
    () =>
      bank.write({
        content: 'x',
        importance: 1,
        category: 'c',
        delegation: { identity: { ...delegateIdentity, device_id: 'dev_other' }, cert },
      }),
    /delegation cert\/identity mismatch/,
  );

  // distilled overwrite of owner-stated memory: tip drops to owner_delegated with visible downgrade
  bank.update(direct.memory_id, { content: 'distiller-revised content', delegation });
  const overwritten = bank.read(direct.memory_id);
  assert.equal(overwritten?.trust_tier, 'owner_delegated');
  assert.equal(
    overwritten?.downgraded_from,
    'owner_self',
    'distiller overwriting user-stated memory must surface the downgrade — the inference replaced a direct statement',
  );
});

test('r3 F1: projections carry trust tier — compression output cannot escape ceiling mechanics', () => {
  const home = homeOf('projtier');
  const { bank } = openBank(home);
  const a = bank.write({ content: 'critical allergy fact', importance: 900, category: 'health' });
  const b = bank.write({ content: 'another health detail', importance: 880, category: 'health' });
  bank.project({ memory_ids: [a.memory_id, b.memory_id], summary_content: 'summary of health facts', importance: 800 });
  const projected = bank.scan({ view: 'projected' });
  const proj = projected.find((e) => e.kind === 'projection');
  assert.ok(proj, 'projection visible in projected view');
  assert.equal(
    proj?.trust_tier,
    'owner_self',
    'projection must carry derived trust — unannotated means uncapped retrieval-side, ' +
      'and a delegate-written compression summary would bypass the owner_delegated ceiling entirely',
  );
});

test('scanAcrossBanks federation: merged view ordered, space_id annotated, isolation preserved', () => {
  const home = homeOf('federated');
  const { engine } = openBank(home);
  const work = new MemoryBank(engine, { spaceId: 'bank-work' });
  const personal = new MemoryBank(engine, { spaceId: 'bank-personal' });
  work.write({ content: 'work detail alpha', importance: 300, category: 'fact', tags: ['shared-tag'] });
  personal.write({ content: 'personal detail beta', importance: 300, category: 'fact', tags: ['shared-tag'] });
  work.write({ content: 'work detail gamma', importance: 300, category: 'fact' });

  const merged = scanAcrossBanks(engine, ['bank-work', 'bank-personal']);
  assert.equal(merged.length, 3);
  assert.ok(merged.every((e) => e.space_id === 'bank-work' || e.space_id === 'bank-personal'));
  const spaces = new Set(merged.map((e) => e.space_id));
  assert.equal(spaces.size, 2, 'both banks represented in federation');
  // ordered by record time deterministically — re-scan is identical
  const again = scanAcrossBanks(engine, ['bank-work', 'bank-personal']);
  assert.deepEqual(merged.map((e) => e.memory_id), again.map((e) => e.memory_id));
  // filters apply across the federation
  const tagged = scanAcrossBanks(engine, ['bank-work', 'bank-personal'], { tags: ['shared-tag'] });
  assert.equal(tagged.length, 2);
  // limit applies post-merge not per-bank
  const limited = scanAcrossBanks(engine, ['bank-work', 'bank-personal'], { limit: 2 });
  assert.equal(limited.length, 2);
  // nonexistent bank scans empty honestly, never throws
  const withMissing = scanAcrossBanks(engine, ['bank-work', 'bank-never-existed']);
  assert.equal(withMissing.length, 2);
});

test('multi-bank slicing: separate spaces are isolated', () => {
  const home = homeOf('multibank');
  const { engine } = openBank(home);
  const work = new MemoryBank(engine, { spaceId: 'bank-work' });
  const personal = new MemoryBank(engine, { spaceId: 'bank-personal' });
  const w = work.write({ content: 'work fact', importance: 500, category: 'fact' });
  personal.write({ content: 'personal fact', importance: 500, category: 'fact' });
  assert.equal(work.scan().length, 1);
  assert.equal(personal.scan().length, 1);
  assert.equal(personal.read(w.memory_id), null, 'cross-bank read isolation');
});


// ---------------------------------------------------------------------------
// r4-fix: point-in-time key-status semantics — rotation must not retroactively
// erase legitimate history; post-transition writes fail closed (A4 doctrine)
// ---------------------------------------------------------------------------

function sleepMs(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function r4SetupDelegate(home: string, engine: LocalOfflineEngine) {
  const delegatePair = crypto.generateKeyPairSync('ed25519');
  const delegatePub = delegatePair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const delegatePriv = delegatePair.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
  const delegateIdentity = {
    device_id: `dev_distiller_r4_${Math.random().toString(36).slice(2, 8)}`,
    public_key_spki_b64: delegatePub,
    private_key_pkcs8_b64: delegatePriv,
    created_at: new Date().toISOString(),
  };
  pinTrustedDeviceKey(home, {
    device_id: delegateIdentity.device_id,
    namespace_id: 'memory',
    public_key_spki_b64: delegatePub,
    status: 'active',
  });
  const owner = engine.identity;
  const unsignedCert = {
    schema_version: 1 as const,
    cert_id: `delg_r4_${Math.random().toString(36).slice(2, 8)}`,
    delegate_device_id: delegateIdentity.device_id,
    delegate_public_key_spki_b64: delegatePub,
    owner_device_id: owner.device_id,
    owner_public_key_spki_b64: owner.public_key_spki_b64,
    scope: {
      namespaces: ['memory'],
      operation_kinds: ['mem:write', 'mem:update'],
      tier_ceiling: 'owner_delegated' as const,
    },
    issued_at: '2020-01-01T00:00:00Z',
    expires_at: null,
    revocation_check: 'trusted-keys-presence' as const,
  };
  const ownerPriv = crypto.createPrivateKey({
    key: Buffer.from(owner.private_key_pkcs8_b64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const cert = {
    ...unsignedCert,
    signature_b64: crypto.sign(null, Buffer.from(canonicalJson(unsignedCert), 'utf8'), ownerPriv).toString('base64'),
  };
  return { delegateIdentity, cert };
}

test('r4: pre-revocation delegated write keeps owner_delegated after key revocation', async () => {
  const home = homeOf('r4pre-revoke');
  const { bank, engine } = openBank(home);
  const { delegateIdentity, cert } = r4SetupDelegate(home, engine);
  bank.endorseDelegation(cert);
  const written = bank.write({
    content: 'distilled before revocation',
    importance: 500,
    category: 'inference',
    delegation: { identity: delegateIdentity, cert },
  });
  assert.equal(bank.read(written.memory_id)?.trust_tier, 'owner_delegated');
  await sleepMs(5);
  updateTrustedDeviceKeyStatus(home, delegateIdentity.device_id, 'memory', 'revoked');
  assert.equal(
    bank.read(written.memory_id)?.trust_tier,
    'owner_delegated',
    'write-time-valid delegation must survive later revocation — rotation is the normal path',
  );
});

test('r4: write committed after revocation degrades to revoked_untrusted', async () => {
  const home = homeOf('r4post-revoke');
  const { bank, engine } = openBank(home);
  const { delegateIdentity, cert } = r4SetupDelegate(home, engine);
  bank.endorseDelegation(cert);
  updateTrustedDeviceKeyStatus(home, delegateIdentity.device_id, 'memory', 'revoked');
  await sleepMs(5);
  const written = bank.write({
    content: 'distilled after revocation',
    importance: 500,
    category: 'inference',
    delegation: { identity: delegateIdentity, cert },
  });
  assert.equal(bank.read(written.memory_id)?.trust_tier, 'revoked_untrusted');
});

test('r4: pre-retirement owner write keeps owner_self; post-retirement write is retired_legacy', async () => {
  const home = homeOf('r4retire');
  const { bank, engine } = openBank(home);
  const before = bank.write({ content: 'written while key active', importance: 500, category: 'fact' });
  await sleepMs(5);
  updateTrustedDeviceKeyStatus(home, engine.identity.device_id, 'memory', 'retired');
  await sleepMs(5);
  const after = bank.write({ content: 'written after retirement', importance: 500, category: 'fact' });
  assert.equal(bank.read(before.memory_id)?.trust_tier, 'owner_self');
  assert.equal(bank.read(after.memory_id)?.trust_tier, 'retired_legacy');
});

test('r4: legacy pins without status_history keep scan-time semantics (conservative)', async () => {
  const home = homeOf('r4legacy');
  const { bank, engine } = openBank(home);
  const { delegateIdentity, cert } = r4SetupDelegate(home, engine);
  bank.endorseDelegation(cert);
  const written = bank.write({
    content: 'distilled with legacy pin',
    importance: 500,
    category: 'inference',
    delegation: { identity: delegateIdentity, cert },
  });
  // simulate a pre-r4-fix pin: strip status_history then mark revoked without a recorded transition
  const reg = loadTrustedDeviceKeys(home);
  const entry = reg.keys.find((k) => k.device_id === delegateIdentity.device_id);
  assert.ok(entry);
  delete entry.status_history;
  entry.status = 'revoked';
  saveTrustedDeviceKeys(home, reg);
  assert.equal(
    bank.read(written.memory_id)?.trust_tier,
    'revoked_untrusted',
    'unknowable transition time must fail closed to scan-time semantics',
  );
});

test('r4: self-minted cert (owner == delegate) fails closed — escalation shape evidence-corrupted', () => {
  const home = homeOf('r4selfmint');
  const { bank, engine } = openBank(home);
  const attackerPair = crypto.generateKeyPairSync('ed25519');
  const attackerPub = attackerPair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const attackerPriv = attackerPair.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
  const attacker = {
    device_id: 'dev_selfminter',
    public_key_spki_b64: attackerPub,
    private_key_pkcs8_b64: attackerPriv,
    created_at: new Date().toISOString(),
  };
  pinTrustedDeviceKey(home, {
    device_id: attacker.device_id,
    namespace_id: 'memory',
    public_key_spki_b64: attackerPub,
    status: 'active',
  });
  const unsignedCert = {
    schema_version: 1 as const,
    cert_id: 'delg_selfmint_test',
    delegate_device_id: attacker.device_id,
    delegate_public_key_spki_b64: attackerPub,
    owner_device_id: attacker.device_id, // self-mint: issuer IS the delegate
    owner_public_key_spki_b64: attackerPub,
    scope: {
      namespaces: ['memory'],
      operation_kinds: ['mem:write'],
      tier_ceiling: 'human_authority' as const,
    },
    issued_at: '2020-01-01T00:00:00Z',
    expires_at: null,
    revocation_check: 'trusted-keys-presence' as const,
  };
  const attackerKey = crypto.createPrivateKey({
    key: Buffer.from(attackerPriv, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const cert = {
    ...unsignedCert,
    signature_b64: crypto.sign(null, Buffer.from(canonicalJson(unsignedCert), 'utf8'), attackerKey).toString('base64'),
  };
  const written = bank.write({
    content: 'fabricated floor rider',
    importance: 990,
    category: 'fact',
    delegation: { identity: attacker, cert },
  });
  assert.equal(bank.read(written.memory_id)?.trust_tier, 'unverified_import');
});

test('r4: cert claiming ceiling above owner_delegated is capped, never honored', () => {
  const home = homeOf('r4ceilingcap');
  const { bank, engine } = openBank(home);
  const { delegateIdentity, cert: legitShape } = r4SetupDelegate(home, engine);
  // re-mint a cert identical except ceiling = human_authority, signed by the REAL owner —
  // even legitimately-signed excessive ceilings must cap, because scan cannot verify
  // issuer authority on replicas (any trusted-active key signs validly)
  const { signature_b64: _drop, ...unsigned } = legitShape;
  const ownerPriv = crypto.createPrivateKey({
    key: Buffer.from(engine.identity.private_key_pkcs8_b64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const inflated = {
    ...unsigned,
    scope: { ...unsigned.scope, tier_ceiling: 'human_authority' as const },
  };
  const cert = {
    ...inflated,
    signature_b64: crypto.sign(null, Buffer.from(canonicalJson(inflated), 'utf8'), ownerPriv).toString('base64'),
  };
  bank.endorseDelegation(cert);
  const written = bank.write({
    content: 'distilled with inflated ceiling cert',
    importance: 990,
    category: 'inference',
    delegation: { identity: delegateIdentity, cert },
  });
  assert.equal(bank.read(written.memory_id)?.trust_tier, 'owner_delegated');
});

test('r1-F1: hostile-charset memory_id — write-time schema rejection + scan-time quarantine (federation DoS wall)', () => {
  const home = homeOf('r1evilid');
  const { bank, engine } = openBank(home);
  // wall 1: local writes with hostile ids are schema-rejected
  const evilPayload = {
    type: 'mem:write', memory_id: '../evil', revision: 1,
    aad_sha256: '0'.repeat(64), nonce_b64: 'AAAA', ciphertext_b64: 'AAAA',
    encoding: 'utf8', importance: 500, category: 'fact', tags: [],
    valid_from: null, valid_to: null,
  } as never;
  assert.throws(() => (bank as unknown as { commitMemRecords(p: unknown[]): void }).commitMemRecords([evilPayload]), /structurally valid/);

  // wall 2: federation-arrival — a malicious writer (controlling their own validation) commits
  // a hostile-id memory through the ENGINE directly, bypassing bank-level schema rejection.
  // The transaction is properly pinned and signed — bytes verify perfectly — so scan consumes
  // it and must quarantine the hostile id as evidence, never crash (round-5 doctrine: what is
  // cryptographically committed IS consumed; the charset wall is the scan-time quarantine).
  const w = bank.write({ content: 'content that becomes hostile', importance: 500, category: 'fact' });
  void w;
  const nowIso = new Date().toISOString();
  // the hostile writer runs a validation-stripped registry — bank/engine schema rejection is
  // application-level; a malicious device simply does not enforce it on itself
  const evilTypes = MEMORY_RECORD_TYPES.map((t) => ({ ...t, validate: (() => undefined) as never }));
  const evilEngine = new LocalOfflineEngine({ homeDir: home, registry: new RecordTypeRegistry([...coreRecordTypes(), ...evilTypes]) });
  void engine;
  const headStore = evilEngine.openStore('memory', 'bank');
  let evilHead: string | null = null;
  try {
    evilHead = headStore.getLineage('mem_main')?.head_anchor_id ?? null;
  } finally {
    headStore.close();
  }
  evilEngine.executeTransaction('memory', {
    space_id: 'bank',
    affected_lineages: [
      {
        lineage_id: 'mem_main',
        expected_parent_head: evilHead,
        anchor: {
          anchor_id: `anc_evil_${Date.now()}`,
          space_id: 'bank',
          lineage_id: 'mem_main',
          parents: evilHead ? [evilHead] : [],
          workspace_manifest: { kind: 'memory_bank', version: 1 },
          summary: 'hostile writer fixture',
          head_event_ids: [],
          control_only_kind: 'mem:write',
          created_at: nowIso,
        },
        events: [],
        controls: [
          {
            schema_version: '1.0.0',
            kind: 'control',
            control_id: `ctrl_evil_${Date.now()}`,
            lineage_id: 'mem_main',
            commit_txn_id: 'pending',
            created_at: nowIso,
            payload: evilPayload,
          },
        ],
      },
    ],
  } as never);
  const entries = bank.scan({});
  const quarantined = entries.filter((e) => e.quarantined_unsafe_id);
  assert.equal(quarantined.length, 1, 'hostile entry surfaces as quarantine evidence');
  assert.equal(quarantined[0].memory_id, '../evil');
  assert.equal(quarantined[0].content, undefined, 'quarantined entries never carry content');
  assert.equal(bank.read('../evil'), null, 'hostile id unreadable — never reaches key tree');
});

test('round-3: write-time delegation clock enforcement — expired cert write refused loud, valid cert writes (xiaob)', () => {
  const home = homeOf('clockgate');
  const { bank, engine } = openBank(home);
  const delegatePair = crypto.generateKeyPairSync('ed25519');
  const delegatePub = delegatePair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const delegatePriv = delegatePair.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
  const delegateIdentity = {
    device_id: 'dev_clock_test',
    public_key_spki_b64: delegatePub,
    private_key_pkcs8_b64: delegatePriv,
    created_at: new Date().toISOString(),
  };
  pinTrustedDeviceKey(home, {
    device_id: delegateIdentity.device_id,
    namespace_id: 'memory',
    public_key_spki_b64: delegatePub,
    status: 'active',
  });
  const owner = engine.identity;
  const mkCert = (expiresAt: string | null, issuedAt: string) => {
    const unsignedCert = {
      schema_version: 1 as const,
      cert_id: 'delg_clock_' + Math.random().toString(36).slice(2, 8),
      delegate_device_id: delegateIdentity.device_id,
      delegate_public_key_spki_b64: delegatePub,
      owner_device_id: owner.device_id,
      owner_public_key_spki_b64: owner.public_key_spki_b64,
      scope: { namespaces: ['memory'], operation_kinds: ['mem:write', 'mem:update'], tier_ceiling: 'owner_delegated' as const },
      issued_at: issuedAt,
      expires_at: expiresAt,
      revocation_check: 'trusted-keys-presence' as const,
    };
    const ownerPriv = crypto.createPrivateKey({ key: Buffer.from(owner.private_key_pkcs8_b64, 'base64'), format: 'der', type: 'pkcs8' });
    return { ...unsignedCert, signature_b64: crypto.sign(null, Buffer.from(canonicalJson(unsignedCert), 'utf8'), ownerPriv).toString('base64') };
  };
  // expired cert — write must fail LOUD (silent cap-300 degradation is the bug being killed)
  const expired = mkCert('2020-06-01T00:00:00Z', '2020-01-01T00:00:00Z');
  assert.throws(
    () => bank.write({ content: 'x', importance: 100, category: 'fact', delegation: { identity: delegateIdentity, cert: expired } }),
    /expired/,
    'expired cert write refused at write time',
  );
  // far-future issued_at — clock skew or corruption, refused
  const futureIssued = mkCert(null, '2999-01-01T00:00:00Z');
  assert.throws(
    () => bank.write({ content: 'x', importance: 100, category: 'fact', delegation: { identity: delegateIdentity, cert: futureIssued } }),
    /future/,
    'future-issued cert write refused',
  );
  // valid window — writes normally (null expiry and far-future expiry both fine)
  const valid = mkCert('2999-01-01T00:00:00Z', '2020-01-01T00:00:00Z');
  bank.endorseDelegation(valid);
  const w = bank.write({ content: 'valid delegation write', importance: 100, category: 'fact', delegation: { identity: delegateIdentity, cert: valid } });
  assert.ok(w.memory_id, 'valid cert writes normally');
  const neverExpires = mkCert(null, '2020-01-01T00:00:00Z');
  bank.endorseDelegation(neverExpires);
  const w2 = bank.write({ content: 'null-expiry write', importance: 100, category: 'fact', delegation: { identity: delegateIdentity, cert: neverExpires } });
  assert.ok(w2.memory_id, 'null-expiry cert writes normally');
});

test('round-4: garbage cert timestamps fail CLOSED at write time — evidence corruption is a loud stop', () => {
  const home = homeOf('garbagecert');
  const { bank, engine } = openBank(home);
  const { delegateIdentity, cert } = r4SetupDelegate(home, engine);
  bank.endorseDelegation(cert);
  const badExpiry = { ...cert, expires_at: 'not-a-timestamp' };
  assert.throws(
    () => bank.write({ content: 'x', importance: 100, category: 'fact', delegation: { identity: delegateIdentity, cert: badExpiry } }),
    /unparseable|evidence corruption/,
    'garbage expires_at must refuse loudly, not silently pass',
  );
  const badIssued = { ...cert, expires_at: null, issued_at: '###' };
  assert.throws(
    () => bank.write({ content: 'x', importance: 100, category: 'fact', delegation: { identity: delegateIdentity, cert: badIssued } }),
    /unparseable/,
  );
  // sanity: the untampered cert still writes fine
  bank.write({ content: 'x', importance: 100, category: 'fact', delegation: { identity: delegateIdentity, cert } });
});

test('round-4: resolveConflict enforces the delegation clock — no half-covered enforcement', () => {
  const home = homeOf('resolveclock');
  const { bank, engine } = openBank(home);
  const { delegateIdentity, cert } = r4SetupDelegate(home, engine);
  bank.endorseDelegation(cert);
  const expired = { ...cert, expires_at: '2020-06-01T00:00:00Z' };
  assert.throws(
    () => bank.resolveConflict('mem_nonexistent', { merge_content: 'merged', delegation: { identity: delegateIdentity, cert: expired } }),
    /expired|refusing/,
    'expired cert must not resolve conflicts any more than it may write',
  );
});

test('round-7: delegated projection caps at owner_delegated — compression cannot launder distiller trust into owner_self', () => {
  const home = homeOf('projdel');
  const { bank, engine } = openBank(home);
  const delegatePair = crypto.generateKeyPairSync('ed25519');
  const delegatePub = delegatePair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const delegatePriv = delegatePair.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
  const delegateIdentity = {
    device_id: 'dev_proj_test',
    public_key_spki_b64: delegatePub,
    private_key_pkcs8_b64: delegatePriv,
    created_at: new Date().toISOString(),
  };
  pinTrustedDeviceKey(home, { device_id: delegateIdentity.device_id, namespace_id: 'memory', public_key_spki_b64: delegatePub, status: 'active' });
  const owner = engine.identity;
  const unsignedCert = {
    schema_version: 1 as const,
    cert_id: 'delg_proj1',
    delegate_device_id: delegateIdentity.device_id,
    delegate_public_key_spki_b64: delegatePub,
    owner_device_id: owner.device_id,
    owner_public_key_spki_b64: owner.public_key_spki_b64,
    scope: { namespaces: ['memory'], operation_kinds: ['mem:write', 'mem:update', 'mem:projection'], tier_ceiling: 'owner_delegated' as const },
    issued_at: '2020-01-01T00:00:00Z',
    expires_at: null,
    revocation_check: 'trusted-keys-presence' as const,
  };
  const ownerPriv = crypto.createPrivateKey({ key: Buffer.from(owner.private_key_pkcs8_b64, 'base64'), format: 'der', type: 'pkcs8' });
  const cert = { ...unsignedCert, signature_b64: crypto.sign(null, Buffer.from(canonicalJson(unsignedCert), 'utf8'), ownerPriv).toString('base64') };
  bank.endorseDelegation(cert);
  const delegation = { identity: delegateIdentity, cert };

  const src = bank.write({ content: 'aging detail one', importance: 300, category: 'fact' });
  // delegated projection — summary must scan as owner_delegated, never owner_self
  const proj = bank.project({ memory_ids: [src.memory_id], summary_content: 'distilled summary of details', delegation });
  const projected = bank.scan({ view: 'projected' }).find((e) => e.memory_id === proj.projection_id);
  assert.ok(projected, 'projection visible in projected view');
  assert.equal((projected as { trust_tier?: string }).trust_tier, 'owner_delegated', 'delegated projection capped at owner_delegated');
  // owner-signed projection (no delegation) still scans owner_self — gate is surgical
  const proj2 = bank.project({ memory_ids: [src.memory_id], summary_content: 'owner-authored summary' });
  const projected2 = bank.scan({ view: 'projected' }).find((e) => e.memory_id === proj2.projection_id);
  assert.equal((projected2 as { trust_tier?: string }).trust_tier, 'owner_self', 'owner projection keeps owner_self');
});

test('round-8: coverage never hides a conflicted chain in the projected view — blackboard conflict visibility', () => {
  const home = homeOf('projconflict');
  const { bank, engine } = openBank(home);
  const w = bank.write({ content: 'original fact', importance: 500, category: 'fact' });
  bank.update(w.memory_id, { content: 'revised v2' });
  bank.project({ memory_ids: [w.memory_id], summary_content: 'summary covers up to rev2' });
  // before the fork: coverage legitimately hides the original
  assert.ok(!bank.scan({ view: 'projected' }).some((e) => e.memory_id === w.memory_id), 'covered original hidden pre-fork');
  // fork at the exact covered revision — the projection summarized ONE pre-fork branch
  commitDivergentSibling(home, engine, w.memory_id, 2, 'CONCURRENT device-B revision 2');
  const projected = bank.scan({ view: 'projected' });
  assert.ok(
    projected.some((e) => e.memory_id === w.memory_id),
    'conflicted original must resurface in projected view — hiding it destroys conflict visibility exactly when it matters',
  );
  // resolution re-hides only after the chain singularizes AND is re-covered — at minimum the conflict is visible now
});

test('round-14 CRITICAL: foreign-device forget never tombstones — trust-gated erasure at scan time', () => {
  const home = homeOf('forgetgate');
  const { bank } = openBank(home);
  const w = bank.write({ content: 'critical fact', importance: 950, category: 'health' });
  // hostile foreign device (never pinned) forges a forget — pre-fix this tombstoned
  // the memory everywhere the ledger synced: mass unavailability masquerading as erasure
  const evil = crypto.generateKeyPairSync('ed25519');
  const evilIdentity = {
    device_id: 'dev_evil_foreign',
    public_key_spki_b64: Buffer.from(evil.publicKey.export({ type: 'spki', format: 'der' })).toString('base64'),
    private_key_pkcs8_b64: Buffer.from(evil.privateKey.export({ type: 'pkcs8', format: 'der' })).toString('base64'),
    created_at: new Date().toISOString(),
  };
  (bank as unknown as { commitMemRecords(p: unknown[], o?: unknown): void }).commitMemRecords(
    [{ type: 'mem:forget', memory_id: w.memory_id, forget_up_to_revision: 1, reason: 'hostile erasure attempt', key_shredded: true }],
    { signer_override: evilIdentity },
  );
  const entry = bank.scan({}).find((e) => e.memory_id === w.memory_id);
  assert.ok(entry && !entry.forgotten, 'hostile forget must never take effect');
  assert.equal(bank.read(w.memory_id)?.content, 'critical fact');
  // owner forget still applies — the gate is provenance-sensitive, not a forgetting freeze
  bank.forget(w.memory_id, 'legitimate erasure');
  assert.equal(bank.read(w.memory_id), null);
});

test('round-14: delegate pins carry no empty-string encryption key — absent means absent', () => {
  const home = homeOf('pinshape');
  const result = initDelegate(home);
  const keys = loadTrustedDeviceKeys(home).keys.filter((k) => k.device_id === result.delegate_device_id);
  assert.equal(keys.length, 1);
  assert.equal(keys[0].encryption_public_key_spki_b64, undefined, 'signing-only identity must not pin empty-string key material');
});

test('round-15: foreign-device projection coverage never hides victim memories — trust-gated hiding at scan time', () => {
  const home = homeOf('covgate');
  const { bank } = openBank(home);
  const victim = bank.write({ content: 'victim critical fact', importance: 900, category: 'health' });
  // hostile foreign device (never pinned) forges a projection covering the victim — pre-fix
  // the projected view hid the victim original behind attacker-authored summary text
  const evil = crypto.generateKeyPairSync('ed25519');
  const evilIdentity = {
    device_id: 'dev_evil_proj',
    public_key_spki_b64: Buffer.from(evil.publicKey.export({ type: 'spki', format: 'der' })).toString('base64'),
    private_key_pkcs8_b64: Buffer.from(evil.privateKey.export({ type: 'pkcs8', format: 'der' })).toString('base64'),
    created_at: new Date().toISOString(),
  };
  // craft the projection payload with proper encryption shape via a real project() on a temp bank clone is complex;
  // instead use the bank projection payload shape directly with garbage ciphertext — coverage effect is what we test,
  // and coverage never required decryption
  const projId = 'projEVIL1';
  const encKey = crypto.randomBytes(32);
  const nonce = crypto.randomBytes(12);
  const aad = JSON.stringify(['mem:projection', projId, '1']);
  const cipher = crypto.createCipheriv('aes-256-gcm', encKey, nonce);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const body = Buffer.concat([cipher.update(Buffer.from('evil summary', 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();
  (bank as unknown as { commitMemRecords(p: unknown[], o?: unknown): void }).commitMemRecords(
    [{
      type: 'mem:projection',
      projection_id: projId,
      covers: [{ memory_id: victim.memory_id, up_to_revision: 1 }],
      aad_sha256: sha256Hex(aad),
      nonce_b64: nonce.toString('base64'),
      ciphertext_b64: Buffer.concat([body, tag]).toString('base64'),
      encoding: 'utf8',
      importance: 100,
      category: 'projection',
      tags: [],
      valid_from: null,
      valid_to: null,
    }],
    { signer_override: evilIdentity },
  );
  // victim must remain visible in the projected view — hostile coverage has no hiding effect
  const projected = bank.scan({ view: 'projected' });
  const victimEntry = projected.find((e) => e.memory_id === victim.memory_id);
  assert.ok(victimEntry, 'victim memory must survive hostile projection coverage in projected view');
  assert.equal(victimEntry.content, 'victim critical fact');
  // legitimate owner projection still hides correctly — the gate is provenance-sensitive
  const victim2 = bank.write({ content: 'compressible detail', importance: 300, category: 'fact' });
  bank.project({ memory_ids: [victim2.memory_id], summary_content: 'honest owner summary' });
  const projected2 = bank.scan({ view: 'projected' });
  assert.ok(!projected2.find((e) => e.memory_id === victim2.memory_id), 'owner projection coverage still hides correctly');
});

test('round-16 CRITICAL: untrusted trailing revision never becomes the tip — content replacement effect denied', () => {
  const home = homeOf('tipgate');
  const { bank } = openBank(home);
  const w = bank.write({ content: 'victim original content', importance: 900, category: 'health' });
  const evil = crypto.generateKeyPairSync('ed25519');
  const evilIdentity = {
    device_id: 'dev_evil_foreign',
    public_key_spki_b64: Buffer.from(evil.publicKey.export({ type: 'spki', format: 'der' })).toString('base64'),
    private_key_pkcs8_b64: Buffer.from(evil.privateKey.export({ type: 'pkcs8', format: 'der' })).toString('base64'),
    created_at: new Date().toISOString(),
  };
  const key = (bank as unknown as { keys: { readKey(s: string, m: string): Buffer } }).keys.readKey('bank', w.memory_id);
  const enc = encryptMemoryContent(key, 'ATTACKER REPLACED CONTENT', ['mem:update', w.memory_id, '2']);
  (bank as unknown as { commitMemRecords(p: unknown[], o?: unknown): void }).commitMemRecords(
    [{ type: 'mem:update', memory_id: w.memory_id, revision: 2, supersedes_revision: 1, ...enc, encoding: 'utf8', importance: 900, category: 'health', tags: [], valid_from: null, valid_to: null }],
    { signer_override: evilIdentity },
  );
  // tip stays the victim's own words — attacker revision is evidence, never effect
  assert.equal(bank.read(w.memory_id)?.content, 'victim original content');
  const live = bank.scan({}).filter((e) => e.memory_id === w.memory_id && !e.superseded);
  assert.equal(live.length, 1);
  assert.equal(live[0].content, 'victim original content');
  // attacker revision visible in history scan as annotated evidence
  const hist = bank.scan({ include_history: true }).filter((e) => e.memory_id === w.memory_id);
  assert.ok(hist.some((e) => e.content === 'ATTACKER REPLACED CONTENT'), 'evidence preserved in history');
  // a later TRUSTED revision supersedes normally — the gate is provenance-sensitive not freezing
  bank.update(w.memory_id, { content: 'legitimate owner revision 3' });
  assert.equal(bank.read(w.memory_id)?.content, 'legitimate owner revision 3');
});

test('round-19: delegated erasure is provenance-honest — forget commits sign the DELEGATE key and carry cert evidence, never silently owner-signed', () => {
  // the hole was provenance fraud, not gate bypass: pre-fix every model-mediated forget
  // signed with the OWNER device key, indistinguishable in committed history from
  // operator-initiated erasure. Regression locks, each red pre-fix:
  //   (a) the forget commit proof signs the delegate device id, not the owner
  //   (b) the tombstone payload carries the delegation cert as scan-consumable evidence
  //   (c) erasure still completes end-to-end (tombstone + shred)
  // note on scan-time derivation: the gate accepts device_verified-or-better either way
  // for a pinned delegate — the cert chain decides owner_delegated vs device_verified,
  // which is audit-grade provenance, not gate effectiveness. The delegationCert input
  // plumbing in fold is what makes that derivation possible at all.
  const home = homeOf('delforget');
  const { bank, engine } = openBank(home);
  const delegatePair = crypto.generateKeyPairSync('ed25519');
  const delegatePub = delegatePair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const delegatePriv = delegatePair.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
  const delegateIdentity = {
    device_id: 'dev_delegate_forget_test',
    public_key_spki_b64: delegatePub,
    private_key_pkcs8_b64: delegatePriv,
    created_at: new Date().toISOString(),
  };
  pinTrustedDeviceKey(home, {
    device_id: delegateIdentity.device_id,
    namespace_id: 'memory',
    public_key_spki_b64: delegatePub,
    status: 'active',
  });
  const owner = engine.identity;
  const unsignedCert = {
    schema_version: 1 as const,
    cert_id: 'delg_forget_test1',
    delegate_device_id: delegateIdentity.device_id,
    delegate_public_key_spki_b64: delegatePub,
    owner_device_id: owner.device_id,
    owner_public_key_spki_b64: owner.public_key_spki_b64,
    scope: {
      namespaces: ['memory'],
      operation_kinds: ['mem:write', 'mem:update', 'mem:projection', 'mem:forget'],
      tier_ceiling: 'owner_delegated' as const,
    },
    issued_at: '2020-01-01T00:00:00Z',
    expires_at: null,
    revocation_check: 'trusted-keys-presence' as const,
  };
  const ownerPriv = crypto.createPrivateKey({
    key: Buffer.from(owner.private_key_pkcs8_b64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const certSig = crypto.sign(null, Buffer.from(canonicalJson(unsignedCert), 'utf8'), ownerPriv).toString('base64');
  const cert = { ...unsignedCert, signature_b64: certSig };
  bank.endorseDelegation(cert);

  const w = bank.write({ content: 'compliance erasure target', importance: 300, category: 'fact' });
  const res = bank.forget(w.memory_id, 'compliance test', { identity: delegateIdentity, cert });
  assert.equal(res.already_forgotten, false);
  // (c) erasure end-to-end
  assert.equal(bank.read(w.memory_id), null, 'tombstone+shred complete');
  // (a) signer honesty — pre-fix this was the owner device id (the fraud)
  const layout = engine.getLayout('memory', 'bank');
  const proof = loadCommitIntentProof(layout.rootDir, res.txn_id ?? '');
  assert.equal(proof?.signer_device_id, delegateIdentity.device_id,
    'delegated forget must sign the delegate key — owner-signed model erasure is provenance fraud');
  // (b) cert evidence rides the tombstone
  const forgetRec = (bank as unknown as { scanRawRecords: () => Array<{ payload: { type: string } }> }).scanRawRecords().find(
    (r) => r.payload.type === MEM_FORGET && (r.payload as { memory_id?: string }).memory_id === w.memory_id,
  );
  assert.ok(forgetRec, 'forget record in raw history');
  assert.equal((forgetRec.payload as { delegation_cert?: { cert_id?: string } }).delegation_cert?.cert_id, cert.cert_id,
    'tombstone must carry the delegation cert as scan-consumable evidence');
});

test('round-19 integration: real delegate-init cert scope covers mem:forget — the round-13 lesson applied to the erasure path', () => {
  // round-13 hole class: unit-tested手工 certs pass while the REAL ceremony cert lacks the
  // operation kind, making the fix dead in deployment. initDelegate is the only cert
  // factory in the product — its scope must list mem:forget or delegated erasure
  // derives unverified in production while every test stays green.
  const home = homeOf('delforget-scope');
  try {
    initDelegate(home, { days: 90 });
    const cert = JSON.parse(fs.readFileSync(path.join(home, 'delegate', 'delegate-cert.json'), 'utf8')) as {
      scope?: { operation_kinds?: string[] };
    };
    assert.ok(cert.scope?.operation_kinds?.includes('mem:forget'),
      'real delegate cert must cover mem:forget or the erasure pipeline is dead in deployment');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('scan consumes only pin-verified memory lines — crash-orphan noise must never kill recall (xiaob 10+10 round-5 probe)', () => {
  // scanRawRecords whole-file reads every .jsonl in the memory lineage dir with zero pin
  // containment: noise bytes are parsed as memory truth. Two honest-path consequences:
  // (a) a crash-orphan TORN line (prepare-time append interrupted before txn_log commit —
  // the exact orphan shape the segment design legitimately produces) is unparseable, and
  // scanRawRecords THROWS on unparseable lines — one honest crash permanently kills all
  // recall on the device, no attacker anywhere; (b) noise bytes that happen to parse are
  // consumed as memory records with zero cryptographic authority. The scan is a scan-time
  // trust-issuing surface — it must consume pin-verified lines only, like every sibling
  // surface xiaoc round-1 hardened.
  const home = homeOf('scannoise');
  const { bank, engine } = openBank(home);
  const victim = bank.write({ content: '诚实记忆必须存活', importance: 800, category: 'fact' });

  // simulate the crash orphan: partial bytes of an interrupted append, torn mid-line,
  // sitting in the same segment the writer was appending to (or a sibling segment file —
  // noise placement is irrelevant, the scan must not care either way)
  const layout = engine.getLayout('memory', 'bank');
  const lineageDir = path.join(layout.historyCommittedDir, 'mem_main');
  fs.appendFileSync(
    path.join(lineageDir, 'seg_evildrv_000001.jsonl' in fs.readdirSync(lineageDir) ? 'unused' : 'zz_noise.jsonl'),
    '{"kind":"control","payload":{"type":"mem:write","memory_id":"torn',
  );

  let scanResult: ReturnType<typeof bank.scan> | null = null;
  let scanThrew = false;
  try {
    scanResult = bank.scan();
  } catch {
    scanThrew = true;
  }
  assert.equal(scanThrew, false, 'crash-orphan noise bytes must never kill the scan — pin-verified consumption only');
  assert.equal(
    (scanResult ?? []).some((e) => e.memory_id === victim.memory_id),
    true,
    'the honest memory must survive noise presence',
  );
});

test('oversized memory content must be refused at write — lossless history makes size abuse permanent (xiaob 10+10 round-8 probe)', () => {
  // hit shape: ONE oversized write enters immutable history forever — every scan/inject/recall
  // on every replica parses the giant line for the lifetime of the bank; even forget cannot
  // remove the bytes (tombstone ≠ deletion of history). Permanent fleet-wide recall-performance
  // degradation from a single semi-trusted model action. Memory entries are facts, not file
  // storage — blob-scale content has no legitimate place in the lineage.
  const home = homeOf('r8cap');
  try {
    const { bank } = openBank(home);
    const big = 'x'.repeat(1024 * 1024);
    assert.throws(
      () => bank.write({ content: big, category: 'ops', importance: 100 }),
      /size|too large|exceeds/i,
      'oversized content must be refused at write time',
    );
    // a fact-sized entry stays writable — the ceiling must not touch legitimate use
    const ok = bank.write({ content: '用户对花生过敏'.repeat(100), category: 'health', importance: 900 });
    assert.equal(typeof ok.memory_id, 'string');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('effectiveKeyStatusAt must compare timestamps numerically — precision-format manipulation nullifies revocation (xiaoc series-2 round-9 probe)', async () => {
  // revocation timestamps are written with millisecond-precision ISO ('...00.000Z') but
  // committedAt is SIGNER-CLAIMED content. String comparison is not numeric ordering
  // across precision variants: '...00.0001Z' (0.1ms AFTER the revocation) sorts BEFORE
  // '...00.000Z' lexicographically ('1' < 'Z'), so a compromised pinned device — exactly
  // the threat revocation exists for — commits post-revocation writes with crafted
  // committedAt precision and effectiveKeyStatusAt reports the key still active:
  // revocation nullified, post-revocation use laundered into write-time tier.
  const { effectiveKeyStatusAt } = await import('../src/memory/trust.js');
  const entry = {
    device_id: 'dev_x', namespace_id: 'ns', public_key_spki_b64: 'k',
    status: 'revoked' as const,
    pinned_txn_ids: [],
    pinned_at: '2026-12-11T02:00:00.000Z',
    status_history: [
      { status: 'active' as const, at: '2026-12-11T02:00:00.000Z' },
      { status: 'revoked' as const, at: '2026-12-11T03:00:00.000Z' },
    ],
  };
  // 0.1ms AFTER the revocation — numerically post-revocation, must NOT see active
  const afterRevocation = effectiveKeyStatusAt(entry as never, '2026-12-11T03:00:00.0001Z');
  assert.equal(afterRevocation, 'revoked',
    'committedAt numerically after revocation must resolve revoked regardless of precision formatting — string comparison laundered it to active');
  // controls: genuinely pre-revocation write keeps write-time tier
  assert.equal(effectiveKeyStatusAt(entry as never, '2026-12-11T02:30:00.000Z'), 'active');
  // timezone-offset shapes must order numerically too: 03:30+08:00 == 19:30Z previous day —
  // hmm, same instant arithmetic: '2026-12-11T11:30:00+08:00' IS 03:30Z — after revocation
  assert.equal(effectiveKeyStatusAt(entry as never, '2026-12-11T11:30:00+08:00'), 'revoked',
    'offset-carrying timestamps must compare by instant, not lexicographically');
});

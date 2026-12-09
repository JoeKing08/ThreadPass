import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { exportSyncPackage, importSyncPackage } from '../src/profile/local-offline/sync-package.js';
import { rankForInput } from '../src/memory/retrieval.js';

function home(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `memsync-${label}-`));
}

test('cross-device memory sync: passive injection on device B for a memory written on device A', () => {
  const homeA = home('a');
  const homeB = home('b');
  try {
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: memoryRegistry() });
    const bankA = new MemoryBank(engineA);
    const w = bankA.write({ content: '用户对花生过敏，严重可致休克', category: 'health', importance: 950, tags: ['allergy'] });
    const exportDir = path.join(homeA, 'pkg');
    exportSyncPackage(engineA, 'memory', 'bank', exportDir);

    const engineB = new LocalOfflineEngine({ homeDir: homeB, registry: memoryRegistry() });

    // stage 1: no trust, no keys — both boundaries must fail closed
    const imp1 = importSyncPackage(engineB, 'memory', 'bank', exportDir);
    assert.equal(imp1.status, 'imported_quarantined', 'untrusted device evidence must quarantine');
    assert.equal(new MemoryBank(engineB).scan().length, 0);

    // stage 2: trust pinned out-of-band + keys cross via xiaoC's v1.1 X25519 key-wrap —
    // raw keys never leave device A; wraps are targeted at device B's encryption keypair
    fs.copyFileSync(path.join(homeA, 'trusted-device-keys.json'), path.join(homeB, 'trusted-device-keys.json'));
    const wraps = bankA.exportWrappedKeys({
      targetDeviceId: engineB.identity.device_id,
      recipientEncryptionPubB64: engineB.identity.encryption_public_key_spki_b64!,
    });
    assert.equal(wraps.length, 1);
    const imp2 = importSyncPackage(engineB, 'memory', 'bank', exportDir);
    assert.equal(imp2.status, 'imported_verified');

    // fresh bank instance — nothing in process memory; recall is reconstructed from
    // the replicated durable layer, which is the whole point of the memory bank
    const bankB = new MemoryBank(engineB);
    const keys = bankB.importWrappedKeys(wraps);
    assert.deepEqual(keys.conflicts, []);
    assert.equal(keys.imported.length, 1, 'wrap targeted at B must unwrap exactly once');
    const ranked = rankForInput(bankB.scan(), '我能吃花生酱吗');
    assert.equal(ranked.length >= 1, true, 'cross-device passive injection must hit');
    assert.equal(ranked[0].entry.memory_id, w.memory_id);
    assert.equal(ranked[0].entry.content?.includes('花生过敏'), true);
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

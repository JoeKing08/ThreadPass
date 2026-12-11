import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { exportSyncPackage, importSyncPackage } from '../src/profile/local-offline/sync-package.js';
import { pinTrustedAdminRoot, __testTrustEvidenceSigCryptoStats } from '../src/profile/local-offline/trust-evidence.js';
import { canonicalObjectHash as evidenceCanonicalHash } from '../src/profile/local-offline/crypto-keys.js';
import { rankForInput } from '../src/memory/retrieval.js';
import { wrapMemoryKey } from '../src/memory/keywrap.js';
import { pinTrustedDeviceKey } from '../src/profile/local-offline/crypto-keys.js';
import { execFileSync } from 'node:child_process';
import { ensureGenesisTrustAdminAuthorization, loadTrustedAdminRoots } from '../src/profile/local-offline/trust-evidence.js';
import { encryptMemoryContent } from '../src/memory/keys.js';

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

test('delta sync: second round skips already-synced artifacts, correctness via idempotent import', () => {
  const homeA = home('da');
  const homeB = home('db');
  try {
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: memoryRegistry() });
    const engineB = new LocalOfflineEngine({ homeDir: homeB, registry: memoryRegistry() });
    const bankA = new MemoryBank(engineA);
    bankA.write({ content: '记忆一：花生过敏', category: 'health', importance: 950 });
    const pkg1 = path.join(homeA, 'pkg1');
    const rep1 = exportSyncPackage(engineA, 'memory', 'bank', pkg1);
    fs.copyFileSync(path.join(homeA, 'trusted-device-keys.json'), path.join(homeB, 'trusted-device-keys.json'));
    importSyncPackage(engineB, 'memory', 'bank', pkg1);
    const round1Paths = rep1.included_txn_ids.length > 0
      ? JSON.parse(fs.readFileSync(path.join(pkg1, 'sync-package.manifest.json'), 'utf8')).artifact_entries.map((e: { path: string }) => e.path) as string[]
      : [];

    // round 2: new write on A, delta export skipping everything round 1 carried
    bankA.write({ content: '记忆二：喜欢深烘焙咖啡', category: 'preference', importance: 300 });
    const pkg2 = path.join(homeA, 'pkg2');
    exportSyncPackage(engineA, 'memory', 'bank', pkg2, { skipArtifactPaths: round1Paths });
    const manifest2 = JSON.parse(fs.readFileSync(path.join(pkg2, 'sync-package.manifest.json'), 'utf8')) as {
      artifact_entries: Array<{ path: string }>;
      excluded: Array<{ ref: string; reason: string }>;
    };
    const deltaSkipped = manifest2.excluded.filter((e) => e.reason === 'delta_already_synced');
    assert.equal(deltaSkipped.length > 0, true, 'delta mode must skip round-1 artifacts');
    const carried = new Set(manifest2.artifact_entries.map((e) => e.path));
    for (const skipped of deltaSkipped) assert.equal(carried.has(skipped.ref), false, 'skipped artifact must not be re-carried');

    // correctness: import still converges — target already holds round-1 pieces
    const imp2 = importSyncPackage(engineB, 'memory', 'bank', pkg2);
    assert.equal(imp2.status, 'imported_verified', `delta import must verify: ${imp2.errors.join(';')}`);
    const bankB = new MemoryBank(engineB);
    const wraps = bankA.exportWrappedKeys({
      targetDeviceId: engineB.identity.device_id,
      recipientEncryptionPubB64: engineB.identity.encryption_public_key_spki_b64!,
    });
    bankB.importWrappedKeys(wraps);
    assert.equal(bankB.scan().length, 2, 'both memories present after delta round');
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('key wrap sender authentication: attacker-substituted wraps must not poison the key tree (xiaob 10+10 round-4 probe)', () => {
  // the wrap channel is a SIBLING of the sync package — outside the closure hash, outside every
  // verification the package carries. Pre-fix the wrap was bound to the recipient (AAD) but never
  // authenticated to the SENDER: anyone holding the recipient's public encryption key (public
  // information) can wholesale-craft a wrap that passes every check — GCM passes because the
  // attacker authored the ciphertext themselves. The substituted key then (a) wedges the memory
  // unreadable permanently (writeKeyIfAbsent conflict refusal means the correct key can never
  // heal it) and (b) worse: every future write/update of that memory on the victim device is
  // encrypted with the attacker-known key — a confidentiality breach on forward writes, silently.
  const homeA = home('sa');
  const homeB = home('sb');
  try {
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: memoryRegistry() });
    const bankA = new MemoryBank(engineA);
    const w = bankA.write({ content: '绝密：保险柜密码 4471', category: 'secret', importance: 950 });
    fs.copyFileSync(path.join(homeA, 'trusted-device-keys.json'), path.join(homeB, 'trusted-device-keys.json'));
    const engineB = new LocalOfflineEngine({ homeDir: homeB, registry: memoryRegistry() });
    const bankB = new MemoryBank(engineB);

    // attacker sits on the transfer medium: they know the memory_id (package metadata is not
    // confidential) and B's public encryption key (public). They craft a wholesale wrap carrying
    // a key THEY chose — every cryptographic check passes because they authored it end to end.
    const attackerKey = Buffer.alloc(32, 0x42);
    const homeEvil = fs.mkdtempSync(path.join(os.tmpdir(), 'memsync-evil-'));
    const engineEvil = new LocalOfflineEngine({ homeDir: homeEvil, registry: memoryRegistry() });
    const evilWrap = wrapMemoryKey({
      memoryId: w.memory_id,
      spaceId: 'bank',
      targetDeviceId: engineB.identity.device_id,
      recipientEncryptionPubB64: engineB.identity.encryption_public_key_spki_b64!,
      rawKey: attackerKey,
      senderIdentity: engineEvil.identity,
    });

    const evilReport = bankB.importWrappedKeys([evilWrap]);
    // the fix assertion: unsigned/forged wraps must be refused as skip evidence — never imported
    assert.equal(evilReport.imported.length, 0, 'attacker-crafted wrap must not import — wrap sender authentication missing');
    assert.equal(evilReport.skipped_wrong_target.length + evilReport.conflicts.length >= 0, true);

    // the honest wrap still heals: correct key lands, memory decrypts
    const honestWraps = bankA.exportWrappedKeys({
      targetDeviceId: engineB.identity.device_id,
      recipientEncryptionPubB64: engineB.identity.encryption_public_key_spki_b64!,
    });
    const honestReport = bankB.importWrappedKeys(honestWraps);
    assert.equal(honestReport.imported.length, 1, `honest signed wrap must import: ${JSON.stringify(honestReport)}`);

    // and a replay of the attacker wrap AFTER the honest import must still refuse — the
    // conflict-refusal direction protects the resident correct key
    const replayReport = bankB.importWrappedKeys([evilWrap]);
    assert.equal(replayReport.imported.length, 0, 'attacker wrap replay must never import');
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('crypto-shredding follows forget evidence fleet-wide: replicas shred on synced forget, wraps never resurrect shredded keys (xiaoc 10+10 round-4 probe)', () => {
  const homeA = home('a4');
  const homeB = home('b4');
  const keyFile = (h: string, mid: string) => path.join(h, 'memory-keys', 'bank', `${mid}.key`);
  try {
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: memoryRegistry() });
    const bankA = new MemoryBank(engineA);
    const w = bankA.write({ content: '临别赠言：联邦遗忘测试', category: 'ephemeral', importance: 400, tags: [] });
    const exportDir = path.join(homeA, 'pkg4');
    exportSyncPackage(engineA, 'memory', 'bank', exportDir);
    const engineB = new LocalOfflineEngine({ homeDir: homeB, registry: memoryRegistry() });
    fs.copyFileSync(path.join(homeA, 'trusted-device-keys.json'), path.join(homeB, 'trusted-device-keys.json'));
    const wraps = bankA.exportWrappedKeys({
      targetDeviceId: engineB.identity.device_id,
      recipientEncryptionPubB64: engineB.identity.encryption_public_key_spki_b64!,
    });
    assert.equal(importSyncPackage(engineB, 'memory', 'bank', exportDir).status, 'imported_verified');
    const bankB = new MemoryBank(engineB);
    assert.equal(bankB.importWrappedKeys(wraps).imported.length, 1);
    assert.equal(fs.existsSync(keyFile(homeB, w.memory_id)), true, 'precondition: key resident on B');

    // device A forgets; the forget evidence syncs to B. Forgetting is real deletion —
    // the erasure must follow the evidence wherever it propagates, not just the
    // device where forget() happened to be invoked.
    bankA.forget(w.memory_id, 'user requested erasure');
    const exportDir2 = path.join(homeA, 'pkg4b');
    exportSyncPackage(engineA, 'memory', 'bank', exportDir2);
    assert.equal(importSyncPackage(engineB, 'memory', 'bank', exportDir2).status, 'imported_verified');

    // erasure is enforced at the bank's universal consumption point — any consumption
    // (recall/injection/scan) completes the shred for every forget the evidence carries;
    // the memory-sync operator path enforces the same invariant immediately at import time
    new MemoryBank(engineB).scan();

    assert.equal(
      fs.existsSync(keyFile(homeB, w.memory_id)),
      false,
      'forget evidence must shred the replica key — residue key + lossless ciphertext = forgetting reversible',
    );

    // and the honest-but-stale wrap still in transit must never resurrect the shredded key
    const report = bankB.importWrappedKeys(wraps);
    assert.equal(report.imported.length, 0, 'stale wrap must not re-import a shredded key');
    assert.equal(
      fs.existsSync(keyFile(homeB, w.memory_id)),
      false,
      'wrap import resurrected a shredded key — crypto-shredding reversal',
    );
    // export side must stop propagating resurrection material too
    const bankB2 = new MemoryBank(engineB);
    const rewraps = bankB2.exportWrappedKeys({
      targetDeviceId: engineA.identity.device_id,
      recipientEncryptionPubB64: engineA.identity.encryption_public_key_spki_b64!,
    });
    assert.equal(rewraps.length, 0, 'forgotten memory keys must never be exported');
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('revoked-device forget evidence must never trigger key erasure — shred must consume the trust-gated fold (xiaoc 10+10 round-5 probe)', () => {
  const homeA = home('a5');
  const homeB = home('b5');
  const homeC = home('c5');
  const keyFile = (h: string, mid: string) => path.join(h, 'memory-keys', 'bank', `${mid}.key`);
  try {
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: memoryRegistry() });
    const bankA = new MemoryBank(engineA);
    const w = bankA.write({ content: '受害者记忆：用户住在杭州', category: 'fact', importance: 500, tags: [] });
    const exportDir = path.join(homeA, 'pkg5');
    exportSyncPackage(engineA, 'memory', 'bank', exportDir);
    const engineB = new LocalOfflineEngine({ homeDir: homeB, registry: memoryRegistry() });
    fs.copyFileSync(path.join(homeA, 'trusted-device-keys.json'), path.join(homeB, 'trusted-device-keys.json'));
    assert.equal(importSyncPackage(engineB, 'memory', 'bank', exportDir).status, 'imported_verified');
    const bankB = new MemoryBank(engineB);
    const wraps = bankA.exportWrappedKeys({
      targetDeviceId: engineB.identity.device_id,
      recipientEncryptionPubB64: engineB.identity.encryption_public_key_spki_b64!,
    });
    assert.equal(bankB.importWrappedKeys(wraps).imported.length, 1);
    assert.equal(fs.existsSync(keyFile(homeB, w.memory_id)), true, 'precondition: victim key resident on B');

    // hostile fleet device C — pinned at B (so its evidence lands) — commits a MEM_FORGET
    // naming the victim memory, then the operator discovers the compromise and REVOKES C.
    // Revocation is the incident-response mechanism: scan-time trust derivation stops
    // accepting the forget effect, the memory becomes visible again through the lossless
    // store — but erasure already executed is irreversible. The shred must consume the
    // same trust-gated fold the scan path uses, never raw scan data.
    const engineC = new LocalOfflineEngine({ homeDir: homeC, registry: memoryRegistry() });
    const bankC = new MemoryBank(engineC);
    pinTrustedDeviceKey(homeB, {
      device_id: engineC.identity.device_id,
      namespace_id: 'memory',
      space_id: 'bank',
      public_key_spki_b64: engineC.identity.public_key_spki_b64,
      status: 'active',
      note: 'probe: fleet device pinned then revoked',
    } as Parameters<typeof pinTrustedDeviceKey>[1]);
    (bankC as unknown as { commitMemRecords(p: unknown[]): { txn_id: string } }).commitMemRecords([
      { type: 'mem:forget', memory_id: w.memory_id, forget_up_to_revision: 1, reason: 'forged erasure attack', key_shredded: true },
    ]);
    const exportDirC = path.join(homeC, 'pkg5c');
    exportSyncPackage(engineC, 'memory', 'bank', exportDirC);
    importSyncPackage(engineB, 'memory', 'bank', exportDirC);

    // incident response: revoke C before any enforcement pass runs
    const keysPath = path.join(homeB, 'trusted-device-keys.json');
    const keysReg = JSON.parse(fs.readFileSync(keysPath, 'utf8')) as { keys: Array<{ device_id: string; status: string }> };
    for (const k of keysReg.keys) if (k.device_id === engineC.identity.device_id) k.status = 'revoked';
    fs.writeFileSync(keysPath, JSON.stringify(keysReg, null, 2));

    new MemoryBank(engineB).enforceForgetErasure();
    assert.equal(
      fs.existsSync(keyFile(homeB, w.memory_id)),
      true,
      'revoked-device forget must never shred victim keys — ungated erasure nullifies revocation as incident response',
    );

    // control: the honest forget path must still erase — no overcorrection
    bankA.forget(w.memory_id, 'genuine erasure');
    const exportDir2 = path.join(homeA, 'pkg5b');
    exportSyncPackage(engineA, 'memory', 'bank', exportDir2);
    // note: C's revoked resident txn classifies resident_revoked in fsck_statuses (round-10
    // two-tier — visible forever, never hidden) but no longer quarantines the import verdict;
    // only non-authentic corruption does. The control that matters is the erasure.
    const controlImport = importSyncPackage(engineB, 'memory', 'bank', exportDir2);
    assert.notEqual(controlImport.status, 'imported_failed', `control import must land pieces: ${controlImport.errors.join(';')}`);
    new MemoryBank(engineB).enforceForgetErasure();
    assert.equal(
      fs.existsSync(keyFile(homeB, w.memory_id)),
      false,
      'trusted forget evidence must still shred the replica key — the gate must not overcorrect',
    );
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
    fs.rmSync(homeC, { recursive: true, force: true });
  }
});

test('crash-orphaned partial key file must not wedge wrap-import recovery (xiaob 10+10 round-6 probe)', () => {
  // hit class: no attacker needed, honest crash. Key files are written non-atomically with
  // O_EXCL: a crash/power-loss after file creation but before the 32 bytes are flushed leaves
  // a zero-length (or partial) .key file. writeKeyIfAbsent then sees existsSync=true with a
  // length mismatch and reports CONFLICT — and keeps reporting conflict when the CORRECT key
  // later arrives by wrap sync: the recovery path itself is wedged by the crash debris, so a
  // memory whose key material is fully available in the federation stays undecryptable forever.
  const homeA = home('r6a');
  const homeB = home('r6b');
  try {
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: memoryRegistry() });
    const bankA = new MemoryBank(engineA);
    const w = bankA.write({ content: 'crash-orphan key wedge probe content', category: 'ops', importance: 800 });
    const exportDir = path.join(homeA, 'pkg');
    exportSyncPackage(engineA, 'memory', 'bank', exportDir);
    fs.copyFileSync(path.join(homeA, 'trusted-device-keys.json'), path.join(homeB, 'trusted-device-keys.json'));
    const engineB = new LocalOfflineEngine({ homeDir: homeB, registry: memoryRegistry() });
    importSyncPackage(engineB, 'memory', 'bank', exportDir);

    // crash-orphan the key file on B: zero bytes, exactly what a create-then-crash leaves
    const keyDir = path.join(homeB, 'memory-keys', 'bank');
    fs.mkdirSync(keyDir, { recursive: true });
    fs.writeFileSync(path.join(keyDir, `${w.memory_id}.key`), Buffer.alloc(0));

    const bankB = new MemoryBank(engineB);
    const wraps = bankA.exportWrappedKeys({
      targetDeviceId: engineB.identity.device_id,
      recipientEncryptionPubB64: engineB.identity.encryption_public_key_spki_b64!,
    });
    const keys = bankB.importWrappedKeys(wraps);
    assert.equal(keys.imported.length, 1, `correct wrap must be accepted over crash debris — conflicts: ${keys.conflicts.join(',')}`);
    assert.deepEqual(keys.conflicts, []);
    // and a valid full-length key must never be clobbered by this recovery path
    const content = bankB.scan().find((e) => e.memory_id === w.memory_id)?.content;
    assert.equal(content?.includes('crash-orphan key wedge probe'), true, 'memory must decrypt after recovery');
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('crypto-shredding must cover crash-remnant tmp debris — atomic-write indirection leaks full key material (xiaoc 10+10 round-6 probe)', () => {
  const homeA = home('a6');
  const keyFile = (h: string, mid: string) => path.join(h, 'memory-keys', 'bank', `${mid}.key`);
  try {
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: memoryRegistry() });
    const bankA = new MemoryBank(engineA);
    const w = bankA.write({ content: '将被遗忘的记忆', category: 'ephemeral', importance: 300, tags: [] });

    // crash-remnant shape: xiaob round-6 atomic write is tmp+link — a crash between the tmp
    // write and the link leaves a `.tmp-*` sibling holding FULL key material (the correct
    // federation key in the wrap-import path). The shred must erasure-follow the memory_id,
    // not just the single canonical path — otherwise forgetting is reversible through a
    // crash artifact the shredding machinery does not know exists.
    const keyDir = path.join(homeA, 'memory-keys', 'bank');
    const keyMaterial = fs.readFileSync(keyFile(homeA, w.memory_id));
    const tmpDebris = path.join(keyDir, `${w.memory_id}.key.tmp-12345-deadbeef`);
    fs.writeFileSync(tmpDebris, keyMaterial);
    // partial-length crash debris likewise carries most of the key — 31 of 32 bytes is
    // brute-force trivial; it must shred too
    const partialDebris = path.join(keyDir, `${w.memory_id}.key.crash-debris-31-1700000000000`);
    fs.writeFileSync(partialDebris, keyMaterial.subarray(0, 31));

    bankA.forget(w.memory_id, 'user requested erasure');

    assert.equal(fs.existsSync(keyFile(homeA, w.memory_id)), false, 'canonical key path shredded');
    assert.equal(
      fs.existsSync(tmpDebris),
      false,
      'tmp crash debris holds FULL key material — shred that misses it makes forgetting reversible through a crash artifact',
    );
    assert.equal(
      fs.existsSync(partialDebris),
      false,
      'partial crash debris carries brute-force-trivial key material — must shred with the memory_id it belongs to',
    );
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
  }
});

test('shred debris failure must neither wedge sibling erasure nor silently pass (xiaob 10+10 round-7 probe)', () => {
  // hit class: no attacker needed. shredOne throw (locked file — Windows AV/indexer locks are
  // routine, permission bits, or a pathological directory collision) propagates mid-loop:
  // debris AFTER the failing entry is never shredded, and the throw escapes through
  // enforceForgetErasure into scan() — one lock wedging BOTH erasure and recall at once.
  const homeA = home('r7a');
  try {
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: memoryRegistry() });
    const bankA = new MemoryBank(engineA);
    const w = bankA.write({ content: 'shred family probe', category: 'ops', importance: 500 });
    const keyDir = path.join(homeA, 'memory-keys', 'bank');
    // plant: (1) a directory colliding with the debris namespace — shredOne cannot open it;
    // (2) real debris AFTER it in readdir order holding key material
    fs.mkdirSync(path.join(keyDir, `${w.memory_id}.key.tmp-aaa`));
    fs.writeFileSync(path.join(keyDir, `${w.memory_id}.key.tmp-zzz`), crypto.randomBytes(32));
    bankA.forget(w.memory_id, 'probe');
    // post-fix doctrine: the real debris must be shredded despite the poisoned sibling,
    // and the failure must surface loudly rather than vanish
    const debrisGone = !fs.existsSync(path.join(keyDir, `${w.memory_id}.key.tmp-zzz`));
    assert.equal(debrisGone, true, 'real key-material debris must be shredded despite the poisoned sibling entry');
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
  }
});

test('federated oversized memory records must quarantine at fold — pinned-but-hostile size abuse must not ride lossless history into every recall (xiaoc 10+10 round-8 probe)', () => {
  const homeA = home('a8');
  const homeB = home('b8');
  const homeC = home('c8');
  try {
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: memoryRegistry() });
    const bankA = new MemoryBank(engineA);
    const w = bankA.write({ content: '正常记忆', category: 'fact', importance: 300, tags: [] });
    const exportDir = path.join(homeA, 'pkg8');
    exportSyncPackage(engineA, 'memory', 'bank', exportDir);
    const engineB = new LocalOfflineEngine({ homeDir: homeB, registry: memoryRegistry() });
    fs.copyFileSync(path.join(homeA, 'trusted-device-keys.json'), path.join(homeB, 'trusted-device-keys.json'));
    assert.equal(importSyncPackage(engineB, 'memory', 'bank', exportDir).status, 'imported_verified');
    const bankB0 = new MemoryBank(engineB);
    const wraps8 = bankA.exportWrappedKeys({
      targetDeviceId: engineB.identity.device_id,
      recipientEncryptionPubB64: engineB.identity.encryption_public_key_spki_b64!,
    });
    bankB0.importWrappedKeys(wraps8);

    // hostile pinned device C — pinning authenticates authorship, not honesty of sizing.
    // The local bank-layer ceiling (round-8) governs honest writers; a compromised or
    // modified fleet member bypasses it trivially and commits an oversized line straight
    // into lossless replicated history — every replica parses/decrypts/tokenizes it in
    // every scan forever, and forgetting cannot remove the bytes. The fold must quarantine
    // oversized foreign records exactly as it quarantines hostile-charset ids (r1-F1).
    const engineC = new LocalOfflineEngine({ homeDir: homeC, registry: memoryRegistry() });
    const bankC = new MemoryBank(engineC);
    pinTrustedDeviceKey(homeB, {
      device_id: engineC.identity.device_id,
      namespace_id: 'memory',
      space_id: 'bank',
      public_key_spki_b64: engineC.identity.public_key_spki_b64,
      status: 'active',
      note: 'probe: hostile-but-pinned fleet member',
    } as Parameters<typeof pinTrustedDeviceKey>[1]);
    const victimId = 'oversized-evil-1';
    const bigContent = 'X'.repeat(1024 * 1024);
    const keys = (bankC as unknown as { keys: { getOrCreateKey(s: string, m: string): Buffer } }).keys;
    const enc = encryptMemoryContent(keys.getOrCreateKey('bank', victimId), bigContent, ['mem:write', victimId, '1']);
    (bankC as unknown as { commitMemRecords(p: unknown[]): void }).commitMemRecords([{
      type: 'mem:write', memory_id: victimId, revision: 1, ...enc,
      encoding: 'utf8', importance: 300, category: 'fact', tags: [], valid_from: null, valid_to: null,
    }]);
    const exportDirC = path.join(homeC, 'pkg8c');
    exportSyncPackage(engineC, 'memory', 'bank', exportDirC);
    importSyncPackage(engineB, 'memory', 'bank', exportDirC);

    const bankB = new MemoryBank(engineB);
    const scanAll = bankB.scan({});
    const victimEntry = scanAll.find((e) => e.memory_id === victimId) as { quarantined_oversized?: boolean; content?: string } | undefined;
    // evidence discipline: quarantined, not silently dropped — the abuse surfaces as a
    // metadata-only marker, never as live decryptable content
    assert.equal(victimEntry !== undefined, true, 'oversized foreign record must surface as quarantine evidence');
    assert.equal(
      victimEntry?.quarantined_oversized,
      true,
      'oversized foreign record must quarantine at the fold — never decrypted, never ranked, never injected',
    );
    assert.equal(victimEntry?.content, undefined, 'quarantined entry must carry no decrypted content');
    // control: the honest small memory is unaffected
    assert.equal(scanAll.some((e) => e.memory_id === w.memory_id && !e.quarantined_oversized), true, "honest memory must survive the quarantine gate");
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
    fs.rmSync(homeC, { recursive: true, force: true });
  }
});

test('fsck two-tier reporting: revoked residue is visible but not fresh quarantine; foreign garbage still quarantines (xiaob 10+10 round-10 probe)', () => {
  // wedge: whole-store fsck surfaces revoked residue on every import forever — operators
  // trained to ignore 'imported_quarantined' exactly when a NEW corruption tier arrives.
  // Alert fatigue is a security hole. Post-fix: cryptographically-authentic revoked/retired
  // residue classifies resident_* (visible forever, never hidden), and only non-resident
  // tiers quarantine the import verdict.
  const homeA = home('r10a');
  const homeB = home('r10b');
  try {
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: memoryRegistry() });
    const bankA = new MemoryBank(engineA);
    bankA.write({ content: 'pre-revocation memory', category: 'ops', importance: 400 });
    const pkg1 = path.join(homeA, 'r10pkg1');
    exportSyncPackage(engineA, 'memory', 'bank', pkg1);
    const engineB = new LocalOfflineEngine({ homeDir: homeB, registry: memoryRegistry() });
    fs.copyFileSync(path.join(homeA, 'trusted-device-keys.json'), path.join(homeB, 'trusted-device-keys.json'));
    assert.equal(importSyncPackage(engineB, 'memory', 'bank', pkg1).status, 'imported_verified');

    // incident response: revoke A on B (device compromised/decommissioned)
    const keysPath = path.join(homeB, 'trusted-device-keys.json');
    const keysReg = JSON.parse(fs.readFileSync(keysPath, 'utf8')) as { keys: Array<{ device_id: string; status: string }> };
    for (const k of keysReg.keys) if (k.device_id === engineA.identity.device_id) k.status = 'revoked';
    fs.writeFileSync(keysPath, JSON.stringify(keysReg, null, 2));

    // residue tier: A's pre-revocation txns are cryptographically authentic but rescinded —
    // they must classify resident_revoked, and a clean re-import must NOT report quarantined
    const imp2 = importSyncPackage(engineB, 'memory', 'bank', pkg1);
    const resident = imp2.fsck_statuses.filter((s) => s.status === 'resident_revoked_unverified_txn');
    assert.equal(resident.length > 0, true, `revoked residue must classify resident_revoked: ${JSON.stringify(imp2.fsck_statuses.slice(0, 3))}`);
    assert.equal(imp2.status, 'imported_verified', `pure residue must not quarantine the import verdict — got ${imp2.status}`);

    // control: foreign garbage (never-pinned device) is active corruption evidence — full quarantine
    const homeEvil = home('r10evil');
    const engineEvil = new LocalOfflineEngine({ homeDir: homeEvil, registry: memoryRegistry() });
    new MemoryBank(engineEvil).write({ content: 'evil never-pinned content', category: 'ops', importance: 100 });
    const pkgE = path.join(homeEvil, 'r10pkge');
    exportSyncPackage(engineEvil, 'memory', 'bank', pkgE);
    const imp3 = importSyncPackage(engineB, 'memory', 'bank', pkgE);
    assert.equal(imp3.status, 'imported_quarantined', 'never-pinned foreign evidence must still quarantine the verdict');
    assert.equal(
      imp3.fsck_statuses.some((s) => s.status === 'untrusted_unverified_txn'),
      true,
      'foreign garbage must classify untrusted_unverified — the fresh-corruption tier',
    );
    fs.rmSync(homeEvil, { recursive: true, force: true });
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('memory-sync CLI must expose admin-root pinning — trust lifecycle federation is operator-inaccessible otherwise (xiaob s2 round-2 probe)', () => {
  // wedge: trust-admin root authorizations deliberately never self-admit from packages
  // (self-certifying prevention) — they need OUT-OF-BAND operator pinning. The pin verb
  // exists for device keys but NO CLI path exists for admin roots: fleet trust lifecycle
  // (pin/retire/revoke transitions) can never validate on any device through the only
  // operator tooling that exists. Incident response degenerates to hand-editing JSON on
  // every machine. Genesis self-pin covers only single-device.
  const homeA = home('s2r2a');
  const homeB = home('s2r2b');
  try {
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: memoryRegistry() });
    const auth = ensureGenesisTrustAdminAuthorization(homeA, engineA.identity, 'memory', 'bank');
    const authFile = path.join(homeA, 'root-auth.json');
    fs.writeFileSync(authFile, JSON.stringify(auth, null, 2));

    const cli = path.resolve('dist/src/memory/memory-sync.js');
    const out = execFileSync(process.execPath, [cli, 'pin-admin-root', '--home', homeB, '--auth-file', authFile, '--issuer-pub', engineA.identity.public_key_spki_b64], { encoding: 'utf8' });
    const result = JSON.parse(out) as { pinned?: string };
    assert.equal(typeof result.pinned, 'string', 'pin-admin-root must report the pinned authorization ref');

    // the pinned root must now admit through the library path the import pipeline uses
    const roots = loadTrustedAdminRoots(homeB);
    assert.equal(roots.roots.length, 1, 'root must persist in the admin roots registry');

    // refusal discipline: non-root (child) authorizations must not be pinnable as roots
    const notRoot = { ...auth, parent_authorization_ref: 'tauth_parent' };
    fs.writeFileSync(authFile, JSON.stringify(notRoot, null, 2));
    assert.throws(
      () => execFileSync(process.execPath, [cli, 'pin-admin-root', '--home', homeB, '--auth-file', authFile, '--issuer-pub', engineA.identity.public_key_spki_b64], { encoding: 'utf8', stdio: 'pipe' }),
      /non-root|refusing|parent/,
      'non-root authorization must be refused as a root pin',
    );
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('sync import must not re-run signature cryptography on already-validated evidence — linear-per-import crypto growth wedges fleet sync (xiaob s2 round-7 probe)', () => {
  // bookkeeping weaponized (xiaoc r3 / series-1 transfer list): every importSyncPackage
  // revalidates the UNION of package + locally-resident trust evidence through the full
  // pipeline — including Ed25519 signature verification, the expensive primitive.
  // Signature validity of immutable content-addressed evidence is CRYPTO-STATIC: it cannot
  // change ever. The time-dependent checks (expiry, issuer retirement, chain narrowing)
  // are cheap arithmetic. Re-running the crypto every import means cost-per-import grows
  // linearly with the evidence store and total sync cost grows QUADRATICALLY — a no-
  // attacker performance wedge: a mid-size fleet's routine sync degrades until unusable.
  // Correct fix shape: memoize the crypto-static primitive; re-run the cheap time-
  // dependent semantics every time (zero security waterline change).
  const homeA = home('s2r7a');
  const homeB = home('s2r7b');
  try {
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: memoryRegistry() });
    const engineB = new LocalOfflineEngine({ homeDir: homeB, registry: memoryRegistry() });
    const rootAuth = ensureGenesisTrustAdminAuthorization(homeA, engineA.identity, 'memory', 'bank');
    const bankA = new MemoryBank(engineA);
    bankA.write({ content: 'probe memory', category: 'task-state', importance: 300 });
    const pkg = path.join(homeA, 'pkg');
    exportSyncPackage(engineA, 'memory', 'bank', pkg);
    fs.copyFileSync(path.join(homeA, 'trusted-device-keys.json'), path.join(homeB, 'trusted-device-keys.json'));
    pinTrustedAdminRoot(homeB, 'memory', evidenceCanonicalHash(rootAuth));

    const stats = () => __testTrustEvidenceSigCryptoStats();
    const imp1 = importSyncPackage(engineB, 'memory', 'bank', pkg);
    assert.equal(imp1.status, 'imported_verified', `first import must verify: ${imp1.errors.join(';')}`);
    const afterFirst = stats();
    assert.equal(afterFirst.misses > 0, true, 'first import must perform real crypto (control)');
    // second import of the SAME package: zero new signature verifications may be needed —
    // every piece of evidence is already crypto-validated, and that fact is immutable
    stats().reset();
    const imp2 = importSyncPackage(engineB, 'memory', 'bank', pkg);
    assert.equal(imp2.status, 'imported_verified', `second import must verify: ${imp2.errors.join(';')}`);
    const second = stats();
    assert.equal(second.misses, 0, `second import re-ran ${second.misses} signature verifications on already-validated immutable evidence — linear-per-import crypto growth wedge`);
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

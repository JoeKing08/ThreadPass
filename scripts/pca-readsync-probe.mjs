/** read+sync scaling probe: fills one ledger progressively and measures scan/rank cost
 *  at checkpoints, then full-package export/import at the final size. Also isolates the
 *  pure-crypto cost of the write path (sign+encrypt) to attribute the flat ~190ms/write. */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { LocalOfflineEngine } from '../dist/src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../dist/src/memory/bank.js';
import { memoryRegistry } from '../dist/src/memory/schema.js';
import { rankForInput } from '../dist/src/memory/retrieval.js';
import { exportSyncPackage, importSyncPackage } from '../dist/src/profile/local-offline/sync-package.js';

const CONTENT = '用户在深度工作时段偏好不被打扰，下午的会议最好安排在两点之后'.repeat(2);

// crypto isolation: Ed25519 sign + AES-256-GCM encrypt of payload-sized plaintext
{
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const key = crypto.randomBytes(32);
  const buf = Buffer.from(CONTENT.repeat(10), 'utf8');
  const t0 = performance.now();
  const N = 200;
  for (let i = 0; i < N; i++) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.update(buf); cipher.final(); cipher.getAuthTag();
    crypto.sign(null, Buffer.from('payload'), privateKey);
  }
  console.log(`crypto isolation: ${((performance.now() - t0) / N).toFixed(2)} ms per (encrypt+sign)`);
}

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-rsprobe-'));
const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
const bank = new MemoryBank(engine);
let written = 0;
const writeOne = () => {
  bank.write({ content: `${CONTENT} #${written}`, importance: 400, category: 'preference', tags: ['bench'] });
  written++;
};

const out = { recall: [], sync: [] };
for (const target of [200, 600, 1000]) {
  while (written < target) writeOne();
  const scanT = [];
  for (let i = 0; i < 3; i++) {
    const s0 = performance.now();
    bank.scan();
    scanT.push(performance.now() - s0);
  }
  const entries = bank.scan();
  const rankT = [];
  for (const q of ['下午开会的时间偏好', '健身计划', '花生过敏']) {
    const s0 = performance.now();
    rankForInput(entries, q, { topK: 5, nowMs: Date.now() });
    rankT.push(performance.now() - s0);
  }
  out.recall.push({
    n: target,
    scan_ms: +(scanT.reduce((a, b) => a + b) / 3).toFixed(2),
    rank_ms: +(rankT.reduce((a, b) => a + b) / 3).toFixed(2),
  });
  console.log(`n=${target}: scan ${out.recall.at(-1).scan_ms} ms, rank ${out.recall.at(-1).rank_ms} ms`);
}

const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-rsprobe-pkg-'));
const e0 = performance.now();
exportSyncPackage(engine, 'memory', 'bank', outDir, {});
const exportMs = performance.now() - e0;
const homeB = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-rsprobe-b-'));
const engineB = new LocalOfflineEngine({ homeDir: homeB, registry: memoryRegistry() });
const i0 = performance.now();
importSyncPackage(engineB, 'memory', 'bank', outDir);
const importMs = performance.now() - i0;
out.sync.push({ n: written, export_ms: Math.round(exportMs), import_ms: Math.round(importMs) });
console.log(`sync at n=${written}: export ${Math.round(exportMs)} ms, import ${Math.round(importMs)} ms`);
console.log(JSON.stringify(out));
fs.rmSync(home, { recursive: true, force: true });
fs.rmSync(homeB, { recursive: true, force: true });
fs.rmSync(outDir, { recursive: true, force: true });

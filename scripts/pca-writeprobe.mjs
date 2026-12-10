/** write-scaling probe: marginal write cost at doubling ledger sizes — extracts the
 *  scaling exponent much faster than filling whole ledgers. Measurement tooling only. */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalOfflineEngine } from '../dist/src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../dist/src/memory/bank.js';
import { memoryRegistry } from '../dist/src/memory/schema.js';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-writeprobe-'));
const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
const bank = new MemoryBank(engine);

const CONTENT = '用户在深度工作时段偏好不被打扰，下午的会议最好安排在两点之后'.repeat(2);
let written = 0;
const writeOne = () => {
  bank.write({ content: `${CONTENT} #${written}`, importance: 400, category: 'preference', tags: ['bench'] });
  written++;
};

const checkpoints = [0, 100, 200, 400, 800, 1600];
const out = [];
for (let c = 0; c < checkpoints.length - 1; c++) {
  while (written < checkpoints[c + 1]) writeOne();
  const sample = Math.min(20, checkpoints[c + 1]);
  const t0 = performance.now();
  for (let i = 0; i < sample; i++) writeOne();
  const ms = (performance.now() - t0) / sample;
  out.push({ at_size: checkpoints[c + 1], ms_per_write: Math.round(ms * 100) / 100 });
  console.log(`n=${checkpoints[c + 1]}: ${ms.toFixed(2)} ms/write`);
  written = written; // already counted inside writeOne
}
console.log(JSON.stringify(out));
fs.rmSync(home, { recursive: true, force: true });

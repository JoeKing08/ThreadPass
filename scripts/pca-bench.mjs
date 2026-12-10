/**
 * pca-bench — core+profile performance micro-benchmark. The first measured numbers for
 * the frozen core: write throughput, recall latency, and sync export/import cost, each
 * against growing ledger sizes. Measurement tooling only — no production wiring.
 *
 * Usage: node scripts/pca-bench.mjs [--json]
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalOfflineEngine } from '../dist/src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../dist/src/memory/bank.js';
import { memoryRegistry } from '../dist/src/memory/schema.js';
import { rankForInput } from '../dist/src/memory/retrieval.js';
import { exportSyncPackage, importSyncPackage } from '../dist/src/profile/local-offline/sync-package.js';

const asJson = process.argv.includes('--json');

function openBank(home) {
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  return { engine, bank: new MemoryBank(engine) };
}

const CONTENT = '用户在深度工作时段偏好不被打扰，下午的会议最好安排在两点之后'.repeat(2);
const SIZES = [100, 1000, 3000];

const report = { write: [], recall: [], sync: [] };

for (const target of SIZES) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-pcabench-'));
  const { bank } = openBank(home);
  // write throughput: measure the LAST 100 writes at each scale — isolates marginal cost
  // at ledger size rather than averaging away the scaling curve
  let written = 0;
  const writeOne = () => {
    bank.write({ content: `${CONTENT} #${written}`, importance: 400, category: 'preference', tags: ['bench'] });
    written++;
  };
  while (written < target - 100) writeOne();
  const t0 = performance.now();
  while (written < target) writeOne();
  const writeMs = (performance.now() - t0) / 100;
  report.write.push({ ledger_size: target, ms_per_write: Math.round(writeMs * 100) / 100, writes_per_sec: Math.round(1000 / writeMs) });

  // recall latency: scan() decrypts the ledger — the dominant read cost — then rank
  const entries = bank.scan();
  const queries = ['下午开会的时间偏好', '健身计划', '花生过敏'];
  const recallTimes = [];
  for (const q of queries) {
    const s0 = performance.now();
    rankForInput(entries, q, { topK: 5, nowMs: Date.now() });
    recallTimes.push(performance.now() - s0);
  }
  const scanTimes = [];
  for (let i = 0; i < 3; i++) {
    const s0 = performance.now();
    bank.scan();
    scanTimes.push(performance.now() - s0);
  }
  report.recall.push({
    ledger_size: target,
    scan_ms_mean: Math.round((scanTimes.reduce((a, b) => a + b) / 3) * 100) / 100,
    rank_ms_mean: Math.round((recallTimes.reduce((a, b) => a + b) / queries.length) * 100) / 100,
  });

  // sync: export full package then import into a fresh engine — the device-pair replication cost
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-pcabench-pkg-'));
  const e0 = performance.now();
  exportSyncPackage(bank.engine ?? openBank(home).engine, 'memory', 'bank', outDir, {});
  const exportMs = performance.now() - e0;
  const homeB = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-pcabench-b-'));
  const engineB = new LocalOfflineEngine({ homeDir: homeB, registry: memoryRegistry() });
  const i0 = performance.now();
  importSyncPackage(engineB, 'memory', 'bank', outDir);
  const importMs = performance.now() - i0;
  report.sync.push({ ledger_size: target, export_ms: Math.round(exportMs), import_ms: Math.round(importMs) });

  fs.rmSync(home, { recursive: true, force: true });
  fs.rmSync(homeB, { recursive: true, force: true });
  fs.rmSync(outDir, { recursive: true, force: true });
  if (!asJson) console.log(`size ${target} done`);
}

if (asJson) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log('\n=== PCA micro-bench ===');
  console.log('write throughput (marginal cost at scale):');
  for (const r of report.write) console.log(`  n=${r.ledger_size}: ${r.ms_per_write} ms/write (${r.writes_per_sec} writes/sec)`);
  console.log('read path:');
  for (const r of report.recall) console.log(`  n=${r.ledger_size}: scan ${r.scan_ms_mean} ms, rank ${r.rank_ms_mean} ms`);
  console.log('sync (full-package replication):');
  for (const r of report.sync) console.log(`  n=${r.ledger_size}: export ${r.export_ms} ms, import ${r.import_ms} ms`);
}

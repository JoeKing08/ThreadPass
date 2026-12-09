// probe: memory bank through existing sync-package machinery — what survives, what fail-closes
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LocalOfflineEngine } from '../dist/src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../dist/src/memory/bank.js';
import { memoryRegistry } from '../dist/src/memory/schema.js';
import { exportSyncPackage, importSyncPackage } from '../dist/src/profile/local-offline/sync-package.js';
import { rankForInput } from '../dist/src/memory/retrieval.js';

const homeA = fs.mkdtempSync(path.join(os.tmpdir(), 'memsync-a-'));
const homeB = fs.mkdtempSync(path.join(os.tmpdir(), 'memsync-b-'));
try {
  const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: memoryRegistry() });
  const bankA = new MemoryBank(engineA);
  const w = bankA.write({ content: '用户对花生过敏，严重可致休克', category: 'health', importance: 950, tags: ['allergy'] });
  console.log('A: written', w.memory_id);

  const exportDir = path.join(homeA, 'pkg');
  const report = exportSyncPackage(engineA, 'memory', 'bank', exportDir);
  console.log('A: exported, included txns:', report.included_txn_ids?.length ?? '?', 'excluded:', report.excluded?.length ?? 0);

  const engineB = new LocalOfflineEngine({ homeDir: homeB, registry: memoryRegistry() });
  const imp = importSyncPackage(engineB, 'memory', 'bank', exportDir);
  console.log('B: import status:', imp.status, imp.errors?.join(';') ?? '');

  const bankB = new MemoryBank(engineB);
  const scanned = bankB.scan();
  console.log('B: scan entries:', scanned.length);
  const ranked = rankForInput(scanned, '我能吃花生酱吗');
  console.log('B: injection hits:', ranked.length, '— expect 0 (keys did not transfer: fail-closed boundary)');
  const raw = bankB.read(w.memory_id);
  console.log('B: read direct:', raw === null ? 'null (undecryptable — confirmed boundary)' : 'DECRYPTED?!');
} finally {
  fs.rmSync(homeA, { recursive: true, force: true });
  fs.rmSync(homeB, { recursive: true, force: true });
}

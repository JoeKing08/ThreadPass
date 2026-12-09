/**
 * memory-cli — the operator-direct write channel.
 *
 * Verification-grade provenance means MCP/agent-mediated writes cap at owner_delegated
 * (800) once delegate-init has run — they can never ride the critical floor (850).
 * The floor-worthy channels are exactly two: this CLI, where the human types the fact
 * themselves (owner_self, cap 1000), and the confirmation ceremony (human_authority).
 *
 * Usage:
 *   node dist/src/memory/memory-cli.js write --home ~/.thp-memory --content "我对花生过敏，严重可致休克" --category health --importance 950 [--tags allergy,critical]
 *   node dist/src/memory/memory-cli.js update --home ~/.thp-memory --id mem_xx --content "..."
 *   node dist/src/memory/memory-cli.js forget --home ~/.thp-memory --id mem_xx --reason "..."
 *   node dist/src/memory/memory-cli.js list --home ~/.thp-memory [--query text]
 */

import path from 'node:path';
import os from 'node:os';
import { LocalOfflineEngine } from '../profile/local-offline/txn-engine.js';
import { MemoryBank } from './bank.js';
import { memoryRegistry } from './schema.js';

function arg(flag: string): string | undefined {
  const i = process.argv.indexOf(flag);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

function openBank(home: string): MemoryBank {
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  return new MemoryBank(engine);
}

const verb = process.argv[2];
const home = arg('--home') ?? path.join(os.homedir(), '.thp-memory');

try {
  const bank = openBank(home);
  if (verb === 'write') {
    const content = arg('--content');
    if (!content) throw new Error('--content required');
    const importance = Number(arg('--importance') ?? 500);
    const tags = (arg('--tags') ?? '').split(',').map((t) => t.trim()).filter(Boolean);
    const r = bank.write({
      content,
      category: arg('--category') ?? 'general',
      importance,
      tags,
      source: 'operator-cli',
    });
    process.stdout.write(`stored ${r.memory_id} — owner_self tier, floor-worthy (txn ${r.txn_id})\n`);
  } else if (verb === 'update') {
    const id = arg('--id');
    const content = arg('--content');
    if (!id || !content) throw new Error('--id and --content required');
    const r = bank.update(id, {
      content,
      importance: arg('--importance') ? Number(arg('--importance')) : undefined,
      category: arg('--category'),
      source: 'operator-cli',
    });
    process.stdout.write(`updated ${r.memory_id} -> revision ${r.revision} (owner_self tier)\n`);
  } else if (verb === 'forget') {
    const id = arg('--id');
    if (!id) throw new Error('--id required');
    const r = bank.forget(id, arg('--reason') ?? 'operator request');
    process.stdout.write(r.already_forgotten ? 'already forgotten — no-op\n' : `forgotten — key shredded, unrecoverable (txn ${r.txn_id})\n`);
  } else if (verb === 'list') {
    const query = arg('--query');
    const entries = bank.scan(query ? { text: query } : {});
    for (const e of entries.slice(0, 50)) {
      process.stdout.write(`${e.memory_id} [${e.category}, imp ${e.importance}, ${e.trust_tier ?? 'no-tier'}] ${(e.content ?? '').slice(0, 80)}\n`);
    }
    process.stdout.write(`(${entries.length} total)\n`);
  } else {
    process.stderr.write('verbs: write | update | forget | list\n');
    process.exit(1);
  }
} catch (err) {
  process.stderr.write(`memory-cli failed: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
}

/**
 * distill-shim — CLI entry wiring the distiller into host Stop/session-end hooks.
 *
 * Reads the hook payload from stdin (Claude Code Stop hook shape: JSON with
 * transcript_path), extracts the session tail, distills memory-worthy facts through
 * the configured LLM endpoint, dedup-checks, writes survivors.
 *
 * Cost gate honesty: with THP_MEMORY_DISTILL_URL unset the shim is a silent no-op —
 * a Stop hook must NEVER break or noise the host session it runs under.
 *
 * Claude Code settings.json wiring:
 *   "hooks": { "Stop": [{ "matcher": "", "hooks": [{ "type": "command",
 *     "command": "node <repo>/dist/src/memory/distill-shim.js --home ~/.thp-memory" }] }] }
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openMemoryBank } from './mcp-server.js';
import { distillTranscript, transcriptFromHookPayload } from './distiller.js';
import { loadDelegation } from './delegate-init.js';

export async function runDistillHook(homeDir: string, rawStdin: string): Promise<string> {
  if (!process.env.THP_MEMORY_DISTILL_URL) return ''; // cost gate: honest silence, zero side effects
  if (!fs.existsSync(homeDir)) return '';
  const transcript = transcriptFromHookPayload(rawStdin);
  if (!transcript) return '';
  const bank = openMemoryBank(homeDir);
  // verification-grade trust demotion when the operator ran delegate-init —
  // otherwise convention-level only (distilled tag), honestly documented
  const delegation = loadDelegation(homeDir) ?? undefined;
  const result = await distillTranscript(bank, transcript, delegation ? { delegation } : {});
  if (result.written.length === 0 && result.skipped_duplicates.length === 0) return '';
  // output is diagnostic only — Stop hook stdout does not enter model context
  return `distiller: ${result.written.length} written, ${result.skipped_duplicates.length} duplicates skipped, ${result.rejected.length} rejected`;
}

const invokedDirectly = process.argv[1]?.replace(/\\/g, '/').includes('memory/distill-shim');
if (invokedDirectly) {
  const homeIdx = process.argv.indexOf('--home');
  const home = homeIdx >= 0 ? process.argv[homeIdx + 1] : path.join(os.homedir(), '.thp-memory');
  let input = '';
  process.stdin.on('data', (c) => { input += c; });
  process.stdin.on('end', () => {
    void runDistillHook(home, input).then((out) => {
      if (out) process.stdout.write(`${out}\n`);
    }).catch(() => {
      // hook covenant: a Stop hook must NEVER break or noise the host session —
      // distillation failure is silent by design, the next session retries
    });
  });
}

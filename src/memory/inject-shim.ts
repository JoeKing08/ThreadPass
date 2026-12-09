/**
 * inject-shim — the host-side half of passive injection.
 *
 * memory_inject as an MCP tool still requires the model to call it (active recall in
 * disguise). True passive injection needs the *host* to retrieve before the model ever
 * sees the message. This shim is the glue: it reads a user prompt and prints the memory
 * context block to stdout — shaped for host hook mechanisms like Claude Code's
 * UserPromptSubmit hook, whose stdout is injected into the context automatically.
 *
 * Usage:
 *   node dist/src/memory/inject-shim.js --home <dir> "user prompt text"
 *   echo "prompt" | node dist/src/memory/inject-shim.js --home <dir>
 *
 * Claude Code settings.json wiring example:
 *   "hooks": { "UserPromptSubmit": [{ "hooks": [{ "type": "command",
 *     "command": "node /path/to/dist/src/memory/inject-shim.js --home ~/.thp-memory" }] }] }
 * (the shim reads the hook's JSON payload from stdin when no argv prompt is given)
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openMemoryContext, rankWithOptionalSemantic, collectCoordinationSection } from './mcp-server.js';
import { formatInjectionBlock } from './retrieval.js';

function extractPrompt(raw: string): string {
  // Claude Code UserPromptSubmit passes a JSON payload on stdin; accept plain text too
  try {
    const parsed = JSON.parse(raw) as { prompt?: string; user_prompt?: string };
    return parsed.prompt ?? parsed.user_prompt ?? raw;
  } catch {
    return raw;
  }
}

export async function injectForPromptAsync(homeDir: string, prompt: string): Promise<string> {
  if (!prompt.trim() || !fs.existsSync(homeDir)) return '';
  const ctx = openMemoryContext(homeDir);
  // deterministic coordination section (charter §12 F1): unconditional, even when the
  // prompt matches nothing associatively — coordination visibility never depends on recall luck
  const coordination = collectCoordinationSection(ctx.engine, ctx.scanSpaces);
  const { ranked, retrieval_path, degraded_reason } = await rankWithOptionalSemantic(ctx.bank, prompt, 5, homeDir, ctx.scanSpaces, ctx.engine);
  const block = formatInjectionBlock(ranked);
  const coordPrefix = coordination.length > 0 ? `${coordination}\n\n` : '';
  if (block.length === 0) return coordination;
  // same provenance discipline as the MCP path — recall quality state is explicit everywhere
  const provenance = `[memory recall path: ${retrieval_path}${degraded_reason ? ` — degraded: ${degraded_reason}` : ''}]`;
  return `${coordPrefix}${provenance}\n${block}`;
}

const invokedDirectly = process.argv[1]?.replace(/\\/g, '/').includes('memory/inject-shim');
if (invokedDirectly) {
  const homeIdx = process.argv.indexOf('--home');
  const home = homeIdx >= 0 ? process.argv[homeIdx + 1] : path.join(os.homedir(), '.thp-memory');
  const rest = process.argv.slice(2).filter((_, i) => i + 2 !== homeIdx && i + 2 !== homeIdx + 1);
  const direct = rest.join(' ');
  const finish = (raw: string) => {
    void injectForPromptAsync(home, extractPrompt(raw)).then((block) => {
      if (block) process.stdout.write(`${block}\n`);
    }).catch(() => {
      // hook covenant: injection failure must degrade to NO injection silently —
      // a UserPromptSubmit hook may never break the host session; missing memories
      // for one prompt beats a corrupted host (charter §11.5 invariant 3)
    });
  };
  if (direct.trim()) {
    finish(direct);
  } else {
    let raw = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => (raw += chunk));
    process.stdin.on('end', () => finish(raw));
  }
}

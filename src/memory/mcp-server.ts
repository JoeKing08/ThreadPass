/**
 * MCP server for the memory bank — the low-intrusion access face.
 *
 * stdio transport, newline-delimited JSON-RPC 2.0 (per MCP stdio spec). Zero runtime
 * dependencies: the protocol surface needed for tools is small and stable.
 *
 * Tools:
 *   memory_write   — append a memory (kind/content/importance/tags)
 *   memory_update  — replace a memory (supersedes chain, predecessor tombstoned)
 *   memory_delete  — logical delete (tombstone, chain intact)
 *   memory_forget  — cryptographic erasure (per-entry key shredded)
 *   memory_recall  — active recall: ranked memories for a query string
 *   memory_inject  — passive injection: the context block for a user input.
 *                    This is the scaffolding hook: a host shim (or the client itself)
 *                    calls memory_inject on each user message and prepends the result.
 *
 * Usage: node dist/memory/mcp-server.js [--home <memory-home-dir>]
 */

import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { FileMemoryStore } from './store.js';
import { formatInjectionBlock, rankForInput } from './retrieval.js';
import type { MemoryKind } from './types.js';

const PROTOCOL_VERSION = '2024-11-05';

interface JsonRpcRequest {
  readonly jsonrpc: '2.0';
  readonly id?: number | string;
  readonly method: string;
  readonly params?: Record<string, unknown>;
}

function defaultHome(): string {
  return path.join(os.homedir(), '.thp-memory');
}

const TOOLS = [
  {
    name: 'memory_write',
    description: 'Store a detailed long-term memory. Use for durable facts, preferences, events, standing instructions or corrections. Memory is lossless — write the full detail, do not pre-summarize.',
    inputSchema: {
      type: 'object',
      properties: {
        kind: { type: 'string', enum: ['fact', 'preference', 'event', 'instruction', 'correction'] },
        content: { type: 'string', description: 'Full detailed content — never lossy-compressed' },
        importance: { type: 'number', description: '0..1 — how critical is this when relevant (allergy=0.95, lunch preference=0.3)' },
        tags: { type: 'array', items: { type: 'string' } },
      },
      required: ['kind', 'content'],
    },
  },
  {
    name: 'memory_update',
    description: 'Update an existing memory by writing its successor. The predecessor is tombstoned and the chain is preserved.',
    inputSchema: {
      type: 'object',
      properties: {
        memory_id: { type: 'string' },
        kind: { type: 'string', enum: ['fact', 'preference', 'event', 'instruction', 'correction'] },
        content: { type: 'string' },
        importance: { type: 'number' },
        tags: { type: 'array', items: { type: 'string' } },
      },
      required: ['memory_id', 'kind', 'content'],
    },
  },
  {
    name: 'memory_delete',
    description: 'Logically delete a memory (tombstone): it leaves recall but the chain of record survives.',
    inputSchema: { type: 'object', properties: { memory_id: { type: 'string' }, reason: { type: 'string' } }, required: ['memory_id'] },
  },
  {
    name: 'memory_forget',
    description: 'Cryptographically erase a memory: its key is shredded and content becomes unrecoverable. For privacy/compliance erasure — irreversible.',
    inputSchema: { type: 'object', properties: { memory_id: { type: 'string' } }, required: ['memory_id'] },
  },
  {
    name: 'memory_recall',
    description: 'Actively search memories relevant to a query. Prefer memory_inject for input-triggered passive recall.',
    inputSchema: {
      type: 'object',
      properties: { query: { type: 'string' }, top_k: { type: 'number' } },
      required: ['query'],
    },
  },
  {
    name: 'memory_inject',
    description: 'Passive injection: given a user message, returns the memory context block that should precede it. Call this on every user input — relevance judgement happens here, not in the model.',
    inputSchema: {
      type: 'object',
      properties: { input: { type: 'string' }, top_k: { type: 'number' } },
      required: ['input'],
    },
  },
];

function textResult(text: string): { content: Array<{ type: 'text'; text: string }> } {
  return { content: [{ type: 'text', text }] };
}

export function createMemoryMcpHandler(store: FileMemoryStore) {
  return function handleToolCall(name: string, args: Record<string, unknown>): { content: Array<{ type: 'text'; text: string }>; isError?: boolean } {
    switch (name) {
      case 'memory_write': {
        const entry = store.write({
          kind: args.kind as MemoryKind,
          content: String(args.content ?? ''),
          importance: typeof args.importance === 'number' ? args.importance : undefined,
          tags: Array.isArray(args.tags) ? (args.tags as string[]) : undefined,
          source: { actor: 'mcp-client' },
        });
        return textResult(`stored ${entry.memory_id} (kind=${entry.kind}, importance=${entry.importance})`);
      }
      case 'memory_update': {
        const predecessor = String(args.memory_id ?? '');
        if (!store.read(predecessor)) return { ...textResult(`no such memory: ${predecessor}`), isError: true };
        const entry = store.write({
          kind: args.kind as MemoryKind,
          content: String(args.content ?? ''),
          importance: typeof args.importance === 'number' ? args.importance : undefined,
          tags: Array.isArray(args.tags) ? (args.tags as string[]) : undefined,
          source: { actor: 'mcp-client' },
          supersedes: predecessor,
        });
        return textResult(`updated ${predecessor} -> ${entry.memory_id}`);
      }
      case 'memory_delete': {
        const ok = store.delete(String(args.memory_id ?? ''), typeof args.reason === 'string' ? args.reason : undefined);
        return ok ? textResult('tombstoned') : { ...textResult('no such live memory'), isError: true };
      }
      case 'memory_forget': {
        const ok = store.forget(String(args.memory_id ?? ''));
        return ok ? textResult('forgotten — key shredded, content unrecoverable') : { ...textResult('no such memory key'), isError: true };
      }
      case 'memory_recall': {
        const ranked = rankForInput(store.scanLive(), String(args.query ?? ''), { topK: typeof args.top_k === 'number' ? args.top_k : 5 });
        if (ranked.length === 0) return textResult('no relevant memories');
        return textResult(
          ranked.map((r) => `${r.entry.memory_id} [${r.entry.kind}, score ${r.score.toFixed(3)}] ${r.entry.content}`).join('\n'),
        );
      }
      case 'memory_inject': {
        const ranked = rankForInput(store.scanLive(), String(args.input ?? ''), { topK: typeof args.top_k === 'number' ? args.top_k : 5 });
        const block = formatInjectionBlock(ranked);
        return textResult(block.length > 0 ? block : '');
      }
      default:
        return { ...textResult(`unknown tool: ${name}`), isError: true };
    }
  };
}

export function serveMemoryMcp(homeDir: string): void {
  const store = new FileMemoryStore(homeDir);
  const handleToolCall = createMemoryMcpHandler(store);
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  const send = (msg: unknown) => process.stdout.write(`${JSON.stringify(msg)}\n`);

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let req: JsonRpcRequest;
    try {
      req = JSON.parse(trimmed) as JsonRpcRequest;
    } catch {
      send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } });
      return;
    }
    const id = req.id;
    if (req.method === 'initialize') {
      send({
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: { name: 'thp-memory', version: '0.1.0' },
        },
      });
      return;
    }
    if (req.method === 'tools/list') {
      send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
      return;
    }
    if (req.method === 'tools/call') {
      const params = (req.params ?? {}) as { name?: string; arguments?: Record<string, unknown> };
      const result = handleToolCall(String(params.name ?? ''), params.arguments ?? {});
      send({ jsonrpc: '2.0', id, ...(result.isError ? { result: { ...result, isError: true } } : { result }) });
      return;
    }
    if (req.method.startsWith('notifications/')) return; // notifications need no reply
    if (id !== undefined) {
      send({ jsonrpc: '2.0', id, error: { code: -32601, message: `method not found: ${req.method}` } });
    }
  });
}

const invokedDirectly = process.argv[1]?.replace(/\\/g, '/').includes('memory/mcp-server');
if (invokedDirectly) {
  const homeIdx = process.argv.indexOf('--home');
  const home = homeIdx >= 0 ? process.argv[homeIdx + 1] : defaultHome();
  serveMemoryMcp(home);
}

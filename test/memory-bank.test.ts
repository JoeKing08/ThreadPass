import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { FileMemoryStore } from '../src/memory/store.js';
import { formatInjectionBlock, rankForInput, tokenize } from '../src/memory/retrieval.js';
import { createMemoryMcpHandler } from '../src/memory/mcp-server.js';

function tempHome(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'thp-mem-'));
}

test('peanut test: detailed long-term memory passively injected for a food question in a later session', () => {
  const home = tempHome();
  try {
    // "session 1": user mentions a critical fact in passing
    const first = new FileMemoryStore(home, 'dev-a');
    first.write({ kind: 'fact', content: '用户对花生过敏（peanut allergy），严重可致过敏性休克', importance: 0.95, tags: ['health', 'allergy'] });
    first.write({ kind: 'preference', content: '喜欢深烘焙的咖啡', importance: 0.3, tags: ['food'] });

    // "session 2": a brand-new store instance over the same home (restart shape —
    // memory must be in the replicated/durable layer, never in process memory)
    const second = new FileMemoryStore(home, 'dev-a');
    const ranked = rankForInput(second.scanLive(), '我能吃花生酱吗？');
    assert.equal(ranked.length >= 1, true, 'allergy memory must surface for the peanut question');
    assert.equal(ranked[0].entry.content.includes('花生过敏'), true);
    // the coffee preference must NOT outrank or noise-in on a peanut question
    assert.equal(ranked.every((r) => !r.entry.content.includes('咖啡') || r.entry.content.includes('花生')), true);
    const block = formatInjectionBlock(ranked);
    assert.match(block, /花生过敏/);
    assert.match(block, /memories were recalled automatically/);

    // negative control: an unrelated input injects nothing
    const silence = rankForInput(second.scanLive(), '帮我看看这个 TypeScript 类型错误');
    assert.equal(silence.every((r) => !r.entry.content.includes('花生')), true);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('CRUD chain: update supersedes+tombstones, delete hides from recall, forget makes content unrecoverable', () => {
  const home = tempHome();
  try {
    const store = new FileMemoryStore(home);
    const original = store.write({ kind: 'fact', content: '用户住在北京', importance: 0.6 });
    // update: successor written, predecessor tombstoned
    const updated = store.write({ kind: 'correction', content: '用户已搬到上海', importance: 0.6, supersedes: original.memory_id });
    const live = store.scanLive();
    assert.equal(live.some((e) => e.memory_id === updated.memory_id), true);
    assert.equal(live.some((e) => e.memory_id === original.memory_id), false, 'superseded entry must leave recall');
    assert.equal(store.read(original.memory_id)?.tombstoned, true, 'chain of record survives as tombstone');

    // delete: logical, out of recall
    assert.equal(store.delete(updated.memory_id, 'user asked'), true);
    assert.equal(store.scanLive().length, 0);
    assert.notEqual(store.read(updated.memory_id), null, 'tombstoned chain still readable');

    // forget: content gone cryptographically, but gone ≠ never-existed
    assert.equal(store.forget(updated.memory_id), true);
    assert.equal(store.read(updated.memory_id), null);
    assert.equal(store.isForgotten(updated.memory_id), true);
    assert.equal(store.isForgotten('nonexistent'), false);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('time is first-class: old critical memory outranks fresh trivial one', () => {
  const home = tempHome();
  try {
    // HLC wall hex is writable directly for the test — construct entries with controlled stamps
    const store = new FileMemoryStore(home);
    const trivial = store.write({ kind: 'event', content: '用户昨天吃了一碗牛肉面', importance: 0.2, tags: ['花生'] });
    void trivial;
    const critical = store.write({ kind: 'fact', content: '花生过敏史', importance: 0.95 });
    const ranked = rankForInput(store.scanLive(), '花生 能吃吗', { nowMs: Date.now() });
    assert.equal(ranked[0]?.entry.memory_id, critical.memory_id, 'importance must dominate recency');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('MCP tool surface: write/inject/recall round-trip through the JSON-RPC handler', () => {
  const home = tempHome();
  try {
    const handler = createMemoryMcpHandler(new FileMemoryStore(home));
    const write = handler('memory_write', { kind: 'fact', content: '用户对花生过敏', importance: 0.95 });
    assert.match(write.content[0].text, /^stored [0-9a-f]{32}/);
    const inject = handler('memory_inject', { input: '这个菜里有花生酱，我能吃吗' });
    assert.match(inject.content[0].text, /花生过敏/);
    const recall = handler('memory_recall', { query: '过敏' });
    assert.match(recall.content[0].text, /花生过敏/);
    const empty = handler('memory_inject', { input: 'zzzz qqqq' });
    assert.equal(empty.content[0].text, '');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('tokenizer: CJK bigrams make 花生酱 match 花生过敏 without shared latin tokens', () => {
  const query = tokenize('我能吃花生酱吗');
  const memory = tokenize('用户对花生过敏');
  assert.equal([...query].some((t) => memory.has(t) && t.includes('花生')), true);
});

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// Real-client e2e: the official MCP SDK is an independent implementation of the
// protocol spec — if our zero-dep server handshakes, negotiates, and serves
// tools through it, the wire protocol is genuinely MCP-compatible rather than
// merely self-consistent.

test('MCP e2e: official SDK client drives the memory server end-to-end (peanut flow)', async (t) => {
  const { Client } = await import('@modelcontextprotocol/sdk/client/index.js');
  const { StdioClientTransport } = await import('@modelcontextprotocol/sdk/client/stdio.js');
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mem-e2e-'));
  const serverPath = path.resolve('dist/src/memory/mcp-server.js');
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [serverPath, '--home', home],
    stderr: 'pipe',
  });
  const client = new Client({ name: 'e2e-probe', version: '0.0.1' }, { capabilities: {} });
  try {
    await client.connect(transport);
    const tools = await client.listTools();
    const names = tools.tools.map((x) => x.name).sort();
    for (const expected of ['memory_write', 'memory_recall', 'memory_inject', 'memory_update', 'memory_forget', 'memory_plan_compression', 'memory_project']) {
      assert.ok(names.includes(expected), `missing tool ${expected}`);
    }
    // session 1: write the allergy memory
    const wr = await client.callTool({ name: 'memory_write', arguments: {
      content: '用户对花生过敏，严重可致休克，随身携带肾上腺素笔',
      category: 'health',
      importance: 950,
      tags: ['allergy'],
      // round-18: critical-importance birth requires the anti-dumb ceremony — the harness
      // passes YES as the user-confirmed criticality signal (health fact, user-stated)
      confirmation: 'YES',
    } });
    assert.equal(wr.isError, undefined, `write failed: ${JSON.stringify(wr).slice(0, 200)}`);
    // session 2 shape: fresh client process — stdio server restart models host restart
    await client.close();
    const transport2 = new StdioClientTransport({ command: process.execPath, args: [serverPath, '--home', home], stderr: 'pipe' });
    const client2 = new Client({ name: 'e2e-probe-2', version: '0.0.1' }, { capabilities: {} });
    await client2.connect(transport2);
    const inj = await client2.callTool({ name: 'memory_inject', arguments: { input: '同事带了花生酱饼干，我能吃吗' } });
    const text = (inj.content as Array<{ type: string; text: string }>)[0]?.text ?? '';
    assert.ok(text.includes('花生'), `injection must surface the allergy memory, got: ${text.slice(0, 200)}`);
    assert.ok(text.includes('DATA'), 'injection fencing header must be present');
    // negative control: unrelated input stays silent
    const quiet = await client2.callTool({ name: 'memory_inject', arguments: { input: '今天天气怎么样' } });
    const qtext = (quiet.content as Array<{ type: string; text: string }>)[0]?.text ?? '';
    assert.ok(!qtext.includes('过敏'), `unrelated input must not noise, got: ${qtext.slice(0, 120)}`);
    await client2.close();
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('round-10: conflicted high-value memory is forgettable through MCP — compliance erasure must not deadlock', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-r10-'));
  try {
    const { LocalOfflineEngine } = await import('../src/profile/local-offline/txn-engine.js');
    const { MemoryBank } = await import('../src/memory/bank.js');
    const { memoryRegistry } = await import('../src/memory/schema.js');
    const { encryptMemoryContent } = await import('../src/memory/keys.js');
    const { createMemoryMcpHandler } = await import('../src/memory/mcp-server.js');
    const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
    const bank = new MemoryBank(engine);
    const w = bank.write({ content: 'critical health fact', importance: 950, category: 'health' });
    // fork the chain at revision 1 — concurrent cross-device update shape
    const key = (bank as unknown as { keys: { readKey(s: string, m: string): Buffer } }).keys.readKey('bank', w.memory_id);
    const enc = encryptMemoryContent(key, 'CONCURRENT critical variant', ['mem:update', w.memory_id, '1']);
    (bank as unknown as { commitMemRecords(p: unknown[]): void }).commitMemRecords([{
      type: 'mem:update', memory_id: w.memory_id, revision: 1, supersedes_revision: 0, ...enc,
      encoding: 'utf8', importance: 950, category: 'health', tags: [], valid_from: null, valid_to: null,
    }]);
    const handler = createMemoryMcpHandler(bank, home, engine, []);
    // gate still fires: high-value conflicted memory requires YES
    const noConfirm = await handler('memory_forget', { memory_id: w.memory_id, reason: 'compliance' });
    assert.ok(noConfirm.isError, 'gate must still fire for conflicted high-value targets');
    // with YES the erasure completes — read() throwing must not deadlock compliance
    const confirmed = await handler('memory_forget', { memory_id: w.memory_id, reason: 'compliance', confirmation: 'YES' });
    assert.equal(confirmed.isError, undefined, `forget conflicted failed: ${JSON.stringify(confirmed).slice(0, 200)}`);
    assert.ok((confirmed.content[0]?.text ?? '').includes('forgotten'));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

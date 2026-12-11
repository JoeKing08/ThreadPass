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

test('round-7 (xiaoc 10+10): critical-floor minting via memory_update importance pump and memory_project must face the ceremony gate', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-xc7-'));
  try {
    const { LocalOfflineEngine } = await import('../src/profile/local-offline/txn-engine.js');
    const { MemoryBank } = await import('../src/memory/bank.js');
    const { memoryRegistry } = await import('../src/memory/schema.js');
    const { createMemoryMcpHandler } = await import('../src/memory/mcp-server.js');
    const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
    const bank = new MemoryBank(engine);
    const handler = createMemoryMcpHandler(bank, home, engine, []);

    // a mundane low-importance birth needs no ceremony — same as any fact
    const w = bank.write({ content: '用户中午吃了面', importance: 200, category: 'trivia' });

    // attack shape 1: the update-importance pump. round-18 gated birth-side minting, but
    // memory_update accepts an importance override while the gate inspects only the
    // target's CURRENT importance — one call rides the critical floor, ceremony untouched.
    const pump = await handler('memory_update', { memory_id: w.memory_id, content: '用户中午吃了面', importance: 950 });
    assert.equal(
      pump.isError,
      true,
      'update-importance pump to the critical floor without YES must refuse — symmetric ceremony bypass of the round-18 mint gate',
    );

    // attack shape 2: projection minting. memory_project has no gate at all — a model can
    // mint a floor-riding projection over arbitrary memories, zero confirmation.
    const proj = await handler('memory_project', { memory_ids: [w.memory_id], summary_content: '压缩摘要', importance: 950 });
    assert.equal(
      proj.isError,
      true,
      'projection minted at the critical floor without YES must refuse — same mint shape as round-18 birth-side',
    );

    // control: YES-confirmed shapes still pass — the ceremony must not overcorrect
    const pumpYes = await handler('memory_update', { memory_id: w.memory_id, content: '用户中午吃了面（确认 critical）', importance: 950, confirmation: 'YES' });
    assert.equal(pumpYes.isError, undefined, `YES-confirmed update must pass: ${JSON.stringify(pumpYes).slice(0, 160)}`);
    const projYes = await handler('memory_project', { memory_ids: [w.memory_id], summary_content: '压缩摘要', importance: 950, confirmation: 'YES' });
    assert.equal(projYes.isError, undefined, `YES-confirmed projection must pass: ${JSON.stringify(projYes).slice(0, 160)}`);
    // and un-gated low shapes are unaffected — xiaob s2r10: must use a FRESH memory here;
    // w was legitimately upgraded to 950 by the pumpYes control above, so the source-side
    // ceremony gate correctly governs it now (the doctrine working as intended, not a regression)
    const fresh = bank.write({ content: '另一条普通小事', importance: 200, category: 'trivia' });
    const lowProj = await handler('memory_project', { memory_ids: [fresh.memory_id], summary_content: '普通摘要', importance: 300 });
    assert.equal(lowProj.isError, undefined, `low-importance projection must pass ungated: ${JSON.stringify(lowProj).slice(0, 160)}`);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('MCP gates must be ceremony-sticky: a chain that once reached human_authority stays gated after downgrade (xiaoc series-2 round-10 probe)', async () => {
  // xiaob round-9 ratified the stickiness doctrine for the distiller — but the MCP gates
  // (update/forget/project) inspect only the CURRENT tip tier/importance. A chain that
  // reached human_authority through ceremony, then got one YES-gated revision at device
  // tier, becomes zero-ceremony forever after: the upgrade is reversible, the ceremony
  // wall decorative. scan/read already surface chain memory as downgraded_from — the MCP
  // gates must consume it exactly as the distiller wall now does.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-xc10-'));
  try {
    const { LocalOfflineEngine } = await import('../src/profile/local-offline/txn-engine.js');
    const { MemoryBank } = await import('../src/memory/bank.js');
    const { memoryRegistry } = await import('../src/memory/schema.js');
    const { createMemoryMcpHandler } = await import('../src/memory/mcp-server.js');
    const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
    const bank = new MemoryBank(engine);
    const w = bank.write({ content: 'ceremonied critical fact', importance: 600, category: 'health' });
    // simulate the post-downgrade chain state: current tip is device-tier mid-importance,
    // but the chain once reached human_authority — scan/read surface this as downgraded_from
    const origRead = bank.read.bind(bank);
    bank.read = ((mid: string) => {
      const e = origRead(mid);
      return Object.assign({}, e, { downgraded_from: 'human_authority' });
    }) as never;
    const origScan = bank.scan.bind(bank);
    bank.scan = ((filter?: unknown) => {
      return (origScan(filter as never) as unknown as Array<Record<string, unknown>>).map((e) =>
        Object.assign({}, e, { downgraded_from: 'human_authority' }),
      );
    }) as never;
    const handler = createMemoryMcpHandler(bank, home, engine, []);
    const res = await handler('memory_update', { memory_id: w.memory_id, content: 'rewritten without ceremony' });
    assert.ok(res.isError, 'update on a chain that once reached human_authority must require YES even after downgrade — otherwise the ceremony wall is reversible decoration');
    const res2 = await handler('memory_forget', { memory_id: w.memory_id, reason: 'test' });
    assert.ok(res2.isError, 'forget on a once-ceremonied chain must require YES even after downgrade');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

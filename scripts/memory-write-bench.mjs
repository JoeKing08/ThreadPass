/**
 * Write-side bench (P5): measures the distillation PIPELINE, not retrieval ranking —
 * the measurement surface P4c introduced. A scripted multi-session transcript stream
 * feeds the production distillTranscript; the mock extraction endpoint honestly
 * simulates an LLM that can only act on memories it can SEE in the prompt context
 * (close/update target ids are extracted from the prompt itself — never oracle-known).
 *
 * Metrics:
 *   context-hit rate — how often the memory needing close/update actually appeared
 *     in the retrieved augmentation context (the P4c mechanism itself)
 *   stale-injection  — closed/superseded facts still surfacing in final recall
 *   current-hit      — current-state facts surfacing in final recall
 *
 * Run: node scripts/memory-write-bench.mjs  (requires npm run build first)
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { MemoryBank } from '../dist/src/memory/bank.js';
import { LocalOfflineEngine } from '../dist/src/profile/local-offline/txn-engine.js';
import { memoryRegistry } from '../dist/src/memory/schema.js';
import { distillTranscript } from '../dist/src/memory/distiller.js';
import { rankForInput } from '../dist/src/memory/retrieval.js';

// ---- extraction scripts: each session returns candidates; close/update target ids are
// discovered by scanning the prompt's EXISTING MEMORIES section — the mock is blind to
// anything the retrieval augmentation did not surface, exactly like a real LLM ----
function idOfVisible(prompt, contentSubstr) {
  // context lines look like "- mem_xxx: <content>"
  const lines = prompt.split('\n').filter((l) => l.startsWith('- mem_') && l.includes(contentSubstr));
  if (lines.length === 0) return null;
  const m = lines[0].match(/^- (mem_[a-z0-9]+):/);
  return m ? m[1] : null;
}

const sessions = [
  {
    id: 's1', transcript: 'user: 我住校内宿舍7号楼，室友是李羽凡\nassistant: 记下了',
    extract: () => [{ action: 'add', content: '用户住校内宿舍7号楼，室友是李羽凡', category: 'life', importance: 500, tags: [], entities: ['李羽凡'] }],
  },
  {
    id: 's2', transcript: 'user: 我超爱浓缩咖啡每天早上一杯\nassistant: 好',
    extract: () => [{ action: 'add', content: '用户喜欢浓缩咖啡，每天早上一杯', category: 'preference', importance: 400, tags: [], entities: ['浓缩咖啡'] }],
  },
  {
    id: 's3', transcript: 'user: 我开始健身了每周二周四晚上\nassistant: 加油',
    extract: () => [{ action: 'add', content: '用户每周二周四晚上健身', category: 'habit', importance: 400, tags: [], entities: ['健身'] }],
  },
  {
    id: 's4', transcript: 'user: 我搬家了住校外单间公寓，宿舍那边退了\nassistant: 恭喜',
    extract: (prompt) => {
      const out = [{ action: 'add', content: '用户搬到校外单间公寓独住', category: 'life', importance: 600, tags: [], entities: ['单间公寓'] }];
      const dormId = idOfVisible(prompt, '宿舍');
      if (dormId) out.push({ action: 'close', target_id: dormId });
      return out;
    },
    needsContext: '宿舍',
  },
  {
    id: 's5', transcript: 'user: 浓缩咖啡加奶之后胃胀，我还是喝回美式了\nassistant: 了解',
    extract: (prompt) => {
      const espressoId = idOfVisible(prompt, '浓缩咖啡');
      if (espressoId) return [{ action: 'update', target_id: espressoId, content: '用户喝回美式咖啡，浓缩加奶会胃胀', category: 'preference', importance: 400, tags: [], entities: ['美式咖啡'] }];
      return [{ action: 'add', content: '用户喝回美式咖啡，浓缩加奶会胃胀', category: 'preference', importance: 400, tags: [], entities: ['美式咖啡'] }];
    },
    needsContext: '浓缩咖啡',
  },
  {
    id: 's6', transcript: 'user: 期末周太忙健身先暂停了\nassistant: 理解',
    extract: (prompt) => {
      const gymId = idOfVisible(prompt, '健身');
      if (gymId) return [{ action: 'close', target_id: gymId }];
      return [];
    },
    needsContext: '健身',
  },
];

// NOTE on interpretation: current-hit measures lexical recall of the new state — misses here
// are the known coverage-dilution/semantic-gap shape (short Chinese queries tokenize into
// mostly-unmatched unigrams, diluting coverage below minScore; documented retrieval-side
// boundary, answered by the P3 semantic channel, NOT by the write side). The write-side
// correctness signal is stale-free: facts the pipeline closed must never resurface.
const finalQueries = [
  { id: 'wq1', query: '我现在住哪儿', currentSubstr: '校外单间', staleSubstr: '宿舍7号楼' },
  { id: 'wq2', query: '我喜欢喝什么咖啡', currentSubstr: '美式', staleSubstr: null },
  // gym was closed with no successor fact — silence is the CORRECT terminal state; only staleness scored
  { id: 'wq3', query: '我周二晚上有安排吗', currentSubstr: null, staleSubstr: '每周二周四晚上健身' },
];

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-writebench-'));
const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
const bank = new MemoryBank(engine);

let sessionIdx = 0;
let promptSeen = '';
const srv = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    // the prompt lives inside the JSON body with escaped newlines — extract the real text,
    // the mock LLM sees decoded content exactly like a real one
    let promptText = body;
    try { promptText = JSON.parse(body).messages?.[0]?.content ?? body; } catch { /* fall through */ }
    promptSeen = promptText;
    const session = sessions[sessionIdx];
    const candidates = session ? session.extract(promptText) : [];
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ choices: [{ message: { content: JSON.stringify(candidates) } }] }));
  });
});
await new Promise((r) => srv.listen(0, '127.0.0.1', r));
process.env.THP_MEMORY_DISTILL_URL = `http://127.0.0.1:${srv.address().port}/v1/chat/completions`;

let contextHits = 0, contextNeeded = 0;
for (const session of sessions) {
  sessionIdx = sessions.indexOf(session);
  await distillTranscript(bank, session.transcript);
  if (session.needsContext) {
    contextNeeded++;
    // was the needed memory visible in the prompt the mock just saw?
    if (promptSeen.includes(session.needsContext) && promptSeen.includes('- mem_')) contextHits++;
  }
}
srv.close();
srv.closeAllConnections?.();
delete process.env.THP_MEMORY_DISTILL_URL;

// measure final recall state
let currentHit = 0, staleFree = 0, staleTotal = 0, total = 0;
const detail = [];
for (const q of finalQueries) {
  const ranked = rankForInput(bank.scan({}), q.query, { topK: 5 });
  const contents = ranked.map((r) => r.entry.content ?? '');
  total++;
  const hitCurrent = q.currentSubstr ? contents.some((c) => c.includes(q.currentSubstr)) : true;
  if (hitCurrent) currentHit++;
  let staleOk = true;
  if (q.staleSubstr) {
    staleTotal++;
    if (contents.some((c) => c.includes(q.staleSubstr))) staleOk = false; else staleFree++;
  }
  detail.push(`${hitCurrent ? 'HIT' : 'MISS'} ${q.id} stale-free=${staleOk} top=[${contents.map((c) => c.slice(0, 18)).join(' | ')}]`);
}

console.log(`WRITE-BENCH  context-hit=${contextHits}/${contextNeeded} current-hit=${currentHit}/${total} stale-free=${staleFree}/${staleTotal}`);
for (const line of detail) console.log(' ', line);
fs.rmSync(home, { recursive: true, force: true });

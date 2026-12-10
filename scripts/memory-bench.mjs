/**
 * memory-bench — retrieval quality benchmark harness (P1 of the recall-parity mission).
 *
 * LOCOMO-shaped evaluation over test/fixtures/recall-bench.json: four question types
 * (single-hop / multi-hop / temporal / knowledge-update), graded against the injection
 * path that production uses — rankForInput, the same pure function the inject-shim and
 * the MCP server consume. No LLM, no network: retrieval quality is measured, not vibed.
 *
 * Metrics per question type and overall:
 *   hit@k        — fraction of questions with ANY gold memory inside the top-k ranking
 *   chain-cover  — mean fraction of gold ids found in top-k (multi-hop chains need all links)
 *   mrr          — mean reciprocal rank of the first gold hit (0 when absent)
 *   noise        — mean non-gold entries inside the top-k (injection pollution budget)
 *
 * Usage: node scripts/memory-bench.mjs [--k 5] [--json] [--verbose]
 * Exit code 1 when hit@k regresses below the recorded baseline file (if present).
 */
import fs from 'node:fs';
import path from 'node:path';
import url from 'node:url';
import { rankForInput } from '../dist/src/memory/retrieval.js';

const here = path.dirname(url.fileURLToPath(import.meta.url));
const fixturePath = path.join(here, '..', 'test', 'fixtures', 'recall-bench.json');
const baselinePath = path.join(here, '..', 'test', 'fixtures', 'recall-bench-baseline.json');

const args = process.argv.slice(2);
const optK = args.includes('--k') ? Number(args[args.indexOf('--k') + 1]) : 5;
const asJson = args.includes('--json');
const verbose = args.includes('--verbose');
const writeBaseline = args.includes('--write-baseline');

const fixture = JSON.parse(fs.readFileSync(fixturePath, 'utf8'));
const nowMs = Date.parse(fixture.meta.now);

// deployment-realistic tier stamping: in a single-owner deployment the bulk of memories
// derive owner_self — the benchmark measures retrieval, not the trust machinery, so the
// annotation is a fixed honest input rather than a variable
const entries = fixture.memories.map((m) => ({
  trust_tier: 'owner_self',
  superseded: false,
  valid_from: null,
  valid_to: null,
  ...m,
  tags: m.tags ?? [],
}));

const results = [];
for (const q of fixture.questions) {
  const benchOpts = { topK: optK, nowMs };
  if (process.env.BENCH_NO_IDF) benchOpts.useIdf = false;
  if (process.env.BENCH_NO_MMR) benchOpts.useMmr = false;
  const ranked = rankForInput(entries, q.query, benchOpts);
  const ids = ranked.map((r) => r.entry.memory_id);
  const goldHits = q.gold.filter((g) => ids.includes(g));
  const firstGoldRank = Math.min(...q.gold.map((g) => (ids.includes(g) ? ids.indexOf(g) + 1 : Infinity)));
  const hit = goldHits.length > 0 ? 1 : 0;
  const cover = q.gold.length > 0 ? goldHits.length / q.gold.length : 0;
  const mrr = Number.isFinite(firstGoldRank) ? 1 / firstGoldRank : 0;
  const noise = ids.filter((id) => !q.gold.includes(id)).length;
  results.push({ id: q.id, type: q.type, hit, cover, mrr, noise, ids, goldHits });
}

const types = [...new Set(fixture.questions.map((q) => q.type))];
const summarize = (rows) => ({
  n: rows.length,
  hit_at_k: rows.reduce((a, r) => a + r.hit, 0) / rows.length,
  chain_cover: rows.reduce((a, r) => a + r.cover, 0) / rows.length,
  mrr: rows.reduce((a, r) => a + r.mrr, 0) / rows.length,
  noise: rows.reduce((a, r) => a + r.noise, 0) / rows.length,
});
const report = {
  k: optK,
  overall: summarize(results),
  by_type: Object.fromEntries(types.map((t) => [t, summarize(results.filter((r) => r.type === t))])),
};

if (asJson) {
  console.log(JSON.stringify({ ...report, results }, null, 2));
} else {
  const fmt = (s) => `hit@${optK}=${(s.hit_at_k * 100).toFixed(1)}% cover=${(s.chain_cover * 100).toFixed(1)}% mrr=${s.mrr.toFixed(2)} noise=${s.noise.toFixed(1)} n=${s.n}`;
  console.log(`OVERALL  ${fmt(report.overall)}`);
  for (const t of types) console.log(`${t.padEnd(16)} ${fmt(report.by_type[t])}`);
  if (verbose) {
    for (const r of results) {
      const mark = r.hit ? 'HIT ' : 'MISS';
      console.log(`  ${mark} ${r.id.padEnd(4)} gold-in-rank=[${r.goldHits.join(',')}] top=[${r.ids.join(',')}]`);
    }
  }
}

if (writeBaseline) {
  fs.writeFileSync(baselinePath, JSON.stringify({ ...report, recorded_at: new Date().toISOString() }, null, 2));
  console.log('baseline written to', baselinePath);
}

if (fs.existsSync(baselinePath) && !writeBaseline) {
  const baseline = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
  const cur = report.overall.hit_at_k;
  const base = baseline.overall.hit_at_k;
  if (cur < base - 1e-9) {
    console.error(`REGRESSION: hit@${optK} ${(cur * 100).toFixed(1)}% below baseline ${(base * 100).toFixed(1)}%`);
    process.exit(1);
  }
}

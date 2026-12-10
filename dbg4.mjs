import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ThreadPassService } from './dist/test/fixtures/harness/threadpass/shell/service.js';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-eperm-repro-'));
const svc = new ThreadPassService({ homeDir: home });
const init = svc.initThread({ projectId: 'proj_fc', threadId: 'thr_fc' });
const store = svc.engine.openStore('proj_fc', 'thr_fc');
const head = store.getLineage(init.main_stream_id).head_anchor_id;
store.close();
const committed = svc.engine.executeTransaction('proj_fc', {
  space_id: 'thr_fc',
  affected_lineages: [{
    lineage_id: init.main_stream_id,
    expected_parent_head: head,
    anchor: {
      anchor_id: 'anc_contract_base',
      space_id: 'thr_fc',
      lineage_id: init.main_stream_id,
      parents: [head],
      workspace_manifest: {},
      summary: 'x',
      head_event_ids: [],
      created_at: new Date().toISOString(),
    },
    events: [],
  }],
});

// --- tamper: rewrite pinned range + retarget manifest/cert (mirrors the failing test)
import('./dist/src/profile/local-offline/committed-cert.js').then(async () => {});
const layout = svc.engine.getLayout('proj_fc', 'thr_fc');
const shard = committed.manifest.shards[0];
const shardPath = path.join(layout.rootDir, ...shard.relative_path.split('/'));
const whole = fs.readFileSync(shardPath);
const rangeBytes = whole.subarray(shard.byte_offset, shard.byte_offset + shard.byte_length);
const rows = rangeBytes.toString('utf8').split(/?
/).filter(l => l.trim()).map(l => JSON.parse(l));
for (const row of rows) {
  if (row.kind === 'control' && row.payload.type === 'core:anchor') row.payload.anchor.lineage_id = 'strm_unleased';
}
const mutated = Buffer.from(rows.map(r => JSON.stringify(r)).join('
') + '
', 'utf8');
const merged = Buffer.concat([whole.subarray(0, shard.byte_offset), mutated, whole.subarray(shard.byte_offset + shard.byte_length)]);
fs.writeFileSync(shardPath, merged);
const report = svc.engine.runFsck('proj_fc', 'thr_fc', { rebuildSqlite: true });
const rebuilt = svc.engine.openStore('proj_fc', 'thr_fc');
rebuilt.close();
svc.engine.readCommittedLineageLines('proj_fc', 'thr_fc', init.main_stream_id);
try {
  fs.rmSync(home, { recursive: true, force: true });
  console.log('cleanup ok');
} catch (e) {
  console.log('EPERM repro:', e.message);
  // which files remain
  const walk = (d) => { for (const f of fs.readdirSync(d)) { const p = path.join(d, f); try { if (fs.statSync(p).isDirectory()) walk(p); else console.log('left:', p); } catch {} } };
  try { walk(home); } catch {}
}

// Probe r2: txn stages anchor a1 in stream A and depends on a1 within the SAME txn.
// Write-time validation explicitly permits staged deps — but does the unified cycle
// detection then false-positive a self-loop (dep edge attaches to ALL anchors incl. a1)?
import { ThreadPassService } from '/home/ubuntu/repos/ThreadPass/dist/src/apps/threadpass/shell/service.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'probe-s7r2-'));
const svc = new ThreadPassService({ homeDir: home });
const init = svc.initThread({ projectId: 'p2', threadId: 't2' });
const head = svc.engine.openStore('p2', 't2').getLineage(init.main_stream_id).head_anchor_id;
const mkWs = () => ({
  schema_version: 'threadpass/v1', workspace_id: 'ws', workspace_kind: 'none', vcs: 'none',
  dirty_files: [], untracked_files: [], status_hash: 'x', completeness: 'complete', blind_spots: [],
});
// fork a second stream first so the txn can stage two lineages
let txn;
try {
  txn = svc.engine.executeTransaction('p2', {
    space_id: 't2',
    affected_lineages: [{
      lineage_id: init.main_stream_id,
      expected_parent_head: head,
      anchor: {
        anchor_id: 'anc_r2_selfdep', space_id: 't2', lineage_id: init.main_stream_id,
        parents: [head], workspace_manifest: mkWs(), summary: 'self-dep probe',
        head_event_ids: [], created_at: new Date().toISOString(),
      },
      events: [],
    }],
    input_dependency_manifests: [{
      input_dependency_id: 'dep_self',
      items: [{
        id: 'dep_self_item', ref_type: 'anchor', target_id: 'anc_r2_selfdep',
        sha256: 'f'.repeat(64), observability: 'exact', required_for_recovery: false,
      }],
    }],
  });
  console.log('WRITE_COMMITTED');
} catch (e) {
  console.log('WRITE_REJECTED', String(e).slice(0, 140));
  process.exit(0);
}
const fsck = svc.engine.runFsck('p2', 't2', { rebuildSqlite: true });
const report = fsck.txn_reports.find((r) => r.txn_id === txn.txn_id);
console.log('FSCK_STATUS', report?.status, '|', (report?.reason ?? '').slice(0, 120));
const lines = svc.engine.readCommittedLineageLines('p2', 't2', init.main_stream_id);
console.log('ACTIVATED', lines.some((l) => l.commit_txn_id === txn.txn_id));
fs.rmSync(home, { recursive: true, force: true });

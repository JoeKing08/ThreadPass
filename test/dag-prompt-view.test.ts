import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { formatLineageDagSection, type TranscriptLocatorFormatContext } from '../src/apps/threadpass/shell/prompts.js';
import { ThreadPassService } from '../src/apps/threadpass/shell/service.js';
import type { LineageAnchor, LineageShardLine } from '../src/core/types.js';
import type { HostTranscriptLocator, WorkspaceManifest } from '../src/apps/threadpass/types.js';

const ws: WorkspaceManifest = {
  schema_version: '1.0.0',
  workspace_id: 'ws_test',
  workspace_kind: 'git_repo',
  vcs: 'git',
  dirty_files: [],
  untracked_files: [],
  status_hash: 'x',
  completeness: 'complete',
  blind_spots: [],
};

const context: TranscriptLocatorFormatContext = {
  currentHostname: 'testhost',
  currentDeviceId: 'dev_test',
  currentMachineFingerprint: 'fp_test',
  threadRootDir: '/tmp/threadpass-test',
  transcriptIndexPath: '/tmp/threadpass-test/transcript-index.json',
  checkFileExists: () => true,
};

function anchor(id: string, stream: string, parents: string[], n: number, summary = `summary ${id}`): LineageAnchor {
  return {
    anchor_id: id,
    space_id: 'thr_test',
    lineage_id: stream,
    parents,
    workspace_manifest: ws,
    summary,
    head_event_ids: [],
    created_at: new Date(Date.UTC(2026, 0, 1, 0, 0, n)).toISOString(),
  };
}

function ctrl(stream: string, payload: Record<string, unknown>, n: number): LineageShardLine {
  return {
    schema_version: '1.0.0',
    kind: 'control',
    control_id: `ctrl_${stream}_${n}_${String(payload.type).replaceAll(':', '_')}`,
    lineage_id: stream,
    commit_txn_id: `txn_${n}`,
    created_at: new Date(Date.UTC(2026, 0, 1, 0, 0, n)).toISOString(),
    payload,
  } as LineageShardLine;
}

function streamLines(stream: string, anchors: LineageAnchor[], hostIds: Array<string | undefined>, extraPayloads: Record<string, unknown>[] = []): LineageShardLine[] {
  const out: LineageShardLine[] = [];
  anchors.forEach((a, i) => {
    out.push(ctrl(stream, { type: 'core:anchor', anchor: a }, i * 10));
    if (hostIds[i]) {
      out.push(ctrl(stream, i === 0
        ? { type: 'threadpass:host_binding', host_session_id: hostIds[i], stream_id: stream }
        : { type: 'threadpass:host_window_migration', migration: { stream_id: stream, host_session_id: hostIds[i], host_window_epoch: i + 1, binding_epoch: i + 1, migrated_at: a.created_at } }, i * 10));
    }
  });
  return [...out, ...extraPayloads.map((p, i) => ctrl(stream, p, 100 + i))];
}

function locator(over: Partial<HostTranscriptLocator>): HostTranscriptLocator {
  return {
    locator_id: 'tloc_test',
    stream_id: 'strm_main',
    anchor_id: 'anc_a1',
    source_label: 'test',
    host_kind: 'placeholder_unavailable',
    locator_origin: 'unknown_null',
    recorded_at: '2026-01-01T00:00:00.000Z',
    ...over,
  };
}

function render(anchors: LineageAnchor[], linesByStream: Map<string, LineageShardLine[]>, locators: HostTranscriptLocator[] = [], maxInline?: number): string {
  return formatLineageDagSection({
    projectId: 'proj_test',
    threadId: 'thr_test',
    mainStreamId: 'strm_main',
    targetStreamIds: ['strm_main'],
    anchors,
    linesByStream,
    locators,
    context,
    ...(maxInline === undefined ? {} : { maxInline }),
  });
}

test('DAG prompt view run-length compresses a continuous same-session chain', () => {
  const as = [anchor('anc_a1', 'strm_main', [], 1), anchor('anc_a2', 'strm_main', ['anc_a1'], 2), anchor('anc_a3', 'strm_main', ['anc_a2'], 3)];
  const text = render(as, new Map([['strm_main', streamLines('strm_main', as, ['host_a'])]]));
  assert.match(text, /strm_main:anc_a1\.\.anc_a3/);
  assert.equal((text.match(/- stage_id=/g) ?? []).length, 1);
});

test('DAG prompt view splits at fork and merge points', () => {
  const a1 = anchor('anc_a1', 'strm_main', [], 1);
  const a2 = anchor('anc_a2', 'strm_main', ['anc_a1'], 2);
  const w1 = anchor('anc_w1', 'strm_worker', ['anc_a1'], 3);
  const m1 = anchor('anc_m1', 'strm_main', ['anc_a2', 'anc_w1'], 4);
  const text = render([a1, a2, w1, m1], new Map([
    ['strm_main', streamLines('strm_main', [a1, a2, m1], ['host_a'])],
    ['strm_worker', streamLines('strm_worker', [w1], ['host_w'])],
  ]));
  assert.match(text, /strm_main:anc_a1`/);
  assert.match(text, /strm_main:anc_a2`/);
  assert.match(text, /strm_main:anc_m1`/);
  assert.doesNotMatch(text, /anc_a1\.\.anc_m1|anc_a1\.\.anc_a2|anc_a2\.\.anc_m1/);
  assert.match(text, /parents=`anc_a2,anc_w1`/);
});

test('DAG prompt view infers unbound session identity from locator evidence until that evidence changes', () => {
  const as = [anchor('anc_a1', 'strm_main', [], 1), anchor('anc_a2', 'strm_main', ['anc_a1'], 2), anchor('anc_a3', 'strm_main', ['anc_a2'], 3)];
  const lines = streamLines('strm_main', as, [undefined]);
  const text = render(as, new Map([['strm_main', lines]]), [
    locator({ anchor_id: 'anc_a1', host_session_id: 'host_a', session_file_id: 'sf_a' }),
    locator({ locator_id: 'tloc_b', anchor_id: 'anc_a3', host_session_id: 'host_b', session_file_id: 'sf_b' }),
  ]);
  assert.match(text, /anc_a1\.\.anc_a2/);
  assert.match(text, /strm_main:anc_a3`/);
  assert.match(text, /session_file_id=`sf_b`/);
});

test('DAG prompt view splits at host window migration and prints locate markers', () => {
  const as = [anchor('anc_a1', 'strm_main', [], 1), anchor('anc_a2', 'strm_main', ['anc_a1'], 2)];
  const text = render(as, new Map([['strm_main', streamLines('strm_main', as, ['host_a', 'host_b'])]]), [
    locator({ locate_marker: 'thp-loc-testmarker', session_file_id: 'sf_host_b', host_session_id: 'host_b' }),
  ]);
  assert.equal((text.match(/- stage_id=/g) ?? []).length, 2);
  assert.match(text, /locate_marker=`thp-loc-testmarker`/);
  assert.match(text, /session_file_id=`sf_host_b`/);
});

test('DAG prompt view keeps unverified local transcript paths behind the safety warning', () => {
  const as = [anchor('anc_a1', 'strm_main', [], 1)];
  const text = render(as, new Map([['strm_main', streamLines('strm_main', as, ['host_a'])]]), [
    locator({ host_kind: 'local_file', file_path: '/claimed/transcript.jsonl', locator_origin: 'model_probed', machine_hostname: 'testhost', machine_fingerprint: 'fp_test' }),
  ]);
  assert.match(text, /MODEL_PROBED_PATH_UNVERIFIED/);
  assert.match(text, /do not open\/grep without explicit user confirmation/);
  assert.doesNotMatch(text, /\/claimed\/transcript\.jsonl/);
});

test('DAG prompt view folds stages beyond the inline cap and points at durable indexes', () => {
  const as = Array.from({ length: 20 }, (_, i) => anchor(`anc_a${i + 1}`, 'strm_main', i === 0 ? [] : [`anc_a${i}`], i + 1));
  const lines = streamLines('strm_main', as, as.map((_, i) => `host_${i + 1}`));
  const text = render(as, new Map([['strm_main', lines]]));
  assert.equal((text.match(/- stage_id=/g) ?? []).length, 16);
  assert.match(text, /\(\+4 older DAG stage\(s\) folded/);
  assert.match(text, /lineage\.json/);
  assert.match(text, /transcript-index\.json/);
});

test('DAG prompt view preserves PARTIAL raw transcript visibility summary for cloud-only evidence', () => {
  const as = [anchor('anc_a1', 'strm_main', [], 1)];
  const text = render(as, new Map([['strm_main', streamLines('strm_main', as, ['host_a'])]]), [
    locator({ host_kind: 'cloud_remote', locator_origin: 'model_reported', cloud_provider: 'example_cloud', host_session_id: 'host_a' }),
  ]);
  assert.match(text, /PARTIAL raw transcript visibility/);
  assert.match(text, /CLOUD_ONLY \/ NO_LOCAL_FILE/);
});

test('service reconcile and handoff envelopes include the compressed DAG section', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-dag-prompt-'));
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'proj_dag', threadId: 'thr_dag', mainStreamId: 'strm_main', summary: 'main goal' });
    svc.adoptExternal({
      projectId: 'proj_dag',
      threadId: 'thr_dag',
      sourceLabel: 'ai_one',
      rawText: JSON.stringify({ threadpass_handoff: true, handoff_mode: 'model_authored', source_label: 'ai_one', summary_text: 'adopted summary', recent_turns: [], pending_tasks: [] }),
      streamId: 'strm_ai_one',
    });
    const rec = svc.packReconcile({ projectId: 'proj_dag', threadId: 'thr_dag', sourceStreamIds: ['strm_ai_one'],
      allowSingleSourceAbsorb: true });
    assert.match(rec.full_markdown, /Compressed Lineage DAG & Transcript Reachability/);
    assert.match(rec.full_markdown, /strm_ai_one:anc_/);
    assert.match(rec.full_markdown, /locate_marker=`thp-loc-/);
    const handoff = svc.packHandoff({ projectId: 'proj_dag', threadId: 'thr_dag', streamId: 'strm_main' });
    assert.match(handoff.full_markdown, /Compressed Lineage DAG & Transcript Reachability/);
    assert.match(handoff.full_markdown, /role=`MAIN`/);
    const forked = svc.forkDispatch({
      projectId: 'proj_dag',
      threadId: 'thr_dag',
      workerStreamId: 'strm_worker_dag',
      taskBrief: 'verify fork DAG prompt view',
    });
    assert.match(forked.worker_prompt ?? '', /Compressed lineage DAG/);
    assert.match(forked.worker_prompt ?? '', /strm_worker_dag:anc_/);
    assert.match(forked.worker_prompt ?? '', /locate_marker=`thp-loc-/);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('service handoff DAG splits a real certified host-window migration', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-dag-migration-'));
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'proj_dag_mig', threadId: 'thr_dag_mig', mainStreamId: 'strm_main', summary: 'main goal', hostSessionId: 'host_before' });
    const desc = svc.describeHostWindowMigration({ projectId: 'proj_dag_mig', threadId: 'thr_dag_mig', hostSessionId: 'host_after' });
    const proof = svc.issueConfirmationProofForTrustedChannel(desc.confirmation_text, 'authorize_instruction', 'local_cli');
    const out = svc.migrateHostWindow({
      projectId: 'proj_dag_mig',
      threadId: 'thr_dag_mig',
      hostSessionId: 'host_after',
      confirmationProof: proof,
    });
    const mainStages = out.full_markdown.match(/- stage_id=`strm_main:/g) ?? [];
    assert.equal(mainStages.length, 2);
    assert.doesNotMatch(out.full_markdown, /strm_main:anc_[a-z0-9]+\.\.anc_[a-z0-9]+/);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

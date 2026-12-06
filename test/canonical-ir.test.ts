import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  IncompleteMultipartOutputError,
  parseExternalConversationInput,
  buildEventsFromAdoptedPackage,
} from '../src/apps/threadpass/shell/ir.js';
import {
  formatSessionBeaconHeader,
  renderAdoptExtractPrompt,
  renderCheckpointPrompt,
  packHandoffEnvelope,
  packReconcileEnvelope,
} from '../src/apps/threadpass/shell/prompts.js';
import { ThreadPassService } from '../src/apps/threadpass/shell/service.js';
import { renderNonInstructionFence } from '../src/apps/threadpass/shell/trust.js';
import { startThreadPassWeb } from '../src/apps/threadpass/shell/web.js';

function multipart(parts: Array<Record<string, unknown>>): string {
  return parts
    .map((part, index) =>
      '```json\n' + JSON.stringify({
        part_group_id: 'grp_ir_regression',
        part_index: index + 1,
        total_parts: parts.length,
        is_final: index === parts.length - 1,
        ...part,
      }) + '\n```',
    )
    .join('\n\n');
}

function makeTempSvc(label: string) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), `thp-ir-${label}-`));
  const svc = new ThreadPassService({ homeDir: home });
  svc.initThread({ projectId: 'proj_ir', threadId: 'thr_ir', mainStreamId: 'main' });
  return { home, svc };
}

test('multipart scalar continuation metadata and source_label conflicts fail closed', () => {
  assert.throws(
    () => parseExternalConversationInput(multipart([
      { threadpass_handoff: true, summary_text: 'part one', host_session_id: 'host-a', transcript_file_path: '/tmp/a.jsonl' },
      { host_session_id: 'host-b', pending_tasks: ['continue'] },
    ]), 'scalar_conflict'),
    (err: unknown) => err instanceof IncompleteMultipartOutputError && /Conflicting host_session_id/.test(String(err)),
  );
  assert.throws(
    () => parseExternalConversationInput(multipart([
      { threadpass_handoff: true, source_label: 'worker-a', summary_text: 'one' },
      { source_label: 'worker-b', pending_tasks: ['two'] },
    ]), 'label_conflict'),
    /Conflicting source_label/,
  );
});

test('malformed host_window_epoch fails closed instead of being silently dropped', () => {
  for (const bad of ['0', -1, 1.5]) {
    assert.throws(
      () => parseExternalConversationInput(JSON.stringify({
        threadpass_handoff: true,
        summary_text: 'epoch test',
        host_window_epoch: bad,
      }), 'bad_epoch'),
      /Invalid host_window_epoch/,
    );
  }
});

test('legacy string recent_turns and scalar list fields are preserved cleanly', () => {
  const parsed = parseExternalConversationInput(JSON.stringify({
    threadpass_handoff: true,
    summary_text: 'compatibility',
    recent_turns: ['plain assistant note', { role: 'user', text: 'user ask' }, { unexpected: true }],
    pending_tasks: 'finish migration',
    pitfalls_and_lessons: { decision: 'avoid stale build', rationale: 'dist tests were misleading' },
  }), 'compat');
  assert.deepEqual(parsed.recent_turns.map((t) => t.text), ['plain assistant note', 'user ask']);
  assert.deepEqual(parsed.pending_tasks, ['finish migration']);
  assert.deepEqual(parsed.pitfalls_and_lessons, ['avoid stale build — dist tests were misleading']);
});

test('invocation input projection preserves user/tool roles and placeholder filter keeps real paths', () => {
  const pkg = parseExternalConversationInput(JSON.stringify({
    threadpass_handoff: true,
    summary_text: 'projection roles',
    transcript_file_path: '/tmp/placeholder-transcripts/session.jsonl',
    machine_hostname: 'build-placeholder-01',
    host_session_id: 'optional-host-session-id-if-known',
    recent_turns: [
      { role: 'user', text: 'user input' },
      { role: 'tool', text: 'tool output' },
      { role: 'assistant', text: 'assistant output' },
    ],
  }), 'projection_roles');
  assert.equal(pkg.transcript_file_path, '/tmp/placeholder-transcripts/session.jsonl');
  assert.equal(pkg.machine_hostname, 'build-placeholder-01');
  assert.equal(pkg.host_session_id, undefined);
  const built = buildEventsFromAdoptedPackage({
    streamId: 'strm_ir', txnId: 'txn_test', pkg, trustTier: 'unverified_import',
    provenance: { capture_origin: 'test', verification_method: 'unverified_text_import', source_event_ref: 'test', adapter_version: 'test' },
  });
  assert.deepEqual(built.invocation.input_projection.map((p) => p.projected_role), ['user', 'tool']);
});

test('pitfalls_and_lessons redaction, peekStream exact range, and oversized summary bounding', () => {
  const { home, svc } = makeTempSvc('service');
  try {
    const secret = 'sk-live-pitfall-secret1234567890abcdef';
    const adopted = svc.adoptExternal({
      projectId: 'proj_ir',
      threadId: 'thr_ir',
      sourceLabel: 'pitfall_source',
      rawText: JSON.stringify({
        threadpass_handoff: true,
        handoff_mode: 'model_authored',
        source_label: 'pitfall_source',
        summary_text: `summary-prefix-${'S'.repeat(20_000)}`,
        pitfalls_and_lessons: [`Never paste ${secret} into durable memory`],
        recent_turns: [{ role: 'assistant', text: 'recorded pitfall', source_ref: 'turn_1' }],
      }),
    });
    assert.ok(adopted.redacted_count >= 1);
    const stored = JSON.stringify(svc.peekStream('proj_ir', 'thr_ir', adopted.stream_id));
    assert.equal(stored.includes(secret), false);
    assert.ok(stored.includes('Never paste'));

    const handoff = svc.packHandoff({ projectId: 'proj_ir', threadId: 'thr_ir', streamId: adopted.stream_id });
    assert.ok(handoff.full_markdown.includes('SUMMARY_TRUNCATED_IN_CORE_FLOOR'));

    for (let i = 0; i < 4; i++) {
      svc.ingestReply({ projectId: 'proj_ir', threadId: 'thr_ir', streamId: 'main', rawText: `assistant: range-${i}` });
    }
    const events = svc.peekStream('proj_ir', 'thr_ir', 'main').filter((l) => l.kind === 'event') as Array<{ event_id: string; seq: number }>;
    const ranged = svc.peekStream('proj_ir', 'thr_ir', 'main', { fromEventId: events[0].event_id, toEventId: events[2].event_id });
    assert.deepEqual(ranged.map((l) => (l as { seq: number }).seq), events.slice(0, 3).map((e) => e.seq));
    assert.throws(() => svc.peekStream('proj_ir', 'thr_ir', 'main', { fromEventId: events[2].event_id, toEventId: events[0].event_id }), /inverted/);
    assert.throws(() => svc.peekStream('proj_ir', 'thr_ir', 'main', { fromEventId: 'evt_missing' }), /not found/);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('all five model-output prompts instruct high-fidelity compaction and proactive chat/.md multipart splitting', () => {
  const { home, svc } = makeTempSvc('prompts');
  try {
    const adoptPrompt = renderAdoptExtractPrompt('src_1');
    const ckptPrompt = renderCheckpointPrompt({
      threadId: 'thr_ir', streamId: 'main', anchorId: 'anc_1', role: 'main_coordinator', recentEventIds: [],
    });
    const recPacked = packReconcileEnvelope({
      threadId: 'thr_ir', mainStreamId: 'main', mainGoal: 'merge', sources: [{
        streamId: 'strm_a',
        anchor: { anchor_id: 'anc_a', summary: 'source', workspace_manifest: { workspace_id: 'ws', dirty_files: [], untracked_files: [] }, head_event_ids: [], parents: [], lineage_id: 'strm_a', space_id: 'thr_ir', created_at: '2026-01-01T00:00:00Z' },
        events: [], trustTier: 'unverified_import', completeness: 'complete',
      }],
      targetWorkspace: { workspace_id: 'ws', workspace_kind: 'local', vcs: 'none', dirty_files: [], untracked_files: [], head_commit: undefined },
    } as never);
    const handoffPacked = svc.packHandoff({ projectId: 'proj_ir', threadId: 'thr_ir', streamId: 'main' });
    const forked = svc.forkDispatch({ projectId: 'proj_ir', threadId: 'thr_ir', taskBrief: 'implement subtask', workerStreamId: 'wrk_p' });

    const allPrompts: Array<[string, string]> = [
      ['adopt', adoptPrompt],
      ['checkpoint', ckptPrompt],
      ['reconcile', recPacked.full_markdown],
      ['handoff', handoffPacked.full_markdown],
      ['fork_worker', forked.worker_prompt ?? ''],
    ];
    for (const [name, text] of allPrompts) {
      assert.match(text, /part_group_id/, `${name} prompt must expose multipart part_group_id`);
      assert.match(text, /\.part1ofN\.md/, `${name} prompt must document proactive .md multipart file export`);
      assert.match(text, /continue/, `${name} prompt must document chat continue multipart flow`);
      assert.match(text, /pitfalls_and_lessons|pitfalls\/rejected/, `${name} prompt must instruct high-fidelity pitfalls capture`);
    }
    assert.match(adoptPrompt, /"remote_uri": null/);
    assert.match(ckptPrompt, /"remote_uri": null/);
    assert.match(ckptPrompt, /"claimed_user_quotes"/);
    assert.match(recPacked.full_markdown, /MUST start \(after leading whitespace\) with its exact source `<stream_id>:` prefix/);
    for (const md of [recPacked.full_markdown, handoffPacked.full_markdown, forked.worker_prompt ?? '']) {
      assert.ok(md.includes('Memory Lookup & Transcript Search Guide'));
      assert.ok(md.includes('thp grep'));
      assert.ok(md.includes('rg -n -i -o -e'));
      assert.equal(md.includes('streams/*.jsonl'), false);
      assert.equal(md.includes('rg -n -i -M 300'), false);
    }
    const sid = 'thp-sid-0123456789abcdef0123456789abcdef';
    assert.equal(formatSessionBeaconHeader(sid), `[THP_SESSION_BEACON: ${sid}]`);
    assert.equal(formatSessionBeaconHeader(sid, 'main'), `[THP_SESSION_BEACON: ${sid} | stream=main]`);
    const adoptWithBeacon = renderAdoptExtractPrompt('src_1', { sessionBeacon: sid });
    assert.ok(adoptWithBeacon.startsWith(`[THP_SESSION_BEACON: ${sid}]`));
    assert.ok(adoptWithBeacon.includes(`"session_beacon": "${sid}"`));
    const ckptWithBeacon = renderCheckpointPrompt({
      threadId: 'thr_ir',
      streamId: 'main',
      anchorId: 'anc_1',
      role: 'main_coordinator',
      recentEventIds: [],
      sessionBeacon: sid,
    });
    assert.ok(ckptWithBeacon.startsWith(`[THP_SESSION_BEACON: ${sid} | stream=main]`));
    assert.ok(ckptWithBeacon.includes(`"session_beacon": "${sid}"`));
    const stubAnchor = {
      anchor_id: 'anc_a',
      summary: 'source',
      workspace_manifest: { workspace_id: 'ws', dirty_files: [], untracked_files: [] },
      head_event_ids: [],
      parents: [],
      lineage_id: 'main',
      space_id: 'thr_ir',
      created_at: '2026-01-01T00:00:00Z',
    };
    const stubWs = {
      workspace_id: 'ws',
      workspace_kind: 'local',
      vcs: 'none',
      dirty_files: [],
      untracked_files: [],
      head_commit: undefined,
    };
    const recWithBeacon = packReconcileEnvelope({
      projectId: 'proj_ir',
      threadId: 'thr_ir',
      mainStreamId: 'main',
      mainGoal: 'merge',
      sessionBeacon: sid,
      sources: [{ streamId: 'strm_a', anchor: stubAnchor, events: [], trustTier: 'unverified_import', completeness: 'complete' }],
      targetWorkspace: stubWs,
    } as never);
    assert.ok(recWithBeacon.full_markdown.includes(`[THP_SESSION_BEACON: ${sid} | stream=main]`));
    assert.ok(recWithBeacon.full_markdown.includes(`"session_beacon": "${sid}"`));
    assert.ok(recWithBeacon.full_markdown.includes('--project "proj_ir" --thread "thr_ir"'));
    const hoWithBeacon = packHandoffEnvelope({
      projectId: 'proj_ir',
      threadId: 'thr_ir',
      streamId: 'main',
      role: 'main_coordinator',
      anchor: stubAnchor,
      lines: [],
      continuityLevel: 'Prompt Reconstruction',
      workspace: stubWs,
      sessionBeacon: sid,
    } as never);
    assert.ok(hoWithBeacon.full_markdown.includes(`[THP_SESSION_BEACON: ${sid} | stream=main]`));
    assert.ok(hoWithBeacon.full_markdown.includes('--project "proj_ir" --thread "thr_ir"'));
    const fenced = renderNonInstructionFence({
      sourceLabel: 'src_beacon',
      trustTier: 'untrusted_peer',
      anchorOrRef: 'anc_test',
      bodyText: `prior header [THP_SESSION_BEACON: ${sid} | stream=main]`,
    });
    assert.equal(fenced.includes('[THP_SESSION_BEACON:'), false);
    assert.ok(fenced.includes(`[escaped_beacon_ref: ${sid} | stream=main]`));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Web /api/peek supports closed event range filtering and rejects inverted ranges', async () => {
  const { home, svc } = makeTempSvc('web-peek');
  const web = await startThreadPassWeb({ service: svc, idleTimeoutMs: 60_000, confirmationMode: 'legacy_test' });
  const hdrs = { 'Content-Type': 'application/json', 'X-ThreadPass-Token': web.token };
  try {
    for (let i = 0; i < 4; i++) {
      svc.ingestReply({ projectId: 'proj_ir', threadId: 'thr_ir', streamId: 'main', rawText: `assistant: web-range-${i}` });
    }
    const events = svc.peekStream('proj_ir', 'thr_ir', 'main').filter((l) => l.kind === 'event') as Array<{ event_id: string; seq: number }>;
    const okRes = await fetch(`http://127.0.0.1:${web.port}/api/peek`, {
      method: 'POST',
      headers: hdrs,
      body: JSON.stringify({
        projectId: 'proj_ir',
        threadId: 'thr_ir',
        streamId: 'main',
        fromEventId: events[0].event_id,
        toEventId: events[2].event_id,
      }),
    });
    assert.equal(okRes.status, 200);
    const okJson = (await okRes.json()) as { stream_id: string; count: number; lines: Array<{ seq: number }> };
    assert.equal(okJson.stream_id, 'main');
    assert.equal(okJson.count, 3);
    assert.deepEqual(okJson.lines.map((l) => l.seq), events.slice(0, 3).map((e) => e.seq));

    const badRes = await fetch(`http://127.0.0.1:${web.port}/api/peek`, {
      method: 'POST',
      headers: hdrs,
      body: JSON.stringify({
        projectId: 'proj_ir',
        threadId: 'thr_ir',
        streamId: 'main',
        fromEventId: events[2].event_id,
        toEventId: events[0].event_id,
      }),
    });
    assert.equal(badRes.status, 400);
  } finally {
    await web.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

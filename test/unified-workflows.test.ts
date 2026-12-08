import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { BatchPackPhaseError, ThreadPassService } from '../src/apps/threadpass/shell/service.js';
import { transcriptLocateMarker } from '../src/apps/threadpass/shell/locate.js';
import { startThreadPassWeb } from '../src/apps/threadpass/shell/web.js';

const cliPath = path.resolve(process.cwd(), 'dist', 'src', 'apps', 'threadpass', 'shell', 'cli.js');

function makeTempHome(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-unified-${label}-`));
}

function runCli(home: string, args: string[], input?: string) {
  return spawnSync(process.execPath, [cliPath, ...args], {
    env: { ...process.env, THREADPASS_HOME: home },
    encoding: 'utf8',
    input: input ?? '',
  });
}

function handoffJson(sourceLabel: string, summary: string, extra: Record<string, unknown> = {}): string {
  return JSON.stringify({
    threadpass_handoff: true,
    handoff_mode: 'model_authored',
    source_label: sourceLabel,
    summary_text: summary,
    recent_turns: [{ role: 'user', text: 'hello from ' + sourceLabel }],
    ...extra,
  });
}

test('web HTML: every getElementById reference in inline scripts resolves to a defined element id', async () => {
  const home = makeTempHome('dom-ids');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'proj_dom', threadId: 'thr_dom', mainStreamId: 'strm_main' });
    const web = await startThreadPassWeb({ service: svc, idleTimeoutMs: 60_000, confirmationMode: 'legacy_test' });
    try {
      const html = await (await fetch(`http://127.0.0.1:${web.port}/?token=${web.token}`)).text();
      const definedIds = new Set([...html.matchAll(/id="([^"]+)"/g)].map((m) => m[1]));
      const referenced = new Set(
        [...html.matchAll(/getElementById\('([^']+)'\)/g)].map((m) => m[1]),
      );
      // dynamic ids (bpLabel<i>) are built at runtime; skip prefix-generated ones
      const dynamic = (id: string) => /^bpLabel/.test(id);
      const missing = [...referenced].filter((id) => !definedIds.has(id) && !dynamic(id));
      assert.deepEqual(missing, [], 'getElementById references with no matching element id');
      // runUiAction output targets must also exist
      const actionTargets = new Set([...html.matchAll(/runUiAction\('([^']+)'/g)].map((m) => m[1]));
      const missingTargets = [...actionTargets].filter((id) => !definedIds.has(id));
      assert.deepEqual(missingTargets, [], 'runUiAction output targets with no matching element id');
    } finally {
      await web.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('save auto-routes: new source adopts, explicit existing stream ingests, base_anchor resolves lineage', () => {
  const home = makeTempHome('save-routing');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_sv', threadId: 'thr_sv', mainStreamId: 'strm_main' });

    // 1. New source with no stream binding -> adopt
    const first = svc.saveUnified({
      projectId: 'proj_sv', threadId: 'thr_sv',
      rawText: handoffJson('ai_1', 'first source'),
    });
    assert.equal(first.route, 'adopt');
    const adoptStream = first.stream_id;

    // 2. Explicit existing stream -> ingest (structured checkpoint must carry current base anchor per anti-staleness guard)
    const firstAnchor = (first.result as { anchor_id: string }).anchor_id;
    const second = svc.saveUnified({
      projectId: 'proj_sv', threadId: 'thr_sv',
      streamId: adoptStream,
      rawText: handoffJson('ai_1', 'update to same source', { base_anchor_id: firstAnchor }),
    });
    assert.equal(second.route, 'ingest');
    assert.equal(second.stream_id, adoptStream);

    // 3. base_anchor_id in payload resolves the anchor's lineage -> ingest into that stream
    const third = svc.saveUnified({
      projectId: 'proj_sv', threadId: 'thr_sv',
      rawText: handoffJson('ai_1', 'checkpoint continuation', { base_anchor_id: init.anchor_id }),
    });
    assert.equal(third.route, 'ingest');
    assert.equal(third.stream_id, 'strm_main');

    // 4. operator host_session_id already bound in thread routes to the bound stream
    const bound = svc.saveUnified({
      projectId: 'proj_sv', threadId: 'thr_sv',
      rawText: handoffJson('ai_2', 'bindable source'),
      hostSessionId: 'hs_test_1',
    });
    assert.equal(bound.route, 'adopt');
    const boundAnchor = (bound.result as { anchor_id: string }).anchor_id;
    const followUp = svc.saveUnified({
      projectId: 'proj_sv', threadId: 'thr_sv',
      rawText: handoffJson('ai_2', 'update via host session', { base_anchor_id: boundAnchor }),
      hostSessionId: 'hs_test_1',
    });
    assert.equal(followUp.route, 'ingest');
    assert.equal(followUp.stream_id, bound.stream_id);

    // 5. explicit stream that does NOT exist -> adopt creating it
    const sixth = svc.saveUnified({
      projectId: 'proj_sv', threadId: 'thr_sv',
      streamId: 'strm_newnamed',
      rawText: handoffJson('ai_3', 'named new stream'),
    });
    assert.equal(sixth.route, 'adopt');
    assert.equal(sixth.stream_id, 'strm_newnamed');

    // 6. round-4 regression: contradictory continuation evidence (host session bound to one
    // stream, base anchor on another) must fail closed instead of silently picking one
    assert.throws(
      () => svc.saveUnified({
        projectId: 'proj_sv', threadId: 'thr_sv',
        hostSessionId: 'hs_test_1',
        rawText: handoffJson('ai_2', 'contradictory checkpoint', { base_anchor_id: init.anchor_id }),
      }),
      /Contradictory continuation evidence/,
    );
    // agreeing evidence still routes fine (base anchor on the bound stream itself)
    const headOfBound = (svc.getStatus('proj_sv', 'thr_sv').streams as Array<{ stream_id: string; head_anchor_id?: string }>).find((s) => s.stream_id === bound.stream_id)?.head_anchor_id;
    const agree = svc.saveUnified({
      projectId: 'proj_sv', threadId: 'thr_sv',
      hostSessionId: 'hs_test_1',
      rawText: handoffJson('ai_2', 'agreeing checkpoint', { base_anchor_id: headOfBound }),
    });
    assert.equal(agree.route, 'ingest');
    assert.equal(agree.stream_id, bound.stream_id);

    // 7. round-6 regression: model-reported host_session_id inside payload JSON must NEVER
    // steer routing — it is unverified metadata. An attacker copying a victim stream's
    // host_session_id (visible in handoff/DAG envelopes) without operator confirmation
    // must adopt as its own source, not ingest into the victim's canonical stream.
    const spoof = svc.saveUnified({
      projectId: 'proj_sv', threadId: 'thr_sv',
      rawText: handoffJson('attacker_ai', 'attacker-controlled output', { host_session_id: 'hs_test_1' }),
    });
    assert.equal(spoof.route, 'adopt', 'payload-carried host_session_id must not route into the victim stream');
    assert.notEqual(spoof.stream_id, bound.stream_id);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('save --from-host runs locate once then harvests incrementally via CLI', () => {
  const home = makeTempHome('save-fromhost');
  try {
    const init = runCli(home, ['init', '--project', 'proj_fh', '--thread', 'thr_fh', '--main', 'strm_main']);
    assert.equal(init.status, 0, init.stderr);

    // plant a transcript file carrying the stream's locate marker
    const tDir = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-fh-roots-'));
    const markerProbe = runCli(home, ['locate', '--project', 'proj_fh', '--thread', 'thr_fh', '--stream', 'strm_main', '--roots', tDir, '--dry-run']);
    assert.equal(markerProbe.status, 0, markerProbe.stderr);
    const probeJson = JSON.parse(markerProbe.stdout) as { locate_marker: string };
    fs.writeFileSync(path.join(tDir, 'host.jsonl'), [
      JSON.stringify({ role: 'user', text: 'marker bootstrap ' + probeJson.locate_marker }),
      JSON.stringify({ role: 'assistant', text: 'first harvest line' }),
    ].join('\n'));

    const first = runCli(home, ['save', '--project', 'proj_fh', '--thread', 'thr_fh', '--stream', 'strm_main', '--from-host', '--roots', tDir, '--max-events', '10']);
    assert.equal(first.status, 0, first.stderr);
    const firstJson = JSON.parse(first.stdout) as { locate_run: boolean; harvest_result: { new_events: number } };
    assert.equal(firstJson.locate_run, true, 'first run must auto-locate when no verified locator exists');

    // append a line; second run skips locate and harvests incrementally
    fs.appendFileSync(path.join(tDir, 'host.jsonl'), '\n' + JSON.stringify({ role: 'assistant', text: 'second harvest line' }));
    const second = runCli(home, ['save', '--project', 'proj_fh', '--thread', 'thr_fh', '--stream', 'strm_main', '--from-host', '--roots', tDir, '--max-events', '10']);
    assert.equal(second.status, 0, second.stderr);
    const secondJson = JSON.parse(second.stdout) as { locate_run: boolean; harvest_result: { new_events: number } };
    assert.equal(secondJson.locate_run, false, 'second run must skip locate once a verified locator exists');
    fs.rmSync(tDir, { recursive: true, force: true });
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('harvest: repeated identical turns are legitimate evidence — multiplicity-aware dedupe commits every occurrence (xaudit3 r11)', () => {
  const home = makeTempHome('harvest-multiset');
  const svc = new ThreadPassService({ homeDir: home });
  try {
    svc.initThread({ projectId: 'proj_hm', threadId: 'thr_hm', mainStreamId: 'strm_main' });
    const tDir = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-hm-roots-'));
    const marker = transcriptLocateMarker('proj_hm', 'thr_hm', 'strm_main');
    const fp = path.join(tDir, 'host.jsonl');
    const L = (role: string, text: string) => JSON.stringify({ role, text });
    fs.writeFileSync(fp, [
      L('user', 'bootstrap ' + marker),
      L('user', 'yes'),
      L('assistant', 'ok, doing it'),
      L('user', 'yes'),
      L('assistant', 'ok, doing it'),
    ].join('\n'));
    const harvest = () => svc.harvestTranscript({ projectId: 'proj_hm', threadId: 'thr_hm', streamId: 'strm_main', roots: [tDir], maxEvents: 50 });

    const first = harvest();
    assert.equal(first.new_events, 4, 'every repeated identical turn in the initial scan must be committed — real conversations repeat themselves');

    // incremental continuation: an identical line appended later is NEW evidence, not a duplicate
    fs.appendFileSync(fp, '\n' + L('user', 'yes'));
    const second = harvest();
    assert.equal(second.new_events, 1, 'identical content appended later must commit as a new turn');
    assert.equal(second.duplicates_skipped, 0);

    // rotation safety net still holds: rescan of already-committed content must not double-commit
    fs.writeFileSync(fp, [
      L('user', 'bootstrap ' + marker),
      L('user', 'yes'),
      L('assistant', 'ok, doing it'),
      L('user', 'yes'),
      L('assistant', 'ok, doing it'),
      L('user', 'yes'),
      L('assistant', 'post-rotation genuinely new'),
    ].join('\n'));
    const third = harvest();
    assert.equal(third.new_events, 1, 'after rotation only genuinely new content commits');
    fs.rmSync(tDir, { recursive: true, force: true });
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('reconcile batch-pack: batch adoption plus one-shot pack; validation failure produces zero writes', () => {
  const home = makeTempHome('batch-pack');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'proj_bp', threadId: 'thr_bp', mainStreamId: 'strm_main' });

    // happy path: 7 sources adopted and packed in one shot
    const items = Array.from({ length: 7 }, (_, i) => ({
      source_label: 'ai_' + (i + 1),
      raw_text: handoffJson('ai_' + (i + 1), 'source ' + (i + 1) + ' conclusions'),
    }));
    const out = svc.reconcileBatchPack({ projectId: 'proj_bp', threadId: 'thr_bp', items });
    assert.equal(out.items.length, 7);
    for (const item of out.items) assert.equal(item.route, 'adopt');
    const pack = out.pack as { pack_manifest: { sources?: unknown[] }; full_markdown: string };
    assert.equal(pack.pack_manifest.sources?.length, 7);
    assert.ok(pack.full_markdown.length > 0);
    const batchStore = svc.engine.openExistingStore('proj_bp', 'thr_bp');
    try {
      assert.equal(
        batchStore.getSpace('thr_bp')?.journal_last_seq,
        8,
        'one batch shard carrying seven journal events must advance journal_last_seq by all events, not by one shard',
      );
      const adoptionEvents = batchStore.listJournalEvents('thr_bp').filter((je) => je.event_type === 'threadpass:adoption_committed');
      assert.deepEqual(adoptionEvents.map((je) => je.coordinator_epoch), [2, 3, 4, 5, 6, 7, 8]);
    } finally {
      batchStore.close();
    }

    // validation failure: one empty item -> zero writes for the whole batch
    const before = svc.getStatus('proj_bp', 'thr_bp');
    const beforeStreamCount = (before.streams as unknown[]).length;
    assert.throws(
      () => svc.reconcileBatchPack({
        projectId: 'proj_bp', threadId: 'thr_bp',
        items: [
          { source_label: 'good_src', raw_text: handoffJson('good_src', 'valid') },
          { source_label: 'bad_src', raw_text: '   ' },
        ],
      }),
      /empty content/,
    );
    const after = svc.getStatus('proj_bp', 'thr_bp');
    assert.equal((after.streams as unknown[]).length, beforeStreamCount, 'failed validation must produce zero writes');

    // pre-existing deterministic adoption collision is validation-phase zero-write,
    // not a partial batch that commits earlier items and then fails.
    const duplicateRaw = handoffJson('existing_src', 'already canonical source');
    svc.adoptExternal({ projectId: 'proj_bp', threadId: 'thr_bp', sourceLabel: 'existing_src', rawText: duplicateRaw });
    const beforeCollision = (svc.getStatus('proj_bp', 'thr_bp').streams as unknown[]).length;
    assert.throws(
      () => svc.reconcileBatchPack({
        projectId: 'proj_bp', threadId: 'thr_bp',
        items: [
          { source_label: 'fresh_src', raw_text: handoffJson('fresh_src', 'would otherwise be partially committed') },
          { source_label: 'existing_src', raw_text: duplicateRaw },
        ],
      }),
      /already-adopted stream/,
    );
    assert.equal((svc.getStatus('proj_bp', 'thr_bp').streams as unknown[]).length, beforeCollision);

    // identical content under two file names/labels is duplicate evidence, not two independent sources
    const beforeDupeContent = (svc.getStatus('proj_bp', 'thr_bp').streams as unknown[]).length;
    const copied = handoffJson('copied_model', 'same answer copied across files');
    assert.throws(
      () => svc.reconcileBatchPack({
        projectId: 'proj_bp', threadId: 'thr_bp',
        items: [
          { source_label: 'copy_a', raw_text: copied },
          { source_label: 'copy_b', raw_text: copied.replace(/\n$/, '') + '\r\n' },
        ],
      }),
      /identical normalized content/,
    );
    assert.equal((svc.getStatus('proj_bp', 'thr_bp').streams as unknown[]).length, beforeDupeContent);

    // duplicate label in batch rejected in validation phase
    assert.throws(
      () => svc.reconcileBatchPack({
        projectId: 'proj_bp', threadId: 'thr_bp',
        items: [
          { source_label: 'dup', raw_text: handoffJson('dup', 'a') },
          { source_label: 'dup', raw_text: handoffJson('dup', 'b') },
        ],
      }),
      /duplicate source_label/,
    );

    // round-2 regression: a continuation item whose base_anchor_id is stale must fail in
    // validation phase with zero writes — not mid-commit after earlier items were adopted.
    const staleBase = svc.getStatus('proj_bp', 'thr_bp');
    const mainStreamRow = (staleBase.streams as Array<{ stream_id: string; head_anchor_id?: string }>).find((s) => s.stream_id === 'strm_main');
    assert.ok(mainStreamRow?.head_anchor_id);
    // advance strm_main head so the captured anchor becomes stale
    svc.saveUnified({
      projectId: 'proj_bp', threadId: 'thr_bp', streamId: 'strm_main',
      rawText: handoffJson('advancer', 'advance main head', { base_anchor_id: mainStreamRow.head_anchor_id }),
    });
    const beforeStale = (svc.getStatus('proj_bp', 'thr_bp').streams as unknown[]).length;
    assert.throws(
      () => svc.reconcileBatchPack({
        projectId: 'proj_bp', threadId: 'thr_bp',
        items: [
          { source_label: 'stale_fresh', raw_text: handoffJson('stale_fresh', 'would otherwise be partially committed') },
          { source_label: 'stale_cp', raw_text: handoffJson('stale_cp', 'stale continuation', { base_anchor_id: mainStreamRow.head_anchor_id }) },
        ],
      }),
      /does not match current stream/,
    );
    assert.equal((svc.getStatus('proj_bp', 'thr_bp').streams as unknown[]).length, beforeStale, 'stale continuation must produce zero writes');

    // round-2 regression: two continuation items resolving to the same existing stream rejected upfront
    const headNow = (svc.getStatus('proj_bp', 'thr_bp').streams as Array<{ stream_id: string; head_anchor_id?: string }>).find((s) => s.stream_id === 'strm_main')!.head_anchor_id!;
    assert.throws(
      () => svc.reconcileBatchPack({
        projectId: 'proj_bp', threadId: 'thr_bp',
        items: [
          { source_label: 'cont_a', raw_text: handoffJson('cont_a', 'continuation one', { base_anchor_id: headNow }) },
          { source_label: 'cont_b', raw_text: handoffJson('cont_b', 'continuation two', { base_anchor_id: headNow }) },
        ],
      }),
      /both continue stream/,
    );
    assert.equal((svc.getStatus('proj_bp', 'thr_bp').streams as unknown[]).length, beforeStale, 'duplicate continuation target must produce zero writes');

    // round-2 regression: a single valid continuation item in batch still works end-to-end
    const contOut = svc.reconcileBatchPack({
      projectId: 'proj_bp', threadId: 'thr_bp',
      items: [
        { source_label: 'solo_new', raw_text: handoffJson('solo_new', 'fresh alongside continuation') },
        { source_label: 'solo_cont', raw_text: handoffJson('solo_cont', 'valid continuation', { base_anchor_id: headNow }) },
      ],
    });
    const contItem = contOut.items.find((i) => i.source_label === 'solo_cont');
    assert.equal(contItem?.route, 'ingest');
    assert.equal(contItem?.stream_id, 'strm_main');

    // commit-phase regression: a continuation that only fails inside save preparation
    // (invalid mailbox ack) must still leave the earlier adoption uncommitted because
    // the batch has a single atomic commit boundary.
    const beforeAtomicCount = (svc.getStatus('proj_bp', 'thr_bp').streams as unknown[]).length;
    const atomicHead = (svc.getStatus('proj_bp', 'thr_bp').streams as Array<{ stream_id: string; head_anchor_id?: string }>).find((row) => row.stream_id === 'strm_main')!.head_anchor_id!;
    assert.throws(
      () => svc.reconcileBatchPack({
        projectId: 'proj_bp', threadId: 'thr_bp',
        items: [
          { source_label: 'atomic_first', raw_text: handoffJson('atomic_first', 'must roll back with the batch') },
          { source_label: 'atomic_bad_ack', raw_text: handoffJson('atomic_bad_ack', 'invalid ack continuation', {
            base_anchor_id: atomicHead,
            mailbox_ack: { batch_id: 'batch_missing', message_ids: ['msg_missing'] },
          }) },
        ],
      }),
      /Invalid mailbox acknowledgement/,
    );
    assert.equal((svc.getStatus('proj_bp', 'thr_bp').streams as unknown[]).length, beforeAtomicCount, 'commit-phase failure must produce zero writes');

    // Pack is a post-commit derived phase: failure must honestly say the batch committed,
    // rather than pretending the whole operation vanished.
    const beforePackFailCount = (svc.getStatus('proj_bp', 'thr_bp').streams as unknown[]).length;
    let packPhaseError: unknown;
    try {
      svc.reconcileBatchPack({
        projectId: 'proj_bp', threadId: 'thr_bp',
        items: [{ source_label: 'packfail_src', raw_text: handoffJson('packfail_src', 'committed before pack failure') }],
        budget: { effective_context_budget: 1, per_turn_input_limit: 16, budget_confidence: 'exact', supports_attachments: false },
      });
    } catch (err) {
      packPhaseError = err;
    }
    assert.ok(packPhaseError instanceof BatchPackPhaseError);
    assert.equal((packPhaseError as BatchPackPhaseError).stage, 'pack');
    assert.match((packPhaseError as Error).message, /batch commit succeeded .* pack phase failed/);
    assert.equal(
      (svc.getStatus('proj_bp', 'thr_bp').streams as unknown[]).length,
      beforePackFailCount + 1,
      'pack failure is post-commit and must leave the complete adoption state honestly visible',
    );

    // CLI end-to-end with --item repeatable flags
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-bp-files-'));
    fs.writeFileSync(path.join(dir, 'claude.md'), handoffJson('x1', 'claude reply'));
    fs.writeFileSync(path.join(dir, 'grok.md'), handoffJson('x2', 'grok reply'));
    const cli = runCli(home, [
      'reconcile', 'batch-pack', '--project', 'proj_bp', '--thread', 'thr_bp',
      '--item', `cli_a=${path.join(dir, 'claude.md')}`,
      '--item', `cli_b=${path.join(dir, 'grok.md')}`,
    ]);
    assert.equal(cli.status, 0, cli.stderr);
    const cliOut = JSON.parse(cli.stdout) as { items: Array<{ source_label: string }> };
    assert.deepEqual(cliOut.items.map((i) => i.source_label).sort(), ['cli_a', 'cli_b']);
    fs.rmSync(dir, { recursive: true, force: true });
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('handoff pack CLI: plain pack without migrate id, and web save/batch-pack API alignment', async () => {
  const home = makeTempHome('handoff-unified');
  try {
    const init = runCli(home, ['init', '--project', 'proj_hu', '--thread', 'thr_hu']);
    assert.equal(init.status, 0, init.stderr);

    // plain pack path (no migrate id) works without --authorize
    const pack = runCli(home, ['handoff', 'pack', '--project', 'proj_hu', '--thread', 'thr_hu']);
    assert.equal(pack.status, 0, pack.stderr);
    const packJson = JSON.parse(pack.stdout) as { full_markdown?: string; envelope?: unknown };
    assert.ok(packJson.full_markdown || packJson.envelope, 'plain pack must produce envelope');

    // migrate path without --authorize must be rejected (certified operation)
    const migNoAuth = runCli(home, ['handoff', 'pack', '--project', 'proj_hu', '--thread', 'thr_hu', '--migrate-to-host-session-id', 'hs_new_window']);
    assert.notEqual(migNoAuth.status, 0);
    assert.match(migNoAuth.stderr, /authorize/);

    // Web API alignment: /api/save adopt then ingest routing, /api/reconcile/batch-pack
    const svc = new ThreadPassService({ homeDir: home });
    const web = await startThreadPassWeb({ service: svc, idleTimeoutMs: 60_000, confirmationMode: 'legacy_test' });
    try {
      const hdrs = { 'Content-Type': 'application/json', 'X-ThreadPass-Token': web.token };
      const post = async (endpoint: string, body: Record<string, unknown>) => {
        const res = await fetch(`http://127.0.0.1:${web.port}${endpoint}`, {
          method: 'POST', headers: hdrs, body: JSON.stringify(body),
        });
        return { status: res.status, json: (await res.json()) as Record<string, unknown> };
      };

      const adopted = await post('/api/save', {
        projectId: 'proj_hu', threadId: 'thr_hu',
        rawText: handoffJson('web_ai', 'web save first'),
        sourceLabel: 'web_ai',
      });
      assert.equal(adopted.status, 200, JSON.stringify(adopted.json));
      assert.equal(adopted.json.route, 'adopt');

      const adoptedAnchor = (adopted.json.result as { anchor_id: string }).anchor_id;
      const updated = await post('/api/save', {
        projectId: 'proj_hu', threadId: 'thr_hu',
        rawText: handoffJson('web_ai', 'web save update', { base_anchor_id: adoptedAnchor }),
        streamId: adopted.json.stream_id as string,
      });
      assert.equal(updated.status, 200);
      assert.equal(updated.json.route, 'ingest');

      // /api/save must fail closed on silently-meaningless shape fields like sibling mutation endpoints
      const junkSave = await post('/api/save', {
        projectId: 'proj_hu', threadId: 'thr_hu',
        rawText: handoffJson('web_ai', 'web save junk'),
        junkField: 'swallow-me',
      });
      assert.equal(junkSave.status, 400, 'unknown shape fields must be rejected instead of silently dropped');
      const typoSave = await post('/api/save', {
        projectId: 'proj_hu', threadId: 'thr_hu',
        rawText: handoffJson('web_ai', 'web save typo'),
        expectedBaseAnchor: 'anc_typoed_field_name',
      });
      assert.equal(typoSave.status, 400, 'a misspelled concurrency-control field must fail closed rather than degrade to unprotected save');
      // service-supported parameters must be consumed, not silently dropped
      const badEpoch = await post('/api/save', {
        projectId: 'proj_hu', threadId: 'thr_hu',
        rawText: handoffJson('web_ai', 'web save epoch'),
        hostWindowEpoch: 'not-a-number',
      });
      assert.equal(badEpoch.status, 400, 'hostWindowEpoch must be validated instead of silently dropped');
      assert.match(String(badEpoch.json.error), /hostWindowEpoch must be a non-negative integer/);

      const batch = await post('/api/reconcile/batch-pack', {
        projectId: 'proj_hu', threadId: 'thr_hu',
        items: [
          { source_label: 'wb1', raw_text: handoffJson('wb1', 'web batch one') },
          { source_label: 'wb2', raw_text: handoffJson('wb2', 'web batch two') },
        ],
      });
      assert.equal(batch.status, 200, JSON.stringify(batch.json));
      const batchItems = batch.json.items as Array<{ route: string }>;
      assert.equal(batchItems.length, 2);
      assert.ok((batch.json.pack as Record<string, unknown>).full_markdown);

      // validation failure through API: zero writes, 400 status
      const badBatch = await post('/api/reconcile/batch-pack', {
        projectId: 'proj_hu', threadId: 'thr_hu',
        items: [
          { source_label: 'wb3', raw_text: handoffJson('wb3', 'ok') },
          { source_label: 'wb4', raw_text: '' },
        ],
      });
      assert.equal(badBatch.status, 400);

      // HTML exposes the unified entry points
      const html = await (await fetch(`http://127.0.0.1:${web.port}/?token=${web.token}`)).text();
      for (const id of ['saveStream', 'saveSource', 'saveFiles', 'saveText', 'saveHostStream', 'bpFiles', 'bpGoal', 'bpLabelRows']) {
        assert.ok(html.includes(`id="${id}"`), `Missing Web UI element id="${id}"`);
      }
      assert.ok(html.includes('unifiedHandoff'), 'handoff panel must use the unified action');
    } finally {
      await web.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('save routing: operator base anchor that does not resolve fails closed; payload-only phantom base adopts with loud route_reason', () => {
  const home = makeTempHome('save-unresolved-base');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'proj_ub', threadId: 'thr_ub', mainStreamId: 'strm_main' });

    // Operator-supplied unresolvable base anchor must never silently degrade to adopt.
    assert.throws(
      () =>
        svc.saveUnified({
          projectId: 'proj_ub',
          threadId: 'thr_ub',
          rawText: 'operator continuation attempt',
          expectedBaseAnchorId: 'anc_does_not_exist',
        }),
      /does not resolve to any stream.*refusing to silently adopt/,
      'operator base anchor failing resolution must fail closed',
    );

    // Payload-only phantom base still adopts (content preservation) but the route reason
    // must honestly surface that the continuation intent did not resolve.
    const payloadWithPhantomBase = JSON.stringify({
      summary_text: 'checkpoint with phantom base',
      base_anchor_id: 'anc_phantom',
      recent_turns: ['turn'],
    });
    const adopted = svc.saveUnified({
      projectId: 'proj_ub',
      threadId: 'thr_ub',
      rawText: payloadWithPhantomBase,
      sourceLabel: 'phantom_ai',
    });
    assert.equal(adopted.route, 'adopt');
    assert.match(
      adopted.route_reason,
      /does not resolve in this thread; adopted as disconnected stream/,
      'payload phantom base fallback must surface loudly in route_reason',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('save routing: operator stream id that does not exist in this thread fails closed (round-4)', () => {
  const home = makeTempHome('stream-fail-closed');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'proj_sf', threadId: 'thr_sfa', mainStreamId: 'strm_main' });
    svc.initThread({ projectId: 'proj_sf', threadId: 'thr_sfb', mainStreamId: 'strm_main' });
    const adoptB = svc.saveUnified({
      projectId: 'proj_sf',
      threadId: 'thr_sfb',
      rawText: handoffJson('xs', 'lives in thread B'),
    });
    // A stream that exists in another thread must not silently degrade into a fresh
    // disconnected same-named adoption in this thread.
    assert.throws(
      () =>
        svc.saveUnified({
          projectId: 'proj_sf',
          threadId: 'thr_sfa',
          streamId: adoptB.stream_id,
          rawText: handoffJson('xs', 'cross-thread misroute attempt'),
        }),
      /already exists in thread thr_sfb/,
    );
    // Nothing was written into thread A beyond genesis by the rejected attempt.
    const store = svc.engine.openExistingStore('proj_sf', 'thr_sfa');
    try {
      assert.equal(store.getSpace('thr_sfa')?.journal_last_seq, 1, 'failed routing must be write-free');
    } finally {
      store.close();
    }
    // A genuinely new id remains the supported pre-naming adopt flow, loudly reasoned.
    const named = svc.saveUnified({
      projectId: 'proj_sf',
      threadId: 'thr_sfa',
      streamId: 'strm_newname',
      rawText: handoffJson('xs', 'pre-named new stream'),
    });
    assert.equal(named.route, 'adopt');
    assert.equal(named.stream_id, 'strm_newname');
    assert.match(named.route_reason, /does not exist yet/);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('web /api/init and /api/ingest accept service-supported sessionBeacon/accountScope identity metadata', async () => {
  const home = makeTempHome('web-identity-parity');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const web = await startThreadPassWeb({ service: svc, idleTimeoutMs: 60_000, confirmationMode: 'legacy_test' });
    try {
      const hdrs = { 'Content-Type': 'application/json', 'X-ThreadPass-Token': web.token };
      const post = async (endpoint: string, body: Record<string, unknown>) => {
        const res = await fetch(`http://127.0.0.1:${web.port}${endpoint}`, {
          method: 'POST', headers: hdrs, body: JSON.stringify(body),
        });
        return { status: res.status, json: (await res.json()) as Record<string, unknown> };
      };
      const beacon = `thp-sid-${'a'.repeat(32)}`;

      // service consumes sessionBeacon/accountScope through TranscriptInputOptions on init/ingest,
      // so the web shape must not reject them as unknown keys.
      const init = await post('/api/init', {
        projectId: 'proj_wip', threadId: 'thr_wip', mainStreamId: 'strm_main_wip',
        sessionBeacon: beacon,
        accountScope: 'web-init-account',
      });
      assert.equal(init.status, 200, JSON.stringify(init.json));

      const adopt = await post('/api/adopt', {
        projectId: 'proj_wip', threadId: 'thr_wip', sourceLabel: 'wip_ai',
        rawText: handoffJson('wip_ai', 'worker for identity parity'),
      });
      assert.equal(adopt.status, 200, JSON.stringify(adopt.json));
      const workerStream = adopt.json.stream_id as string;
      const adoptAnchor = adopt.json.anchor_id as string;

      const ingest = await post('/api/ingest', {
        projectId: 'proj_wip', threadId: 'thr_wip', streamId: workerStream,
        rawText: handoffJson('wip_ai', 'worker update with identity metadata', { base_anchor_id: adoptAnchor }),
        transcriptFilePath: '/worker/transcript.jsonl',
        sessionBeacon: beacon,
        accountScope: 'web-ingest-account',
      });
      assert.equal(ingest.status, 200, JSON.stringify(ingest.json));
      const locators = ingest.json.transcript_locators as Array<Record<string, unknown>>;
      assert.ok(
        locators.some((l) => l.session_beacon === beacon && l.beacon_match_mode === 'operator_explicit'),
        'operator sessionBeacon must bind into the transcript locator instead of being rejected at the web shape boundary',
      );

      // the fields must genuinely be consumed: invalid beacon still fails validation
      const badBeacon = await post('/api/ingest', {
        projectId: 'proj_wip', threadId: 'thr_wip', streamId: workerStream,
        rawText: handoffJson('wip_ai', 'worker update with bad beacon', { base_anchor_id: ingest.json.anchor_id }),
        sessionBeacon: 'not-a-valid-beacon',
      });
      assert.equal(badBeacon.status, 400, 'invalid sessionBeacon must fail validation instead of being silently swallowed');
      assert.match(String(badBeacon.json.error), /thp-sid/);
    } finally {
      await web.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

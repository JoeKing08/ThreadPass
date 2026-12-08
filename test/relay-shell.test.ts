import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { ThreadPassService } from '../src/apps/threadpass/shell/service.js';
import { startThreadPassWeb } from '../src/apps/threadpass/shell/web.js';
import { reconcileAuthorizationContent } from '../src/apps/threadpass/shell/trust.js';
import { sha256Hex } from '../src/core/canonical.js';

function homeOf(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-relay-${label}-`));
}
function initSvc(home: string) {
  const svc = new ThreadPassService({ homeDir: home });
  svc.initThread({ projectId: 'p_relay', threadId: 't_relay', mainStreamId: 'main' });
  return { svc };
}
function streamIds(svc: ThreadPassService): string[] {
  const store = svc.engine.openExistingStore('p_relay', 't_relay');
  try { return store.listLineages('t_relay').map((r) => r.lineage_id).sort(); } finally { store.close(); }
}

test('Web /api/relay compound gesture: prepare then ceremony commit fans out workers', async () => {
  const home = homeOf('web');
  const { svc } = initSvc(home);
  const web = await startThreadPassWeb({ service: svc, initialProjectId: 'p_relay', initialThreadId: 't_relay', confirmationMode: 'legacy_test' });
  try {
    const hdrs = {
      'Content-Type': 'application/json',
      'X-ThreadPass-Token': web.token,
      Origin: `http://127.0.0.1:${web.port}`,
    };
    const post = async (endpoint: string, payload: Record<string, unknown>) => {
      const r = await fetch(`http://127.0.0.1:${web.port}${endpoint}`, {
        method: 'POST',
        headers: hdrs,
        body: JSON.stringify(payload),
      });
      return { status: r.status, body: (await r.json()) as Record<string, unknown> };
    };

    const html = await (await fetch(`http://127.0.0.1:${web.port}/?token=${web.token}`)).text();
    // two-card UI: relay folded into the 出 card — brief rows + readonly draft + two-step handlers
    assert.ok(html.includes('id="briefRows"'), 'out card brief rows container present');
    assert.ok(html.includes('id="outDraft"'), 'out card mechanical-merge draft review area present');
    assert.ok(html.includes('id="outMechanical"'), 'out card direct mechanical merge checkbox present');
    assert.ok(html.includes('doOutCommit'), 'out card commit-step handler present');
    assert.ok(!html.includes('id="relayDraft"'), 'standalone relay panel removed');
    assert.ok(html.includes('合并并派发模式不支持 actAsMain'), 'actAsMain rejection guidance present');

    const items = [
      { source_label: 'ra', raw_text: 'assistant: RA evidence' },
      { source_label: 'rb', raw_text: 'assistant: RB evidence' },
    ];
    const relayBeacon = `thp-sid-${'e'.repeat(32)}`;
    const relayUploadText = 'user: relay seed\nassistant: ready';
    const briefs = [
      {
        taskBrief: 'relay worker one',
        sessionBeacon: relayBeacon,
        accountScope: 'relay-acct-a',
        transcriptFilePath: '/tmp/relay-host/transcript.jsonl',
        machineHostname: 'relay-host',
        machineFingerprint: 'relay-fp',
        cloudProvider: 'relay-provider',
        remoteUri: 'https://worker.example/relay/session',
        hostSessionId: 'relay-native-1',
        uploadedTranscriptText: relayUploadText,
        uploadedTranscriptFilename: 'relay-seed.txt',
        transcriptNote: 'relay operator note',
      },
      { taskBrief: 'relay worker two' },
    ];
    const prepare = await post('/api/relay/prepare', {
      projectId: 'p_relay', threadId: 't_relay', items, briefs, mainGoal: 'relay merge',
    });
    assert.equal(prepare.status, 200, JSON.stringify(prepare.body));
    assert.equal((prepare.body.items as unknown[]).length, 2);
    assert.ok(prepare.body.commit_txn_id);
    assert.ok(prepare.body.receipt_draft);
    assert.ok(prepare.body.signing_content);
    assert.ok((prepare.body.source_stream_ids as unknown[]).length >= 2);
    assert.ok(String(prepare.body.receipt_draft).includes(`\"session_beacon\":\"${relayBeacon}\"`), 'relay signing draft must bind the per-brief session beacon');
    assert.ok(String(prepare.body.receipt_draft).includes('\"account_scope\":\"relay-acct-a\"'), 'relay signing draft must bind the per-brief account scope');
    assert.ok(String(prepare.body.receipt_draft).includes('\"host_session_id\":\"relay-native-1\"'), 'relay signing draft must bind per-brief host routing metadata');
    assert.ok(String(prepare.body.receipt_draft).includes(`\"uploaded_transcript_sha256\":\"${sha256Hex(relayUploadText)}\"`), 'relay signing draft must bind the uploaded transcript hash');
    assert.ok(String(prepare.body.receipt_draft).includes('\"transcript_note\":\"relay operator note\"'), 'relay signing draft must bind the per-brief transcript note');

    // commit without a human ceremony challenge must fail closed even with zero conflicts
    const noProof = await post('/api/relay/commit', {
      projectId: 'p_relay', threadId: 't_relay',
      packEnvelopeId: (prepare.body.pack as { envelope_id?: string }).envelope_id,
      sourceStreamIds: prepare.body.source_stream_ids,
      receiptRawText: prepare.body.receipt_draft,
      briefs,
    });
    assert.notEqual(noProof.status, 200, 'ceremony is never skipped, zero-conflict included');

    const authText = reconcileAuthorizationContent(String(prepare.body.receipt_draft), undefined, undefined);
    const prep = await post('/api/confirm/prepare', { contentText: authText, purpose: 'accept_import' });
    assert.equal(prep.status, 200);
    const commit = await post('/api/relay/commit', {
      projectId: 'p_relay', threadId: 't_relay',
      packEnvelopeId: (prepare.body.pack as { envelope_id?: string }).envelope_id,
      sourceStreamIds: prepare.body.source_stream_ids,
      receiptRawText: prepare.body.receipt_draft,
      briefs,
      mainGoal: 'relay merge',
      confirmChallengeId: prep.body.challenge_id,
      confirmContentSha256: prep.body.content_sha256,
    });
    assert.equal(commit.status, 200, JSON.stringify(commit.body));
    assert.ok(commit.body.reconciliation);
    const fanout = commit.body.fanout as { workers?: Array<{ worker_stream_id: string; session_beacon?: string }> };
    assert.equal((fanout.workers ?? []).length, 2, 'fan-out half must dispatch one worker per brief');
    assert.equal(fanout.workers?.[0]?.session_beacon, relayBeacon, 'relay commit must forward the per-brief session beacon into fan-out');
  } finally {
    await web.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Web /api/relay matrix: merge-only zero-briefs shape and sourceStreamIds mechanical union', async () => {
  const home = homeOf('web-matrix');
  const { svc } = initSvc(home);
  const a = svc.adoptExternal({ projectId: 'p_relay', threadId: 't_relay', sourceLabel: 'ma', rawText: 'assistant: MA' });
  const b = svc.adoptExternal({ projectId: 'p_relay', threadId: 't_relay', sourceLabel: 'mb', rawText: 'assistant: MB' });
  const web = await startThreadPassWeb({ service: svc, initialProjectId: 'p_relay', initialThreadId: 't_relay', confirmationMode: 'legacy_test' });
  try {
    const hdrs = {
      'Content-Type': 'application/json',
      'X-ThreadPass-Token': web.token,
      Origin: `http://127.0.0.1:${web.port}`,
    };
    const post = async (endpoint: string, payload: Record<string, unknown>) => {
      const r = await fetch(`http://127.0.0.1:${web.port}${endpoint}`, {
        method: 'POST',
        headers: hdrs,
        body: JSON.stringify(payload),
      });
      return { status: r.status, body: (await r.json()) as Record<string, unknown> };
    };

    // many-to-one merge-only over existing in-thread streams: zero briefs, no items
    const prepare = await post('/api/relay/prepare', {
      projectId: 'p_relay', threadId: 't_relay',
      sourceStreamIds: [a.stream_id, b.stream_id],
      briefs: [],
      mainGoal: 'matrix merge',
    });
    assert.equal(prepare.status, 200, JSON.stringify(prepare.body));
    assert.ok(!String(prepare.body.receipt_draft).includes('[threadpass-relay-dispatch-plan]'), 'merge-only draft carries no dispatch plan');

    const prep = await post('/api/confirm/prepare', { contentText: prepare.body.receipt_draft, purpose: 'accept_import' });
    assert.equal(prep.status, 200);
    const commit = await post('/api/relay/commit', {
      projectId: 'p_relay', threadId: 't_relay',
      packEnvelopeId: (prepare.body.pack as { envelope_id?: string }).envelope_id,
      sourceStreamIds: prepare.body.source_stream_ids,
      receiptRawText: prepare.body.receipt_draft,
      mainGoal: 'matrix merge',
      briefs: [],
      confirmChallengeId: prep.body.challenge_id,
      confirmContentSha256: prep.body.content_sha256,
    });
    assert.equal(commit.status, 200, JSON.stringify(commit.body));
    assert.ok(commit.body.reconciliation, 'merge committed');
    assert.equal(commit.body.fanout, undefined, 'merge-only shape has no fanout phase — merge is terminal');

    // strict equality: even a whitespace edit of the receipt must fail closed.
    // advance one source — re-packing the fully absorbed unchanged sources is vacuous under spec §2.5
    svc.ingestReply({ projectId: 'p_relay', threadId: 't_relay', streamId: a.stream_id, rawText: 'assistant: MA interim round' });
    const prepare2 = await post('/api/relay/prepare', {
      projectId: 'p_relay', threadId: 't_relay',
      sourceStreamIds: [a.stream_id, b.stream_id],
      briefs: [],
    });
    assert.equal(prepare2.status, 200);
    const editedAuth = String(prepare2.body.receipt_draft) + '\noperator edit';
    const prep2 = await post('/api/confirm/prepare', { contentText: editedAuth, purpose: 'accept_import' });
    const tampered = await post('/api/relay/commit', {
      projectId: 'p_relay', threadId: 't_relay',
      packEnvelopeId: (prepare2.body.pack as { envelope_id?: string }).envelope_id,
      sourceStreamIds: prepare2.body.source_stream_ids,
      receiptRawText: editedAuth,
      briefs: [],
      confirmChallengeId: prep2.body.challenge_id,
      confirmContentSha256: prep2.body.content_sha256,
    });
    assert.notEqual(tampered.status, 200, 'edited receipt must fail closed — editing banned');

    // dead shape parameters: conflict confirmations are structurally meaningless in relay.
    // advance one source so the re-pack is incremental — a re-pack over the fully absorbed
    // unchanged sources would be vacuous and fail closed under spec §2.5 before the
    // dead-parameter path is even reached.
    svc.ingestReply({ projectId: 'p_relay', threadId: 't_relay', streamId: a.stream_id, rawText: 'assistant: MA round two' });
    const prepare3 = await post('/api/relay/prepare', {
      projectId: 'p_relay', threadId: 't_relay',
      sourceStreamIds: [a.stream_id, b.stream_id],
      briefs: [],
    });
    assert.equal(prepare3.status, 200);
    const deadTopics = await post('/api/relay/commit', {
      projectId: 'p_relay', threadId: 't_relay',
      packEnvelopeId: (prepare3.body.pack as { envelope_id?: string }).envelope_id,
      sourceStreamIds: prepare3.body.source_stream_ids,
      receiptRawText: prepare3.body.receipt_draft,
      briefs: [],
      confirmedConflictTopics: ['some_topic'],
    });
    assert.notEqual(deadTopics.status, 200);
    assert.match(JSON.stringify(deadTopics.body), /zero conflicts|nothing to confirm/);

  } finally {
    await web.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Web /api/relay rejects actAsMain and unsupported brief fields without silent drops', async () => {
  const home = homeOf('web-reject');
  const { svc } = initSvc(home);
  const web = await startThreadPassWeb({ service: svc, initialProjectId: 'p_relay', initialThreadId: 't_relay', confirmationMode: 'legacy_test' });
  try {
    const hdrs = {
      'Content-Type': 'application/json',
      'X-ThreadPass-Token': web.token,
      Origin: `http://127.0.0.1:${web.port}`,
    };
    const post = async (endpoint: string, payload: Record<string, unknown>) => {
      const r = await fetch(`http://127.0.0.1:${web.port}${endpoint}`, {
        method: 'POST',
        headers: hdrs,
        body: JSON.stringify(payload),
      });
      return { status: r.status, body: (await r.json()) as Record<string, unknown> };
    };
    const items = [{ source_label: 'ra', raw_text: 'assistant: RA' }];
    const actAsMain = await post('/api/relay/prepare', {
      projectId: 'p_relay', threadId: 't_relay', items,
      briefs: [{ taskBrief: 'x', actAsMain: true }],
    });
    assert.notEqual(actAsMain.status, 200);
    assert.match(JSON.stringify(actAsMain.body), /actAsMain.*single-fork|actAsMain/i);

    const unknownField = await post('/api/relay/prepare', {
      projectId: 'p_relay', threadId: 't_relay', items,
      briefs: [{ taskBrief: 'x', confirmChallengeId: 'ch_fake' }],
    });
    assert.notEqual(unknownField.status, 200);
    assert.match(JSON.stringify(unknownField.body), /unsupported field/);

    const invalidBeacon = await post('/api/relay/prepare', {
      projectId: 'p_relay', threadId: 't_relay', items,
      briefs: [{ taskBrief: 'x', sessionBeacon: 'not-a-beacon' }],
    });
    assert.notEqual(invalidBeacon.status, 200);
    assert.match(JSON.stringify(invalidBeacon.body), /sessionBeacon.*thp-sid/);
    const invalidAccount = await post('/api/relay/prepare', {
      projectId: 'p_relay', threadId: 't_relay', items,
      briefs: [{ taskBrief: 'x', accountScope: 'acct\nbad' }],
    });
    assert.notEqual(invalidAccount.status, 200);
    assert.match(JSON.stringify(invalidAccount.body), /accountScope.*single-line/);
    const invalidHost = await post('/api/relay/prepare', {
      projectId: 'p_relay', threadId: 't_relay', items,
      briefs: [{ taskBrief: 'x', hostSessionId: 'native\nbad' }],
    });
    assert.notEqual(invalidHost.status, 200);
    assert.match(JSON.stringify(invalidHost.body), /hostSessionId.*single-line/);
    assert.deepEqual(streamIds(svc), ['main'], 'invalid relay fan-out identity metadata must fail before adopting any item');

    const mixedInputs = await post('/api/relay/prepare', {
      projectId: 'p_relay', threadId: 't_relay', items, sourceStreamIds: ['main'], briefs: [{ taskBrief: 'x' }],
    });
    assert.notEqual(mixedInputs.status, 200);
    // mixed items+sources is legal since xiaoA round-2 — but main as a merge source remains a
    // causality category error, so this exact combination still fails closed for the right reason
    assert.match(JSON.stringify(mixedInputs.body), /main\/coordinator lineage|category error|not both|either file items/);

    // xaudit4 r18: top-level allowlist — unknown/misplaced fields fail closed, not silently dropped
    const topLevelJunk = await post('/api/relay/prepare', {
      projectId: 'p_relay', threadId: 't_relay', items,
      briefs: [{ taskBrief: 'x' }],
      receiptRawText: 'not a prepare field',
    });
    assert.notEqual(topLevelJunk.status, 200);
    assert.match(JSON.stringify(topLevelJunk.body), /silently meaningless/);

    const commitItems = await post('/api/relay/commit', {
      projectId: 'p_relay', threadId: 't_relay', items,
      packEnvelopeId: 'env_x', sourceStreamIds: [], receiptRawText: 'x', briefs: [],
    });
    assert.notEqual(commitItems.status, 200);
    assert.match(JSON.stringify(commitItems.body), /silently meaningless/);

    // xaudit5 r8: /api/out briefs unknown fields fail closed — parity with relay brief validation
    const outJunkBrief = await post('/api/out', {
      projectId: 'p_relay', threadId: 't_relay',
      briefs: [{ taskBrief: 'x', junkField: 'swallow-me' }],
    });
    assert.notEqual(outJunkBrief.status, 200);
    assert.match(JSON.stringify(outJunkBrief.body), /unsupported field/);

    // xaudit5 r16: /api/recover + /api/migrate allowlists — write endpoints missed by the follow-up enumeration
    const recoverJunk = await post('/api/recover', {
      projectId: 'p_relay', threadId: 't_relay', streamId: 'strm_x', junkField: 'swallow-me',
    });
    assert.notEqual(recoverJunk.status, 200);
    assert.match(JSON.stringify(recoverJunk.body), /silently meaningless/);
    const migrateJunk = await post('/api/migrate', {
      kind: 'consensus', projectId: 'p_relay', threadId: 't_relay', outDir: '/tmp/x', junkField: 'swallow-me',
    });
    assert.notEqual(migrateJunk.status, 200);
    assert.match(JSON.stringify(migrateJunk.body), /silently meaningless/);
  } finally {
    await web.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('CLI thp relay two-phase: prepare emits pack id, commit re-derives draft, actAsMain and bad shapes rejected', () => {
  const home = homeOf('cli');
  try {
    initSvc(home);
    const cli = path.resolve('dist/src/apps/threadpass/shell/cli.js');
    const run = (args: string[]) => {
      const r = spawnSync(process.execPath, [cli, ...args], { env: { ...process.env, THREADPASS_HOME: home }, encoding: 'utf8' });
      return { status: r.status ?? 1, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
    };
    const itemFile = path.join(home, 'evidence_a.md');
    fs.writeFileSync(itemFile, 'assistant: relay cli evidence A');
    const itemFile2 = path.join(home, 'evidence_b.md');
    fs.writeFileSync(itemFile2, 'assistant: relay cli evidence B');
    const prepArgs = [
      'relay', 'prepare', '--project', 'p_relay', '--thread', 't_relay',
      '--item', `ra=${itemFile}`, '--item', `rb=${itemFile2}`,
    ];

    const bareRelay = run(['relay', '--project', 'p_relay', '--thread', 't_relay']);
    assert.notEqual(bareRelay.status, 0);
    assert.match(bareRelay.stderr + bareRelay.stdout, /two-phase gesture/);

    const noInputs = run(['relay', 'prepare', '--project', 'p_relay', '--thread', 't_relay']);
    assert.notEqual(noInputs.status, 0);
    assert.match(noInputs.stderr + noInputs.stdout, /--item|--source/);

    // main as a merge source is a causality category error regardless of shape mixing —
    // probe it on the pure-sources path so the rejection is direct, not masked by adoption order
    const mainSource = run(['relay', 'prepare', '--project', 'p_relay', '--thread', 't_relay', '--source', 'main']);
    assert.notEqual(mainSource.status, 0);
    assert.match(mainSource.stderr + mainSource.stdout, /main\/coordinator lineage|category error|absorb shape/);

    const actAsMain = run([...prepArgs, '--brief', 'x', '--act-as-main']);
    assert.notEqual(actAsMain.status, 0);
    assert.match(actAsMain.stderr + actAsMain.stdout, /rejects actAsMain|thp fork --act-as-main/);

    // prepare phase succeeds and emits the pack envelope id for direct commit entry
    const prepare = run([...prepArgs, '--brief', 'cli relay worker']);
    assert.equal(prepare.status, 0, prepare.stderr);
    const prepareJson = JSON.parse(prepare.stdout) as {
      receipt_draft?: string;
      signing_content?: string;
      source_stream_ids?: string[];
      pack?: { envelope_id?: string };
    };
    assert.ok(prepareJson.receipt_draft, 'prepare must emit the mechanical union draft');
    assert.ok(prepareJson.receipt_draft?.includes('[threadpass-relay-dispatch-plan]'), 'multi-brief draft embeds the dispatch plan');
    const packId = prepareJson.pack?.envelope_id;
    assert.ok(packId, 'prepare must emit the pack envelope id');
    assert.match(prepare.stderr, /relay commit --project/);

    // interrupted-ceremony retry: commit without --authorize fails AFTER draft rebuild but merge NOT committed;
    // re-running commit does not hit re-adoption because the pack carries the sources
    const commitBase = ['relay', 'commit', '--project', 'p_relay', '--thread', 't_relay', '--pack', String(packId), '--brief', 'cli relay worker'];
    const noAuth = run(commitBase);
    assert.notEqual(noAuth.status, 0);
    assert.match(noAuth.stderr + noAuth.stdout, /requires --authorize|interactive terminal/);
    const noAuthRetry = run(commitBase);
    assert.notEqual(noAuthRetry.status, 0);
    assert.match(noAuthRetry.stderr + noAuthRetry.stdout, /requires --authorize|interactive terminal/);

    const missingPack = run(['relay', 'commit', '--project', 'p_relay', '--thread', 't_relay', '--pack', 'pack_nonexistent', '--brief', 'x']);
    assert.notEqual(missingPack.status, 0);
    assert.match(missingPack.stderr + missingPack.stdout, /not found|run thp relay prepare first/);

    // pack envelope id hardening: traversal-shaped ids rejected before any filesystem resolution
    const traversal = run(['relay', 'commit', '--project', 'p_relay', '--thread', 't_relay', '--pack', '../../../etc/passwd', '--brief', 'x']);
    assert.notEqual(traversal.status, 0);
    assert.match(traversal.stderr + traversal.stdout, /pack_envelope_id|plain identifiers/);

    const commitActAsMain = run([...commitBase, '--act-as-main']);
    assert.notEqual(commitActAsMain.status, 0);
    assert.match(commitActAsMain.stderr + commitActAsMain.stdout, /rejects actAsMain|thp fork --act-as-main/);

    // merge-only shape: zero briefs prepare draft carries no dispatch plan section
    const itemFile3 = path.join(home, 'evidence_c.md');
    fs.writeFileSync(itemFile3, 'assistant: relay cli evidence C');
    const itemFile4 = path.join(home, 'evidence_d.md');
    fs.writeFileSync(itemFile4, 'assistant: relay cli evidence D');
    const mergeOnly = run([
      'relay', 'prepare', '--project', 'p_relay', '--thread', 't_relay',
      '--item', `rc=${itemFile3}`, '--item', `rd=${itemFile4}`,
    ]);
    assert.equal(mergeOnly.status, 0, mergeOnly.stderr);
    const mergeJson = JSON.parse(mergeOnly.stdout) as { receipt_draft?: string };
    assert.ok(!mergeJson.receipt_draft?.includes('[threadpass-relay-dispatch-plan]'), 'merge-only draft carries no dispatch plan');
    assert.match(mergeOnly.stderr, /many-to-one merge-only/);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

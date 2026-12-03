import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { ThreadPassService } from '../src/apps/threadpass/shell/service.js';
import { startThreadPassWeb } from '../src/apps/threadpass/shell/web.js';
import { reconcileAuthorizationContent } from '../src/apps/threadpass/shell/trust.js';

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
    assert.ok(html.includes('id="relayBriefRows"'), 'relay panel brief rows container present');
    assert.ok(html.includes('id="relayDraft"'), 'relay draft review area present');
    assert.ok(html.includes('doRelayPrepare'), 'relay prepare handler present');
    assert.ok(html.includes('doRelayCommit'), 'relay commit handler present');
    assert.ok(html.includes('actAsMain 在复合手势中显式拒绝'), 'actAsMain rejection guidance present');

    const items = [
      { source_label: 'ra', raw_text: 'assistant: RA evidence' },
      { source_label: 'rb', raw_text: 'assistant: RB evidence' },
    ];
    const briefs = [{ taskBrief: 'relay worker one' }, { taskBrief: 'relay worker two' }];
    const prepare = await post('/api/relay/prepare', {
      projectId: 'p_relay', threadId: 't_relay', items, briefs, mainGoal: 'relay merge',
    });
    assert.equal(prepare.status, 200, JSON.stringify(prepare.body));
    assert.equal((prepare.body.items as unknown[]).length, 2);
    assert.ok(prepare.body.commit_txn_id);
    assert.ok(prepare.body.receipt_draft);
    assert.ok(prepare.body.signing_content);
    assert.ok((prepare.body.source_stream_ids as unknown[]).length >= 2);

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
    const fanout = commit.body.fanout as { workers?: Array<{ worker_stream_id: string }> };
    assert.equal((fanout.workers ?? []).length, 2, 'fan-out half must dispatch one worker per brief');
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

    const emptyBriefs = await post('/api/relay/prepare', {
      projectId: 'p_relay', threadId: 't_relay', items, briefs: [],
    });
    assert.notEqual(emptyBriefs.status, 200);
    assert.match(JSON.stringify(emptyBriefs.body), /briefs/);
  } finally {
    await web.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('CLI thp relay: prepare-only is write-light, actAsMain and missing pieces rejected', () => {
  const home = homeOf('cli');
  try {
    initSvc(home);
    const cli = path.resolve('dist/src/apps/threadpass/shell/cli.js');
    const run = (args: string[]) => {
      try {
        return { status: 0, stdout: execFileSync(process.execPath, [cli, ...args], { env: { ...process.env, THREADPASS_HOME: home }, encoding: 'utf8' }), stderr: '' };
      } catch (err) {
        const e = err as { status?: number; stdout?: string; stderr?: string };
        return { status: e.status ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
      }
    };
    const itemFile = path.join(home, 'evidence_a.md');
    fs.writeFileSync(itemFile, 'assistant: relay cli evidence A');
    const itemFile2 = path.join(home, 'evidence_b.md');
    fs.writeFileSync(itemFile2, 'assistant: relay cli evidence B');
    const baseArgs = [
      'relay', '--project', 'p_relay', '--thread', 't_relay',
      '--item', `ra=${itemFile}`, '--item', `rb=${itemFile2}`,
    ];

    const noBriefs = run([...baseArgs, '--prepare-only']);
    assert.notEqual(noBriefs.status, 0);
    assert.match(noBriefs.stderr + noBriefs.stdout, /requires at least one --brief/);

    const actAsMain = run([...baseArgs, '--brief', 'x', '--act-as-main', '--prepare-only']);
    assert.notEqual(actAsMain.status, 0);
    assert.match(actAsMain.stderr + actAsMain.stdout, /rejects actAsMain.*single fork|thp fork --act-as-main/);

    const prepareOnly = run([...baseArgs, '--brief', 'cli relay worker', '--prepare-only']);
    assert.equal(prepareOnly.status, 0, prepareOnly.stderr);
    const prepareJson = JSON.parse(prepareOnly.stdout) as {
      receipt_draft?: string;
      signing_content?: string;
      commit_txn_id?: string;
      source_stream_ids?: string[];
    };
    assert.ok(prepareJson.receipt_draft, 'prepare-only must emit the mechanical union draft');
    assert.ok(prepareJson.signing_content);
    assert.ok((prepareJson.source_stream_ids ?? []).length >= 2);

    const noAuthFile = path.join(home, 'evidence_c.md');
    fs.writeFileSync(noAuthFile, 'assistant: relay cli evidence C');
    const noAuth = run([
      'relay', '--project', 'p_relay', '--thread', 't_relay',
      '--item', `rc=${noAuthFile}`,
      '--brief-json', JSON.stringify({ taskBrief: 'cli relay worker 2', workerStreamId: 'relay_cli_w2' }),
    ]);
    assert.notEqual(noAuth.status, 0);
    assert.match(noAuth.stderr + noAuth.stdout, /requires --authorize|interactive terminal/);

    const unknownField = run([...baseArgs, '--brief-json', '{"taskBrief":"x","actAsMain":true}', '--prepare-only']);
    assert.notEqual(unknownField.status, 0);
    assert.match(unknownField.stderr + unknownField.stdout, /unsupported field/);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

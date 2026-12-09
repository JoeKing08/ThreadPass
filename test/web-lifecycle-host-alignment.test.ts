import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ThreadPassService } from '../src/apps/threadpass/shell/service.js';
import { startThreadPassWeb } from '../src/apps/threadpass/shell/web.js';

function makeTempHome(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-web-align-${label}-`));
}

test('Web parity: lifecycle observe/status, recover, harvest, host diagnostics, native-resume endpoints', async () => {
  const home = makeTempHome('lifecycle-host');
  const svc = new ThreadPassService({ homeDir: home });
  const init = svc.initThread({ projectId: 'proj_wla', threadId: 'thr_wla', mainStreamId: 'strm_main' });
  const web = await startThreadPassWeb({ service: svc, idleTimeoutMs: 60_000, confirmationMode: 'legacy_test' });
  const hdrs = { 'Content-Type': 'application/json', 'X-ThreadPass-Token': web.token };
  const post = async (endpoint: string, body: Record<string, unknown>) => {
    const res = await fetch(`http://127.0.0.1:${web.port}${endpoint}`, {
      method: 'POST',
      headers: hdrs,
      body: JSON.stringify(body),
    });
    return { status: res.status, json: (await res.json()) as Record<string, unknown> };
  };
  try {
    // 1. HTML exposes the new lifecycle/host panel controls and stays free of innerHTML
    const html = await (await fetch(`http://127.0.0.1:${web.port}/?token=${web.token}`)).text();
    for (const id of [
      'panel-lifecycle',
      'lcStream', 'lcState', 'lcSource', 'lcEvidence',
      'recStream', 'recRecoveryStream', 'recReason',
      'hvStream', 'hvHost', 'hvRoots', 'hvMaxEvents',
      'hostProduct',
      'nrStream', 'nrAnchor', 'nrTarget', 'nrFingerprint', 'nrWriteText',
      'lcOut',
    ]) {
      assert.ok(html.includes(`id="${id}"`), `Missing Web UI element id="${id}"`);
    }
    assert.equal(html.toLowerCase().includes('innerhtml'), false);

    // 2. lifecycle observe + status round-trip through the web API
    const obs = await post('/api/lifecycle/observe', {
      projectId: 'proj_wla', threadId: 'thr_wla', streamId: 'strm_main',
      state: 'unavailable', source: 'web-test', evidence: { probe: 'process_missing' },
    });
    assert.equal(obs.status, 200, JSON.stringify(obs.json));
    assert.equal(obs.json.state, 'unavailable');
    const lcStatus = await post('/api/lifecycle/status', {
      projectId: 'proj_wla', threadId: 'thr_wla', streamId: 'strm_main',
    });
    assert.equal(lcStatus.status, 200);
    assert.equal(lcStatus.json.state, 'unavailable');
    assert.ok((lcStatus.json.observation_ids as string[]).includes(obs.json.observation_id as string));

    // invalid state is rejected
    const badObs = await post('/api/lifecycle/observe', {
      projectId: 'proj_wla', threadId: 'thr_wla', streamId: 'strm_main', state: 'bogus',
    });
    assert.equal(badObs.status, 400);

    // 3. recover creates additive recovery lineage through the web API
    const rec = await post('/api/recover', {
      projectId: 'proj_wla', threadId: 'thr_wla', streamId: 'strm_main', reason: 'web-test-recovery',
    });
    assert.equal(rec.status, 200, JSON.stringify(rec.json));
    assert.ok(typeof rec.json.recovery_stream_id === 'string');
    assert.notEqual(rec.json.recovery_stream_id, 'strm_main');
    assert.ok(typeof rec.json.resurrection_notice === 'string');

    // 4. harvest endpoint with explicit roots
    const transcriptDir = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-harvest-web-'));
    fs.writeFileSync(path.join(transcriptDir, 'host.jsonl'), [
      JSON.stringify({ role: 'user', text: 'hello harvest' }),
      JSON.stringify({ role: 'assistant', text: 'hi there' }),
    ].join('\n'));
    const harv = await post('/api/harvest', {
      projectId: 'proj_wla', threadId: 'thr_wla', streamId: 'strm_main',
      roots: transcriptDir, maxEvents: 4,
    });
    assert.equal(harv.status, 200, JSON.stringify(harv.json));
    fs.rmSync(transcriptDir, { recursive: true, force: true });

    // harvest with unknown host product fails closed
    const badHost = await post('/api/harvest', {
      projectId: 'proj_wla', threadId: 'thr_wla', streamId: 'strm_main', host: 'nonexistent-host',
    });
    assert.equal(badHost.status, 400);
    assert.match(JSON.stringify(badHost.json), /No bundled host adapter/);

    // 5. host diagnostics endpoints
    const hostList = await post('/api/host/list', {});
    assert.equal(hostList.status, 200);
    assert.ok(Array.isArray(hostList.json));
    assert.ok((hostList.json as unknown[]).length >= 4);
    const hostProbe = await post('/api/host/probe', {});
    assert.equal(hostProbe.status, 200);
    assert.ok(Array.isArray(hostProbe.json));
    for (const row of hostProbe.json as unknown as Array<Record<string, unknown>>) {
      assert.ok(typeof row.binary_found === 'boolean');
      assert.equal(row.decision, undefined, 'probe output must not leak route decision');
    }
    const hostRoute = await post('/api/host/route', { product: 'claude-code' });
    assert.equal(hostRoute.status, 200);
    const routeRows = hostRoute.json as unknown as Array<Record<string, unknown>>;
    assert.equal(routeRows.length, 1);
    assert.ok(routeRows[0].decision, 'route output must include decision');
    const badProduct = await post('/api/host/probe', { product: 'nonexistent-host' });
    assert.equal(badProduct.status, 400);

    // 6. native-resume describe + write with operation confirmation challenge
    const targetFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'thp-nr-target-')), 'transcript.jsonl');
    fs.writeFileSync(targetFile, 'ORIGINAL HOST CONTENT\n');
    const planInput = {
      projectId: 'proj_wla', threadId: 'thr_wla', streamId: 'strm_main',
      anchorId: init.anchor_id,
      targetPath: targetFile,
      writeText: 'RESUMED CONTENT\n',
      hostVersionFingerprint: 'web-test-fingerprint',
    };
    const desc = await post('/api/native-resume/describe', planInput);
    assert.equal(desc.status, 200, JSON.stringify(desc.json));
    assert.ok(typeof desc.json.operation_text === 'string');

    // write without confirmation challenge must fail
    const unconfirmed = await post('/api/native-resume/write', planInput);
    assert.equal(unconfirmed.status, 400);
    assert.match(JSON.stringify(unconfirmed.json), /operation confirmation/);
    assert.equal(fs.readFileSync(targetFile, 'utf8'), 'ORIGINAL HOST CONTENT\n', 'unconfirmed write must not touch target');

    // confirmed write executes with backup + post-verify
    const prep = await post('/api/confirm/prepare', {
      contentText: desc.json.operation_text as string, purpose: 'authorize_instruction',
    });
    assert.equal(prep.status, 200);
    const confirmed = await post('/api/native-resume/write', {
      ...planInput,
      operationConfirmChallengeId: prep.json.challenge_id,
      operationConfirmContentSha256: prep.json.content_sha256,
    });
    assert.equal(confirmed.status, 200, JSON.stringify(confirmed.json));
    assert.equal(confirmed.json.outcome, 'written');
    assert.equal(fs.readFileSync(targetFile, 'utf8'), 'ORIGINAL HOST CONTENT\nRESUMED CONTENT\n', 'native resume appends continuation content after backup');
    assert.ok(fs.existsSync(confirmed.json.backup_path as string), 'backup must exist');
  } finally {
    await web.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Web parity: hotpath open/record/checkpoint endpoints drive the production wiring end-to-end', async () => {
  const home = makeTempHome('hotpath');
  const svc = new ThreadPassService({ homeDir: home });
  svc.initThread({ projectId: 'proj_hpweb', threadId: 'thr_hpweb', mainStreamId: 'strm_main' });
  const web = await startThreadPassWeb({ service: svc, idleTimeoutMs: 60_000, confirmationMode: 'legacy_test' });
  const hdrs = { 'Content-Type': 'application/json', 'X-ThreadPass-Token': web.token };
  const post = async (endpoint: string, body: Record<string, unknown>) => {
    const res = await fetch(`http://127.0.0.1:${web.port}${endpoint}`, {
      method: 'POST',
      headers: hdrs,
      body: JSON.stringify(body),
    });
    return { status: res.status, json: (await res.json()) as Record<string, unknown> };
  };
  try {
    const opened = await post('/api/hotpath/open', { projectId: 'proj_hpweb', threadId: 'thr_hpweb', resourceScope: 'wavevm:test_scope' });
    assert.equal(opened.status, 200, JSON.stringify(opened.json));
    assert.equal(opened.json.resumed_from_tick, -1);

    // xiaob 5r-r4: coverage is derived from the sealed transitions' record ids, never
    // caller-supplied — a checkpoint whose range binds no records is vacuous and rejected
    const recNoIds = await post('/api/hotpath/record', { projectId: 'proj_hpweb', threadId: 'thr_hpweb', resourceScope: 'wavevm:test_scope', tick: 0, stateRootSha256: 'ab'.repeat(32) });
    assert.equal(recNoIds.status, 200, JSON.stringify(recNoIds.json));
    const empty = await post('/api/hotpath/checkpoint', { projectId: 'proj_hpweb', threadId: 'thr_hpweb', streamId: 'strm_main', resourceScope: 'wavevm:test_scope' });
    assert.equal(empty.status, 400);

    // caller-supplied coveredRecordIds is no longer even accepted input — inflation surface closed
    const forged = await post('/api/hotpath/checkpoint', { projectId: 'proj_hpweb', threadId: 'thr_hpweb', streamId: 'strm_main', resourceScope: 'wavevm:test_scope', coveredRecordIds: ['evt_fake'] });
    assert.equal(forged.status, 400);

    const rec = await post('/api/hotpath/record', { projectId: 'proj_hpweb', threadId: 'thr_hpweb', resourceScope: 'wavevm:test_scope', tick: 1, stateRootSha256: 'cd'.repeat(32), recordIds: ['evt_some_record'] });
    assert.equal(rec.status, 200, JSON.stringify(rec.json));
    const cp = await post('/api/hotpath/checkpoint', { projectId: 'proj_hpweb', threadId: 'thr_hpweb', streamId: 'strm_main', resourceScope: 'wavevm:test_scope' });
    assert.equal(cp.status, 200, JSON.stringify(cp.json));
    assert.equal(cp.json.end_tick, 1);
    assert.ok(typeof cp.json.proof_blob_ref === 'string' && (cp.json.proof_blob_ref as string).length === 64);

    // recording without an open session fails closed
    const unopened = await post('/api/hotpath/checkpoint', { projectId: 'proj_hpweb', threadId: 'thr_hpweb', streamId: 'strm_main', resourceScope: 'wavevm:never_opened' });
    assert.equal(unopened.status, 400);
  } finally {
    await web.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

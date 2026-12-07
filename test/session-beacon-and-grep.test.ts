import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { resolveContainedThreadPath, ThreadPassService } from '../src/apps/threadpass/shell/service.js';
import { startThreadPassWeb } from '../src/apps/threadpass/shell/web.js';
import { grepRawTranscriptFile, isValidSessionBeacon, mintSessionBeacon } from '../src/apps/threadpass/shell/locate.js';
import { parseExternalConversationInput } from '../src/apps/threadpass/shell/ir.js';
import { formatSessionBeaconHeader } from '../src/apps/threadpass/shell/prompts.js';
import { listTranscriptLocators } from '../src/apps/threadpass/projections.js';
import { reconcileAuthorizationContent } from '../src/apps/threadpass/shell/trust.js';

function tmp(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-beacon-${prefix}-`));
}

function makeService(home: string): ThreadPassService {
  return new ThreadPassService({ homeDir: home });
}

function signProof(svc: ThreadPassService, content: string, purpose: 'accept_import' | 'authorize_instruction' = 'accept_import') {
  return svc.issueConfirmationProofForTrustedChannel(content, purpose, 'local_cli');
}

test('GPT Acceptance #1: Same AI window participating in Stream A then Stream B keeps the exact same Beacon', () => {
  const home = tmp('acc1');
  try {
    const svc = makeService(home);
    const init1 = svc.initThread({ projectId: 'proj_b', threadId: 'thr_b', mainStreamId: 'strm_a' });

    const windowBeacon = mintSessionBeacon();
    assert.ok(isValidSessionBeacon(windowBeacon));

    // Adopt Stream A with operator-verified locator + host_session_id + windowBeacon
    const rawA = JSON.stringify({
      threadpass_handoff: true,
      handoff_mode: 'model_authored',
      session_beacon: windowBeacon,
      summary_text: 'Stream A work in Window X',
      pending_tasks: ['continue in stream B'],
    });
    const hostLog = path.join(home, 'ext-window-x.jsonl');
    fs.writeFileSync(
      hostLog,
      `${JSON.stringify({ sessionId: 'native-win-x', role: 'user', content: formatSessionBeaconHeader(windowBeacon, 'strm_a') })}\n`,
    );
    svc.ingestReply({
      projectId: 'proj_b',
      threadId: 'thr_b',
      streamId: 'strm_a',
      expectedBaseAnchorId: init1.anchor_id,
      rawText: rawA,
      transcriptFilePath: hostLog,
      hostSessionId: 'native-win-x',
      sessionBeacon: windowBeacon,
    });

    // Checkpoint on Stream A automatically reuses windowBeacon
    const ckptA = svc.getCheckpointPrompt('proj_b', 'thr_b', 'strm_a');
    assert.equal(ckptA.session_beacon, windowBeacon);
    assert.ok(ckptA.prompt.includes(formatSessionBeaconHeader(windowBeacon, 'strm_a')));
    assert.ok(ckptA.prompt.includes('memory_lookup'));

    // Fork Stream B; then reuse the same Window X via explicit --session-beacon OR --host-session-id reverse lookup
    const forked = svc.forkDispatch({
      projectId: 'proj_b',
      threadId: 'thr_b',
      originStreamId: 'strm_a',
      workerStreamId: 'strm_b',
      taskBrief: 'Subtask B handled in same Window X',
    });
    assert.ok(isValidSessionBeacon(forked.session_beacon));
    assert.notEqual(forked.session_beacon, windowBeacon);

    const ckptBExplicit = svc.getCheckpointPrompt('proj_b', 'thr_b', 'strm_b', { sessionBeacon: windowBeacon });
    assert.equal(ckptBExplicit.session_beacon, windowBeacon);
    assert.ok(ckptBExplicit.prompt.includes(formatSessionBeaconHeader(windowBeacon, 'strm_b')));

    const ckptBByHost = svc.getCheckpointPrompt('proj_b', 'thr_b', 'strm_b', { hostSessionId: 'native-win-x' });
    assert.equal(ckptBByHost.session_beacon, windowBeacon);

    // handoff pack defaults to fresh beacon; --reuse-session reuses Stream A's active beacon
    const hoFresh = svc.packHandoff({ projectId: 'proj_b', threadId: 'thr_b', streamId: 'strm_a' });
    assert.notEqual(hoFresh.session_beacon, windowBeacon);
    const hoReuse = svc.packHandoff({ projectId: 'proj_b', threadId: 'thr_b', streamId: 'strm_a', reuseSession: true });
    assert.equal(hoReuse.session_beacon, windowBeacon);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('GPT Acceptance #2: Two plain-text windows with identical prompt prefix (no native ID) are NOT silently merged', () => {
  const home = tmp('acc2-home');
  const root = tmp('acc2-root');
  try {
    const svc = makeService(home);
    svc.initThread({ projectId: 'proj_b', threadId: 'thr_b', mainStreamId: 'strm_main' });

    const sharedBeacon = mintSessionBeacon();
    const identicalPrefix = `${formatSessionBeaconHeader(sharedBeacon, 'strm_main')}\n\nInitial shared prompt template.\n`;

    // Two separate plain-text exports pasting the exact same prompt (identical prefix hash, no native ID)
    fs.writeFileSync(path.join(root, 'window-1.md'), `${identicalPrefix}\nWindow 1 unique reply alpha.\n`);
    fs.writeFileSync(path.join(root, 'window-2.md'), `${identicalPrefix}\nWindow 2 unique reply beta.\n`);

    const locRes = svc.locateTranscript({
      projectId: 'proj_b',
      threadId: 'thr_b',
      streamId: 'strm_main',
      sessionBeacon: sharedBeacon,
      roots: [root],
    });
    assert.equal(locRes.recorded, true);
    assert.equal(locRes.beacon_matches?.length, 2);
    for (const m of locRes.beacon_matches ?? []) {
      assert.equal(m.match_mode, 'raw_text_pattern');
      // Plain text NEVER auto-elevates to operator_verified
      assert.equal(m.locator_origin, 'model_reported');
      // NEVER auto-merged by prefix hash alone
      assert.equal(m.conflict_status, 'ambiguous_cloned');
    }

    // Handoff locator table surfaces BOTH candidates with AMBIGUOUS_CLONED (never silently collapsed)
    const ho = svc.packHandoff({ projectId: 'proj_b', threadId: 'thr_b', streamId: 'strm_main' });
    const clonedLines = ho.full_markdown.split('\n').filter((l) => l.includes('AMBIGUOUS_CLONED') && l.includes(sharedBeacon));
    assert.equal(clonedLines.length, 2);
    // Locator table must show bare beacon only, never declaration prefix
    assert.equal(clonedLines.some((l) => l.includes('[THP_SESSION_BEACON:')), false);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('GPT Acceptance #3: Same host log with one Beacon + multiple | stream= declarations binds both streams without conflict; assistant/tool outputs excluded', () => {
  const home = tmp('acc3-home');
  const root = tmp('acc3-root');
  try {
    const svc = makeService(home);
    svc.initThread({ projectId: 'proj_b', threadId: 'thr_b', mainStreamId: 'strm_a' });
    svc.forkDispatch({
      projectId: 'proj_b',
      threadId: 'thr_b',
      originStreamId: 'strm_a',
      workerStreamId: 'strm_b',
      taskBrief: 'Work on stream B',
    });

    const realBeacon = mintSessionBeacon();
    const fakeAssistantBeacon = mintSessionBeacon();
    const fakeToolBeacon = mintSessionBeacon();

    const logFile = path.join(root, 'codex-session.jsonl');
    const lines = [
      JSON.stringify({ sessionId: 'sess-multi-stream-1', account_scope: 'acct_prod', role: 'user', content: `${formatSessionBeaconHeader(realBeacon, 'strm_a')}\nStart stream A` }),
      JSON.stringify({ sessionId: 'sess-multi-stream-1', account_scope: 'acct_prod', role: 'assistant', content: `${formatSessionBeaconHeader(fakeAssistantBeacon, 'strm_a')}\nAssistant echoed fake beacon` }),
      JSON.stringify({
        sessionId: 'sess-multi-stream-1',
        account_scope: 'acct_prod',
        role: 'user',
        content: [{ type: 'tool_result', content: `${formatSessionBeaconHeader(fakeToolBeacon, 'strm_a')}\nTool output` }],
      }),
      JSON.stringify({ sessionId: 'sess-multi-stream-1', account_scope: 'acct_prod', role: 'user', content: `${formatSessionBeaconHeader(realBeacon, 'strm_b')}\nNow working on stream B in same window` }),
    ];
    fs.writeFileSync(logFile, `${lines.join('\n')}\n`);

    // Fake beacons in assistant / tool_result must NOT match
    const fakeAsstRes = svc.locateTranscript({
      projectId: 'proj_b',
      threadId: 'thr_b',
      streamId: 'strm_a',
      sessionBeacon: fakeAssistantBeacon,
      roots: [root],
    });
    assert.equal(fakeAsstRes.recorded, false);
    assert.equal(fakeAsstRes.beacon_matches?.length ?? 0, 0);

    const fakeToolRes = svc.locateTranscript({
      projectId: 'proj_b',
      threadId: 'thr_b',
      streamId: 'strm_a',
      sessionBeacon: fakeToolBeacon,
      roots: [root],
    });
    assert.equal(fakeToolRes.recorded, false);
    assert.equal(fakeToolRes.beacon_matches?.length ?? 0, 0);

    // Real beacon in human turns binds BOTH strm_a and strm_b cleanly as unique + operator_verified
    const res = svc.locateTranscript({
      projectId: 'proj_b',
      threadId: 'thr_b',
      streamId: 'strm_a',
      sessionBeacon: realBeacon,
      roots: [root],
    });
    assert.equal(res.recorded, true);
    assert.equal(res.beacon_matches?.length, 1);
    assert.deepEqual(res.beacon_matches![0].stream_ids, ['strm_a', 'strm_b']);
    assert.equal(res.beacon_matches![0].locator_origin, 'operator_verified');
    assert.equal(res.beacon_matches![0].conflict_status, 'unique');

    const store = svc.engine.openExistingStore('proj_b', 'thr_b');
    try {
      const locs = listTranscriptLocators(store.projections('thr_b'));
      const boundStreams = locs
        .filter((l) => l.session_beacon === realBeacon && l.locator_origin === 'operator_verified')
        .map((l) => l.stream_id)
        .sort();
      assert.deepEqual(boundStreams, ['strm_a', 'strm_b']);
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('GPT Acceptance #4: Strong 4-tuple {provider, host_kind, account_scope, native_session_id} merges replicas while differing account_scope or native_session_id stays ambiguous_cloned', () => {
  const home = tmp('acc4-home');
  const rootReplica = tmp('acc4-rep');
  const rootAcctDiff = tmp('acc4-acct');
  try {
    const svc = makeService(home);
    svc.initThread({ projectId: 'proj_b', threadId: 'thr_b', mainStreamId: 'strm_main' });

    // Case A: Physical replicas with identical 4-tuple -> 'replica'
    const beaconRep = mintSessionBeacon();
    const dirA = path.join(rootReplica, '.codex', 'sessions');
    const dirB = path.join(rootReplica, '.codex', 'archived_sessions');
    fs.mkdirSync(dirA, { recursive: true });
    fs.mkdirSync(dirB, { recursive: true });
    const rowRep = JSON.stringify({
      sessionId: 'native-uuid-100',
      account_scope: 'acct_alpha',
      role: 'user',
      content: `${formatSessionBeaconHeader(beaconRep, 'strm_main')}\nUnique replica keyword: ZEBRA_REPLICA_TOKEN`,
    });
    fs.writeFileSync(path.join(dirA, 'transcript.jsonl'), `${rowRep}\n`);
    fs.writeFileSync(path.join(dirB, 'transcript_full.jsonl'), `${rowRep}\n`);

    const repRes = svc.locateTranscript({
      projectId: 'proj_b',
      threadId: 'thr_b',
      streamId: 'strm_main',
      sessionBeacon: beaconRep,
      roots: [rootReplica],
    });
    assert.equal(repRes.recorded, true);
    assert.equal(repRes.beacon_matches?.length, 2);
    assert.ok(repRes.beacon_matches!.every((m) => m.conflict_status === 'replica'));

    // grepMemory --session deduplicates strong replicas and prefers compact transcript.jsonl
    const grepRep = svc.grepMemory({
      projectId: 'proj_b',
      threadId: 'thr_b',
      sessionBeacon: beaconRep,
      query: 'ZEBRA_REPLICA_TOKEN',
    });
    assert.equal(grepRep.hits.length, 1);
    assert.equal(grepRep.hits[0].trust_tier, 'untrusted_observation');

    // Case B: Same native_session_id & provider, DIFFERENT account_scope -> 'ambiguous_cloned'
    const beaconAcct = mintSessionBeacon();
    const dirC = path.join(rootAcctDiff, '.codex', 'sessions');
    fs.mkdirSync(dirC, { recursive: true });
    fs.writeFileSync(
      path.join(dirC, 'acct-a.jsonl'),
      `${JSON.stringify({ sessionId: 'same-native-id', account_scope: 'acct_A', role: 'user', content: formatSessionBeaconHeader(beaconAcct, 'strm_main') })}\n`,
    );
    fs.writeFileSync(
      path.join(dirC, 'acct-b.jsonl'),
      `${JSON.stringify({ sessionId: 'same-native-id', account_scope: 'acct_B', role: 'user', content: formatSessionBeaconHeader(beaconAcct, 'strm_main') })}\n`,
    );

    const acctRes = svc.locateTranscript({
      projectId: 'proj_b',
      threadId: 'thr_b',
      streamId: 'strm_main',
      sessionBeacon: beaconAcct,
      roots: [rootAcctDiff],
    });
    assert.equal(acctRes.recorded, true);
    assert.equal(acctRes.beacon_matches?.length, 2);
    assert.ok(acctRes.beacon_matches!.every((m) => m.conflict_status === 'ambiguous_cloned'));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(rootReplica, { recursive: true, force: true });
    fs.rmSync(rootAcctDiff, { recursive: true, force: true });
  }
});

test('GPT Acceptance #5: thp grep default Thread scope, hard budgets + cursor pagination, --session no cross-session follow, plus CLI & Web /api/grep parity', async () => {
  const home = tmp('acc5-home');
  const root = tmp('acc5-root');
  let webServer: Awaited<ReturnType<typeof startThreadPassWeb>> | undefined;
  try {
    const svc = makeService(home);
    let headG = svc.initThread({ projectId: 'proj_g', threadId: 'thr_g', mainStreamId: 'strm_main' }).anchor_id;

    // Create 2 streams with multiple matching events containing needle QUARTZ_NEEDLE
    for (let i = 1; i <= 4; i++) {
      headG = svc.ingestReply({
        projectId: 'proj_g',
        threadId: 'thr_g',
        streamId: 'strm_main',
        expectedBaseAnchorId: headG,
        rawText: JSON.stringify({
          threadpass_handoff: true,
          handoff_mode: 'model_authored',
          summary_text: `Main event ${i}`,
          recent_turns: [{ role: 'user', text: `Main event ${i} mentions QUARTZ_NEEDLE with detail padding ${'x'.repeat(80)}`, source_ref: `t_${i}` }],
          pending_tasks: [`step ${i}`],
        }),
      }).anchor_id;
    }
    svc.adoptExternal({
      projectId: 'proj_g',
      threadId: 'thr_g',
      sourceLabel: 'ext_ai',
      rawText: JSON.stringify({
        threadpass_handoff: true,
        handoff_mode: 'model_authored',
        summary_text: 'Adopted stream notes',
        recent_turns: [{ role: 'user', text: 'Adopted stream also mentions QUARTZ_NEEDLE in architectural notes', source_ref: 'ext_1' }],
        pending_tasks: ['review'],
      }),
    });

    // Default Thread scope with tight maxHits=2 paginates through all hits with truncated + next_cursor
    const collectedEventIds: string[] = [];
    let cursor: string | undefined;
    let pages = 0;
    do {
      const page = svc.grepMemory({
        projectId: 'proj_g',
        threadId: 'thr_g',
        query: 'QUARTZ_NEEDLE',
        maxHits: 2,
        cursor,
      });
      pages += 1;
      assert.equal(page.scope, 'thread');
      assert.ok(page.note.toLowerCase().includes('passive evidence'));
      for (const h of page.hits) {
        assert.ok(h.source_kind === 'canonical_event' || h.source_kind === 'canonical_anchor');
        assert.ok(h.stream_id);
        if (h.source_kind === 'canonical_event') {
          assert.ok(h.event_id && !h.event_id.startsWith('anc_'));
          collectedEventIds.push(h.event_id);
        } else {
          assert.ok(h.anchor_id && h.anchor_id.startsWith('anc_'));
          assert.equal(h.event_id, undefined);
          collectedEventIds.push(h.anchor_id);
        }
      }
      if (page.truncated) {
        assert.ok(page.next_cursor);
        cursor = page.next_cursor!;
      } else {
        assert.equal(page.next_cursor, null);
        cursor = undefined;
      }
    } while (cursor);
    assert.ok(pages >= 3, `expected >= 3 pages, got ${pages}`);
    assert.ok(collectedEventIds.length >= 5, `expected >= 5 total hits, got ${collectedEventIds.length}`);
    assert.equal(new Set(collectedEventIds).size, collectedEventIds.length, 'cursor pagination must not duplicate hits');

    // Tight maxOutputBytes also triggers truncated + next_cursor
    const tightBytePage = svc.grepMemory({
      projectId: 'proj_g',
      threadId: 'thr_g',
      query: 'QUARTZ_NEEDLE',
      maxHits: 50,
      maxOutputBytes: 512,
    });
    assert.equal(tightBytePage.truncated, true);
    assert.ok(tightBytePage.next_cursor);
    assert.ok(tightBytePage.hits.length >= 1 && tightBytePage.hits.length < collectedEventIds.length);

    // Mutually exclusive --stream and --session fails closed
    const sid1 = mintSessionBeacon();
    const sid2 = mintSessionBeacon();
    assert.throws(
      () => svc.grepMemory({ projectId: 'proj_g', threadId: 'thr_g', streamId: 'strm_main', sessionBeacon: sid1, query: 'QUARTZ_NEEDLE' }),
      /mutually exclusive/i,
    );

    // --session searches ONLY that session's verified transcript, NEVER auto-following referenced beacons
    const sess1File = path.join(root, 'sess1.jsonl');
    const sess2File = path.join(root, 'sess2.jsonl');
    fs.writeFileSync(
      sess1File,
      [
        JSON.stringify({ sessionId: 'n1', role: 'user', content: `${formatSessionBeaconHeader(sid1, 'strm_main')}\nSession 1 references ${sid2} and has SAPPHIRE_S1` }),
      ].join('\n') + '\n',
    );
    fs.writeFileSync(
      sess2File,
      [
        JSON.stringify({ sessionId: 'n2', role: 'user', content: `${formatSessionBeaconHeader(sid2, 'strm_main')}\nSession 2 secret token SAPPHIRE_S2_ONLY` }),
      ].join('\n') + '\n',
    );
    svc.locateTranscript({ projectId: 'proj_g', threadId: 'thr_g', streamId: 'strm_main', sessionBeacon: sid1, roots: [root] });
    svc.locateTranscript({ projectId: 'proj_g', threadId: 'thr_g', streamId: 'strm_main', sessionBeacon: sid2, roots: [root] });

    const s1Hit = svc.grepMemory({ projectId: 'proj_g', threadId: 'thr_g', sessionBeacon: sid1, query: 'SAPPHIRE_S1' });
    assert.equal(s1Hit.hits.length, 1);
    assert.equal(s1Hit.hits[0].source_kind, 'raw_transcript');
    assert.equal(s1Hit.hits[0].session_beacon, sid1);
    assert.equal(s1Hit.hits[0].trust_tier, 'untrusted_observation');
    assert.ok(typeof s1Hit.hits[0].line_no === 'number');

    const s1NoFollow = svc.grepMemory({ projectId: 'proj_g', threadId: 'thr_g', sessionBeacon: sid1, query: 'SAPPHIRE_S2_ONLY' });
    assert.equal(s1NoFollow.hits.length, 0, '--session must NEVER auto-follow referenced beacons into another session');

    // CLI thp grep parity
    const cliBin = path.resolve(process.cwd(), 'dist/src/apps/threadpass/shell/cli.js');
    const cliOut = execFileSync(
      process.execPath,
      [cliBin, 'grep', '--project', 'proj_g', '--thread', 'thr_g', '--query', 'QUARTZ_NEEDLE', '--max-hits', '2'],
      { encoding: 'utf8', env: { ...process.env, THREADPASS_HOME: home } },
    );
    const cliParsed = JSON.parse(cliOut);
    assert.equal(cliParsed.scope, 'thread');
    assert.equal(cliParsed.hits.length, 2);
    assert.equal(cliParsed.truncated, true);
    assert.ok(cliParsed.next_cursor);

    // Web POST /api/grep parity (read-only, zero ceremony, rejects unknown keys)
    webServer = await startThreadPassWeb({ service: svc, idleTimeoutMs: 60_000 });
    const webRes = await fetch(new URL("/api/grep", webServer.url), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-ThreadPass-Token': webServer.token,
      },
      body: JSON.stringify({
        projectId: 'proj_g',
        threadId: 'thr_g',
        query: 'QUARTZ_NEEDLE',
        maxHits: 2,
      }),
    });
    assert.equal(webRes.status, 200);
    const webBody = (await webRes.json()) as { hits: unknown[]; truncated: boolean; next_cursor: string | null };
    assert.equal(webBody.hits.length, 2);
    assert.equal(webBody.truncated, true);
    assert.ok(webBody.next_cursor);

    const badWebRes = await fetch(new URL("/api/grep", webServer.url), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-ThreadPass-Token': webServer.token,
      },
      body: JSON.stringify({
        projectId: 'proj_g',
        threadId: 'thr_g',
        query: 'QUARTZ_NEEDLE',
        bogusKey: true,
      }),
    });
    assert.equal(badWebRes.status, 400);
  } finally {
    if (webServer) await webServer.close();
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('GPT Acceptance #6: Two AI windows merge -> fan-out into two new worker windows -> all windows have distinct non-conflicting beacons', () => {
  const home = tmp('acc6');
  try {
    const svc = makeService(home);
    svc.initThread({ projectId: 'proj_m', threadId: 'thr_m', mainStreamId: 'strm_main' });

    const beacon1 = mintSessionBeacon();
    const beacon2 = mintSessionBeacon();
    const a1 = svc.adoptExternal({
      projectId: 'proj_m',
      threadId: 'thr_m',
      sourceLabel: 'ai_one',
      rawText: JSON.stringify({
        threadpass_handoff: true,
        handoff_mode: 'model_authored',
        session_beacon: beacon1,
        summary_text: 'Window 1 design findings',
        pending_tasks: ['merge'],
      }),
    });
    const a2 = svc.adoptExternal({
      projectId: 'proj_m',
      threadId: 'thr_m',
      sourceLabel: 'ai_two',
      rawText: JSON.stringify({
        threadpass_handoff: true,
        handoff_mode: 'model_authored',
        session_beacon: beacon2,
        summary_text: 'Window 2 design findings',
        pending_tasks: ['merge'],
      }),
    });

    // Reconcile pack mints distinct synthesizer_beacon
    const pack = svc.packReconcile({
      projectId: 'proj_m',
      threadId: 'thr_m',
      sourceStreamIds: [a1.stream_id, a2.stream_id],
    });
    assert.ok(isValidSessionBeacon(pack.session_beacon));
    assert.equal(pack.pack_manifest.synthesizer_beacon, pack.session_beacon);
    assert.ok(pack.full_markdown.includes(formatSessionBeaconHeader(pack.session_beacon, 'strm_main')));

    const receiptRaw = JSON.stringify({
      reconciliation_receipt: true,
      pack_envelope_id: pack.envelope_id,
      session_beacon: pack.session_beacon,
      adopted_items: [`${a1.stream_id}: findings 1`, `${a2.stream_id}: findings 2`],
      partial_items: [],
      excluded_items: [],
      provenance_only_refs: [],
      conflicts: [],
      synthesis_summary: 'Merged both windows',
      next_actions: ['fan out to 2 workers'],
    });
    const proof = signProof(svc, reconcileAuthorizationContent(receiptRaw, undefined, undefined), 'accept_import');
    svc.commitReconcile({
      projectId: 'proj_m',
      threadId: 'thr_m',
      sourceStreamIds: [a1.stream_id, a2.stream_id],
      packEnvelopeId: pack.envelope_id,
      receiptRawText: receiptRaw,
      confirmationProof: proof,
    });

    // Fan-out into 2 new worker windows -> each worker gets its own distinct beacon
    const fanout = svc.forkBatch({
      projectId: 'proj_m',
      threadId: 'thr_m',
      briefs: [
        { taskBrief: 'Worker 1: implement module A', workerStreamId: 'strm_w1' },
        { taskBrief: 'Worker 2: implement module B', workerStreamId: 'strm_w2' },
      ],
    });
    assert.equal(fanout.workers.length, 2);
    const w1Beacon = fanout.workers[0].session_beacon!;
    const w2Beacon = fanout.workers[1].session_beacon!;
    assert.ok(isValidSessionBeacon(w1Beacon));
    assert.ok(isValidSessionBeacon(w2Beacon));
    assert.ok(fanout.workers[0].worker_prompt!.includes(formatSessionBeaconHeader(w1Beacon, 'strm_w1')));
    assert.ok(fanout.workers[1].worker_prompt!.includes(formatSessionBeaconHeader(w2Beacon, 'strm_w2')));

    const allBeacons = [beacon1, beacon2, pack.session_beacon, w1Beacon, w2Beacon];
    assert.equal(new Set(allBeacons).size, 5, 'all 5 windows (2 sources + synthesizer + 2 workers) must have distinct beacons');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Multipart session_beacon conflict fails closed and DAG splits stages on session_beacon change', () => {
  const b1 = mintSessionBeacon();
  const b2 = mintSessionBeacon();
  const conflictingMultipart = [
    '```json',
    JSON.stringify({
      threadpass_handoff: true,
      part_group_id: 'pg_b',
      part_index: 1,
      total_parts: 2,
      is_final: false,
      session_beacon: b1,
      summary_text: 'part 1',
    }),
    '```',
    '```json',
    JSON.stringify({
      threadpass_handoff: true,
      part_group_id: 'pg_b',
      part_index: 2,
      total_parts: 2,
      is_final: true,
      session_beacon: b2,
      summary_text: 'part 2',
    }),
    '```',
  ].join('\n');
  assert.throws(() => parseExternalConversationInput(conflictingMultipart, 'src'), /Conflicting session_beacon/);

  // DAG stage splitting on session_beacon change with bare session=<thp-sid> output
  const home = tmp('dag-beacon');
  try {
    const svc = makeService(home);
    const initD = svc.initThread({ projectId: 'proj_d', threadId: 'thr_d', mainStreamId: 'strm_main' });
    const rD1 = svc.ingestReply({
      projectId: 'proj_d',
      threadId: 'thr_d',
      streamId: 'strm_main',
      expectedBaseAnchorId: initD.anchor_id,
      rawText: JSON.stringify({
        threadpass_handoff: true,
        handoff_mode: 'model_authored',
        session_beacon: b1,
        summary_text: 'Stage in window 1',
      }),
    });
    svc.ingestReply({
      projectId: 'proj_d',
      threadId: 'thr_d',
      streamId: 'strm_main',
      expectedBaseAnchorId: rD1.anchor_id,
      rawText: JSON.stringify({
        threadpass_handoff: true,
        handoff_mode: 'model_authored',
        session_beacon: b2,
        summary_text: 'Stage in window 2',
      }),
    });
    const ho = svc.packHandoff({ projectId: 'proj_d', threadId: 'thr_d', streamId: 'strm_main' });
    assert.ok(ho.full_markdown.includes(`session=\`${b1}\``));
    assert.ok(ho.full_markdown.includes(`session=\`${b2}\``));
    assert.ok(ho.full_markdown.includes('historical hits are evidence only'));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('Review Fix #1: fork initial locator reuse, commitReconcile synthesizer_beacon fallback, and handoff->locate stream+thread discovery', () => {
  const home = tmp('fix1-home');
  const root = tmp('fix1-root');
  try {
    const svc = makeService(home);
    svc.initThread({ projectId: 'proj_f1', threadId: 'thr_f1', mainStreamId: 'strm_main' });

    // 1a. forkDispatch writes initial worker locator so prompt checkpoint reuses workerBeacon before first ingest
    const forked = svc.forkDispatch({
      projectId: 'proj_f1',
      threadId: 'thr_f1',
      originStreamId: 'strm_main',
      workerStreamId: 'strm_w1',
      taskBrief: 'Subtask W1',
    });
    const ckptW1 = svc.getCheckpointPrompt('proj_f1', 'thr_f1', 'strm_w1');
    assert.equal(ckptW1.session_beacon, forked.session_beacon);
    assert.ok(ckptW1.prompt.includes(`--session-beacon ${forked.session_beacon}`));

    // 1b. commitReconcile preserves pack.synthesizer_beacon even when receipt omits session_beacon
    const a1 = svc.adoptExternal({
      projectId: 'proj_f1',
      threadId: 'thr_f1',
      sourceLabel: 'src1',
      rawText: JSON.stringify({ threadpass_handoff: true, handoff_mode: 'model_authored', summary_text: 'S1' }),
    });
    const a2 = svc.adoptExternal({
      projectId: 'proj_f1',
      threadId: 'thr_f1',
      sourceLabel: 'src2',
      rawText: JSON.stringify({ threadpass_handoff: true, handoff_mode: 'model_authored', summary_text: 'S2' }),
    });
    const pack = svc.packReconcile({
      projectId: 'proj_f1',
      threadId: 'thr_f1',
      sourceStreamIds: [a1.stream_id, a2.stream_id],
    });
    const receiptNoBeacon = JSON.stringify({
      reconciliation_receipt: true,
      pack_envelope_id: pack.envelope_id,
      adopted_items: [`${a1.stream_id}: S1`, `${a2.stream_id}: S2`],
      partial_items: [],
      excluded_items: [],
      provenance_only_refs: [],
      conflicts: [],
      synthesis_summary: 'Merged without echoing session_beacon',
      next_actions: ['proceed'],
    });
    const proof = signProof(svc, reconcileAuthorizationContent(receiptNoBeacon, undefined, undefined), 'accept_import');
    svc.commitReconcile({
      projectId: 'proj_f1',
      threadId: 'thr_f1',
      sourceStreamIds: [a1.stream_id, a2.stream_id],
      packEnvelopeId: pack.envelope_id,
      receiptRawText: receiptNoBeacon,
      confirmationProof: proof,
    });
    const ckptAfterRec = svc.getCheckpointPrompt('proj_f1', 'thr_f1', 'strm_main');
    assert.equal(ckptAfterRec.session_beacon, pack.session_beacon);

    // 1c. handoff pack -> paste into new window -> locate WITHOUT --session-beacon discovers new beacon,
    //     while rejecting a beacon declaring a different thread_id
    const ho = svc.packHandoff({ projectId: 'proj_f1', threadId: 'thr_f1', streamId: 'strm_main' });
    assert.ok(ho.full_markdown.includes(`--session-beacon ${ho.session_beacon}`));
    const otherThreadBeacon = mintSessionBeacon();
    fs.writeFileSync(
      path.join(root, 'new-window.jsonl'),
      `${JSON.stringify({ sessionId: 'win-new', role: 'user', content: `${formatSessionBeaconHeader(ho.session_beacon, 'strm_main', 'thr_f1')}\nContinuing main` })}\n`,
    );
    fs.writeFileSync(
      path.join(root, 'other-thread.jsonl'),
      `${JSON.stringify({ sessionId: 'win-other', role: 'user', content: `${formatSessionBeaconHeader(otherThreadBeacon, 'strm_main', 'thr_OTHER')}\nDifferent thread` })}\n`,
    );
    const locRes = svc.locateTranscript({
      projectId: 'proj_f1',
      threadId: 'thr_f1',
      streamId: 'strm_main',
      roots: [root],
    });
    assert.equal(locRes.recorded, true);
    assert.equal(locRes.beacon_matches?.length, 1);
    assert.equal(locRes.beacon_matches![0].session_beacon, ho.session_beacon);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Review Fix #2: locate.ts single-session .json + account conversations.json user-turn check & multi-conversation clone conflict', () => {
  const home = tmp('fix2-home');
  const root = tmp('fix2-root');
  try {
    const svc = makeService(home);
    svc.initThread({ projectId: 'proj_f2', threadId: 'thr_f2', mainStreamId: 'strm_main' });

    // 2a. Single-session structured .json matches user turn and ignores assistant turn
    const singleBeacon = mintSessionBeacon();
    const fakeSingleAsst = mintSessionBeacon();
    fs.writeFileSync(
      path.join(root, 'single-chat.json'),
      JSON.stringify({
        conversation_id: 'single-conv-1',
        account_scope: 'acct_single',
        messages: [
          { role: 'user', content: `${formatSessionBeaconHeader(singleBeacon, 'strm_main', 'thr_f2')}\nHello` },
          { role: 'assistant', content: `${formatSessionBeaconHeader(fakeSingleAsst, 'strm_main', 'thr_f2')}\nEchoed` },
        ],
      }),
    );
    const singleHit = svc.locateTranscript({
      projectId: 'proj_f2',
      threadId: 'thr_f2',
      streamId: 'strm_main',
      sessionBeacon: singleBeacon,
      roots: [root],
    });
    assert.equal(singleHit.recorded, true);
    assert.equal(singleHit.beacon_matches?.length, 1);
    assert.equal(singleHit.beacon_matches![0].locator_origin, 'operator_verified');
    assert.equal(singleHit.beacon_matches![0].native_session_id, 'single-conv-1');

    const singleAsstMiss = svc.locateTranscript({
      projectId: 'proj_f2',
      threadId: 'thr_f2',
      streamId: 'strm_main',
      sessionBeacon: fakeSingleAsst,
      roots: [root],
    });
    assert.equal(singleAsstMiss.recorded, false);

    // 2b. Account-wide conversations.json: excludes assistant-only beacon, and two distinct conversation_ids
    //     carrying the same beacon are emitted independently and marked ambiguous_cloned
    const acctClonedBeacon = mintSessionBeacon();
    const acctAsstOnlyBeacon = mintSessionBeacon();
    fs.writeFileSync(
      path.join(root, 'conversations.json'),
      JSON.stringify([
        {
          id: 'conv-alpha',
          title: 'Alpha',
          mapping: {
            n1: { message: { author: { role: 'user' }, content: { parts: [formatSessionBeaconHeader(acctClonedBeacon, 'strm_main', 'thr_f2')] } } },
          },
        },
        {
          id: 'conv-beta',
          title: 'Beta',
          mapping: {
            n1: { message: { author: { role: 'user' }, content: { parts: [formatSessionBeaconHeader(acctClonedBeacon, 'strm_main', 'thr_f2')] } } },
          },
        },
        {
          id: 'conv-asst-only',
          title: 'AsstOnly',
          mapping: {
            n1: { message: { author: { role: 'assistant' }, content: { parts: [formatSessionBeaconHeader(acctAsstOnlyBeacon, 'strm_main', 'thr_f2')] } } },
          },
        },
      ]),
    );
    const acctAsstMiss = svc.locateTranscript({
      projectId: 'proj_f2',
      threadId: 'thr_f2',
      streamId: 'strm_main',
      sessionBeacon: acctAsstOnlyBeacon,
      roots: [root],
    });
    assert.equal(acctAsstMiss.recorded, false);

    const acctCloneRes = svc.locateTranscript({
      projectId: 'proj_f2',
      threadId: 'thr_f2',
      streamId: 'strm_main',
      sessionBeacon: acctClonedBeacon,
      roots: [root],
    });
    assert.equal(acctCloneRes.recorded, true);
    assert.equal(acctCloneRes.beacon_matches?.length, 2);
    assert.deepEqual(
      acctCloneRes.beacon_matches!.map((m) => m.native_session_id).sort(),
      ['conv-alpha', 'conv-beta'],
    );
    assert.ok(acctCloneRes.beacon_matches!.every((m) => m.conflict_status === 'ambiguous_cloned'));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('Review Fix #3: account_scope control-char guard & dynamic AMBIGUOUS_CLONED across two separate scans', () => {
  const home = tmp('fix3-home');
  const root1 = tmp('fix3-r1');
  const root2 = tmp('fix3-r2');
  try {
    const svc = makeService(home);
    svc.initThread({ projectId: 'proj_f3', threadId: 'thr_f3', mainStreamId: 'strm_main' });

    // Control char in accountScope fails closed
    assert.throws(
      () =>
        svc.adoptExternal({
          projectId: 'proj_f3',
          threadId: 'thr_f3',
          sourceLabel: 'bad_acct',
          rawText: JSON.stringify({ threadpass_handoff: true, handoff_mode: 'model_authored', summary_text: 'x' }),
          accountScope: 'acct\nbad',
        }),
      /must not contain control characters/i,
    );

    // Scan #1 records unique; Scan #2 later finds a conflicting native session -> BOTH dynamically render AMBIGUOUS_CLONED
    const b = mintSessionBeacon();
    fs.writeFileSync(
      path.join(root1, 's1.jsonl'),
      `${JSON.stringify({ sessionId: 'nat-1', role: 'user', content: formatSessionBeaconHeader(b, 'strm_main', 'thr_f3') })}\n`,
    );
    const r1 = svc.locateTranscript({ projectId: 'proj_f3', threadId: 'thr_f3', streamId: 'strm_main', sessionBeacon: b, roots: [root1] });
    assert.equal(r1.beacon_matches![0].conflict_status, 'unique');

    fs.writeFileSync(
      path.join(root2, 's2.jsonl'),
      `${JSON.stringify({ sessionId: 'nat-2', role: 'user', content: formatSessionBeaconHeader(b, 'strm_main', 'thr_f3') })}\n`,
    );
    const r2 = svc.locateTranscript({ projectId: 'proj_f3', threadId: 'thr_f3', streamId: 'strm_main', sessionBeacon: b, roots: [root2] });
    assert.equal(r2.beacon_matches![0].conflict_status, 'ambiguous_cloned');

    const ho = svc.packHandoff({ projectId: 'proj_f3', threadId: 'thr_f3', streamId: 'strm_main' });
    const lines = ho.full_markdown.split('\n').filter((l) => l.startsWith('- [') && l.includes(`session=\`${b}\``));
    assert.equal(lines.length, 2);
    assert.ok(lines.every((l) => l.includes('AMBIGUOUS_CLONED')), 'both earlier unique and later cloned records must render AMBIGUOUS_CLONED');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(root1, { recursive: true, force: true });
    fs.rmSync(root2, { recursive: true, force: true });
  }
});

test('Review Fix #4 & #5: extensionless jsonl blob skips tool_result, no duplicate anchor/event hits, outUnified guards & CLI help', () => {
  const home = tmp('fix45-home');
  try {
    const svc = makeService(home);
    const init = svc.initThread({ projectId: 'proj_f4', threadId: 'thr_f4', mainStreamId: 'strm_main' });

    // 4a. Uploaded .jsonl blob (stored extensionless under blobs/objects/...) skips tool_result blocks
    const b = mintSessionBeacon();
    const uploadedJsonl = [
      JSON.stringify({ role: 'user', content: [{ type: 'text', text: 'Real user text with EMERALD_HIT' }] }),
      JSON.stringify({ role: 'user', content: [{ type: 'tool_result', content: 'Giant tool dump with EMERALD_HIT_TOOL_ONLY' }] }),
    ].join('\n');
    const ing = svc.ingestReply({
      projectId: 'proj_f4',
      threadId: 'thr_f4',
      streamId: 'strm_main',
      expectedBaseAnchorId: init.anchor_id,
      rawText: JSON.stringify({
        threadpass_handoff: true,
        handoff_mode: 'model_authored',
        summary_text: 'Has real event with TOPAZ_DEDUPE',
        recent_turns: [{ role: 'user', text: 'User turn with TOPAZ_DEDUPE', source_ref: 't1' }],
      }),
      uploadedTranscriptText: uploadedJsonl,
      uploadedTranscriptFilename: 'exported-chat.jsonl',
      sessionBeacon: b,
    });
    assert.ok(ing.anchor_id);

    const blobUserHit = svc.grepMemory({ projectId: 'proj_f4', threadId: 'thr_f4', sessionBeacon: b, query: 'EMERALD_HIT' });
    assert.equal(blobUserHit.hits.length, 1);
    assert.equal(blobUserHit.hits[0].source_kind, 'uploaded_blob');
    const blobToolSkipped = svc.grepMemory({ projectId: 'proj_f4', threadId: 'thr_f4', sessionBeacon: b, query: 'EMERALD_HIT_TOOL_ONLY' });
    assert.equal(blobToolSkipped.hits.length, 0, 'extensionless uploaded jsonl blob must still skip tool_result blocks');

    // 4b. Anchor WITH linked events does not duplicate hits or emit fake event_id=anc_*
    const dedupeRes = svc.grepMemory({ projectId: 'proj_f4', threadId: 'thr_f4', query: 'TOPAZ_DEDUPE' });
    assert.equal(dedupeRes.hits.length, 1);
    assert.equal(dedupeRes.hits[0].source_kind, 'canonical_event');
    assert.ok(dedupeRes.hits[0].event_id && !dedupeRes.hits[0].event_id.startsWith('anc_'));

    // 5a. outUnified guards: reuseSession rejected on merge/dispatch/migrate, top-level sessionBeacon rejected on dispatch
    const s1 = svc.adoptExternal({
      projectId: 'proj_f4',
      threadId: 'thr_f4',
      sourceLabel: 'm1',
      rawText: JSON.stringify({ threadpass_handoff: true, handoff_mode: 'model_authored', summary_text: 'M1' }),
    });
    const s2 = svc.adoptExternal({
      projectId: 'proj_f4',
      threadId: 'thr_f4',
      sourceLabel: 'm2',
      rawText: JSON.stringify({ threadpass_handoff: true, handoff_mode: 'model_authored', summary_text: 'M2' }),
    });
    assert.throws(
      () => svc.outUnified({ projectId: 'proj_f4', threadId: 'thr_f4', sourceStreamIds: [s1.stream_id, s2.stream_id], reuseSession: true }),
      /reuseSession/i,
    );
    assert.throws(
      () => svc.outUnified({ projectId: 'proj_f4', threadId: 'thr_f4', briefs: [{ taskBrief: 'W1' }], reuseSession: true }),
      /reuseSession/i,
    );
    assert.throws(
      () => svc.outUnified({ projectId: 'proj_f4', threadId: 'thr_f4', briefs: [{ taskBrief: 'W1' }], sessionBeacon: mintSessionBeacon() }),
      /Top-level sessionBeacon/i,
    );
    assert.throws(
      () => svc.outUnified({ projectId: 'proj_f4', threadId: 'thr_f4', migrateToHostSessionId: 'win-new', reuseSession: true }),
      /reuseSession/i,
    );

    // 5b. CLI --help lists thp grep and --session-beacon
    const cliBin = path.resolve(process.cwd(), 'dist/src/apps/threadpass/shell/cli.js');
    const helpOut = execFileSync(process.execPath, [cliBin, '--help'], { encoding: 'utf8' });
    assert.ok(helpOut.includes('thp grep --project'));
    assert.ok(helpOut.includes('--session-beacon'));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('GPT Round-2 Fixes #1-#3: quoted beacons rejected, native_id required for operator_verified, missing account_scope not auto-merged', () => {
  const home = tmp('g2');
  const scanDir = tmp('g2-logs');
  const svc = makeService(home);
  try {
    svc.initThread({ projectId: 'proj_g2', threadId: 'thr_g2', mainStreamId: 'strm_main', summary: 'GPT R2' });
    fs.mkdirSync(scanDir, { recursive: true });

    // 1. User message quoting another beacon after prose or inline or in fenced code MUST NOT match
    const quotedBeacon = mintSessionBeacon();
    const quotedFile = path.join(scanDir, 'quoted.jsonl');
    fs.writeFileSync(
      quotedFile,
      [
        JSON.stringify({ sessionId: 'nat-quoted', account_scope: 'acct_q', role: 'user', content: `我在旧会话里找到这个标记：\n${formatSessionBeaconHeader(quotedBeacon, 'strm_main')}` }),
        JSON.stringify({ sessionId: 'nat-quoted', account_scope: 'acct_q', role: 'user', content: `Inline ref: ${formatSessionBeaconHeader(quotedBeacon, 'strm_main')}` }),
        JSON.stringify({ sessionId: 'nat-quoted', account_scope: 'acct_q', role: 'user', content: '```\n' + formatSessionBeaconHeader(quotedBeacon, 'strm_main') + '\n```' }),
      ].join('\n') + '\n',
      'utf8',
    );
    const qRes = svc.locateTranscript({
      projectId: 'proj_g2',
      threadId: 'thr_g2',
      streamId: 'strm_main',
      sessionBeacon: quotedBeacon,
      roots: [scanDir],
      dryRun: true,
    });
    assert.equal(qRes.beacon_matches?.length ?? 0, 0, 'quoted/inline/fenced beacons in user messages must be ignored');

    // 2. Structured JSONL without native_session_id MUST NOT upgrade to operator_verified
    const noNativeBeacon = mintSessionBeacon();
    const noNativeFile = path.join(scanDir, 'no_native.jsonl');
    fs.writeFileSync(
      noNativeFile,
      `${JSON.stringify({ role: 'user', content: `${formatSessionBeaconHeader(noNativeBeacon, 'strm_main')}\nNo sessionId field` })}\n`,
      'utf8',
    );
    const nnRes = svc.locateTranscript({
      projectId: 'proj_g2',
      threadId: 'thr_g2',
      streamId: 'strm_main',
      sessionBeacon: noNativeBeacon,
      roots: [scanDir],
      dryRun: true,
    });
    assert.equal(nnRes.beacon_matches?.length, 1);
    assert.equal(nnRes.beacon_matches![0].match_mode, 'user_turn_verified');
    assert.equal(nnRes.beacon_matches![0].locator_origin, 'model_reported', 'JSONL without native_session_id must not auto-upgrade to operator_verified');

    // 3. Missing account_scope on both files MUST NOT auto-merge as strong replica
    const noScopeBeacon = mintSessionBeacon();
    fs.writeFileSync(
      path.join(scanDir, 'ns_a.jsonl'),
      `${JSON.stringify({ sessionId: 'same-id-no-scope', role: 'user', content: `${formatSessionBeaconHeader(noScopeBeacon, 'strm_main')}\nFile A` })}\n`,
      'utf8',
    );
    fs.writeFileSync(
      path.join(scanDir, 'ns_b.jsonl'),
      `${JSON.stringify({ sessionId: 'same-id-no-scope', role: 'user', content: `${formatSessionBeaconHeader(noScopeBeacon, 'strm_main')}\nFile B` })}\n`,
      'utf8',
    );
    const nsRes = svc.locateTranscript({
      projectId: 'proj_g2',
      threadId: 'thr_g2',
      streamId: 'strm_main',
      sessionBeacon: noScopeBeacon,
      roots: [scanDir],
      dryRun: true,
    });
    assert.equal(nsRes.beacon_matches?.length, 2);
    assert.ok(nsRes.beacon_matches!.every((m) => m.conflict_status === 'ambiguous_cloned'), 'missing account_scope must not auto-merge into replica');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(scanDir, { recursive: true, force: true });
  }
});

test('GPT Round-2 Fixes #4-#7: conflicted beacon excluded from default reuse, invalid stream= never falls back, bound/versioned cursor & total response maxOutputBytes', () => {
  const home = tmp('g2b');
  const scanDir = tmp('g2b-logs');
  const svc = makeService(home);
  try {
    svc.initThread({ projectId: 'proj_g2b', threadId: 'thr_g2b', mainStreamId: 'strm_main', summary: 'GPT R2B' });
    fs.mkdirSync(scanDir, { recursive: true });

    // 4. Invalid declared stream= MUST NOT silently fall back to requested strm_main
    const invalidStreamBeacon = mintSessionBeacon();
    fs.writeFileSync(
      path.join(scanDir, 'invalid_stream.jsonl'),
      `${JSON.stringify({ sessionId: 'nat-inv', account_scope: 'acct_1', role: 'user', content: `${formatSessionBeaconHeader(invalidStreamBeacon, 'ghost_stream')}\nGhost stream` })}\n`,
      'utf8',
    );
    const invRes = svc.locateTranscript({
      projectId: 'proj_g2b',
      threadId: 'thr_g2b',
      streamId: 'strm_main',
      sessionBeacon: invalidStreamBeacon,
      roots: [scanDir],
    });
    assert.equal(invRes.recorded, false, 'invalid stream= declaration must not silently record onto strm_main');
    assert.deepEqual(invRes.beacon_matches?.[0].invalid_declared_streams, ['ghost_stream']);
    assert.ok((invRes.warnings ?? []).some((w) => w.includes('ghost_stream')));

    // 5. Conflicted (ambiguous_cloned) beacon MUST NOT be auto-reused by default checkpoint
    const conflictBeacon = mintSessionBeacon();
    fs.writeFileSync(
      path.join(scanDir, 'clone_1.jsonl'),
      `${JSON.stringify({ sessionId: 'nat-c1', account_scope: 'acct_1', role: 'user', content: `${formatSessionBeaconHeader(conflictBeacon, 'strm_main')}\nClone 1` })}\n`,
      'utf8',
    );
    fs.writeFileSync(
      path.join(scanDir, 'clone_2.jsonl'),
      `${JSON.stringify({ sessionId: 'nat-c2', account_scope: 'acct_1', role: 'user', content: `${formatSessionBeaconHeader(conflictBeacon, 'strm_main')}\nClone 2` })}\n`,
      'utf8',
    );
    const cLoc = svc.locateTranscript({
      projectId: 'proj_g2b',
      threadId: 'thr_g2b',
      streamId: 'strm_main',
      sessionBeacon: conflictBeacon,
      roots: [scanDir],
    });
    assert.equal(cLoc.recorded, true);
    const ckpt = svc.getCheckpointPrompt('proj_g2b', 'thr_g2b', 'strm_main');
    assert.notEqual(ckpt.session_beacon, conflictBeacon, 'default checkpoint must never reuse an ambiguous_cloned beacon');

    // 6. Bound & versioned grep cursor + total serialized response <= maxOutputBytes
    const st = svc.getStatus('proj_g2b', 'thr_g2b');
    const headId = st.streams.find((s) => s.stream_id === 'strm_main')!.head_anchor_id!;
    svc.ingestReply({
      projectId: 'proj_g2b',
      threadId: 'thr_g2b',
      streamId: 'strm_main',
      rawText: JSON.stringify({
        threadpass_handoff: true,
        handoff_mode: 'model_authored',
        source_label: 'strm_main',
        base_anchor_id: headId,
        summary_text: 'Cursor and byte budget test',
        recent_turns: [
          { role: 'user', text: 'QUARTZ_TOKEN item 1 ' + 'x'.repeat(120), source_ref: 't1' },
          { role: 'assistant', text: 'QUARTZ_TOKEN item 2 ' + 'y'.repeat(120), source_ref: 't2' },
          { role: 'user', text: 'QUARTZ_TOKEN item 3 ' + 'z'.repeat(120), source_ref: 't3' },
        ],
      }),
    });

    const page1 = svc.grepMemory({
      projectId: 'proj_g2b',
      threadId: 'thr_g2b',
      query: 'QUARTZ_TOKEN',
      maxHits: 10,
      maxOutputBytes: 600,
    });
    assert.equal(page1.truncated, true);
    assert.ok(page1.next_cursor);
    assert.ok(
      Buffer.byteLength(JSON.stringify(page1), 'utf8') <= 600,
      `total grep response bytes (${Buffer.byteLength(JSON.stringify(page1), 'utf8')}) must not exceed maxOutputBytes (600)`,
    );

    // Mismatched query cursor MUST be rejected
    assert.throws(
      () =>
        svc.grepMemory({
          projectId: 'proj_g2b',
          threadId: 'thr_g2b',
          query: 'DIFFERENT_QUERY',
          cursor: page1.next_cursor!,
        }),
      /does not match current query/,
    );

    // Mismatched scope cursor MUST be rejected
    assert.throws(
      () =>
        svc.grepMemory({
          projectId: 'proj_g2b',
          threadId: 'thr_g2b',
          streamId: 'strm_main',
          query: 'QUARTZ_TOKEN',
          cursor: page1.next_cursor!,
        }),
      /does not match current query/,
    );

    // Stale cursor after a new commit MUST be rejected
    const st2 = svc.getStatus('proj_g2b', 'thr_g2b');
    const headId2 = st2.streams.find((s) => s.stream_id === 'strm_main')!.head_anchor_id!;
    svc.ingestReply({
      projectId: 'proj_g2b',
      threadId: 'thr_g2b',
      streamId: 'strm_main',
      rawText: JSON.stringify({
        threadpass_handoff: true,
        handoff_mode: 'model_authored',
        source_label: 'strm_main',
        base_anchor_id: headId2,
        summary_text: 'Advance head to invalidate cursor',
        recent_turns: [{ role: 'user', text: 'QUARTZ_TOKEN item 4', source_ref: 't4' }],
      }),
    });
    assert.throws(
      () =>
        svc.grepMemory({
          projectId: 'proj_g2b',
          threadId: 'thr_g2b',
          query: 'QUARTZ_TOKEN',
          cursor: page1.next_cursor!,
        }),
      /Stale grep cursor/,
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(scanDir, { recursive: true, force: true });
  }
});


test('grep hardening: normalized whitespace needles, finite numeric limits, and contained thread paths', () => {
  const home = tmp('grep-hardening');
  try {
    const svc = makeService(home);
    const init = svc.initThread({ projectId: 'proj_gh', threadId: 'thr_gh', mainStreamId: 'strm_main' });
    svc.ingestReply({
      projectId: 'proj_gh',
      threadId: 'thr_gh',
      streamId: 'strm_main',
      rawText: JSON.stringify({
        threadpass_handoff: true,
        handoff_mode: 'model_authored',
        source_label: 'strm_main',
        base_anchor_id: init.anchor_id,
        summary_text: 'grep hardening fixture',
        recent_turns: [{ role: 'user', text: 'alpha     beta gamma', source_ref: 'u1' }],
      }),
    });

    const canonical = svc.grepMemory({ projectId: 'proj_gh', threadId: 'thr_gh', query: 'alpha   beta' });
    assert.ok(canonical.hits.length > 0, 'whitespace in the query must use the same normalization as searchable text');

    assert.throws(
      () => svc.grepMemory({ projectId: 'proj_gh', threadId: 'thr_gh', query: 'alpha beta', maxHits: Number.NaN }),
      /maxHits must be a finite number/,
    );
    assert.throws(
      () => svc.grepMemory({ projectId: 'proj_gh', threadId: 'thr_gh', query: 'alpha beta', maxOutputBytes: Number.POSITIVE_INFINITY }),
      /maxOutputBytes must be a finite number/,
    );

    const rawFile = path.join(home, 'raw.log');
    fs.writeFileSync(rawFile, 'prefix alpha     beta gamma suffix\n');
    const rawHits = grepRawTranscriptFile({ filePath: rawFile, query: 'alpha   beta' });
    assert.equal(rawHits.length, 1, 'raw transcript grep must normalize query whitespace like its snippets');

    const root = path.join(home, 'thread-root');
    assert.equal(
      resolveContainedThreadPath(root, 'blobs/objects/ab/cd'),
      path.join(path.resolve(root), 'blobs', 'objects', 'ab', 'cd'),
    );
    for (const bad of ['../outside', 'blobs/../../outside', '/absolute/path', 'blobs\\..\\outside', '.']) {
      assert.throws(() => resolveContainedThreadPath(root, bad), /thread-relative path|escapes thread root/);
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

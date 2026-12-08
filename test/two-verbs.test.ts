import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { ReconcilePackAttachmentPhaseError, ThreadPassService } from '../src/apps/threadpass/shell/service.js';
import vm from 'node:vm';
import { briefsFromRowValues, startThreadPassWeb } from '../src/apps/threadpass/shell/web.js';
import { canonicalDispatchBriefText } from '../src/apps/threadpass/shell/operation-auth.js';
import { sha256Hex } from '../src/core/canonical.js';

function homeOf(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-twoverb-${label}-`));
}
function initSvc(home: string) {
  const svc = new ThreadPassService({ homeDir: home });
  const init = svc.initThread({ projectId: 'p_out', threadId: 't_out', mainStreamId: 'main' });
  return { svc, init };
}
function streamIds(svc: ThreadPassService): string[] {
  const store = svc.engine.openExistingStore('p_out', 't_out');
  try { return store.listLineages('t_out').map((r) => r.lineage_id).sort(); } finally { store.close(); }
}
function capsuleFor(svc: ThreadPassService, streamId: string): { target_workspace_id?: string; permission_boundary?: string[] } {
  const line = svc.engine.readCommittedLineageLines('p_out', 't_out', streamId).find(
    (l) => l.kind === 'control' && l.payload.type === 'core:dispatch_recovery_capsule',
  ) as { payload?: { capsule?: { target_workspace_id?: string; permission_boundary?: string[]; application_payload?: unknown } } } | undefined;
  const capsule = line?.payload?.capsule;
  if (!capsule) throw new Error(`missing dispatch capsule for ${streamId}`);
  const appPayload = (capsule.application_payload ?? {}) as { target_workspace_id?: string };
  return { target_workspace_id: appPayload.target_workspace_id, permission_boundary: capsule.permission_boundary };
}

test('outUnified routes handoff, merge, dispatch, and rejects ambiguous shapes', () => {
  const home = homeOf('routes');
  try {
    const { svc } = initSvc(home);
    const handoff = svc.outUnified({ projectId: 'p_out', threadId: 't_out' });
    assert.equal(handoff.shape, 'handoff');
    assert.ok(String(handoff.full_markdown).includes('Session Handoff Overview'));

    const a = svc.adoptExternal({ projectId: 'p_out', threadId: 't_out', sourceLabel: 'a', rawText: 'assistant: A' });
    const b = svc.adoptExternal({ projectId: 'p_out', threadId: 't_out', sourceLabel: 'b', rawText: 'assistant: B' });
    const merge = svc.outUnified({ projectId: 'p_out', threadId: 't_out', sourceStreamIds: [a.stream_id, b.stream_id], goal: 'merge them' });
    assert.equal(merge.shape, 'merge');
    assert.ok(String(merge.full_markdown).length > 0);

    const migrationDesc = svc.describeHostWindowMigration({ projectId: 'p_out', threadId: 't_out', hostSessionId: 'hs_next' });
    const migrationProof = svc.issueConfirmationProofForTrustedChannel(migrationDesc.confirmation_text, 'authorize_instruction', 'local_cli');
    const migrated = svc.outUnified({ projectId: 'p_out', threadId: 't_out', migrateToHostSessionId: 'hs_next', confirmationProof: migrationProof });
    assert.equal(migrated.shape, 'handoff');
    assert.ok(migrated.migration_txn_id);

    const dispatch = svc.outUnified({ projectId: 'p_out', threadId: 't_out', workspaceDir: home, briefs: [{ taskBrief: 'task one' }, { taskBrief: 'task two' }] });
    assert.equal(dispatch.shape, 'dispatch');
    assert.equal((dispatch.workers as unknown[]).length, 2);
    for (const worker of dispatch.workers as Array<{ worker_stream_id: string }>) {
      assert.notEqual(capsuleFor(svc, worker.worker_stream_id).target_workspace_id, 'ws_none', 'top-level out workspace must be inherited by dispatch briefs');
    }

    assert.throws(() => svc.outUnified({ projectId: 'p_out', threadId: 't_out', sourceStreamIds: [a.stream_id, b.stream_id], briefs: [{ taskBrief: 'x' }] }), /Ambiguous 出 shape/);
    assert.throws(() => svc.outUnified({ projectId: 'p_out', threadId: 't_out', sourceStreamIds: [a.stream_id] }), /at least two source streams/);
    assert.throws(() => svc.outUnified({ projectId: 'p_out', threadId: 't_out', briefs: [{ taskBrief: 'x' }], migrateToHostSessionId: 'hs_x' }), /Ambiguous 出 shape/);
    assert.throws(
      () => svc.outUnified({ projectId: 'p_out', threadId: 't_out', sourceStreamIds: [a.stream_id, a.stream_id] }),
      /duplicate source stream .* cannot count as two independent sources/,
    );
    assert.throws(
      () => svc.packReconcile({ projectId: 'p_out', threadId: 't_out', sourceStreamIds: [b.stream_id, b.stream_id] }),
      /duplicate source stream .* cannot count as two independent sources/,
    );

    assert.throws(
      () => svc.outUnified({ projectId: 'p_out', threadId: 't_out', sourceStreamIds: [a.stream_id, b.stream_id], requireDisasterRedundant: true }),
      /no meaning in merge/,
    );
    assert.throws(
      () => svc.outUnified({ projectId: 'p_out', threadId: 't_out', sourceStreamIds: [a.stream_id, b.stream_id], targetHarvested: true }),
      /no meaning in merge/,
    );
    assert.throws(
      () => svc.outUnified({ projectId: 'p_out', threadId: 't_out', briefs: [{ taskBrief: 'x' }], targetHarvested: true }),
      /migration-handoff safety attestation/,
    );
    assert.throws(
      () => svc.outUnified({ projectId: 'p_out', threadId: 't_out', targetHarvested: true }),
      /no meaning in non-migration handoff/,
    );
    assert.throws(
      () => svc.outUnified({ projectId: 'p_out', threadId: 't_out', requireDisasterRedundant: true }),
      /no meaning in non-migration handoff/,
    );
    assert.throws(
      () => svc.outUnified({ projectId: 'p_out', threadId: 't_out', briefs: [{ taskBrief: 'x' }], goal: 'g' }),
      /no meaning in dispatch/,
    );

    // xaudit round 4: one proof nonce may not authorize two briefs in one batch
    assert.throws(
      () => svc.outUnified({
        projectId: 'p_out', threadId: 't_out',
        briefs: [
          { taskBrief: 'dup1', confirmationProof: { nonce: 'n_dup' } as never },
          { taskBrief: 'dup2', confirmationProof: { nonce: 'n_dup' } as never },
        ],
      }),
      /reusing confirmation proof nonce/,
    );

    // xaudit round 2: absent vs explicitly-empty boundary must NOT share an encoding
    {
      const absent = canonicalDispatchBriefText({ taskBrief: 't' });
      const emptyArr = canonicalDispatchBriefText({ taskBrief: 't', permissionBoundary: [] });
      assert.notEqual(absent, emptyArr, 'absent boundary (default-wide) must not share a proof with explicit empty boundary');
      const sorted1 = canonicalDispatchBriefText({ taskBrief: 't', permissionBoundary: ['b', 'a'] });
      const sorted2 = canonicalDispatchBriefText({ taskBrief: 't', permissionBoundary: ['a', 'b'] });
      assert.equal(sorted1, sorted2, 'array order must be normalized');
    }

    // Audit2 round 8: direct fork attachment export failure must honestly report the durable commit
    {
      const svc2home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-a8-'));
      const svc2 = new ThreadPassService({ homeDir: svc2home });
      svc2.initThread({ projectId: 'p', threadId: 't', mainStreamId: 'strm_main' });
      const layout = svc2.engine.getLayout('p', 't');
      fs.rmSync(layout.bundlesDir, { recursive: true, force: true });
      fs.writeFileSync(layout.bundlesDir, 'sabotage');
      assert.throws(
        () => svc2.forkDispatch({ projectId: 'p', threadId: 't', taskBrief: 'x', writeAttachment: true }),
        (err: any) => {
          assert.equal(err.name, 'ForkAttachmentPhaseError');
          assert.match(String(err), /commit succeeded/);
          assert.ok(err.workerStreamId, 'error must carry worker stream id');
          return true;
        },
      );
      fs.rmSync(svc2home, { recursive: true, force: true });
    }

    // Audit2 round 9: batch fork attachment export failure must expose the durable batch transaction.
    {
      const svc3home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-a9-'));
      const svc3 = new ThreadPassService({ homeDir: svc3home });
      svc3.initThread({ projectId: 'p', threadId: 't', mainStreamId: 'strm_main' });
      const layout = svc3.engine.getLayout('p', 't');
      fs.rmSync(layout.bundlesDir, { recursive: true, force: true });
      fs.writeFileSync(layout.bundlesDir, 'sabotage');
      assert.throws(
        () => svc3.forkBatch({ projectId: 'p', threadId: 't', briefs: [{ taskBrief: 'x' }, { taskBrief: 'y' }], writeAttachment: true }),
        (err: any) => {
          assert.equal(err.name, 'ForkBatchAttachmentPhaseError');
          assert.match(String(err), /commit succeeded/);
          assert.equal(err.committedWorkers.length, 2);
          assert.ok(err.txnId);
          return true;
        },
      );
      fs.rmSync(svc3home, { recursive: true, force: true });
    }

    const briefProof = svc.issueConfirmationProofForTrustedChannel('task one', 'authorize_instruction', 'local_cli');
    assert.throws(
      () => svc.outUnified({
        projectId: 'p_out', threadId: 't_out',
        confirmationProof: briefProof,
        briefs: [{ taskBrief: 'task one' }, { taskBrief: 'task two' }],
      }),
      /one top-level confirmationProof cannot honestly authorize multiple task briefs/,
    );
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('dispatch brief proofs bind explicit worker, session, account, and host routing fields', () => {
  const home = homeOf('brief-routing-proof');
  try {
    const { svc } = initSvc(home);
    const beaconA = `thp-sid-${'a'.repeat(32)}`;
    const beaconB = `thp-sid-${'b'.repeat(32)}`;
    const sign = (brief: Parameters<typeof canonicalDispatchBriefText>[0]) =>
      svc.issueConfirmationProofForTrustedChannel(canonicalDispatchBriefText(brief), 'authorize_instruction', 'local_cli');

    const intendedBrief = {
      taskBrief: 'route-sensitive task',
      workerStreamId: 'wrk_intended',
      sessionBeacon: beaconA,
    };
    const ok = svc.forkDispatch({
      projectId: 'p_out',
      threadId: 't_out',
      ...intendedBrief,
      confirmationProof: sign(intendedBrief),
    });
    assert.equal(ok.trust_tier, 'human_authority', 'exactly matching routing fields must accept the proof');

    const tamperedWorker = svc.forkDispatch({
      projectId: 'p_out',
      threadId: 't_out',
      ...intendedBrief,
      workerStreamId: 'wrk_tampered',
      confirmationProof: sign(intendedBrief),
    });
    assert.equal(tamperedWorker.trust_tier, 'untrusted_peer', 'post-signing workerStreamId tampering must not keep human_authority');

    const beaconBrief = {
      taskBrief: 'beacon-sensitive task',
      workerStreamId: 'wrk_beacon',
      sessionBeacon: beaconA,
    };
    const tamperedBeacon = svc.forkDispatch({
      projectId: 'p_out',
      threadId: 't_out',
      ...beaconBrief,
      sessionBeacon: beaconB,
      confirmationProof: sign(beaconBrief),
    });
    assert.equal(tamperedBeacon.trust_tier, 'untrusted_peer', 'post-signing sessionBeacon tampering must not keep human_authority');

    const accountBrief = {
      taskBrief: 'account-sensitive task',
      workerStreamId: 'wrk_account',
      sessionBeacon: beaconA,
      accountScope: 'acct_intended',
    };
    const exactAccount = svc.forkDispatch({
      projectId: 'p_out',
      threadId: 't_out',
      ...accountBrief,
      confirmationProof: sign(accountBrief),
    });
    assert.equal(exactAccount.trust_tier, 'human_authority', 'exactly matching account scope must accept the proof');
    const tamperedAccount = svc.forkDispatch({
      projectId: 'p_out',
      threadId: 't_out',
      ...accountBrief,
      workerStreamId: 'wrk_account_tampered',
      accountScope: 'acct_other',
      confirmationProof: sign(accountBrief),
    });
    assert.equal(tamperedAccount.trust_tier, 'untrusted_peer', 'post-signing accountScope tampering must not keep human_authority');

    const hostBrief = {
      taskBrief: 'host-routed task',
      workerStreamId: 'wrk_host',
      transcriptFilePath: '/tmp/worker-host/transcript.jsonl',
      machineHostname: 'worker-host',
      machineFingerprint: 'worker-fp-1',
      cloudProvider: 'provider-a',
      remoteUri: 'https://worker.example/session/one',
      hostSessionId: 'native-session-1',
    };
    const exactHost = svc.forkDispatch({
      projectId: 'p_out',
      threadId: 't_out',
      ...hostBrief,
      confirmationProof: sign(hostBrief),
    });
    assert.equal(exactHost.trust_tier, 'human_authority', 'exactly matching host routing metadata must accept the proof');
    const tamperedHost = svc.forkDispatch({
      projectId: 'p_out',
      threadId: 't_out',
      ...hostBrief,
      workerStreamId: 'wrk_host_tampered',
      hostSessionId: 'native-session-2',
      confirmationProof: sign(hostBrief),
    });
    assert.equal(tamperedHost.trust_tier, 'untrusted_peer', 'post-signing hostSessionId tampering must not keep human_authority');
    const tamperedTranscriptPath = svc.forkDispatch({
      projectId: 'p_out',
      threadId: 't_out',
      ...hostBrief,
      workerStreamId: 'wrk_path_tampered',
      transcriptFilePath: '/tmp/other-host/transcript.jsonl',
      confirmationProof: sign(hostBrief),
    });
    assert.equal(tamperedTranscriptPath.trust_tier, 'untrusted_peer', 'post-signing transcriptFilePath tampering must not keep human_authority');

    const uploadedText = 'user: seed transcript\nassistant: acknowledged';
    const uploadBrief = {
      taskBrief: 'upload-bound task',
      workerStreamId: 'wrk_upload',
      uploadedTranscriptText: uploadedText,
      uploadedTranscriptFilename: 'seed-transcript.txt',
    };
    const uploadAuthBrief = {
      taskBrief: uploadBrief.taskBrief,
      workerStreamId: uploadBrief.workerStreamId,
      uploadedTranscriptSha256: sha256Hex(uploadedText),
      uploadedTranscriptFilename: uploadBrief.uploadedTranscriptFilename,
    };
    const exactUpload = svc.forkDispatch({
      projectId: 'p_out',
      threadId: 't_out',
      ...uploadBrief,
      confirmationProof: sign(uploadAuthBrief),
    });
    assert.equal(exactUpload.trust_tier, 'human_authority', 'exactly matching uploaded transcript hash must accept the proof');
    const tamperedUpload = svc.forkDispatch({
      projectId: 'p_out',
      threadId: 't_out',
      ...uploadBrief,
      workerStreamId: 'wrk_upload_tampered',
      uploadedTranscriptText: 'user: replaced transcript',
      confirmationProof: sign(uploadAuthBrief),
    });
    assert.equal(tamperedUpload.trust_tier, 'untrusted_peer', 'post-signing uploaded transcript replacement must not keep human_authority');

    const noteBrief = {
      taskBrief: 'note-bound task',
      workerStreamId: 'wrk_note',
      transcriptFilePath: '/tmp/note-host/transcript.jsonl',
      transcriptNote: 'operator-approved transcript source note',
    };
    const exactNote = svc.forkDispatch({
      projectId: 'p_out',
      threadId: 't_out',
      ...noteBrief,
      confirmationProof: sign(noteBrief),
    });
    assert.equal(exactNote.trust_tier, 'human_authority', 'exactly matching transcriptNote must accept the proof');
    const tamperedNote = svc.forkDispatch({
      projectId: 'p_out',
      threadId: 't_out',
      ...noteBrief,
      workerStreamId: 'wrk_note_tampered',
      transcriptNote: 'operator note replaced after signing',
      confirmationProof: sign(noteBrief),
    });
    assert.equal(tamperedNote.trust_tier, 'untrusted_peer', 'post-signing transcriptNote tampering must not keep human_authority');

    const autoBrief = { taskBrief: 'auto-generated worker task' };
    const auto = svc.forkDispatch({
      projectId: 'p_out',
      threadId: 't_out',
      ...autoBrief,
      confirmationProof: sign(autoBrief),
    });
    assert.equal(auto.trust_tier, 'human_authority', 'auto-generated worker ids remain usable when no explicit routing id was signed');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('actAsMain batch briefs can be authorized with per-position epoch offsets', () => {
  const home = homeOf('actasmain-batch');
  try {
    const { svc } = initSvc(home);
    svc.forkDispatch({ projectId: 'p_out', threadId: 't_out', workerStreamId: 'am_origin', taskBrief: 'origin worker' });
    const briefs = [];
    for (const [ws, task, offset] of [
      ['am_w1', 'act as main one', 0],
      ['am_w2', 'act as main two', 1],
    ] as const) {
      const confirmationProof = svc.issueConfirmationProofForTrustedChannel(
        canonicalDispatchBriefText({ taskBrief: task, workerStreamId: ws }), 'authorize_instruction', 'local_cli');
      const desc = svc.describeForkActAsMainOperation({
        projectId: 'p_out', threadId: 't_out',
        originStreamId: 'am_origin', workerStreamId: ws, taskBrief: task,
        coordinatorEpochOffset: offset,
      });
      const operationProof = svc.issueConfirmationProofForTrustedChannel(desc.authorization_text, 'authorize_instruction', 'local_cli');
      briefs.push({
        taskBrief: task, workerStreamId: ws, originStreamId: 'am_origin',
        actAsMain: true, confirmationProof, operationProof,
      });
    }
    const res = svc.forkBatch({ projectId: 'p_out', threadId: 't_out', briefs });
    assert.deepEqual(res.workers.map((w) => w.worker_stream_id), ['am_w1', 'am_w2'], 'both actAsMain briefs must commit when each operation proof is signed at its batch-position epoch');
    assert.throws(
      () => svc.describeForkActAsMainOperation({ projectId: 'p_out', threadId: 't_out', taskBrief: 'x', coordinatorEpochOffset: -1 }),
      /non-negative integer/,
    );

    const hostBrief = {
      originStreamId: 'am_origin',
      workerStreamId: 'am_host_exact',
      taskBrief: 'act as main with bound host evidence',
      permissionBoundary: ['read_only_host_boundary'],
      expectedArtifacts: ['host_receipt'],
      transcriptFilePath: '/tmp/am-host/transcript.jsonl',
      machineHostname: 'am-host',
      machineFingerprint: 'am-fp',
      cloudProvider: 'am-provider',
      remoteUri: 'https://worker.example/am/session',
      hostSessionId: 'am-native-1',
      sessionBeacon: `thp-sid-${'a'.repeat(32)}`,
      accountScope: 'am-acct',
      uploadedTranscriptText: 'user: actasmain seed',
      uploadedTranscriptFilename: 'am-seed.txt',
      transcriptNote: 'am operator note',
    };
    const hostDesc = svc.describeForkActAsMainOperation({
      projectId: 'p_out',
      threadId: 't_out',
      ...hostBrief,
    });
    assert.ok(hostDesc.authorization_text.includes('"host_session_id":"am-native-1"'), 'actAsMain authorization must expose the signed host session binding');
    assert.ok(hostDesc.authorization_text.includes('"uploaded_transcript_sha256"'), 'actAsMain authorization must expose the signed upload evidence binding');
    assert.ok(hostDesc.authorization_text.includes('"transcript_note":"am operator note"'), 'actAsMain authorization must expose the signed transcript note binding');
    const hostOperationProof = svc.issueConfirmationProofForTrustedChannel(hostDesc.authorization_text, 'authorize_instruction', 'local_cli');
    assert.throws(
      () => svc.forkDispatch({
        projectId: 'p_out',
        threadId: 't_out',
        ...hostBrief,
        hostSessionId: 'am-native-2',
        actAsMain: true,
        operationProof: hostOperationProof,
      }),
      /not bound to the exact operation/,
      'post-signing host evidence tampering must invalidate the actAsMain operation proof',
    );
    const hostExact = svc.forkDispatch({
      projectId: 'p_out',
      threadId: 't_out',
      ...hostBrief,
      actAsMain: true,
      operationProof: hostOperationProof,
    });
    assert.equal(hostExact.worker_stream_id, 'am_host_exact', 'exactly matching host/evidence metadata must satisfy the operation proof');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('forkBatch rejects reuse of one confirmation proof across independent briefs', () => {
  const home = homeOf('nonce-reuse');
  try {
    const { svc } = initSvc(home);
    const text = canonicalDispatchBriefText({ taskBrief: 'identical batch task' });
    const shared = svc.issueConfirmationProofForTrustedChannel(text, 'authorize_instruction', 'local_cli');
    assert.throws(
      () => svc.forkBatch({
        projectId: 'p_out', threadId: 't_out',
        briefs: [
          { taskBrief: 'identical batch task', workerStreamId: 'nonce_w1', confirmationProof: shared },
          { taskBrief: 'identical batch task', workerStreamId: 'nonce_w2', confirmationProof: shared },
        ],
      }),
      /reusing confirmation proof nonce/,
      'one single-use proof must not authorize multiple independent specs in one batch',
    );
    assert.deepEqual(streamIds(svc).filter((x) => x.startsWith('nonce_')), [], 'rejected batch must leave zero worker streams');
    const p1 = svc.issueConfirmationProofForTrustedChannel(
      canonicalDispatchBriefText({ taskBrief: 'identical batch task', workerStreamId: 'nonce_w1' }),
      'authorize_instruction',
      'local_cli',
    );
    const p2 = svc.issueConfirmationProofForTrustedChannel(
      canonicalDispatchBriefText({ taskBrief: 'identical batch task', workerStreamId: 'nonce_w2' }),
      'authorize_instruction',
      'local_cli',
    );
    const ok = svc.forkBatch({
      projectId: 'p_out', threadId: 't_out',
      briefs: [
        { taskBrief: 'identical batch task', workerStreamId: 'nonce_w1', confirmationProof: p1 },
        { taskBrief: 'identical batch task', workerStreamId: 'nonce_w2', confirmationProof: p2 },
      ],
    });
    assert.deepEqual(ok.workers.map((w) => w.trust_tier), ['human_authority', 'human_authority'], 'distinct proofs remain valid in one batch');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('forkBatch shares one causal parent and commit failure leaves zero canonical streams', () => {
  const home = homeOf('atomic');
  try {
    const { svc, init } = initSvc(home);
    const out = svc.forkBatch({
      projectId: 'p_out', threadId: 't_out',
      briefs: [
        { taskBrief: 'first worker', workerStreamId: 'worker_one' },
        { taskBrief: 'second worker', workerStreamId: 'worker_two' },
      ],
    });
    assert.equal(out.workers.length, 2);
    const store = svc.engine.openExistingStore('p_out', 't_out');
    try {
      for (const sid of ['worker_one', 'worker_two']) {
        const row = store.getLineage(sid)!;
        const anchor = store.getAnchor(row.head_anchor_id!)!;
        assert.deepEqual(anchor.parents, [init.anchor_id]);
      }
      const journal = store.listJournalEvents('t_out').filter((je) => je.event_type === 'core:dispatch_committed');
      assert.deepEqual(journal.map((je) => je.coordinator_epoch), [2, 3], 'batch journal epochs must be linearized');
      for (const [idx, sid] of ['worker_one', 'worker_two'].entries()) {
        const lines = svc.engine.readCommittedLineageLines('p_out', 't_out', sid);
        const capsuleLine = lines.find((l) => l.kind === 'control' && l.payload.type === 'core:dispatch_recovery_capsule') as { payload: { capsule: { coordinator_epoch: number } } } | undefined;
        assert.equal(capsuleLine?.payload.capsule.coordinator_epoch, idx + 2, 'capsule epoch must match its linearized dispatch journal epoch');
      }
    } finally { store.close(); }

    const before = streamIds(svc);
    assert.throws(() => svc.forkBatch({
      projectId: 'p_out', threadId: 't_out',
      briefs: [{ taskBrief: 'atomic one' }, { taskBrief: 'atomic two' }],
      faultHooks: { afterPublishBeforeFinalize: () => { throw new Error('injected commit failure'); } },
    }), /injected commit failure/);
    assert.deepEqual(streamIds(svc), before, 'engine-level batch failure must commit no worker stream');

    assert.throws(() => svc.forkBatch({
      projectId: 'p_out', threadId: 't_out',
      briefs: [{ taskBrief: 'gated one' }, { taskBrief: 'gated two' }],
      requireDisasterRedundant: true,
    }), /Release Gate closed for fork batch/);
    assert.deepEqual(streamIds(svc), before, 'closed Release Gate must reject the whole batch before writes');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});


test('forkBatch does not overspend a shared nested dispatch grant', () => {
  const home = homeOf('grant-quota');
  try {
    const { svc } = initSvc(home);
    const parent = svc.forkDispatch({ projectId: 'p_out', threadId: 't_out', workerStreamId: 'parent_worker', taskBrief: 'parent worker' });
    const grantParams = { projectId: 'p_out', threadId: 't_out', granteeStreamId: parent.worker_stream_id, maxTotalSpawns: 1 };
    const desc = svc.describeGrantIssueOperation(grantParams);
    svc.issueDispatchGrant({
      ...grantParams,
      operationProof: svc.issueConfirmationProofForTrustedChannel(desc.authorization_text, 'authorize_instruction', 'local_cli'),
    });
    const before = streamIds(svc);
    assert.throws(() => svc.forkBatch({
      projectId: 'p_out', threadId: 't_out', originStreamId: parent.worker_stream_id,
      briefs: [
        { taskBrief: 'child one', workerStreamId: 'child_one' },
        { taskBrief: 'child two', workerStreamId: 'child_two' },
      ],
    }), /exceeds dispatch grant .* escrow quota/);
    assert.deepEqual(streamIds(svc), before, 'overshared grant capture must not commit either child');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});



test('packReconcile attachment failure honestly exposes the durable pack artifact', () => {
  const home = homeOf('reconcile-pack-attachment');
  try {
    const { svc } = initSvc(home);
    const a = svc.adoptExternal({ projectId: 'p_out', threadId: 't_out', sourceLabel: 'pa', rawText: 'assistant: PA' });
    const b = svc.adoptExternal({ projectId: 'p_out', threadId: 't_out', sourceLabel: 'pb', rawText: 'assistant: PB' });
    const layout = svc.engine.getLayout('p_out', 't_out');
    fs.rmSync(layout.bundlesDir, { recursive: true, force: true });
    fs.writeFileSync(layout.bundlesDir, 'not a directory', 'utf8');

    let failure: unknown;
    try {
      svc.packReconcile({ projectId: 'p_out', threadId: 't_out', sourceStreamIds: [a.stream_id, b.stream_id], writeAttachment: true });
    } catch (err) {
      failure = err;
    }
    assert.ok(failure instanceof ReconcilePackAttachmentPhaseError);
    assert.match((failure as Error).message, /pack manifest is durable/);
    assert.ok(fs.existsSync((failure as ReconcilePackAttachmentPhaseError).packPath), 'published pack path in error must exist');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('fork parameter validation is pre-commit for single and batch dispatch', () => {
  const home = homeOf('invalid-params');
  try {
    const { svc } = initSvc(home);
    const before = streamIds(svc);
    assert.throws(
      () => svc.forkDispatch({
        projectId: 'p_out', threadId: 't_out', workerStreamId: 'bad_single', taskBrief: 'bad single',
        permissionBoundary: 'read_only' as unknown as string[],
      }),
      /permissionBoundary must be an array of non-empty strings/,
    );
    assert.deepEqual(streamIds(svc), before, 'invalid single fork must be rejected before canonical commit');
    assert.throws(
      () => svc.forkDispatch({
        projectId: 'p_out', threadId: 't_out', workerStreamId: 'bad_budget', taskBrief: `budget ${'x'.repeat(2000)}`,
        budget: { effective_context_budget: 120000, per_turn_input_limit: 600, budget_confidence: 'heuristic', supports_attachments: true },
      }),
      /per_turn_input_limit .* too small/,
    );
    assert.deepEqual(streamIds(svc), before, 'prompt chunking failure must be pre-commit rather than leaving a ghost worker');

    assert.throws(
      () => svc.forkBatch({
        projectId: 'p_out', threadId: 't_out',
        briefs: [
          { taskBrief: 'valid sibling', workerStreamId: 'valid_sibling' },
          { taskBrief: 'invalid sibling', workerStreamId: 'bad_batch', expectedArtifacts: 'receipt' as unknown as string[] },
        ],
      }),
      /expectedArtifacts must be an array of non-empty strings/,
    );
    assert.deepEqual(streamIds(svc), before, 'invalid batch brief must leave both workers uncommitted');

    assert.throws(
      () => svc.forkBatch({
        projectId: 'p_out', threadId: 't_out',
        briefs: [
          { taskBrief: 'valid sibling after note check', workerStreamId: 'valid_note_sibling' },
          { taskBrief: 'invalid transcript note', workerStreamId: 'bad_note', transcriptNote: 'operator\nnote' },
        ],
      }),
      /transcriptNote must be a non-empty single-line string/,
    );
    assert.deepEqual(streamIds(svc), before, 'invalid transcriptNote must fail before any batch write');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('CLI exposes thp out and thp fork batch with shape validation', () => {
  const home = homeOf('cli');
  try {
    const { svc } = initSvc(home);
    const cli = path.resolve('dist/src/apps/threadpass/shell/cli.js');
    const run = (args: string[]) => {
      try {
        return { status: 0, stdout: execFileSync(process.execPath, [cli, ...args], { env: { ...process.env, THREADPASS_HOME: home }, encoding: 'utf8' }), stderr: '' };
      } catch (err) {
        const e = err as { status?: number; stdout?: string; stderr?: string };
        return { status: e.status ?? 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
      }
    };
    const handoff = run(['out', '--project', 'p_out', '--thread', 't_out']);
    assert.equal(handoff.status, 0, handoff.stderr);
    assert.equal(JSON.parse(handoff.stdout).shape, 'handoff');

    const batch = run(['fork', 'batch', '--project', 'p_out', '--thread', 't_out', '--brief', 'cli one', '--brief', 'cli two']);
    assert.equal(batch.status, 0, batch.stderr);
    const batchJson = JSON.parse(batch.stdout) as { workers: unknown[] };
    assert.equal(batchJson.workers.length, 2);

    const fallbackWs = path.join(home, 'fallback-ws');
    const explicitWs = path.join(home, 'explicit-ws');
    fs.mkdirSync(fallbackWs);
    fs.mkdirSync(explicitWs);
    const configured = run([
      'fork', 'batch', '--project', 'p_out', '--thread', 't_out', '--workspace', fallbackWs,
      '--brief-json', JSON.stringify({ taskBrief: 'uses fallback workspace', workerStreamId: 'cfg_fallback', permissionBoundary: ['read_only'], expectedArtifacts: ['fallback_receipt'], accountScope: 'cli_batch_acct' }),
      '--brief-json', JSON.stringify({ taskBrief: 'uses explicit workspace', workerStreamId: 'cfg_explicit', workspaceDir: explicitWs, permissionBoundary: ['explicit_boundary'], expectedArtifacts: ['explicit_receipt'], grantId: 'grant_cli_cfg' }),
    ]);
    assert.equal(configured.status, 0, configured.stderr);
    const cfgWorkers = (JSON.parse(configured.stdout) as { workers: Array<{ worker_stream_id: string }> }).workers;
    assert.deepEqual(cfgWorkers.map((w) => w.worker_stream_id), ['cfg_fallback', 'cfg_explicit']);
    const fallbackCapsule = capsuleFor(svc, 'cfg_fallback');
    const explicitCapsule = capsuleFor(svc, 'cfg_explicit');
    assert.deepEqual(fallbackCapsule.permission_boundary, ['read_only']);
    assert.deepEqual(explicitCapsule.permission_boundary, ['explicit_boundary']);
    assert.notEqual(fallbackCapsule.target_workspace_id, 'ws_none');
    assert.notEqual(explicitCapsule.target_workspace_id, 'ws_none');
    assert.notEqual(fallbackCapsule.target_workspace_id, explicitCapsule.target_workspace_id, 'per-brief workspace must override the batch fallback');

    const grantParent = svc.forkDispatch({ projectId: 'p_out', threadId: 't_out', workerStreamId: 'grant_parent_cli', taskBrief: 'grant parent' });
    const issueParentGrant = () => {
      const grantParams = { projectId: 'p_out', threadId: 't_out', granteeStreamId: grantParent.worker_stream_id, maxTotalSpawns: 1 };
      const grantDesc = svc.describeGrantIssueOperation(grantParams);
      return svc.issueDispatchGrant({
        ...grantParams,
        operationProof: svc.issueConfirmationProofForTrustedChannel(grantDesc.authorization_text, 'authorize_instruction', 'local_cli'),
      });
    };
    const grant = issueParentGrant();
    const grantRun = run(['fork', 'batch', '--project', 'p_out', '--thread', 't_out', '--origin', grantParent.worker_stream_id, '--brief-json', JSON.stringify({ taskBrief: 'child using grant', workerStreamId: 'grant_child_cli', grantId: grant.grant_id })]);
    assert.equal(grantRun.status, 0, grantRun.stderr);
    const grantWorker = (JSON.parse(grantRun.stdout) as { workers: Array<{ worker_stream_id: string; dispatch_grant_id?: string }> }).workers[0];
    assert.equal(grantWorker.worker_stream_id, 'grant_child_cli');
    assert.equal(grantWorker.dispatch_grant_id, grant.grant_id);

    issueParentGrant();
    const selectedGrant = issueParentGrant();
    const singleGrantRun = run([
      'fork', '--project', 'p_out', '--thread', 't_out', '--origin', grantParent.worker_stream_id,
      '--worker', 'grant_single_child_cli', '--task', 'single child using selected grant', '--grant', selectedGrant.grant_id,
    ]);
    assert.equal(singleGrantRun.status, 0, singleGrantRun.stderr);
    const singleGrantWorker = JSON.parse(singleGrantRun.stdout) as { worker_stream_id: string; dispatch_grant_id?: string };
    assert.equal(singleGrantWorker.worker_stream_id, 'grant_single_child_cli');
    assert.equal(singleGrantWorker.dispatch_grant_id, selectedGrant.grant_id, 'single fork must pass the explicit --grant selection through to dispatch');

    const hostBatchRun = run(['fork', 'batch', '--project', 'p_out', '--thread', 't_out', '--brief-json', JSON.stringify({
      taskBrief: 'batch worker with host evidence',
      workerStreamId: 'host_batch_cli',
      transcriptFilePath: '/tmp/host-batch/transcript.jsonl',
      machineHostname: 'host-batch-machine',
      machineFingerprint: 'host-batch-fp',
      cloudProvider: 'host-batch-provider',
      remoteUri: 'https://worker.example/host-batch',
      hostSessionId: 'host-batch-native-1',
      uploadedTranscriptText: 'user: cli batch seed\nassistant: ready',
      uploadedTranscriptFilename: 'cli-batch-seed.txt',
      transcriptNote: 'cli batch operator note',
    })]);
    assert.equal(hostBatchRun.status, 0, hostBatchRun.stderr);
    assert.equal((JSON.parse(hostBatchRun.stdout) as { workers: Array<{ worker_stream_id: string }> }).workers[0].worker_stream_id, 'host_batch_cli');

    const noteSingleRun = run([
      'fork', '--project', 'p_out', '--thread', 't_out',
      '--worker', 'note_single_cli', '--task', 'single fork with transcript note',
      '--transcript-file', '/tmp/note-single/transcript.jsonl', '--transcript-note', 'cli single operator note',
    ]);
    assert.equal(noteSingleRun.status, 0, noteSingleRun.stderr);
    assert.equal((JSON.parse(noteSingleRun.stdout) as { worker_stream_id: string }).worker_stream_id, 'note_single_cli');
    const noteCapsule = capsuleFor(svc, 'note_single_cli');
    assert.equal(JSON.stringify(noteCapsule).includes('cli single operator note'), false, 'note text itself must not leak into the dispatch capsule');
    const noteLocatorStream = svc.peekStream('p_out', 't_out', 'note_single_cli');
    assert.ok(JSON.stringify(noteLocatorStream).includes('cli single operator note'), 'operator transcript note must reach the stream transcript locator');

    const outConfigured = run(['out', '--project', 'p_out', '--thread', 't_out', '--brief-json', JSON.stringify({ taskBrief: 'out configured', workspaceDir: explicitWs, permissionBoundary: ['out_boundary'], expectedArtifacts: ['out_receipt'] })]);
    assert.equal(outConfigured.status, 0, outConfigured.stderr);
    const outWorker = (JSON.parse(outConfigured.stdout) as { workers: Array<{ worker_stream_id: string; worker_prompt?: string }> }).workers[0];
    assert.deepEqual(capsuleFor(svc, outWorker.worker_stream_id).permission_boundary, ['out_boundary']);
    assert.ok(outWorker.worker_prompt?.includes('out_receipt'));

    const badJson = run(['out', '--project', 'p_out', '--thread', 't_out', '--brief-json', '{"taskBrief":"x","permissionBoundary":"read_only"}']);
    assert.notEqual(badJson.status, 0);
    assert.match(badJson.stderr + badJson.stdout, /permissionBoundary must be an array/);
    const unknownJson = run(['out', '--project', 'p_out', '--thread', 't_out', '--brief-json', '{"taskBrief":"x","actAsMain":true}']);
    assert.notEqual(unknownJson.status, 0);
    assert.match(unknownJson.stderr + unknownJson.stdout, /unsupported field/);

    const ambiguous = run(['out', '--project', 'p_out', '--thread', 't_out', '--source', 'main', '--brief', 'x']);
    assert.notEqual(ambiguous.status, 0);
    assert.match(ambiguous.stderr + ambiguous.stdout, /Ambiguous 出 shape/);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});


test('web brief row parser preserves configured rows instead of silently changing shape', () => {
  const beacon = `thp-sid-${'f'.repeat(32)}`;
  assert.deepEqual(briefsFromRowValues([{ taskBrief: '' }, {
    taskBrief: 'real task',
    permissionBoundary: 'read_only, audit',
    expectedArtifacts: 'receipt',
    workspaceDir: '/tmp/ws',
    grantId: 'grant_1',
    sessionBeacon: beacon,
    accountScope: 'browser-acct',
    transcriptFilePath: '/tmp/host/transcript.jsonl',
    machineHostname: 'host-a',
    machineFingerprint: 'fp-a',
    cloudProvider: 'provider-a',
    remoteUri: 'https://worker.example/session',
    hostSessionId: 'native-1',
    uploadedTranscriptText: 'user: seeded\nassistant: ok',
    uploadedTranscriptFilename: 'seed.txt',
    transcriptNote: 'browser row note',
  }]), [
    {
      taskBrief: 'real task',
      workspaceDir: '/tmp/ws',
      grantId: 'grant_1',
      permissionBoundary: ['read_only', 'audit'],
      expectedArtifacts: ['receipt'],
      sessionBeacon: beacon,
      accountScope: 'browser-acct',
      transcriptFilePath: '/tmp/host/transcript.jsonl',
      machineHostname: 'host-a',
      machineFingerprint: 'fp-a',
      cloudProvider: 'provider-a',
      remoteUri: 'https://worker.example/session',
      hostSessionId: 'native-1',
      uploadedTranscriptText: 'user: seeded\nassistant: ok',
      uploadedTranscriptFilename: 'seed.txt',
      transcriptNote: 'browser row note',
    },
  ]);
  assert.throws(
    () => briefsFromRowValues([{ taskBrief: '', accountScope: 'browser-acct' }]),
    /缺少任务内容.*静默降级/,
  );
  assert.throws(
    () => briefsFromRowValues([{ taskBrief: 'real task', permissionBoundary: ',' }]),
    /权限边界只有分隔符/,
  );
});

test('Web /api/out parity: handoff, merge, atomic fan-out, and per-brief confirmation proof', async () => {
  const home = homeOf('web-out');
  const { svc } = initSvc(home);
  const a = svc.adoptExternal({ projectId: 'p_out', threadId: 't_out', sourceLabel: 'wa', rawText: 'assistant: WA' });
  const b = svc.adoptExternal({ projectId: 'p_out', threadId: 't_out', sourceLabel: 'wb', rawText: 'assistant: WB' });
  const web = await startThreadPassWeb({ service: svc, initialProjectId: 'p_out', initialThreadId: 't_out', confirmationMode: 'legacy_test' });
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
    assert.ok(html.includes('id="outConfirmBriefs"'));
    assert.ok(html.includes('id="saveBaseAnchor"'));
    assert.ok(html.includes('id="saveForeignCanonical"'));
    assert.ok(html.includes('function renderOutWorkers('));
    // declarative shape router (task 1): the selector exists, all five shapes are offered,
    // and shape-scoped inputs carry the data-shapes visibility contract
    assert.ok(html.includes('id="outShape"'));
    for (const shapeValue of ['value="handoff"', 'value="migrate"', 'value="dispatch"', 'value="merge"', 'value="compound"']) {
      assert.ok(html.includes(shapeValue), `shape option ${shapeValue} must exist`);
    }
    assert.ok(html.includes('data-shapes="merge compound"'));
    assert.ok(html.includes('function onOutShapeChange('));
    const browserScript = html.split('<script>')[1]?.split('</script>')[0];
    assert.ok(browserScript.includes('function briefsFromRowValues'));
    new vm.Script(browserScript, { filename: 'threadpass-web-script.js' });
    const canonicalStart = browserScript.indexOf('function sortCanonicalValue');
    const canonicalEnd = browserScript.indexOf('function addBriefRow');
    const browserCtx: Record<string, unknown> = {};
    vm.createContext(browserCtx);
    vm.runInContext(browserScript.slice(canonicalStart, canonicalEnd), browserCtx);
    const unicodeSample = {
      taskBrief: 'Unicode 中文 🚀\nline\u0001',
      workerStreamId: 'wrk_unicode',
      workspaceDir: '/tmp/w 汉',
      permissionBoundary: ['z', 'é', 'a'],
      expectedArtifacts: ['收据', 'receipt'],
      grantId: 'grant✓',
      sessionBeacon: `thp-sid-${'c'.repeat(32)}`,
      accountScope: '个人账号/淘宝 店',
      transcriptFilePath: '/tmp/host 汉/transcript.jsonl',
      machineHostname: '宿主 机',
      machineFingerprint: 'fp-✓',
      cloudProvider: 'provider✓',
      remoteUri: 'https://example.com/会话/1',
      hostSessionId: 'native-会话-1',
      uploadedTranscriptSha256: sha256Hex('upload 文本\nwith newline'),
      uploadedTranscriptFilename: '上传 记录.txt',
      transcriptNote: '操作员 备注✓',
    };
    assert.equal(
      vm.runInContext(`canonicalBriefAuthText(${JSON.stringify(unicodeSample)})`, browserCtx),
      canonicalDispatchBriefText(unicodeSample),
      'browser canonical brief encoding must be byte-identical to node canonicalJson',
    );

    const handoff = await post('/api/out', { projectId: 'p_out', threadId: 't_out' });
    assert.equal(handoff.status, 200);
    assert.equal(handoff.body.shape, 'handoff');

    const merge = await post('/api/out', { projectId: 'p_out', threadId: 't_out', sourceStreamIds: [a.stream_id, b.stream_id], goal: 'web merge' });
    assert.equal(merge.status, 200);
    assert.equal(merge.body.shape, 'merge');
    assert.ok(merge.body.envelope_id);

    const batchEvidenceBrief = {
      taskBrief: 'confirmed brief one',
      permissionBoundary: ['read_only_audit_boundary'],
      expectedArtifacts: ['audit_receipt'],
      accountScope: 'web_batch_acct',
      transcriptFilePath: '/tmp/web-batch/transcript.jsonl',
      machineHostname: 'web-batch-host',
      machineFingerprint: 'web-batch-fp',
      cloudProvider: 'web-batch-provider',
      remoteUri: 'https://worker.example/batch/session',
      hostSessionId: 'web-batch-native-1',
      uploadedTranscriptText: 'user: batch seed\nassistant: ready',
      uploadedTranscriptFilename: 'batch-seed.txt',
      transcriptNote: 'web batch operator note',
    };
    const briefOneAuthText = canonicalDispatchBriefText(batchEvidenceBrief);
    const prep = await post('/api/confirm/prepare', { contentText: briefOneAuthText, purpose: 'authorize_instruction' });
    assert.equal(prep.status, 200);

    const dispatch = await post('/api/out', {
      projectId: 'p_out',
      threadId: 't_out',
      briefs: [
        {
          ...batchEvidenceBrief,
          confirmChallengeId: prep.body.challenge_id,
          confirmContentSha256: prep.body.content_sha256,
        },
        { taskBrief: 'unconfirmed brief two' },
      ],
    });
    assert.equal(dispatch.status, 200);
    assert.equal(dispatch.body.shape, 'dispatch');
    const workers = dispatch.body.workers as Array<{ trust_tier?: string; worker_prompt?: string }>;
    assert.equal(workers.length, 2);
    assert.equal(workers[0].trust_tier, 'human_authority');
    assert.equal(workers[1].trust_tier, 'untrusted_peer');
    assert.ok(workers[0].worker_prompt && workers[1].worker_prompt);
    const firstCapsule = capsuleFor(svc, (workers[0] as { worker_stream_id: string }).worker_stream_id);
    assert.deepEqual(firstCapsule.permission_boundary, ['read_only_audit_boundary']);
    assert.ok(String(workers[0].worker_prompt).includes('audit_receipt'));

    const atomicFork = await post('/api/fork', {
      projectId: 'p_out', threadId: 't_out',
      taskBrief: 'atomic configured fork',
      workerStreamId: 'atomic_cfg_fork',
      workspaceDir: home,
      permissionBoundary: ['atomic_boundary'],
      expectedArtifacts: ['atomic_receipt'],
    });
    assert.equal(atomicFork.status, 200, JSON.stringify(atomicFork.body));
    const atomicCapsule = capsuleFor(svc, 'atomic_cfg_fork');
    assert.deepEqual(atomicCapsule.permission_boundary, ['atomic_boundary']);
    assert.notEqual(atomicCapsule.target_workspace_id, 'ws_none');
    assert.ok(String((atomicFork.body as { worker_prompt?: string }).worker_prompt).includes('atomic_receipt'));

    const accountAwareBrief = {
      taskBrief: 'account scoped web fork',
      workerStreamId: 'web_account_fork',
      sessionBeacon: `thp-sid-${'d'.repeat(32)}`,
      accountScope: 'web-account-a',
      transcriptFilePath: '/tmp/web-worker/transcript.jsonl',
      machineHostname: 'web-worker-host',
      machineFingerprint: 'web-worker-fp',
      cloudProvider: 'web-provider',
      remoteUri: 'https://worker.example/web/session',
      hostSessionId: 'web-native-session',
      uploadedTranscriptText: 'user: web seed\nassistant: ready',
      uploadedTranscriptFilename: 'web-seed.txt',
      transcriptNote: 'web single-fork operator note',
    };
    const accountAwareAuthBrief = {
      ...accountAwareBrief,
      uploadedTranscriptSha256: sha256Hex(accountAwareBrief.uploadedTranscriptText),
    };
    delete (accountAwareAuthBrief as { uploadedTranscriptText?: string }).uploadedTranscriptText;
    const accountPrep = await post('/api/confirm/prepare', {
      contentText: canonicalDispatchBriefText(accountAwareAuthBrief),
      purpose: 'authorize_instruction',
    });
    assert.equal(accountPrep.status, 200);
    const accountFork = await post('/api/fork', {
      projectId: 'p_out',
      threadId: 't_out',
      ...accountAwareBrief,
      confirmChallengeId: accountPrep.body.challenge_id,
      confirmContentSha256: accountPrep.body.content_sha256,
    });
    assert.equal(accountFork.status, 200, JSON.stringify(accountFork.body));
    assert.equal(accountFork.body.trust_tier, 'human_authority', 'Web /api/fork must verify the exact identity-and-host-bound canonical proof');

    const amDescA = await post('/api/fork/describe-act-as-main', {
      projectId: 'p_out',
      threadId: 't_out',
      originStreamId: 'atomic_cfg_fork',
      workerStreamId: 'web_am_host',
      taskBrief: 'web actAsMain host binding',
      hostSessionId: 'web-am-native-1',
      transcriptFilePath: '/tmp/web-am/transcript.jsonl',
      transcriptNote: 'web actAsMain note',
    });
    assert.equal(amDescA.status, 200, JSON.stringify(amDescA.body));
    assert.ok(String(amDescA.body.authorization_text).includes('"host_session_id":"web-am-native-1"'), 'Web describe endpoint must bind host metadata into actAsMain authorization');
    assert.ok(String(amDescA.body.authorization_text).includes('"transcript_note":"web actAsMain note"'), 'Web describe endpoint must bind the transcript note into actAsMain authorization');
    const amDescB = await post('/api/fork/describe-act-as-main', {
      projectId: 'p_out',
      threadId: 't_out',
      originStreamId: 'atomic_cfg_fork',
      workerStreamId: 'web_am_host',
      taskBrief: 'web actAsMain host binding',
      hostSessionId: 'web-am-native-2',
      transcriptFilePath: '/tmp/web-am/transcript.jsonl',
    });
    assert.equal(amDescB.status, 200, JSON.stringify(amDescB.body));
    assert.notEqual(amDescB.body.authorization_text, amDescA.body.authorization_text, 'changing host metadata must change the actAsMain signing document');
    const amDescJunk = await post('/api/fork/describe-act-as-main', {
      projectId: 'p_out',
      threadId: 't_out',
      taskBrief: 'web actAsMain junk',
      junkField: 'swallow-me',
    });
    assert.equal(amDescJunk.status, 400, 'describe endpoint must not silently drop unsupported shape fields');

    const grantParent = svc.forkDispatch({ projectId: 'p_out', threadId: 't_out', workerStreamId: 'web_grant_parent', taskBrief: 'web grant parent' });
    const grantParams = { projectId: 'p_out', threadId: 't_out', granteeStreamId: grantParent.worker_stream_id, maxTotalSpawns: 1 };
    const grantDesc = svc.describeGrantIssueOperation(grantParams);
    const grant = svc.issueDispatchGrant({
      ...grantParams,
      operationProof: svc.issueConfirmationProofForTrustedChannel(grantDesc.authorization_text, 'authorize_instruction', 'local_cli'),
    });
    const grantedFork = await post('/api/fork', {
      projectId: 'p_out', threadId: 't_out',
      originStreamId: grantParent.worker_stream_id,
      workerStreamId: 'web_grant_child',
      taskBrief: 'web child using grant',
      grantId: grant.grant_id,
    });
    assert.equal(grantedFork.status, 200, JSON.stringify(grantedFork.body));
    assert.equal((grantedFork.body as { dispatch_grant_id?: string }).dispatch_grant_id, grant.grant_id);

    const badAtomicFork = await post('/api/fork', {
      projectId: 'p_out', threadId: 't_out',
      taskBrief: 'bad atomic fork',
      permissionBoundary: ['valid', 42],
    });
    assert.equal(badAtomicFork.status, 400, 'non-string permissionBoundary entries must be rejected instead of stringified');

    const reused = await post('/api/out', {
      projectId: 'p_out', threadId: 't_out',
      briefs: [{ taskBrief: 'confirmed brief one', confirmChallengeId: prep.body.challenge_id, confirmContentSha256: prep.body.content_sha256 }],
    });
    assert.equal(reused.status, 400, 'a consumed per-brief challenge must not authorize a second dispatch');

    const mismatchPrep = await post('/api/confirm/prepare', { contentText: 'declared brief text', purpose: 'authorize_instruction' });
    const mismatched = await post('/api/out', {
      projectId: 'p_out', threadId: 't_out',
      briefs: [{ taskBrief: 'different brief text', confirmChallengeId: mismatchPrep.body.challenge_id, confirmContentSha256: mismatchPrep.body.content_sha256 }],
    });
    assert.equal(mismatched.status, 400, 'challenge content hash must bind the exact normalized brief text');
  } finally {
    await web.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

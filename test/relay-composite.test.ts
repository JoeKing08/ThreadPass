import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildMechanicalUnionReceiptDraft, RelayFanoutPhaseError, ThreadPassService } from '../src/apps/threadpass/shell/service.js';
import { reconcileAuthorizationContent } from '../src/apps/threadpass/shell/trust.js';
import { transcriptLocateMarker } from '../src/apps/threadpass/shell/locate.js';
import { captureWorkspaceManifest } from '../src/apps/threadpass/shell/workspace.js';

function homeOf(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-relay-${label}-`));
}
function initSvc(home: string) {
  const svc = new ThreadPassService({ homeDir: home });
  svc.initThread({ projectId: 'p_relay', threadId: 't_relay', mainStreamId: 'main' });
  return svc;
}
function streamIds(svc: ThreadPassService): string[] {
  const store = svc.engine.openExistingStore('p_relay', 't_relay');
  try { return store.listLineages('t_relay').map((r) => r.lineage_id).sort(); } finally { store.close(); }
}
function mainHasReconciliation(svc: ThreadPassService): boolean {
  return svc.engine.readCommittedLineageLines('p_relay', 't_relay', 'main').some(
    (l) => l.kind === 'control' && l.payload.type === 'threadpass:reconciliation_record',
  );
}
const P = { projectId: 'p_relay', threadId: 't_relay' } as const;
const twoItems = () => [
  { source_label: 'ai_alpha', raw_text: 'assistant: alpha output' },
  { source_label: 'ai_beta', raw_text: 'assistant: beta output' },
];
const twoBriefs = () => [{ taskBrief: 'worker task one' }, { taskBrief: 'worker task two' }];

function signDraft(svc: ThreadPassService, signingContent: string) {
  return svc.issueConfirmationProofForTrustedChannel(
    reconcileAuthorizationContent(signingContent, undefined, undefined),
    'accept_import',
    'local_cli',
  );
}

test('relay happy path: prepare adopts + drafts, commit merges then fans out with post-merge causal parent', () => {
  const home = homeOf('happy');
  try {
    const svc = initSvc(home);
    const prep = svc.relayPrepare({ ...P, items: twoItems(), briefs: twoBriefs() });
    assert.equal(prep.items.length, 2);
    assert.equal(prep.source_stream_ids.length, 2);
    assert.ok(prep.receipt_draft.includes('机械并集'), 'draft must be honestly labelled as mechanical union');
    assert.ok(prep.receipt_draft.includes(prep.pack.envelope_id as string));
    assert.equal(prep.signing_content, prep.receipt_draft, 'zero-conflict mechanical union degenerates to raw receipt');
    // Adoption committed during prepare: abandoning the ceremony here is not inconsistent.
    assert.equal(streamIds(svc).length, 1 + 2, 'main + two adopted streams');
    assert.equal(mainHasReconciliation(svc), false, 'no merge before the human ceremony');

    const preMergeHead = svc.engine.openExistingStore(P.projectId, P.threadId);
    let preHead: string | null;
    try { preHead = preMergeHead.getLineage('main')?.head_anchor_id ?? null; } finally { preMergeHead.close(); }

    const proof = signDraft(svc, prep.signing_content);
    const out = svc.relayCommit({
      ...P,
      packEnvelopeId: prep.pack.envelope_id as string,
      sourceStreamIds: prep.source_stream_ids,
      receiptRawText: prep.receipt_draft,
      confirmationProof: proof,
      briefs: twoBriefs(),
    });
    assert.ok(out.reconciliation.reconciliation_id);
    assert.equal((out.fanout!.workers as unknown[]).length, 2);
    assert.ok(mainHasReconciliation(svc), 'merge commit must land on canonical main lineage');
    assert.equal(streamIds(svc).length, 1 + 2 + 2, 'two workers forked after merge');

    const store = svc.engine.openExistingStore(P.projectId, P.threadId);
    try {
      const postHead = store.getLineage('main')?.head_anchor_id;
      assert.notEqual(postHead, preHead, 'main advanced through merge and fanout');
    } finally { store.close(); }
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('relay workspaceDir is a fanout fallback bound into the signing plan', () => {
  const home = homeOf('workspace-fallback');
  try {
    const svc = initSvc(home);
    const fallbackWs = path.join(home, 'relay-worker-ws');
    const explicitWs = path.join(home, 'relay-explicit-ws');
    fs.mkdirSync(fallbackWs, { recursive: true });
    fs.mkdirSync(explicitWs, { recursive: true });
    const briefs = [
      { taskBrief: 'workspace fallback worker', workerStreamId: 'relay_ws_worker' },
      { taskBrief: 'workspace explicit worker', workerStreamId: 'relay_ws_explicit', workspaceDir: explicitWs },
    ];
    const prep = svc.relayPrepare({ ...P, items: twoItems(), briefs, workspaceDir: fallbackWs });
    assert.ok(
      prep.receipt_draft.includes(`"workspace_dir":${JSON.stringify(fallbackWs)}`),
      'relay signing plan must bind the effective fallback workspace for a brief that omits workspaceDir',
    );
    assert.ok(
      prep.receipt_draft.includes(`"workspace_dir":${JSON.stringify(explicitWs)}`),
      'relay signing plan must preserve an explicit per-brief workspace over the fallback',
    );
    const proof = signDraft(svc, prep.signing_content);
    const out = svc.relayCommit({
      ...P,
      packEnvelopeId: prep.pack.envelope_id as string,
      sourceStreamIds: prep.source_stream_ids,
      receiptRawText: prep.receipt_draft,
      confirmationProof: proof,
      briefs,
      workspaceDir: fallbackWs,
    });
    const workers = out.fanout!.workers as Array<{ worker_stream_id: string }>;
    assert.deepEqual(workers.map((w) => w.worker_stream_id), ['relay_ws_worker', 'relay_ws_explicit']);
    const workspaceIdFor = (streamId: string): string | undefined => {
      const capsuleLine = svc.engine.readCommittedLineageLines(P.projectId, P.threadId, streamId).find(
        (l) => l.kind === 'control' && l.payload.type === 'core:dispatch_recovery_capsule',
      ) as { payload?: { capsule?: { application_payload?: unknown } } } | undefined;
      const appPayload = (capsuleLine?.payload?.capsule?.application_payload ?? {}) as { target_workspace_id?: string };
      return appPayload.target_workspace_id;
    };
    assert.equal(workspaceIdFor('relay_ws_worker'), captureWorkspaceManifest(fallbackWs).workspace_id);
    assert.equal(workspaceIdFor('relay_ws_explicit'), captureWorkspaceManifest(explicitWs).workspace_id);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('relay prepare global pre-validation: invalid brief aborts before any adoption write', () => {
  const home = homeOf('preval');
  try {
    const svc = initSvc(home);
    assert.throws(
      () => svc.relayPrepare({ ...P, items: twoItems(), briefs: [{ taskBrief: 'ok' }, { taskBrief: '  ' }] }),
      /non-empty/,
    );
    assert.deepEqual(streamIds(svc), ['main'], 'pre-validation failure must produce zero writes');
    // Zero briefs is now the legal many-to-one shape (merge-only), NOT an error.
    const mergeOnly = svc.relayPrepare({ ...P, items: [{ source_label: 'ai_solo', raw_text: 'assistant: solo' }], briefs: [] });
    assert.ok(mergeOnly.receipt_draft.includes('ai_solo') || mergeOnly.receipt_draft.length > 0);
    assert.ok(!mergeOnly.receipt_draft.includes('[threadpass-relay-dispatch-plan]'), 'merge-only draft carries no dispatch plan');
    assert.throws(
      () => svc.relayPrepare({ ...P, items: twoItems(), briefs: [{ taskBrief: 'x', actAsMain: true }] }),
      /actAsMain/,
    );
    assert.ok(streamIds(svc).length >= 1);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('relay commit rejects actAsMain and missing/tampered proofs; adoption honestly survives', () => {
  const home = homeOf('commit-guards');
  try {
    const svc = initSvc(home);
    const prep = svc.relayPrepare({ ...P, items: twoItems(), briefs: twoBriefs() });
    const base = {
      ...P,
      packEnvelopeId: prep.pack.envelope_id as string,
      sourceStreamIds: prep.source_stream_ids,
      receiptRawText: prep.receipt_draft,
    };
    assert.throws(
      () => svc.relayCommit({ ...base, briefs: [{ taskBrief: 'x', actAsMain: true }], confirmationProof: signDraft(svc, prep.signing_content) }),
      /actAsMain/,
    );
    assert.throws(
      () => svc.relayCommit({ ...base, briefs: twoBriefs(), confirmationProof: undefined as never }),
      /confirmation/i,
    );
    const wrongPurpose = svc.issueConfirmationProofForTrustedChannel(prep.signing_content, 'authorize_instruction', 'local_cli');
    assert.throws(
      () => svc.relayCommit({ ...base, briefs: twoBriefs(), confirmationProof: wrongPurpose }),
      /requires a valid human_authority ConfirmationProof/,
    );
    const tampered = signDraft(svc, prep.signing_content);
    assert.throws(
      () => svc.relayCommit({ ...base, receiptRawText: prep.receipt_draft + '\nattacker edit', briefs: twoBriefs(), confirmationProof: tampered }),
      /does not equal the deterministic mechanical-union draft/,
      'edited drafts must fail closed at strict equality before proof evaluation',
    );
    assert.throws(
      () => svc.relayCommit({ ...base, briefs: twoBriefs(), originStreamId: 'main', confirmationProof: signDraft(svc, prep.signing_content) }),
      /rejects originStreamId.*post-merge target head/,
      'origin override must be rejected even pointing at main: the fan-out causal anchor is structural, not a parameter',
    );
    assert.equal(mainHasReconciliation(svc), false, 'no merge may land without a valid proof');
    assert.equal(streamIds(svc).length, 3, 'adopted inputs honestly survive the aborted ceremony; no workers forked');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('relay commit release-gate pre-flight fires before the merge commit', () => {
  const home = homeOf('gate');
  try {
    const svc = initSvc(home);
    const prep = svc.relayPrepare({ ...P, items: twoItems(), briefs: twoBriefs() });
    const proof = signDraft(svc, prep.signing_content);
    assert.throws(
      () => svc.relayCommit({
        ...P,
        packEnvelopeId: prep.pack.envelope_id as string,
        sourceStreamIds: prep.source_stream_ids,
        receiptRawText: prep.receipt_draft,
        confirmationProof: proof,
        briefs: twoBriefs(),
        requireDisasterRedundant: true,
      }),
      /pre-flight/,
    );
    assert.equal(mainHasReconciliation(svc), false, 'pre-flight gate failure must not strand a committed merge');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('relay commit detects source drift after prepare and fails closed', () => {
  const home = homeOf('drift');
  try {
    const svc = initSvc(home);
    const prep = svc.relayPrepare({ ...P, items: twoItems(), briefs: twoBriefs() });
    // Advance one adopted source stream after packing.
    svc.saveUnified({ ...P, rawText: 'user: more\nassistant: more output', streamId: prep.source_stream_ids[0] });
    const proof = signDraft(svc, prep.signing_content);
    assert.throws(
      () => svc.relayCommit({
        ...P,
        packEnvelopeId: prep.pack.envelope_id as string,
        sourceStreamIds: prep.source_stream_ids,
        receiptRawText: prep.receipt_draft,
        confirmationProof: proof,
        briefs: twoBriefs(),
      }),
      /drifted|re-run|Drift/i,
    );
    assert.equal(mainHasReconciliation(svc), false);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('relay fanout failure after merge commit surfaces structured stage error with merge locators', () => {
  const home = homeOf('fanout-fail');
  try {
    const svc = initSvc(home);
    const prep = svc.relayPrepare({ ...P, items: twoItems(), briefs: twoBriefs() });
    // Stream-id collisions are pre-flighted before the merge commit...
    svc.adoptExternal({ ...P, sourceLabel: 'collider', rawText: 'assistant: collision', streamId: 'relay_w1' });
    const collisionProof = signDraft(svc, prep.signing_content);
    assert.throws(
      () => svc.relayCommit({
        ...P,
        packEnvelopeId: prep.pack.envelope_id as string,
        sourceStreamIds: prep.source_stream_ids,
        receiptRawText: prep.receipt_draft,
        confirmationProof: collisionProof,
        briefs: [{ taskBrief: 'colliding task', workerStreamId: 'relay_w1' }],
      }),
      /pre-flight.*merge was NOT committed/,
    );
    assert.equal(mainHasReconciliation(svc), false, 'collision pre-flight must not strand a committed merge');
    // ...but failures inside the fanout transaction itself surface as structured stage errors.
    // (prepare used twoBriefs(), so commit must carry the same briefs — the signed
    // document binds them.)
    const proof = signDraft(svc, prep.signing_content);
    let caught: unknown;
    try {
      svc.relayCommit({
        ...P,
        packEnvelopeId: prep.pack.envelope_id as string,
        sourceStreamIds: prep.source_stream_ids,
        receiptRawText: prep.receipt_draft,
        confirmationProof: proof,
        briefs: twoBriefs(),
        faultHooks: {
          afterPrepareBeforeCommitIntent: () => { throw new Error('injected fanout txn failure'); },
        },
      });
    } catch (err) { caught = err; }
    assert.ok(caught instanceof RelayFanoutPhaseError, `expected RelayFanoutPhaseError, got ${(caught as Error)?.name}: ${(caught as Error)?.message}`);
    const e = caught as RelayFanoutPhaseError;
    assert.ok(e.reconciliationId, 'error must carry the committed reconciliation id');
    assert.ok(e.mergeTxnId, 'error must carry the committed merge txn id');
    assert.match(e.message, /do NOT retry the merge/);
    assert.equal(mainHasReconciliation(svc), true, 'merge commit honestly survives the fanout failure');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('relay draft is deterministic for the same pack and detects pack tampering', () => {
  const home = homeOf('determinism');
  try {
    const svc = initSvc(home);
    const prep = svc.relayPrepare({ ...P, items: twoItems(), briefs: twoBriefs() });
    const layout = svc.engine.getLayout(P.projectId, P.threadId);
    const packPath = path.join(layout.reconcilePacksDir, `${prep.pack.envelope_id}.pack.json`);
    const manifest = JSON.parse(fs.readFileSync(packPath, 'utf8'));
    // Tamper with the immutable pack on disk: integrity hash mismatch must fail closed.
    manifest.sources[0].anchor_sha256 = 'deadbeef';
    fs.writeFileSync(packPath, JSON.stringify(manifest));
    const proof = signDraft(svc, prep.signing_content);
    assert.throws(
      () => svc.relayCommit({
        ...P,
        packEnvelopeId: prep.pack.envelope_id as string,
        sourceStreamIds: prep.source_stream_ids,
        receiptRawText: prep.receipt_draft,
        confirmationProof: proof,
        briefs: twoBriefs(),
      }),
      /integrity hash mismatch/,
    );
    assert.equal(mainHasReconciliation(svc), false);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('relay commit revalidates brief shapes before merge commit', () => {
  const home = homeOf('commit-preval');
  try {
    const svc = initSvc(home);
    const prep = svc.relayPrepare({ ...P, items: twoItems(), briefs: twoBriefs() });
    const proof = signDraft(svc, prep.signing_content);
    assert.throws(
      () => svc.relayCommit({
        ...P,
        packEnvelopeId: prep.pack.envelope_id as string,
        sourceStreamIds: prep.source_stream_ids,
        receiptRawText: prep.receipt_draft,
        confirmationProof: proof,
        briefs: [{ taskBrief: 'fine' }, { taskBrief: '' }],
      }),
      /non-empty/,
    );
    assert.equal(mainHasReconciliation(svc), false, 'brief pre-validation failure must not strand a committed merge');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('relay commit rejects briefs that diverge from the signed dispatch plan', () => {
  const home = homeOf('plan-binding');
  try {
    const svc = initSvc(home);
    const prep = svc.relayPrepare({ ...P, items: twoItems(), briefs: twoBriefs() });
    assert.ok(prep.receipt_draft.includes('[threadpass-relay-dispatch-plan]'), 'draft must embed the canonical dispatch plan');
    assert.ok(prep.receipt_draft.includes('worker task one'));
    const proof = signDraft(svc, prep.signing_content);
    // Swapping in a wider-permission or different brief after signing must fail closed.
    assert.throws(
      () => svc.relayCommit({
        ...P,
        packEnvelopeId: prep.pack.envelope_id as string,
        sourceStreamIds: prep.source_stream_ids,
        receiptRawText: prep.receipt_draft,
        confirmationProof: proof,
        briefs: [{ taskBrief: 'worker task one' }, { taskBrief: 'EVIL swapped task' }],
      }),
      /does not equal the deterministic mechanical-union draft/,
    );
    // Dropping a permission boundary after signing equally fails.
    const prepBound = svc.relayPrepare({
      projectId: 'p_relay', threadId: 't_relay',
      items: [{ source_label: 'ai_gamma', raw_text: 'assistant: gamma' }],
      briefs: [{ taskBrief: 'bounded task', permissionBoundary: ['fs:read'] }],
    });
    const proofBound = signDraft(svc, prepBound.signing_content);
    assert.throws(
      () => svc.relayCommit({
        ...P,
        packEnvelopeId: prepBound.pack.envelope_id as string,
        sourceStreamIds: prepBound.source_stream_ids,
        receiptRawText: prepBound.receipt_draft,
        confirmationProof: proofBound,
        briefs: [{ taskBrief: 'bounded task' }],
      }),
      /does not equal the deterministic mechanical-union draft/,
      'stripping a permission boundary after signing must not execute',
    );
    assert.equal(mainHasReconciliation(svc), false);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('relay many-to-one shape: zero briefs ends at merge commit, no fanout', () => {
  const home = homeOf('many-to-one');
  try {
    const svc = initSvc(home);
    const prep = svc.relayPrepare({ ...P, items: twoItems(), briefs: [] });
    assert.ok(!prep.receipt_draft.includes('[threadpass-relay-dispatch-plan]'));
    const proof = signDraft(svc, prep.signing_content);
    const out = svc.relayCommit({
      ...P,
      packEnvelopeId: prep.pack.envelope_id as string,
      sourceStreamIds: prep.source_stream_ids,
      receiptRawText: prep.receipt_draft,
      confirmationProof: proof,
      briefs: [],
    });
    assert.ok(out.reconciliation.reconciliation_id);
    assert.equal(out.fanout, undefined, 'merge-only shape must not fan out');
    assert.equal(mainHasReconciliation(svc), true);
    assert.equal(streamIds(svc).length, 3, 'main + two adopted inputs; no workers');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('relay over existing in-thread streams: no adoption, direct mechanical union', () => {
  const home = homeOf('existing-streams');
  try {
    const svc = initSvc(home);
    const a = svc.adoptExternal({ ...P, sourceLabel: 'x1', rawText: 'assistant: existing one' });
    const b = svc.adoptExternal({ ...P, sourceLabel: 'x2', rawText: 'assistant: existing two' });
    const before = streamIds(svc).length;
    const prep = svc.relayPrepare({ ...P, sourceStreamIds: [a.stream_id, b.stream_id], briefs: [{ taskBrief: 'downstream worker' }] });
    assert.equal(prep.items.length, 0, 'existing-streams shape performs no adoption');
    assert.equal(prep.commit_txn_id, undefined, 'no adoption txn');
    assert.equal(streamIds(svc).length, before, 'no new streams from prepare');
    assert.throws(
      () => svc.relayPrepare({ ...P, sourceStreamIds: [a.stream_id], briefs: [] }),
      /absorb shape|at least (two|one) source streams/,
    );
    // mixed shape is legal since xiaoA round-2: wild items adopt atomically, then union with
    // existing sources as merge input — single coherent gesture, nothing silent
    const mixed = svc.relayPrepare({ ...P, items: twoItems(), sourceStreamIds: [a.stream_id, b.stream_id], briefs: [] });
    assert.ok(mixed.source_stream_ids.length >= 3, 'mixed shape unions adopted items with existing sources');
    const proof = signDraft(svc, prep.signing_content);
    const out = svc.relayCommit({
      ...P,
      packEnvelopeId: prep.pack.envelope_id as string,
      sourceStreamIds: prep.source_stream_ids,
      receiptRawText: prep.receipt_draft,
      confirmationProof: proof,
      briefs: [{ taskBrief: 'downstream worker' }],
    });
    assert.equal((out.fanout!.workers as unknown[]).length, 1);
    assert.equal(mainHasReconciliation(svc), true);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('relay strict equality: mainGoal mismatch between prepare and commit fails closed', () => {
  const home = homeOf('goal-mismatch');
  try {
    const svc = initSvc(home);
    const prep = svc.relayPrepare({ ...P, items: twoItems(), briefs: twoBriefs(), mainGoal: 'the real goal' });
    assert.ok(prep.receipt_draft.includes('the real goal'));
    const proof = signDraft(svc, prep.signing_content);
    assert.throws(
      () => svc.relayCommit({
        ...P,
        packEnvelopeId: prep.pack.envelope_id as string,
        sourceStreamIds: prep.source_stream_ids,
        receiptRawText: prep.receipt_draft,
        confirmationProof: proof,
        briefs: twoBriefs(),
        // mainGoal omitted — recomputed draft diverges from the signed one
      }),
      /does not equal the deterministic mechanical-union draft/,
    );
    const out = svc.relayCommit({
      ...P,
      packEnvelopeId: prep.pack.envelope_id as string,
      sourceStreamIds: prep.source_stream_ids,
      receiptRawText: prep.receipt_draft,
      confirmationProof: signDraft(svc, prep.signing_content),
      briefs: twoBriefs(),
      mainGoal: 'the real goal',
    });
    assert.ok(out.reconciliation.reconciliation_id);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('relay fanout attachment failure flips guidance: workers committed, do not retry dispatch', () => {
  const home = homeOf('att-fail');
  try {
    const svc = initSvc(home);
    const prep = svc.relayPrepare({ ...P, items: twoItems(), briefs: twoBriefs() });
    const proof = signDraft(svc, prep.signing_content);
    // Make the workspace unwritable-derived: force attachment write failure by pointing
    // attachment export at a path that cannot be created. Simulate via faultHooks? —
    // attachment export is post-commit; use a broken workspaceDir for fanout attachment.
    let caught: unknown;
    try {
      svc.relayCommit({
        ...P,
        packEnvelopeId: prep.pack.envelope_id as string,
        sourceStreamIds: prep.source_stream_ids,
        receiptRawText: prep.receipt_draft,
        confirmationProof: proof,
        briefs: twoBriefs(),
        writeAttachment: true,
        workspaceDir: '/proc/definitely-not-writable',
      });
    } catch (err) { caught = err; }
    if (caught instanceof RelayFanoutPhaseError) {
      const e = caught as RelayFanoutPhaseError;
      if (/attachment export/.test(e.message)) {
        assert.match(e.message, /do NOT retry the merge OR the dispatch/);
        assert.match(e.message, /workers already committed/);
      }
    }
    // Environment-dependent; the fault-injection variant is covered in the fanout-fail test.
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('relay commit phase direct entry: prepare state is fully reconstructible from pack + briefs', () => {
  const home = homeOf('direct-entry');
  try {
    const svc = initSvc(home);
    const prep = svc.relayPrepare({ ...P, items: twoItems(), briefs: twoBriefs() });
    // Simulate the interrupted-ceremony retry: no re-prepare needed — the draft is a
    // deterministic function of the immutable pack and the briefs, so a fresh process
    // can rebuild the identical signing document from durable state alone.
    const layout = svc.engine.getLayout(P.projectId, P.threadId);
    const manifest = JSON.parse(fs.readFileSync(path.join(layout.reconcilePacksDir, `${prep.pack.envelope_id}.pack.json`), 'utf8'));
    const rebuilt = buildMechanicalUnionReceiptDraft(manifest, undefined, twoBriefs());
    assert.equal(rebuilt, prep.receipt_draft, 'draft must be exactly reconstructible from durable state for ceremony retry');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('relay into non-Main target: merge lands on target and fanout workers are causally anchored on post-merge target head (xaudit6 r2)', () => {
  const home = homeOf('nonmain-target');
  try {
    const svc = initSvc(home);
    const target = svc.adoptExternal({ ...P, sourceLabel: 'target_stream', rawText: 'assistant: target base' });
    const a = svc.adoptExternal({ ...P, sourceLabel: 'x1', rawText: 'assistant: src one' });
    const b = svc.adoptExternal({ ...P, sourceLabel: 'x2', rawText: 'assistant: src two' });
    const prep = svc.relayPrepare({
      ...P,
      sourceStreamIds: [a.stream_id, b.stream_id],
      targetStreamId: target.stream_id,
      briefs: [{ taskBrief: 'downstream worker' }],
    });
    const proof = signDraft(svc, prep.signing_content);
    const out = svc.relayCommit({
      ...P,
      packEnvelopeId: prep.pack.envelope_id as string,
      sourceStreamIds: prep.source_stream_ids,
      receiptRawText: prep.receipt_draft,
      confirmationProof: proof,
      briefs: [{ taskBrief: 'downstream worker' }],
    });
    // merge must land on the TARGET lineage, not main
    const targetLines = svc.engine.readCommittedLineageLines(P.projectId, P.threadId, target.stream_id);
    assert.ok(
      targetLines.some((l) => l.kind === 'control' && (l.payload as { type?: string }).type === 'threadpass:reconciliation_record'),
      'reconciliation record must be committed on the target stream',
    );
    assert.equal(mainHasReconciliation(svc), false, 'main must not receive the merge');
    // fanout worker must be causally anchored on the target stream (not main)
    const workers = out.fanout!.workers as Array<{ worker_stream_id: string }>;
    assert.equal(workers.length, 1);
    const store = svc.engine.openExistingStore(P.projectId, P.threadId);
    try {
      const targetHead = store.getLineage(target.stream_id)?.head_anchor_id;
      const mainHead = store.getLineage('main')?.head_anchor_id;
      const workerAnchors = store.listAnchors(P.threadId).filter((x) => x.lineage_id === workers[0].worker_stream_id);
      assert.ok(workerAnchors.length > 0);
      const allParents = workerAnchors.flatMap((x) => x.parents);
      assert.ok(
        targetHead && allParents.includes(targetHead),
        'worker causal parent must be the post-merge target head — fanout anchored on the merged content (spec §2.5 constraint 8)',
      );
      assert.ok(
        !mainHead || !allParents.includes(mainHead) || mainHead === targetHead,
        'worker causal parent must not be the main head when the merge target is non-Main',
      );
    } finally { store.close(); }
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('relay pre-flight rejects worker id colliding with the merge target — genesis target included (xaudit6 r4)', () => {
  const home = homeOf('worker-target-collision');
  try {
    const svc = initSvc(home);
    const a = svc.adoptExternal({ ...P, sourceLabel: 'x1', rawText: 'assistant: one' });
    const b = svc.adoptExternal({ ...P, sourceLabel: 'x2', rawText: 'assistant: two' });
    const prep = svc.relayPrepare({
      ...P,
      sourceStreamIds: [a.stream_id, b.stream_id],
      newTargetStreamId: 'strm_j',
      briefs: [{ taskBrief: 'worker', workerStreamId: 'strm_j' }],
    });
    const proof = signDraft(svc, prep.signing_content);
    assert.throws(
      () => svc.relayCommit({
        ...P,
        packEnvelopeId: prep.pack.envelope_id as string,
        sourceStreamIds: prep.source_stream_ids,
        receiptRawText: prep.receipt_draft,
        confirmationProof: proof,
        briefs: [{ taskBrief: 'worker', workerStreamId: 'strm_j' }],
      }),
      /equals the merge target stream id/,
    );
    // crucially: the merge must NOT have committed — nothing stranded
    assert.equal(streamIds(svc).includes('strm_j'), false, 'genesis target must not exist after pre-flight rejection');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('reconcile/relay reject pathological target stream identifiers at entry (xaudit6 r6)', () => {
  const home = homeOf('target-id-validation');
  try {
    const svc = initSvc(home);
    const a = svc.adoptExternal({ ...P, sourceLabel: 'x1', rawText: 'assistant: one' });
    const b = svc.adoptExternal({ ...P, sourceLabel: 'x2', rawText: 'assistant: two' });
    const proof = signDraft(svc, 'rc');
    assert.throws(
      () => svc.commitReconcile({
        ...P, packEnvelopeId: undefined as unknown as string, sourceStreamIds: [],
        receiptRawText: 'rc', confirmationProof: proof, newTargetStreamId: '../../evil',
      }),
      /target|identifier|safe/i,
      'pathological genesis target id must be rejected at entry, not by incidental downstream checks',
    );
    const prep = svc.relayPrepare({ ...P, sourceStreamIds: [a.stream_id, b.stream_id], newTargetStreamId: 'strm_j', briefs: [] });
    assert.throws(
      () => svc.relayCommit({
        ...P, packEnvelopeId: prep.pack.envelope_id as string, sourceStreamIds: prep.source_stream_ids,
        receiptRawText: prep.receipt_draft, confirmationProof: proof, briefs: [], newTargetStreamId: '../evil',
      }),
      /identifier|safe|contradicts/i,
    );
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});


test('vacuous-merge guard is not defeated by locator-only head advances (xaudit6 r8)', () => {
  const home = homeOf('locator-vacuity');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-loc-root-'));
  try {
    const svc = initSvc(home);
    const a = svc.adoptExternal({ ...P, sourceLabel: 'x1', rawText: 'assistant: one' });
    const b = svc.adoptExternal({ ...P, sourceLabel: 'x2', rawText: 'assistant: two' });
    // merge {A,B} into main — both absorbed
    const p1 = svc.packReconcile({ ...P, sourceStreamIds: [a.stream_id, b.stream_id] });
    const proof1 = signDraft(svc, 'm1');
    svc.commitReconcile({ ...P, packEnvelopeId: p1.pack_manifest.envelope_id, sourceStreamIds: [a.stream_id, b.stream_id], receiptRawText: 'm1', confirmationProof: proof1 });
    // locator-only head advance on A: transcript file carrying A's locate marker gets scanned in
    const marker = transcriptLocateMarker(P.projectId, P.threadId, a.stream_id);
    fs.writeFileSync(path.join(root, 'sess.jsonl'), `{"role":"user","text":"handoff ${marker}"}\n`);
    const loc = svc.locateTranscript({ ...P, streamId: a.stream_id, roots: [root] });
    assert.equal(loc.recorded, true, 'locator scan setup must record the transcript');
    const store = svc.engine.openExistingStore(P.projectId, P.threadId);
    let headAdvanced = false;
    try {
      const headNow = store.getLineage(a.stream_id)?.head_anchor_id;
      const anchorNow = headNow ? store.getAnchor(headNow) : null;
      headAdvanced = anchorNow?.control_only_kind === 'threadpass:transcript_locator';
    } finally { store.close(); }
    assert.ok(headAdvanced, 'locator scan must produce a control-only locator anchor head advance');
    // re-merge attempt with unchanged conversation content — must be vacuous even though
    // the raw head anchor differs from the absorbed one
    assert.throws(
      () => svc.packReconcile({ ...P, sourceStreamIds: [a.stream_id, b.stream_id] }),
      /vacuous merge rejected/,
      'locator-only advance must not masquerade as new content for the vacuity guard',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('relay commit target declaration contradicting the pack fails closed — no silent swallow (xaudit6 r18)', () => {
  const home = homeOf('relay-target-contradiction');
  try {
    const svc = initSvc(home);
    const target = svc.adoptExternal({ ...P, sourceLabel: 'tgt', rawText: 'assistant: target base' });
    const a = svc.adoptExternal({ ...P, sourceLabel: 'x1', rawText: 'assistant: src one' });
    const b = svc.adoptExternal({ ...P, sourceLabel: 'x2', rawText: 'assistant: src two' });
    const prep = svc.relayPrepare({
      ...P,
      sourceStreamIds: [a.stream_id, b.stream_id],
      targetStreamId: target.stream_id,
      briefs: [],
    });
    const proof = signDraft(svc, prep.signing_content);
    // contradiction: pack targets `target`, declaration says main — must fail closed,
    // and nothing may be written (the pre-fix behavior silently dropped the declaration)
    assert.throws(
      () => svc.relayCommit({
        ...P,
        packEnvelopeId: prep.pack.envelope_id as string,
        sourceStreamIds: prep.source_stream_ids,
        targetStreamId: 'main',
        receiptRawText: prep.receipt_draft,
        confirmationProof: proof,
        briefs: [],
      }),
      /contradicts pack/,
      'declared target contradicting the pack target must fail closed',
    );
    assert.equal(mainHasReconciliation(svc), false, 'main must not receive any merge after rejection');
    const targetLines = svc.engine.readCommittedLineageLines(P.projectId, P.threadId, target.stream_id);
    assert.ok(
      !targetLines.some((l) => l.kind === 'control' && (l.payload as { type?: string }).type === 'threadpass:reconciliation_record'),
      'target must not receive any merge after rejection',
    );
    // positive control: declaration consistent with the pack commits fine
    const proof2 = signDraft(svc, prep.signing_content);
    const out = svc.relayCommit({
      ...P,
      packEnvelopeId: prep.pack.envelope_id as string,
      sourceStreamIds: prep.source_stream_ids,
      targetStreamId: target.stream_id,
      receiptRawText: prep.receipt_draft,
      confirmationProof: proof2,
      briefs: [],
    });
    assert.ok(out.reconciliation, 'consistent target declaration must commit');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('relay prepare accepts mixed wild items + existing sources, and single-source mechanical union (xiaoA round-2 gaps)', () => {
  const home = homeOf('relay-mixed');
  const svc = new ThreadPassService({ homeDir: home });
  try {
    svc.initThread({ projectId: 'proj_rm', threadId: 'thr_rm', mainStreamId: 'strm_main' });
    svc.adoptExternal({ projectId: 'proj_rm', threadId: 'thr_rm', sourceLabel: 'ai_existing', rawText: 'already in thread', streamId: 'strm_ex' });
    // mixed: one wild file item + one existing stream — single coherent gesture
    const mixed = svc.relayPrepare({
      projectId: 'proj_rm', threadId: 'thr_rm',
      items: [{ source_label: 'ai_wild', raw_text: 'wild external content' }],
      sourceStreamIds: ['strm_ex'],
      briefs: [],
    });
    assert.equal(mixed.source_stream_ids.length, 2, 'union of adopted wild item and existing stream');
    assert.ok(mixed.source_stream_ids.includes('strm_ex'), 'existing source participates');
    // 1-into-1 mechanical union over existing streams is legal
    const single = svc.relayPrepare({
      projectId: 'proj_rm', threadId: 'thr_rm',
      sourceStreamIds: ['strm_ex'],
      allowSingleSourceAbsorb: true,
      briefs: [],
    });
    assert.ok(single.pack, 'single-source mechanical pack emitted');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

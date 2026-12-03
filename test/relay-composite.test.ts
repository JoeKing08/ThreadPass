import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { RelayFanoutPhaseError, ThreadPassService } from '../src/apps/threadpass/shell/service.js';
import { reconcileAuthorizationContent } from '../src/apps/threadpass/shell/trust.js';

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
    (l) => l.kind === 'control' && l.payload.type === 'core:reconciliation_record',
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
    'authorize_instruction',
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
    assert.equal((out.fanout.workers as unknown[]).length, 2);
    assert.ok(mainHasReconciliation(svc), 'merge commit must land on canonical main lineage');
    assert.equal(streamIds(svc).length, 1 + 2 + 2, 'two workers forked after merge');

    const store = svc.engine.openExistingStore(P.projectId, P.threadId);
    try {
      const postHead = store.getLineage('main')?.head_anchor_id;
      assert.notEqual(postHead, preHead, 'main advanced through merge and fanout');
    } finally { store.close(); }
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
    assert.throws(
      () => svc.relayPrepare({ ...P, items: twoItems(), briefs: [] }),
      /at least one task brief/,
    );
    assert.throws(
      () => svc.relayPrepare({ ...P, items: twoItems(), briefs: [{ taskBrief: 'x', actAsMain: true }] }),
      /actAsMain/,
    );
    assert.deepEqual(streamIds(svc), ['main']);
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
    const wrongPurpose = svc.issueConfirmationProofForTrustedChannel(prep.signing_content, 'accept_import', 'local_cli');
    assert.throws(
      () => svc.relayCommit({ ...base, briefs: twoBriefs(), confirmationProof: wrongPurpose }),
      /requires a valid human_authority ConfirmationProof/,
    );
    const tampered = signDraft(svc, prep.signing_content);
    assert.throws(
      () => svc.relayCommit({ ...base, receiptRawText: prep.receipt_draft + '\nattacker edit', briefs: twoBriefs(), confirmationProof: tampered }),
      /requires a valid human_authority ConfirmationProof/,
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
      /do not match the canonical dispatch plan/,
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
      /do not match the canonical dispatch plan/,
      'stripping a permission boundary after signing must not execute',
    );
    assert.equal(mainHasReconciliation(svc), false);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

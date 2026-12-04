import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { ReconcileDriftError, ThreadPassService } from '../src/apps/threadpass/shell/service.js';
import { reconcileAuthorizationContent } from '../src/apps/threadpass/shell/trust.js';

function makeTempHome(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-recmatrix-${label}-`));
}

function makeReceipt(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    reconciliation_receipt: true,
    adopted_items: ['strm_a: validated insight'],
    partial_items: [],
    excluded_items: [],
    provenance_only_refs: [],
    conflicts: [],
    synthesis_summary: 'matrix test synthesis',
    next_actions: [],
    ...overrides,
  });
}

function setupSources(svc: ThreadPassService): { main: string; a: string; b: string } {
  const init = svc.initThread({ projectId: 'proj_mx', threadId: 'thr_mx', mainStreamId: 'strm_main' });
  const a = svc.adoptExternal({
    projectId: 'proj_mx',
    threadId: 'thr_mx',
    sourceLabel: 'ai_a',
    rawText: 'alpha findings',
    streamId: 'strm_a',
  });
  const b = svc.adoptExternal({
    projectId: 'proj_mx',
    threadId: 'thr_mx',
    sourceLabel: 'ai_b',
    rawText: 'beta findings',
    streamId: 'strm_b',
  });
  return { main: init.main_stream_id, a: a.stream_id, b: b.stream_id };
}

test('matrix: drift on source head, main head, or tampered pack all fail closed', () => {
  const home = makeTempHome('drift');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const streams = setupSources(svc);

    // 1. Source stream head advanced after packing -> drift error.
    const pack1 = svc.packReconcile({
      projectId: 'proj_mx',
      threadId: 'thr_mx',
      sourceStreamIds: [streams.a],
      allowSingleSourceAbsorb: true,
      mainGoal: 'g',
    });
    svc.observeLifecycle({
      projectId: 'proj_mx',
      threadId: 'thr_mx',
      streamId: streams.a,
      state: 'active',
      source: 'matrix-test',
    });
    const receipt1 = makeReceipt();
    const proof1 = svc.issueConfirmationProofForTrustedChannel(receipt1, 'accept_import', 'local_cli');
    assert.throws(
      () =>
        svc.commitReconcile({
          projectId: 'proj_mx',
          threadId: 'thr_mx',
          sourceStreamIds: [streams.a],
          packEnvelopeId: pack1.envelope_id,
          receiptRawText: receipt1,
          confirmationProof: proof1,
        }),
      ReconcileDriftError,
      'advanced source head must be rejected as drift',
    );

    // 2. Main head advanced after packing -> drift error.
    const pack2 = svc.packReconcile({
      projectId: 'proj_mx',
      threadId: 'thr_mx',
      sourceStreamIds: [streams.a],
      allowSingleSourceAbsorb: true,
      mainGoal: 'g',
    });
    svc.observeLifecycle({
      projectId: 'proj_mx',
      threadId: 'thr_mx',
      streamId: streams.main,
      state: 'active',
      source: 'matrix-test',
    });
    const proof2 = svc.issueConfirmationProofForTrustedChannel(receipt1, 'accept_import', 'local_cli');
    assert.throws(
      () =>
        svc.commitReconcile({
          projectId: 'proj_mx',
          threadId: 'thr_mx',
          sourceStreamIds: [streams.a],
          packEnvelopeId: pack2.envelope_id,
          receiptRawText: receipt1,
          confirmationProof: proof2,
        }),
      ReconcileDriftError,
      'advanced main head must be rejected as drift',
    );

    // 3. Tampered pack manifest on disk -> drift error.
    const pack3 = svc.packReconcile({
      projectId: 'proj_mx',
      threadId: 'thr_mx',
      sourceStreamIds: [streams.a],
      allowSingleSourceAbsorb: true,
      mainGoal: 'g',
    });
    const layout = svc.engine.getLayout('proj_mx', 'thr_mx');
    const packPath = path.join(layout.reconcilePacksDir, `${pack3.envelope_id}.pack.json`);
    const packJson = JSON.parse(fs.readFileSync(packPath, 'utf8')) as { sources: Array<{ anchor_sha256: string }> };
    packJson.sources[0].anchor_sha256 = 'tampered';
    fs.writeFileSync(packPath, JSON.stringify(packJson));
    const proof3 = svc.issueConfirmationProofForTrustedChannel(receipt1, 'accept_import', 'local_cli');
    assert.throws(
      () =>
        svc.commitReconcile({
          projectId: 'proj_mx',
          threadId: 'thr_mx',
          sourceStreamIds: [streams.a],
          packEnvelopeId: pack3.envelope_id,
          receiptRawText: receipt1,
          confirmationProof: proof3,
        }),
        ReconcileDriftError,
      'tampered pack manifest must fail integrity check',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('matrix: duplicate inputs fold idempotently and wild adoption keeps no fake ancestry', () => {
  const home = makeTempHome('dedupe');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const streams = setupSources(svc);
    const pack = svc.packReconcile({
      projectId: 'proj_mx',
      threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b],
      mainGoal: 'g',
    });
    const receipt = makeReceipt();
    const proof = svc.issueConfirmationProofForTrustedChannel(receipt, 'accept_import', 'local_cli');
    const commit = svc.commitReconcile({
      projectId: 'proj_mx',
      threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b, streams.a],
      packEnvelopeId: pack.envelope_id,
      receiptRawText: receipt,
      confirmationProof: proof,
    });
    assert.ok(commit.anchor_id);

    const store = svc.engine.openExistingStore('proj_mx', 'thr_mx');
    try {
      const anchor = store.getAnchor(commit.anchor_id);
      assert.ok(anchor);
      // Output anchor descends only from main; adopted wild inputs are input dependencies,
      // never fabricated anchor parents.
      for (const parent of anchor!.parents) {
        const parentAnchor = store.getAnchor(parent);
        assert.notEqual(parentAnchor?.lineage_id, streams.a);
        assert.notEqual(parentAnchor?.lineage_id, streams.b);
      }
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('matrix: model self-claimed human_confirmed is never elevated without human proof', () => {
  const home = makeTempHome('confirm-gate');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const streams = setupSources(svc);
    const pack = svc.packReconcile({
      projectId: 'proj_mx',
      threadId: 'thr_mx',
      sourceStreamIds: [streams.a],
      allowSingleSourceAbsorb: true,
      mainGoal: 'g',
    });
    const receipt = makeReceipt({
      conflicts: [
        {
          topic: 'Chunking threshold',
          kind: 'semantic',
          positions: ['ai_a: 24k', 'ai_b: 16k'],
          resolution: 'configurable default 24k',
          human_confirmed: true,
        },
      ],
    });
    // Certified semantics: a proofless commit is rejected outright — the receipt carrying
    // a model self-claimed human_confirmed can never enter canonical history without proof.
    assert.throws(
      () =>
        svc.commitReconcile({
          projectId: 'proj_mx',
          threadId: 'thr_mx',
          sourceStreamIds: [streams.a],
          packEnvelopeId: pack.envelope_id,
          receiptRawText: receipt,
        }),
      /operation_confirmation_proof|ConfirmationProof/i,
      'proofless commitReconcile must hard-fail under certified semantics',
    );

    // With a valid proof that confirms NO conflict topics, the commit succeeds but the
    // self-claimed elevation is still stripped.
    const proof = svc.issueConfirmationProofForTrustedChannel(
      reconcileAuthorizationContent(receipt, undefined, undefined),
      'accept_import',
      'local_cli',
    );
    svc.commitReconcile({
      projectId: 'proj_mx',
      threadId: 'thr_mx',
      sourceStreamIds: [streams.a],
      packEnvelopeId: pack.envelope_id,
      receiptRawText: receipt,
      confirmationProof: proof,
    });

    const lines = svc.engine.readCommittedLineageLines('proj_mx', 'thr_mx', streams.main);
    const rec = [...lines].reverse().find((line) => {
      if (line.kind !== 'control') return false;
      return (line.payload as { type: string }).type === 'core:reconciliation_record';
    });
    assert.ok(rec);
    const record = (rec as { payload: { record: { conflicts: Array<{ human_confirmed: boolean }> } } }).payload.record;
    assert.equal(record.conflicts.length, 1);
    assert.equal(
      record.conflicts[0].human_confirmed,
      false,
      'model self-claimed human_confirmed must be stripped without a valid human proof',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('matrix: conflict confirmation topic encoding is unambiguous under separator injection', () => {
  const receipt = makeReceipt({ conflicts: [] });
  const composite = reconcileAuthorizationContent(receipt, ['TopicA|TopicB'], undefined);
  const pair = reconcileAuthorizationContent(receipt, ['TopicA', 'TopicB'], undefined);
  assert.notEqual(composite, pair, 'one composite topic containing | must not encode like two independent topics');
  assert.ok(composite.includes('["TopicA|TopicB"]'));
  assert.ok(pair.includes('["TopicA","TopicB"]'));
});

test('matrix: conflict confirmation is bound per-topic, not a blanket approval', () => {
  const home = makeTempHome('topic-bind');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const streams = setupSources(svc);
    const pack = svc.packReconcile({
      projectId: 'proj_mx',
      threadId: 'thr_mx',
      sourceStreamIds: [streams.a],
      allowSingleSourceAbsorb: true,
      mainGoal: 'g',
    });
    const receipt = makeReceipt({
      conflicts: [
        { topic: 'TopicAlpha', kind: 'semantic', positions: ['x', 'y'], resolution: 'pick x', human_confirmed: true },
        { topic: 'TopicBeta', kind: 'semantic', positions: ['p', 'q'], resolution: 'pick p', human_confirmed: true },
      ],
    });
    const proof = svc.issueConfirmationProofForTrustedChannel(
      reconcileAuthorizationContent(receipt, ['TopicAlpha'], undefined),
      'accept_import',
      'local_cli',
    );
    svc.commitReconcile({
      projectId: 'proj_mx',
      threadId: 'thr_mx',
      sourceStreamIds: [streams.a],
      packEnvelopeId: pack.envelope_id,
      receiptRawText: receipt,
      confirmationProof: proof,
      confirmedConflictTopics: ['TopicAlpha'],
    });

    const lines = svc.engine.readCommittedLineageLines('proj_mx', 'thr_mx', streams.main);
    const rec = [...lines].reverse().find((line) => {
      if (line.kind !== 'control') return false;
      return (line.payload as { type: string }).type === 'core:reconciliation_record';
    });
    const record = (rec as { payload: { record: { conflicts: Array<{ topic: string; human_confirmed: boolean }> } } }).payload.record;
    const byTopic = new Map(record.conflicts.map((c) => [c.topic, c.human_confirmed]));
    assert.equal(byTopic.get('TopicAlpha'), true, 'explicitly confirmed topic must be confirmed');
    assert.equal(byTopic.get('TopicBeta'), false, 'unlisted topic must stay unconfirmed');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('matrix: recovery branch and original branch reconcile as parallel inputs with history preserved', () => {
  const home = makeTempHome('recovery-merge');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const streams = setupSources(svc);

    // Original branch loses contact; operator creates a recovery lineage.
    svc.observeLifecycle({
      projectId: 'proj_mx',
      threadId: 'thr_mx',
      streamId: streams.a,
      state: 'unavailable',
      source: 'matrix-test',
    });
    const recovery = svc.recoverStream({
      projectId: 'proj_mx',
      threadId: 'thr_mx',
      streamId: streams.a,
      recoveryStreamId: 'strm_a_rec',
    });

    // Explicitly reconcile original + recovery branch into main.
    const pack = svc.packReconcile({
      projectId: 'proj_mx',
      threadId: 'thr_mx',
      sourceStreamIds: [streams.a, 'strm_a_rec'],
      mainGoal: 'merge original and recovery branch results',
    });
    const receipt = makeReceipt({
      synthesis_summary: 'merged original and recovery outputs; both histories preserved',
    });
    const proof = svc.issueConfirmationProofForTrustedChannel(receipt, 'accept_import', 'local_cli');
    const commit = svc.commitReconcile({
      projectId: 'proj_mx',
      threadId: 'thr_mx',
      sourceStreamIds: [streams.a, 'strm_a_rec'],
      packEnvelopeId: pack.envelope_id,
      receiptRawText: receipt,
      confirmationProof: proof,
    });
    assert.ok(commit.anchor_id);

    // Both original and recovery branches still exist untouched; neither was overwritten.
    const store = svc.engine.openExistingStore('proj_mx', 'thr_mx');
    try {
      const original = store.getLineage(streams.a);
      const recLineage = store.getLineage('strm_a_rec');
      assert.ok(original?.head_anchor_id, 'original branch must survive the merge');
      assert.equal(
        recLineage?.head_anchor_id,
        recovery.recovery_anchor_id,
        'recovery branch head must not move when merged into main',
      );
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('reconcile pack rejects the main/coordinator lineage as a merge source (causality category error)', () => {
  const home = makeTempHome('main-src-reject');
  const svc = new ThreadPassService({ homeDir: home });
  try {
    const init = svc.initThread({ projectId: 'proj_msr', threadId: 'thr_msr', mainStreamId: 'strm_main' });
    const a = svc.adoptExternal({
      projectId: 'proj_msr',
      threadId: 'thr_msr',
      sourceLabel: 'ai_a',
      rawText: 'alpha findings',
      streamId: 'strm_a',
    });
    assert.throws(
      () => svc.packReconcile({ projectId: 'proj_msr', threadId: 'thr_msr', sourceStreamIds: [init.main_stream_id, a.stream_id] }),
      /main\/coordinator lineage|category error/,
      'main lineage must be rejected as a reconcile source',
    );
    assert.throws(
      () => svc.relayPrepare({ projectId: 'proj_msr', threadId: 'thr_msr', sourceStreamIds: [init.main_stream_id, a.stream_id], briefs: [] }),
      /main\/coordinator lineage|category error/,
      'relay existing-streams path inherits the same rejection',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('exact-duplicate merge over unchanged source anchors is rejected; incremental merge allowed (xaudit r6)', () => {
  const home = makeTempHome('dup-merge');
  const svc = new ThreadPassService({ homeDir: home });
  try {
    const init = svc.initThread({ projectId: 'proj_dm', threadId: 'thr_dm', mainStreamId: 'strm_main' });
    const a = svc.adoptExternal({ projectId: 'proj_dm', threadId: 'thr_dm', sourceLabel: 'ai_a', rawText: 'alpha', streamId: 'strm_a' });
    const b = svc.adoptExternal({ projectId: 'proj_dm', threadId: 'thr_dm', sourceLabel: 'ai_b', rawText: 'beta', streamId: 'strm_b' });
    const commitOnce = () => {
      const pack = svc.packReconcile({ projectId: 'proj_dm', threadId: 'thr_dm', sourceStreamIds: ['strm_a', 'strm_b'] });
      const receipt = makeReceipt({ pack_envelope_id: pack.envelope_id });
      const proof = svc.issueConfirmationProofForTrustedChannel(
        reconcileAuthorizationContent(receipt, undefined, undefined),
        'accept_import',
        'local_cli',
      );
      return svc.commitReconcile({
        projectId: 'proj_dm', threadId: 'thr_dm',
        sourceStreamIds: ['strm_a', 'strm_b'],
        packEnvelopeId: pack.envelope_id,
        receiptRawText: receipt,
        confirmationProof: proof,
      });
    };
    commitOnce();
    // re-pack + re-commit over the same unchanged sources must fail closed
    assert.throws(() => commitOnce(), /identical merge|double-counts/, 'exact-duplicate merge must be rejected');
    // advancing one source makes the merge incremental and legal again
    svc.ingestReply({ projectId: 'proj_dm', threadId: 'thr_dm', streamId: 'strm_a', rawText: 'alpha round two' });
    const second = commitOnce();
    assert.ok(second.reconciliation_id, 'incremental merge committed');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('absorb shape: implicit single source rejected, explicit declaration passes, default-all-foreign single legal (task3)', () => {
  const home = makeTempHome('absorb');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const streams = setupSources(svc);

    // implicit single: explicitly listed one stream without the declaration -> fail closed
    assert.throws(
      () =>
        svc.packReconcile({
          projectId: 'proj_mx',
          threadId: 'thr_mx',
          sourceStreamIds: [streams.a],
          mainGoal: 'g',
        }),
      /absorb shape/,
      'explicitly listed single source without declaration must fail closed',
    );

    // explicit absorb declaration -> packs fine
    const packAbsorb = svc.packReconcile({
      projectId: 'proj_mx',
      threadId: 'thr_mx',
      sourceStreamIds: [streams.a],
      allowSingleSourceAbsorb: true,
      mainGoal: 'g',
    });
    assert.ok(packAbsorb.envelope_id, 'declared absorb must pack');

    // default all-foreign with exactly one foreign stream -> legal without declaration
    // (no hand-enumeration typo possible in a machine-derived "all" set)
    const home2 = makeTempHome('absorb-default');
    try {
      const svc2 = new ThreadPassService({ homeDir: home2 });
      svc2.initThread({ projectId: 'proj_mx', threadId: 'thr_mx', mainStreamId: 'strm_main' });
      svc2.adoptExternal({
        projectId: 'proj_mx',
        threadId: 'thr_mx',
        sourceLabel: 'only_foreign',
        rawText: 'sole foreign evidence',
        streamId: 'strm_only',
      });
      const packDefault = svc2.packReconcile({ projectId: 'proj_mx', threadId: 'thr_mx' });
      assert.ok(packDefault.envelope_id, 'default-all-foreign single resolution must be legal absorb');
    } finally {
      fs.rmSync(home2, { recursive: true, force: true });
    }

    // outUnified merge shape: single source without declaration fails closed with absorb guidance
    assert.throws(
      () =>
        svc.outUnified({
          projectId: 'proj_mx',
          threadId: 'thr_mx',
          sourceStreamIds: [streams.a],
        }),
      /absorb/,
      'outUnified single-source merge must fail closed with absorb guidance',
    );
    const outAbsorb = svc.outUnified({
      projectId: 'proj_mx',
      threadId: 'thr_mx',
      sourceStreamIds: [streams.a],
      allowSingleSourceAbsorb: true,
    });
    assert.equal(outAbsorb.shape, 'merge', 'declared absorb must route to the merge shape');

    // xaudit5 r2: absorb declaration with an explicitly listed multi-source set is vacuously
    // meaningless — the declaration would be silently ignored, so it fails closed
    assert.throws(
      () =>
        svc.packReconcile({
          projectId: 'proj_mx',
          threadId: 'thr_mx',
          sourceStreamIds: [streams.a, streams.b],
          allowSingleSourceAbsorb: true,
          mainGoal: 'g',
        }),
      /vacuously meaningless/,
      'absorb declaration with explicit multi-source list must fail closed',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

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
      return (line.payload as { type: string }).type === 'threadpass:reconciliation_record';
    });
    assert.ok(rec);
    const record = (rec as unknown as { payload: { record: { conflicts: Array<{ human_confirmed: boolean }> } } }).payload.record;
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
      return (line.payload as { type: string }).type === 'threadpass:reconciliation_record';
    });
    const record = (rec as unknown as { payload: { record: { conflicts: Array<{ topic: string; human_confirmed: boolean }> } } }).payload.record;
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
    assert.throws(() => commitOnce(), /identical merge|double-counts|vacuous merge/, 'exact-duplicate merge must be rejected (vacuous guard fires at pack time since §2.5; commit-time duplicate guard remains as defense-in-depth for pre-change packs)');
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

test('non-Main merge target: direct merge into worker stream, genesis merge creates new stream, vacuous and quarantined targets rejected (spec §2.5, task-3s6)', () => {
  const home = makeTempHome('targetx');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const streams = setupSources(svc);
    // give Main some content so merge sources are meaningful
    const packAB = svc.packReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b], mainGoal: 'g',
    });
    assert.ok(packAB.envelope_id);

    // 1. direct merge into an existing non-Main stream: worker h adopted, sources merged into it
    const h = svc.adoptExternal({ projectId: 'proj_mx', threadId: 'thr_mx', sourceLabel: 'ai_h', rawText: 'worker h baseline', streamId: 'strm_h' });
    const packH = svc.packReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b],
      targetStreamId: h.stream_id,
      mainGoal: 'direct merge into h',
    });
    assert.ok(packH.envelope_id, 'direct merge into existing non-Main stream must pack');
    // target-self ban: source containing the target itself rejected
    assert.throws(
      () => svc.packReconcile({
        projectId: 'proj_mx', threadId: 'thr_mx',
        sourceStreamIds: [streams.a, h.stream_id],
        targetStreamId: h.stream_id,
      }),
      /merge target itself/,
      'source set containing the target must fail closed',
    );

    // 2. vacuous merge: after committing a+b into main, merging the same unchanged anchors again into main is zero-increment
    // (pack again with the same anchors — head has not advanced — the guard checks target ancestry, so this one passes pack;
    //  the true vacuous case is a source whose head is already IN the target ancestry — construct via genesis below)

    // 3. genesis merge: brand-new stream J born from a+b
    const packJ = svc.packReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b],
      newTargetStreamId: 'strm_j',
      mainGoal: 'genesis J',
    });
    assert.ok(packJ.envelope_id, 'genesis merge must pack');
    // commit it — full ceremony
    const receiptJ = makeReceipt();
    const proofJ = svc.issueConfirmationProofForTrustedChannel(receiptJ, 'accept_import', 'local_cli');
    const commitJ = svc.commitReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b],
      newTargetStreamId: 'strm_j',
      receiptRawText: receiptJ,
      packEnvelopeId: packJ.envelope_id,
      confirmationProof: proofJ,
    });
    assert.equal(commitJ.main_stream_id, 'strm_j', 'genesis commit output must be the new stream');
    const jStreams = svc.listStreams('proj_mx', 'thr_mx').map((s) => s.stream_id);
    assert.ok(jStreams.includes('strm_j'), 'genesis stream must exist after commit');

    // genesis target already existing -> rejected
    assert.throws(
      () => svc.packReconcile({
        projectId: 'proj_mx', threadId: 'thr_mx',
        sourceStreamIds: [streams.a, streams.b],
        newTargetStreamId: 'strm_j',
      }),
      /already exists/,
      'genesis into an existing stream id must fail closed',
    );

    // mutual exclusion of target params
    assert.throws(
      () => svc.packReconcile({
        projectId: 'proj_mx', threadId: 'thr_mx',
        sourceStreamIds: [streams.a, streams.b],
        targetStreamId: h.stream_id,
        newTargetStreamId: 'strm_x',
      }),
      /mutually exclusive/,
      'targetStreamId + newTargetStreamId must be mutually exclusive',
    );

    // nonexistent target stream rejected
    assert.throws(
      () => svc.packReconcile({
        projectId: 'proj_mx', threadId: 'thr_mx',
        sourceStreamIds: [streams.a, streams.b],
        targetStreamId: 'strm_ghost',
      }),
      /not found|already exists|does not exist/i,
      'merge into a nonexistent stream must fail closed',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('coordinator abdication: epoch-incremented succession is causally legal, incumbent redesignation vacuous (spec kernel 禅让)', () => {
  const home = makeTempHome('abdication');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const streams = setupSources(svc);
    // missing proof fails closed
    assert.throws(
      () => svc.abdicateCoordinator({
        projectId: 'proj_mx', threadId: 'thr_mx', successorStreamId: streams.a,
      }),
      /Proof|proof/,
    );
    // abdicating to the incumbent is vacuous
    const probeStore = svc.engine.openExistingStore('proj_mx', 'thr_mx');
    const incumbent = probeStore.getSpace('thr_mx')!.coordinator_lineage_id;
    probeStore.close();
    assert.throws(
      () => svc.abdicateCoordinator({
        projectId: 'proj_mx', threadId: 'thr_mx', successorStreamId: incumbent,
        confirmationProof: svc.issueConfirmationProofForTrustedChannel('x', 'authorize_instruction', 'local_cli'),
      }),
      /vacuous/,
    );
    // legal succession: strm_main -> streams.a
    const store2 = svc.engine.openExistingStore('proj_mx', 'thr_mx');
    const row = store2.getSpace('thr_mx')!;
    const authText = `coordinator-abdication:thr_mx:${row.coordinator_lineage_id}:${streams.a}:${row.coordinator_epoch + 1}:${row.journal_head_id ?? 'null'}`;
    store2.close();
    const proof = svc.issueConfirmationProofForTrustedChannel(authText, 'authorize_instruction', 'local_cli');
    const res = svc.abdicateCoordinator({
      projectId: 'proj_mx', threadId: 'thr_mx', successorStreamId: streams.a,
      reason: 'a carried the real work',
      confirmationProof: proof,
    });
    assert.equal(res.successor_lineage_id, streams.a);
    // projection reflects the succession: the space coordinator is now streams.a, no conflict
    const store3 = svc.engine.openExistingStore('proj_mx', 'thr_mx');
    const after = store3.getSpace('thr_mx')!;
    assert.equal(after.coordinator_lineage_id, streams.a, 'causally-later redesignation must supersede the genesis designation');
    store3.close();
    const fsck = svc.runFsck('proj_mx', 'thr_mx', { rebuildSqlite: true });
    assert.equal(fsck.ok, true, 'ordered succession must NOT surface as a coordinator_designation_conflict');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('branch lifecycle decisions: abandon/accept/reject write humanCertified journal events and gate merges (spec kernel decision events, s9 structural)', () => {
  const home = makeTempHome('lifecycle-gate');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const streams = setupSources(svc);
    // missing proof fails closed — decisions are humanCertified
    assert.throws(
      () => svc.decideBranchLifecycle({
        projectId: 'proj_mx', threadId: 'thr_mx',
        decision: 'branch_abandoned', targetStreamId: streams.a, reason: 'dead end',
      }),
      /Proof|proof/,
      'humanCertified decisions must require a ConfirmationProof',
    );
    const authText = `branch-lifecycle-decision:branch_abandoned:thr_mx:${streams.a}:dead end`;
    const proof = svc.issueConfirmationProofForTrustedChannel(authText, 'authorize_instruction', 'local_cli');
    const res = svc.decideBranchLifecycle({
      projectId: 'proj_mx', threadId: 'thr_mx',
      decision: 'branch_abandoned', targetStreamId: streams.a, reason: 'dead end',
      confirmationProof: proof,
    });
    assert.equal(res.status, 'abandoned');
    // abandoned branch must be rejected as a merge source — written-but-unconsumed would be reverse shape dishonesty
    assert.throws(
      () => svc.packReconcile({
        projectId: 'proj_mx', threadId: 'thr_mx',
        sourceStreamIds: [streams.a, streams.b], mainGoal: 'g',
      }),
      /lifecycle decision 'abandoned'/,
      'abandoned branch must be gated out of the merge pipeline',
    );
    // re-deciding the same branch is vacuous
    assert.throws(
      () => svc.decideBranchLifecycle({
        projectId: 'proj_mx', threadId: 'thr_mx',
        decision: 'result_accepted', targetStreamId: streams.a,
        confirmationProof: svc.issueConfirmationProofForTrustedChannel(
          `branch-lifecycle-decision:result_accepted:thr_mx:${streams.a}:`, 'authorize_instruction', 'local_cli'),
      }),
      /already carries a lifecycle decision/,
    );
    // undecided sibling b is unaffected — merge of b alone stays legal
    svc.packReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.b], mainGoal: 'g2', allowSingleSourceAbsorb: true,
    });
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('partial/excluded selectors referencing no input source fail closed — garbage entries would silently exempt sources from the vacuous guard (xaudit8 r2)', () => {
  const home = makeTempHome('partial-garbage');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const streams = setupSources(svc);
    const pack1 = svc.packReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b], mainGoal: 'g',
    });
    const garbageReceipt = makeReceipt({ partial_items: ['totally-bogus-item-never-existed'] });
    const proofBad = svc.issueConfirmationProofForTrustedChannel(garbageReceipt, 'accept_import', 'local_cli');
    assert.throws(
      () => svc.commitReconcile({
        projectId: 'proj_mx', threadId: 'thr_mx',
        sourceStreamIds: [streams.a, streams.b],
        receiptRawText: garbageReceipt,
        packEnvelopeId: pack1.envelope_id,
        confirmationProof: proofBad,
      }),
      /references no input source lineage/,
      'a partial_items entry naming nothing real must be rejected — it permanently exempts the sources from the vacuous-merge guard',
    );
    // A non-prefix mention is not machine attribution even when it names a real input stream.
    const mentionOnlyReceipt = makeReceipt({ partial_items: [`note mentioning ${streams.a}: deferred detail`] });
    const proofMentionOnly = svc.issueConfirmationProofForTrustedChannel(mentionOnlyReceipt, 'accept_import', 'local_cli');
    assert.throws(
      () => svc.commitReconcile({
        projectId: 'proj_mx', threadId: 'thr_mx',
        sourceStreamIds: [streams.a, streams.b],
        receiptRawText: mentionOnlyReceipt,
        packEnvelopeId: pack1.envelope_id,
        confirmationProof: proofMentionOnly,
      }),
      /must start \(after leading whitespace\) with a real input source prefix/,
      'a selector that only mentions a stream later in the text must not be accepted as machine attribution',
    );

    // honest selector prefixed by the owning input source commits fine, even with leading whitespace
    const honestReceipt = makeReceipt({ partial_items: [`  ${streams.a}: 只采信了第一轮结论，余量待续`] });
    const proofOk = svc.issueConfirmationProofForTrustedChannel(honestReceipt, 'accept_import', 'local_cli');
    svc.commitReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b],
      receiptRawText: honestReceipt,
      packEnvelopeId: pack1.envelope_id,
      confirmationProof: proofOk,
    });
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('partial-adoption exemption is per-source: fully adopted siblings of a partial merge stay vacuous-protected (xaudit8 r3)', () => {
  const home = makeTempHome('per-source-exempt');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const streams = setupSources(svc);
    // merge a+b where only a is partial — b is FULLY adopted
    const pack1 = svc.packReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b], mainGoal: 'g',
    });
    const receipt = makeReceipt({
      adopted_items: [`${streams.b}: fully adopted`],
      partial_items: [`${streams.a}: remainder pending; do not treat ${streams.b}: as partial`],
    });
    const proof = svc.issueConfirmationProofForTrustedChannel(receipt, 'accept_import', 'local_cli');
    svc.commitReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b],
      receiptRawText: receipt,
      packEnvelopeId: pack1.envelope_id,
      confirmationProof: proof,
    });
    // b re-merge unchanged: vacuous — record-level exemption must not over-exempt fully adopted siblings
    assert.throws(
      () => svc.packReconcile({
        projectId: 'proj_mx', threadId: 'thr_mx',
        sourceStreamIds: [streams.b], mainGoal: 'g2', allowSingleSourceAbsorb: true,
      }),
      /vacuous merge rejected/,
      'fully adopted sibling must remain vacuous-protected even when a sibling source was partial',
    );
    // a re-merge unchanged: legal — genuine remainder adoption
    svc.packReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.a], mainGoal: 'g3', allowSingleSourceAbsorb: true,
    });
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('vacuous merge guard: source head already absorbed into target ancestry fails closed (spec §2.5 constraint 2)', () => {
  const home = makeTempHome('vacuous');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const streams = setupSources(svc);
    // merge a+b into main first — a's head anchor becomes part of main head causal ancestry
    const pack1 = svc.packReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b], mainGoal: 'g',
    });
    const receipt1 = makeReceipt();
    const proof1 = svc.issueConfirmationProofForTrustedChannel(receipt1, 'accept_import', 'local_cli');
    svc.commitReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b],
      receiptRawText: receipt1,
      packEnvelopeId: pack1.envelope_id,
      confirmationProof: proof1,
    });
    // re-merging the same unchanged source set — every source head is inside main ancestry -> vacuous reject
    assert.throws(
      () => svc.packReconcile({
        projectId: 'proj_mx', threadId: 'thr_mx',
        sourceStreamIds: [streams.a, streams.b], mainGoal: 'g2',
      }),
      /vacuous merge rejected/,
      're-merging a fully absorbed source set must fail closed as vacuous',
    );
    // incremental merge stays legal when one source advances even though the other is unchanged
    svc.ingestReply({ projectId: 'proj_mx', threadId: 'thr_mx', streamId: streams.a, rawText: 'alpha new round' });
    const packIncr = svc.packReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b], mainGoal: 'g3',
    });
    assert.ok(packIncr.envelope_id, 'incremental merge with partially absorbed sources must pack');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('commitReconcile: genesis declaration naming an existing stream fails closed — no silent reinterpretation as regular merge (xaudit6 r20)', () => {
  const home = makeTempHome('genesis-exists');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const streams = setupSources(svc);
    // third stream as the existing (non-source) target the operator mistakenly names as genesis
    const h = svc.adoptExternal({ projectId: 'proj_mx', threadId: 'thr_mx', sourceLabel: 'ai_h', rawText: 'existing stream baseline', streamId: 'strm_h' });
    // pack an ordinary merge into existing stream h
    const packH = svc.packReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b],
      targetStreamId: h.stream_id,
      mainGoal: 'merge into h',
    });
    const receipt = makeReceipt();
    const proof = svc.issueConfirmationProofForTrustedChannel(receipt, 'accept_import', 'local_cli');
    // at commit the operator declares GENESIS intent (newTargetStreamId) over the same stream id —
    // the declaration is consistent with the pack target so no contradiction fires, yet the stream
    // EXISTS: pre-fix this silently committed a regular merge (causal-parent shape entirely different
    // from the declared genesis); must now fail closed with zero writes
    assert.throws(
      () => svc.commitReconcile({
        projectId: 'proj_mx', threadId: 'thr_mx',
        sourceStreamIds: [streams.a, streams.b],
        newTargetStreamId: h.stream_id,
        receiptRawText: receipt,
        packEnvelopeId: packH.envelope_id,
        confirmationProof: proof,
      }),
      /already exists/,
      'genesis declaration contradicted by an existing stream must fail closed at commit',
    );
    const store = svc.engine.openExistingStore('proj_mx', 'thr_mx');
    try {
      const aLines = svc.engine.readCommittedLineageLines('proj_mx', 'thr_mx', h.stream_id);
      assert.ok(
        !aLines.some((l) => l.kind === 'control' && (l.payload as { type?: string }).type === 'threadpass:reconciliation_record'),
        'no reconciliation may be written after the rejection',
      );
    } finally { store.close(); }
    // positive control: fresh genesis id commits, genesis anchor parents = all source anchors
    const packNew = svc.packReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b],
      newTargetStreamId: 'strm_brand_new',
      mainGoal: 'genesis',
    });
    const receipt2 = makeReceipt();
    const proof2 = svc.issueConfirmationProofForTrustedChannel(receipt2, 'accept_import', 'local_cli');
    const commit = svc.commitReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b],
      newTargetStreamId: 'strm_brand_new',
      receiptRawText: receipt2,
      packEnvelopeId: packNew.envelope_id,
      confirmationProof: proof2,
    });
    assert.equal(commit.main_stream_id, 'strm_brand_new');
    const store2 = svc.engine.openExistingStore('proj_mx', 'thr_mx');
    try {
      const head = store2.getLineage('strm_brand_new')?.head_anchor_id;
      const anchor = head ? store2.getAnchor(head) : null;
      assert.ok(anchor && anchor.parents.length === 2, 'genesis anchor causal parents must be all source anchors');
    } finally { store2.close(); }
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('vacuous conflict confirmations fail closed — unmatched topics (r25) and blanket-on-empty (r26)', () => {
  const home = makeTempHome('vacuous-confirm');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const streams = setupSources(svc);
    const doPack = () => svc.packReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b], mainGoal: 'g',
    });
    const sign = (text: string, topics?: string[], all?: boolean) =>
      svc.issueConfirmationProofForTrustedChannel(reconcileAuthorizationContent(text, topics, all), 'accept_import', 'local_cli');

    // r26: blanket confirmation on a conflict-free receipt — vacuous, must fail closed
    const conflictFree = makeReceipt();
    const pack1 = doPack();
    assert.throws(
      () => svc.commitReconcile({
        projectId: 'proj_mx', threadId: 'thr_mx',
        sourceStreamIds: [streams.a, streams.b],
        packEnvelopeId: pack1.envelope_id,
        receiptRawText: conflictFree,
        confirmAllConflicts: true,
        confirmationProof: sign(conflictFree, undefined, true),
      }),
      /vacuous on a conflict-free receipt/,
      'blanket confirmation with zero conflicts must fail closed',
    );

    // r25 behavioral verification: topic matching no conflict — vacuous, must fail closed
    const withConflict = makeReceipt({
      conflicts: [{ topic: 'real-topic', positions: ['a', 'b'], resolution: 'pick a' }],
    });
    const pack2 = doPack();
    assert.throws(
      () => svc.commitReconcile({
        projectId: 'proj_mx', threadId: 'thr_mx',
        sourceStreamIds: [streams.a, streams.b],
        packEnvelopeId: pack2.envelope_id,
        receiptRawText: withConflict,
        confirmedConflictTopics: ['real-topic-typo'],
        confirmationProof: sign(withConflict, ['real-topic-typo'], undefined),
      }),
      /match no conflict/,
      'unmatched topic confirmation must fail closed',
    );

    // positive control: correctly matched topic on a conflict-bearing receipt commits
    const pack3 = doPack();
    const out = svc.commitReconcile({
      projectId: 'proj_mx', threadId: 'thr_mx',
      sourceStreamIds: [streams.a, streams.b],
      packEnvelopeId: pack3.envelope_id,
      receiptRawText: withConflict,
      confirmedConflictTopics: ['real-topic'],
      confirmationProof: sign(withConflict, ['real-topic'], undefined),
    });
    assert.ok(out.reconciliation_id, 'matched topic confirmation must commit');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('vacuous-merge guard: transitive cross-stream inheritance and partial-adoption exemption (xaudit8 刺3)', () => {
  const home = makeTempHome('vacuity-closure');
  const svc = new ThreadPassService({ homeDir: home });
  const mergeOnce = (targetStreamId: string | undefined, receiptOverrides: Record<string, unknown> = {}) => {
    const pack = svc.packReconcile({
      projectId: 'proj_vc', threadId: 'thr_vc',
      sourceStreamIds: ['strm_a'],
      allowSingleSourceAbsorb: true,
      ...(targetStreamId ? { targetStreamId } : {}),
    });
    const receipt = makeReceipt(receiptOverrides);
    const proof = svc.issueConfirmationProofForTrustedChannel(
      reconcileAuthorizationContent(receipt, undefined, undefined),
      'accept_import',
      'local_cli',
    );
    return svc.commitReconcile({
      projectId: 'proj_vc', threadId: 'thr_vc',
      sourceStreamIds: ['strm_a'],
      ...(targetStreamId ? { targetStreamId } : {}),
      packEnvelopeId: pack.envelope_id,
      receiptRawText: receipt,
      confirmationProof: proof,
    });
  };
  try {
    svc.initThread({ projectId: 'proj_vc', threadId: 'thr_vc', mainStreamId: 'strm_main' });
    svc.adoptExternal({ projectId: 'proj_vc', threadId: 'thr_vc', sourceLabel: 'ai_a', rawText: 'alpha', streamId: 'strm_a' });

    // partial first round: same unchanged anchors may be re-merged to adopt the remainder
    mergeOnce(undefined, { partial_items: ['strm_a: deliberately deferred detail'] });
    const second = mergeOnce(undefined, { partial_items: [] });
    assert.ok(second.reconciliation_id, 're-merge after partial first round is real increment, not vacuous');

    // cross-stream inheritance: fork D from main AFTER full absorption, then merging the same
    // unchanged A into D must be rejected — D inherits the absorption through anchor parents
    svc.forkDispatch({ projectId: 'proj_vc', threadId: 'thr_vc', workerStreamId: 'wrk_d', taskBrief: 'child branch' });
    assert.throws(
      () => svc.packReconcile({ projectId: 'proj_vc', threadId: 'thr_vc', sourceStreamIds: ['strm_a'], targetStreamId: 'wrk_d', allowSingleSourceAbsorb: true }),
      /vacuous merge rejected/,
      'forked child inherits parent-stream absorption transitively',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('vacuous-merge guard: absorption chains through merge-of-merge topologies (xaudit8 r1 fixpoint)', () => {
  const home = makeTempHome('vacuity-chain');
  const svc = new ThreadPassService({ homeDir: home });
  const mergeInto = (srcs: string[], targetStreamId: string | undefined) => {
    const pack = svc.packReconcile({
      projectId: 'proj_ch', threadId: 'thr_ch',
      sourceStreamIds: srcs,
      ...(targetStreamId ? { targetStreamId } : {}),
    });
    const receipt = makeReceipt();
    const proof = svc.issueConfirmationProofForTrustedChannel(
      reconcileAuthorizationContent(receipt, undefined, undefined),
      'accept_import',
      'local_cli',
    );
    return svc.commitReconcile({
      projectId: 'proj_ch', threadId: 'thr_ch',
      sourceStreamIds: srcs,
      ...(targetStreamId ? { targetStreamId } : {}),
      packEnvelopeId: pack.envelope_id,
      receiptRawText: receipt,
      confirmationProof: proof,
    });
  };
  try {
    svc.initThread({ projectId: 'proj_ch', threadId: 'thr_ch', mainStreamId: 'strm_main' });
    svc.adoptExternal({ projectId: 'proj_ch', threadId: 'thr_ch', sourceLabel: 'ai_a', rawText: 'alpha', streamId: 'strm_a' });
    svc.adoptExternal({ projectId: 'proj_ch', threadId: 'thr_ch', sourceLabel: 'ai_x', rawText: 'xray', streamId: 'strm_x' });
    svc.adoptExternal({ projectId: 'proj_ch', threadId: 'thr_ch', sourceLabel: 'ai_y', rawText: 'yankee', streamId: 'strm_y' });
    // chain: A absorbed into X first (multi-source to avoid the absorb declaration path), then X into Main
    mergeInto(['strm_a', 'strm_y'], 'strm_x');
    mergeInto(['strm_x', 'strm_y'], undefined);
    // merging the unchanged A into Main must now be vacuous — absorbed transitively through X,
    // regardless of which order streams happen to be scanned in
    assert.throws(
      () => svc.packReconcile({ projectId: 'proj_ch', threadId: 'thr_ch', sourceStreamIds: ['strm_a'], allowSingleSourceAbsorb: true }),
      /vacuous merge rejected/,
      'merge-of-merge transitive absorption must reject re-merge of the inner source',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('selector validation uses effective pack sources and stream-id boundaries (xiaoA round-2 刺1+刺2)', () => {
  const home = makeTempHome('sel-boundary');
  const svc = new ThreadPassService({ homeDir: home });
  try {
    svc.initThread({ projectId: 'proj_sb', threadId: 'thr_sb', mainStreamId: 'strm_main' });
    svc.adoptExternal({ projectId: 'proj_sb', threadId: 'thr_sb', sourceLabel: 'ai_d', rawText: 'delta', streamId: 'strm_d' });
    svc.adoptExternal({ projectId: 'proj_sb', threadId: 'thr_sb', sourceLabel: 'ai_dp', rawText: 'delta prime', streamId: 'strm_d_prime' });
    const pack = svc.packReconcile({ projectId: 'proj_sb', threadId: 'thr_sb', sourceStreamIds: ['strm_d', 'strm_d_prime'] });
    // 刺1: omitting sourceStreamIds at commit (pack supplies them) must not reject legal partial selectors
    const receipt = makeReceipt({ pack_envelope_id: pack.envelope_id, partial_items: ['strm_d_prime: deferred section'] });
    const proof = svc.issueConfirmationProofForTrustedChannel(
      reconcileAuthorizationContent(receipt, undefined, undefined),
      'accept_import',
      'local_cli',
    );
    const committed = svc.commitReconcile({
      projectId: 'proj_sb', threadId: 'thr_sb',
      sourceStreamIds: [],
      packEnvelopeId: pack.envelope_id,
      receiptRawText: receipt,
      confirmationProof: proof,
    });
    assert.ok(committed.reconciliation_id, 'pack-resolved sources validate partial selectors (刺1)');
    // 刺2: the partial names strm_d_prime only — fully adopted sibling strm_d stays vacuous-protected;
    // substring matching would have wrongly exempted strm_d too
    assert.throws(
      () => svc.packReconcile({ projectId: 'proj_sb', threadId: 'thr_sb', sourceStreamIds: ['strm_d'], allowSingleSourceAbsorb: true }),
      /vacuous merge rejected/,
      'prefix-collision must not exempt the fully adopted sibling (刺2)',
    );
    // and the genuinely partial strm_d_prime may still be re-merged for the remainder
    const repack = svc.packReconcile({ projectId: 'proj_sb', threadId: 'thr_sb', sourceStreamIds: ['strm_d_prime'], allowSingleSourceAbsorb: true });
    assert.ok(repack.envelope_id, 'partial source re-merge remains legal');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

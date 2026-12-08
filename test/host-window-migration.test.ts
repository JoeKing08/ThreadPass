import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { getHostWindow, listTranscriptLocators, lookupHostBinding, projectHostWindowMigration, projectTranscriptLocator } from '../src/apps/threadpass/projections.js';
import { THREADPASS_CONTROL_POLICIES, threadpassEngineOptions, threadpassRegistry } from '../src/apps/threadpass/registry.js';
import {
  JOURNAL_EVENT_POLICIES,
  coreOperationPolicy,
  UndeclaredOperationPolicyError,
} from '../src/core/consistency.js';
import { HumanArbiter, isArbitrationCertificate } from '../src/apps/threadpass/shell/arbiters.js';
import { ThreadPassService } from '../src/apps/threadpass/shell/service.js';

function tmp(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-hw-${label}-`));
}

function checkpoint(extra: Record<string, unknown>): string {
  return JSON.stringify({
    threadpass_handoff: true,
    handoff_mode: 'model_authored',
    summary_text: 'progress',
    pending_tasks: ['next'],
    ...extra,
  });
}

test('every operation type declares a consistency policy; unknown types are rejected', () => {
  assert.equal(coreOperationPolicy('journal', 'core:coordinator_designated').policy, 'certified');
  assert.equal(threadpassRegistry().get('control', 'threadpass:reconciliation_record').policy.policy, 'certified');
  assert.equal(threadpassRegistry().get('control', 'threadpass:transcript_locator').policy.policy, 'monotonic');
  assert.equal(THREADPASS_CONTROL_POLICIES['threadpass:host_window_migration'].requires_certificate, true);
  assert.ok(Object.keys(JOURNAL_EVENT_POLICIES).length > 0);
  assert.throws(() => coreOperationPolicy('control', 'made_up'), UndeclaredOperationPolicyError);
  assert.throws(() => coreOperationPolicy('journal', 'toString'), UndeclaredOperationPolicyError);
});

test('HumanArbiter certifies only with a matching, accepted proof', () => {
  const arb = new HumanArbiter({ arbiterId: 'dev', now: () => 't', verify: () => ({ accepted: true }) });
  const req = {
    resource_id: 'r',
    epoch: 1,
    fact_ids: ['f'],
    outcome: 'o',
    policy: 'certified' as const,
    content_sha256: 'abc',
  };
  assert.equal(arb.arbitrate(req, {}).kind, 'conflict_receipt');
  const proof = { nonce: 'n1', content_sha256: 'other' } as never;
  assert.equal(arb.arbitrate(req, { proof }).kind, 'conflict_receipt');
  const ok = arb.arbitrate(req, { proof: { nonce: 'n1', content_sha256: 'abc' } as never });
  assert.ok(isArbitrationCertificate(ok));
  assert.equal(ok.proof_nonce, 'n1');
});

test('migrating the active host window fences checkpoints from the old window', () => {
  const home = tmp('mig');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'p', threadId: 't', mainStreamId: 'm', hostSessionId: 'host-C' });
    const adoptB = svc.adoptExternal({
      projectId: 'p',
      threadId: 't',
      sourceLabel: 'A',
      rawText: checkpoint({ summary_text: 'stream A work' }),
      hostSessionId: 'host-A',
    });
    assert.ok(adoptB);

    const desc = svc.describeHostWindowMigration({ projectId: 'p', threadId: 't', hostSessionId: 'host-A' });
    assert.equal(desc.stream_id, 'm');
    assert.equal(desc.next_epoch, 1);

    assert.throws(
      () => svc.migrateHostWindow({ projectId: 'p', threadId: 't', hostSessionId: 'host-A', targetHarvested: true }),
      /not certified/,
    );
    const proof = svc.issueConfirmationProofForTrustedChannel(desc.confirmation_text, 'authorize_instruction', 'local_cli');
    assert.throws(
      () => svc.migrateHostWindow({ projectId: 'p', threadId: 't', hostSessionId: 'host-A', confirmationProof: proof }),
      /checkpoint that window/,
    );
    const out = svc.migrateHostWindow({
      projectId: 'p',
      threadId: 't',
      hostSessionId: 'host-A',
      confirmationProof: proof,
      targetHarvested: true,
    });
    assert.equal(out.host_window_epoch, 1);
    assert.equal(out.certificate.arbiter_kind, 'human');
    assert.ok(out.target_previous_stream_id);
    assert.ok(out.full_markdown.includes('"host_window_epoch": 1'));
    assert.ok(svc.getCheckpointPrompt('p', 't').prompt.includes('"host_window_epoch": 1,'));

    // Replaying the same proof cannot certify another migration.
    assert.throws(() =>
      svc.migrateHostWindow({ projectId: 'p', threadId: 't', hostSessionId: 'host-Z', confirmationProof: proof }),
    );

    // Old window: even with the current base anchor, a missing/older epoch is rejected.
    assert.throws(
      () =>
        svc.ingestReply({
          projectId: 'p',
          threadId: 't',
          streamId: 'm',
          expectedBaseAnchorId: out.anchor_id,
          rawText: checkpoint({}),
        }),
      /host_window_epoch/,
    );
    const ok = svc.ingestReply({
      projectId: 'p',
      threadId: 't',
      streamId: 'm',
      expectedBaseAnchorId: out.anchor_id,
      rawText: checkpoint({ host_window_epoch: 1 }),
    });
    assert.ok(ok.anchor_id);

    // An operator-supplied epoch conflicting with the payload-embedded one must fail closed;
    // the payload silently overriding the operator's concurrency guard would defeat its purpose.
    assert.throws(
      () =>
        svc.ingestReply({
          projectId: 'p',
          threadId: 't',
          streamId: 'm',
          expectedBaseAnchorId: ok.anchor_id,
          rawText: checkpoint({ host_window_epoch: 1 }),
          hostWindowEpoch: 2,
        }),
      /host_window_epoch conflict/,
    );
    const okMatch = svc.ingestReply({
      projectId: 'p',
      threadId: 't',
      streamId: 'm',
      expectedBaseAnchorId: ok.anchor_id,
      rawText: checkpoint({ host_window_epoch: 1 }),
      hostWindowEpoch: 1,
    });
    assert.ok(okMatch.anchor_id);

    // Projection survives an fsck rebuild.
    svc.runFsck('p', 't', { rebuildSqlite: true });
    assert.ok(svc.getCheckpointPrompt('p', 't').prompt.includes('"host_window_epoch": 1,'));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

function migrate(svc: ThreadPassService, threadId: string, hostSessionId: string, streamId?: string) {
  const desc = svc.describeHostWindowMigration({ projectId: 'p', threadId, hostSessionId, streamId });
  const proof = svc.issueConfirmationProofForTrustedChannel(desc.confirmation_text, 'authorize_instruction', 'local_cli');
  return svc.migrateHostWindow({
    projectId: 'p',
    threadId,
    hostSessionId,
    streamId,
    confirmationProof: proof,
    targetHarvested: true,
  });
}

test('failed migration prevalidation does not commit mailbox offers or advance the stream', () => {
  const home = tmp('preview-no-write');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'p', threadId: 't', mainStreamId: 'm', hostSessionId: 'host-C' });
    svc.adoptExternal({
      projectId: 'p',
      threadId: 't',
      sourceLabel: 'sender',
      rawText: checkpoint({ summary_text: 'sender stream' }),
      streamId: 'strm_sender',
    });
    svc.sendMailboxMessage({
      projectId: 'p',
      threadId: 't',
      fromStreamId: 'strm_sender',
      targetStreamId: 'm',
      text: 'pending mailbox evidence',
    });
    const beforeAnchor = svc.getCheckpointPrompt('p', 't', 'm').anchor_id;

    assert.throws(
      () => svc.migrateHostWindow({ projectId: 'p', threadId: 't', hostSessionId: 'host-new', targetHarvested: true }),
      /not certified/,
    );

    assert.equal(
      svc.getCheckpointPrompt('p', 't', 'm').anchor_id,
      beforeAnchor,
      'failed certified migration must not leave a mailbox-offer anchor behind',
    );

    const successful = migrate(svc, 't', 'host-new');
    assert.ok(
      successful.offered_batch_id,
      'successful migration handoff must still commit and expose the pending mailbox offer',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('a host session bound in another thread cannot be migrated in', () => {
  const home = tmp('xthread');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'p', threadId: 't1', mainStreamId: 'm1', hostSessionId: 'host-X' });
    svc.initThread({ projectId: 'p', threadId: 't2', mainStreamId: 'm2' });
    assert.throws(
      () => svc.describeHostWindowMigration({ projectId: 'p', threadId: 't2', hostSessionId: 'host-X' }),
      /active window of thread t1/,
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('migration fences the displaced stream and ownership follows binding epochs across rebuilds', () => {
  const home = tmp('displace');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'p', threadId: 't', mainStreamId: 'm', hostSessionId: 'host-C' });
    svc.adoptExternal({
      projectId: 'p',
      threadId: 't',
      sourceLabel: 'A',
      rawText: checkpoint({ summary_text: 'stream A work' }),
      hostSessionId: 'host-A',
    });
    const first = migrate(svc, 't', 'host-A');
    const streamA = first.target_previous_stream_id!;
    assert.ok(streamA);
    const headA = svc.getCheckpointPrompt('p', 't', streamA).anchor_id;
    assert.throws(
      () =>
        svc.ingestReply({
          projectId: 'p',
          threadId: 't',
          streamId: streamA,
          expectedBaseAnchorId: headA,
          rawText: checkpoint({}),
        }),
      /lost its active host window/,
    );

    const back = migrate(svc, 't', 'host-A', streamA);
    assert.equal(back.host_window_epoch, 2);
    assert.equal(back.target_previous_stream_id, 'm');
    const ingestMain = () =>
      svc.ingestReply({
        projectId: 'p',
        threadId: 't',
        streamId: 'm',
        expectedBaseAnchorId: first.anchor_id,
        rawText: checkpoint({ host_window_epoch: 1 }),
      });
    assert.throws(ingestMain, /lost its active host window/);

    svc.runFsck('p', 't', { rebuildSqlite: true });
    assert.throws(ingestMain, /lost its active host window/);
    assert.throws(
      () => svc.migrateHostWindow({ projectId: 'p', threadId: 't', hostSessionId: 'host-A', streamId: 'm' }),
      new RegExp(`bound to stream ${streamA}`),
    );
    const ok = svc.ingestReply({
      projectId: 'p',
      threadId: 't',
      streamId: streamA,
      expectedBaseAnchorId: back.anchor_id,
      rawText: checkpoint({ host_window_epoch: 2 }),
    });
    assert.ok(ok.anchor_id);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('host window projection is independent of replay order', async () => {
  const { StateStore } = await import('../src/profile/local-offline/state-store.js');
  const dir = tmp('order');
  try {
    const base = {
      confirmation_proof: {} as never,
      certificate: { outcome: 'migrate_active_host_window' } as never,
      migrated_at: 't',
    };
    const toM = { ...base, stream_id: 'm', host_session_id: 'h', host_window_epoch: 1, binding_epoch: 1, displaced_stream: { stream_id: 'a', host_window_epoch: 1 } };
    const toA = { ...base, stream_id: 'a', host_session_id: 'h', host_window_epoch: 2, binding_epoch: 2, displaced_stream: { stream_id: 'm', host_window_epoch: 2 } };
    const results = [[toM, toA], [toA, toM]].map((order, i) => {
      const store = new StateStore(path.join(dir, `${i}.sqlite`));
      try {
        for (const m of order) projectHostWindowMigration({ namespace_id: 'p', space_id: 't', txn_id: `txn${m.binding_epoch}`, recorded_at: 't', store: store.projections('t', `txn${m.binding_epoch}`) }, m);
        return {
          binding: lookupHostBinding(store.projections(), 'h')?.stream_id,
          m: getHostWindow(store.projections(), 'm'),
          a: getHostWindow(store.projections(), 'a'),
          epoch: store.currentResourceEpoch('host_binding:h'),
        };
      } finally {
        store.close();
      }
    });
    assert.deepEqual(results[0], results[1]);
    assert.equal(results[0].binding, 'a');
    assert.deepEqual(results[0].m, { epoch: 2, host_session_id: '', migrated_at: 't' });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('equal-epoch host binding conflicts quarantine fail-closed until a later certified epoch resolves them', async () => {
  const { StateStore } = await import('../src/profile/local-offline/state-store.js');
  const dir = tmp('conflict');
  try {
    const migration = (streamId: string, certificateId: string, bindingEpoch = 1) => ({
      stream_id: streamId,
      host_session_id: 'h-conflict',
      host_window_epoch: bindingEpoch,
      binding_epoch: bindingEpoch,
      confirmation_proof: {} as never,
      certificate: { certificate_id: certificateId, outcome: 'migrate_active_host_window' } as never,
      migrated_at: 't',
    });
    for (const order of [['m', 'a'], ['a', 'm']] as const) {
      const store = new StateStore(path.join(dir, `${order[0]}.sqlite`));
      try {
        for (const streamId of order) {
          projectHostWindowMigration(
            { namespace_id: 'p', space_id: 't', txn_id: `txn_${streamId}`, recorded_at: 't', store: store.projections('t', `txn_${streamId}`) },
            migration(streamId, `cert_${streamId}`),
          );
        }
        assert.throws(() => lookupHostBinding(store.projections(), 'h-conflict'), /quarantined/);
        assert.equal(store.projections().listCertifiedConflicts('threadpass.host_binding').length, 1);
        projectHostWindowMigration(
          { namespace_id: 'p', space_id: 't', txn_id: 'txn_resolve', recorded_at: 't', store: store.projections('t', 'txn_resolve') },
          migration('m', 'cert_resolve', 2),
        );
        assert.equal(lookupHostBinding(store.projections(), 'h-conflict')?.stream_id, 'm');
      } finally {
        store.close();
      }
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('epoch CAS is checked under the commit lock and a failed handoff pack commits nothing', () => {
  const home = tmp('cas');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'p', threadId: 't', mainStreamId: 'm', hostSessionId: 'host-C' });

    const desc = svc.describeHostWindowMigration({ projectId: 'p', threadId: 't', hostSessionId: 'host-N' });
    const proof = svc.issueConfirmationProofForTrustedChannel(desc.confirmation_text, 'authorize_instruction', 'local_cli');
    const realPack = svc.packHandoff.bind(svc);
    svc.packHandoff = () => {
      throw new Error('pack failed');
    };
    assert.throws(
      () => svc.migrateHostWindow({ projectId: 'p', threadId: 't', hostSessionId: 'host-N', confirmationProof: proof }),
      /pack failed/,
    );
    svc.packHandoff = realPack;
    assert.equal(svc.describeHostWindowMigration({ projectId: 'p', threadId: 't', hostSessionId: 'host-N' }).next_epoch, 1);
    const out = svc.migrateHostWindow({ projectId: 'p', threadId: 't', hostSessionId: 'host-N', confirmationProof: proof });
    assert.equal(out.host_window_epoch, 1);

    const store = svc.engine.openExistingStore('p', 't');
    const head = store.getAnchor(out.anchor_id)!;
    store.close();
    const spec = (expected: number) => ({
      space_id: 't',
      resource_epoch_claims: [{ resource_id: 'host_window:m', expected_epoch: expected }],
      affected_lineages: [
        {
          lineage_id: 'm',
          expected_parent_head: head.anchor_id,
          anchor: { ...head, anchor_id: `anc_cas${expected}`, parents: [head.anchor_id], head_event_ids: [] },
          events: [],
        },
      ],
    });
    assert.throws(() => svc.engine.executeTransaction('p', spec(0)), /Epoch CAS mismatch on host_window:m/);
    svc.engine.executeTransaction('p', spec(1));
    assert.equal(svc.describeHostWindowMigration({ projectId: 'p', threadId: 't', hostSessionId: 'host-Q' }).next_epoch, 3);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

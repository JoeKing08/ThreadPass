import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  CONTROL_PAYLOAD_POLICIES,
  JOURNAL_EVENT_POLICIES,
  operationPolicy,
  UndeclaredOperationPolicyError,
} from '../src/core/consistency.js';
import { HumanArbiter, isArbitrationCertificate } from '../src/shell/arbiters.js';
import { ThreadPassService } from '../src/shell/service.js';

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
  assert.equal(operationPolicy('journal', 'main_designated').policy, 'certified');
  assert.equal(operationPolicy('control', 'transcript_locator').policy, 'monotonic');
  assert.equal(CONTROL_PAYLOAD_POLICIES.host_window_migration.requires_certificate, true);
  assert.ok(Object.keys(JOURNAL_EVENT_POLICIES).length > 0);
  assert.throws(() => operationPolicy('control', 'made_up'), UndeclaredOperationPolicyError);
  assert.throws(() => operationPolicy('journal', 'toString'), UndeclaredOperationPolicyError);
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
    const proof = svc.issueLocalConfirmationProof(desc.confirmation_text, 'authorize_instruction', 'local_cli');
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

    // Projection survives an fsck rebuild.
    svc.runFsck('p', 't', { rebuildSqlite: true });
    assert.ok(svc.getCheckpointPrompt('p', 't').prompt.includes('"host_window_epoch": 1,'));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

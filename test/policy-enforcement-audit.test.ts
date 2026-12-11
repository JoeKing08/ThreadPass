import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { SCHEMA_VERSION } from '../src/core/types.js';
import { ThreadPassService } from '../test/fixtures/harness/threadpass/shell/service.js';
import type { TransactionSpec } from '../src/profile/local-offline/txn-engine.js';

function tempHome(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-policyaudit-${label}-`));
}

// AUDIT PROBE (policy-lattice enforcement): core:result_accepted is certified with arbiter
// external_authority — baseline §0.1.2.1 requires it to take effect ONLY when accompanied by
// the arbiter's certificate binding the operation content. This probe submits the journal event
// with a garbage proof: random nonce, a signature that verifies against nothing, a
// content_sha256 binding nothing in the transaction, from a device never pinned. If the commit
// machine accepts it, certified enforcement has collapsed to "presence of proof-shaped bytes".
// Red-green discipline: control = the same spec WITHOUT the proof field must throw presence-
// verification (proving the transaction shape is otherwise valid); probe = garbage proof.
test('external_authority certified type: garbage confirmation proof must not commit', () => {
  const home = tempHome('extauth');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_audit', threadId: 'thr_audit' });
    const store = svc.engine.openStore('proj_audit', 'thr_audit');
    const journalHead = store.getSpace('thr_audit')!.journal_head_id;
    store.close();

    const mkSpec = (withProof: boolean): TransactionSpec => ({
      space_id: 'thr_audit',
      expected_journal_head: journalHead ?? undefined,
      affected_lineages: [],
      journal_events: [{
        schema_version: SCHEMA_VERSION,
        journal_event_id: `je_audit_${withProof ? 'garbage' : 'bare'}`,
        space_id: 'thr_audit',
        coordinator_lineage_id: init.main_stream_id,
        event_type: 'core:result_accepted',
        actor_lineage_id: init.main_stream_id,
        causal_predecessors: journalHead ? [journalHead] : [],
        commit_txn_id: 'pending',
        coordinator_epoch: 1,
        created_at: new Date().toISOString(),
        data: {
          receipt_id: 'rcpt_audit',
          target_id: 'work_audit',
          ...(withProof ? {
            operation_confirmation_proof: {
              mode: 'ed25519_signed',
              nonce: 'nonce_garbage_probe',
              purpose: 'operation_confirmation',
              channel: 'local_cli',
              content_sha256: '0'.repeat(64),
              signer_device_id: 'dev_never_pinned',
              public_key_spki_b64: Buffer.alloc(44).toString('base64'),
              signature_b64: Buffer.alloc(64, 7).toString('base64'),
              confirmed_at: new Date().toISOString(),
            },
          } : {}),
        },
      }],
    });

    // control: missing proof entirely — must throw presence enforcement, proving the shape is otherwise committable
    assert.throws(
      () => svc.engine.executeTransaction('proj_audit', mkSpec(false)),
      /operation_confirmation_proof/,
      'control: absent proof must trip presence verification',
    );

    // probe: garbage proof present — if this commits, the certificate contract is bytes-not-validity
    let committed = false;
    try {
      svc.engine.executeTransaction('proj_audit', mkSpec(true));
      committed = true;
    } catch {
      committed = false;
    }
    assert.equal(committed, false, 'HOLE: cryptographically garbage proof committed an external_authority certified fact');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

// positive control: a genuinely signed proof from the genesis device (pinned active at space
// creation) must keep committing — enforcement must bite fraud, not honest ceremony.
test('external_authority certified type: valid signed proof from pinned device still commits', () => {
  const home = tempHome('validproof');
  try {
    const svc = new ThreadPassService({ homeDir: home });
    const init = svc.initThread({ projectId: 'proj_vp', threadId: 'thr_vp' });
    const store = svc.engine.openStore('proj_vp', 'thr_vp');
    const journalHead = store.getSpace('thr_vp')!.journal_head_id;
    store.close();
    const proof = svc.issueConfirmationProofForTrustedChannel('accept work_vp', 'accept_import', 'local_cli');
    const txn = svc.engine.executeTransaction('proj_vp', {
      space_id: 'thr_vp',
      expected_journal_head: journalHead ?? undefined,
      affected_lineages: [],
      journal_events: [{
        schema_version: SCHEMA_VERSION,
        journal_event_id: 'je_valid_1',
        space_id: 'thr_vp',
        coordinator_lineage_id: init.main_stream_id,
        event_type: 'core:result_accepted',
        actor_lineage_id: init.main_stream_id,
        causal_predecessors: journalHead ? [journalHead] : [],
        commit_txn_id: 'pending',
        coordinator_epoch: 1,
        created_at: new Date().toISOString(),
        data: {
          receipt_id: 'rcpt_vp',
          target_id: 'work_vp',
          operation_confirmation_proof: proof,
        },
      }],
    });
    assert.ok(txn.txn_id, 'honest signed proof must commit');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ThreadPassService } from '../src/apps/threadpass/shell/service.js';
import { reconcileAuthorizationContent } from '../src/apps/threadpass/shell/trust.js';

function homeOf(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-worker-memory-${label}-`));
}

function initSvc(home: string) {
  const svc = new ThreadPassService({ homeDir: home });
  svc.initThread({ projectId: 'p_mem', threadId: 't_mem', mainStreamId: 'main' });
  return svc;
}

const P = { projectId: 'p_mem', threadId: 't_mem' } as const;

test('fork inherits full causal parent memory without fixed rolling caps and honors source anchor cutoff', () => {
  const home = homeOf('causal');
  try {
    const svc = initSvc(home);
    const longToken = `memory_long_${'x'.repeat(1000)}`;
    const first = svc.ingestReply({
      ...P,
      streamId: 'main',
      rawText: `assistant: memory-0 ${longToken}`,
    });
    for (let i = 1; i <= 5; i++) {
      svc.ingestReply({
        ...P,
        streamId: 'main',
        rawText: `assistant: memory-${i} causal token`,
      });
    }

    const forked = svc.forkDispatch({ ...P, taskBrief: 'use inherited memory' });
    for (let i = 0; i <= 5; i++) {
      assert.ok(forked.worker_prompt?.includes(`memory-${i} causal token`) || (i === 0 && forked.worker_prompt?.includes('memory-0')),
        `worker prompt must retain causal memory-${i}`);
    }
    assert.ok(forked.worker_prompt?.includes(longToken), 'long event body must not be cut to the old fixed 800-character cap');
    assert.ok(!forked.worker_prompt?.includes('earlier parent event(s) omitted'), 'fixed rolling-window omission marker must be gone');
    assert.ok(forked.worker_prompt?.includes('Canonical Memory Inheritance Coverage'));

    const cutoff = svc.forkDispatch({
      ...P,
      taskBrief: 'use only memory before cutoff',
      sourceAnchorId: first.anchor_id,
      workerStreamId: 'wrk_cutoff',
    });
    assert.ok(cutoff.worker_prompt?.includes('memory-0'));
    assert.ok(!cutoff.worker_prompt?.includes('memory-5 causal token'), 'events after source_anchor_id must not leak into causal memory');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('relay fanout inherits merge-input memory closure and honestly excludes sibling memory', () => {
  const home = homeOf('relay');
  try {
    const svc = initSvc(home);
    const prep = svc.relayPrepare({
      ...P,
      items: [
        { source_label: 'ai_alpha', raw_text: 'assistant: alpha_merge_memory_token' },
        { source_label: 'ai_beta', raw_text: 'assistant: beta_merge_memory_token' },
      ],
      briefs: [{ taskBrief: 'downstream worker' }],
    });
    const proof = svc.issueConfirmationProofForTrustedChannel(
      reconcileAuthorizationContent(prep.signing_content, undefined, undefined),
      'accept_import',
      'local_cli',
    );
    const out = svc.relayCommit({
      ...P,
      packEnvelopeId: prep.pack.envelope_id as string,
      sourceStreamIds: prep.source_stream_ids,
      receiptRawText: prep.receipt_draft,
      confirmationProof: proof,
      briefs: [{ taskBrief: 'downstream worker' }],
    });
    const worker = (out.fanout!.workers as Array<{ worker_prompt?: string }>)[0];
    assert.ok(worker.worker_prompt?.includes('alpha_merge_memory_token'), 'relay worker must inherit alpha source memory');
    assert.ok(worker.worker_prompt?.includes('beta_merge_memory_token'), 'relay worker must inherit beta source memory');
    assert.ok(worker.worker_prompt?.includes('merge input'), 'merge-input memory must be labelled as such');
    assert.ok(worker.worker_prompt?.includes('sibling worker task briefs/results are not included automatically'));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('tight host budget folds older memory chunks before trimming newest inherited memory', () => {
  const home = homeOf('budget');
  try {
    const svc = initSvc(home);
    for (let i = 0; i <= 7; i++) {
      svc.ingestReply({
        ...P,
        streamId: 'main',
        rawText: `assistant: budget-memory-${i}-${'z'.repeat(1200)}`,
      });
    }
    const forked = svc.forkDispatch({
      ...P,
      taskBrief: 'budgeted memory inheritance',
      budget: {
        effective_context_budget: 3500,
        per_turn_input_limit: 24000,
        budget_confidence: 'heuristic',
        supports_attachments: true,
      },
    });
    assert.ok(forked.worker_prompt?.includes('FOLDED_FOR_BUDGET'), 'tight budget must leave explicit folded-memory pointers');
    assert.ok(forked.worker_prompt?.includes('budget-memory-7'), 'newest causal memory must be retained preferentially');
    assert.ok(!forked.worker_prompt?.includes('budget-memory-0'), 'oldest memory chunk should fold before newest memory is sacrificed');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

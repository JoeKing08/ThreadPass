import fs from 'node:fs';
import path from 'node:path';

import { HotPathSequencer, type MicroTransition } from '../../core/batch-attestation.js';

/**
 * Hot-path session recovery — the production wiring of the epoch_batch machinery's
 * crash-recovery semantics (xiaob 10r deterministic/hot-path implementation item).
 *
 * A session is process-scoped by design: pending micro-transitions are never durable,
 * because uncovered intermediate states are never recoverable facts — the honest tail
 * loss IS the design. Recovery therefore means exactly one thing: the next session
 * resumes strictly after the end_tick of the latest committed certificate for the
 * scope, so re-produced transitions are regeneration rather than fork. Opening scans
 * the space's committed lineage shards for `core:epoch_batch_certificate` control
 * records carrying the scope.
 */
export function recoverCommittedCheckpointTick(
  committedRoot: string,
  resourceScope: string,
): { end_tick: number; certificate_count: number } {
  let endTick = -1;
  let count = 0;
  if (!fs.existsSync(committedRoot)) return { end_tick: endTick, certificate_count: count };
  for (const lineageDir of fs.readdirSync(committedRoot)) {
    const dir = path.join(committedRoot, lineageDir);
    try {
      if (!fs.statSync(dir).isDirectory()) continue;
    } catch { continue; }
    for (const shard of fs.readdirSync(dir).filter((f) => f.endsWith('.jsonl'))) {
      for (const line of fs.readFileSync(path.join(dir, shard), 'utf8').split(/\r?\n/)) {
        if (!line.trim() || !line.includes('core:epoch_batch_certificate')) continue;
        try {
          const rec = JSON.parse(line) as {
            kind?: string;
            payload?: { type?: string; certificate?: { resource_scope?: string; end_tick?: number } };
          };
          if (rec.kind !== 'control' || rec.payload?.type !== 'core:epoch_batch_certificate') continue;
          const cert = rec.payload.certificate;
          if (cert?.resource_scope !== resourceScope || typeof cert.end_tick !== 'number') continue;
          count += 1;
          if (cert.end_tick > endTick) endTick = cert.end_tick;
        } catch { /* malformed lines are fsck's domain */ }
      }
    }
  }
  return { end_tick: endTick, certificate_count: count };
}

/**
 * Opens a sequencer resumed after the latest committed checkpoint for the scope.
 * Any micro-transitions produced but never checkpointed before the previous process
 * ended are honestly gone — they were never recoverable facts; re-production below
 * the resumed waterline is rejected as a sequencing fault exactly because regeneration
 * must restart above the committed checkpoint.
 */
export function openResumedSequencer(params: {
  committedRoot: string;
  trustDomainId: string;
  resourceScope: string;
}): { sequencer: HotPathSequencer; resumed_from_tick: number; certificate_count: number } {
  const recovered = recoverCommittedCheckpointTick(params.committedRoot, params.resourceScope);
  const sequencer = new HotPathSequencer(params.trustDomainId, params.resourceScope);
  if (recovered.end_tick >= 0) {
    sequencer.resumeFromCommittedCheckpoint(recovered.end_tick);
  }
  return { sequencer, resumed_from_tick: recovered.end_tick, certificate_count: recovered.certificate_count };
}

export type { MicroTransition };

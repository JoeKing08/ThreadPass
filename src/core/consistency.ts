import type {
  ConsistencyPolicy,
  CoreControlPayload,
  CoreJournalEventType,
  OperationPolicy,
} from './types.js';

const monotonic: OperationPolicy = { policy: 'monotonic', latency: 'sync' };
const humanCertified: OperationPolicy = { policy: 'certified', latency: 'sync', arbiter: 'human' };
const ownerCertified: OperationPolicy = { policy: 'certified', latency: 'sync', arbiter: 'owner_lease' };

/**
 * Consistency policy of every Coordinator Journal event type (baseline §0.1.2).
 * `Record<CoreJournalEventType, …>` keeps the table exhaustive at compile time.
 */
export const JOURNAL_EVENT_POLICIES: Readonly<Record<CoreJournalEventType, OperationPolicy>> = {
  'core:coordinator_designated': { policy: 'certified', latency: 'sync', arbiter: 'deterministic_rule' },
  'core:dispatch_committed': { policy: 'escrow', latency: 'sync', arbiter: 'owner_lease' },
  'core:grant_issued': ownerCertified,
  'core:grant_revoked': monotonic,
  'core:result_receipt_recorded': monotonic,
  'core:result_accepted': humanCertified,
  'core:result_rejected': humanCertified,
  'core:branch_abandoned': humanCertified,
  'core:recovery_recorded': monotonic,
  'core:adoption_committed': { policy: 'provisional', latency: 'sync', arbiter: 'human' },
  'core:reconciliation_committed': humanCertified,
  'core:baton_handoff': monotonic,
  'core:notify_receipt_ref': monotonic,
  'core:session_lifecycle_ref': monotonic,
};

/** Consistency policy of every stream control payload type (baseline §0.1.2). */
export const CONTROL_PAYLOAD_POLICIES: Readonly<Record<CoreControlPayload['type'], OperationPolicy>> = {
  'core:anchor': ownerCertified,
  'core:blob_manifest': monotonic,
  'core:input_dependency_manifest': monotonic,
  'core:provenance_ref': monotonic,
  'core:adopted_source_manifest': monotonic,
  'core:dispatch_recovery_capsule': monotonic,
  'core:reconciliation_record': humanCertified,
  'core:notify_receipt': monotonic,
  'core:session_lifecycle': monotonic,
  'core:recovery_record': monotonic,
  'core:durability_evidence': monotonic,
  'core:baton_handoff': monotonic,
  'core:unknown': monotonic,
};

export class UndeclaredOperationPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UndeclaredOperationPolicyError';
  }
}

/** Core-owned static policy lookup; application record policies must be read from RecordTypeRegistry. */
export function coreOperationPolicy(domain: 'journal' | 'control', type: string): OperationPolicy {
  const table: Readonly<Record<string, OperationPolicy>> =
    domain === 'journal' ? JOURNAL_EVENT_POLICIES : CONTROL_PAYLOAD_POLICIES;
  if (!Object.hasOwn(table, type)) {
    throw new UndeclaredOperationPolicyError(
      `${domain} operation type ${JSON.stringify(type)} has no declared consistency policy`,
    );
  }
  return table[type];
}

export function isPolicy(p: OperationPolicy, policy: ConsistencyPolicy): boolean {
  return p.policy === policy;
}

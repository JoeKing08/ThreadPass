import type {
  ConsistencyPolicy,
  ControlPayload,
  JournalEventType,
  OperationPolicy,
} from './types.js';

const monotonic: OperationPolicy = { policy: 'monotonic', latency: 'sync' };
const humanCertified: OperationPolicy = { policy: 'certified', latency: 'sync', arbiter: 'human' };
const ownerCertified: OperationPolicy = { policy: 'certified', latency: 'sync', arbiter: 'owner_lease' };

/**
 * Consistency policy of every Coordinator Journal event type (baseline §0.1.2).
 * `Record<JournalEventType, …>` keeps the table exhaustive at compile time.
 */
export const JOURNAL_EVENT_POLICIES: Readonly<Record<JournalEventType, OperationPolicy>> = {
  main_designated: { policy: 'certified', latency: 'sync', arbiter: 'deterministic_rule' },
  dispatch_committed: { policy: 'escrow', latency: 'sync', arbiter: 'owner_lease' },
  grant_issued: ownerCertified,
  grant_revoked: monotonic,
  result_receipt_recorded: monotonic,
  result_accepted: humanCertified,
  result_rejected: humanCertified,
  branch_abandoned: humanCertified,
  recovery_recorded: monotonic,
  adoption_committed: { policy: 'provisional', latency: 'sync', arbiter: 'human' },
  reconciliation_committed: humanCertified,
  baton_handoff: monotonic,
  notify_receipt_ref: monotonic,
  session_lifecycle_ref: monotonic,
};

/** Consistency policy of every stream control payload type (baseline §0.1.2). */
export const CONTROL_PAYLOAD_POLICIES: Readonly<Record<ControlPayload['type'], OperationPolicy>> = {
  anchor: ownerCertified,
  blob_manifest: monotonic,
  workspace_manifest: monotonic,
  input_dependency_manifest: monotonic,
  provenance_ref: monotonic,
  adopted_source_manifest: monotonic,
  dispatch_recovery_capsule: monotonic,
  reconciliation_record: humanCertified,
  notify_receipt: monotonic,
  session_lifecycle: monotonic,
  recovery_record: monotonic,
  baton_handoff: monotonic,
  host_binding: ownerCertified,
  transcript_locator: monotonic,
  host_window_migration: { ...humanCertified, requires_certificate: true },
  unknown: monotonic,
};

export class UndeclaredOperationPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UndeclaredOperationPolicyError';
  }
}

export function operationPolicy(domain: 'journal' | 'control', type: string): OperationPolicy {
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

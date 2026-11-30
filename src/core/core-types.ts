import { CONTROL_PAYLOAD_POLICIES, JOURNAL_EVENT_POLICIES } from './consistency.js';
import type { RecordTypeDefinition } from './registry.js';
import type { ConfirmationProof, CoreControlPayload, CoreJournalEventType } from './types.js';

const operationConfirmationEvidence = (data: { operation_confirmation_proof?: ConfirmationProof }) =>
  data.operation_confirmation_proof ? [data.operation_confirmation_proof] : [];

/** Control types the Core itself interprets (anchors, merge receipts, mailbox, provenance, recovery). */
const CORE_CONTROL_TYPES: readonly CoreControlPayload['type'][] = [
  'core:anchor',
  'core:blob_manifest',
  'core:input_dependency_manifest',
  'core:provenance_ref',
  'core:adopted_source_manifest',
  'core:dispatch_recovery_capsule',
  'core:reconciliation_record',
  'core:notify_receipt',
  'core:session_lifecycle',
  'core:recovery_record',
  'core:baton_handoff',
  'core:unknown',
];

export function coreRecordTypes(): RecordTypeDefinition[] {
  return [
    ...(Object.keys(JOURNAL_EVENT_POLICIES) as CoreJournalEventType[]).map(
      (type): RecordTypeDefinition => ({
        domain: 'journal',
        type,
        namespace: 'core',
        contract_version: 'core.record.1',
        policy: JOURNAL_EVENT_POLICIES[type],
        evidence: operationConfirmationEvidence,
      }),
    ),
    ...CORE_CONTROL_TYPES.map(
      (type): RecordTypeDefinition => ({
        domain: 'control',
        type,
        namespace: 'core',
        contract_version: 'core.record.1',
        policy: CONTROL_PAYLOAD_POLICIES[type],
        ...(type === 'core:reconciliation_record'
          ? {
              evidence: (payload: { record?: { confirmation_proof?: ConfirmationProof } }) =>
                payload.record?.confirmation_proof ? [payload.record.confirmation_proof] : [],
            }
          : {}),
        ...(type === 'core:dispatch_recovery_capsule'
          ? {
              requiredBlobRefs: (payload: { capsule?: { coordinator_snapshot_ref?: string } }) =>
                payload.capsule?.coordinator_snapshot_ref ? [payload.capsule.coordinator_snapshot_ref] : [],
            }
          : {}),
        ...(type === 'core:adopted_source_manifest'
          ? {
              requiredBlobRefs: (payload: { manifest?: { sources?: Array<{ snapshot_blob_ref?: string }> } }) =>
                (payload.manifest?.sources ?? [])
                  .map((src) => src.snapshot_blob_ref)
                  .filter((ref): ref is string => Boolean(ref)),
            }
          : {}),
      }),
    ),
    {
      domain: 'event',
      type: 'core:cross_stream_message',
      namespace: 'core',
      contract_version: 'core.record.1',
      policy: { policy: 'monotonic', latency: 'sync' },
      sanitize: (p: { text?: string }, scrub: (s: string) => string) => ({
        ...p,
        text: p.text ? scrub(p.text) : undefined,
      }),
    },
  ];
}

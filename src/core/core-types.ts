import { CONTROL_PAYLOAD_POLICIES, JOURNAL_EVENT_POLICIES } from './consistency.js';
import type { RecordTypeDefinition } from './registry.js';
import type { CoreControlPayload, JournalEventType } from './types.js';

/** Control types the Core itself interprets (anchors, merge receipts, mailbox, provenance, recovery). */
const CORE_CONTROL_TYPES: readonly CoreControlPayload['type'][] = [
  'anchor',
  'blob_manifest',
  'input_dependency_manifest',
  'provenance_ref',
  'adopted_source_manifest',
  'dispatch_recovery_capsule',
  'reconciliation_record',
  'notify_receipt',
  'session_lifecycle',
  'recovery_record',
  'baton_handoff',
  'unknown',
];

export function coreRecordTypes(): RecordTypeDefinition[] {
  return [
    ...(Object.keys(JOURNAL_EVENT_POLICIES) as JournalEventType[]).map(
      (type): RecordTypeDefinition => ({
        domain: 'journal',
        type,
        namespace: 'core',
        policy: JOURNAL_EVENT_POLICIES[type],
      }),
    ),
    ...CORE_CONTROL_TYPES.map(
      (type): RecordTypeDefinition => ({
        domain: 'control',
        type,
        namespace: 'core',
        policy: CONTROL_PAYLOAD_POLICIES[type],
      }),
    ),
    {
      domain: 'event',
      type: 'cross_stream_message',
      namespace: 'core',
      policy: { policy: 'monotonic', latency: 'sync' },
      sanitize: (p: { text?: string }, scrub: (s: string) => string) => ({
        ...p,
        text: p.text ? scrub(p.text) : undefined,
      }),
    },
  ];
}

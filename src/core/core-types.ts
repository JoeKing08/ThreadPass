import { canonicalJson } from './canonical.js';
import { CONTROL_PAYLOAD_POLICIES, JOURNAL_EVENT_POLICIES } from './consistency.js';
import { CommitConflictError } from './errors.js';
import { projectLifecycle } from './state-machine.js';
import type { RecordTypeDefinition } from './registry.js';
import { HIGHEST_TIERS, type ConfirmationProof, type CoreControlPayload, type CoreJournalEventType, type LifecycleObservation } from './types.js';

export const CORE_LIFECYCLE_OBSERVATIONS_PROJECTION = 'core.lifecycle_observations';
export const CORE_LIFECYCLE_PROJECTION = 'core.lifecycle';
export const CORE_DURABILITY_EVIDENCE_PROJECTION = 'core.durability_evidence';

const sanitizeJsonValue = (value: unknown, scrub: (s: string) => string): unknown => {
  if (typeof value === 'string') return scrub(value);
  if (Array.isArray(value)) return value.map((item) => sanitizeJsonValue(item, scrub));
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(([key, item]) => [key, sanitizeJsonValue(item, scrub)]),
    );
  }
  return value;
};

const operationConfirmationEvidence = (data: { operation_confirmation_proof?: ConfirmationProof }) =>
  data.operation_confirmation_proof ? [data.operation_confirmation_proof] : [];

/** Control types the Core itself interprets (anchors, merge receipts, mailbox, provenance, recovery). */
const CORE_CONTROL_TYPES: readonly CoreControlPayload['type'][] = [
  'core:anchor',
  'core:blob_manifest',
  'core:input_dependency_manifest',
  'core:provenance_ref',
  'core:dispatch_recovery_capsule',
  'core:notify_receipt',
  'core:session_lifecycle',
  'core:recovery_record',
  'core:durability_evidence',
  'core:epoch_batch_certificate',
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
        // §0.1.2.6 audit: Local-Offline records are covered by signed commit-intent proofs at
        // commit granularity (txnengine signCommitIntentProof), SQLite runs PRAGMA synchronous=FULL,
        // and certified conflicts are quarantined with conflict participants preserved — highest tier.
        // The durability claim is platform-conditioned: on POSIX the commit point is
        // rename + parent-directory fsync; on Windows the Node fs API cannot fsync directory handles,
        // so power loss may drop the committed artifact's directory entry — fsck detects this
        // as incomplete (never silent corruption), but crash-proofing parity is a Gap-3 ledger item.
        tiers: { ...HIGHEST_TIERS },
        evidence: operationConfirmationEvidence,
        ...(JOURNAL_EVENT_POLICIES[type].arbiter === 'external_authority'
          ? {
              verifyCertificate: (payload: { operation_confirmation_proof?: ConfirmationProof }) => {
                // External-authority certification: the commit-time proof machinery verifies
                // the signature, nonce, and content binding on extracted evidence; this verifier
                // enforces that the required confirmation proof is present.
                if (!payload?.operation_confirmation_proof) {
                  throw new CommitConflictError(
                    `${type} is certified by external_authority but carries no operation_confirmation_proof`,
                  );
                }
              },
            }
          : {}),
      }),
    ),
    ...CORE_CONTROL_TYPES.map(
      (type): RecordTypeDefinition => ({
        domain: 'control',
        type,
        namespace: 'core',
        contract_version: type === 'core:session_lifecycle' ? 'core.record.2' : 'core.record.1',
        policy: CONTROL_PAYLOAD_POLICIES[type],
        tiers: { ...HIGHEST_TIERS },
        ...(type === 'core:dispatch_recovery_capsule'
          ? {
              requiredBlobRefs: (payload: { capsule?: { coordinator_snapshot_ref?: string } }) =>
                payload.capsule?.coordinator_snapshot_ref ? [payload.capsule.coordinator_snapshot_ref] : [],
            }
          : {}),
        ...(type === 'core:epoch_batch_certificate'
          ? {
              // xiaoc 5r-r2 probe: the certificate's coverage claim is only as good as its
              // audit trail — a dangling proof_blob_ref means the evidence object does not
              // exist anywhere, yet the grading scan granted coverage credit regardless.
              requiredBlobRefs: (payload: { certificate?: { proof_blob_ref?: string } }) =>
                typeof payload.certificate?.proof_blob_ref === 'string' ? [payload.certificate.proof_blob_ref] : [],
              validate: (payload: { certificate?: Record<string, unknown> }) => {
                const c = payload.certificate;
                const hex64 = (v: unknown) => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
                if (!c ||
                  c.certificate_kind !== 'epoch_batch_certificate' ||
                  typeof c.trust_domain_id !== 'string' || !c.trust_domain_id.trim() ||
                  typeof c.resource_scope !== 'string' || !c.resource_scope.trim() ||
                  typeof c.proof_algorithm !== 'string' || !c.proof_algorithm.trim() ||
                  !hex64(c.proof_blob_ref) ||
                  !Number.isSafeInteger(c.start_tick) || !Number.isSafeInteger(c.end_tick) ||
                  (c.end_tick as number) < (c.start_tick as number) ||
                  !Array.isArray(c.covered_record_ids) || c.covered_record_ids.length === 0 ||
                  (c.covered_record_ids as unknown[]).some((id) => typeof id !== 'string' || !(id as string).trim())
                ) {
                  throw new Error('core:epoch_batch_certificate requires a structurally valid EpochBatchCertificate');
                }
              },
            }
          : {}),
        ...(type === 'core:durability_evidence'
          ? {
              sanitize: (payload: { evidence: Record<string, unknown> }, scrub: (s: string) => string) => ({
                ...payload,
                evidence: sanitizeJsonValue(payload.evidence, scrub),
              }),
              validate: (payload: { evidence?: Record<string, unknown> }) => {
                const e = payload.evidence;
                const hex64 = (v: unknown) => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
                if (!e ||
                  typeof e.evidence_id !== 'string' || !e.evidence_id.trim() ||
                  typeof e.evidence_version !== 'string' || !e.evidence_version.trim() ||
                  typeof e.namespace_id !== 'string' || !e.namespace_id.trim() ||
                  typeof e.space_id !== 'string' || !e.space_id.trim() ||
                  !hex64(e.source_txn_closure_digest) ||
                  typeof e.replica_identity !== 'string' || !e.replica_identity.trim() ||
                  typeof e.replica_channel !== 'string' || !e.replica_channel.trim() ||
                  !hex64(e.copied_object_manifest_sha256) ||
                  !hex64(e.receiver_fsck_report_sha256) ||
                  typeof e.verified_by_device_id !== 'string' || !e.verified_by_device_id.trim() ||
                  typeof e.verified_at !== 'string' || !e.verified_at.trim() || Number.isNaN(Date.parse(e.verified_at)) ||
                  typeof e.valid_until !== 'string' || !e.valid_until.trim() || Number.isNaN(Date.parse(e.valid_until)) ||
                  !Array.isArray(e.gaps) || e.gaps.some((g) => typeof g !== 'string') ||
                  typeof e.signature_b64 !== 'string' || !e.signature_b64.trim() ||
                  (e.profile_evidence !== undefined && (typeof e.profile_evidence !== 'object' || e.profile_evidence === null || Array.isArray(e.profile_evidence)))
                ) {
                  throw new Error('core:durability_evidence requires a structurally valid DurabilityEvidence');
                }
              },
              project: (payload: { evidence: { evidence_id: string } }, ctx: {
                store: { put(projection: string, key: string, value: unknown): void };
              }) => {
                ctx.store.put(CORE_DURABILITY_EVIDENCE_PROJECTION, payload.evidence.evidence_id, payload.evidence);
              },
            }
          : {}),
        ...(type === 'core:session_lifecycle'
          ? {
              sanitize: (payload: { observation: LifecycleObservation }, scrub: (s: string) => string) => ({
                ...payload,
                observation: {
                  ...payload.observation,
                  source: scrub(payload.observation.source),
                  ...(payload.observation.evidence
                    ? { evidence: sanitizeJsonValue(payload.observation.evidence, scrub) as Record<string, unknown> }
                    : {}),
                },
              }),
              validate: (payload: { observation?: Partial<LifecycleObservation> }) => {
                const obs = payload.observation;
                if (
                  !obs ||
                  typeof obs.observation_id !== 'string' ||
                  !obs.observation_id.trim() ||
                  typeof obs.target_lineage_id !== 'string' ||
                  !obs.target_lineage_id.trim() ||
                  !['active', 'suspected_unavailable', 'unavailable', 'recovered'].includes(String(obs.state)) ||
                  typeof obs.source !== 'string' ||
                  !obs.source.trim() ||
                  !Array.isArray(obs.causal_predecessors) ||
                  obs.causal_predecessors.some((p) => typeof p !== 'string' || !p.trim()) ||
                  typeof obs.observed_at !== 'string' ||
                  !obs.observed_at.trim() ||
                  (obs.evidence !== undefined &&
                    (typeof obs.evidence !== 'object' || obs.evidence === null || Array.isArray(obs.evidence)))
                ) {
                  throw new Error('core:session_lifecycle requires a structurally valid LifecycleObservation');
                }
              },
              project: (payload: { observation: LifecycleObservation }, ctx: {
                txn_id: string;
                recorded_at: string;
                store: {
                  get<T>(projection: string, key: string): T | undefined;
                  list<T>(projection: string): Array<{ key: string; value: T }>;
                  put(projection: string, key: string, value: unknown): void;
                };
              }) => {
                const obs = payload.observation;
                const existing = ctx.store.get<LifecycleObservation>(
                  CORE_LIFECYCLE_OBSERVATIONS_PROJECTION,
                  obs.observation_id,
                );
                if (existing && canonicalJson(existing) !== canonicalJson(obs)) {
                  throw new CommitConflictError(
                    `conflicting lifecycle observation payload for ${obs.observation_id}`,
                  );
                }
                ctx.store.put(CORE_LIFECYCLE_OBSERVATIONS_PROJECTION, obs.observation_id, obs);
                const observations = ctx.store
                  .list<LifecycleObservation>(CORE_LIFECYCLE_OBSERVATIONS_PROJECTION)
                  .map((row) => row.value)
                  .filter((row) => row.target_lineage_id === obs.target_lineage_id);
                ctx.store.put(CORE_LIFECYCLE_PROJECTION, obs.target_lineage_id, {
                  target_lineage_id: obs.target_lineage_id,
                  state: projectLifecycle(observations),
                  observation_ids: observations.map((row) => row.observation_id).sort(),
                });
              },
            }
          : {}),
      }),
    ),
    {
      domain: 'event',
      type: 'core:cross_stream_message',
      namespace: 'core',
      contract_version: 'core.record.1',
      // Baseline §0.1.2.6 pt.3a audit backfill — same signed-commit / sync-full / quarantine
      // guarantees as every other core type.
      tiers: { ...HIGHEST_TIERS },
      policy: { policy: 'monotonic', latency: 'sync' },
      sanitize: (p: { text?: string }, scrub: (s: string) => string) => ({
        ...p,
        text: p.text ? scrub(p.text) : undefined,
      }),
    },
  ];
}

import { coreRecordTypes } from '../../../../src/core/core-types.js';
import { CommitConflictError } from '../../../../src/core/errors.js';
import { type RecordTypeDefinition, RecordTypeRegistry } from '../../../../src/core/registry.js';
import { canonicalJson, newId } from '../../../../src/core/canonical.js';
import { HIGHEST_TIERS, SCHEMA_VERSION, type ArbitrationCertificate, type ConfirmationProof, type OperationPolicy } from '../../../../src/core/types.js';
import type { ThreadPassControlPayload, ThreadPassControlRecord, ThreadPassEventPayload } from './types.js';
import { redactRemoteUrlCredentials } from './redaction.js';
import { sanitizeWorkspaceManifest } from './shell/workspace.js';
import type { LineageIndexExporter, LocalOfflineEngine } from '../../../../src/profile/local-offline/txn-engine.js';
import {
  listTranscriptLocators,
  projectHostBinding,
  projectHostWindowMigration,
  projectTranscriptLocator,
} from './projections.js';

const monotonic: OperationPolicy = { policy: 'monotonic', latency: 'sync' };
const ownerCertified: OperationPolicy = { policy: 'certified', latency: 'sync', arbiter: 'owner_lease' };
const humanCertified: OperationPolicy = { policy: 'certified', latency: 'sync', arbiter: 'human' };

export const THREADPASS_CONTROL_POLICIES = {
  'threadpass:workspace_manifest': monotonic,
  'threadpass:host_binding': ownerCertified,
  'threadpass:transcript_locator': monotonic,
  'threadpass:host_window_migration': { ...humanCertified, requires_certificate: true },
  'threadpass:native_write_audit': monotonic,
  'threadpass:adopted_source_manifest': monotonic,
  'threadpass:reconciliation_record': humanCertified,
  'threadpass:baton_handoff': monotonic,
} as const satisfies Record<string, OperationPolicy>;

export const THREADPASS_JOURNAL_POLICIES = {
  'threadpass:adoption_committed': { policy: 'provisional', latency: 'sync', arbiter: 'human' },
  'threadpass:reconciliation_committed': humanCertified,
  'threadpass:baton_handoff': monotonic,
} as const satisfies Record<string, OperationPolicy>;

type ThpControlType = keyof typeof THREADPASS_CONTROL_POLICIES;
type Ctrl<T extends ThpControlType> = Extract<ThreadPassControlPayload, { type: T }>;
type Ev<T extends ThreadPassEventPayload['type']> = Extract<ThreadPassEventPayload, { type: T }>;
const opt = (s: string | undefined, scrub: (s: string) => string) => (s ? scrub(s) : undefined);

function assertRecordShape(payload: unknown, type: string, required: Record<string, 'string' | 'number' | 'boolean' | 'object'>): void {
  if (!payload || typeof payload !== 'object') throw new Error(`${type} payload must be an object`);
  for (const [field, kind] of Object.entries(required)) {
    const value = (payload as Record<string, unknown>)[field];
    if (typeof value !== kind || (kind === 'string' && !(value as string).trim())) {
      throw new Error(`${type}.${field} must be a non-empty ${kind}`);
    }
  }
}

const validateEvent = (type: string, required: Record<string, 'string' | 'number' | 'boolean' | 'object'>) =>
  (payload: { type: string }) => {
    if (payload.type !== type) throw new Error(`event payload type must be ${type}`);
    assertRecordShape(payload, type, required);
  };

const validateControl = (type: string, required: Record<string, 'string' | 'number' | 'boolean' | 'object'>) =>
  (payload: { type: string }) => {
    if (payload.type !== type) throw new Error(`control payload type must be ${type}`);
    assertRecordShape(payload, type, required);
  };

const control = <T extends ThpControlType>(
  type: T,
  def: Omit<RecordTypeDefinition<Ctrl<T>>, 'domain' | 'type' | 'namespace' | 'policy' | 'contract_version'>,
): RecordTypeDefinition<Ctrl<T>> => ({
  domain: 'control',
  type,
  namespace: 'threadpass',
  contract_version: 'threadpass.record.1',
  policy: THREADPASS_CONTROL_POLICIES[type],
  // §0.1.2.6 audit: same basis as core types — signed commit-intent at commit granularity,
  // SQLite synchronous=FULL, conflicts quarantined with participants preserved.
  // Platform-conditioned durability: see the audit caveat in core-types.ts (Windows commit
  // point lacks a directory fsync equivalent; detection is fail-closed, parity is Gap-3).
  tiers: { ...HIGHEST_TIERS },
  ...def,
});

const event = <T extends ThreadPassEventPayload['type']>(
  type: T,
  sanitize: RecordTypeDefinition<Ev<T>>['sanitize'],
  validate: RecordTypeDefinition<Ev<T>>['validate'],
): RecordTypeDefinition<Ev<T>> => ({ domain: 'event', type, namespace: 'threadpass', contract_version: 'threadpass.record.1', policy: monotonic, sanitize, validate, tiers: { ...HIGHEST_TIERS } });

/** ThreadPass session-continuity record types (baseline §0.1.3 application registration). */
export const THREADPASS_RECORD_TYPES: readonly RecordTypeDefinition[] = [
  event(
    'threadpass:human_message',
    (p, scrub) => ({ ...p, text: scrub(p.text) }),
    validateEvent('threadpass:human_message', { text: 'string' }),
  ),
  event(
    'threadpass:assistant_part',
    (p, scrub) => ({ ...p, text: opt(p.text, scrub), args_json: opt(p.args_json, scrub) }),
    validateEvent('threadpass:assistant_part', { part_type: 'string' }),
  ),
  event(
    'threadpass:tool_result',
    (p, scrub) => ({ ...p, text: opt(p.text, scrub) }),
    validateEvent('threadpass:tool_result', { call_id: 'string', status: 'string', is_error: 'boolean' }),
  ),
  event(
    'threadpass:coordinator_inject',
    (p, scrub) => ({ ...p, summary_text: scrub(p.summary_text) }),
    validateEvent('threadpass:coordinator_inject', {
      handoff_mode: 'string',
      continuity_level: 'string',
      envelope_hash: 'string',
      summary_text: 'string',
    }),
  ),
  control('threadpass:workspace_manifest', {
    validate: validateControl('threadpass:workspace_manifest', { manifest: 'object' }),
    sanitize: (p, scrub) => ({ ...p, manifest: sanitizeWorkspaceManifest(p.manifest, scrub) }),
  }),
  control('threadpass:transcript_locator', {
    validate: validateControl('threadpass:transcript_locator', { locator: 'object' }),
    sanitize: (p, scrub) => {
      const loc = p.locator;
      return {
        ...p,
        locator: {
          ...loc,
          source_label: scrub(loc.source_label),
          file_path: opt(loc.file_path, scrub),
          account_scope: opt(loc.account_scope, scrub),
          cloud_provider: opt(loc.cloud_provider, scrub),
          host_session_id: opt(loc.host_session_id, scrub),
          remote_uri: loc.remote_uri ? scrub(redactRemoteUrlCredentials(loc.remote_uri)) : undefined,
          uploaded_filename: opt(loc.uploaded_filename, scrub),
          note: opt(loc.note, scrub),
        },
      };
    },
    project: (p, ctx) => projectTranscriptLocator(ctx, p.locator),
  }),
  control('threadpass:host_binding', {
    validate: validateControl('threadpass:host_binding', { host_session_id: 'string', stream_id: 'string' }),
    project: (p, ctx) =>
      projectHostBinding(ctx, {
        host_session_id: p.host_session_id,
        project_id: ctx.namespace_id,
        thread_id: ctx.space_id,
        stream_id: p.stream_id,
        binding_epoch: 0,
        bound_at: ctx.recorded_at,
      }),
  }),
  control('threadpass:native_write_audit', {
    validate: validateControl('threadpass:native_write_audit', { audit: 'object' }),
    sanitize: (p, scrub) => ({
      ...p,
      audit: {
        ...p.audit,
        target_path: scrub(p.audit.target_path),
        backup_path: scrub(p.audit.backup_path),
        ...(p.audit.reason ? { reason: scrub(p.audit.reason) } : {}),
      },
    }),
  }),
  control('threadpass:host_window_migration', {
    validate: validateControl('threadpass:host_window_migration', { migration: 'object' }),
    evidence: (p) => [p.migration.confirmation_proof],
    verifyCertificate: (p, claims) => {
      const m = p.migration;
      const claimed = (resource: string, epoch: number) =>
        claims.some((c) => c.resource_id === resource && c.expected_epoch + 1 === epoch);
      if (
        !claimed(`host_window:${m.stream_id}`, m.host_window_epoch) ||
        !claimed(`host_binding:${m.host_session_id}`, m.binding_epoch) ||
        (m.displaced_stream &&
          !claimed(`host_window:${m.displaced_stream.stream_id}`, m.displaced_stream.host_window_epoch))
      ) {
        throw new CommitConflictError(
          `host_window_migration for stream ${m.stream_id} must claim every epoch it advances (resource_epoch_claims)`,
        );
      }
      const cert = m.certificate;
      if (
        cert?.kind !== 'arbitration_certificate' ||
        cert.arbiter_kind !== THREADPASS_CONTROL_POLICIES['threadpass:host_window_migration'].arbiter ||
        cert.epoch !== m.host_window_epoch ||
        cert.resource_id !== `host_window:${m.stream_id}` ||
        cert.outcome !== 'migrate_active_host_window' ||
        !cert.fact_ids.includes(m.host_session_id) ||
        cert.proof_nonce !== m.confirmation_proof?.nonce ||
        cert.content_sha256 !== m.confirmation_proof?.content_sha256
      ) {
        throw new CommitConflictError(
          `host_window_migration for stream ${m.stream_id} lacks a matching ArbitrationCertificate`,
        );
      }
    },
    project: (p, ctx) => projectHostWindowMigration(ctx, p.migration),
  }),
  control('threadpass:adopted_source_manifest', {
    validate: validateControl('threadpass:adopted_source_manifest', { manifest: 'object' }),
    requiredBlobRefs: (p) =>
      (p.manifest?.sources ?? [])
        .map((src) => src.snapshot_blob_ref)
        .filter((ref): ref is string => Boolean(ref)),
  }),
  control('threadpass:reconciliation_record', {
    validate: validateControl('threadpass:reconciliation_record', { record: 'object' }),
    evidence: (p) => (p.record?.confirmation_proof ? [p.record.confirmation_proof] : []),
    verifyCertificate: (p) => {
      const record = p.record;
      if (!record) throw new CommitConflictError('threadpass:reconciliation_record missing record');
      const confirmedTopics = (record.conflicts ?? [])
        .filter((c) => c.human_confirmed === true)
        .map((c) => c.topic ?? '')
        .sort();
      const cert: ArbitrationCertificate | undefined = record.arbitration_certificate;
      if (!cert) {
        if (confirmedTopics.length > 0) {
          throw new CommitConflictError(
            'threadpass:reconciliation_record marks conflicts human_confirmed without an ArbitrationCertificate',
          );
        }
        return;
      }
      const proof: ConfirmationProof | undefined = record.confirmation_proof;
      const certifiedTopics = Array.isArray(cert.fact_ids) ? [...cert.fact_ids].sort() : [];
      if (
        confirmedTopics.length === 0 ||
        cert.kind !== 'arbitration_certificate' ||
        !Array.isArray(cert.fact_ids) ||
        cert.arbiter_kind !== 'human' ||
        cert.resource_id !== `reconcile:${record.output_lineage_id}` ||
        cert.epoch !== 0 ||
        cert.outcome !== 'conflicts_confirmed' ||
        canonicalJson(certifiedTopics) !== canonicalJson(confirmedTopics) ||
        !proof ||
        cert.proof_nonce !== proof.nonce ||
        cert.content_sha256 !== proof.content_sha256
      ) {
        throw new CommitConflictError(
          `threadpass:reconciliation_record for ${record.output_lineage_id ?? 'unknown stream'} carries a mismatched ArbitrationCertificate`,
        );
      }
    },
  }),
  control('threadpass:baton_handoff', {
    validate: validateControl('threadpass:baton_handoff', { baton: 'object' }),
  }),
  {
    domain: 'journal',
    type: 'threadpass:adoption_committed',
    namespace: 'threadpass',
    contract_version: 'threadpass.record.1',
    policy: THREADPASS_JOURNAL_POLICIES['threadpass:adoption_committed'],
    tiers: { ...HIGHEST_TIERS },
    validate: (data: unknown) => { if (!data || typeof data !== 'object') throw new Error('threadpass:adoption_committed data must be an object'); },
    evidence: (data: { operation_confirmation_proof?: ConfirmationProof }) =>
      data.operation_confirmation_proof ? [data.operation_confirmation_proof] : [],
  },
  {
    domain: 'journal',
    type: 'threadpass:reconciliation_committed',
    namespace: 'threadpass',
    contract_version: 'threadpass.record.1',
    policy: THREADPASS_JOURNAL_POLICIES['threadpass:reconciliation_committed'],
    tiers: { ...HIGHEST_TIERS },
    validate: (data: unknown) => { if (!data || typeof data !== 'object') throw new Error('threadpass:reconciliation_committed data must be an object'); },
    evidence: (data: { operation_confirmation_proof?: ConfirmationProof }) =>
      data.operation_confirmation_proof ? [data.operation_confirmation_proof] : [],
    verifyCertificate: (payload: { operation_confirmation_proof?: ConfirmationProof }) => {
      if (!payload?.operation_confirmation_proof) {
        throw new CommitConflictError(
          'threadpass:reconciliation_committed is human-arbitrated certified but carries no operation_confirmation_proof',
        );
      }
    },
  },
  {
    domain: 'journal',
    type: 'threadpass:baton_handoff',
    namespace: 'threadpass',
    contract_version: 'threadpass.record.1',
    policy: THREADPASS_JOURNAL_POLICIES['threadpass:baton_handoff'],
    tiers: { ...HIGHEST_TIERS },
    validate: (data: unknown) => { if (!data || typeof data !== 'object') throw new Error('threadpass:baton_handoff data must be an object'); },
  },
];

export function threadpassRegistry(): RecordTypeRegistry {
  return new RecordTypeRegistry([...coreRecordTypes(), ...THREADPASS_RECORD_TYPES]);
}

export const THREADPASS_LINEAGE_INDEXES: readonly LineageIndexExporter[] = [
  {
    file_name: 'transcript-index.json',
    build: (projections, machine) => {
      const locators = listTranscriptLocators(projections);
      return { current_machine: machine, total_locators: locators.length, locators };
    },
  },
];

/** Engine options wiring the ThreadPass application into the Local-Offline Profile. */
export function threadpassEngineOptions(
  options: ConstructorParameters<typeof LocalOfflineEngine>[0] = {},
): NonNullable<ConstructorParameters<typeof LocalOfflineEngine>[0]> {
  return { registry: threadpassRegistry(), lineageIndexes: THREADPASS_LINEAGE_INDEXES, ...options };
}

export function hostBindingControl(
  streamId: string,
  hostSessionId: string,
  createdAt: string,
): ThreadPassControlRecord {
  return {
    schema_version: SCHEMA_VERSION,
    kind: 'control',
    control_id: newId('ctrl', 8),
    lineage_id: streamId,
    commit_txn_id: 'pending',
    created_at: createdAt,
    payload: { type: 'threadpass:host_binding', host_session_id: hostSessionId, stream_id: streamId },
  };
}

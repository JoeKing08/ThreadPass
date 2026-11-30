import { CONTROL_PAYLOAD_POLICIES } from '../../core/consistency.js';
import { coreRecordTypes } from '../../core/core-types.js';
import { CommitConflictError } from '../../core/errors.js';
import { type RecordTypeDefinition, RecordTypeRegistry } from '../../core/registry.js';
import { newId } from '../../core/canonical.js';
import { SCHEMA_VERSION, type ControlPayload, type ControlRecord, type EventPayload } from '../../core/types.js';
import { redactRemoteUrlCredentials, sanitizeWorkspaceManifest } from '../../profile/local-offline/redaction.js';
import type { LineageIndexExporter, LocalOfflineEngine } from '../../profile/local-offline/txn-engine.js';
import {
  listTranscriptLocators,
  projectHostBinding,
  projectHostWindowMigration,
  projectTranscriptLocator,
} from './projections.js';

type Ctrl<T extends ControlPayload['type']> = Extract<ControlPayload, { type: T }>;
type Ev<T extends EventPayload['type']> = Extract<EventPayload, { type: T }>;
const monotonic = { policy: 'monotonic', latency: 'sync' } as const;
const opt = (s: string | undefined, scrub: (s: string) => string) => (s ? scrub(s) : undefined);

const control = <T extends ControlPayload['type']>(
  type: T,
  def: Omit<RecordTypeDefinition<Ctrl<T>>, 'domain' | 'type' | 'namespace' | 'policy'>,
): RecordTypeDefinition<Ctrl<T>> => ({
  domain: 'control',
  type,
  namespace: 'threadpass',
  policy: CONTROL_PAYLOAD_POLICIES[type],
  ...def,
});

const event = <T extends EventPayload['type']>(
  type: T,
  sanitize: RecordTypeDefinition<Ev<T>>['sanitize'],
): RecordTypeDefinition<Ev<T>> => ({ domain: 'event', type, namespace: 'threadpass', policy: monotonic, sanitize });

/** ThreadPass session-continuity record types (baseline §0.1.3 application registration). */
export const THREADPASS_RECORD_TYPES: readonly RecordTypeDefinition[] = [
  event('human_message', (p, scrub) => ({ ...p, text: scrub(p.text) })),
  event('assistant_part', (p, scrub) => ({ ...p, text: opt(p.text, scrub), args_json: opt(p.args_json, scrub) })),
  event('tool_result', (p, scrub) => ({ ...p, text: opt(p.text, scrub) })),
  event('coordinator_inject', (p, scrub) => ({ ...p, summary_text: scrub(p.summary_text) })),
  control('workspace_manifest', {
    sanitize: (p, scrub) => ({ ...p, manifest: sanitizeWorkspaceManifest(p.manifest, scrub) }),
  }),
  control('transcript_locator', {
    sanitize: (p, scrub) => {
      const loc = p.locator;
      return {
        ...p,
        locator: {
          ...loc,
          source_label: scrub(loc.source_label),
          file_path: opt(loc.file_path, scrub),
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
  control('host_binding', {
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
  control('host_window_migration', {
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
        cert.arbiter_kind !== CONTROL_PAYLOAD_POLICIES.host_window_migration.arbiter ||
        cert.epoch !== m.host_window_epoch ||
        cert.resource_id !== `host_window:${m.stream_id}` ||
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
): ControlRecord {
  return {
    schema_version: SCHEMA_VERSION,
    kind: 'control',
    control_id: newId('ctrl', 8),
    stream_id: streamId,
    commit_txn_id: 'pending',
    created_at: createdAt,
    payload: { type: 'host_binding', host_session_id: hostSessionId, stream_id: streamId },
  };
}

import { canonicalSha256, sha256Hex } from '../../../../src/core/canonical.js';
import type { ProjectionContext, ProjectionStore } from '../../../../src/core/registry.js';
import { CommitConflictError } from '../../../../src/core/errors.js';
import type { ArbitrationCertificate } from '../../../../src/core/types.js';
import type { HostTranscriptLocator, HostWindowMigrationRecord } from './types.js';

export const HOST_BINDING_PROJECTION = 'threadpass.host_binding';
export const HOST_WINDOW_PROJECTION = 'threadpass.host_window';
export const TRANSCRIPT_LOCATOR_PROJECTION = 'threadpass.transcript_locator';

export interface HostBindingRow {
  host_session_id: string;
  project_id: string;
  thread_id: string;
  stream_id: string;
  binding_epoch: number;
  bound_at: string;
}

export interface HostWindowRow {
  epoch: number;
  /** Empty when the stream's window was taken by a migration and it has no active window. */
  host_session_id: string;
  migrated_at: string;
}

export function lookupHostBinding(store: ProjectionStore, hostSessionId: string): HostBindingRow | null {
  const row = store.get<HostBindingRow>(HOST_BINDING_PROJECTION, hostSessionId) ?? null;
  const unresolvedConflict = store
    .listCertifiedConflicts(HOST_BINDING_PROJECTION)
    .some((c) => c.key === hostSessionId && (!row || c.epoch >= row.binding_epoch));
  if (unresolvedConflict) {
    throw new CommitConflictError(`host_binding projection for ${hostSessionId} is quarantined by an equal-epoch certificate conflict`);
  }
  return row;
}

export function getHostWindow(store: ProjectionStore, streamId: string): HostWindowRow | null {
  const row = store.get<HostWindowRow>(HOST_WINDOW_PROJECTION, streamId) ?? null;
  const unresolvedConflict = store
    .listCertifiedConflicts(HOST_WINDOW_PROJECTION)
    .some((c) => c.key === streamId && (!row || c.epoch >= row.epoch));
  if (unresolvedConflict) {
    throw new CommitConflictError(`host_window projection for ${streamId} is quarantined by an equal-epoch certificate conflict`);
  }
  return row;
}

/** Certified ownership projection: equal-epoch divergent writes quarantine instead of first-write winning. */
export function projectHostBinding(
  ctx: ProjectionContext,
  row: HostBindingRow,
  certificate?: ArbitrationCertificate,
): void {
  ctx.store.putCertified(HOST_BINDING_PROJECTION, row.host_session_id, row, {
    resource_id: `host_binding:${row.host_session_id}`,
    epoch: row.binding_epoch,
    certificate_sha256: certificate
      ? canonicalSha256(certificate)
      : canonicalSha256({ bootstrap: 'threadpass.host_binding', row }),
    outcome: certificate?.outcome ?? 'bootstrap_host_binding',
  });
}

function projectHostWindow(
  ctx: ProjectionContext,
  streamId: string,
  row: HostWindowRow,
  certificate: ArbitrationCertificate,
): void {
  ctx.store.putCertified(HOST_WINDOW_PROJECTION, streamId, row, {
    resource_id: `host_window:${streamId}`,
    epoch: row.epoch,
    certificate_sha256: canonicalSha256(certificate),
    outcome: certificate.outcome,
  });
}

/** Every write is gated on its own epoch, so any replay order rebuilds the same ownership. */
export function projectHostWindowMigration(ctx: ProjectionContext, m: HostWindowMigrationRecord): void {
  projectHostWindow(ctx, m.stream_id, {
    epoch: m.host_window_epoch,
    host_session_id: m.host_session_id,
    migrated_at: m.migrated_at,
  }, m.certificate);
  ctx.store.claimEpoch(`host_window:${m.stream_id}`, m.host_window_epoch);
  if (m.displaced_stream) {
    projectHostWindow(ctx, m.displaced_stream.stream_id, {
      epoch: m.displaced_stream.host_window_epoch,
      host_session_id: '',
      migrated_at: m.migrated_at,
    }, m.certificate);
    ctx.store.claimEpoch(`host_window:${m.displaced_stream.stream_id}`, m.displaced_stream.host_window_epoch);
  }
  projectHostBinding(ctx, {
    host_session_id: m.host_session_id,
    project_id: ctx.namespace_id,
    thread_id: ctx.space_id,
    stream_id: m.stream_id,
    binding_epoch: m.binding_epoch,
    bound_at: m.migrated_at,
  }, m.certificate);
  ctx.store.claimEpoch(`host_binding:${m.host_session_id}`, m.binding_epoch);
}

export function computeTranscriptLocatorKey(loc: HostTranscriptLocator): string {
  const sid = loc.stream_id;
  if (loc.host_kind === 'local_file' && loc.file_path) {
    const normPath = loc.file_path.trim().replace(/\\/g, '/');
    const origin = loc.locator_origin ?? 'operator_verified';
    return sha256Hex(
      `local|${sid}|${origin}|${(loc.machine_device_id ?? '').trim()}|${(loc.machine_hostname ?? '').trim()}|${normPath}`,
    );
  }
  if (loc.host_kind === 'web_uploaded_blob' && loc.uploaded_blob_sha256) {
    return sha256Hex(`blob|${sid}|${loc.uploaded_blob_sha256}`);
  }
  if (loc.host_kind === 'cloud_remote') {
    const origin = loc.locator_origin ?? 'operator_verified';
    const ident = (loc.host_session_id ?? loc.remote_uri ?? loc.stream_id).trim();
    return sha256Hex(`cloud|${sid}|${origin}|${(loc.cloud_provider ?? '').trim()}|${ident}`);
  }
  return sha256Hex(`placeholder|${sid}|${loc.source_label}${loc.session_beacon ? `|${loc.session_beacon}` : ''}`);
}

function recordedMs(loc: HostTranscriptLocator): number {
  return Date.parse(loc.recorded_at);
}

function isNewerOrEqual(a: HostTranscriptLocator, b: HostTranscriptLocator): boolean {
  const aMs = recordedMs(a);
  const bMs = recordedMs(b);
  return Number.isFinite(aMs) && Number.isFinite(bMs) ? aMs >= bMs : a.recorded_at >= b.recorded_at;
}

const ORIGIN_RANK: Record<string, number> = {
  operator_verified: 5,
  system_prompt_provided: 4,
  model_probed: 3,
  model_reported: 2,
  unknown_null: 1,
};

function mergeTranscriptLocators(a: HostTranscriptLocator, b: HostTranscriptLocator): HostTranscriptLocator {
  const newer = isNewerOrEqual(b, a) ? b : a;
  const older = newer === b ? a : b;
  const rank = (o?: HostTranscriptLocator['locator_origin']) => (o ? (ORIGIN_RANK[o] ?? 0) : 0);
  const pick = <K extends keyof HostTranscriptLocator>(k: K) => newer[k] ?? older[k];
  return {
    ...older,
    ...newer,
    locator_origin:
      rank(older.locator_origin) > rank(newer.locator_origin)
        ? older.locator_origin
        : (newer.locator_origin ?? older.locator_origin),
    anchor_id: pick('anchor_id'),
    machine_hostname: pick('machine_hostname'),
    machine_device_id: pick('machine_device_id'),
    machine_fingerprint: pick('machine_fingerprint'),
    recorded_by_hostname: pick('recorded_by_hostname'),
    recorded_by_device_id: pick('recorded_by_device_id'),
    recorded_by_machine_fingerprint: pick('recorded_by_machine_fingerprint'),
    file_path: pick('file_path'),
    session_beacon: pick('session_beacon'),
    account_scope: pick('account_scope'),
    beacon_match_mode: pick('beacon_match_mode'),
    beacon_conflict_status: pick('beacon_conflict_status'),
    cloud_provider: pick('cloud_provider'),
    host_session_id: pick('host_session_id'),
    remote_uri: pick('remote_uri'),
    uploaded_blob_sha256: pick('uploaded_blob_sha256'),
    uploaded_blob_rel: pick('uploaded_blob_rel'),
    uploaded_filename: pick('uploaded_filename'),
    note: pick('note'),
    recorded_at: newer.recorded_at,
  };
}

export function projectTranscriptLocator(ctx: ProjectionContext, loc: HostTranscriptLocator): void {
  const key = computeTranscriptLocatorKey(loc);
  const existing = ctx.store.get<HostTranscriptLocator>(TRANSCRIPT_LOCATOR_PROJECTION, key);
  ctx.store.put(TRANSCRIPT_LOCATOR_PROJECTION, key, existing ? mergeTranscriptLocators(existing, loc) : loc);
}

/** Newest first; ties broken by locator key for determinism. */
export function listTranscriptLocators(store: ProjectionStore): HostTranscriptLocator[] {
  return store
    .list<HostTranscriptLocator>(TRANSCRIPT_LOCATOR_PROJECTION)
    .sort((a, b) => {
      const aMs = recordedMs(a.value);
      const bMs = recordedMs(b.value);
      if (Number.isFinite(aMs) && Number.isFinite(bMs)) {
        if (bMs !== aMs) return bMs - aMs;
      } else {
        const cmp = b.value.recorded_at.localeCompare(a.value.recorded_at);
        if (cmp !== 0) return cmp;
      }
      return a.key.localeCompare(b.key);
    })
    .map((r) => r.value);
}

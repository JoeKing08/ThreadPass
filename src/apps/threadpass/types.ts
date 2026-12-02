import type {
  ArbitrationCertificate,
  ConfirmationProof,
  ControlRecord,
  CoreControlPayload,
  CoreEventPayload,
  EventRecord,
  InvocationRecord,
  LineageAnchor,
} from '../../core/types.js';

export interface ReconcilePackSourceSnapshot {
  lineage_id: string;
  anchor_id: string;
  anchor_sha256: string;
  completeness: string;
}

/** Shell packaging manifest for a reconcile payload; transport metadata, not a Core consensus type. */
export interface ReconcilePackManifest {
  schema_version: string;
  envelope_id: string;
  namespace_id: string;
  space_id: string;
  coordinator_lineage_id: string;
  coordinator_base_anchor_id: string | null;
  sources: ReconcilePackSourceSnapshot[];
  payload_manifest_hash: string;
  pack_manifest_hash: string;
  created_at: string;
}

export type ContinuityLevel =
  | 'Native Resume'
  | 'Prompt Reconstruction'
  | 'Evidence Recovery';

export type HandoffMode = 'model_authored' | 'evidence_based';

export type WorkspaceKind = 'git_repo' | 'plain_dir' | 'none';

export interface WorkspaceManifest {
  schema_version: string;
  workspace_id: string;
  workspace_kind: WorkspaceKind;
  vcs: 'git' | 'none';
  root_hint?: string;
  remote_url?: string;
  branch?: string;
  head_commit?: string;
  dirty_files: string[];
  untracked_files: string[];
  status_hash: string;
  completeness: 'complete' | 'partial' | 'unobservable';
  blind_spots: string[];
  snapshot_blob_ref?: string;
}

export type HostTranscriptKind =
  | 'local_file'
  | 'web_uploaded_blob'
  | 'cloud_remote'
  | 'placeholder_unavailable';

export type HostTranscriptSourceOrigin =
  | 'operator_verified'
  | 'system_prompt_provided'
  | 'model_probed'
  | 'unknown_null'
  | 'model_reported';

export interface HostTranscriptLocator {
  locator_id: string;
  stream_id: string;
  anchor_id?: string;
  source_label: string;
  host_kind: HostTranscriptKind;
  locator_origin?: HostTranscriptSourceOrigin;
  machine_hostname?: string;
  machine_device_id?: string;
  machine_fingerprint?: string;
  recorded_by_hostname?: string;
  recorded_by_device_id?: string;
  recorded_by_machine_fingerprint?: string;
  file_path?: string;
  /** Stable host-session identity (hash of transcript prefix through the locate marker). */
  session_file_id?: string;
  locate_marker?: string;
  file_sha256?: string;
  file_size?: number;
  file_mtime?: string;
  cloud_provider?: string;
  host_session_id?: string;
  remote_uri?: string;
  uploaded_blob_sha256?: string;
  uploaded_blob_rel?: string;
  uploaded_filename?: string;
  note?: string;
  recorded_at: string;
}

export interface NativeWriteAuditRecord {
  stream_id: string;
  anchor_id: string;
  target_path: string;
  pre_write_sha256: string;
  post_write_sha256?: string;
  backup_path: string;
  outcome: 'written' | 'aborted' | 'rolled_back' | 'native_write_unknown';
  reason?: string;
  host_version_fingerprint: string;
  proof_nonce?: string;
  written_at: string;
}

export interface HostWindowMigrationRecord {
  stream_id: string;
  host_session_id: string;
  host_window_epoch: number;
  previous_host_session_id?: string;
  /** Per-host-session monotonic ownership generation; the highest certified one owns the session. */
  binding_epoch: number;
  /** Stream whose active window is taken by this migration; fenced at the given epoch with no window. */
  displaced_stream?: { stream_id: string; host_window_epoch: number };
  confirmation_proof: ConfirmationProof;
  certificate: ArbitrationCertificate;
  migrated_at: string;
}

export type ThreadPassEventPayload =
  | CoreEventPayload
  | {
      type: 'threadpass:human_message';
      text: string;
      attachments?: string[];
    }
  | {
      type: 'threadpass:assistant_part';
      part_type: 'thinking' | 'text' | 'tool_call';
      text?: string;
      opaque_signature?: string;
      call_id?: string;
      tool_name?: string;
      args_json?: string;
      redacted?: boolean;
    }
  | {
      type: 'threadpass:tool_result';
      call_id: string;
      status: 'succeeded' | 'failed' | 'partial' | 'interrupted';
      is_error: boolean;
      text?: string;
      blob_ref?: string;
    }
  | {
      type: 'threadpass:coordinator_inject';
      handoff_mode: HandoffMode;
      continuity_level: ContinuityLevel;
      envelope_hash: string;
      summary_text: string;
      conflict_manifest_ref?: string;
    };

export type ThreadPassControlPayload =
  | CoreControlPayload
  | { type: 'threadpass:workspace_manifest'; manifest: WorkspaceManifest }
  | { type: 'threadpass:host_binding'; host_session_id: string; stream_id: string }
  | { type: 'threadpass:transcript_locator'; locator: HostTranscriptLocator }
  | { type: 'threadpass:host_window_migration'; migration: HostWindowMigrationRecord }
  | { type: 'threadpass:native_write_audit'; audit: NativeWriteAuditRecord };

/**
 * ThreadPass narrows the core record's opaque `trust_tier` string back to its own
 * application vocabulary. The wire format is unchanged (a string either way);
 * this is purely the application-layer interpretation boundary.
 */
export type ThreadPassEventRecord = Omit<EventRecord<ThreadPassEventPayload>, 'trust_tier'> & {
  trust_tier: import('./shell/core-vocabulary.js').TrustTier;
};
export type ThreadPassControlRecord = ControlRecord<ThreadPassControlPayload>;
export type ThreadPassShardLine = ThreadPassEventRecord | InvocationRecord | ThreadPassControlRecord;
export type ThreadPassAnchor = LineageAnchor<WorkspaceManifest>;

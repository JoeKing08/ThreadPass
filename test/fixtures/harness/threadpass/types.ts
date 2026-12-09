import type {
  ArbitrationCertificate,
  ConfirmationProof,
  ControlRecord,
  CoreControlPayload,
  CoreEventPayload,
  EventRecord,
  InvocationRecord,
  LineageAnchor,
} from '../../../../src/core/types.js';

export interface AdoptedSourceItem {
  source_kind: string;
  source_namespace_id: string;
  source_space_id: string;
  source_lineage_id: string;
  source_anchor_id: string;
  ancestor_ids: string[];
  snapshot_blob_ref: string;
  manifest_sha256: string;
  completeness: 'complete' | 'partial' | 'unknown';
  trust_tier: string;
}

export interface AdoptedSourceManifest {
  adopted_manifest_id: string;
  sources: AdoptedSourceItem[];
}

export interface ReconciliationConflict {
  topic: string;
  kind: 'causal' | 'structural' | 'semantic' | 'unknown';
  positions: string[];
  resolution: string;
  human_confirmed: boolean;
  needs_human_confirmation?: boolean;
  confirmation_proof_nonce?: string;
}

export interface ReconciliationRecord {
  reconciliation_id: string;
  space_id: string;
  output_lineage_id: string;
  output_anchor_id: string;
  input_sources: Array<{
    lineage_id: string;
    anchor_id: string;
    completeness: string;
  }>;
  adopted_items: string[];
  partial_items: string[];
  excluded_items: string[];
  provenance_only_refs: string[];
  conflicts: ReconciliationConflict[];
  next_actions?: string[];
  strategy_id: string;
  strategy_version: string;
  input_manifest_hash: string;
  pack_envelope_id?: string;
  pack_manifest_hash?: string;
  confirmation_proof?: ConfirmationProof;
  arbitration_certificate?: ArbitrationCertificate;
  created_at: string;
}

export interface BatonHandoffRecord {
  handoff_id: string;
  from_lineage_id: string;
  from_anchor_id: string;
  to_lineage_id: string;
  to_anchor_id?: string;
  mode: 'full_takeover' | 'partial_delegate';
  recorded_at: string;
}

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
  /** Optional target synthesizer window session beacon (`thp-sid-<32hex>`). */
  synthesizer_beacon?: string;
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
  /** Per-window CSPRNG session beacon (`thp-sid-<32hex>`). */
  session_beacon?: string;
  /** Optional sanitized account/tenant domain to prevent cross-account native ID collisions. */
  account_scope?: string;
  /** How the session beacon was observed/verified. */
  beacon_match_mode?: 'user_turn_verified' | 'raw_text_pattern' | 'model_echoed' | 'operator_explicit';
  /** Disambiguation status when multiple files or native sessions carry the same beacon. */
  beacon_conflict_status?: 'unique' | 'replica' | 'ambiguous_cloned' | 'ambiguous_multi_beacon';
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
  | { type: 'threadpass:native_write_audit'; audit: NativeWriteAuditRecord }
  | { type: 'threadpass:adopted_source_manifest'; manifest: AdoptedSourceManifest }
  | { type: 'threadpass:reconciliation_record'; record: ReconciliationRecord }
  | { type: 'threadpass:baton_handoff'; baton: BatonHandoffRecord };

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

export interface MemoryGrepHit {
  source_kind: 'canonical_event' | 'canonical_anchor' | 'raw_transcript' | 'uploaded_blob';
  stream_id?: string;
  event_id?: string;
  anchor_id?: string;
  session_beacon?: string;
  locator_ref?: string;
  message_index?: number;
  line_no?: number;
  trust_tier: import('./shell/core-vocabulary.js').TrustTier | 'untrusted_observation';
  snippet: string;
}

export interface MemoryGrepResult {
  project_id: string;
  thread_id: string;
  scope: 'thread' | 'stream' | 'session';
  target?: string;
  query: string;
  hits: MemoryGrepHit[];
  truncated: boolean;
  next_cursor: string | null;
  note: string;
  warning?: string;
}

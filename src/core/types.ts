export const SCHEMA_VERSION = '1.0.0' as const;

/** Application-defined provenance method; Core only carries it as an opaque identity. */
export type VerificationMethod = string;

export interface ConfirmationProof {
  nonce: string;
  content_sha256: string;
  /** Application-defined confirmation purpose; opaque to Core. */
  purpose: string;
  /** Application-defined confirmation channel (for example a CLI or web shell); opaque to Core. */
  channel: string;
  confirmed_at: string;
  /** Optional hash of channel-specific ceremony evidence, covered by the proof signature/HMAC. */
  ceremony_evidence_sha256?: string;
  signer_device_id?: string;
  public_key_spki_b64?: string;
  signature_b64?: string;
  hmac_hex?: string;
}

export interface ProvenanceChain {
  capture_origin: string;
  verification_method: VerificationMethod;
  source_event_ref: string;
  adapter_version: string;
  confirmation_proof?: ConfirmationProof;
}

export type SyncPolicy = 'approved' | 'local_only' | 'unscannable_binary';

export interface BlobManifestEntry {
  sha256: string;
  byte_length: number;
  redaction_status: 'clean' | 'redacted' | 'unscannable_binary';
  isolation_level: 'normal' | 'local_only' | 'quarantined';
  sync_policy: SyncPolicy;
  media_type?: string;
}

export type OpenPayload = { type: string; [key: string]: unknown };

export type CoreEventPayload = {
  type: 'core:cross_stream_message';
  message_id: string;
  from_lineage_id: string;
  from_anchor_id?: string;
  target_lineage_id: string;
  text?: string;
  blob_ref?: string;
};

export type EventPayload<Ext extends OpenPayload = OpenPayload> = CoreEventPayload | Ext;

export interface EventRecord<P extends OpenPayload = EventPayload> {
  schema_version: string;
  kind: 'event';
  event_id: string;
  lineage_id: string;
  seq: number;
  commit_txn_id: string;
  /** Application-defined trust classification; Core carries it opaquely and never interprets it. */
  trust_tier: string;
  provenance: ProvenanceChain;
  created_at: string;
  /**
   * HLC envelope stamp assigned at commit time (deterministic arbitration prerequisite,
   * baseline §0.1.2.1 pt.4). Optional for backward compatibility with pre-stamp committed
   * history; newly committed records always carry it.
   */
  hlc?: import('./hlc.js').HlcTimestamp;
  payload: P;
}

export interface InputProjectionSegment {
  source_event_id: string;
  part_selector?: string;
  projected_role: string;
  modality: string;
  order_index: number;
  transform: 'verbatim' | 'trimmed' | 'summarized' | 'role_mapped' | 'omitted';
  omitted_reason?: string;
}

export interface InvocationRecord {
  schema_version: string;
  kind: 'invocation';
  invocation_id: string;
  lineage_id: string;
  commit_txn_id: string;
  invocation_env_ref: string;
  input_refs: string[];
  input_scope: 'exact' | 'inferred' | 'partial' | 'unobservable';
  input_projection: InputProjectionSegment[];
  projection_fidelity:
    | 'exact_observable_payload'
    | 'structured_projection'
    | 'reconstructed'
    | 'unobservable';
  observable_payload_hash?: string;
  output_refs: string[];
  created_at: string;
}

export interface LineageAnchor<M = unknown> {
  anchor_id: string;
  space_id: string;
  lineage_id: string;
  parents: string[];
  workspace_manifest: M;
  /** Optional reference to an application-defined merge/synthesis record. */
  merge_record_ref?: string;
  summary?: string;
  head_event_ids: string[];
  input_dependency_refs?: string[];
  provenance_refs?: string[];
  /** Set on anchors that only append control metadata; staleness checks treat them as no-ops. */
  control_only_kind?: string;
  created_at: string;
  /** HLC envelope stamp assigned at commit time; see EventRecord.hlc. */
  hlc?: import('./hlc.js').HlcTimestamp;
}

export interface InputDependencyItem {
  id: string;
  ref_type:
    | 'anchor'
    | 'journal_event'
    | 'artifact'
    | 'cross_stream_message'
    | 'event_range'
    | 'blob';
  target_id: string;
  lineage_id?: string;
  space_id?: string;
  sha256: string;
  range_note?: string;
  observability: 'exact' | 'partial' | 'unobservable';
  required_for_recovery: boolean;
  /**
   * 0.1.2.6 pt.5 execution arm: explicit evidence-grade annotation of the dependency
   * target. Mandatory on certified-policy transactions whenever the target resolves
   * to a low-evidence record type (or cannot be resolved at all) — referencing
   * low-evidence existence is legal, treating it as trusted silently is not.
   * Where the engine can resolve the target, a mismatched annotation is evidence
   * fraud and rejected at commit.
   */
  target_evidence_grade?: 'full' | 'degraded' | 'ephemeral' | 'unknown';
}

export interface InputDependencyManifest {
  input_dependency_id: string;
  items: InputDependencyItem[];
}

export interface ProvenanceRef {
  provenance_ref_id: string;
  claim_or_artifact: string;
  source_type: string;
  source_ref: string;
  note?: string;
}

export interface DispatchRecoveryCapsule {
  capsule_id: string;
  origin_coordinator_lineage_id: string;
  origin_space_id: string;
  source_anchor_id: string;
  dispatch_id: string;
  coordinator_epoch: number;
  coordinator_snapshot_ref: string;
  initial_context_refs: string[];
  permission_boundary: string[];
  completeness: 'complete' | 'partial';
  /**
   * Application-defined continuity payload (task briefs, workspace targets,
   * expected artifacts, continuity semantics). Core carries it opaquely and
   * never interprets it; the application layer defines its own typed view.
   */
  application_payload?: Record<string, unknown>;
}

export interface NotifyReceiptRecord {
  receipt_type: 'offered' | 'committed_receipt';
  batch_id: string;
  target_lineage_id: string;
  target_base_anchor_id: string;
  message_ids: string[];
  lease_until_mono_ns?: string;
  recorded_at: string;
}

export type LifecycleObservationValue =
  | 'active'
  | 'suspected_unavailable'
  | 'unavailable'
  | 'recovered';

export type LifecycleProjectionValue =
  | LifecycleObservationValue
  | 'concurrent'
  | 'unknown';

export interface LifecycleObservation {
  observation_id: string;
  target_lineage_id: string;
  state: LifecycleObservationValue;
  source: string;
  causal_predecessors: string[];
  observed_at: string;
  /** Structured observation evidence (for example machine fingerprint, probe result, or operator note). */
  evidence?: Record<string, unknown>;
}

export interface DurabilityEvidence {
  evidence_id: string;
  evidence_version: string;
  namespace_id: string;
  space_id: string;
  source_txn_closure_digest: string;
  replica_identity: string;
  replica_channel: string;
  copied_object_manifest_sha256: string;
  receiver_fsck_report_sha256: string;
  verified_by_device_id: string;
  verified_at: string;
  valid_until: string;
  gaps: string[];
  profile_evidence?: Record<string, unknown>;
  signature_b64: string;
}

export interface RecoveryRecord {
  recovery_id: string;
  recovery_of_lineage_id: string;
  recovery_of_anchor_id?: string;
  new_lineage_id: string;
  source_anchors: string[];
  gaps: string[];
  created_at: string;
}

export type ConsistencyPolicy = 'monotonic' | 'certified' | 'provisional' | 'escrow';
export type LatencyTier = 'sync' | 'async_bounded';
export type ArbiterKind = 'external_authority' | 'owner_lease' | 'quorum' | 'deterministic_rule' | 'human';

/** Baseline §0.1.2.6 degradation tiers, declared per record type at registration. */
export type AttestationTier = 'per_record' | 'epoch_batch' | 'none';
export type ConflictEvidenceTier = 'preserve_receipt' | 'deterministic';
export type DurabilityTier = 'certified_durable' | 'async_buffered' | 'ephemeral';
/**
 * Basis legitimating a `deterministic` conflict-evidence rule (§0.1.2.6 pt.3):
 * `i_confluence` — the domain is proven I-confluent (principle 4 original domain);
 * `loss_tolerant` — the type semantically tolerates discarding overwritten values
 * (the explicit applicability extension declared in §0.1.2.6).
 */
export type DeterministicJustification = 'i_confluence' | 'loss_tolerant';

export interface DegradationTiers {
  attestation: AttestationTier;
  conflict_evidence: ConflictEvidenceTier;
  durability: DurabilityTier;
  /**
   * Required iff `conflict_evidence === 'deterministic'`: registry-level reference naming
   * the explicitly declared deterministic arbitration rule (e.g. an HLC ordering rule id).
   */
  deterministic_rule_ref?: string;
  /** Required iff `conflict_evidence === 'deterministic'`. */
  deterministic_justification?: DeterministicJustification;
}

/** §0.1.2.6 pt.1: undeclared dimensions default to the highest tier. */
export const HIGHEST_TIERS: Readonly<DegradationTiers> = {
  attestation: 'per_record',
  conflict_evidence: 'preserve_receipt',
  durability: 'certified_durable',
};

export interface OperationPolicy {
  policy: ConsistencyPolicy;
  latency: LatencyTier;
  arbiter?: ArbiterKind;
  /** The payload must carry an `ArbitrationCertificate` matching its epoch. */
  requires_certificate?: boolean;
  /**
   * For `async_bounded` types: declares what evidence compensates the pre-confirmation
   * exposure (e.g. a batch proof blob). Required by the Registry for monotonic async types;
   * never sufficient for certified types, which must fail closed as sync instead.
   */
  compensation_evidence?: string;
}

export interface ArbitrationCertificate {
  kind: 'arbitration_certificate';
  certificate_id: string;
  arbiter_kind: ArbiterKind;
  arbiter_id: string;
  resource_id: string;
  epoch: number;
  fact_ids: string[];
  outcome: string;
  content_sha256: string;
  proof_nonce?: string;
  /**
   * Deterministic-rule certificates carry the rule reference they were issued under
   * (baseline §0.1.2.6 pt.3): without it an audit cannot verify the certificate was
   * issued by the rule the record type declared at registration, nor distinguish
   * certificates issued under different rules by the same arbiter id.
   */
  rule_ref?: string;
  issued_at: string;
}

export interface ConflictReceipt {
  kind: 'conflict_receipt';
  receipt_id: string;
  arbiter_kind: ArbiterKind;
  resource_id: string;
  epoch: number;
  fact_ids: string[];
  reason: string;
  issued_at: string;
}

/**
 * A batch-attestation certificate committed as a first-class record (§0.1.2.6 epoch_batch):
 * declares that the listed records are covered by the referenced batch proof. Coverage is
 * what lifts an epoch_batch record's grade above the conservative intermediate-state
 * grading — without a committed certificate naming the record, it is honestly non-final.
 */
export interface EpochBatchCertificate {
  certificate_kind: 'epoch_batch_certificate';
  trust_domain_id: string;
  resource_scope: string;
  proof_algorithm: string;
  /** sha256 of the batch proof blob — the audit trail for the coverage claim. */
  proof_blob_ref: string;
  start_tick: number;
  end_tick: number;
  /** The committed record ids this certificate covers. Coverage claims are explicit —
   *  a record not named here is not covered, however close its tick may be. */
  covered_record_ids: string[];
}

export type CoreControlPayload =
  | { type: 'core:anchor'; anchor: LineageAnchor }
  | { type: 'core:epoch_batch_certificate'; certificate: EpochBatchCertificate }
  | { type: 'core:blob_manifest'; entries: BlobManifestEntry[] }
  | { type: 'core:input_dependency_manifest'; manifest: InputDependencyManifest }
  | { type: 'core:provenance_ref'; ref: ProvenanceRef }
  | { type: 'core:dispatch_recovery_capsule'; capsule: DispatchRecoveryCapsule }
  | { type: 'core:notify_receipt'; receipt: NotifyReceiptRecord }
  | { type: 'core:session_lifecycle'; observation: LifecycleObservation }
  | { type: 'core:recovery_record'; record: RecoveryRecord }
  | { type: 'core:durability_evidence'; evidence: DurabilityEvidence }
  | { type: 'core:unknown'; original_type: string; raw_json: string; blob_ref?: string };

export type ControlPayload<Ext extends OpenPayload = OpenPayload> = CoreControlPayload | Ext;

export interface ControlRecord<P extends OpenPayload = ControlPayload> {
  schema_version: string;
  kind: 'control';
  control_id: string;
  lineage_id: string;
  commit_txn_id: string;
  created_at: string;
  payload: P;
}

export type LineageShardLine<E extends OpenPayload = EventPayload, C extends OpenPayload = ControlPayload> =
  | EventRecord<E>
  | InvocationRecord
  | ControlRecord<C>;

export type CoreJournalEventType =
  | 'core:coordinator_designated'
  | 'core:dispatch_committed'
  | 'core:grant_issued'
  | 'core:grant_revoked'
  | 'core:result_receipt_recorded'
  | 'core:result_accepted'
  | 'core:result_rejected'
  | 'core:branch_abandoned'
  | 'core:recovery_recorded'
  | 'core:notify_receipt_ref'
  | 'core:session_lifecycle_ref';

export interface CoordinatorDesignationData {
  coordinator_lineage_id: string;
}


export interface GrantIssuedData {
  grant_id: string;
  issuer_lineage_id: string;
  grantee_lineage_id: string;
  parent_grant_id?: string;
  allowed_actions: string[];
  workspace_scope: string[];
  max_total_spawns: number;
  max_depth: number;
  can_redelegate: boolean;
  expires_at?: string;
}

export interface GrantRevokedData {
  grant_id: string;
  revoked_by_lineage_id: string;
  reason: string;
}

export interface ResultReceiptData {
  receipt_id: string;
  dispatch_id?: string;
  target_id: string;
  source_lineage_id: string;
  source_anchor_id: string;
  summary: string;
  artifact_refs: string[];
}

export interface ResultDecisionData {
  receipt_id: string;
  target_id: string;
  reason?: string;
}

export interface JournalEventRecord {
  schema_version: string;
  journal_event_id: string;
  space_id: string;
  coordinator_lineage_id: string;
  /** Registry-controlled journal type. Core interprets `core:*` semantics; application types remain opaque facts. */
  event_type: string;
  actor_lineage_id: string;
  causal_predecessors: string[];
  commit_txn_id: string;
  coordinator_epoch: number;
  created_at: string;
  data: Record<string, unknown>;
}

export interface ShardEntry {
  relative_path: string;
  sha256: string;
  lineage_id?: string;
  seq?: number;
}

export interface TransactionManifest {
  schema_version: string;
  txn_id: string;
  namespace_id: string;
  space_id: string;
  affected_lineages: string[];
  expected_parent_heads: Record<string, string | null>;
  expected_journal_head: string | null;
  shards: ShardEntry[];
  journal_shard?: ShardEntry;
  blobs: Array<{
    relative_path: string;
    manifest: BlobManifestEntry;
  }>;
  input_dependency_refs: string[];
  provenance_refs: string[];
  manifest_hash: string;
  created_at: string;
}

export interface CommitIntentProof {
  proof_type: 'signed_attestation';
  mode: 'ed25519_signed' | 'local_hash_integrity';
  txn_id: string;
  namespace_id: string;
  space_id: string;
  manifest_hash: string;
  expected_parent_heads: Record<string, string | null>;
  expected_journal_head: string | null;
  fencing_epoch: number;
  /** Highest locally observed trust epoch for signer_device_id in this exact trust domain when signed. */
  observed_trust_epoch?: number;
  signer_device_id: string;
  public_key_spki_b64?: string;
  signature_b64?: string;
  issued_at: string;
}

export interface PublicationClosureProof {
  txn_id: string;
  manifest_hash: string;
  verified_objects_count: number;
  verified_at: string;
  closure_digest: string;
}

export interface TransactionFinalizationCertificate {
  schema_version: string;
  txn_id: string;
  manifest_hash: string;
  commit_intent_proof: CommitIntentProof;
  publication_closure_proof: PublicationClosureProof;
  finalized_at: string;
}

export type LeaseState = 'active' | 'unknown' | 'expired';

export interface LeaseInfo {
  txn_id: string;
  owner_token: string;
  clock_domain_id: string;
  boot_epoch: string;
  lease_until_mono_ns: string;
  fencing_epoch: number;
  pid: number;
  state: LeaseState;
}

export type DeviceKeyStatus = 'active' | 'retired' | 'revoked';

export interface TrustedDeviceKey {
  device_id: string;
  namespace_id: string;
  space_id?: string;
  public_key_spki_b64: string;
  /**
   * Optional X25519 encryption public key for memory-key wrapping (memory bank v1.1).
   * Pins created before v1.1 lack it; memory key export to such a device fails closed
   * until the pin is refreshed with the encryption key material.
   */
  encryption_public_key_spki_b64?: string;
  status: DeviceKeyStatus;
  pinned_at: string;
  /**
   * Forward-only lifecycle transition log (memory bank r4-fix): each entry records WHEN
   * the status changed, enabling point-in-time trust derivation — a write committed while
   * the key was active keeps its write-time tier after later retirement/revocation
   * (rotation is the normal path; retroactive collective amnesia is doctrine suicide).
   * Entries are recorded at the status-mutation write path, never backfilled at scan time.
   * Keys pinned before this field existed lack it; their effective status conservatively
   * falls back to scan-time semantics.
   */
  status_history?: Array<{ status: DeviceKeyStatus; at: string }>;
  pinned_txn_ids: string[];
  trust_epoch?: number;
  note?: string;
}

export type FsckTxnStatus =
  | 'verified'
  | 'untrusted_unverified_txn'
  | 'resident_revoked_unverified_txn'
  | 'resident_retired_unverified_txn'
  | 'incomplete_unverified_txn'
  | 'broken_dependency_closure';

export type LineageProjectionHealth =
  | 'complete'
  | 'partial_blobs_local_only'
  | 'divergent_heads'
  | 'quarantined';

import type {
  ArbiterKind,
  ArbitrationCertificate,
  BlobManifestEntry,
  ConflictReceipt,
  ConsistencyPolicy,
  JournalEventRecord,
  LineageAnchor,
  LineageShardLine,
  TransactionFinalizationCertificate,
  TransactionManifest,
} from './types.js';

export interface ClockPort {
  clockDomainId(): string;
  bootEpoch(): string;
  monotonicNs(): bigint;
  wallIso(): string;
  /**
   * Returns true if suspend/resume clock continuity cannot be guaranteed
   * and an active lease must conservatively degrade to `unknown`.
   */
  isClockContinuityUncertain?(recordedClockDomainId: string, recordedBootEpoch: string): boolean;
}

export interface RedactionResult {
  sanitized: string;
  redactedCount: number;
  matchedRuleNames: string[];
}

export interface RedactionHook {
  sanitizeText(text: string): RedactionResult;
  scanForSecrets(text: string): string[];
}

export interface StoragePort {
  getLineageHead(lineageId: string): string | null;
  getJournalHead(spaceId: string): string | null;
  getAnchor(anchorId: string): LineageAnchor | null;
  readShardLines(relativePath: string): LineageShardLine[];
  readBlob(sha256: string): { bytes: Uint8Array; manifest?: BlobManifestEntry } | null;
}

export interface CoordinationPort {
  listJournalEvents(spaceId: string): JournalEventRecord[];
}

export interface SyncPackageDescriptor {
  manifests: TransactionManifest[];
  certificates: TransactionFinalizationCertificate[];
  approvedBlobHashes: string[];
  excludedLocalOnlyHashes: string[];
}

export interface SyncTransportPort {
  collectSyncableWhitelist(spaceId: string): SyncPackageDescriptor;
}

export interface ArbitrationRequest {
  resource_id: string;
  epoch: number;
  fact_ids: readonly string[];
  outcome: string;
  policy: ConsistencyPolicy;
  /** Hash of the canonical text the arbiter's evidence must cover. */
  content_sha256: string;
}

/**
 * Pluggable arbiter (baseline §0.1.2): resolves `certified` / `provisional` facts into a signed
 * `ArbitrationCertificate`, or a `ConflictReceipt` when it cannot certify.
 */
export interface ArbiterPort<Evidence = unknown> {
  readonly kind: ArbiterKind;
  arbitrate(req: ArbitrationRequest, evidence: Evidence): ArbitrationCertificate | ConflictReceipt;
}

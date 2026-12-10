import fs from 'node:fs';
import path from 'node:path';
import { canonicalSha256, sha256Hex } from '../../../../../src/core/canonical.js';
import type { DurabilityEvidence } from '../../../../../src/core/types.js';
import { loadTrustedDeviceKeys, verifyCanonicalObjectSignature } from '../../../../../src/profile/local-offline/crypto-keys.js';

export const DISASTER_EVIDENCE_VERSION = 'threadpass.disaster-evidence.1';

export type DisasterRecoveryState =
  | 'local_committed'
  | 'replica_copied_unverified'
  | 'disaster_redundant'
  | 'replica_stale'
  | 'evidence_invalid';

export interface TxnClosureEntry {
  txn_id: string;
  manifest_hash: string;
  closure_digest?: string;
}

interface ArtifactEntryLike {
  kind: string;
  relative_path: string;
  sha256: string;
  byte_length?: number;
  txn_id?: string;
}

export function closureDigest(entries: readonly TxnClosureEntry[]): string {
  const normalized = entries
    .map((entry) => ({ txn_id: entry.txn_id, manifest_hash: entry.manifest_hash, ...(entry.closure_digest ? { closure_digest: entry.closure_digest } : {}) }))
    .sort((a, b) => a.txn_id.localeCompare(b.txn_id));
  return canonicalSha256({
    algorithm: DISASTER_EVIDENCE_VERSION,
    txns: normalized,
  });
}

export function copiedObjectManifestSha256(entries: readonly ArtifactEntryLike[]): string {
  const normalized = entries
    .map((entry) => ({
      kind: entry.kind,
      relative_path: entry.relative_path,
      sha256: entry.sha256,
      ...(entry.byte_length !== undefined ? { byte_length: entry.byte_length } : {}),
      ...(entry.txn_id !== undefined ? { txn_id: entry.txn_id } : {}),
    }))
    .sort((a, b) => a.relative_path.localeCompare(b.relative_path));
  return canonicalSha256({
    algorithm: `${DISASTER_EVIDENCE_VERSION}.copied-object-manifest`,
    entries: normalized,
  });
}


function readClosureDigestForTxn(rootDir: string, txnId: string): string | undefined {
  try {
    const rawFinalized = JSON.parse(fs.readFileSync(path.join(rootDir, 'transactions', 'committed', `${txnId}.finalized.json`), 'utf8')) as Record<string, unknown>;
    // dual-shape: wrapper files nest the certificate under .certificate
    const finalized = (typeof rawFinalized.certificate === 'object' && rawFinalized.certificate !== null
      ? rawFinalized.certificate
      : rawFinalized) as { publication_closure_proof?: { closure_digest?: unknown } };
    const digest = finalized.publication_closure_proof?.closure_digest;
    return typeof digest === 'string' && /^[0-9a-f]{64}$/.test(digest) ? digest : undefined;
  } catch {
    return undefined;
  }
}

/** Computes the source closure digest from every committed transaction manifest present in canonical transactions/committed. */
export function computeLocalTxnClosureDigest(transactionsRoot: string, excludeTxnIds: readonly string[] = []): { digest: string; entries: TxnClosureEntry[] } {
  const committedRoot = path.join(transactionsRoot, 'committed');
  const entries: TxnClosureEntry[] = [];
  if (fs.existsSync(committedRoot)) {
    const walk = (dir: string): void => {
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, ent.name);
        if (ent.isDirectory()) {
          walk(p);
        } else if (ent.isFile() && ent.name.endsWith('.finalized.json')) {
          try {
            // dual-shape: the manifest rides inside the cert wrapper (new shape) or in the
            // sibling .manifest.json (old shape). `.finalized.json` exists in both.
            const rawParsed = JSON.parse(fs.readFileSync(p, 'utf8')) as Record<string, unknown>;
            const embedded = (rawParsed.embedded_manifest ?? null) as { txn_id?: unknown; manifest_hash?: unknown } | null;
            let parsed = embedded;
            if (!parsed) {
              const manifestSibling = p.replace(/\.finalized\.json$/, '.manifest.json');
              if (!fs.existsSync(manifestSibling)) continue;
              parsed = JSON.parse(fs.readFileSync(manifestSibling, 'utf8')) as { txn_id?: unknown; manifest_hash?: unknown };
            }
            if (parsed && typeof parsed.txn_id === 'string' && typeof parsed.manifest_hash === 'string' && /^[0-9a-f]{64}$/.test(parsed.manifest_hash)) {
              entries.push({ txn_id: parsed.txn_id, manifest_hash: parsed.manifest_hash, ...(readClosureDigestForTxn(path.dirname(transactionsRoot), parsed.txn_id) ? { closure_digest: readClosureDigestForTxn(path.dirname(transactionsRoot), parsed.txn_id) } : {}) });
            }
          } catch {
            // Invalid local manifests are fsck findings; they do not become proof of replica freshness.
          }
        }
      }
    };
    walk(committedRoot);
  }
  const unique = new Map(entries.map((entry) => [entry.txn_id, entry]));
  const excluded = new Set(excludeTxnIds);
  const normalized = [...unique.values()].filter((entry) => !excluded.has(entry.txn_id));
  return { digest: closureDigest(normalized), entries: normalized };
}

export function readPackageClosure(packageDir: string): {
  entries: TxnClosureEntry[];
  artifactEntries: ArtifactEntryLike[];
  digest: string;
  copiedManifestSha256: string;
} {
  const manifest = JSON.parse(fs.readFileSync(path.join(packageDir, 'sync-package.manifest.json'), 'utf8')) as {
    artifact_entries?: Array<ArtifactEntryLike & { path: string }>;
  };
  const artifactEntries = (manifest.artifact_entries ?? []).map((entry) => ({
    kind: entry.kind,
    relative_path: entry.path,
    sha256: entry.sha256,
    byte_length: entry.byte_length,
    ...(entry.txn_id ? { txn_id: entry.txn_id } : {}),
  }));
  const entries: TxnClosureEntry[] = [];
  for (const artifact of artifactEntries) {
    // dual-shape: closure entries are extracted from certificate files — the manifest is
    // embedded in new-shape wrappers, or a sibling artifact in old-shape packages
    if (!artifact.relative_path.endsWith('.finalized.json')) continue;
    const rawParsed = JSON.parse(fs.readFileSync(path.join(packageDir, artifact.relative_path), 'utf8')) as Record<string, unknown>;
    let parsed = (rawParsed.embedded_manifest ?? null) as { txn_id?: unknown; manifest_hash?: unknown } | null;
    if (!parsed) {
      const siblingRel = artifact.relative_path.replace(/\.finalized\.json$/, '.manifest.json');
      if (!fs.existsSync(path.join(packageDir, siblingRel))) continue;
      parsed = JSON.parse(fs.readFileSync(path.join(packageDir, siblingRel), 'utf8')) as {
        txn_id?: unknown;
        manifest_hash?: unknown;
      };
    }
    if (parsed && typeof parsed.txn_id === 'string' && typeof parsed.manifest_hash === 'string' && /^[0-9a-f]{64}$/.test(parsed.manifest_hash)) {
      entries.push({ txn_id: parsed.txn_id, manifest_hash: parsed.manifest_hash, ...(readClosureDigestForTxn(packageDir, parsed.txn_id) ? { closure_digest: readClosureDigestForTxn(packageDir, parsed.txn_id) } : {}) });
    }
  }
  const unique = new Map(entries.map((entry) => [entry.txn_id, entry]));
  const normalized = [...unique.values()];
  return {
    entries: normalized,
    artifactEntries,
    digest: closureDigest(normalized),
    copiedManifestSha256: copiedObjectManifestSha256(artifactEntries),
  };
}

function txnForReplicaPath(rel: string): string | undefined {
  const base = path.posix.basename(rel);
  const match = /^(.+?)\.(?:manifest|finalized)\.json$/.exec(base) ?? /^[0-9]+_(.+?)\.jsonl$/.exec(base);
  return match?.[1];
}

function replicaArtifactKind(rel: string): 'transaction_manifest' | 'finalization_certificate' | 'history_shard' | 'journal_shard' | 'blob' | 'trust_evidence' | null {
  if (/^transactions\/committed\/[^/]+\.manifest\.json$/.test(rel)) return 'transaction_manifest';
  if (/^transactions\/committed\/[^/]+\.finalized\.json$/.test(rel)) return 'finalization_certificate';
  if (/^history\/committed\/[^/]+\/[^/]+\.jsonl$/.test(rel)) return 'history_shard';
  if (/^coordination\/journal\/committed\/[^/]+\.jsonl$/.test(rel)) return 'journal_shard';
  if (/^blobs\/objects\/[0-9a-f]{2}\/[0-9a-f]{64}$/.test(rel)) return 'blob';
  if (rel.startsWith('trust-evidence/')) return 'trust_evidence';
  return null;
}

/**
 * Materializes a copied canonical space directory as a verification-only sync package.
 * Only canonical artifact kinds are copied; databases, private keys, nonce stores, staging,
 * bundles, and other local operational files are outside the replica closure.
 */
export function materializeReplicaDirectoryPackage(params: {
  sourceDir: string;
  outDir: string;
  namespaceId: string;
  spaceId: string;
  createdByDeviceId: string;
  createdAt: string;
  formatFingerprint: string;
}): void {
  const entries: Array<{
    path: string;
    sha256: string;
    byte_length: number;
    kind: 'transaction_manifest' | 'finalization_certificate' | 'history_shard' | 'journal_shard' | 'blob' | 'trust_evidence';
    txn_id?: string;
  }> = [];
  const walk = (dir: string): void => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(abs);
      } else if (ent.isFile()) {
        const rel = path.relative(params.sourceDir, abs).split(path.sep).join('/');
        const kind = replicaArtifactKind(rel);
        if (!kind) continue;
        const bytes = fs.readFileSync(abs);
        const txnId = txnForReplicaPath(rel);
        entries.push({
          path: rel,
          sha256: sha256Hex(bytes),
          byte_length: bytes.byteLength,
          kind,
          ...(txnId ? { txn_id: txnId } : {}),
        });
      }
    }
  };
  walk(params.sourceDir);
  if (entries.length === 0) throw new Error('replica directory contains no canonical ThreadPass artifacts');
  entries.sort((a, b) => a.path.localeCompare(b.path));
  fs.mkdirSync(params.outDir, { recursive: true });
  for (const entry of entries) {
    const src = path.join(params.sourceDir, ...entry.path.split('/'));
    const dst = path.join(params.outDir, ...entry.path.split('/'));
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(src, dst);
  }
  const trustEvidenceRefs: string[] = [];
  for (const entry of entries.filter((candidate) => candidate.kind === 'trust_evidence')) {
    try {
      const obj = JSON.parse(fs.readFileSync(path.join(params.outDir, ...entry.path.split('/')), 'utf8')) as {
        transition_id?: unknown;
        authorization_id?: unknown;
      };
      const ref = typeof obj.transition_id === 'string' ? obj.transition_id : typeof obj.authorization_id === 'string' ? obj.authorization_id : undefined;
      if (ref) trustEvidenceRefs.push(ref);
    } catch {
      // Malformed trust evidence remains packaged; import validation quarantines it.
    }
  }
  trustEvidenceRefs.sort();
  const manifest = {
    schema_version: 'threadpass.syncpkg.1',
    package_id: `dirverify_${canonicalSha256(entries).slice(0, 16)}`,
    namespace_id: params.namespaceId,
    space_id: params.spaceId,
    created_by_device_id: params.createdByDeviceId,
    created_at: params.createdAt,
    source_format_fingerprint: params.formatFingerprint,
    artifact_entries: entries,
    included_txn_ids: [...new Set(entries.filter((entry) => entry.txn_id && entry.kind !== 'trust_evidence').map((entry) => entry.txn_id!))].sort(),
    excluded: [],
    trust_evidence_refs: trustEvidenceRefs,
    closure_sha256: canonicalSha256(entries.map((entry) => ({ ...entry })).sort((a, b) => a.path.localeCompare(b.path))),
  };
  fs.writeFileSync(path.join(params.outDir, 'sync-package.manifest.json'), `${JSON.stringify(manifest)}\n`, { mode: 0o600 });
  fs.writeFileSync(path.join(params.outDir, '.complete'), `${canonicalSha256(manifest)}\n`, { mode: 0o600 });
}

/** Scans raw committed history artifacts for durability evidence without activating or trusting them. */
export function scanDurabilityEvidenceArtifacts(rootDir: string): {
  evidence: DurabilityEvidence[];
  carrier_txn_ids: Record<string, string>;
  malformed_artifacts: string[];
} {
  const evidence: DurabilityEvidence[] = [];
  const carrierTxnIds: Record<string, string> = {};
  const malformed: string[] = [];
  const historyRoot = path.join(rootDir, 'history', 'committed');
  if (!fs.existsSync(historyRoot)) return { evidence, carrier_txn_ids: carrierTxnIds, malformed_artifacts: malformed };
  const walk = (dir: string): void => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(p);
      } else if (ent.isFile() && ent.name.endsWith('.jsonl')) {
        const rel = path.relative(rootDir, p).split(path.sep).join('/');
        try {
          for (const line of fs.readFileSync(p, 'utf8').split(/\r?\n/).filter(Boolean)) {
            const parsed = JSON.parse(line) as {
              kind?: unknown;
              commit_txn_id?: unknown;
              payload?: { type?: unknown; evidence?: unknown };
            };
            if (parsed.kind === 'control' && parsed.payload?.type === 'core:durability_evidence' && parsed.payload.evidence) {
              const candidate = parsed.payload.evidence as DurabilityEvidence;
              evidence.push(candidate);
              if (typeof parsed.commit_txn_id === 'string' && typeof candidate.evidence_id === 'string' && !(candidate.evidence_id in carrierTxnIds)) {
                carrierTxnIds[candidate.evidence_id] = parsed.commit_txn_id;
              }
            }
          }
        } catch {
          malformed.push(rel);
        }
      }
    }
  };
  walk(historyRoot);
  return { evidence, carrier_txn_ids: carrierTxnIds, malformed_artifacts: malformed };
}

export interface DisasterEvidenceAssessment {
  valid: boolean;
  reasons: string[];
}

/** Verifies that the immutable evidence fields are internally bound to the profile verification outputs. */
export function assessDurabilityEvidence(evidence: DurabilityEvidence, homeDir: string): DisasterEvidenceAssessment {
  const reasons: string[] = [];
  if (evidence.evidence_version !== DISASTER_EVIDENCE_VERSION) reasons.push('unsupported_evidence_version');
  const profile = evidence.profile_evidence ?? {};
  const sourceTxns = (profile as { source_txns?: unknown }).source_txns;
  if (!Array.isArray(sourceTxns)) {
    reasons.push('missing_source_txn_manifests');
  } else {
    try {
      const digest = closureDigest(sourceTxns as TxnClosureEntry[]);
      if (digest !== evidence.source_txn_closure_digest) reasons.push('source_txn_closure_digest_mismatch');
    } catch {
      reasons.push('source_txn_closure_digest_mismatch');
    }
  }
  const artifactEntries = (profile as { artifact_entries?: unknown }).artifact_entries;
  if (!Array.isArray(artifactEntries)) {
    reasons.push('missing_copied_object_manifest');
  } else {
    try {
      const digest = copiedObjectManifestSha256(artifactEntries as ArtifactEntryLike[]);
      if (digest !== evidence.copied_object_manifest_sha256) reasons.push('copied_object_manifest_sha256_mismatch');
    } catch {
      reasons.push('copied_object_manifest_sha256_mismatch');
    }
  }
  const fsckReport = (profile as { fsck_report?: unknown }).fsck_report;
  if (fsckReport === undefined) {
    reasons.push('missing_receiver_fsck_report');
  } else if (canonicalSha256(fsckReport) !== evidence.receiver_fsck_report_sha256) {
    reasons.push('receiver_fsck_report_sha256_mismatch');
  }
  const trustedKeys = loadTrustedDeviceKeys(homeDir).keys;
  const key = trustedKeys.find((candidate) =>
    candidate.device_id === evidence.verified_by_device_id
    && (candidate.space_id == null || candidate.space_id === evidence.space_id)
    && candidate.namespace_id === evidence.namespace_id
    && candidate.status === 'active'
  );
  if (!key) {
    reasons.push('verifier_device_key_untrusted');
  } else if (!verifyCanonicalObjectSignature(evidence as unknown as Record<string, unknown> & { signature_b64?: string }, key.public_key_spki_b64)) {
    reasons.push('evidence_signature_mismatch');
  }
  return { valid: reasons.length === 0, reasons };
}

export function deriveDisasterRecoveryState(params: {
  evidenceRecords: readonly DurabilityEvidence[];
  currentSourceClosureEntries: readonly TxnClosureEntry[];
  evidenceCarrierTxnIds?: Record<string, string>;
  homeDir: string;
}): {
  state: DisasterRecoveryState;
  evidence?: DurabilityEvidence;
  invalid_reasons: string[];
  gaps: string[];
} {
  if (params.evidenceRecords.length === 0) {
    return { state: 'local_committed', invalid_reasons: [], gaps: ['no durability evidence'] };
  }
  // Input order is committed causal replay order. verified_at/valid_until are operational
  // hints only and must not decide correctness or Release Gate state.
  const latest = params.evidenceRecords[params.evidenceRecords.length - 1]!;
  const assessment = assessDurabilityEvidence(latest, params.homeDir);
  if (!assessment.valid) {
    return { state: 'evidence_invalid', evidence: latest, invalid_reasons: assessment.reasons, gaps: latest.gaps };
  }
  const carrierTxnId = params.evidenceCarrierTxnIds?.[latest.evidence_id];
  const comparableSourceDigest = closureDigest(
    params.currentSourceClosureEntries.filter((entry) => entry.txn_id !== carrierTxnId),
  );
  if (latest.source_txn_closure_digest !== comparableSourceDigest) {
    return { state: 'replica_stale', evidence: latest, invalid_reasons: [], gaps: [...latest.gaps, 'source has finalized transactions outside the verified replica closure'] };
  }
  const fsckOk = (latest.profile_evidence as { fsck_ok?: unknown } | undefined)?.fsck_ok === true;
  if (!fsckOk || latest.gaps.length > 0) {
    return { state: 'replica_copied_unverified', evidence: latest, invalid_reasons: [], gaps: latest.gaps };
  }
  return { state: 'disaster_redundant', evidence: latest, invalid_reasons: [], gaps: [] };
}

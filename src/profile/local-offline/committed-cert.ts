/**
 * Dual-shape readers for committed transaction certificate files.
 *
 * Layout evolution (shard consolidation phase 3, measured in pca-bench: every committed
 * transaction used to cost three immutable files — shard + manifest + cert — each paying
 * the full publish ceremony): new transactions embed the manifest inside the certificate
 * file as a wrapper `{ certificate, embedded_manifest }`, eliminating the separate
 * `.manifest.json` publication. The certificate object itself is unchanged — the wrapper
 * is a file-layout concern, not a type change.
 *
 * Readers must accept BOTH shapes forever: old committed transactions (and transactions
 * written by the online-consensus / shared-log-cloud-object profiles, which still publish
 * the pair) carry a bare certificate in `.finalized.json` plus a separate `.manifest.json`.
 * The immutable-ledger doctrine means old-shape files never go away.
 */
import fs from 'node:fs';
import path from 'node:path';
import type { TransactionFinalizationCertificate, TransactionManifest } from '../../core/types.js';
import { canonicalSha256 } from '../../core/canonical.js';

export interface CertFilePayload {
  cert: TransactionFinalizationCertificate;
  /** present only in the new wrapper shape — null means the manifest lives in the separate file */
  embeddedManifest: TransactionManifest | null;
}

export function parseCertFilePayload(raw: string): CertFilePayload {
  const parsed = JSON.parse(raw) as Record<string, unknown>;
  if (parsed && typeof parsed.certificate === 'object' && parsed.certificate !== null) {
    return {
      cert: parsed.certificate as TransactionFinalizationCertificate,
      embeddedManifest: (parsed.embedded_manifest as TransactionManifest | undefined) ?? null,
    };
  }
  return { cert: parsed as unknown as TransactionFinalizationCertificate, embeddedManifest: null };
}

/** reads the certificate for a committed transaction, or null when absent */
export function readCommittedCert(
  txnsCommittedDir: string,
  txnId: string,
): CertFilePayload | null {
  const certPath = path.join(txnsCommittedDir, `${txnId}.finalized.json`);
  if (!fs.existsSync(certPath)) return null;
  return parseCertFilePayload(fs.readFileSync(certPath, 'utf8'));
}

/**
 * reads the manifest for a committed transaction regardless of layout shape:
 * embedded in the wrapper certificate file when present, separate `.manifest.json`
 * otherwise. null when neither exists.
 */
export function readCommittedManifest(
  txnsCommittedDir: string,
  txnId: string,
): TransactionManifest | null {
  const payload = readCommittedCert(txnsCommittedDir, txnId);
  if (payload?.embeddedManifest) return payload.embeddedManifest;
  const manifestPath = path.join(txnsCommittedDir, `${txnId}.manifest.json`);
  if (!fs.existsSync(manifestPath)) return null;
  return JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as TransactionManifest;
}

/**
 * Scan-time digest binding (xiaoc shard3-review finding): consumers that grant trust effects
 * from committed artifacts at scan time — before/outside fsck deep verification — must check
 * the manifest they trust IS the one the certificate pins. The check is three-way:
 * cert.manifest_hash === manifest.manifest_hash === digest(unsigned manifest). Anything less
 * lets a rewritten manifest (cert untouched) launder forged content into scan-time trust.
 */
export function certBindsManifest(
  cert: { manifest_hash?: unknown },
  manifest: Record<string, unknown>,
): boolean {
  const { manifest_hash: scannedHash, ...unsignedManifest } = manifest;
  return (
    typeof scannedHash === 'string' &&
    cert.manifest_hash === scannedHash &&
    canonicalSha256(unsignedManifest) === scannedHash
  );
}

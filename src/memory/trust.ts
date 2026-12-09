/**
 * Memory trust-tier derivation (docs/memory-provenance-trust-design.md, charter §11.5 inv.7).
 * Tiers are a deterministic FUNCTION of verifiable facts — committing device, key lifecycle
 * status at the reading node, operator confirmation proof content-binding — derived at scan
 * time, never stored. A stored tier is a claim; a derived tier is evidence.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { canonicalJson, sha256Hex } from '../core/canonical.js';
import type { CommitIntentProof, ConfirmationProof, TrustedDeviceKey } from '../core/types.js';

export type MemoryTrustTier =
  | 'human_authority'
  | 'owner_self'
  | 'device_verified'
  | 'retired_legacy'
  | 'unverified_import'
  | 'revoked_untrusted';

/** Ordering for downgrade detection — higher index = stronger tier. */
export const TIER_STRENGTH: readonly MemoryTrustTier[] = [
  'revoked_untrusted',
  'unverified_import',
  'retired_legacy',
  'device_verified',
  'owner_self',
  'human_authority',
];

export interface MemoryTrustEvidence {
  tier: MemoryTrustTier;
  signer_device_id: string | null;
  key_status: string | null;
  proof_present: boolean;
  confirmation_proof_present: boolean;
}

function verifyEd25519ProofSignature(proof: ConfirmationProof): boolean {
  if (!proof.signature_b64 || !proof.public_key_spki_b64 || !proof.signer_device_id) return false;
  const { signature_b64: _sig, ...unsigned } = proof;
  try {
    const pubKey = crypto.createPublicKey({
      key: Buffer.from(proof.public_key_spki_b64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    return crypto.verify(
      null,
      Buffer.from(canonicalJson(unsigned), 'utf8'),
      pubKey,
      Buffer.from(proof.signature_b64, 'base64'),
    );
  } catch {
    return false;
  }
}

/** Load the commit intent proof for a committed transaction; null if the cert is missing/invalid. */
export function loadCommitIntentProof(spaceRootDir: string, txnId: string): CommitIntentProof | null {
  try {
    const certPath = path.join(spaceRootDir, 'transactions', 'committed', `${txnId}.finalized.json`);
    if (!fs.existsSync(certPath)) return null;
    const cert = JSON.parse(fs.readFileSync(certPath, 'utf8')) as { commit_intent_proof?: CommitIntentProof };
    return cert.commit_intent_proof ?? null;
  } catch {
    return null;
  }
}

/**
 * Derive the trust tier of one memory revision. Downward-only failure semantics: any missing
 * or unverifiable input degrades the tier, never raises it and never throws.
 */
export function deriveMemoryTrustTier(inputs: {
  proof: CommitIntentProof | null;
  confirmationProof: ConfirmationProof | undefined;
  decryptedContent: string | null;
  trustedKeys: readonly TrustedDeviceKey[];
  namespaceId: string;
  spaceId: string;
  ownDeviceId: string;
}): MemoryTrustEvidence {
  const { proof, trustedKeys, namespaceId, spaceId, ownDeviceId } = inputs;
  if (!proof || !proof.signer_device_id) {
    // missing cert (incomplete sync) — cannot verify anything beyond presence
    return {
      tier: 'unverified_import',
      signer_device_id: null,
      key_status: null,
      proof_present: false,
      confirmation_proof_present: inputs.confirmationProof !== undefined,
    };
  }
  const signerId = proof.signer_device_id;
  const ledgerEntry = trustedKeys.find(
    (k) =>
      k.device_id === signerId &&
      k.namespace_id === namespaceId &&
      (k.space_id === undefined || k.space_id === spaceId),
  );
  const keyStatus = ledgerEntry?.status ?? null;
  const keyMaterialMatches =
    ledgerEntry !== undefined &&
    proof.public_key_spki_b64 !== undefined &&
    ledgerEntry.public_key_spki_b64 === proof.public_key_spki_b64;

  // revoked dominates everything — adversarial-grade regardless of other evidence
  if (ledgerEntry && keyStatus === 'revoked') {
    return {
      tier: 'revoked_untrusted',
      signer_device_id: signerId,
      key_status: keyStatus,
      proof_present: true,
      confirmation_proof_present: inputs.confirmationProof !== undefined,
    };
  }

  // human_authority: operator confirmation proof with VALID signature from a trusted-active
  // signer AND content binding equal to THIS revision's decrypted plaintext hash (xiaob Q1 —
  // the binding equality is the scan-time defense, since nonce consumption is write-time only)
  const cp = inputs.confirmationProof;
  if (
    cp &&
    inputs.decryptedContent !== null &&
    ledgerEntry &&
    keyStatus === 'active' &&
    keyMaterialMatches &&
    cp.signer_device_id === signerId &&
    cp.public_key_spki_b64 === proof.public_key_spki_b64 &&
    cp.content_sha256 === sha256Hex(inputs.decryptedContent) &&
    verifyEd25519ProofSignature(cp)
  ) {
    return {
      tier: 'human_authority',
      signer_device_id: signerId,
      key_status: keyStatus,
      proof_present: true,
      confirmation_proof_present: true,
    };
  }

  if (!ledgerEntry || !keyMaterialMatches) {
    return {
      tier: 'unverified_import',
      signer_device_id: signerId,
      key_status: keyStatus,
      proof_present: true,
      confirmation_proof_present: cp !== undefined,
    };
  }
  if (keyStatus === 'retired') {
    return {
      tier: 'retired_legacy',
      signer_device_id: signerId,
      key_status: keyStatus,
      proof_present: true,
      confirmation_proof_present: cp !== undefined,
    };
  }
  // active key, no valid operator proof
  if (signerId === ownDeviceId) {
    return {
      tier: 'owner_self',
      signer_device_id: signerId,
      key_status: keyStatus,
      proof_present: true,
      confirmation_proof_present: cp !== undefined,
    };
  }
  return {
    tier: 'device_verified',
    signer_device_id: signerId,
    key_status: keyStatus,
    proof_present: true,
    confirmation_proof_present: cp !== undefined,
  };
}

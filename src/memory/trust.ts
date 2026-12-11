/**
 * Memory trust-tier derivation (docs/memory-provenance-trust-design.md, charter §11.5 inv.7).
 * Tiers are a deterministic FUNCTION of verifiable facts — committing device, key lifecycle
 * status at the reading node, operator confirmation proof content-binding — derived at scan
 * time, never stored. A stored tier is a claim; a derived tier is evidence.
 */
import crypto from 'node:crypto';
import { verifyAssertion as verifyHwAssertion } from './hwcert.js';
import fs from 'node:fs';
import path from 'node:path';
import { canonicalJson, sha256Hex } from '../core/canonical.js';
import type { CommitIntentProof, ConfirmationProof, DeviceKeyStatus, TrustedDeviceKey } from '../core/types.js';
import { parseCertFilePayload } from '../profile/local-offline/committed-cert.js';

export type MemoryTrustTier =
  | 'human_authority'
  | 'owner_self'
  | 'owner_delegated'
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
  'owner_delegated',
  'owner_self',
  'human_authority',
];

/**
 * Point-in-time effective key status (r4-fix, docs/memory-sub-delegation-design A4 doctrine):
 * a write committed at `committedAt` is judged by the key status IN EFFECT at that moment,
 * not the scan-time status. Routine rotation/retirement must not retroactively erase the
 * trust of legitimate history — revocation-as-compromise remains distinguishable only by
 * WHEN it happened, and the status_history log (recorded at the mutation write path) is
 * the evidence. Entries lacking status_history (pinned before r4-fix) or writes lacking a
 * commit timestamp conservatively fall back to scan-time status.
 */
// xiaoc s2 round-9: instants must compare NUMERICALLY. Revocation/retirement history is
// written with millisecond-precision ISO but committedAt is signer-claimed content — string
// comparison is not instant ordering across precision/offset variants: '...00.0001Z' is
// 0.1ms AFTER '...00.000Z' numerically but sorts BEFORE it lexicographically ('1' < 'Z'),
// and '+08:00' offsets reorder arbitrarily. A compromised pinned device — exactly the threat
// revocation exists for — could nullify its own revocation by precision-crafting committedAt.
// Unparseable input is broken evidence: it must not benefit the signer, so it falls back to
// the entry's current status (the most restrictive answer available without a time machine).
function parseInstantMs(iso: string | undefined): number | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? null : ms;
}

export function effectiveKeyStatusAt(
  entry: TrustedDeviceKey,
  committedAt: string | undefined,
): DeviceKeyStatus {
  const history = entry.status_history;
  if (!history || history.length === 0 || !committedAt) return entry.status;
  const committedMs = parseInstantMs(committedAt);
  if (committedMs === null) return entry.status;
  // initial pin state is active; each transition applies from its timestamp forward
  let effective: DeviceKeyStatus = 'active';
  let sawApplicable = false;
  for (const h of history) {
    const atMs = parseInstantMs(h.at);
    if (atMs !== null && atMs <= committedMs) {
      effective = h.status;
      sawApplicable = true;
    }
  }
  const pinnedMs = parseInstantMs(entry.pinned_at);
  if (!sawApplicable && pinnedMs !== null && committedMs < pinnedMs) {
    // write predates the pin itself — impossible for a legitimately signed commit;
    // conservative scan-time fallback
    return entry.status;
  }
  return effective;
}

/**
 * Delegation certificate (docs/memory-sub-delegation-design.md §4.1). Carried inside the
 * signed mem payload — xiaob's pivot: cert in the payload evidence region has identical
 * tamper resistance (stripping/replacing it breaks the commit signature coverage) and
 * keeps core types literally untouched.
 */
export interface DelegationCertificate {
  schema_version: 1;
  cert_id: string;
  delegate_device_id: string;
  delegate_public_key_spki_b64: string;
  owner_device_id: string;
  owner_public_key_spki_b64: string;
  scope: {
    namespaces: string[];
    operation_kinds: string[];
    tier_ceiling: MemoryTrustTier;
  };
  issued_at: string;
  expires_at: string | null;
  revocation_check: 'trusted-keys-presence';
  signature_b64: string;
}

/** Verify the owner signature over the canonical unsigned certificate. */
export function verifyDelegationCertificate(cert: DelegationCertificate): boolean {
  if (!cert.signature_b64 || !cert.owner_public_key_spki_b64) return false;
  const { signature_b64: _sig, ...unsigned } = cert;
  try {
    const pubKey = crypto.createPublicKey({
      key: Buffer.from(cert.owner_public_key_spki_b64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    return crypto.verify(
      null,
      Buffer.from(canonicalJson(unsigned), 'utf8'),
      pubKey,
      Buffer.from(cert.signature_b64, 'base64'),
    );
  } catch {
    return false;
  }
}

export interface MemoryTrustEvidence {
  tier: MemoryTrustTier;
  signer_device_id: string | null;
  key_status: string | null;
  proof_present: boolean;
  confirmation_proof_present: boolean;
  /** xiaob Q1 ruling: same tier, evidence-kind annotation distinguishes ceremony strength. */
  evidence_kind?: 'hardware_webauthn' | 'typed_yes' | null;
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
    const payload = parseCertFilePayload(fs.readFileSync(certPath, 'utf8'));
    return payload.cert.commit_intent_proof ?? null;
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
  memoryId?: string;
  namespaceId: string;
  spaceId: string;
  ownDeviceId: string;
  delegationCert?: DelegationCertificate;
  hardwareProof?: import('./hwcert.js').HardwareProof;
  hardwareCredentials?: readonly import('./hwcert.js').HardwareCredential[];
  operationKind?: string;
  committedAt?: string;
  /**
   * Owner-endorsement facts collected across the scan (r4 endorsement ruling): each entry
   * is a committed mem:endorse record with its commit-proof signer facts. A delegation cert
   * is accepted only when an endorsement exists binding THIS cert_id, signed by the cert's
   * owner key — minting one without the owner key is cryptographically impossible, and a
   * self-endorsed attacker cert delegates only authority the attacker already had.
   */
  endorsements?: ReadonlyArray<{
    cert_id: string;
    delegate_device_id: string;
    owner_device_id: string;
    signer_device_id: string | null;
    signer_public_key_spki_b64: string | null;
    committedAt?: string;
  }>;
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
  const committedAtInput = inputs.committedAt;
  const effectiveStatus = ledgerEntry ? effectiveKeyStatusAt(ledgerEntry, committedAtInput) : null;
  const keyMaterialMatches =
    ledgerEntry !== undefined &&
    proof.public_key_spki_b64 !== undefined &&
    ledgerEntry.public_key_spki_b64 === proof.public_key_spki_b64;

  // revoked dominates everything — but only point-in-time: writes committed BEFORE the
  // revocation transition keep their write-time tier (r4-fix; compromise-time is unknowable,
  // but rotation/retirement are the normal paths and retroactive erasure is doctrine suicide)
  if (ledgerEntry && effectiveStatus === 'revoked') {
    return {
      tier: 'revoked_untrusted',
      signer_device_id: signerId,
      key_status: keyStatus,
      proof_present: true,
      confirmation_proof_present: inputs.confirmationProof !== undefined,
    };
  }

  // delegation dominates when a cert rides the payload (docs/memory-sub-delegation-design §4.4):
  // every field of the chain must verify or the shape is evidence-corrupted. Ceremony proofs on
  // delegated writes are ignored by design (A9 — operator upgrade path is rewrite-as-owner,
  // which is semantically more honest: the human takes OVER the memory rather than confirming
  // the distiller's inference).
  const dc = inputs.delegationCert;
  if (dc) {
    const ownerEntryScan = trustedKeys.find(
      (k) =>
        k.device_id === dc.owner_device_id &&
        k.public_key_spki_b64 === dc.owner_public_key_spki_b64 &&
        k.namespace_id === namespaceId &&
        (k.space_id === undefined || k.space_id === spaceId),
    ) ?? trustedKeys.find(
      // owner keys pinned without a space binding still count — pin granularity varies
      (k) =>
        k.device_id === dc.owner_device_id &&
        k.public_key_spki_b64 === dc.owner_public_key_spki_b64,
    );
    const ownerEntry =
      ownerEntryScan && effectiveKeyStatusAt(ownerEntryScan, inputs.committedAt) === 'active'
        ? ownerEntryScan
        : undefined;
    // xiaoc s2 round-9: same instant-comparison defect class — signer-claimed committedAt
    // with crafted precision/offset could string-compare inside the cert window while being
    // numerically outside it. Numeric parse; unparseable evidence does not benefit the signer.
    const committedMs = parseInstantMs(inputs.committedAt);
    const issuedMs = parseInstantMs(dc.issued_at);
    const expiresMs = dc.expires_at === null ? null : parseInstantMs(dc.expires_at);
    const timeValid =
      committedMs !== null &&
      issuedMs !== null &&
      committedMs >= issuedMs &&
      (dc.expires_at === null || (expiresMs !== null && committedMs <= expiresMs));
    const chainValid =
      verifyDelegationCertificate(dc) &&
      dc.delegate_device_id === signerId &&
      dc.delegate_public_key_spki_b64 === proof.public_key_spki_b64 &&
      // r4-containment: a certificate whose issuer IS the delegate is a self-minted
      // escalation shape — scan cannot distinguish it from a legitimate one, so the
      // shape itself is evidence-corrupted (probe-empiricized: without this check a
      // delegate mints itself human_authority and rides the critical floor)
      dc.owner_device_id !== dc.delegate_device_id &&
      // endorsement: the cert must be backed by an owner-signed mem:endorse record in
      // committed history — binding cert_id + owner key material. Absent endorsement the
      // cert is an unbacked claim and the chain fails closed
      (inputs.endorsements ?? []).some(
        (e) =>
          e.cert_id === dc.cert_id &&
          e.delegate_device_id === dc.delegate_device_id &&
          e.owner_device_id === dc.owner_device_id &&
          e.signer_device_id === dc.owner_device_id &&
          e.signer_public_key_spki_b64 === dc.owner_public_key_spki_b64,
      ) &&
      ownerEntry !== undefined &&
      dc.scope.namespaces.includes(namespaceId) &&
      (inputs.operationKind === undefined || dc.scope.operation_kinds.includes(inputs.operationKind)) &&
      timeValid &&
      ledgerEntry !== undefined &&
      keyMaterialMatches &&
      effectiveStatus === 'active';
    if (chainValid) {
      // r4-containment: delegation is authority REDUCTION, never full transfer — the
      // ceiling can never exceed owner_delegated regardless of what the cert claims.
      // Scan cannot verify issuer authority (any trusted-active key signs validly),
      // so claims above owner_delegated are capped, never honored: full-authority
      // transfer is key copying and must be done as key copying, not certification.
      const ceiling: MemoryTrustTier =
        dc.scope.tier_ceiling === 'human_authority' || dc.scope.tier_ceiling === 'owner_self'
          ? 'owner_delegated'
          : dc.scope.tier_ceiling;
      return {
        tier: ceiling,
        signer_device_id: signerId,
        key_status: keyStatus,
        proof_present: true,
        confirmation_proof_present: inputs.confirmationProof !== undefined,
      };
    }
    return {
      tier: 'unverified_import',
      signer_device_id: signerId,
      key_status: keyStatus,
      proof_present: true,
      confirmation_proof_present: inputs.confirmationProof !== undefined,
    };
  }

  // hardware-bound ceremony (memory-hardware-ceremony-design.md): the assertion is scan-time
  // verifiable committed evidence — physical actuation unforgeable by any software action.
  // Same human_authority tier as typed YES (Q1 ruling) but annotated evidence_kind so audit
  // can distinguish ceremony strength. Replay needs no scan-time nonce state: the challenge
  // binds memory_id+content hash+nonce, so reuse on different content or memory fails the
  // binding equality, and reuse on identical content is semantically the same act.
  const hp = inputs.hardwareProof;
  if (hp && inputs.decryptedContent !== null) {
    const cred = (inputs.hardwareCredentials ?? []).find((c) => c.credential_id === hp.credential_id);
    if (cred) {
      // lazy import avoidance: verification lives in hwcert but is pure — inline call via require-style import
      const verdict = verifyHwAssertion({
        proof: hp,
        credential: cred,
        memory_id: inputs.memoryId ?? '',
        plaintext_sha256: sha256Hex(inputs.decryptedContent),
      });
      if (verdict.ok && inputs.memoryId) {
        return {
          tier: 'human_authority',
          signer_device_id: signerId,
          key_status: keyStatus,
          proof_present: true,
          confirmation_proof_present: inputs.confirmationProof !== undefined,
          evidence_kind: 'hardware_webauthn',
        };
      }
    }
    // a hardware proof present but unverifiable is evidence-corrupted — degrade continues below
  }

  // human_authority: operator confirmation proof with VALID signature from a trusted-active
  // signer AND content binding equal to THIS revision's decrypted plaintext hash (xiaob Q1 —
  // the binding equality is the scan-time defense, since nonce consumption is write-time only)
  const cp = inputs.confirmationProof;
  if (
    cp &&
    inputs.decryptedContent !== null &&
    ledgerEntry &&
    effectiveStatus === 'active' &&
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
      evidence_kind: 'typed_yes',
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
  if (effectiveStatus === 'retired') {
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

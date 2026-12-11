import fs from 'node:fs';
import path from 'node:path';
import { canonicalJson, canonicalSha256, newId } from '../../core/canonical.js';
import type { DeviceKeyStatus, TrustedDeviceKey } from '../../core/types.js';
import {
  canonicalObjectHash,
  loadTrustedDeviceKeys,
  pinTrustedDeviceKey,
  saveTrustedDeviceKeys,
  signCanonicalObject,
  updateTrustedDeviceKeyStatus,
  verifyCanonicalObjectSignature,
  verifyCommitIntentProofCryptographicBinding,
  type LocalDeviceIdentity,
} from './crypto-keys.js';
import { parseCertFilePayload } from './committed-cert.js';

export interface DeviceTrustTransition {
  schema_version: 'threadpass.device-trust.1';
  transition_id: string;
  trust_domain_id: string;
  subject_device_id: string;
  subject_public_key_spki_b64: string;
  transition: 'pin' | 'retire' | 'revoke';
  from_status?: DeviceKeyStatus;
  to_status: DeviceKeyStatus;
  trust_epoch: number;
  causal_predecessors: string[];
  pinned_txn_ids: string[];
  reason?: string;
  issuer_device_id: string;
  trust_admin_authorization_ref?: string;
  issued_at: string;
  signature_b64: string;
}

export interface DeviceTrustAdminAuthorization {
  schema_version: 'threadpass.trust-admin-auth.1';
  authorization_id: string;
  trust_domain_id: string;
  grantee_device_id: string;
  issuer_device_id: string;
  parent_authorization_ref?: string;
  allowed_operations: Array<'pin' | 'retire' | 'revoke' | 'delegate'>;
  not_after?: string;
  causal_predecessors: string[];
  issued_at: string;
  signature_b64: string;
}

export function trustDomainId(namespaceId: string, spaceId: string): string {
  return `td_${canonicalSha256({ schema_version: 'threadpass.trust-domain.1', namespace_id: namespaceId, space_id: spaceId })}`;
}

function safeSegment(value: string): boolean {
  return Boolean(value) && !/[\\/\u0000-\u001f\u007f]/.test(value) && value !== '..' && value !== '.';
}

export function trustTransitionPath(t: DeviceTrustTransition): string {
  return path.posix.join('trust-evidence', t.trust_domain_id, 'transitions', t.subject_device_id, `${t.trust_epoch}_${t.transition_id}.json`);
}

export function trustAuthorizationPath(a: DeviceTrustAdminAuthorization): string {
  return path.posix.join('trust-evidence', a.trust_domain_id, 'admin-authorizations', `${a.authorization_id}.json`);
}

function writeEvidence(homeDir: string, rel: string, obj: unknown): void {
  const target = path.join(homeDir, ...rel.split('/'));
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, `${canonicalJson(obj)}\n`, { mode: 0o600 });
}

export function readTrustEvidence(homeDir: string): Array<DeviceTrustTransition | DeviceTrustAdminAuthorization> {
  const root = path.join(homeDir, 'trust-evidence');
  if (!fs.existsSync(root)) return [];
  const out: Array<DeviceTrustTransition | DeviceTrustAdminAuthorization> = [];
  const walk = (dir: string) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(p);
      else if (ent.isFile() && ent.name.endsWith('.json')) {
        try { out.push(JSON.parse(fs.readFileSync(p, 'utf8'))); } catch { /* invalid evidence is ignored */ }
      }
    }
  };
  walk(root);
  return out;
}

function validDomain(domain: string, namespaceId: string, spaceId: string): boolean {
  return domain === trustDomainId(namespaceId, spaceId);
}

function validTransitionShape(t: DeviceTrustTransition, namespaceId: string, spaceId: string): boolean {
  return t?.schema_version === 'threadpass.device-trust.1' &&
    validDomain(t.trust_domain_id, namespaceId, spaceId) &&
    safeSegment(t.transition_id) && safeSegment(t.subject_device_id) && safeSegment(t.issuer_device_id) &&
    typeof t.subject_public_key_spki_b64 === 'string' &&
    ['pin','retire','revoke'].includes(t.transition) && ['active','retired','revoked'].includes(t.to_status) &&
    Number.isInteger(t.trust_epoch) && t.trust_epoch > 0 && Array.isArray(t.causal_predecessors) &&
    Array.isArray(t.pinned_txn_ids) && typeof t.issued_at === 'string' && typeof t.signature_b64 === 'string';
}

function validAuthorizationShape(a: DeviceTrustAdminAuthorization, namespaceId: string, spaceId: string): boolean {
  return a?.schema_version === 'threadpass.trust-admin-auth.1' &&
    validDomain(a.trust_domain_id, namespaceId, spaceId) &&
    safeSegment(a.authorization_id) && safeSegment(a.grantee_device_id) && safeSegment(a.issuer_device_id) &&
    Array.isArray(a.allowed_operations) && a.allowed_operations.length > 0 &&
    new Set(a.allowed_operations).size === a.allowed_operations.length &&
    a.allowed_operations.every((op) => ['pin','retire','revoke','delegate'].includes(op)) &&
    Array.isArray(a.causal_predecessors) && typeof a.issued_at === 'string' && typeof a.signature_b64 === 'string';
}

interface TrustedAdminRootsRegistry {
  schema_version: 'threadpass.trust-admin-roots.1';
  roots: Array<{ trust_domain_id: string; authorization_ref: string; pinned_at: string }>;
}

function adminRootsPath(homeDir: string): string {
  return path.join(homeDir, 'trusted-device-admin-roots.json');
}

export function loadTrustedAdminRoots(homeDir: string): TrustedAdminRootsRegistry {
  const file = adminRootsPath(homeDir);
  if (!fs.existsSync(file)) return { schema_version: 'threadpass.trust-admin-roots.1', roots: [] };
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as TrustedAdminRootsRegistry;
    return { schema_version: 'threadpass.trust-admin-roots.1', roots: Array.isArray(parsed.roots) ? parsed.roots : [] };
  } catch {
    return { schema_version: 'threadpass.trust-admin-roots.1', roots: [] };
  }
}

export function pinTrustedAdminRoot(homeDir: string, trustDomain: string, authorizationRef: string): void {
  const reg = loadTrustedAdminRoots(homeDir);
  if (!reg.roots.some((r) => r.trust_domain_id === trustDomain && r.authorization_ref === authorizationRef)) {
    reg.roots.push({ trust_domain_id: trustDomain, authorization_ref: authorizationRef, pinned_at: new Date().toISOString() });
    fs.writeFileSync(adminRootsPath(homeDir), JSON.stringify(reg, null, 2), { mode: 0o600 });
  }
}

export function ensureGenesisTrustAdminAuthorization(
  homeDir: string,
  identity: LocalDeviceIdentity,
  namespaceId: string,
  spaceId: string,
): DeviceTrustAdminAuthorization {
  const existing = readTrustEvidence(homeDir).find((e): e is DeviceTrustAdminAuthorization =>
    (e as DeviceTrustAdminAuthorization).schema_version === 'threadpass.trust-admin-auth.1' &&
    (e as DeviceTrustAdminAuthorization).trust_domain_id === trustDomainId(namespaceId, spaceId) &&
    (e as DeviceTrustAdminAuthorization).grantee_device_id === identity.device_id &&
    !(e as DeviceTrustAdminAuthorization).parent_authorization_ref,
  );
  if (existing) return existing;
  const unsigned: Omit<DeviceTrustAdminAuthorization, 'signature_b64'> = {
    schema_version: 'threadpass.trust-admin-auth.1',
    authorization_id: newId('tauth', 8),
    trust_domain_id: trustDomainId(namespaceId, spaceId),
    grantee_device_id: identity.device_id,
    issuer_device_id: identity.device_id,
    allowed_operations: ['pin', 'retire', 'revoke', 'delegate'],
    causal_predecessors: [],
    issued_at: new Date().toISOString(),
  };
  const signed = signCanonicalObject(identity, unsigned);
  writeEvidence(homeDir, trustAuthorizationPath(signed), signed);
  pinTrustedAdminRoot(homeDir, signed.trust_domain_id, canonicalObjectHash(signed));
  return signed;
}

export function issueTrustAdminAuthorization(params: {
  homeDir: string;
  identity: LocalDeviceIdentity;
  namespaceId: string;
  spaceId: string;
  granteeDeviceId: string;
  allowedOperations: Array<'pin' | 'retire' | 'revoke' | 'delegate'>;
  notAfter?: string;
  parentAuthorization?: DeviceTrustAdminAuthorization;
}): DeviceTrustAdminAuthorization {
  const parent = params.parentAuthorization ?? ensureGenesisTrustAdminAuthorization(params.homeDir, params.identity, params.namespaceId, params.spaceId);
  if (parent.grantee_device_id !== params.identity.device_id) throw new Error('parent trust-admin authorization does not belong to issuer');
  if (!parent.allowed_operations.includes('delegate')) throw new Error('parent trust-admin authorization does not allow delegate');
  if (!params.allowedOperations.every((op) => parent.allowed_operations.includes(op))) {
    throw new Error('delegated trust-admin authorization expands parent operations');
  }
  if (parent.not_after && (!params.notAfter || Date.parse(params.notAfter) > Date.parse(parent.not_after))) {
    throw new Error('delegated trust-admin authorization extends beyond parent not_after');
  }
  const unsigned: Omit<DeviceTrustAdminAuthorization, 'signature_b64'> = {
    schema_version: 'threadpass.trust-admin-auth.1',
    authorization_id: newId('tauth', 8),
    trust_domain_id: parent.trust_domain_id,
    grantee_device_id: params.granteeDeviceId,
    issuer_device_id: params.identity.device_id,
    parent_authorization_ref: canonicalObjectHash(parent),
    allowed_operations: [...new Set(params.allowedOperations)].sort() as Array<'pin' | 'retire' | 'revoke' | 'delegate'>,
    ...(params.notAfter ? { not_after: params.notAfter } : {}),
    causal_predecessors: [parent.authorization_id],
    issued_at: new Date().toISOString(),
  };
  const signed = signCanonicalObject(params.identity, unsigned);
  writeEvidence(params.homeDir, trustAuthorizationPath(signed), signed);
  return signed;
}

export function issueTrustTransition(params: {
  homeDir: string;
  identity: LocalDeviceIdentity;
  namespaceId: string;
  spaceId: string;
  subjectDeviceId: string;
  subjectPublicKeySpkiB64: string;
  transition: 'pin' | 'retire' | 'revoke';
  fromStatus?: DeviceKeyStatus;
  toStatus: DeviceKeyStatus;
  pinnedTxnIds?: string[];
  reason?: string;
  authorization?: DeviceTrustAdminAuthorization;
}): DeviceTrustTransition {
  const auth = params.authorization ?? ensureGenesisTrustAdminAuthorization(params.homeDir, params.identity, params.namespaceId, params.spaceId);
  if (auth.grantee_device_id !== params.identity.device_id || !auth.allowed_operations.includes(params.transition)) {
    throw new Error('trust-admin authorization does not cover issuer/operation');
  }
  const transitions = readTrustEvidence(params.homeDir).filter((e): e is DeviceTrustTransition =>
    (e as DeviceTrustTransition).schema_version === 'threadpass.device-trust.1' &&
    (e as DeviceTrustTransition).trust_domain_id === auth.trust_domain_id &&
    (e as DeviceTrustTransition).subject_device_id === params.subjectDeviceId,
  );
  const epoch = Math.max(0, ...transitions.map((t) => t.trust_epoch)) + 1;
  const unsigned: Omit<DeviceTrustTransition, 'signature_b64'> = {
    schema_version: 'threadpass.device-trust.1',
    transition_id: newId('trusttx', 8),
    trust_domain_id: auth.trust_domain_id,
    subject_device_id: params.subjectDeviceId,
    subject_public_key_spki_b64: params.subjectPublicKeySpkiB64,
    transition: params.transition,
    ...(params.fromStatus ? { from_status: params.fromStatus } : {}),
    to_status: params.toStatus,
    trust_epoch: epoch,
    causal_predecessors: transitions.sort((a,b)=>b.trust_epoch-a.trust_epoch).slice(0,1).map((t)=>t.transition_id),
    pinned_txn_ids: [...(params.pinnedTxnIds ?? [])].sort(),
    ...(params.reason ? { reason: params.reason } : {}),
    issuer_device_id: params.identity.device_id,
    trust_admin_authorization_ref: canonicalObjectHash(auth),
    issued_at: new Date().toISOString(),
  };
  const signed = signCanonicalObject(params.identity, unsigned);
  writeEvidence(params.homeDir, trustTransitionPath(signed), signed);
  return signed;
}

function keyMap(keys: readonly TrustedDeviceKey[]): Map<string, TrustedDeviceKey> {
  return new Map(keys.map((k) => [`${k.device_id}|${k.namespace_id}|${k.space_id ?? ''}`, k]));
}

function keyFor(keys: readonly TrustedDeviceKey[], deviceId: string, namespaceId: string, spaceId: string): TrustedDeviceKey | undefined {
  const map = keyMap(keys);
  return map.get(`${deviceId}|${namespaceId}|${spaceId}`) ?? map.get(`${deviceId}|${namespaceId}|`);
}

function pinnedTxnSignatureValid(
  homeDir: string,
  namespaceId: string,
  spaceId: string,
  transition: DeviceTrustTransition,
  txnId: string,
): boolean {
  const certPath = path.join(
    homeDir,
    'namespaces', namespaceId,
    'spaces', spaceId,
    'transactions', 'committed',
    `${txnId}.finalized.json`,
  );
  if (!/^[A-Za-z0-9._-]+$/.test(txnId) || !fs.existsSync(certPath)) return false;
  try {
    const cert = parseCertFilePayload(fs.readFileSync(certPath, 'utf8')).cert as {
      txn_id?: string;
      commit_intent_proof?: {
        txn_id?: string;
        namespace_id?: string;
        space_id?: string;
        signer_device_id?: string;
        public_key_spki_b64?: string;
      };
    };
    const proof = cert.commit_intent_proof;
    return cert.txn_id === txnId &&
      proof?.txn_id === txnId &&
      proof.namespace_id === namespaceId &&
      proof.space_id === spaceId &&
      proof.signer_device_id === transition.subject_device_id &&
      proof.public_key_spki_b64 === transition.subject_public_key_spki_b64 &&
      verifyCommitIntentProofCryptographicBinding(proof as never);
  } catch {
    return false;
  }
}

export interface TrustAdmissionResult {
  accepted: string[];
  quarantined: Array<{ ref: string; reason: string }>;
}

/** Admit signed trust evidence without letting invalid or unauthorized evidence mutate the local trust store. */
// xiaob s2 round-7: signature verification of immutable content-addressed evidence is
// CRYPTO-STATIC — a given (object, key) pair either verifies forever or never does.
// Re-running Ed25519 on every import made cost-per-import linear in the evidence store
// (quadratic total sync cost — a no-attacker fleet-scale performance wedge). The cache
// memoizes ONLY the crypto-static primitive; every time-dependent semantic (expiry,
// issuer retirement, chain narrowing, root pinning) still re-evaluates on every import,
// so the security waterline is bit-identical.
const sigCryptoCache = new Map<string, boolean>();
let sigStats = { hits: 0, misses: 0 };
export function __testTrustEvidenceSigCryptoStats(): { hits: number; misses: number; reset: () => void } {
  return {
    hits: sigStats.hits,
    misses: sigStats.misses,
    reset: () => { sigStats = { hits: 0, misses: 0 }; },
  };
}
function verifyEvidenceSignatureCached<T extends { signature_b64?: string }>(obj: T, publicKeySpkiB64: string): boolean {
  const key = `${canonicalObjectHash(obj)}|${publicKeySpkiB64}`;
  const cached = sigCryptoCache.get(key);
  if (cached !== undefined) {
    sigStats = { hits: sigStats.hits + 1, misses: sigStats.misses };
    return cached;
  }
  const result = verifyCanonicalObjectSignature(obj, publicKeySpkiB64);
  // xiaoc s2r8 ruling: the evidence store is bounded but the cache keyspace is NOT —
  // rejected/quarantined evidence (attacker-controlled spam) also enters the cache, so an
  // unbounded map is a process-lifetime memory growth vector. Bounded insertion-order
  // eviction: hot evidence stays cached, spam churns out.
  if (sigCryptoCache.size >= 4096) {
    const oldest = sigCryptoCache.keys().next().value;
    if (oldest !== undefined) sigCryptoCache.delete(oldest);
  }
  sigCryptoCache.set(key, result);
  sigStats = { hits: sigStats.hits, misses: sigStats.misses + 1 };
  return result;
}

export function admitTrustEvidence(
  homeDir: string,
  namespaceId: string,
  spaceId: string,
  evidence: Array<DeviceTrustTransition | DeviceTrustAdminAuthorization>,
  availableTxnIds: readonly string[],
  options: { trustedRootAuthorizationRefs?: readonly string[]; closureVerifiedTxnIds?: readonly string[] } = {},
): TrustAdmissionResult {
  const accepted: string[] = [];
  const quarantined: Array<{ ref: string; reason: string }> = [];
  let keys = loadTrustedDeviceKeys(homeDir).keys;
  const rootRefs = new Set([
    ...loadTrustedAdminRoots(homeDir).roots.map((r) => r.authorization_ref),
    ...(options.trustedRootAuthorizationRefs ?? []),
  ]);
  const localEvidence = readTrustEvidence(homeDir);
  // xiaob 10+10 round-3: the authorization validation pool must be the UNION of package and
  // locally-resident evidence. Pre-fix only the current package's authorizations were
  // validated — in federation multi-source sync a transition legitimately arrives from a
  // device whose evidence store never held the authorizing chain (the chain lives on the
  // genesis device and already resides locally on the receiver). The transition then failed
  // admission as 'missing verified trust-admin authorization' with no possible healing
  // retransmission — a permanent fleet-expansion wedge. Local authorizations re-validate
  // through the exact same pipeline (shape, issuer signature, chain narrowing, expiry), so
  // the security waterline is unchanged: an authorization that no longer validates (issuer
  // retired, expiry passed) correctly stops authorizing new transitions.
  const packageAuths = evidence.filter((e): e is DeviceTrustAdminAuthorization => (e as DeviceTrustAdminAuthorization).schema_version === 'threadpass.trust-admin-auth.1');
  const seenAuthHashes = new Set(packageAuths.map((a) => canonicalObjectHash(a)));
  const auths: DeviceTrustAdminAuthorization[] = [...packageAuths];
  for (const e of localEvidence) {
    if ((e as DeviceTrustAdminAuthorization).schema_version !== 'threadpass.trust-admin-auth.1') continue;
    const a = e as DeviceTrustAdminAuthorization;
    const h = canonicalObjectHash(a);
    if (!seenAuthHashes.has(h)) { auths.push(a); seenAuthHashes.add(h); }
  }
  const transitions = evidence.filter((e): e is DeviceTrustTransition => (e as DeviceTrustTransition).schema_version === 'threadpass.device-trust.1');
  const localTransitionIds = new Set(localEvidence.map((e) => (e as DeviceTrustTransition).transition_id).filter(Boolean));
  const localAuthorizationIds = new Set(localEvidence.map((e) => (e as DeviceTrustAdminAuthorization).authorization_id).filter(Boolean));
  const knownTransitionIds = new Set(localTransitionIds);
  const knownAuthorizationIds = new Set(localAuthorizationIds);
  const knownCanonicalTransitions = new Set(
    localEvidence
      .filter((e) => (e as DeviceTrustTransition).schema_version === 'threadpass.device-trust.1')
      .map((e) => canonicalJson(e)),
  );
  for (const t of transitions) knownTransitionIds.add(t.transition_id);
  for (const a of auths) knownAuthorizationIds.add(a.authorization_id);
  for (const t of transitions) {
    if (!t.causal_predecessors.every((pred) => knownTransitionIds.has(pred))) {
      quarantined.push({ ref: t.transition_id, reason: 'missing trust transition causal predecessor' });
    }
  }
  for (const a of auths) {
    if (!a.causal_predecessors.every((pred) => knownAuthorizationIds.has(pred))) {
      quarantined.push({ ref: a.authorization_id, reason: 'missing trust-admin authorization causal predecessor' });
    }
  }
  const validAuths = new Map<string, DeviceTrustAdminAuthorization>();
  let progressed = true;
  while (progressed) {
    progressed = false;
    for (const a of auths) {
      const ref = canonicalObjectHash(a);
      if (validAuths.has(ref)) continue;
      if (!validAuthorizationShape(a, namespaceId, spaceId)) { quarantined.push({ ref: a.authorization_id ?? 'unknown-auth', reason: 'invalid authorization schema/domain' }); continue; }
      if (quarantined.some((q) => q.ref === a.authorization_id)) continue;
      if (!a.causal_predecessors.every((pred) => localAuthorizationIds.has(pred) || accepted.includes(pred))) continue;
      const issuerKey = keyFor(keys, a.issuer_device_id, namespaceId, spaceId);
      if (!issuerKey || issuerKey.status !== 'active' || !verifyEvidenceSignatureCached(a, issuerKey.public_key_spki_b64)) continue;
      if (a.not_after && Date.parse(a.not_after) <= Date.now()) { quarantined.push({ ref: a.authorization_id, reason: 'authorization expired at local admission' }); continue; }
      if (!a.parent_authorization_ref && !rootRefs.has(ref)) {
        quarantined.push({ ref: a.authorization_id, reason: 'root trust-admin authorization is not operator/genesis pinned' });
        continue;
      }
      if (a.parent_authorization_ref) {
        const parent = validAuths.get(a.parent_authorization_ref);
        if (!parent) continue;
        if (!parent.allowed_operations.includes('delegate') || parent.grantee_device_id !== a.issuer_device_id || parent.trust_domain_id !== a.trust_domain_id ||
          !a.allowed_operations.every((op) => parent.allowed_operations.includes(op)) ||
          (parent.not_after && (!a.not_after || Date.parse(a.not_after) > Date.parse(parent.not_after)))) {
          quarantined.push({ ref: a.authorization_id, reason: 'delegated authorization does not monotonically narrow parent' }); continue;
        }
      }
      validAuths.set(ref, a);
      if (!a.parent_authorization_ref) pinTrustedAdminRoot(homeDir, a.trust_domain_id, ref);
      accepted.push(a.authorization_id); progressed = true;
    }
  }
  for (const a of auths) {
    const ref = canonicalObjectHash(a);
    if (!validAuths.has(ref) && !quarantined.some((q) => q.ref === a.authorization_id)) quarantined.push({ ref: a.authorization_id, reason: 'unverified authorization chain' });
  }

  const bySubjectEpoch = new Map<string, DeviceTrustTransition[]>();
  for (const t of transitions) {
    const key = `${t.subject_device_id}|${t.trust_epoch}`;
    const arr = bySubjectEpoch.get(key) ?? []; arr.push(t); bySubjectEpoch.set(key, arr);
  }
  for (const arr of bySubjectEpoch.values()) {
    if (new Set(arr.map((t) => canonicalJson(t))).size > 1) {
      for (const t of arr) quarantined.push({ ref: t.transition_id, reason: 'trust_transition_conflict' });
    }
  }
  const conflicted = new Set(quarantined.map((q) => q.ref));
  for (const t of transitions.sort((a,b)=>a.trust_epoch-b.trust_epoch)) {
    if (conflicted.has(t.transition_id)) continue;
    const fail = (reason: string) => quarantined.push({ ref: t.transition_id, reason });
    if (!validTransitionShape(t, namespaceId, spaceId)) { fail('invalid transition schema/domain'); continue; }
    if (quarantined.some((q) => q.ref === t.transition_id && q.reason === 'missing trust transition causal predecessor')) continue;
    if (!t.causal_predecessors.every((pred) => localTransitionIds.has(pred) || accepted.includes(pred))) { fail('unverified trust transition causal predecessor'); continue; }
    if (!t.pinned_txn_ids.every((id) => availableTxnIds.includes(id))) { fail('pinned txn evidence missing from synchronized closure'); continue; }
    if (!t.pinned_txn_ids.every((id) => pinnedTxnSignatureValid(homeDir, namespaceId, spaceId, t, id))) { fail('pinned txn signature/key validation failed'); continue; }
    if (options.closureVerifiedTxnIds && !t.pinned_txn_ids.every((id) => options.closureVerifiedTxnIds?.includes(id))) {
      fail('pinned txn dependency closure validation failed');
      continue;
    }

    const existing = keyFor(keys, t.subject_device_id, namespaceId, spaceId);
    if (existing && existing.public_key_spki_b64 !== t.subject_public_key_spki_b64) { fail('subject key material changed'); continue; }
    if ((existing?.trust_epoch ?? 0) >= t.trust_epoch && existing) {
      if (existing.trust_epoch === t.trust_epoch && knownCanonicalTransitions.has(canonicalJson(t))) {
        accepted.push(t.transition_id);
      } else {
        const conflictsWithLocal = localEvidence.some((e) =>
          (e as DeviceTrustTransition).schema_version === 'threadpass.device-trust.1' &&
          (e as DeviceTrustTransition).subject_device_id === t.subject_device_id &&
          (e as DeviceTrustTransition).trust_epoch === t.trust_epoch &&
          canonicalJson(e) !== canonicalJson(t),
        );
        fail(conflictsWithLocal ? 'trust_transition_conflict' : 'non-monotonic trust_epoch');
      }
      continue;
    }
    const selfTightening = t.issuer_device_id === t.subject_device_id && (t.transition === 'retire' || t.transition === 'revoke');
    const signingKey = selfTightening ? t.subject_public_key_spki_b64 : keyFor(keys, t.issuer_device_id, namespaceId, spaceId)?.public_key_spki_b64;
    if (!signingKey || !verifyEvidenceSignatureCached(t, signingKey)) { fail('unverifiable issuer signature'); continue; }
    if (!selfTightening) {
      const authRef = t.trust_admin_authorization_ref;
      const auth = authRef ? validAuths.get(authRef) : undefined;
      if (!auth || auth.grantee_device_id !== t.issuer_device_id || !auth.allowed_operations.includes(t.transition)) {
        fail('missing verified trust-admin authorization'); continue;
      }
    } else if (!existing) { fail('self-signed pin cannot activate a new subject'); continue; }
    const current = existing?.status;
    if (current && t.from_status && t.from_status !== current) { fail('from_status does not match local forward lifecycle'); continue; }
    if (!current && t.from_status) { fail('new subject pin must not claim a prior local lifecycle state'); continue; }
    const forward = !current || current === t.to_status ||
      (current === 'active' && (t.to_status === 'retired' || t.to_status === 'revoked')) ||
      (current === 'retired' && t.to_status === 'revoked');
    if (!forward) { fail('lifecycle rollback'); continue; }
    try {
      if (t.to_status === 'active') {
        pinTrustedDeviceKey(homeDir, { device_id: t.subject_device_id, namespace_id: namespaceId, space_id: spaceId, public_key_spki_b64: t.subject_public_key_spki_b64, status: 'active', pinned_txn_ids: t.pinned_txn_ids });
      } else {
        updateTrustedDeviceKeyStatus(homeDir, t.subject_device_id, namespaceId, t.to_status, t.pinned_txn_ids, spaceId);
      }
      const reg = loadTrustedDeviceKeys(homeDir);
      const target = reg.keys.find((k)=>k.device_id===t.subject_device_id && k.namespace_id===namespaceId && k.space_id===spaceId);
      if (target) { target.trust_epoch = Math.max(target.trust_epoch ?? 0, t.trust_epoch); saveTrustedDeviceKeys(homeDir, reg); }
      keys = reg.keys; accepted.push(t.transition_id);
    } catch (error) { fail((error as Error).message); }
  }
  return { accepted, quarantined };
}

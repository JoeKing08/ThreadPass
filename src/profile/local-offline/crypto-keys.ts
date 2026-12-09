import { execFileSync } from 'node:child_process';
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
} from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { canonicalJson, canonicalSha256, newId } from '../../core/canonical.js';
import type { CommitIntentProof, DeviceKeyStatus, TrustedDeviceKey } from '../../core/types.js';
import { ensureExclusiveAcl } from './acl-and-fs.js';

export type MachineFingerprintSource =
  | 'win_machine_guid'
  | 'linux_machine_id'
  | 'macos_platform_uuid'
  | 'host_fallback'
  | 'env_override';

export interface LocalMachineIdentity {
  machine_fingerprint: string;
  hostname: string;
  platform: string;
  fingerprint_source: MachineFingerprintSource;
}

let cachedDefaultMachineIdentity: LocalMachineIdentity | undefined;

function hashMachineSeed(source: MachineFingerprintSource, rawSeed: string): string {
  const hex = createHash('sha256')
    .update(`threadpass-machine-v1|${source}|${rawSeed.trim()}`, 'utf8')
    .digest('hex');
  return `mach_${hex.slice(0, 12)}`;
}

/**
 * Resolves a stable, privacy-preserving OS-installation machine fingerprint (`mach_<12hex>`),
 * invariant across distinct `THREADPASS_HOME` directories on the same host machine.
 */
export function resolveMachineFingerprint(): LocalMachineIdentity {
  const envSeed = process.env.THREADPASS_MACHINE_ID_SEED?.trim();
  const hostname = process.env.THREADPASS_HOSTNAME_OVERRIDE?.trim() || os.hostname();
  const platform = os.platform();
  if (envSeed) {
    return {
      machine_fingerprint: hashMachineSeed('env_override', envSeed),
      hostname,
      platform,
      fingerprint_source: 'env_override',
    };
  }
  if (cachedDefaultMachineIdentity && cachedDefaultMachineIdentity.hostname === hostname) {
    return cachedDefaultMachineIdentity;
  }

  let source: MachineFingerprintSource = 'host_fallback';
  let rawId = '';

  try {
    if (platform === 'win32') {
      const out = execFileSync(
        'reg.exe',
        ['query', 'HKLM\\SOFTWARE\\Microsoft\\Cryptography', '/v', 'MachineGuid'],
        { encoding: 'utf8', timeout: 2000, windowsHide: true },
      );
      const m = out.match(/MachineGuid\s+REG_\w+\s+([^\r\n]+)/i);
      if (m && m[1]?.trim()) {
        source = 'win_machine_guid';
        rawId = m[1].trim().toLowerCase();
      }
    } else if (platform === 'linux') {
      for (const candidate of ['/etc/machine-id', '/var/lib/dbus/machine-id']) {
        if (fs.existsSync(candidate)) {
          const val = fs.readFileSync(candidate, 'utf8').trim();
          if (val) {
            source = 'linux_machine_id';
            rawId = val.toLowerCase();
            break;
          }
        }
      }
    } else if (platform === 'darwin') {
      const out = execFileSync(
        'ioreg',
        ['-rd1', '-c', 'IOPlatformExpertDevice'],
        { encoding: 'utf8', timeout: 2000 },
      );
      const m = out.match(/"IOPlatformUUID"\s*=\s*"([^"]+)"/i);
      if (m && m[1]?.trim()) {
        source = 'macos_platform_uuid';
        rawId = m[1].trim().toLowerCase();
      }
    }
  } catch {
    // Fall back deterministically to host OS characteristics below
  }

  if (!rawId) {
    source = 'host_fallback';
    let user = '';
    try {
      user = os.userInfo().username;
    } catch {
      user = '';
    }
    rawId = `${platform}|${os.arch()}|${hostname}|${os.cpus()?.[0]?.model ?? ''}|${user}`;
  }

  const identity: LocalMachineIdentity = {
    machine_fingerprint: hashMachineSeed(source, rawId),
    hostname,
    platform,
    fingerprint_source: source,
  };
  cachedDefaultMachineIdentity = identity;
  return identity;
}

export interface LocalDeviceIdentity {
  device_id: string;
  public_key_spki_b64: string;
  private_key_pkcs8_b64: string;
  created_at: string;
  /**
   * X25519 encryption keypair for receiving wrapped memory keys (memory bank v1.1).
   * Separate from the Ed25519 signing identity on purpose: cross-protocol key reuse
   * (signing key doubling as a DH key via edwards-to-montgomery conversion) is a
   * known cross-protocol attack surface. Lazily backfilled for pre-v1.1 identities.
   */
  encryption_public_key_spki_b64?: string;
  encryption_private_key_pkcs8_b64?: string;
}

export interface TrustedKeysRegistry {
  schema_version: string;
  keys: TrustedDeviceKey[];
}

export function loadOrCreateDeviceIdentity(
  homeDir: string,
): LocalDeviceIdentity {
  const keysDir = path.join(homeDir, 'device-identity');
  ensureExclusiveAcl(keysDir, 'dir');
  const idFile = path.join(keysDir, 'device-key.json');
  if (fs.existsSync(idFile)) {
    const loaded = JSON.parse(fs.readFileSync(idFile, 'utf8')) as LocalDeviceIdentity;
    // lazy backfill: pre-v1.1 identities gain their encryption keypair on first load
    if (!loaded.encryption_public_key_spki_b64 || !loaded.encryption_private_key_pkcs8_b64) {
      const enc = generateKeyPairSync('x25519');
      loaded.encryption_public_key_spki_b64 = Buffer.from(
        enc.publicKey.export({ type: 'spki', format: 'der' }),
      ).toString('base64');
      loaded.encryption_private_key_pkcs8_b64 = Buffer.from(
        enc.privateKey.export({ type: 'pkcs8', format: 'der' }),
      ).toString('base64');
      fs.writeFileSync(idFile, JSON.stringify(loaded, null, 2), 'utf8');
      ensureExclusiveAcl(idFile, 'file');
    }
    return loaded;
  }
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pubDer = publicKey.export({ type: 'spki', format: 'der' });
  const privDer = privateKey.export({ type: 'pkcs8', format: 'der' });
  const enc = generateKeyPairSync('x25519');
  const identity: LocalDeviceIdentity = {
    device_id: newId('dev', 8),
    public_key_spki_b64: Buffer.from(pubDer).toString('base64'),
    private_key_pkcs8_b64: Buffer.from(privDer).toString('base64'),
    encryption_public_key_spki_b64: Buffer.from(
      enc.publicKey.export({ type: 'spki', format: 'der' }),
    ).toString('base64'),
    encryption_private_key_pkcs8_b64: Buffer.from(
      enc.privateKey.export({ type: 'pkcs8', format: 'der' }),
    ).toString('base64'),
    created_at: new Date().toISOString(),
  };
  fs.writeFileSync(idFile, JSON.stringify(identity, null, 2), 'utf8');
  ensureExclusiveAcl(idFile, 'file');
  return identity;
}


export function canonicalObjectWithoutSignature<T extends { signature_b64?: string }>(obj: T): Omit<T, 'signature_b64'> {
  const { signature_b64: _signature_b64, ...unsigned } = obj;
  return unsigned as Omit<T, 'signature_b64'>;
}

export function canonicalObjectHash<T extends { signature_b64?: string }>(obj: T): string {
  return canonicalSha256(canonicalObjectWithoutSignature(obj));
}

export function signCanonicalObject<T extends Record<string, unknown>>(
  identity: LocalDeviceIdentity,
  unsigned: T,
): T & { signature_b64: string } {
  const privKey = createPrivateKey({
    key: Buffer.from(identity.private_key_pkcs8_b64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const sig = cryptoSign(null, Buffer.from(canonicalJson(unsigned), 'utf8'), privKey);
  return { ...unsigned, signature_b64: sig.toString('base64') };
}

export function verifyCanonicalObjectSignature<T extends { signature_b64?: string }>(
  obj: T,
  publicKeySpkiB64: string,
): boolean {
  if (!obj.signature_b64) return false;
  try {
    const pubKey = createPublicKey({
      key: Buffer.from(publicKeySpkiB64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    return cryptoVerify(
      null,
      Buffer.from(canonicalJson(canonicalObjectWithoutSignature(obj)), 'utf8'),
      pubKey,
      Buffer.from(obj.signature_b64, 'base64'),
    );
  } catch {
    return false;
  }
}

export function commitIntentSigningPayload(
  proof: Omit<CommitIntentProof, 'signature_b64'>,
): Buffer {
  return Buffer.from(canonicalJson(proof), 'utf8');
}

export function signCommitIntentProof(
  identity: LocalDeviceIdentity,
  fields: Omit<
    CommitIntentProof,
    'proof_type' | 'mode' | 'signer_device_id' | 'public_key_spki_b64' | 'signature_b64'
  >,
  mode: 'ed25519_signed' | 'local_hash_integrity' = 'ed25519_signed',
): CommitIntentProof {
  if (mode === 'local_hash_integrity') {
    return {
      proof_type: 'signed_attestation',
      mode: 'local_hash_integrity',
      ...fields,
      signer_device_id: identity.device_id,
    };
  }

  const base: Omit<CommitIntentProof, 'signature_b64'> = {
    proof_type: 'signed_attestation',
    mode: 'ed25519_signed',
    ...fields,
    signer_device_id: identity.device_id,
    public_key_spki_b64: identity.public_key_spki_b64,
  };
  const privKey = createPrivateKey({
    key: Buffer.from(identity.private_key_pkcs8_b64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const sig = cryptoSign(null, commitIntentSigningPayload(base), privKey);
  return {
    ...base,
    signature_b64: sig.toString('base64'),
  };
}

/**
 * Verifies only the cryptographic binding between a proof and its embedded public key.
 * This is integrity validation, not a trust decision; callers must separately check
 * trusted_device_keys when activating committed state.
 */
export function verifyCommitIntentProofCryptographicBinding(proof: CommitIntentProof): boolean {
  if (proof.mode !== 'ed25519_signed' || !proof.signature_b64 || !proof.public_key_spki_b64) {
    return false;
  }
  const { signature_b64, ...unsigned } = proof;
  try {
    const pubKey = createPublicKey({
      key: Buffer.from(proof.public_key_spki_b64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    return cryptoVerify(
      null,
      commitIntentSigningPayload(unsigned),
      pubKey,
      Buffer.from(signature_b64, 'base64'),
    );
  } catch {
    return false;
  }
}

export function verifyCommitIntentProofSignature(
  proof: CommitIntentProof,
  trustedKeys: readonly TrustedDeviceKey[],
  txnId: string,
  namespaceId: string,
  spaceId: string,
): {
  valid: boolean;
  reason?: string;
  keyStatus?: DeviceKeyStatus;
} {
  if (proof.mode === 'local_hash_integrity') {
    return {
      valid: false,
      reason: 'local_hash_integrity proof is valid only for single-device local mode, not trusted_device_keys verification',
    };
  }
  if (!proof.signature_b64 || !proof.public_key_spki_b64) {
    return { valid: false, reason: 'Missing Ed25519 signature or public key' };
  }
  if (proof.txn_id !== txnId || proof.namespace_id !== namespaceId || proof.space_id !== spaceId) {
    return {
      valid: false,
      reason: `Commit intent proof scope mismatch for txn ${txnId}`,
    };
  }

  const keyEntry = trustedKeys.find(
    (k) => k.device_id === proof.signer_device_id && k.namespace_id === namespaceId && k.space_id === spaceId,
  ) ?? trustedKeys.find(
    (k) => k.device_id === proof.signer_device_id && k.namespace_id === namespaceId && k.space_id === undefined,
  );
  if (!keyEntry) {
    return {
      valid: false,
      reason: `Device ${proof.signer_device_id} is not out-of-band pinned in trusted_device_keys for namespace ${namespaceId}`,
    };
  }
  if (keyEntry.public_key_spki_b64 !== proof.public_key_spki_b64) {
    return {
      valid: false,
      reason: `Public key mismatch for device ${proof.signer_device_id}`,
    };
  }

  const sigValid = verifyCommitIntentProofCryptographicBinding(proof);
  if (!sigValid) {
    return {
      valid: false,
      reason: `Invalid Ed25519 signature from device ${proof.signer_device_id}`,
    };
  }

  if (keyEntry.status === 'active') {
    return { valid: true, keyStatus: 'active' };
  }
  const trustOrderingReason = (status: 'retired' | 'revoked'): string => {
    if (proof.observed_trust_epoch === undefined) {
      return `legacy_trust_unlinked: txn ${txnId} has no observed_trust_epoch and key ${proof.signer_device_id} is ${status}`;
    }
    if (keyEntry.trust_epoch !== undefined && proof.observed_trust_epoch >= keyEntry.trust_epoch) {
      return `post_${status}_use: txn ${txnId} observed trust_epoch ${proof.observed_trust_epoch} for ${proof.signer_device_id}`;
    }
    return `trust_concurrent_unknown: txn ${txnId} observed trust_epoch ${proof.observed_trust_epoch}, local key epoch ${keyEntry.trust_epoch ?? 'unknown'}`;
  };
  if (keyEntry.status === 'retired') {
    if (keyEntry.pinned_txn_ids.includes(txnId)) {
      return { valid: true, keyStatus: 'retired' };
    }
    return {
      valid: false,
      keyStatus: 'retired',
      reason: `${trustOrderingReason('retired')}; txn is not in pinned_txn_ids`,
    };
  }
  // revoked: fail-closed unless explicitly checkpoint-pinned before compromise audit
  if (keyEntry.pinned_txn_ids.includes(txnId)) {
    return { valid: true, keyStatus: 'revoked' };
  }
  return {
    valid: false,
    keyStatus: 'revoked',
    reason: `${trustOrderingReason('revoked')}; txn is not checkpoint-pinned`,
  };
}

export function loadTrustedDeviceKeys(homeDir: string): TrustedKeysRegistry {
  const filePath = path.join(homeDir, 'trusted-device-keys.json');
  if (!fs.existsSync(filePath)) {
    return { schema_version: '1.0.0', keys: [] };
  }
  return JSON.parse(fs.readFileSync(filePath, 'utf8')) as TrustedKeysRegistry;
}

export function saveTrustedDeviceKeys(
  homeDir: string,
  registry: TrustedKeysRegistry,
): void {
  ensureExclusiveAcl(homeDir, 'dir');
  const filePath = path.join(homeDir, 'trusted-device-keys.json');
  fs.writeFileSync(filePath, JSON.stringify(registry, null, 2), 'utf8');
  ensureExclusiveAcl(filePath, 'file');
}

export function pinTrustedDeviceKey(
  homeDir: string,
  entry: Omit<TrustedDeviceKey, 'pinned_at' | 'pinned_txn_ids'> & {
    pinned_txn_ids?: string[];
  },
): TrustedDeviceKey {
  const reg = loadTrustedDeviceKeys(homeDir);
  const existing = reg.keys.find(
    (k) =>
      k.device_id === entry.device_id &&
      k.namespace_id === entry.namespace_id &&
      k.space_id === entry.space_id,
  );
  if (existing) {
    if (existing.public_key_spki_b64 !== entry.public_key_spki_b64) {
      throw new Error(
        `Trusted device key ${entry.device_id} is already pinned with different public key material; rotate by pinning a new device identity and retiring/revoking the old one`,
      );
    }
    if (existing.status !== 'active' && entry.status === 'active') {
      throw new Error(
        `Trusted device key ${entry.device_id} is ${existing.status} and cannot be reactivated through pin; revocation/retirement is forward-only`,
      );
    }
    if (existing.status !== entry.status) {
      throw new Error(
        `Trusted device key ${entry.device_id} status must transition through updateTrustedDeviceKeyStatus, not pin`,
      );
    }
    // additive encryption-key backfill: a re-pin may supply the X25519 encryption key
    // the original pin lacked, but must never silently rotate existing material
    if (
      existing.encryption_public_key_spki_b64 &&
      entry.encryption_public_key_spki_b64 &&
      existing.encryption_public_key_spki_b64 !== entry.encryption_public_key_spki_b64
    ) {
      throw new Error(
        `Trusted device key ${entry.device_id} is already pinned with different encryption key material; rotate by pinning a new device identity`,
      );
    }
    let backfilled = false;
    if (!existing.encryption_public_key_spki_b64 && entry.encryption_public_key_spki_b64) {
      existing.encryption_public_key_spki_b64 = entry.encryption_public_key_spki_b64;
      backfilled = true;
    }
    const incomingNote = entry.note ?? existing.note;
    const newTxns = entry.pinned_txn_ids ?? [];
    const mergedTxns =
      newTxns.length > 0
        ? [...new Set([...existing.pinned_txn_ids, ...newTxns])]
        : existing.pinned_txn_ids;
    const unchanged =
      !backfilled &&
      existing.note === incomingNote &&
      mergedTxns.length === existing.pinned_txn_ids.length;
    if (unchanged) {
      return existing;
    }
    existing.note = incomingNote;
    existing.pinned_txn_ids = mergedTxns;
    saveTrustedDeviceKeys(homeDir, reg);
    return existing;
  }
  const created: TrustedDeviceKey = {
    ...entry,
    pinned_at: new Date().toISOString(),
    pinned_txn_ids: entry.pinned_txn_ids ?? [],
  };
  reg.keys.push(created);
  saveTrustedDeviceKeys(homeDir, reg);
  return created;
}

export function updateTrustedDeviceKeyStatus(
  homeDir: string,
  deviceId: string,
  namespaceId: string,
  status: DeviceKeyStatus,
  addPinnedTxnIds: readonly string[] = [],
  spaceId?: string,
): TrustedDeviceKey {
  const reg = loadTrustedDeviceKeys(homeDir);
  let found = spaceId
    ? reg.keys.find((k) => k.device_id === deviceId && k.namespace_id === namespaceId && k.space_id === spaceId)
    : reg.keys.find((k) => k.device_id === deviceId && k.namespace_id === namespaceId);
  if (spaceId && !found) {
    const namespaceWide = reg.keys.find((k) => k.device_id === deviceId && k.namespace_id === namespaceId && k.space_id === undefined);
    if (namespaceWide) {
      found = { ...namespaceWide, space_id: spaceId, pinned_txn_ids: [...namespaceWide.pinned_txn_ids] };
      reg.keys.push(found);
    }
  }
  if (!found) {
    throw new Error(
      `Trusted device key ${deviceId} not found for namespace ${namespaceId}`,
    );
  }
  const forwardOnly =
    (found.status === 'active' && (status === 'retired' || status === 'revoked')) ||
    (found.status === 'retired' && status === 'revoked') ||
    found.status === status;
  if (!forwardOnly) {
    throw new Error(
      `Invalid trusted device key lifecycle transition ${found.status} -> ${status}; lifecycle is forward-only active -> retired -> revoked`,
    );
  }
  if (found.status !== status) {
    // record the transition moment at the mutation write path (r4-fix) — scan-time
    // backfill is forbidden because it would fabricate the evidence it claims to read
    found.status_history = [...(found.status_history ?? []), { status, at: new Date().toISOString() }];
  }
  found.status = status;
  if (addPinnedTxnIds.length > 0) {
    found.pinned_txn_ids = [
      ...new Set([...found.pinned_txn_ids, ...addPinnedTxnIds]),
    ];
  }
  saveTrustedDeviceKeys(homeDir, reg);
  return found;
}

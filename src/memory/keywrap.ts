/**
 * Memory key wrapping for cross-device distribution (memory bank v1.1, contract §7).
 *
 * Threat-shape decisions:
 * - Recipient encryption keys are dedicated X25519 pairs, NOT converted Ed25519 signing
 *   keys — cross-protocol key reuse (sign+DH on converted key material) is a known
 *   cross-protocol attack surface and would not survive adversarial review.
 * - Ephemeral-static ECDH + HKDF-SHA256 + AES-256-GCM. The wrap is bound by AAD to
 *   (memory_id, space_id, target_device_id) so a wrap artifact cannot be replayed onto
 *   a different memory, bank, or device than it was produced for.
 * - Unwrap is fail-closed: GCM failure, wrong target device, or key-content conflict
 *   with an existing local key all refuse — never silently overwrite.
 *
 * Wire placement: one JSON artifact per memory key at
 * `<pkg>-wraps/<memory_id>.<target_device_id>.wrap.json` — a SIBLING of the sync package,
 * never inside it: import validation treats unknown package pieces as unexpected and
 * would poison the whole package (xiaoB sync-integration fix; an earlier version of
 * this docstring described the poisonous in-package placement).
 */
import crypto from 'node:crypto';
import { canonicalJson, sha256Hex } from '../core/canonical.js';
import { signCanonicalObject, type LocalDeviceIdentity } from '../profile/local-offline/crypto-keys.js';

const HKDF_INFO = 'threadpass-memory-keywrap-v1';
const KEY_LEN = 32;
const NONCE_LEN = 12;

export interface WrappedMemoryKey {
  version: 1;
  memory_id: string;
  space_id: string;
  target_device_id: string;
  ephemeral_pub_b64: string;
  nonce_b64: string;
  wrapped_b64: string;
  aad_sha256: string;
  created_at: string;
  // xiaob 10+10 round-4: the wrap must be authenticated to the SENDER, not just bound to the
  // recipient. Pre-fix the channel was sibling-of-package with zero sender authentication —
  // anyone holding the recipient's public encryption key could wholesale-craft a wrap passing
  // every check (GCM passes for the author of the ciphertext), permanently wedging memory
  // readability (conflict-refusal blocks the healing correct key) and worse: every forward
  // write of that memory encrypts under the attacker-chosen key. The signature is Ed25519 over
  // the canonical wrap fields, verifiable against pinned trusted device keys.
  signer_device_id: string;
  signature_b64: string;
}

export class KeyWrapError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KeyWrapError';
  }
}

function x25519Public(spkiB64: string): crypto.KeyObject {
  return crypto.createPublicKey({ key: Buffer.from(spkiB64, 'base64'), format: 'der', type: 'spki' });
}

function x25519Private(pkcs8B64: string): crypto.KeyObject {
  return crypto.createPrivateKey({ key: Buffer.from(pkcs8B64, 'base64'), format: 'der', type: 'pkcs8' });
}

function aadFor(memoryId: string, spaceId: string, targetDeviceId: string): { aad: Buffer; aad_sha256: string } {
  const canonical = canonicalJson(['memkey-wrap', memoryId, spaceId, targetDeviceId]);
  return { aad: Buffer.from(canonical, 'utf8'), aad_sha256: sha256Hex(canonical) };
}

function deriveWrappingKey(sharedSecret: Buffer, ephemeralPubB64: string, recipientPubB64: string): Buffer {
  const hkdf = crypto.hkdfSync(
    'sha256',
    sharedSecret,
    Buffer.from(`${ephemeralPubB64}|${recipientPubB64}`, 'utf8'),
    Buffer.from(HKDF_INFO, 'utf8'),
    KEY_LEN,
  );
  return Buffer.from(hkdf);
}

/** Wrap one raw 32-byte memory key for a recipient device's X25519 encryption public key. */
export function wrapMemoryKey(params: {
  memoryId: string;
  spaceId: string;
  targetDeviceId: string;
  recipientEncryptionPubB64: string;
  rawKey: Buffer;
  senderIdentity: LocalDeviceIdentity;
  createdAt?: string;
}): WrappedMemoryKey {
  if (params.rawKey.length !== KEY_LEN) {
    throw new KeyWrapError(`raw memory key must be ${KEY_LEN} bytes, got ${params.rawKey.length}`);
  }
  const ephemeral = crypto.generateKeyPairSync('x25519');
  const ephemeralPubB64 = Buffer.from(ephemeral.publicKey.export({ type: 'spki', format: 'der' })).toString('base64');
  const shared = crypto.diffieHellman({
    privateKey: ephemeral.privateKey,
    publicKey: x25519Public(params.recipientEncryptionPubB64),
  });
  const wrapKey = deriveWrappingKey(shared, ephemeralPubB64, params.recipientEncryptionPubB64);
  const { aad, aad_sha256 } = aadFor(params.memoryId, params.spaceId, params.targetDeviceId);
  const nonce = crypto.randomBytes(NONCE_LEN);
  const cipher = crypto.createCipheriv('aes-256-gcm', wrapKey, nonce);
  cipher.setAAD(aad);
  const body = Buffer.concat([cipher.update(params.rawKey), cipher.final()]);
  const tag = cipher.getAuthTag();
  const unsigned = {
    version: 1 as const,
    memory_id: params.memoryId,
    space_id: params.spaceId,
    target_device_id: params.targetDeviceId,
    ephemeral_pub_b64: ephemeralPubB64,
    nonce_b64: nonce.toString('base64'),
    wrapped_b64: Buffer.concat([body, tag]).toString('base64'),
    aad_sha256,
    created_at: params.createdAt ?? new Date().toISOString(),
    signer_device_id: params.senderIdentity.device_id,
  };
  return signCanonicalObject(params.senderIdentity, unsigned);
}

/**
 * Unwrap a memory key using the recipient's own X25519 private key.
 * Fail-closed on: wrong target device, version mismatch, AAD binding mismatch,
 * or GCM authentication failure (tampering / wrong recipient key).
 */
export function unwrapMemoryKey(params: {
  wrap: WrappedMemoryKey;
  recipientDeviceId: string;
  recipientEncryptionPrivB64: string;
  recipientEncryptionPubB64: string;
}): { memory_id: string; space_id: string; rawKey: Buffer } {
  const w = params.wrap;
  if (w.version !== 1) throw new KeyWrapError(`unsupported wrap version ${w.version}`);
  if (w.target_device_id !== params.recipientDeviceId) {
    throw new KeyWrapError(
      `wrap for ${w.memory_id} targets device ${w.target_device_id}, not ${params.recipientDeviceId} — refusing`,
    );
  }
  const { aad, aad_sha256 } = aadFor(w.memory_id, w.space_id, w.target_device_id);
  if (aad_sha256 !== w.aad_sha256) {
    throw new KeyWrapError(`wrap for ${w.memory_id} has a broken AAD binding — refusing`);
  }
  let shared: Buffer;
  try {
    shared = crypto.diffieHellman({
      privateKey: x25519Private(params.recipientEncryptionPrivB64),
      publicKey: x25519Public(w.ephemeral_pub_b64),
    });
  } catch {
    throw new KeyWrapError(`wrap for ${w.memory_id} has malformed ephemeral key material — refusing`);
  }
  const wrapKey = deriveWrappingKey(shared, w.ephemeral_pub_b64, params.recipientEncryptionPubB64);
  const nonce = Buffer.from(w.nonce_b64, 'base64');
  const blob = Buffer.from(w.wrapped_b64, 'base64');
  if (blob.length < 16 + KEY_LEN) throw new KeyWrapError(`wrap for ${w.memory_id} is truncated — refusing`);
  const body = blob.subarray(0, blob.length - 16);
  const tag = blob.subarray(blob.length - 16);
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', wrapKey, nonce);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    const rawKey = Buffer.concat([decipher.update(body), decipher.final()]);
    if (rawKey.length !== KEY_LEN) throw new Error('length');
    return { memory_id: w.memory_id, space_id: w.space_id, rawKey };
  } catch {
    throw new KeyWrapError(
      `wrap for ${w.memory_id} fails authentication — tampered artifact or wrong recipient key, refusing`,
    );
  }
}


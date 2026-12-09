/**
 * delegate-init — the operator ceremony that births a distiller sub-identity.
 *
 * One-time, operator-present operation: generates the delegate Ed25519 keypair,
 * signs the delegation certificate with the OWNER device key, pins the delegate
 * in the trusted-keys registry, and writes the identity+cert where the distiller
 * can pick them up. After this, distiller writes are scan-time distinguishable
 * from owner writes — the owner-local verification-grade trust demotion (F2 fix).
 *
 * Usage:
 *   node dist/src/memory/delegate-init.js --home ~/.thp-memory [--days 90] [--ceiling owner_delegated] [--confirm-high-ceiling]
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { loadOrCreateDeviceIdentity, pinTrustedDeviceKey } from '../profile/local-offline/crypto-keys.js';
import { canonicalJson, newId } from '../core/canonical.js';
import type { DelegationCertificate, MemoryTrustTier } from './trust.js';

export interface DelegateInitResult {
  delegate_device_id: string;
  cert_id: string;
  expires_at: string | null;
  identity_path: string;
  cert_path: string;
}

const HIGH_CEILING_TIERS: MemoryTrustTier[] = ['owner_self', 'human_authority'];

export function initDelegate(homeDir: string, options: {
  days?: number;
  ceiling?: MemoryTrustTier;
  confirmHighCeiling?: boolean;
  nowIso?: string;
} = {}): DelegateInitResult {
  const ceiling = options.ceiling ?? 'owner_delegated';
  // second confirmation machine-ified (xiaob Q1 ruling): ceilings above owner_delegated
  // erode the flagship property — distilled inference must never ride the critical floor
  if ((HIGH_CEILING_TIERS as string[]).includes(ceiling) && !options.confirmHighCeiling) {
    throw new Error(
      `ceiling '${ceiling}' defeats the delegation purpose (distilled content must cap below owner_self); ` +
      'pass --confirm-high-ceiling only if you deliberately accept inference riding the critical floor',
    );
  }
  const owner = loadOrCreateDeviceIdentity(homeDir);

  // delegate keypair — raw ed25519, stored outside the owner's key tree (physical
  // isolation is semantic isolation: no delegate key material on machines that don't distill)
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const delegateIdentity = {
    device_id: newId('dev', 8),
    public_key_spki_b64: Buffer.from(publicKey.export({ type: 'spki', format: 'der' })).toString('base64'),
    private_key_pkcs8_b64: Buffer.from(privateKey.export({ type: 'pkcs8', format: 'der' })).toString('base64'),
    created_at: new Date().toISOString(),
  };

  const nowIso = options.nowIso ?? new Date().toISOString();
  const expiresAt = options.days && options.days > 0
    ? new Date(Date.parse(nowIso) + options.days * 86400000).toISOString()
    : null;
  const unsigned = {
    schema_version: 1 as const,
    cert_id: newId('delg', 8),
    delegate_device_id: delegateIdentity.device_id,
    delegate_public_key_spki_b64: delegateIdentity.public_key_spki_b64,
    owner_device_id: owner.device_id,
    owner_public_key_spki_b64: owner.public_key_spki_b64,
    scope: {
      namespaces: ['memory'],
      operation_kinds: ['mem:write', 'mem:update'],
      tier_ceiling: ceiling,
    },
    issued_at: nowIso,
    expires_at: expiresAt,
    revocation_check: 'trusted-keys-presence' as const,
  };
  const ownerPriv = crypto.createPrivateKey({
    key: Buffer.from(owner.private_key_pkcs8_b64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const signature = crypto.sign(null, Buffer.from(canonicalJson(unsigned), 'utf8'), ownerPriv);
  const cert: DelegationCertificate = { ...unsigned, signature_b64: signature.toString('base64') };

  // pin the delegate in trusted keys — commit proofs signed by it must verify at fsck,
  // and revocation becomes the standard forward-only status transition (A4 semantics)
  pinTrustedDeviceKey(homeDir, {
    device_id: delegateIdentity.device_id,
    public_key_spki_b64: delegateIdentity.public_key_spki_b64,
    namespace_id: 'memory',
    space_id: 'bank',
    status: 'active',
    encryption_public_key_spki_b64: '',
  } as never);

  const dir = path.join(homeDir, 'delegate');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const identityPath = path.join(dir, 'delegate-identity.json');
  const certPath = path.join(dir, 'delegate-cert.json');
  fs.writeFileSync(identityPath, JSON.stringify(delegateIdentity, null, 2), { mode: 0o600 });
  fs.writeFileSync(certPath, JSON.stringify(cert, null, 2), { mode: 0o600 });
  return {
    delegate_device_id: delegateIdentity.device_id,
    cert_id: cert.cert_id,
    expires_at: expiresAt,
    identity_path: identityPath,
    cert_path: certPath,
  };
}

export function loadDelegation(homeDir: string): {
  identity: { device_id: string; public_key_spki_b64: string; private_key_pkcs8_b64: string; created_at: string };
  cert: DelegationCertificate;
} | null {
  const identityPath = path.join(homeDir, 'delegate', 'delegate-identity.json');
  const certPath = path.join(homeDir, 'delegate', 'delegate-cert.json');
  if (!fs.existsSync(identityPath) || !fs.existsSync(certPath)) return null;
  try {
    return {
      identity: JSON.parse(fs.readFileSync(identityPath, 'utf8')),
      cert: JSON.parse(fs.readFileSync(certPath, 'utf8')),
    };
  } catch {
    return null;
  }
}

const invokedDirectly = process.argv[1]?.replace(/\\/g, '/').includes('memory/delegate-init');
if (invokedDirectly) {
  const homeIdx = process.argv.indexOf('--home');
  const home = homeIdx >= 0 ? process.argv[homeIdx + 1] : path.join(process.env.HOME ?? process.env.USERPROFILE ?? '.', '.thp-memory');
  const daysIdx = process.argv.indexOf('--days');
  const days = daysIdx >= 0 ? Number(process.argv[daysIdx + 1]) : 90;
  const ceilIdx = process.argv.indexOf('--ceiling');
  const ceiling = ceilIdx >= 0 ? process.argv[ceilIdx + 1] as MemoryTrustTier : undefined;
  const confirmHigh = process.argv.includes('--confirm-high-ceiling');
  try {
    const r = initDelegate(home, { days, ...(ceiling ? { ceiling } : {}), confirmHighCeiling: confirmHigh });
    process.stdout.write(`delegate ${r.delegate_device_id} initialized, cert ${r.cert_id}, expires ${r.expires_at ?? 'never'}\n`);
  } catch (err) {
    process.stderr.write(`delegate-init failed: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  }
}

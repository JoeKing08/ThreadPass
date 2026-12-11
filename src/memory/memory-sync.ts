#!/usr/bin/env node
/**
 * memory-sync — thin operator CLI over the sync-package + key-wrap machinery.
 *
 * Blackboard-model prerequisite (charter §12): multi-machine memory sync must have an
 * operator entry point; the library functions in profile/local-offline/sync-package.ts
 * and memory/bank.ts are API-only. This file is application-layer glue — zero new
 * machinery, zero core/profile changes.
 *
 * Usage:
 *   node dist/src/memory/memory-sync.js device --home ~/.thp-memory
 *     Print this device's device_id + encryption public key (exchange out-of-band).
 *   node dist/src/memory/memory-sync.js export --home ~/.thp-memory --out <dir>
 *       [--target-device <id> --recipient-pub <spki-b64>] [--skip-manifest <file>]
 *     Export sync package; optionally write X25519-wrapped memory keys for the target
 *     device into the sibling <out>-wraps/*.wrap.json (raw keys never leave device).
 *     Wraps must not live inside the package — import validation treats unknown pieces
 *     as unexpected and fails the whole package.
 *   node dist/src/memory/memory-sync.js import --home ~/.thp-memory --pkg <dir>
 *     Import sync package (verified, idempotent), then apply any wrapped keys in the
 *     package targeted at this device.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { LocalOfflineEngine } from '../profile/local-offline/txn-engine.js';
import { exportSyncPackage, importSyncPackage } from '../profile/local-offline/sync-package.js';
import { memoryRegistry } from './schema.js';
import { MemoryBank } from './bank.js';
import { pinTrustedDeviceKey, canonicalObjectHash, verifyCanonicalObjectSignature } from '../profile/local-offline/crypto-keys.js';
import { pinTrustedAdminRoot } from '../profile/local-offline/trust-evidence.js';
import type { WrappedMemoryKey } from './keywrap.js';

function arg(args: string[], name: string): string | undefined {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : undefined;
}

function openBank(homeDir: string): { engine: LocalOfflineEngine; bank: MemoryBank } {
  const engine = new LocalOfflineEngine({ homeDir, registry: memoryRegistry() });
  return { engine, bank: new MemoryBank(engine) };
}

function fail(msg: string): never {
  console.error(`memory-sync: ${msg}`);
  process.exit(1);
}

function main(): void {
  const args = process.argv.slice(2);
  const verb = args[0];
  const home = arg(args, 'home');
  if (!verb || !home) {
    console.log('usage: memory-sync <device|export|import|pin|pin-admin-root> --home <dir> [--out dir] [--pkg dir] [--target-device id] [--recipient-pub b64] [--skip-manifest file] [--wraps dir] [--auth-file json]');
    process.exit(verb ? 1 : 0);
  }
  if (!['device', 'export', 'import', 'pin', 'pin-admin-root'].includes(verb)) fail(`unknown verb: ${verb}`);
  const { engine, bank } = openBank(home);

  if (verb === 'device') {
    const id = engine.identity;
    console.log(JSON.stringify({
      device_id: id.device_id,
      public_key_spki_b64: id.public_key_spki_b64,
      encryption_public_key_spki_b64: id.encryption_public_key_spki_b64 ?? null,
    }, null, 2));
    return;
  }

  if (verb === 'export') {
    const out = arg(args, 'out') ?? fail('export requires --out');
    let skipArtifactPaths: string[] | undefined;
    const skipManifest = arg(args, 'skip-manifest');
    if (skipManifest) {
      const prior = JSON.parse(fs.readFileSync(skipManifest, 'utf8'));
      skipArtifactPaths = (prior.artifact_entries ?? []).map((e: { path: string }) => e.path);
    }
    const report = exportSyncPackage(engine, 'memory', 'bank', out, { skipArtifactPaths });
    const targetDevice = arg(args, 'target-device');
    const recipientPub = arg(args, 'recipient-pub');
    let wrapCount = 0;
    if (targetDevice || recipientPub) {
      if (!targetDevice || !recipientPub) fail('--target-device and --recipient-pub must be given together');
      const wraps = bank.exportWrappedKeys({ targetDeviceId: targetDevice, recipientEncryptionPubB64: recipientPub });
      // Wraps must NOT live inside the sync package: import validation treats unknown
      // pieces as unexpected and fails the whole package. Sibling dir instead.
      const wrapDir = out + '-wraps';
      fs.mkdirSync(wrapDir, { recursive: true });
      for (const w of wraps) {
        fs.writeFileSync(path.join(wrapDir, `${w.memory_id}.${targetDevice}.wrap.json`), JSON.stringify(w, null, 2), { mode: 0o600 });
        wrapCount++;
      }
    }
    console.log(JSON.stringify({ ...report, wrapped_keys: wrapCount }, null, 2));
    return;
  }

  if (verb === 'import') {
    const pkg = arg(args, 'pkg') ?? fail('import requires --pkg');
    const report = importSyncPackage(engine, 'memory', 'bank', pkg);
    // round-4: erasure follows forget evidence wherever sync carries it — replicas shred
    // resident keys for every forgotten memory the package evidences, before any wrap applies
    const shreddedKeys = bank.enforceForgetErasure();
    const wrapDir = arg(args, 'wraps') ?? (pkg + '-wraps');
    const wraps: WrappedMemoryKey[] = [];
    if (fs.existsSync(wrapDir)) {
      for (const f of fs.readdirSync(wrapDir)) {
        if (f.endsWith('.wrap.json')) wraps.push(JSON.parse(fs.readFileSync(path.join(wrapDir, f), 'utf8')));
      }
    }
    const keyReport = wraps.length > 0 ? bank.importWrappedKeys(wraps) : null;
    console.log(JSON.stringify({ ...report, key_import: keyReport, forget_erasure_shredded: shreddedKeys }, null, 2));
    return;
  }

  if (verb === 'pin') {
    // Out-of-band trust pinning: the operator physically carries the source device's
    // `device` output (or its trusted-device-keys.json entries) to this machine.
    // Trust never travels inside sync packages — that would be self-certifying.
    const devFile = arg(args, 'device-file') ?? fail('pin requires --device-file <json>');
    const dev = JSON.parse(fs.readFileSync(devFile, 'utf8'));
    if (typeof dev.device_id !== 'string' || typeof dev.public_key_spki_b64 !== 'string' || !dev.device_id || !dev.public_key_spki_b64) {
      fail('device-file missing required fields device_id/public_key_spki_b64 — refusing to pin unverifiable material');
    }
    const entry = pinTrustedDeviceKey(home, {
      device_id: dev.device_id,
      namespace_id: 'memory',
      space_id: 'bank',
      public_key_spki_b64: dev.public_key_spki_b64,
      encryption_public_key_spki_b64: dev.encryption_public_key_spki_b64 ?? undefined,
      status: 'active',
      note: dev.note ?? 'pinned via memory-sync pin (out-of-band)',
    } as Parameters<typeof pinTrustedDeviceKey>[1]);
    console.log(JSON.stringify({ pinned: entry.device_id, status: entry.status }, null, 2));
    return;
  }

  if (verb === 'pin-admin-root') {
    // s2 round-2: trust-admin root authorizations never self-admit from packages
    // (self-certifying prevention) — without this verb the ONLY operator tooling had no
    // path to pin them, so fleet trust lifecycle (pin/retire/revoke transitions) could
    // never validate anywhere and incident response degenerated to hand-editing JSON on
    // every machine. Same out-of-band discipline as pin: the operator physically carries
    // the root authorization file; the CLI validates shape + signature self-consistency
    // so garbage/partial files never mint a trust anchor.
    const authFile = arg(args, 'auth-file') ?? fail('pin-admin-root requires --auth-file <json>');
    const auth = JSON.parse(fs.readFileSync(authFile, 'utf8')) as Record<string, unknown>;
    const shapeOk =
      auth.schema_version === 'threadpass.trust-admin-auth.1' &&
      typeof auth.authorization_id === 'string' &&
      typeof auth.trust_domain_id === 'string' &&
      typeof auth.grantee_device_id === 'string' &&
      typeof auth.issuer_device_id === 'string' &&
      typeof auth.signature_b64 === 'string' &&
      Array.isArray(auth.allowed_operations);
    if (!shapeOk) fail('auth-file is not a well-formed trust-admin authorization — refusing to pin unverifiable material');
    if (auth.parent_authorization_ref) {
      fail('non-root authorization carries parent_authorization_ref — refusing to pin a delegated authorization as a trust anchor; roots have no parent');
    }
    // the root is self-issued: issuer and grantee are the same device, and the signature
    // must verify against the issuer key embedded in the authorization itself. This check
    // cannot substitute for operator verification of provenance — it only refuses
    // corrupted/tampered files before they become anchors.
    const { signature_b64: _sig, ...unsigned } = auth;
    void _sig;
    // signature verification is MANDATORY and needs an independent key source — the auth
    // object never embeds the issuer key (signCanonicalObject signs bare). Sources in
    // priority order: --issuer-pub (operator carries it with the file, same physical
    // channel), or this device's own identity when the issuer IS this device (genesis
    // re-pin shape). Without either the ceremony cannot verify and must refuse.
    const issuerPubArg = arg(args, 'issuer-pub');
    const issuerPub = issuerPubArg
      ?? (auth.issuer_device_id === engine.identity.device_id ? engine.identity.public_key_spki_b64 : undefined);
    if (!issuerPub) {
      fail('cannot verify the authorization signature — pass --issuer-pub <spki-b64> from the issuer device file (the same out-of-band channel as the auth file)');
    }
    if (!verifyCanonicalObjectSignature(auth as never, issuerPub)) {
      fail('authorization signature does not verify against the issuer key — corrupted or tampered file, refusing to pin');
    }
    void unsigned;
    const ref = canonicalObjectHash(auth as never);
    pinTrustedAdminRoot(home, String(auth.trust_domain_id), ref);
    console.log(JSON.stringify({ pinned: ref, trust_domain_id: auth.trust_domain_id }, null, 2));
    return;
  }

}

main();

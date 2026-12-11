/**
 * Crypto-shredding key store for the memory bank (contract §2).
 * Content keys live OUTSIDE the immutable object store so that forgetting a memory
 * is real deletion: overwrite+unlink the key file and the immutable ciphertext in
 * committed history becomes permanently undecryptable.
 *
 * v1 boundary: keys are local-only. Sync carries ciphertexts fine but key distribution
 * across devices is a v1.1 item (needs device-key wrapping) — cross-device reads are
 * undecryptable until then, fail-closed by construction.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { canonicalJson, sha256Hex } from '../core/canonical.js';

const KEY_LEN = 32;
const NONCE_LEN = 12;

export class MemoryKeyMissingError extends Error {
  constructor(memoryId: string) {
    super(`memory key for ${memoryId} is missing — entry is forgotten or the key tree is damaged`);
    this.name = 'MemoryKeyMissingError';
  }
}

export class MemoryContentIntegrityError extends Error {
  constructor(memoryId: string) {
    super(`ciphertext for ${memoryId} fails GCM authentication — store corruption or wrong key`);
    this.name = 'MemoryContentIntegrityError';
  }
}

function assertSafeKeyComponent(value: string, field: string): void {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error(`${field} ${JSON.stringify(value)} is not a safe key-tree path component`);
  }
}

/**
 * Keys are small but their write must still be atomic: create-then-crash otherwise leaves
 * zero/partial debris that masquerades as key material and wedges recovery (round-6).
 * tmp+rename within the same directory; caller-side existsSync/EEXIST handling preserved.
 */
function atomicWriteKeyFile(p: string, key: Buffer): void {
  const tmp = `${p}.tmp-${process.pid}-${Math.random().toString(16).slice(2)}`;
  fs.writeFileSync(tmp, key, { mode: 0o600, flag: 'wx' });
  try {
    // link(2) is the atomic no-clobber publish: it fails EEXIST if the target appeared
    // meanwhile, so the r11 loser-surfaces-winner semantics survive the tmp indirection
    // (a plain rename would silently clobber the winner — the exact race O_EXCL closed).
    fs.linkSync(tmp, p);
    fs.rmSync(tmp, { force: true });
  } catch (err) {
    try { fs.rmSync(tmp, { force: true }); } catch { /* cleanup best-effort */ }
    throw err;
  }
}

export class MemoryKeyStore {
  constructor(private readonly homeDir: string) {}

  private keyPath(spaceId: string, memoryId: string): string {
    assertSafeKeyComponent(spaceId, 'space_id');
    assertSafeKeyComponent(memoryId, 'memory_id');
    return path.join(this.homeDir, 'memory-keys', spaceId, `${memoryId}.key`);
  }

  /** Returns the existing key or generates+persists a fresh one (0600). Idempotent across revisions. */
  getOrCreateKey(spaceId: string, memoryId: string): Buffer {
    const p = this.keyPath(spaceId, memoryId);
    if (fs.existsSync(p)) {
      const key = fs.readFileSync(p);
      if (key.length !== KEY_LEN) {
        throw new MemoryContentIntegrityError(memoryId);
      }
      return key;
    }
    // creation race (r11 self-scan): existsSync-then-write is TOCTOU — two processes sharing
    // a home (CLI + MCP server is a realistic shape) could both mint different keys, the last
    // write winning and orphaning ciphertext encrypted under the loser (permanent undecryptable
    // memory that was NEVER forgotten — a shredding-invariant violation by accident).
    // O_EXCL creation serializes the race: the loser re-reads the winner's key.
    const key = crypto.randomBytes(KEY_LEN);
    fs.mkdirSync(path.dirname(p), { recursive: true, mode: 0o700 });
    try {
      atomicWriteKeyFile(p, key);
      return key;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'EEXIST') {
        const winner = fs.readFileSync(p);
        if (winner.length !== KEY_LEN) throw new MemoryContentIntegrityError(memoryId);
        return winner;
      }
      throw err;
    }
  }

  readKey(spaceId: string, memoryId: string): Buffer {
    const p = this.keyPath(spaceId, memoryId);
    if (!fs.existsSync(p)) throw new MemoryKeyMissingError(memoryId);
    const key = fs.readFileSync(p);
    if (key.length !== KEY_LEN) throw new MemoryContentIntegrityError(memoryId);
    return key;
  }

  hasKey(spaceId: string, memoryId: string): boolean {
    return fs.existsSync(this.keyPath(spaceId, memoryId));
  }

  /** All memory ids with a local key in this space's key tree. */
  listKeyIds(spaceId: string): string[] {
    assertSafeKeyComponent(spaceId, 'space_id');
    const dir = path.join(this.homeDir, 'memory-keys', spaceId);
    if (!fs.existsSync(dir)) return [];
    return fs.readdirSync(dir)
      .filter((f) => f.endsWith('.key'))
      .map((f) => f.slice(0, -'.key'.length))
      .sort();
  }

  /**
   * Write a key received through the wrap channel. Fail-closed conflict semantics:
   * an existing key with DIFFERENT content is never overwritten (the two devices
   * disagree about the same memory's key — that is evidence of corruption or attack,
   * not a mergeable difference). Identical content is an idempotent no-op.
   */
  writeKeyIfAbsent(spaceId: string, memoryId: string, key: Buffer): 'written' | 'identical' | 'conflict' {
    if (key.length !== KEY_LEN) throw new MemoryContentIntegrityError(memoryId);
    const p = this.keyPath(spaceId, memoryId);
    if (fs.existsSync(p)) {
      const existing = fs.readFileSync(p);
      if (existing.length === KEY_LEN && existing.equals(key)) return 'identical';
      if (existing.length === KEY_LEN) return 'conflict';
      // crash debris (round-6): a create-then-crash leaves a zero/partial-length file that
      // is NOT a key and never was — treating it as conflict evidence wedges the recovery
      // path itself, refusing the correct federation key forever. Debris is preserved aside
      // as evidence (never destroyed) and the correct key accepted. A full-length mismatch
      // stays a hard conflict — that IS a live-key disagreement.
      fs.renameSync(p, `${p}.crash-debris-${existing.length}-${Date.now()}`);
    }
    // same TOCTOU as getOrCreateKey (r11): concurrent conflicting imports could both pass
    // the existsSync check and last-writer-win WITHOUT surfacing the conflict evidence the
    // fail-closed semantics exist to produce. O_EXCL makes the loser observe the winner.
    fs.mkdirSync(path.dirname(p), { recursive: true, mode: 0o700 });
    try {
      atomicWriteKeyFile(p, key);
      return 'written';
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'EEXIST') {
        const existing = fs.readFileSync(p);
        if (existing.length === KEY_LEN && existing.equals(key)) return 'identical';
        return 'conflict';
      }
      throw err;
    }
  }

  /**
   * Crypto-shred: overwrite with random bytes, fsync, unlink. Best-effort physical erasure
   * (CoW/SSD caveat documented in the contract) — the guarantee is logical unrecoverability
   * through every read path, including post-shred backups of the key tree.
   */
  shredKey(spaceId: string, memoryId: string): boolean {
    const p = this.keyPath(spaceId, memoryId);
    // xiaoc 10+10 round-6: erasure follows the memory_id, not the single canonical path.
    // The round-6 atomic write is tmp+link — a crash between tmp write and link leaves
    // `.tmp-*` debris holding FULL key material, and `.crash-debris-*` partials carry
    // brute-force-trivial fractions. A shred that misses them makes forgetting reversible
    // through crash artifacts the canonical-path-only shred never knew existed.
    // xiaob 10+10 round-7: erasure is best-effort-complete across the whole family, never
    // first-failure-aborting. A single locked/poisoned artifact (AV lock, permission bit, a
    // pathological directory collision) must neither shield the remaining key material from
    // erasure nor silently pass — every sibling is attempted, failures aggregate into one
    // loud throw AFTER the family is fully processed.
    const failures: string[] = [];
    const shredOne = (target: string): void => {
      try {
        // directories cannot hold key material — a collision in the debris namespace is
        // namespace evidence but not unshredded bytes; skipping is honest, recursing into
        // rm would be overreach destruction
        if (fs.statSync(target).isDirectory()) return;
        const len = fs.statSync(target).size;
        if (len > 0) {
          const fd = fs.openSync(target, 'r+');
          try {
            fs.writeSync(fd, crypto.randomBytes(len), 0);
            fs.fsyncSync(fd);
          } finally {
            fs.closeSync(fd);
          }
        }
        fs.unlinkSync(target);
      } catch (err) {
        failures.push(`${path.basename(target)}: ${(err as Error).message}`);
      }
    };
    let shredded = false;
    if (fs.existsSync(p)) {
      const before = failures.length;
      shredOne(p);
      shredded = failures.length === before && !fs.existsSync(p);
    }
    // debris family: every sibling belonging to this memory id — tmp crash remnants and
    // quarantined partials. The `.key` infix disambiguates id prefixes (`ab` vs `abc`).
    const dir = path.dirname(p);
    const prefix = `${memoryId}.key`;
    try {
      for (const f of fs.readdirSync(dir)) {
        if (f.startsWith(prefix) && f !== `${memoryId}.key` && fs.existsSync(path.join(dir, f))) {
          shredOne(path.join(dir, f));
        }
      }
    } catch { /* directory itself absent — nothing left to shred */ }
    if (failures.length > 0) {
      throw new Error(`key shred incomplete for ${memoryId} — erasure evidence: ${failures.join('; ')}`);
    }
    return shredded;
  }
}

export function aadFor(parts: readonly string[]): { aad: Buffer; aad_sha256: string } {
  const canonical = canonicalJson(parts);
  return { aad: Buffer.from(canonical, 'utf8'), aad_sha256: sha256Hex(canonical) };
}

export function encryptMemoryContent(
  key: Buffer,
  plaintext: string,
  aadParts: readonly string[],
): { nonce_b64: string; ciphertext_b64: string; aad_sha256: string } {
  const { aad, aad_sha256 } = aadFor(aadParts);
  const nonce = crypto.randomBytes(NONCE_LEN);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad);
  const body = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    nonce_b64: nonce.toString('base64'),
    ciphertext_b64: Buffer.concat([body, tag]).toString('base64'),
    aad_sha256,
  };
}

export function decryptMemoryContent(
  key: Buffer,
  memoryId: string,
  payload: { nonce_b64: string; ciphertext_b64: string },
  aadParts: readonly string[],
): string {
  const { aad } = aadFor(aadParts);
  const nonce = Buffer.from(payload.nonce_b64, 'base64');
  const blob = Buffer.from(payload.ciphertext_b64, 'base64');
  if (blob.length < 16) throw new MemoryContentIntegrityError(memoryId);
  const body = blob.subarray(0, blob.length - 16);
  const tag = blob.subarray(blob.length - 16);
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(body), decipher.final()]).toString('utf8');
  } catch {
    throw new MemoryContentIntegrityError(memoryId);
  }
}

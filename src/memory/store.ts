/**
 * FileMemoryStore — v1 filesystem implementation of the memory bank.
 *
 * Layout under the memory home:
 *   entries/<aa>/<memory_id>.json   envelope with AES-256-GCM ciphertext of the entry
 *   keys/<memory_id>.key            per-entry random 32-byte key (raw)
 *   forgotten/<memory_id>.tomb      marker left by forget() so gone ≠ never-existed
 *
 * Crypto-shredding: every entry is encrypted under its own random key at write time.
 * forget() deletes the key file and writes a tomb marker — the ciphertext object may
 * remain in the append-only store but is unrecoverable, which is what makes erasure
 * compatible with the core's immutable-append semantics. Honest boundary: key files
 * live beside the ciphertext in v1, so this protects deletion-forwardness, not
 * at-rest confidentiality against an attacker who copies the whole home directory;
 * external key custody is a documented later step.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { canonicalJson, canonicalSha256, sha256Hex } from '../core/canonical.js';
import { HybridLogicalClock, type HlcTimestamp } from '../core/hlc.js';
import {
  MEMORY_SCHEMA_VERSION,
  type MemoryEntry,
  type MemoryStore,
  type WriteMemoryInput,
} from './types.js';

interface EntryEnvelope {
  readonly schema_version: typeof MEMORY_SCHEMA_VERSION;
  readonly memory_id: string;
  readonly nonce_hex: string;
  readonly ciphertext_hex: string;
  readonly auth_tag_hex: string;
  /** plaintext metadata needed for scan/index without decryption cost decisions —
   *  recall scoring needs kind/importance/tags/time; content never appears here */
  readonly kind: MemoryEntry['kind'];
  readonly importance: number;
  readonly tags: readonly string[];
  readonly created_hlc: string;
  readonly supersedes?: string;
}

function hlcString(ts: HlcTimestamp): string {
  return `${ts.wall_ms.toString(16).padStart(12, '0')}.${ts.counter.toString(16).padStart(6, '0')}.${ts.node_id}`;
}

export class FileMemoryStore implements MemoryStore {
  private readonly entriesDir: string;
  private readonly keysDir: string;
  private readonly forgottenDir: string;
  private readonly clock: HybridLogicalClock;

  constructor(
    readonly homeDir: string,
    nodeId = 'local',
    now: () => number = () => Date.now(),
  ) {
    this.entriesDir = path.join(homeDir, 'entries');
    this.keysDir = path.join(homeDir, 'keys');
    this.forgottenDir = path.join(homeDir, 'forgotten');
    for (const dir of [this.entriesDir, this.keysDir, this.forgottenDir]) fs.mkdirSync(dir, { recursive: true });
    this.clock = new HybridLogicalClock(nodeId, now);
  }

  private entryPath(memoryId: string): string {
    return path.join(this.entriesDir, memoryId.slice(0, 2), `${memoryId}.json`);
  }

  private keyPath(memoryId: string): string {
    return path.join(this.keysDir, `${memoryId}.key`);
  }

  write(input: WriteMemoryInput): MemoryEntry {
    const stamp = hlcString(this.clock.tick());
    const provisional = {
      schema_version: MEMORY_SCHEMA_VERSION,
      kind: input.kind,
      content: input.content,
      importance: input.importance ?? 0.5,
      tags: input.tags ?? [],
      created_hlc: stamp,
      source: input.source ?? {},
      ...(input.supersedes ? { supersedes: input.supersedes } : {}),
    };
    const memoryId = canonicalSha256(provisional).slice(0, 32);
    const entry: MemoryEntry = { ...provisional, memory_id: memoryId };
    if (input.importance !== undefined && (input.importance < 0 || input.importance > 1)) {
      throw new Error('memory importance must be within [0, 1]');
    }
    const key = crypto.randomBytes(32);
    const nonce = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
    const plaintext = Buffer.from(canonicalJson(entry), 'utf8');
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const envelope: EntryEnvelope = {
      schema_version: MEMORY_SCHEMA_VERSION,
      memory_id: memoryId,
      nonce_hex: nonce.toString('hex'),
      ciphertext_hex: ciphertext.toString('hex'),
      auth_tag_hex: cipher.getAuthTag().toString('hex'),
      kind: entry.kind,
      importance: entry.importance,
      tags: entry.tags,
      created_hlc: stamp,
      ...(entry.supersedes ? { supersedes: entry.supersedes } : {}),
    };
    const file = this.entryPath(memoryId);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    // key first, then envelope: a crash between the two leaves a decryptable-or-nothing
    // pair only in the key-first order (orphan key is harmless, orphan ciphertext is noise)
    fs.writeFileSync(this.keyPath(memoryId), key);
    fs.writeFileSync(file, JSON.stringify(envelope, null, 2));
    // update semantics: superseding tombstones the predecessor as part of the same logical op
    if (input.supersedes) this.delete(input.supersedes, `superseded by ${memoryId}`);
    return entry;
  }

  private decryptEntry(envelope: EntryEnvelope): MemoryEntry | null {
    const keyFile = this.keyPath(envelope.memory_id);
    if (!fs.existsSync(keyFile)) return null; // forgotten — key shredded
    const key = fs.readFileSync(keyFile);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(envelope.nonce_hex, 'hex'));
    decipher.setAuthTag(Buffer.from(envelope.auth_tag_hex, 'hex'));
    try {
      const plaintext = Buffer.concat([
        decipher.update(Buffer.from(envelope.ciphertext_hex, 'hex')),
        decipher.final(),
      ]);
      return JSON.parse(plaintext.toString('utf8')) as MemoryEntry;
    } catch {
      return null; // tampered ciphertext or wrong key — treat as unreadable, never throw into recall
    }
  }

  private *envelopes(): Generator<EntryEnvelope> {
    if (!fs.existsSync(this.entriesDir)) return;
    for (const shard of fs.readdirSync(this.entriesDir)) {
      const shardDir = path.join(this.entriesDir, shard);
      if (!fs.statSync(shardDir).isDirectory()) continue;
      for (const file of fs.readdirSync(shardDir)) {
        if (!file.endsWith('.json')) continue;
        try {
          yield JSON.parse(fs.readFileSync(path.join(shardDir, file), 'utf8')) as EntryEnvelope;
        } catch {
          // unreadable envelope — skip rather than wedge the whole scan
        }
      }
    }
  }

  read(memoryId: string): MemoryEntry | null {
    const file = this.entryPath(memoryId);
    if (!fs.existsSync(file)) return null;
    try {
      const envelope = JSON.parse(fs.readFileSync(file, 'utf8')) as EntryEnvelope;
      return this.decryptEntry(envelope);
    } catch {
      return null;
    }
  }

  scanLive(): MemoryEntry[] {
    const live: MemoryEntry[] = [];
    for (const envelope of this.envelopes()) {
      const entry = this.decryptEntry(envelope);
      if (!entry || entry.tombstoned) continue;
      live.push(entry);
    }
    live.sort((a, b) => (a.created_hlc < b.created_hlc ? -1 : a.created_hlc > b.created_hlc ? 1 : 0));
    return live;
  }

  delete(memoryId: string, reason?: string): boolean {
    const entry = this.read(memoryId);
    if (!entry || entry.tombstoned) return false;
    // tombstone is a rewrite of the encrypted payload with the flag set — the memory_id
    // does not change (id derives from original content; the tombstone is metadata).
    // honest note: rewriting ciphertext under the same id is the one mutation this store
    // allows; the audit trail of *why* lives in tombstone_reason, and forget() remains
    // the only true erasure.
    const tombstoned: MemoryEntry = { ...entry, tombstoned: true, tombstone_reason: reason ?? 'deleted' };
    const keyFile = this.keyPath(memoryId);
    if (!fs.existsSync(keyFile)) return false;
    const key = fs.readFileSync(keyFile);
    const nonce = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
    const ciphertext = Buffer.concat([cipher.update(Buffer.from(canonicalJson(tombstoned), 'utf8')), cipher.final()]);
    const envelope: EntryEnvelope = {
      schema_version: MEMORY_SCHEMA_VERSION,
      memory_id: memoryId,
      nonce_hex: nonce.toString('hex'),
      ciphertext_hex: ciphertext.toString('hex'),
      auth_tag_hex: cipher.getAuthTag().toString('hex'),
      kind: entry.kind,
      importance: entry.importance,
      tags: entry.tags,
      created_hlc: entry.created_hlc,
      ...(entry.supersedes ? { supersedes: entry.supersedes } : {}),
    };
    fs.writeFileSync(this.entryPath(memoryId), JSON.stringify(envelope, null, 2));
    return true;
  }

  forget(memoryId: string): boolean {
    const keyFile = this.keyPath(memoryId);
    if (!fs.existsSync(keyFile)) return false;
    fs.rmSync(keyFile);
    fs.writeFileSync(
      path.join(this.forgottenDir, `${memoryId}.tomb`),
      JSON.stringify({ memory_id: memoryId, forgotten_at: hlcString(this.clock.tick()) }),
    );
    return true;
  }

  isForgotten(memoryId: string): boolean {
    return fs.existsSync(path.join(this.forgottenDir, `${memoryId}.tomb`));
  }

  /** convenience for tests/probes — content digest of what recall would see */
  liveDigest(): string {
    return sha256Hex(canonicalJson(this.scanLive().map((e) => e.memory_id)));
  }
}

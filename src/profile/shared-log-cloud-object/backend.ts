import { sha256Hex } from '../../core/canonical.js';

export class CloudUnavailableError extends Error {
  constructor(message = 'cloud backend unavailable') { super(message); this.name = 'CloudUnavailableError'; }
}
export class CloudObjectExistsError extends Error {
  constructor(key: string) { super(`object already exists: ${key}`); this.name = 'CloudObjectExistsError'; }
}
export class CloudCasConflictError extends Error {
  constructor(key: string) { super(`CAS conflict: ${key}`); this.name = 'CloudCasConflictError'; }
}
export class CloudLogSeqConflictError extends Error {
  constructor(logId: string, expected: number, actual: number) {
    super(`shared log seq conflict on ${logId}: expected=${expected} actual=${actual}`);
    this.name = 'CloudLogSeqConflictError';
  }
}

export interface CloudObject {
  key: string;
  bytes: Uint8Array;
  sha256: string;
  version: number;
}

/**
 * In-memory conditional-write backend with the same failure contract as a cloud object
 * store/shared log. It never overwrites objects on no-replace or CAS mismatch.
 */
export class MemoryCloudBackend {
  private objects = new Map<string, CloudObject>();
  private logs = new Map<string, Array<{ seq: number; bytes: Uint8Array; sha256: string }>>();
  private unavailable = false;
  private localOnly = new Set<string>();

  setUnavailable(value: boolean): void { this.unavailable = value; }
  private available(): void { if (this.unavailable) throw new CloudUnavailableError(); }

  putIfAbsent(key: string, bytes: Uint8Array, sha256 = sha256Hex(bytes)): CloudObject {
    this.available();
    const existing = this.objects.get(key);
    if (existing) throw new CloudObjectExistsError(key);
    if (sha256Hex(bytes) !== sha256) throw new Error(`object sha256 mismatch for ${key}`);
    const obj = { key, bytes: new Uint8Array(bytes), sha256, version: 1 };
    this.objects.set(key, obj);
    this.localOnly.add(key);
    return { ...obj, bytes: new Uint8Array(obj.bytes) };
  }

  cas(key: string, expectedVersion: number | null, bytes: Uint8Array): CloudObject {
    this.available();
    const existing = this.objects.get(key);
    if (!existing) {
      if (expectedVersion !== null) throw new CloudCasConflictError(key);
      const obj = { key, bytes: new Uint8Array(bytes), sha256: sha256Hex(bytes), version: 1 };
      this.objects.set(key, obj);
      this.localOnly.add(key);
      return { ...obj, bytes: new Uint8Array(obj.bytes) };
    }
    if (existing.version !== expectedVersion) throw new CloudCasConflictError(key);
    const obj = { ...existing, bytes: new Uint8Array(bytes), sha256: sha256Hex(bytes), version: existing.version + 1 };
    this.objects.set(key, obj);
    this.localOnly.add(key);
    return { ...obj, bytes: new Uint8Array(obj.bytes) };
  }

  get(key: string): CloudObject | null {
    this.available();
    const obj = this.objects.get(key);
    return obj ? { ...obj, bytes: new Uint8Array(obj.bytes) } : null;
  }

  list(prefix = ''): CloudObject[] {
    this.available();
    return [...this.objects.values()].filter((o) => o.key.startsWith(prefix)).map((o) => ({ ...o, bytes: new Uint8Array(o.bytes) }));
  }

  delete(key: string): boolean {
    this.available();
    this.localOnly.delete(key);
    return this.objects.delete(key);
  }

  appendIfSeq(logId: string, expectedNextSeq: number, bytes: Uint8Array): { seq: number; sha256: string } {
    this.available();
    const log = this.logs.get(logId) ?? [];
    const actualNext = log.length + 1;
    if (actualNext !== expectedNextSeq) throw new CloudLogSeqConflictError(logId, expectedNextSeq, actualNext);
    const entry = { seq: expectedNextSeq, bytes: new Uint8Array(bytes), sha256: sha256Hex(bytes) };
    log.push(entry);
    this.logs.set(logId, log);
    return { seq: entry.seq, sha256: entry.sha256 };
  }

  readLog(logId: string): Array<{ seq: number; bytes: Uint8Array; sha256: string }> {
    this.available();
    return (this.logs.get(logId) ?? []).map((entry) => ({ ...entry, bytes: new Uint8Array(entry.bytes) }));
  }

  listLogIds(): string[] {
    this.available();
    return [...this.logs.keys()];
  }

  /** Marks an object as copied to the durable replica set; until then reads are only local observations. */
  markReplicated(key: string): void { this.localOnly.delete(key); }
  replicationState(key: string): 'missing' | 'local_observed' | 'durable_replicated' {
    if (!this.objects.has(key)) return 'missing';
    return this.localOnly.has(key) ? 'local_observed' : 'durable_replicated';
  }
}

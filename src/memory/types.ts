/**
 * Memory bank v1 — contract types shared across the store, retrieval and MCP layers.
 *
 * Design pillars (user-charted direction, 2026-12-09):
 *  - Detailed × long-term: the store is always lossless. Compression is a reversible
 *    projection applied at recall/injection time — never a storage transformation.
 *  - Forget vs delete: delete is a logical tombstone (the entry leaves recall but the
 *    chain of record survives); forget is cryptographic erasure (per-entry key
 *    destruction) for compliance/privacy — the append-only core invariant is never broken.
 *  - Time is a first-class dimension: every entry carries its HLC stamp and recall
 *    ranking must not let old-but-critical sink beneath recent-but-trivial.
 *  - Passive injection is the differentiator: recall is input-triggered, not tool-call
 *    dependent — see retrieval.ts.
 */

export type MemoryKind =
  | 'fact' // durable fact about the user or world ("user is allergic to peanuts")
  | 'preference' // how the user wants things done
  | 'event' // something that happened ("incident X resolved by revert")
  | 'instruction' // standing directive ("never push without asking")
  | 'correction'; // a correction to a previous entry — pairs with supersedes

export interface MemorySource {
  readonly device_id?: string;
  readonly session_id?: string;
  readonly actor?: string; // who asserted this memory (user/model/import)
  readonly thread_id?: string;
}

export interface MemoryEntry {
  readonly schema_version: '1.0.0';
  readonly memory_id: string; // sha256 of canonical content envelope, hex
  readonly kind: MemoryKind;
  /** plaintext in the type layer — encryption is a store-layer concern */
  readonly content: string;
  readonly importance: number; // 0..1, author-or-curator assigned, NOT decayed in storage
  readonly tags: readonly string[];
  readonly created_hlc: string; // hybrid logical clock stamp — first-class time
  readonly source: MemorySource;
  /** tombstone chain: this entry replaces the named earlier entry (update semantics) */
  readonly supersedes?: string;
  /** logical delete marker — excluded from recall, chain intact */
  readonly tombstoned?: boolean;
  readonly tombstone_reason?: string;
}

export interface WriteMemoryInput {
  readonly kind: MemoryKind;
  readonly content: string;
  readonly importance?: number; // default 0.5
  readonly tags?: readonly string[];
  readonly source?: MemorySource;
  readonly supersedes?: string;
}

export interface MemoryStore {
  write(input: WriteMemoryInput): MemoryEntry;
  /** logical delete — excluded from recall, entry chain intact */
  delete(memoryId: string, reason?: string): boolean;
  /** cryptographic erasure — per-entry key destroyed, content unrecoverable */
  forget(memoryId: string): boolean;
  read(memoryId: string): MemoryEntry | null;
  /** scan all live (non-tombstoned, non-forgotten) entries — recall is scan-based in v1 */
  scanLive(): MemoryEntry[];
  /** forgotten entries report through here so callers can distinguish gone vs never-existed */
  isForgotten(memoryId: string): boolean;
}

export const MEMORY_SCHEMA_VERSION = '1.0.0' as const;

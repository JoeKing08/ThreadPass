/**
 * Per-writer append-only segment primitives (shard consolidation phase 2′).
 *
 * Layout: `seg_<writerDeviceId>_<NNNNNN>.jsonl` inside the same committed directories
 * that per-transaction shard files use. Multiple transactions from the same writer
 * share one open segment; the manifest pins each transaction's byte RANGE
 * (byte_offset, byte_length, range_sha256) rather than a whole file.
 *
 * Cryptographic model (ratified in the v2 design adversarial review): the 5r-r4
 * security property is "committed bytes are cryptographically pinned", not "one
 * transaction one file". Range pinning is pointwise equivalent — appended foreign
 * bytes never fall inside any pinned range and earn no coverage credit. Orphan
 * bytes (crash remnants or tampering — principle-wise indistinguishable) are
 * inert noise: zero credit, fsck telemetry only, never truncated.
 *
 * Federation: segments are per-writer because concurrent writers appending to one
 * shared path would diverge byte-wise and become structurally unmergeable; sync
 * merges the union of distinct writers' segment streams, restoring the per-txn
 * layout's natural mergeability.
 *
 * Offset assignment: lease serialization guarantees a single writer per lineage on
 * this node, so prepare-time `stat().size` is a stable append offset between
 * prepare and publish. Recovery rewrites the pinned range with pwrite — byte
 * deterministic, idempotent over any torn prefix.
 */
import fs from 'node:fs';
import path from 'node:path';

import { sha256Hex } from '../../core/canonical.js';
import { writeAllToFd } from './acl-and-fs.js';

export const SEGMENT_FILE_RE = /^seg_([A-Za-z0-9._-]+)_(\d{6})\.jsonl$/;
export const SEGMENT_SIZE_LIMIT = 1024 * 1024; // 1 MiB rotation threshold

export interface SegmentRef {
  writerId: string;
  seq: number;
  fileName: string;
}

export function parseSegmentFileName(name: string): SegmentRef | null {
  const m = SEGMENT_FILE_RE.exec(name);
  if (!m) return null;
  return { writerId: m[1]!, seq: Number(m[2]), fileName: name };
}

export function segmentFileName(writerId: string, seq: number): string {
  return `seg_${writerId}_${String(seq).padStart(6, '0')}.jsonl`;
}

/**
 * Picks the segment a new append of `incomingBytes` should target: the writer's
 * highest-numbered existing segment, rotated forward when the append would cross
 * the size limit. Writer-local knowledge only — sealing is a write-side local
 * optimization state, never a security semantic (v2 ruling: no pin-needed seal facts,
 * foreign high-sequence plants cannot wedge anything because selection is per-writer
 * and foreign files are never trusted input to begin with).
 */
export function selectAppendSegment(
  dir: string,
  writerId: string,
  incomingBytes: number,
  sizeLimit = SEGMENT_SIZE_LIMIT,
): { seq: number; fileName: string; offset: number; rotated: boolean } {
  let latest: SegmentRef | null = null;
  if (fs.existsSync(dir)) {
    for (const name of fs.readdirSync(dir)) {
      const parsed = parseSegmentFileName(name);
      if (!parsed || parsed.writerId !== writerId) continue;
      if (!latest || parsed.seq > latest.seq) latest = parsed;
    }
  }
  if (!latest) return { seq: 1, fileName: segmentFileName(writerId, 1), offset: 0, rotated: false };
  const full = path.join(dir, latest.fileName);
  let size = 0;
  try { size = fs.statSync(full).size; } catch { size = 0; }
  if (size + incomingBytes > sizeLimit && size > 0) {
    return { seq: latest.seq + 1, fileName: segmentFileName(writerId, latest.seq + 1), offset: 0, rotated: true };
  }
  return { seq: latest.seq, fileName: latest.fileName, offset: size, rotated: false };
}

export interface AppendResult {
  status: 'appended' | 'idempotent_hit';
  offset: number;
  byteLength: number;
  rangeSha256: string;
}

/**
 * Certified-durability append ceremony for committed segments: bytes are written at
 * the pinned offset (pwrite — idempotent over torn prefixes byte-for-byte), fd fsync
 * unconditional, parent dir fsync when the file is newly created. The idempotent
 * pre-check reads the existing range and skips the write when bytes already match —
 * exactly the publishImmutable doctrine adapted to ranges: identical re-publication
 * is a no-op, divergent bytes at the pinned range are corruption evidence and throw.
 */
export function appendToSegment(
  filePath: string,
  offset: number,
  bytes: Uint8Array,
): AppendResult {
  const rangeSha = sha256Hex(bytes);
  const byteLength = bytes.byteLength;
  const existed = fs.existsSync(filePath);
  if (existed) {
    const stat = fs.statSync(filePath);
    if (stat.size >= offset + byteLength) {
      const fd0 = fs.openSync(filePath, 'r');
      try {
        const buf = Buffer.alloc(byteLength);
        fs.readSync(fd0, buf, 0, byteLength, offset);
        if (buf.equals(Buffer.from(bytes))) {
          return { status: 'idempotent_hit', offset, byteLength, rangeSha256: rangeSha };
        }
      } finally {
        fs.closeSync(fd0);
      }
    }
  }
  const fd = fs.openSync(filePath, existed ? 'r+' : 'w', 0o600);
  try {
    // pinned-range write: deterministic bytes at a deterministic offset. Existing
    // bytes in the range are legitimate only as a byte-for-byte PREFIX-CONSISTENT
    // subset of the incoming content — the torn remains of a crashed earlier attempt
    // at writing these same deterministic bytes, which the rewrite completes
    // idempotently. Any byte that diverges from the incoming content is NOT a torn
    // prefix: it is corruption evidence (bit rot, foreign write, adversarial flip)
    // and must surface loudly. Silently overwriting it (the pre-fix behavior) laundered
    // corruption into a clean file and destroyed exactly the forensic material the
    // certified-durability doctrine exists to preserve.
    if (existed) {
      const stat2 = fs.statSync(filePath);
      const overlap = Math.min(Math.max(stat2.size - offset, 0), byteLength);
      if (overlap > 0) {
        const existing = Buffer.alloc(overlap);
        fs.readSync(fd, existing, 0, overlap, offset);
        for (let i = 0; i < overlap; i++) {
          if (existing[i] !== bytes[i]) {
            throw new Error(
              `divergent bytes at pinned range [${offset}, ${offset + overlap}) of ${filePath}: ` +
              `corruption evidence — byte ${offset + i} is 0x${existing[i]!.toString(16)} but deterministic content requires 0x${bytes[i]!.toString(16)}; ` +
              `refusing to silently overwrite forensic material`,
            );
          }
        }
      }
    }
    writeAllToFd(fd, bytes, offset);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  return { status: 'appended', offset, byteLength, rangeSha256: rangeSha };
}

/**
 * Reads exactly the pinned range for validation. Returns null when the file or the
 * full range is absent — a missing range is missing evidence, never an exception.
 */
export function readSegmentRange(filePath: string, offset: number, byteLength: number): Buffer | null {
  if (!fs.existsSync(filePath)) return null;
  const stat = fs.statSync(filePath);
  if (stat.size < offset + byteLength) return null;
  const fd = fs.openSync(filePath, 'r');
  try {
    const buf = Buffer.alloc(byteLength);
    fs.readSync(fd, buf, 0, byteLength, offset);
    return buf;
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Orphan telemetry: bytes in the file not covered by any pinned range. Principled
 * non-distinction (v2 ruling): crash remnants and tampering are the same shape —
 * unreferenced bytes earning zero credit. Reported for operator visibility, never
 * quarantined, never truncated.
 */
export function orphanBytesReport(
  filePath: string,
  pinnedRanges: Array<{ byte_offset: number; byte_length: number }>,
): { orphanBytes: number; orphanRegions: Array<{ offset: number; length: number }> } {
  if (!fs.existsSync(filePath)) return { orphanBytes: 0, orphanRegions: [] };
  const size = fs.statSync(filePath).size;
  const sorted = [...pinnedRanges].sort((a, b) => a.byte_offset - b.byte_offset);
  const regions: Array<{ offset: number; length: number }> = [];
  let cursor = 0;
  for (const r of sorted) {
    if (r.byte_offset > cursor) regions.push({ offset: cursor, length: r.byte_offset - cursor });
    cursor = Math.max(cursor, r.byte_offset + r.byte_length);
  }
  if (size > cursor) regions.push({ offset: cursor, length: size - cursor });
  return { orphanBytes: regions.reduce((n, r) => n + r.length, 0), orphanRegions: regions };
}

import type { ShardEntry } from '../../core/types.js';

/**
 * Range-pinned shard entry (shard consolidation phase 2′). Profile-layer type
 * extension by design: core/types.ts ShardEntry stays frozen — canonical JSON
 * serialization is runtime all-fields, so the manifest digest pins these fields
 * whether or not the core type names them. Type-level documentation lives here
 * (v2 ruling: zero-cost path, no doctrine escalation needed).
 */
export type RangedShardEntry = ShardEntry & {
  byte_offset?: number;
  byte_length?: number;
  range_sha256?: string;
};

/** present exactly when the entry pins a byte range of a shared segment (new shape) */
export function isRangePinnedShard(entry: ShardEntry): entry is RangedShardEntry {
  const e = entry as RangedShardEntry;
  return (
    typeof e.byte_offset === 'number' &&
    typeof e.byte_length === 'number' &&
    typeof e.range_sha256 === 'string'
  );
}

/**
 * Reads the exact bytes a shard entry pins, shape-transparent: the byte range for
 * range-pinned entries, the whole immutable file for legacy per-transaction ones.
 * Returns null when absent or out of bounds — consumers treat null as missing
 * evidence, never an exception. Also verifies nothing here: hashing is the caller's
 * job, this is only the shape-correct byte source.
 */
export function readShardPinnedBytes(rootDir: string, entry: ShardEntry): Buffer | null {
  const rel = entry.relative_path;
  if (!rel || rel.includes('..')) return null;
  const filePath = path.join(rootDir, ...rel.split('/'));
  if (isRangePinnedShard(entry)) {
    if (!Number.isSafeInteger(entry.byte_offset) || !Number.isSafeInteger(entry.byte_length)) return null;
    if (entry.byte_offset! < 0 || entry.byte_length! <= 0) return null;
    return readSegmentRange(filePath, entry.byte_offset!, entry.byte_length!);
  }
  if (!fs.existsSync(filePath)) return null;
  try {
    return fs.readFileSync(filePath);
  } catch {
    return null;
  }
}

/** The hash a validator should compare: range hash for ranged entries, whole-file for legacy. */
export function shardPinnedHash(entry: ShardEntry): string {
  return isRangePinnedShard(entry) ? entry.range_sha256! : entry.sha256;
}

/**
 * Migration-boundary extents (cloud replication of append-only segments — v2 ruling (C)).
 * Cloud object stores are immutable-write; growing segment files cannot replicate as
 * single objects. The migration boundary therefore stores each pinned range as an
 * immutable extent object keyed `<segpath>.extent_<offset>`. Cloud-native commits NEVER
 * produce extents or segments — per-txn object layout is native there; extents exist
 * only on the migration path (do not "generalize" this into cloud-native publish).
 */
export function extentKeyFor(segRelPath: string, byteOffset: number): string {
  return `${segRelPath}.extent_${byteOffset}`;
}

const EXTENT_KEY_RE = /^(.*)\.extent_(\d+)$/;
const EXTENT_GAP_KEY_RE = /^(.*)\.extent_gap_(\d+)_(\d+)$/;

export function parseExtentKey(key: string): { segPath: string; offset: number } | null {
  const m = EXTENT_KEY_RE.exec(key);
  if (!m) return null;
  return { segPath: m[1], offset: Number(m[2]) };
}

/**
 * Gap-filler extents (xiaoc 2' review hard point): crash/abort orphan bytes inside a
 * segment are not pinned by any transaction, so pin-only extent export leaves holes in
 * the reassembly tiling — one crash would render the segment permanently unmigratable.
 * Writers therefore also export the byte range preceding their own pin as a filler object
 * keyed `<segpath>.extent_gap_<start>_<end>`. Fillers are honest full bytes (orphan bytes
 * are crash/tamper forensics — zero-filled placeholders would destroy evidence), and
 * overlap with pin extents is byte-consistent by construction (same append-only source).
 */
export function extentGapKeyFor(segRelPath: string, start: number, end: number): string {
  return `${segRelPath}.extent_gap_${start}_${end}`;
}

export function parseExtentGapKey(key: string): { segPath: string; start: number; end: number } | null {
  const m = EXTENT_GAP_KEY_RE.exec(key);
  if (!m) return null;
  return { segPath: m[1], start: Number(m[2]), end: Number(m[3]) };
}

/**
 * Reassembles extent objects into their segment byte stream in-place on the objects map:
 * scans for extent keys, groups by segment path, sorts by offset, and concatenates only
 * when the extents tile contiguously from byte 0. Any gap or overlap means the migration
 * is incomplete or corrupt — the segment object is simply absent, so downstream consumers
 * see missing-evidence/incomplete-closure semantics (fail-closed, never a corrupt prefix
 * masquerading as honest data — xiaoc migration-extent ruling). Extent keys are removed
 * from the map either way: they are transport encoding, never artifact shape.
 */
export function materializeSegmentObjects(objects: Record<string, Uint8Array>): void {
  const groups = new Map<string, Array<{ offset: number; bytes: Uint8Array; key: string }>>();
  for (const key of Object.keys(objects)) {
    const parsed = parseExtentKey(key);
    if (parsed) {
      if (!groups.has(parsed.segPath)) groups.set(parsed.segPath, []);
      groups.get(parsed.segPath)!.push({ offset: parsed.offset, bytes: objects[key], key });
      continue;
    }
    const gap = parseExtentGapKey(key);
    if (gap) {
      if (!groups.has(gap.segPath)) groups.set(gap.segPath, []);
      groups.get(gap.segPath)!.push({ offset: gap.start, bytes: objects[key], key });
    }
  }
  for (const [segPath, extents] of groups) {
    // overlap-tolerant byte-consistent assembly: pin extents and gap fillers overlap by
    // design (a filler spans whatever precedes its writer's pin, including earlier pins).
    // All honest objects derive from the same append-only bytes, so overlaps must agree
    // byte-for-byte — disagreement means tampering and fails closed exactly like a gap.
    extents.sort((a, b) => a.offset - b.offset || b.bytes.length - a.bytes.length);
    const keys = extents.map((e) => e.key);
    let ok = extents.length > 0 && extents[0].offset === 0;
    let merged = new Uint8Array(0);
    if (ok) {
      for (const ext of extents) {
        if (ext.offset > merged.length) { ok = false; break; }
        const overlapLen = Math.min(merged.length - ext.offset, ext.bytes.length);
        for (let i = 0; i < overlapLen; i++) {
          if (merged[ext.offset + i] !== ext.bytes[i]) { ok = false; break; }
        }
        if (!ok) break;
        if (ext.offset + ext.bytes.length > merged.length) {
          const grown = new Uint8Array(ext.offset + ext.bytes.length);
          grown.set(merged, 0);
          grown.set(ext.bytes.subarray(merged.length - ext.offset), merged.length);
          merged = grown;
        }
      }
    }
    for (const key of keys) delete objects[key];
    if (ok && merged.length > 0) {
      objects[segPath] = merged;
    }
  }
}

/**
 * Splits a segment byte stream into the extent objects for one pinned range — the write
 * half of the migration boundary. Returns a single-entry map; callers merge.
 */
export function extentObjectFor(segRelPath: string, byteOffset: number, rangeBytes: Uint8Array): { key: string; bytes: Uint8Array } {
  return { key: extentKeyFor(segRelPath, byteOffset), bytes: rangeBytes };
}

/**
 * Extracts exactly the bytes one transaction committed from a shard object — the pinned
 * range for range-pinned entries (the object may be a reassembled segment carrying other
 * transactions' bytes), the whole object for legacy immutable files. Consumers parsing
 * lineage/journal lines MUST go through this: parsing the whole reassembled segment
 * would attribute other transactions' records to the bundle being validated.
 */
export function txnPinnedBytesFromObject(objectBytes: Uint8Array, entry: ShardEntry): Uint8Array | null {
  if (isRangePinnedShard(entry)) {
    const start = entry.byte_offset!;
    const end = start + entry.byte_length!;
    if (start < 0 || end > objectBytes.length) return null;
    return objectBytes.slice(start, end);
  }
  return objectBytes;
}

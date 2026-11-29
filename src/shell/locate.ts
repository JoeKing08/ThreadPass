import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sha256Hex } from '../core/canonical.js';

const UNSAFE_CONTROL_CHARS = /[\u0000-\u001f\u007f\u2028\u2029]/;
const TRANSCRIPT_EXTENSIONS = new Set(['.jsonl', '.ndjson', '.json', '.md', '.txt', '.log']);
const SKIPPED_DIR_NAMES = new Set(['node_modules', '.git']);
const DEFAULT_MAX_FILES = 20_000;
const DEFAULT_MAX_FILE_BYTES = 256 * 1024 * 1024;
const READ_CHUNK_BYTES = 1024 * 1024;

export function hasUnsafeControlChars(value: string): boolean {
  return UNSAFE_CONTROL_CHARS.test(value);
}

/**
 * Stable per-stream marker embedded in checkpoint/handoff prompts. Pasting the prompt writes it
 * into the host's own transcript, so `thp locate` can find that file without trusting model paths.
 */
export function transcriptLocateMarker(threadId: string, streamId: string): string {
  return `thp-loc-${sha256Hex(`threadpass-locate|${threadId}|${streamId}`).slice(0, 20)}`;
}

export function transcriptLocateCommand(projectId: string, threadId: string, streamId: string): string {
  return `thp locate --project ${projectId} --thread ${threadId} --stream ${streamId}`;
}

/** Known host transcript directories plus `THREADPASS_TRANSCRIPT_ROOTS` (path-delimiter separated). */
export function defaultTranscriptRoots(homeDir = os.homedir()): string[] {
  const roots = [
    path.join(homeDir, '.claude', 'projects'),
    path.join(homeDir, '.codex', 'sessions'),
    path.join(homeDir, '.codex', 'archived_sessions'),
    path.join(homeDir, '.gemini'),
    path.join(homeDir, '.grok'),
  ];
  const extra = process.env.THREADPASS_TRANSCRIPT_ROOTS;
  if (extra) roots.push(...splitRootList(extra));
  return roots;
}

export function splitRootList(raw: string, delimiter: string | RegExp = path.delimiter): string[] {
  return raw
    .split(delimiter)
    .map((s) => s.trim())
    .filter(Boolean);
}

export interface TranscriptMarkerMatch {
  file_path: string;
  /** SHA-256 of the file prefix ending at the first marker; stable while the host only appends. */
  session_file_id: string;
  file_sha256: string;
  file_size: number;
  file_mtime: string;
}

export interface TranscriptMarkerScanResult {
  searched_roots: string[];
  missing_roots: string[];
  files_scanned: number;
  truncated: boolean;
  matches: TranscriptMarkerMatch[];
}

function isWithin(child: string, parent: string): boolean {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function scanFile(filePath: string, marker: Buffer): Omit<TranscriptMarkerMatch, 'file_path' | 'file_mtime'> | null {
  const fd = fs.openSync(filePath, 'r');
  try {
    const full = crypto.createHash('sha256');
    const prefix = crypto.createHash('sha256');
    const buf = Buffer.alloc(READ_CHUNK_BYTES);
    let tail = Buffer.alloc(0);
    let found = false;
    let size = 0;
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      const chunk = buf.subarray(0, n);
      size += n;
      full.update(chunk);
      if (!found) {
        const combined = Buffer.concat([tail, chunk]);
        const idx = combined.indexOf(marker);
        if (idx >= 0) {
          found = true;
          prefix.update(chunk.subarray(0, idx + marker.length - tail.length));
        } else {
          prefix.update(chunk);
          tail = Buffer.from(combined.subarray(Math.max(0, combined.length - (marker.length - 1))));
        }
      }
    }
    if (!found) return null;
    return {
      session_file_id: `sfid_${prefix.digest('hex').slice(0, 32)}`,
      file_sha256: full.digest('hex'),
      file_size: size,
    };
  } finally {
    fs.closeSync(fd);
  }
}

/** Read-only walk of `roots` (no symlink following) for transcript files containing `marker`. */
export function scanTranscriptRootsForMarker(params: {
  marker: string;
  roots: readonly string[];
  excludeDirs?: readonly string[];
  maxFiles?: number;
  maxFileBytes?: number;
}): TranscriptMarkerScanResult {
  const markerBuf = Buffer.from(params.marker, 'utf8');
  const exclude = (params.excludeDirs ?? []).map((d) => path.resolve(d));
  const maxFiles = params.maxFiles ?? DEFAULT_MAX_FILES;
  const maxFileBytes = params.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const searched: string[] = [];
  const missing: string[] = [];
  const matches: TranscriptMarkerMatch[] = [];
  const seen = new Set<string>();
  let filesScanned = 0;
  let truncated = false;

  const walk = (dir: string): void => {
    if (truncated || exclude.some((ex) => isWithin(dir, ex))) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (truncated) return;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (!SKIPPED_DIR_NAMES.has(ent.name)) walk(full);
        continue;
      }
      if (!ent.isFile() || !TRANSCRIPT_EXTENSIONS.has(path.extname(ent.name).toLowerCase())) continue;
      if (seen.has(full)) continue;
      seen.add(full);
      let st: fs.Stats;
      try {
        st = fs.statSync(full);
      } catch {
        continue;
      }
      if (st.size > maxFileBytes || st.size < markerBuf.length) continue;
      if (filesScanned >= maxFiles) {
        truncated = true;
        return;
      }
      filesScanned += 1;
      try {
        const hit = scanFile(full, markerBuf);
        if (hit) matches.push({ file_path: full, ...hit, file_mtime: st.mtime.toISOString() });
      } catch {
        // unreadable file: skip
      }
    }
  };

  for (const raw of params.roots) {
    const root = path.resolve(raw);
    let st: fs.Stats | undefined;
    try {
      st = fs.statSync(root);
    } catch {
      st = undefined;
    }
    if (!st || !st.isDirectory()) {
      missing.push(root);
      continue;
    }
    searched.push(root);
    walk(root);
  }

  matches.sort((a, b) => b.file_mtime.localeCompare(a.file_mtime));
  return { searched_roots: searched, missing_roots: missing, files_scanned: filesScanned, truncated, matches };
}

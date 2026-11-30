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
export function transcriptLocateMarker(projectId: string, threadId: string, streamId: string): string {
  return `thp-loc-${sha256Hex(`threadpass-locate|${projectId}|${threadId}|${streamId}`).slice(0, 20)}`;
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

export function expandHomeDir(p: string, homeDir = os.homedir()): string {
  if (p === '~') return homeDir;
  if (p.startsWith('~/') || p.startsWith('~\\')) return path.join(homeDir, p.slice(2));
  return p;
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
  /** Set when the file is a multi-conversation account export (e.g. ChatGPT/Claude `conversations.json`). */
  conversations?: MarkedConversation[];
}

export interface MarkedConversationInfo {
  conversation_index: number;
  conversation_id: string;
  title?: string;
  /** `sfid_` + hash of the provider conversation id; stable across re-exports as the chat grows. */
  session_file_id: string;
  bytes: number;
}

export interface MarkedConversation extends MarkedConversationInfo {
  json: string;
}

export interface TranscriptMarkerScanResult {
  searched_roots: string[];
  missing_roots: string[];
  files_scanned: number;
  truncated: boolean;
  /** Saved handoff/checkpoint bundles that contain the marker but are ThreadPass output, not host transcripts. */
  skipped_threadpass_bundles: string[];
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

const CONVERSATION_ID_KEYS = ['conversation_id', 'uuid', 'id'] as const;
const CONVERSATION_TITLE_KEYS = ['title', 'name'] as const;
const CONVERSATION_BODY_KEYS = ['mapping', 'chat_messages', 'messages'] as const;

function pickString(obj: Record<string, unknown>, keys: readonly string[]): string | undefined {
  for (const k of keys) {
    const v = obj[k];
    if (typeof v === 'string' && v.trim()) return v.trim();
  }
  return undefined;
}

function isConversationRecord(v: unknown): v is Record<string, unknown> {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
  const obj = v as Record<string, unknown>;
  return (
    pickString(obj, CONVERSATION_ID_KEYS) !== undefined &&
    CONVERSATION_BODY_KEYS.some((k) => obj[k] !== null && typeof obj[k] === 'object')
  );
}

/**
 * Splits an account-wide export (a top-level JSON array of conversation objects, each with an id and a
 * `mapping` / `chat_messages` / `messages` body) and returns only the conversations containing `marker`.
 * Returns null when the text is not such an export, so single-session files are never split.
 */
export function extractMarkedConversations(text: string, marker: string): MarkedConversation[] | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (!Array.isArray(parsed) || parsed.length === 0 || !parsed.every(isConversationRecord)) return null;
  const out: MarkedConversation[] = [];
  parsed.forEach((conv, index) => {
    const json = JSON.stringify(conv, null, 2);
    if (!json.includes(marker)) return;
    const conversationId = pickString(conv, CONVERSATION_ID_KEYS)!;
    const title = pickString(conv, CONVERSATION_TITLE_KEYS);
    out.push({
      conversation_index: index,
      conversation_id: conversationId,
      ...(title ? { title } : {}),
      session_file_id: `sfid_${sha256Hex(`conversation|${conversationId}`).slice(0, 32)}`,
      bytes: Buffer.byteLength(json, 'utf8'),
      json,
    });
  });
  return out;
}

/**
 * A saved ThreadPass bundle (.md/.txt) carries the marker as a raw multi-line section. Host transcripts
 * stored as JSON/JSONL escape newlines, so they never match this.
 */
const THREADPASS_ARTIFACT_PREFIXES = [
  '## Session Handoff Overview',
  '[ThreadPass Part ',
  'Please generate a ThreadPass checkpoint JSON block',
];

function isDownloadedThreadPassBundle(filePath: string, marker: string): boolean {
  if (!['.md', '.txt', '.log'].includes(path.extname(filePath).toLowerCase())) return false;
  const text = fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  const head = text.trimStart();
  if (THREADPASS_ARTIFACT_PREFIXES.some((p) => head.startsWith(p))) return true;
  return text.includes(`## Transcript Locate Marker\n\n- **transcript_locate_marker:** \`${marker}\``);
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
  const skippedBundles: string[] = [];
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
        if (hit && isDownloadedThreadPassBundle(full, params.marker)) {
          skippedBundles.push(full);
        } else if (hit) {
          const match: TranscriptMarkerMatch = { file_path: full, ...hit, file_mtime: st.mtime.toISOString() };
          if (path.extname(full).toLowerCase() === '.json') {
            const conversations = extractMarkedConversations(fs.readFileSync(full, 'utf8'), params.marker);
            if (conversations && conversations.length > 0) match.conversations = conversations;
          }
          matches.push(match);
        }
      } catch {
        // unreadable file: skip
      }
    }
  };

  for (const raw of params.roots) {
    const root = path.resolve(expandHomeDir(raw));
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
  return {
    searched_roots: searched,
    missing_roots: missing,
    files_scanned: filesScanned,
    truncated,
    skipped_threadpass_bundles: skippedBundles,
    matches,
  };
}

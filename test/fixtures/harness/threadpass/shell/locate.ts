import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import { sha256Hex } from '../../../../../src/core/canonical.js';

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

export function transcriptLocateCommand(
  projectId: string,
  threadId: string,
  streamId: string,
  sessionBeacon?: string,
): string {
  const base = `thp locate --project ${projectId} --thread ${threadId} --stream ${streamId}`;
  return sessionBeacon ? `${base} --session-beacon ${sessionBeacon}` : base;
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

/** Hash of an emitted ThreadPass artifact as saved by a user: BOM, CRLF and outer whitespace ignored. */
export function emittedArtifactSha256(text: string): string {
  return sha256Hex(text.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n').trim());
}

/** Read-only walk of `roots` (no symlink following) for transcript files containing `marker`. */
export function scanTranscriptRootsForMarker(params: {
  marker: string;
  roots: readonly string[];
  excludeDirs?: readonly string[];
  maxFiles?: number;
  maxFileBytes?: number;
  /** Exact-hash ledger of prompts/bundles ThreadPass emitted; only identical files are skipped. */
  isEmittedArtifact?: (sha256: string) => boolean;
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
        if (
          hit &&
          params.isEmittedArtifact?.(emittedArtifactSha256(fs.readFileSync(full, 'utf8')))
        ) {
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


export const SESSION_BEACON_RE = /^thp-sid-[0-9a-f]{32}$/;
const LINE_ANCHORED_BEACON_RE = /^\[THP_SESSION_BEACON:\s*(thp-sid-[0-9a-f]{32})((?:\s*\|\s*[a-z_]+=[^\]\s|]+)*)\s*\]$/;
const DEFAULT_MAX_JSON_PARSE_BYTES = 32 * 1024 * 1024;
const STREAM_CHUNK_BYTES = 64 * 1024;
const MAX_STREAM_LINE_BYTES = 8 * 1024 * 1024;

/**
 * Streams a UTF-8 text file line-by-line using a fixed 64 KiB read buffer so large logs
 * are never loaded wholesale into memory. Callback returns `false` to stop reading early.
 */
function forEachFileLineSync(
  filePath: string,
  onLine: (line: string, lineNo: number) => boolean | void,
  options?: { maxLineBytes?: number; onNormalizedChunk?: (normalizedChunk: string) => void },
): void {
  const maxLineBytes = options?.maxLineBytes ?? MAX_STREAM_LINE_BYTES;
  const fd = fs.openSync(filePath, 'r');
  try {
    const buf = Buffer.allocUnsafe(STREAM_CHUNK_BYTES);
    const decoder = new StringDecoder('utf8');
    let carry = '';
    let lineNo = 0;
    let stopped = false;
    while (!stopped) {
      const bytesRead = fs.readSync(fd, buf, 0, buf.length, null);
      if (bytesRead <= 0) break;
      const decoded = decoder.write(buf.subarray(0, bytesRead));
      if (options?.onNormalizedChunk) {
        options.onNormalizedChunk(decoded.replace(/\r\n?/g, '\n'));
      }
      let start = 0;
      for (let i = 0; i < decoded.length; i++) {
        if (decoded.charCodeAt(i) === 10) {
          let segment = decoded.slice(start, i);
          if (segment.endsWith('\r')) segment = segment.slice(0, -1);
          const fullLine = carry + segment;
          carry = '';
          lineNo += 1;
          if (onLine(fullLine, lineNo) === false) {
            stopped = true;
            break;
          }
          start = i + 1;
        }
      }
      if (!stopped && start < decoded.length) {
        const tail = decoded.slice(start);
        if (carry.length + tail.length <= maxLineBytes) {
          carry += tail;
        } else {
          // Bound oversized single-line payloads (e.g. giant base64) while preserving prefix
          carry = (carry + tail).slice(0, maxLineBytes);
        }
      }
    }
    if (!stopped) {
      const rest = decoder.end();
      if (rest && options?.onNormalizedChunk) {
        options.onNormalizedChunk(rest.replace(/\r\n?/g, '\n'));
      }
      let finalLine = carry + rest;
      if (finalLine.endsWith('\r')) finalLine = finalLine.slice(0, -1);
      if (finalLine.length > 0) {
        lineNo += 1;
        onLine(finalLine, lineNo);
      }
    }
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Computes the same SHA-256 as `emittedArtifactSha256` (CRLF->LF normalized) in streaming 64 KiB chunks.
 */
function streamNormalizedSha256(filePath: string): string {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(filePath, 'r');
  try {
    const buf = Buffer.allocUnsafe(STREAM_CHUNK_BYTES);
    const decoder = new StringDecoder('utf8');
    let prevCR = false;
    let atStart = true;
    let pendingWs = '';
    const feedNormalized = (norm: string) => {
      let s = norm;
      if (atStart) {
        s = s.replace(/^\uFEFF/, '');
        const trimmedStart = s.trimStart();
        if (trimmedStart.length === 0) return;
        atStart = false;
        s = trimmedStart;
      }
      const trimmedEnd = s.trimEnd();
      if (trimmedEnd.length === 0) {
        pendingWs += s;
        return;
      }
      const trailingWs = s.slice(trimmedEnd.length);
      if (pendingWs.length > 0) {
        hash.update(pendingWs, 'utf8');
        pendingWs = '';
      }
      hash.update(trimmedEnd, 'utf8');
      pendingWs = trailingWs;
    };
    while (true) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      let chunk = decoder.write(buf.subarray(0, n));
      if (prevCR) {
        chunk = '\r' + chunk;
        prevCR = false;
      }
      if (chunk.endsWith('\r')) {
        prevCR = true;
        chunk = chunk.slice(0, -1);
      }
      if (chunk.length > 0) {
        feedNormalized(chunk.replace(/\r\n/g, '\n'));
      }
    }
    const tail = (prevCR ? '\r' : '') + decoder.end();
    if (tail.length > 0) {
      feedNormalized(tail.replace(/\r\n/g, '\n'));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest('hex');
}

export function mintSessionBeacon(): string {
  return `thp-sid-${crypto.randomBytes(16).toString('hex')}`;
}

export function isValidSessionBeacon(value: unknown): value is string {
  return typeof value === 'string' && SESSION_BEACON_RE.test(value.trim());
}

export interface SessionBeaconDeclaration {
  session_beacon: string;
  stream_id?: string;
  thread_id?: string;
}

function parseBeaconQualifiers(rawTail: string | undefined): { stream_id?: string; thread_id?: string } {
  if (!rawTail) return {};
  let stream_id: string | undefined;
  let thread_id: string | undefined;
  for (const part of rawTail.split('|')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith('stream=')) {
      const v = trimmed.slice('stream='.length).trim();
      if (v) stream_id = v;
    } else if (trimmed.startsWith('thread=')) {
      const v = trimmed.slice('thread='.length).trim();
      if (v) thread_id = v;
    }
  }
  return { ...(stream_id ? { stream_id } : {}), ...(thread_id ? { thread_id } : {}) };
}

const THREAD_ID_META_RE = /\*\*thread_id:\*\*\s*`([^`\s]+)`/;

export function parseSessionBeaconDeclarations(text: string): SessionBeaconDeclaration[] {
  const out: SessionBeaconDeclaration[] = [];
  const seen = new Set<string>();
  const inferredThread = THREAD_ID_META_RE.exec(text)?.[1]?.trim();
  const lines = text.split(/\r?\n/);
  // Only accept standalone line-anchored declarations in the leading header zone of a human message
  // (blank lines and optional top Markdown envelope headings like `## Session Handoff Overview` may precede it).
  // Once normal prose, quotes, or fenced code starts, any subsequent `[THP_SESSION_BEACON: ...]` is treated
  // as quoted/referenced text rather than this window's own identity declaration.
  let inHeaderZone = true;
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith('```') || trimmed.startsWith('~~~') || trimmed.startsWith('>')) {
      inHeaderZone = false;
      break;
    }
    const m = LINE_ANCHORED_BEACON_RE.exec(trimmed);
    if (m) {
      if (!inHeaderZone) break;
      const beacon = m[1];
      const quals = parseBeaconQualifiers(m[2]);
      const thread_id = quals.thread_id ?? inferredThread;
      const key = `${beacon}|${quals.stream_id ?? ''}|${thread_id ?? ''}`;
      if (!seen.has(key)) {
        seen.add(key);
        out.push({
          session_beacon: beacon,
          ...(quals.stream_id ? { stream_id: quals.stream_id } : {}),
          ...(thread_id ? { thread_id } : {}),
        });
      }
      continue;
    }
    if (/^#{1,3}\s+/.test(trimmed)) {
      continue;
    }
    inHeaderZone = false;
    break;
  }
  return out;
}

export interface NativeSessionIdentity {
  provider: string;
  host_kind: string;
  account_scope?: string;
  native_session_id: string;
}

export function strongNativeIdentityKey(id: NativeSessionIdentity | undefined): string | undefined {
  // Require all 4 identity tuple fields (including non-empty account_scope) before auto-merging as a physical replica;
  // two records both missing account_scope do NOT prove they belong to the same account/tenant.
  if (!id || !id.provider || !id.host_kind || !id.account_scope || !id.native_session_id) return undefined;
  return `${id.provider}|${id.host_kind}|${id.account_scope}|${id.native_session_id}`;
}

export interface SessionBeaconFileMatch {
  file_path: string;
  session_beacon: string;
  stream_ids: string[];
  match_mode: 'user_turn_verified' | 'raw_text_pattern';
  native_identity?: NativeSessionIdentity;
  ambiguous_multi_beacon?: boolean;
  file_sha256: string;
  file_size: number;
  file_mtime: string;
  session_file_id: string;
  conversations?: MarkedConversation[];
}

export interface LocateBeaconResult {
  searched_roots: string[];
  missing_roots: string[];
  files_scanned: number;
  truncated: boolean;
  skipped_threadpass_bundles: string[];
  matches: SessionBeaconFileMatch[];
}

function isToolOnlyContent(content: unknown): boolean {
  if (!Array.isArray(content)) return false;
  if (content.length === 0) return true;
  return content.every((block) => {
    if (!block || typeof block !== 'object') return false;
    const b = block as Record<string, unknown>;
    const t = typeof b.type === 'string' ? b.type.toLowerCase() : '';
    return t === 'tool_result' || t === 'tool_use' || t === 'tool_call' || t === 'function_response' || t === 'function_call';
  });
}

function extractHumanTextFromRecord(rec: Record<string, unknown>): string[] {
  const texts: string[] = [];
  const rawRole = String(
    rec.role ??
      (rec.message && typeof rec.message === 'object' ? (rec.message as Record<string, unknown>).role : undefined) ??
      rec.type ??
      '',
  ).toLowerCase();
  const isHumanRole = rawRole === 'user' || rawRole === 'human';
  if (!isHumanRole) return texts;

  const msgObj = rec.message && typeof rec.message === 'object' ? (rec.message as Record<string, unknown>) : rec;
  const content = msgObj.content ?? msgObj.text ?? rec.content ?? rec.text;
  if (typeof content === 'string') {
    texts.push(content);
  } else if (Array.isArray(content)) {
    if (isToolOnlyContent(content)) return texts;
    for (const block of content) {
      if (typeof block === 'string') {
        texts.push(block);
      } else if (block && typeof block === 'object') {
        const b = block as Record<string, unknown>;
        const bt = typeof b.type === 'string' ? b.type.toLowerCase() : 'text';
        if (bt === 'tool_result' || bt === 'tool_use' || bt === 'tool_call' || bt === 'function_response' || bt === 'function_call') {
          continue;
        }
        if (typeof b.text === 'string') texts.push(b.text);
        else if (typeof b.content === 'string') texts.push(b.content);
      }
    }
  }
  return texts;
}

function inferProviderAndKind(filePath: string, rec?: Record<string, unknown>): { provider: string; host_kind: string } {
  const lower = filePath.toLowerCase();
  if (typeof rec?.provider === 'string' && rec.provider.trim()) {
    return { provider: rec.provider.trim(), host_kind: 'local_file' };
  }
  if (lower.includes('.claude') || lower.includes('claude')) return { provider: 'claude', host_kind: 'local_file' };
  if (lower.includes('.codex') || lower.includes('codex')) return { provider: 'codex', host_kind: 'local_file' };
  if (lower.includes('.gemini') || lower.includes('gemini')) return { provider: 'gemini', host_kind: 'local_file' };
  if (lower.includes('.grok') || lower.includes('grok')) return { provider: 'grok', host_kind: 'local_file' };
  return { provider: 'local_jsonl', host_kind: 'local_file' };
}

function extractNativeIdentityFromJsonl(filePath: string, records: Record<string, unknown>[]): NativeSessionIdentity | undefined {
  let nativeId: string | undefined;
  let accountScope: string | undefined;
  let providerInfo: { provider: string; host_kind: string } | undefined;
  for (const rec of records) {
    providerInfo ??= inferProviderAndKind(filePath, rec);
    const candId =
      (typeof rec.sessionId === 'string' && rec.sessionId.trim()) ||
      (typeof rec.session_id === 'string' && rec.session_id.trim()) ||
      (typeof rec.conversation_id === 'string' && rec.conversation_id.trim()) ||
      undefined;
    if (candId && !nativeId) nativeId = candId;
    const candAcct =
      (typeof rec.account_scope === 'string' && rec.account_scope.trim()) ||
      (typeof rec.accountId === 'string' && rec.accountId.trim()) ||
      (typeof rec.tenant_id === 'string' && rec.tenant_id.trim()) ||
      undefined;
    if (candAcct && !accountScope) accountScope = candAcct;
  }
  if (!nativeId) return undefined;
  const info = providerInfo ?? inferProviderAndKind(filePath);
  return {
    provider: info.provider,
    host_kind: info.host_kind,
    ...(accountScope ? { account_scope: accountScope } : {}),
    native_session_id: nativeId,
  };
}

/**
 * Scans transcript roots for `[THP_SESSION_BEACON: thp-sid-...]` declarations.
 * - Structured `.jsonl`/`.ndjson` logs: ONLY genuine human/user text turns qualify (`user_turn_verified`);
 *   assistant replies and tool_result/tool_use blocks are excluded.
 * - Account-wide `.json` exports: extracts only the conversation whose user turn holds the target beacon.
 * - Plain `.md`/`.txt`/`.log`: matches line-anchored declarations only (`raw_text_pattern`, never auto-elevated
 *   to `operator_verified` and never auto-merged by prefix hash alone).
 */
function extractHumanTextsFromStructuredJson(node: unknown): string[] {
  const out: string[] = [];
  const visit = (v: unknown): void => {
    if (!v || typeof v !== 'object') return;
    if (Array.isArray(v)) {
      for (const item of v) visit(item);
      return;
    }
    const rec = v as Record<string, unknown>;
    // 1. Direct record with role/sender/author (OpenAI/Claude/Codex/Gemini)
    const direct = extractHumanTextFromRecord(rec);
    if (direct.length > 0) out.push(...direct);
    // 2. ChatGPT export node shape: { message: { author: { role: 'user' }, content: { parts: [...] } } }
    if (rec.message && typeof rec.message === 'object' && !Array.isArray(rec.message)) {
      const msg = rec.message as Record<string, unknown>;
      const author = msg.author && typeof msg.author === 'object' ? (msg.author as Record<string, unknown>) : undefined;
      const authorRole = typeof author?.role === 'string' ? author.role.toLowerCase() : '';
      if (authorRole === 'user' || authorRole === 'human') {
        const content = msg.content;
        if (typeof content === 'string' && content.trim()) {
          out.push(content);
        } else if (content && typeof content === 'object' && !Array.isArray(content)) {
          const parts = (content as Record<string, unknown>).parts;
          if (Array.isArray(parts)) {
            for (const part of parts) {
              if (typeof part === 'string' && part.trim()) out.push(part);
              else if (part && typeof part === 'object' && typeof (part as Record<string, unknown>).text === 'string') {
                out.push((part as Record<string, unknown>).text as string);
              }
            }
          }
        }
      }
    }
    // 3. Claude export message shape: { sender: 'human', text: '...' } or { sender: 'human', content: [...] }
    if (typeof rec.sender === 'string' && (rec.sender.toLowerCase() === 'human' || rec.sender.toLowerCase() === 'user')) {
      if (typeof rec.text === 'string' && rec.text.trim()) out.push(rec.text);
      if (Array.isArray(rec.content) && !isToolOnlyContent(rec.content)) {
        for (const block of rec.content) {
          if (typeof block === 'string' && block.trim()) out.push(block);
          else if (block && typeof block === 'object') {
            const b = block as Record<string, unknown>;
            const bt = typeof b.type === 'string' ? b.type.toLowerCase() : 'text';
            if (bt === 'tool_result' || bt === 'tool_use' || bt === 'function_response') continue;
            if (typeof b.text === 'string' && b.text.trim()) out.push(b.text);
          }
        }
      }
    }
    // Recurse into known container fields
    for (const key of ['messages', 'chat_messages', 'turns', 'contents', 'items', 'history']) {
      if (Array.isArray(rec[key])) visit(rec[key]);
    }
    if (rec.mapping && typeof rec.mapping === 'object' && !Array.isArray(rec.mapping)) {
      for (const child of Object.values(rec.mapping as Record<string, unknown>)) visit(child);
    }
  };
  visit(node);
  return out;
}

function extractNativeIdentityFromJsonObject(
  filePath: string,
  obj: Record<string, unknown>,
  hostKindOverride?: string,
): NativeSessionIdentity | undefined {
  const nativeId =
    pickString(obj, ['conversation_id', 'uuid', 'id', 'sessionId', 'session_id', 'thread_id']) ?? undefined;
  if (!nativeId) return undefined;
  const accountScope =
    pickString(obj, ['account_scope', 'accountId', 'account_id', 'tenant_id', 'org_id']) ?? undefined;
  const info = inferProviderAndKind(filePath);
  return {
    provider: info.provider,
    host_kind: hostKindOverride ?? info.host_kind,
    ...(accountScope ? { account_scope: accountScope } : {}),
    native_session_id: nativeId,
  };
}

export function locateTranscriptFilesByBeacon(params: {
  beacons: readonly string[];
  /** Optional stream-qualified discovery: also match newly-pasted beacons declaring `| stream=<matchStreamId>` (rejecting declarations tied to another thread). */
  matchStreamId?: string;
  matchThreadId?: string;
  roots: readonly string[];
  excludeDirs?: readonly string[];
  maxFiles?: number;
  maxFileBytes?: number;
  isEmittedArtifact?: (contentSha256: string) => boolean;
}): LocateBeaconResult {
  const targetSet = new Set(params.beacons.filter((b) => isValidSessionBeacon(b)));
  const matchStreamId = params.matchStreamId?.trim() || undefined;
  const matchThreadId = params.matchThreadId?.trim() || undefined;
  const maxFiles = params.maxFiles ?? DEFAULT_MAX_FILES;
  const maxFileBytes = params.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const searched: string[] = [];
  const missing: string[] = [];
  const skippedBundles: string[] = [];
  const matches: SessionBeaconFileMatch[] = [];
  const seen = new Set<string>();
  let filesScanned = 0;
  let truncated = false;

  if (targetSet.size === 0 && !matchStreamId) {
    return { searched_roots: [], missing_roots: [], files_scanned: 0, truncated: false, skipped_threadpass_bundles: [], matches: [] };
  }

  const declarationQualifies = (decl: SessionBeaconDeclaration): boolean => {
    // Reject cross-thread declarations if both sides specify thread_id and they differ.
    if (matchThreadId && decl.thread_id && decl.thread_id !== matchThreadId) return false;
    if (targetSet.has(decl.session_beacon)) return true;
    if (matchStreamId && decl.stream_id === matchStreamId) return true;
    return false;
  };

  const probeBuf = Buffer.from('[THP_SESSION_BEACON:', 'utf8');
  const excluded = (params.excludeDirs ?? []).map((d) => path.resolve(expandHomeDir(d)));

  const walk = (dir: string) => {
    if (excluded.some((ex) => isWithin(dir, ex))) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of entries) {
      if (filesScanned >= maxFiles) {
        truncated = true;
        return;
      }
      const full = path.join(dir, ent.name);
      if (ent.isSymbolicLink()) continue;
      if (ent.isDirectory()) {
        if (!SKIPPED_DIR_NAMES.has(ent.name)) walk(full);
        continue;
      }
      if (!ent.isFile()) continue;
      const ext = path.extname(ent.name).toLowerCase();
      if (!TRANSCRIPT_EXTENSIONS.has(ext)) continue;
      if (seen.has(full)) continue;
      seen.add(full);
      let st: fs.Stats;
      try {
        st = fs.statSync(full);
      } catch {
        continue;
      }
      if (st.size > maxFileBytes || st.size < probeBuf.length) continue;
      filesScanned += 1;
      try {
        const quick = scanFile(full, probeBuf);
        if (!quick) continue;
        if (params.isEmittedArtifact && params.isEmittedArtifact(streamNormalizedSha256(full))) {
          skippedBundles.push(full);
          continue;
        }
        const fileSha = quick.file_sha256;
        const fileMtime = st.mtime.toISOString();

        if (ext === '.jsonl' || ext === '.ndjson') {
          const foundStreamsByBeacon = new Map<string, Set<string>>();
          const allBeaconsInFile = new Set<string>();
          let nativeSessionId: string | undefined;
          let nativeAccountScope: string | undefined;
          forEachFileLineSync(full, (line) => {
            const trimmed = line.trim();
            if (!trimmed) return;
            let obj: unknown;
            try {
              obj = JSON.parse(trimmed);
            } catch {
              return;
            }
            if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return;
            const rec = obj as Record<string, unknown>;
            if (!nativeSessionId) {
              nativeSessionId = pickString(rec, ['sessionId', 'session_id', 'conversation_id', 'thread_id', 'chat_id']);
              if (!nativeSessionId && rec.payload && typeof rec.payload === 'object' && !Array.isArray(rec.payload)) {
                nativeSessionId = pickString(rec.payload as Record<string, unknown>, ['sessionId', 'session_id', 'id', 'thread_id']);
              }
            }
            if (!nativeAccountScope) {
              nativeAccountScope = pickString(rec, ['account_scope', 'accountId', 'account_id', 'tenant_id', 'org_id']);
              if (!nativeAccountScope && rec.payload && typeof rec.payload === 'object' && !Array.isArray(rec.payload)) {
                nativeAccountScope = pickString(rec.payload as Record<string, unknown>, ['account_scope', 'accountId', 'account_id', 'tenant_id', 'org_id']);
              }
            }
            const humanTexts = extractHumanTextFromRecord(rec);
            for (const ht of humanTexts) {
              for (const decl of parseSessionBeaconDeclarations(ht)) {
                allBeaconsInFile.add(decl.session_beacon);
                if (!declarationQualifies(decl)) continue;
                const set = foundStreamsByBeacon.get(decl.session_beacon) ?? new Set<string>();
                if (decl.stream_id) set.add(decl.stream_id);
                foundStreamsByBeacon.set(decl.session_beacon, set);
              }
            }
          });
          if (foundStreamsByBeacon.size === 0) continue;
          const info = inferProviderAndKind(full);
          const nativeId: NativeSessionIdentity | undefined = nativeSessionId
            ? {
                provider: info.provider,
                host_kind: info.host_kind,
                ...(nativeAccountScope ? { account_scope: nativeAccountScope } : {}),
                native_session_id: nativeSessionId,
              }
            : undefined;
          const ambiguousMulti = allBeaconsInFile.size > 1;
          for (const [beacon, streamSet] of foundStreamsByBeacon.entries()) {
            const beaconHit = scanFile(full, Buffer.from(beacon, 'utf8'));
            matches.push({
              file_path: full,
              session_beacon: beacon,
              stream_ids: [...streamSet].sort(),
              match_mode: 'user_turn_verified',
              ...(nativeId ? { native_identity: nativeId } : {}),
              ...(ambiguousMulti ? { ambiguous_multi_beacon: true } : {}),
              file_sha256: fileSha,
              file_size: st.size,
              file_mtime: fileMtime,
              session_file_id: beaconHit?.session_file_id ?? quick.session_file_id,
            });
          }
          continue;
        }

        if (ext === '.json') {
          if (st.size > DEFAULT_MAX_JSON_PARSE_BYTES) continue;
          const rawText = fs.readFileSync(full, 'utf8');
          const info = inferProviderAndKind(full);
          const accountConvs = extractMarkedConversations(rawText, '[THP_SESSION_BEACON:');
          if (accountConvs !== null) {
            // Account-wide export (array of conversation objects): validate human/user turns ONLY
            // and emit one independent match per matched conversation_id (never collapse multiple conversations).
            for (const conv of accountConvs) {
              let convObj: unknown;
              try {
                convObj = JSON.parse(conv.json);
              } catch {
                continue;
              }
              const humanTexts = extractHumanTextsFromStructuredJson(convObj);
              const foundStreamsByBeacon = new Map<string, Set<string>>();
              const allBeaconsInConv = new Set<string>();
              for (const ht of humanTexts) {
                for (const decl of parseSessionBeaconDeclarations(ht)) {
                  allBeaconsInConv.add(decl.session_beacon);
                  if (!declarationQualifies(decl)) continue;
                  const set = foundStreamsByBeacon.get(decl.session_beacon) ?? new Set<string>();
                  if (decl.stream_id) set.add(decl.stream_id);
                  foundStreamsByBeacon.set(decl.session_beacon, set);
                }
              }
              if (foundStreamsByBeacon.size === 0) continue;
              const convRec = (convObj && typeof convObj === 'object' && !Array.isArray(convObj))
                ? (convObj as Record<string, unknown>)
                : {};
              const accountScope = pickString(convRec, ['account_scope', 'accountId', 'account_id', 'tenant_id', 'org_id']);
              const ambiguousMulti = allBeaconsInConv.size > 1;
              for (const [beacon, streamSet] of foundStreamsByBeacon.entries()) {
                matches.push({
                  file_path: full,
                  session_beacon: beacon,
                  stream_ids: [...streamSet].sort(),
                  match_mode: 'user_turn_verified',
                  native_identity: {
                    provider: info.provider,
                    host_kind: 'web_uploaded_blob',
                    ...(accountScope ? { account_scope: accountScope } : {}),
                    native_session_id: conv.conversation_id,
                  },
                  ...(ambiguousMulti ? { ambiguous_multi_beacon: true } : {}),
                  file_sha256: fileSha,
                  file_size: conv.bytes,
                  file_mtime: fileMtime,
                  session_file_id: conv.session_file_id,
                  conversations: [conv],
                });
              }
            }
            continue;
          }

          // Single-session structured JSON file: extract genuine human/user text turns only.
          let parsedJson: unknown;
          try {
            parsedJson = JSON.parse(rawText);
          } catch {
            continue;
          }
          const humanTexts = extractHumanTextsFromStructuredJson(parsedJson);
          const foundStreamsByBeacon = new Map<string, Set<string>>();
          const allBeaconsInFile = new Set<string>();
          for (const ht of humanTexts) {
            for (const decl of parseSessionBeaconDeclarations(ht)) {
              allBeaconsInFile.add(decl.session_beacon);
              if (!declarationQualifies(decl)) continue;
              const set = foundStreamsByBeacon.get(decl.session_beacon) ?? new Set<string>();
              if (decl.stream_id) set.add(decl.stream_id);
              foundStreamsByBeacon.set(decl.session_beacon, set);
            }
          }
          if (foundStreamsByBeacon.size === 0) continue;
          const rootObj =
            parsedJson && typeof parsedJson === 'object' && !Array.isArray(parsedJson)
              ? (parsedJson as Record<string, unknown>)
              : {};
          const nativeId = extractNativeIdentityFromJsonObject(full, rootObj);
          const ambiguousMulti = allBeaconsInFile.size > 1;
          for (const [beacon, streamSet] of foundStreamsByBeacon.entries()) {
            const beaconHit = scanFile(full, Buffer.from(beacon, 'utf8'));
            matches.push({
              file_path: full,
              session_beacon: beacon,
              stream_ids: [...streamSet].sort(),
              match_mode: 'user_turn_verified',
              ...(nativeId ? { native_identity: nativeId } : {}),
              ...(ambiguousMulti ? { ambiguous_multi_beacon: true } : {}),
              file_sha256: fileSha,
              file_size: st.size,
              file_mtime: fileMtime,
              session_file_id: beaconHit?.session_file_id ?? quick.session_file_id,
            });
          }
          continue;
        }

        // Plain text (.md / .txt / .log): streaming line-anchored declaration only, stays raw_text_pattern
        let inferredThread: string | undefined;
        const rawDecls: SessionBeaconDeclaration[] = [];
        forEachFileLineSync(full, (line) => {
          if (!inferredThread) {
            const tm = THREAD_ID_META_RE.exec(line);
            if (tm?.[1]) inferredThread = tm[1].trim();
          }
          const m = LINE_ANCHORED_BEACON_RE.exec(line.trim());
          if (!m) return;
          const quals = parseBeaconQualifiers(m[2]);
          rawDecls.push({
            session_beacon: m[1],
            ...(quals.stream_id ? { stream_id: quals.stream_id } : {}),
            ...(quals.thread_id ? { thread_id: quals.thread_id } : {}),
          });
        });
        const foundStreamsByBeacon = new Map<string, Set<string>>();
        const allBeaconsInFile = new Set<string>();
        for (const d of rawDecls) {
          const decl: SessionBeaconDeclaration = {
            ...d,
            ...(d.thread_id ?? inferredThread ? { thread_id: d.thread_id ?? inferredThread } : {}),
          };
          allBeaconsInFile.add(decl.session_beacon);
          if (!declarationQualifies(decl)) continue;
          const set = foundStreamsByBeacon.get(decl.session_beacon) ?? new Set<string>();
          if (decl.stream_id) set.add(decl.stream_id);
          foundStreamsByBeacon.set(decl.session_beacon, set);
        }
        if (foundStreamsByBeacon.size === 0) continue;
        const ambiguousMulti = allBeaconsInFile.size > 1;
        for (const [beacon, streamSet] of foundStreamsByBeacon.entries()) {
          const beaconHit = scanFile(full, Buffer.from(beacon, 'utf8'));
          matches.push({
            file_path: full,
            session_beacon: beacon,
            stream_ids: [...streamSet].sort(),
            match_mode: 'raw_text_pattern',
            ...(ambiguousMulti ? { ambiguous_multi_beacon: true } : {}),
            file_sha256: fileSha,
            file_size: st.size,
            file_mtime: fileMtime,
            session_file_id: beaconHit?.session_file_id ?? quick.session_file_id,
          });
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

export interface RawTranscriptSnippetHit {
  message_index: number;
  line_no: number;
  snippet: string;
}

function buildBoundedSnippet(text: string, queryLower: string, maxChars: number): string | undefined {
  const clean = text.replace(/\s+/g, ' ').trim();
  if (!clean) return undefined;
  const idx = clean.toLowerCase().indexOf(queryLower);
  if (idx < 0) return undefined;
  const half = Math.max(20, Math.floor((maxChars - queryLower.length) / 2));
  const start = Math.max(0, idx - half);
  const end = Math.min(clean.length, idx + queryLower.length + half);
  const prefix = start > 0 ? '...' : '';
  const suffix = end < clean.length ? '...' : '';
  return `${prefix}${clean.slice(start, end)}${suffix}`;
}

function extractReadableTextFromJsonlLine(rec: Record<string, unknown>): string {
  const parts: string[] = [];
  const msgObj = rec.message && typeof rec.message === 'object' ? (rec.message as Record<string, unknown>) : rec;
  const content = msgObj.content ?? msgObj.text ?? rec.content ?? rec.text;
  if (typeof content === 'string') {
    parts.push(content);
  } else if (Array.isArray(content)) {
    for (const block of content) {
      if (typeof block === 'string') {
        parts.push(block);
      } else if (block && typeof block === 'object') {
        const b = block as Record<string, unknown>;
        const bt = typeof b.type === 'string' ? b.type.toLowerCase() : 'text';
        // Skip bulky binary/base64/tool_result dumps to keep context clean
        if (bt === 'image' || bt === 'image_url' || bt === 'tool_result' || bt === 'function_response') continue;
        if (typeof b.text === 'string') parts.push(b.text);
        else if (typeof b.content === 'string') parts.push(b.content);
      }
    }
  }
  const joined = parts.join(' ').trim();
  // Skip huge base64 blobs
  if (joined.length > 64_000 && /[A-Za-z0-9+/=]{2000,}/.test(joined)) return '';
  return joined;
}

/**
 * Searches a single verified transcript file (JSONL or plain text) for a case-insensitive fixed string,
 * returning bounded snippets with 1-based line_no and 0-based message_index.
 * Never follows referenced beacons into other files.
 */
export function grepRawTranscriptFile(params: {
  filePath: string;
  query: string;
  maxSnippetChars?: number;
  filenameHint?: string;
  /** Optional incremental callback; return `false` to stop streaming immediately. */
  onHit?: (hit: RawTranscriptSnippetHit) => boolean | void;
}): RawTranscriptSnippetHit[] {
  const queryLower = params.query.replace(/\s+/g, ' ').trim().toLowerCase();
  const maxSnippetChars = Math.max(60, Math.min(params.maxSnippetChars ?? 300, 1000));
  const ext = path.extname(params.filePath).toLowerCase();
  const hintExt = params.filenameHint ? path.extname(params.filenameHint).toLowerCase() : '';
  const isStructuredExt =
    ext === '.jsonl' || ext === '.ndjson' || hintExt === '.jsonl' || hintExt === '.ndjson';
  const hits: RawTranscriptSnippetHit[] = [];
  let messageIndex = 0;

  forEachFileLineSync(params.filePath, (line, lineNo) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let searchable = line;
    if (isStructuredExt || trimmed.startsWith('{')) {
      try {
        const parsed = JSON.parse(trimmed);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          searchable = extractReadableTextFromJsonlLine(parsed as Record<string, unknown>);
        }
      } catch {
        // fallback to raw line
      }
    }
    const snippet = buildBoundedSnippet(searchable, queryLower, maxSnippetChars);
    const curIndex = messageIndex;
    messageIndex += 1;
    if (snippet) {
      const hit: RawTranscriptSnippetHit = { message_index: curIndex, line_no: lineNo, snippet };
      if (params.onHit) {
        return params.onHit(hit);
      }
      hits.push(hit);
    }
    return;
  });
  return hits;
}

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { sha256Hex } from '../../../../../src/core/canonical.js';
import { writeAllToFd } from '../../../../../src/profile/local-offline/acl-and-fs.js';

/**
 * Passive host-transcript harvest primitives. Read-only: harvest never modifies, locks or
 * injects into host files. Cursors are a machine-local optimisation only; correctness of
 * dedupe relies on content hashes embedded in committed payloads, so cursor loss or host log
 * rotation cannot produce duplicate events.
 */

export interface HarvestTurn {
  role: 'user' | 'assistant' | 'tool' | 'unknown';
  text: string;
  line_no: number;
  dedupe_sha256: string;
}

export interface HarvestCursor {
  session_file_id: string;
  line_offset: number;
  last_seen_size: number;
  last_seen_sha256: string;
  /** Hash of the exact transcript prefix already scanned through line_offset. */
  boundary_sha256?: string;
  updated_at: string;
}

export interface HarvestFileResult {
  turns: HarvestTurn[];
  new_cursor_offset: number;
  new_boundary_sha256: string;
  gaps: string[];
  rotation_detected: boolean;
  unparseable_lines: number;
  total_lines: number;
}

function normalizeRole(raw: unknown): HarvestTurn['role'] {
  if (raw === 'user' || raw === 'human') return 'user';
  if (raw === 'assistant' || raw === 'ai' || raw === 'model') return 'assistant';
  if (raw === 'tool' || raw === 'tool_result' || raw === 'function') return 'tool';
  return 'unknown';
}

function extractText(content: unknown): string | undefined {
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    const parts: string[] = [];
    for (const item of content) {
      if (typeof item === 'string') parts.push(item);
      else if (item && typeof item === 'object') {
        const obj = item as Record<string, unknown>;
        if (typeof obj.text === 'string') parts.push(obj.text);
        else if (obj.type === 'text' && typeof obj.content === 'string') parts.push(obj.content);
        else if (obj.type === 'tool_use') {
          // Tool calls are conversational content with real-world side effects; dropping them
          // would lose exactly the records that explain what the agent actually did.
          const input = obj.input === undefined ? '' : ` ${JSON.stringify(obj.input)}`;
          parts.push(`[tool_use: ${String(obj.name ?? 'unknown')}]${input}`);
        } else if (obj.type === 'tool_result') {
          const inner = extractText(obj.content);
          if (inner) parts.push(`[tool_result] ${inner}`);
        }
      }
    }
    if (parts.length > 0) return parts.join('\n');
  }
  return undefined;
}

type ParsedTranscriptLine =
  | { status: 'content'; turn: Omit<HarvestTurn, 'dedupe_sha256'> }
  | { status: 'ignorable' }
  | { status: 'unparseable' };

function parseTranscriptLineDetailed(line: string, lineNo: number): ParsedTranscriptLine {
  const trimmed = line.trim();
  if (!trimmed) return { status: 'ignorable' };
  let role: HarvestTurn['role'] = 'unknown';
  let text: string | undefined;
  try {
    const obj = JSON.parse(trimmed) as Record<string, unknown>;
    const msg = (obj.message && typeof obj.message === 'object' ? obj.message : obj) as Record<string, unknown>;
    role = normalizeRole(msg.role ?? obj.type ?? obj.role);
    text =
      extractText(msg.content) ??
      extractText(msg.text) ??
      extractText(obj.content) ??
      extractText(obj.text);
    if (!text && typeof obj.type === 'string' && ['summary', 'meta', 'system', 'heartbeat'].includes(obj.type)) {
      return { status: 'ignorable' };
    }
  } catch {
    // Non-JSON host line (plain-text transcripts): treat the whole line as content.
    text = trimmed;
    role = 'unknown';
  }
  if (!text || !text.trim()) return { status: 'unparseable' };
  return { status: 'content', turn: { role, text, line_no: lineNo } };
}

/**
 * Extracts (role, text) from one host transcript line. Supports Claude/Codex-style JSONL
 * (`{type, message:{role, content}}`, `{role, content|text}`) and plain-text fallback lines.
 * Returns null for lines that carry no conversational content (heartbeats, metadata).
 */
export function parseTranscriptLine(line: string, lineNo: number): Omit<HarvestTurn, 'dedupe_sha256'> | null {
  const parsed = parseTranscriptLineDetailed(line, lineNo);
  return parsed.status === 'content' ? parsed.turn : null;
}

export function harvestDedupeHash(sessionFileId: string, role: string, text: string): string {
  return sha256Hex(`thp-harvest|${sessionFileId}|${role}|${text.replace(/\r\n/g, '\n').trim()}`);
}

/**
 * Incrementally parses new turns from a host transcript file starting at the cursor line offset.
 * Rotation/rewrite detection: if the file shrank below the cursor, or the content at the cursor
 * boundary diverges, harvest restarts from zero and reports a `harvest_gap`; dedupe hashes keep
 * the restart idempotent. Unparseable line runs are reported as gaps and never mark data complete.
 */
function boundarySha256(lines: readonly string[], offset: number): string {
  return sha256Hex(`thp-harvest-boundary|${offset}|${lines.slice(0, offset).join('\n')}`);
}

export function harvestIncremental(params: {
  filePath: string;
  sessionFileId: string;
  cursorOffset: number;
  /** Expected hash of the exact prefix before cursorOffset, when a previous cursor exists. */
  boundarySha256?: string;
  maxEvents?: number;
}): HarvestFileResult {
  const raw = fs.readFileSync(params.filePath, 'utf8');
  const lines = raw.split(/\r?\n/);
  if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
  const totalLines = lines.length;
  const gaps: string[] = [];
  let rotation = false;
  let startLine = params.cursorOffset;

  if (params.cursorOffset > totalLines) {
    rotation = true;
    gaps.push(`harvest_gap: file shrank from cursor line ${params.cursorOffset} to ${totalLines} lines (rotation/rewrite suspected)`);
    startLine = 0;
  } else if (
    params.cursorOffset > 0 &&
    params.boundarySha256 &&
    boundarySha256(lines, params.cursorOffset) !== params.boundarySha256
  ) {
    rotation = true;
    gaps.push(`harvest_gap: transcript prefix changed before cursor line ${params.cursorOffset} (same-length/longer rotation or rewrite detected)`);
    startLine = 0;
  }

  const turns: HarvestTurn[] = [];
  let unparseable = 0;

  const limit = params.maxEvents ?? Number.POSITIVE_INFINITY;
  let i = startLine;
  for (; i < totalLines && turns.length < limit; i++) {
    const parsed = parseTranscriptLineDetailed(lines[i], i + 1);
    if (parsed.status === 'ignorable') continue;
    if (parsed.status === 'unparseable') {
      // A cursor is only an optimization, never authority over unscanned content.  If a
      // non-empty host record cannot be interpreted, stop before it and report the gap on
      // every subsequent scan instead of permanently skipping potentially conversational data.
      unparseable += 1;
      gaps.push(`harvest_gap: unparseable transcript record at line ${i + 1}; cursor stopped before it`);
      break;
    }
    turns.push({
      ...parsed.turn,
      dedupe_sha256: harvestDedupeHash(params.sessionFileId, parsed.turn.role, parsed.turn.text),
    });
  }

  return {
    turns,
    new_cursor_offset: i,
    new_boundary_sha256: boundarySha256(lines, i),
    gaps,
    rotation_detected: rotation,
    unparseable_lines: unparseable,
    total_lines: totalLines,
  };
}

export function harvestCursorPath(homeDir: string, projectId: string, threadId: string, streamId: string): string {
  return path.join(homeDir, 'harvest-cursors', projectId, threadId, `${streamId}.json`);
}

export function loadHarvestCursors(filePath: string): Record<string, HarvestCursor> {
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as Record<string, HarvestCursor>;
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

export function saveHarvestCursors(filePath: string, cursors: Record<string, HarvestCursor>): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.tmp-${process.pid}-${crypto.randomBytes(8).toString('hex')}`;
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try {
    writeAllToFd(fd, JSON.stringify(cursors, null, 2));
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fs.renameSync(tmp, filePath);
  } catch (err) {
    try { fs.closeSync(fd); } catch { /* already closed or best effort */ }
    try { fs.rmSync(tmp, { force: true }); } catch { /* best effort */ }
    throw err;
  }
}

#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { createInterface } from 'node:readline/promises';
import { sha256Hex } from '../../../core/canonical.js';
import { loadTrustedDeviceKeys } from '../../../profile/local-offline/crypto-keys.js';
import { splitRootList } from './locate.js';
import { DEFAULT_HOST_BUDGET, type HostBudgetSpec } from './budget.js';
import { buildMechanicalUnionReceiptDraft, GREP_DEFAULTS, serializeShellError, ThreadPassService, type TranscriptInputOptions } from './service.js';
import { canonicalDispatchBriefText } from './operation-auth.js';
import { normalizeConfirmationText, reconcileAuthorizationContent } from './trust.js';
import { startThreadPassWeb } from './web.js';
import { bundledHostAdapters } from './host-adapters.js';
import { validateHostDescriptor } from './host-descriptor.js';
import { routeHostWithProbe } from './host-probe.js';
import { evaluateExtensionRoute } from './host-extension.js';
import { runProfileMigrationDrill } from './migration-drill.js';

interface ParsedArgs {
  positional: string[];
  flags: Record<string, string | boolean>;
  files: string[];
  items: string[];
  multi: Record<string, string[]>;
}

const BOOLEAN_FLAGS = new Set([
  'help',
  'authorize',
  'foreign-canonical',
  'from-host',
  'attachment',
  'attachment-parts',
  'require-disaster-redundant',
  'act-as-main',
  'absorb',
  'heal-divergence',
  'rebuild',
  'can-redelegate',
  'confirm-all',
  'no-confirm-conflicts',
  'dry-run',
  'target-harvested',
  'reuse-session',
]);

const TRANSCRIPT_FLAGS = [
  'transcript-file',
  'machine',
  'machine-fingerprint',
  'cloud-host',
  'remote-uri',
  'host-session-id',
  'upload-transcript',
  'session-beacon',
  'account-scope',
  'transcript-note',
];
const INPUT_FLAGS = ['file', 'text'];
const PACK_FLAGS = ['workspace', 'limit', 'attachment', 'attachment-parts'];

const COMMAND_FLAGS: Record<string, readonly string[]> = {
  init: ['project', 'thread', 'main', 'workspace', 'summary', 'authorize', ...TRANSCRIPT_FLAGS],
  status: ['project', 'thread'],
  'prompt adopt-extract': ['source', 'session-beacon'],
  projects: [],
  threads: ['project'],
  streams: ['project', 'thread'],
  'prompt checkpoint': ['project', 'thread', 'stream', 'session-beacon', 'host-session-id'],
  adopt: ['project', 'thread', 'source', 'authorize', 'foreign-canonical', 'workspace', ...INPUT_FLAGS, ...TRANSCRIPT_FLAGS],
  decide: ['project', 'thread', 'decision', 'stream', 'reason', 'authorize'],
  abdicate: ['project', 'thread', 'to', 'reason', 'authorize'],
  save: ['project', 'thread', 'source', 'stream', 'from-host', 'roots', 'host', 'max-events', 'host-session-id', 'base-anchor', 'ack-batch', 'ack-msgs', 'authorize', 'foreign-canonical', 'workspace', ...INPUT_FLAGS, ...TRANSCRIPT_FLAGS],
  'reconcile batch-pack': ['project', 'thread', 'item', 'goal', 'target-stream', 'new-target-stream', ...PACK_FLAGS],
  'relay prepare': ['project', 'thread', 'item', 'source', 'absorb', 'goal', 'brief', 'brief-file', 'brief-json', 'act-as-main', 'target-stream', 'new-target-stream', ...PACK_FLAGS],
  'relay commit': [
    'project',
    'thread',
    'pack',
    'target-stream',
    'new-target-stream',
    'goal',
    'brief',
    'brief-file',
    'brief-json',
    'authorize',
    'act-as-main',
    'require-disaster-redundant',
    ...PACK_FLAGS,
  ],
  out: ['project', 'thread', 'stream', 'migrate-to-host-session-id', 'target-harvested', 'source', 'goal', 'brief', 'brief-file', 'brief-json', 'authorize', 'require-disaster-redundant', 'absorb', 'target-stream', 'new-target-stream', 'session-beacon', 'reuse-session', ...PACK_FLAGS],
  'fork batch': ['project', 'thread', 'origin', 'source-anchor', 'brief', 'brief-file', 'brief-json', 'authorize', 'act-as-main', 'require-disaster-redundant', ...PACK_FLAGS],
  'reconcile pack': ['project', 'thread', 'sources', 'goal', 'absorb', 'heal-divergence', 'target-stream', 'new-target-stream', 'session-beacon', ...PACK_FLAGS],
  'reconcile commit': [
    'project',
    'thread',
    'pack',
    'sources',
    'authorize',
    'confirm-topics',
    'confirm-all',
    'no-confirm-conflicts',
    'workspace',
    'target-stream',
    'new-target-stream',
    ...INPUT_FLAGS,
    ...TRANSCRIPT_FLAGS,
  ],
  'handoff pack': ['project', 'thread', 'stream', 'goal', 'migrate-to-host-session-id', 'target-harvested', 'authorize', 'session-beacon', 'reuse-session', ...PACK_FLAGS],
  'handoff migrate': [
    'project',
    'thread',
    'stream',
    'host-session-id',
    'target-harvested',
    'authorize',
    'goal',
    'session-beacon',
    ...PACK_FLAGS,
  ],
  ingest: [
    'project',
    'thread',
    'stream',
    'base-anchor',
    'host-window-epoch',
    'authorize',
    'ack-batch',
    'ack-msgs',
    'workspace',
    ...INPUT_FLAGS,
    ...TRANSCRIPT_FLAGS,
  ],
  fork: [
    'project',
    'thread',
    'task',
    'origin',
    'source-anchor',
    'worker',
    'grant',
    'authorize',
    'act-as-main',
    'require-disaster-redundant',
      ...PACK_FLAGS,
    ...TRANSCRIPT_FLAGS,
  ],
  'grant issue': ['project', 'thread', 'grantee', 'max-spawns', 'issuer', 'parent-grant', 'max-depth', 'can-redelegate', 'authorize'],
  'grant revoke': ['project', 'thread', 'grant', 'reason', 'authorize'],
  'mailbox send': ['project', 'thread', 'from', 'to', 'authorize', ...INPUT_FLAGS],
  'lifecycle observe': ['project', 'thread', 'stream', 'state', 'source', 'evidence-json'],
  'lifecycle status': ['project', 'thread', 'stream'],
  recover: ['project', 'thread', 'stream', 'recovery-stream', 'source-anchor', 'reason'],
  harvest: ['project', 'thread', 'stream', 'roots', 'max-events', 'host'],
  'native-resume plan': ['project', 'thread', 'stream', 'anchor', 'target', 'write-file', 'host-version-fingerprint'],
  'native-resume write': ['project', 'thread', 'stream', 'anchor', 'target', 'write-file', 'host-version-fingerprint', 'authorize'],
  peek: ['project', 'thread', 'stream', 'from-event', 'to-event'],
  locate: ['project', 'thread', 'stream', 'session-beacon', 'roots', 'dry-run'],
  grep: ['project', 'thread', 'stream', 'session', 'query', 'max-hits', 'max-output-bytes', 'max-snippet-chars', 'cursor'],
  fsck: ['project', 'thread', 'rebuild'],
  'sync export': ['project', 'thread', 'out'],
  'sync import': ['project', 'thread', 'package', 'trust-evidence'],
  'profile list': [],
  'profile status': ['project', 'thread'],
  'profile set': ['project', 'thread', 'profile'],
  'profile mirror': ['project', 'thread'],
  'migrate consensus': ['project', 'thread', 'out'],
  'migrate shared-log': ['project', 'thread', 'out'],
  'disaster verify': ['project', 'thread', 'package', 'replica-identity', 'replica-channel'],
  'disaster drill': ['project', 'thread', 'package', 'replica-identity', 'replica-channel'],
  'disaster status': ['project', 'thread'],
  gc: ['project', 'thread', 'grace-ms'],
  'device show': [],
  'device pin': ['project', 'device', 'pubkey', 'thread', 'authorize'],
  'device revoke': ['project', 'device', 'thread', 'pin-txns', 'authorize'],
  'device retire': ['project', 'device', 'thread', 'pin-txns', 'authorize'],
  'host list': [],
  'host probe': ['product'],
  'host route': ['product'],
  web: ['project', 'thread', 'idle-ms'],
};

const KNOWN_FLAGS = new Set<string>(['help', ...Object.values(COMMAND_FLAGS).flat()]);

function parseCliArgs(argv: string[]): ParsedArgs {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  const files: string[] = [];
  const items: string[] = [];
  const multi: Record<string, string[]> = {};
  const remember = (key: string, val: string) => {
    if (['source', 'brief', 'brief-file', 'brief-json'].includes(key)) (multi[key] ??= []).push(val);
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      const key = eq > 2 ? arg.slice(2, eq) : arg.slice(2);
      if (!KNOWN_FLAGS.has(key)) {
        throw new Error(`Unknown option --${key} (see \`thp help\`)`);
      }
      if (eq > 2) {
        if (BOOLEAN_FLAGS.has(key)) {
          throw new Error(`Option --${key} is a switch and does not take a value`);
        }
        const val = arg.slice(eq + 1);
        flags[key] = val;
        if (key === 'file') files.push(val);
        if (key === 'item') items.push(val);
        remember(key, val);
      } else if (BOOLEAN_FLAGS.has(key)) {
        flags[key] = true;
      } else {
        const next = argv[i + 1];
        // A following token is this option's value unless it is itself a known option;
        // use --key=value for values that collide with an option name.
        const nextIsOption =
          next !== undefined && next.startsWith('--') && KNOWN_FLAGS.has(next.slice(2).split('=')[0]);
        if (next === undefined || nextIsOption) {
          throw new Error(`Option --${key} requires a value`);
        }
        flags[key] = next;
        if (key === 'file') files.push(next);
        if (key === 'item') items.push(next);
        remember(key, next);
        i += 1;
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags, files, items, multi };
}

function assertFlagsAllowed(commandKey: string, flags: Record<string, string | boolean>): void {
  const allowed = COMMAND_FLAGS[commandKey];
  if (!allowed) return;
  for (const key of Object.keys(flags)) {
    if (key !== 'help' && !allowed.includes(key)) {
      throw new Error(`Option --${key} is not supported by \`thp ${commandKey}\``);
    }
  }
}

function strFlag(flags: Record<string, string | boolean>, name: string): string | undefined {
  const v = flags[name];
  return typeof v === 'string' ? v : undefined;
}

function reqFlag(flags: Record<string, string | boolean>, name: string): string {
  const v = strFlag(flags, name);
  if (!v) throw new Error(`Missing required option --${name}`);
  return v;
}

function intFlag(
  flags: Record<string, string | boolean>,
  name: string,
  minValue = 0,
): number | undefined {
  const raw = strFlag(flags, name);
  if (raw === undefined) return undefined;
  const num = Number(raw);
  if (!Number.isInteger(num) || num < minValue) {
    throw new Error(`Invalid --${name} (${raw}): must be an integer >= ${minValue}`);
  }
  return num;
}

function readInputText(parsed: ParsedArgs): string {
  if (parsed.files.length > 0) {
    return parsed.files.map((f) => fs.readFileSync(f, 'utf8')).join('\n\n');
  }
  const text = strFlag(parsed.flags, 'text');
  if (text !== undefined) return text;
  if (!process.stdin.isTTY) {
    return fs.readFileSync(0, 'utf8');
  }
  throw new Error('Provide input via --file <path> (repeatable for multipart outputs), --text <string>, or stdin');
}

function parseHostWindowEpochFlag(raw: string | undefined): number | undefined {
  if (raw === undefined) return undefined;
  const n = Number(raw);
  if (!/^\d+$/.test(raw) || !Number.isSafeInteger(n)) {
    throw new Error('--host-window-epoch must be a non-negative integer');
  }
  return n;
}

async function maybeIssueCliConfirmationProof(
  svc: ThreadPassService,
  flags: Record<string, string | boolean>,
  rawText: string,
  purpose: 'authorize_instruction' | 'accept_import' = 'authorize_instruction',
) {
  if (flags.authorize !== true) {
    return undefined;
  }
  if (!process.stdin.isTTY) {
    throw new Error(
      'authorize_instruction requires an interactive terminal (TTY) human review; non-interactive invocations cannot grant human_authority',
    );
  }
  const normalized = normalizeConfirmationText(rawText);
  const contentHash = sha256Hex(normalized);
  const shortCode = contentHash.slice(0, 8);
  const preview = normalized.length > 240 ? `${normalized.slice(0, 240)}...` : normalized;
  process.stderr.write(
    `\n[ThreadPass Human Authorization Review]\n` +
      `  purpose: ${purpose} (grants Ed25519 signed human_authority)\n` +
      `  sha256 : ${contentHash}\n` +
      `  code   : ${shortCode}\n` +
      `  bytes  : ${Buffer.byteLength(normalized, 'utf8')}\n` +
      `  preview: ${JSON.stringify(preview)}\n`,
  );
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    const ans = (
      await rl.question(`Type "yes" or code "${shortCode}" to authorize this exact content: `)
    )
      .trim()
      .toLowerCase();
    if (ans !== 'y' && ans !== 'yes' && ans !== shortCode) {
      throw new Error('Human authorization declined by operator.');
    }
  } finally {
    rl.close();
  }
  return svc.issueConfirmationProofForTrustedChannel(normalized, purpose, 'local_cli');
}

function readTranscriptOptions(
  flags: Record<string, string | boolean>,
): TranscriptInputOptions & { hostSessionId?: string } {
  const uploadPath = strFlag(flags, 'upload-transcript');
  let uploadedTranscriptText: string | undefined;
  let uploadedTranscriptFilename: string | undefined;
  if (uploadPath) {
    uploadedTranscriptText = fs.readFileSync(uploadPath, 'utf8');
    uploadedTranscriptFilename = path.basename(uploadPath);
  }
  return {
    transcriptFilePath: strFlag(flags, 'transcript-file'),
    machineHostname: strFlag(flags, 'machine'),
    machineFingerprint: strFlag(flags, 'machine-fingerprint'),
    cloudProvider: strFlag(flags, 'cloud-host'),
    remoteUri: strFlag(flags, 'remote-uri'),
    hostSessionId: strFlag(flags, 'host-session-id'),
    uploadedTranscriptText,
    uploadedTranscriptFilename,
    sessionBeacon: strFlag(flags, 'session-beacon'),
    accountScope: strFlag(flags, 'account-scope'),
    transcriptNote: strFlag(flags, 'transcript-note'),
  };
}

interface CliBriefSpec extends TranscriptInputOptions {
  taskBrief: string;
  workerStreamId?: string;
  workspaceDir?: string;
  grantId?: string;
  permissionBoundary?: string[];
  expectedArtifacts?: string[];
}

function optionalBriefString(value: unknown, name: string, index: number): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || !value.trim()) {
    throw new Error(`--brief-json #${index}: ${name} must be a non-empty string`);
  }
  return value;
}

function optionalBriefStringArray(value: unknown, name: string, index: number): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || value.some((x) => typeof x !== 'string' || !x.trim())) {
    throw new Error(`--brief-json #${index}: ${name} must be an array of non-empty strings`);
  }
  return value as string[];
}

function parseBriefJson(raw: string, index: number): CliBriefSpec {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`--brief-json #${index} is invalid JSON: ${(err as Error).message}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`--brief-json #${index} must be a JSON object`);
  }
  const rec = parsed as Record<string, unknown>;
  const allowed = new Set(['taskBrief', 'workerStreamId', 'workspaceDir', 'grantId', 'permissionBoundary', 'expectedArtifacts', 'sessionBeacon', 'accountScope', 'transcriptFilePath', 'machineHostname', 'machineFingerprint', 'cloudProvider', 'remoteUri', 'hostSessionId', 'uploadedTranscriptText', 'uploadedTranscriptFilename', 'transcriptNote']);
  const unknown = Object.keys(rec).filter((key) => !allowed.has(key));
  if (unknown.length > 0) {
    throw new Error(`--brief-json #${index} has unsupported field(s) ${unknown.join(', ')}; supported fields: ${[...allowed].join(', ')}`);
  }
  const taskBrief = optionalBriefString(rec.taskBrief, 'taskBrief', index);
  if (!taskBrief) throw new Error(`--brief-json #${index} requires non-empty taskBrief`);
  const workerStreamId = optionalBriefString(rec.workerStreamId, 'workerStreamId', index);
  const workspaceDir = optionalBriefString(rec.workspaceDir, 'workspaceDir', index);
  const grantId = optionalBriefString(rec.grantId, 'grantId', index);
  const permissionBoundary = optionalBriefStringArray(rec.permissionBoundary, 'permissionBoundary', index);
  const expectedArtifacts = optionalBriefStringArray(rec.expectedArtifacts, 'expectedArtifacts', index);
  const sessionBeacon = optionalBriefString(rec.sessionBeacon, 'sessionBeacon', index);
  const accountScope = optionalBriefString(rec.accountScope, 'accountScope', index);
  const transcriptFilePath = optionalBriefString(rec.transcriptFilePath, 'transcriptFilePath', index);
  const machineHostname = optionalBriefString(rec.machineHostname, 'machineHostname', index);
  const machineFingerprint = optionalBriefString(rec.machineFingerprint, 'machineFingerprint', index);
  const cloudProvider = optionalBriefString(rec.cloudProvider, 'cloudProvider', index);
  const remoteUri = optionalBriefString(rec.remoteUri, 'remoteUri', index);
  const hostSessionId = optionalBriefString(rec.hostSessionId, 'hostSessionId', index);
  const uploadedTranscriptText = optionalBriefString(rec.uploadedTranscriptText, 'uploadedTranscriptText', index);
  const uploadedTranscriptFilename = optionalBriefString(rec.uploadedTranscriptFilename, 'uploadedTranscriptFilename', index);
  const transcriptNote = optionalBriefString(rec.transcriptNote, 'transcriptNote', index);
  return {
    taskBrief,
    ...(workerStreamId ? { workerStreamId } : {}),
    ...(workspaceDir ? { workspaceDir } : {}),
    ...(grantId ? { grantId } : {}),
    ...(permissionBoundary ? { permissionBoundary } : {}),
    ...(expectedArtifacts ? { expectedArtifacts } : {}),
    ...(sessionBeacon ? { sessionBeacon } : {}),
    ...(accountScope ? { accountScope } : {}),
    ...(transcriptFilePath ? { transcriptFilePath } : {}),
    ...(machineHostname ? { machineHostname } : {}),
    ...(machineFingerprint ? { machineFingerprint } : {}),
    ...(cloudProvider ? { cloudProvider } : {}),
    ...(remoteUri ? { remoteUri } : {}),
    ...(hostSessionId ? { hostSessionId } : {}),
    ...(uploadedTranscriptText ? { uploadedTranscriptText } : {}),
    ...(uploadedTranscriptFilename ? { uploadedTranscriptFilename } : {}),
    ...(transcriptNote ? { transcriptNote } : {}),
  };
}

function collectCliBriefSpecs(parsed: ParsedArgs): CliBriefSpec[] {
  const plainTexts = [
    ...(parsed.multi.brief ?? []),
    ...(parsed.multi['brief-file'] ?? []).map((f) => fs.readFileSync(f, 'utf8')),
  ];
  return [
    ...plainTexts.map((taskBrief) => ({ taskBrief })),
    ...(parsed.multi['brief-json'] ?? []).map((raw, idx) => parseBriefJson(raw, idx + 1)),
  ];
}

function collectBatchItems(parsed: ParsedArgs): Array<{ source_label: string; raw_text: string }> {
  const itemsRaw = parsed.items;
  if (itemsRaw.length === 0) throw new Error('requires at least one repeatable --item <label>=<file>');
  return itemsRaw.map((entry) => {
    const eq = String(entry).indexOf('=');
    if (eq <= 0) throw new Error(`--item must be <label>=<file_or_dir>, got ${entry}`);
    const label = String(entry).slice(0, eq).trim();
    const filePath = String(entry).slice(eq + 1).trim();
    if (!fs.existsSync(filePath)) throw new Error(`batch item ${label}: file not found ${filePath}`);
    const stat = fs.statSync(filePath);
    const rawText = stat.isDirectory()
      ? fs.readdirSync(filePath).sort().filter((f) => f.endsWith('.md') || f.endsWith('.json') || f.endsWith('.txt')).map((f) => fs.readFileSync(path.join(filePath, f), 'utf8')).join('\n\n')
      : fs.readFileSync(filePath, 'utf8');
    return { source_label: label, raw_text: rawText };
  });
}

function readBudgetOption(flags: Record<string, string | boolean>): HostBudgetSpec | undefined {
  const limit = intFlag(flags, 'limit', 700);
  if (limit === undefined) return undefined;
  return {
    ...DEFAULT_HOST_BUDGET,
    per_turn_input_limit: limit,
  };
}

function printHelp(): void {
  console.log(`ThreadPass CLI (thp) — Pure Node.js local-offline kernel & prompt shell

Usage:
  thp projects                       列出本机所有项目
  thp threads --project <id>         列出指定项目下的所有线程
  thp streams --project <id> --thread <id>  列出指定线程下的所有会话流（is_main 标记主线）
  thp init --project <id> [--thread <id>] [--main <stream>] [--workspace <dir>] [--summary <text>] [--authorize] [--host-session-id <id>] [--transcript-file <path>] [--machine <host>] [--machine-fingerprint <fp>] [--cloud-host <provider>] [--remote-uri <url>] [--upload-transcript <path>]
  thp status --project <id> --thread <id>
  thp prompt adopt-extract [--source <label>] [--session-beacon <thp-sid>]
  thp prompt checkpoint --project <id> --thread <id> [--stream <id>] [--session-beacon <thp-sid>] [--host-session-id <id>]
  thp adopt --project <id> --thread <id> --source <label> (--file <path>... | --text <str>) [--authorize] [--foreign-canonical] [--workspace <dir>] [--transcript-file <path>] [--machine <host>] [--machine-fingerprint <fp>] [--cloud-host <provider>] [--remote-uri <url>] [--host-session-id <id>] [--upload-transcript <path>]
  save --project <id> --thread <id> (--file <path>... | --text <str>) [--source <label>] [--stream <id>] [--base-anchor <anchor_id>] [--host-session-id <id>] [--foreign-canonical] [--authorize]  # 入：存新对话或续写已有流（支持多 .md 分片）
  save --project <id> --thread <id> --from-host --stream <id> [--host <product>] [--roots <dir1>;<dir2>] [--max-events <n>]                                            # 入：从本机 AI 工具日志增量拉取
  thp reconcile pack --project <id> --thread <id> [--sources s1,s2,...] [--goal <text>] [--absorb] [--heal-divergence] [--target-stream <id>] [--new-target-stream <id>] [--session-beacon <thp-sid>] [--workspace <dir>] [--limit <chars>] [--attachment] [--attachment-parts]
  thp reconcile commit --project <id> --thread <id> [--pack <envelope_id>] [--sources s1,s2,...] [--target-stream <id>] [--new-target-stream <id>] (--file <path>... | --text <str>) [--authorize] [--confirm-topics <t1,t2> | --confirm-all | --no-confirm-conflicts] [--workspace <dir>] [--transcript-file <path>] [--machine <host>] [--machine-fingerprint <fp>] [--cloud-host <provider>] [--remote-uri <url>] [--host-session-id <id>] [--upload-transcript <path>]
  thp handoff pack --project <id> --thread <id> [--stream <id>] [--goal <text>] [--session-beacon <thp-sid> | --reuse-session] [--workspace <dir>] [--limit <chars>] [--attachment] [--attachment-parts]
  thp handoff migrate --project <id> --thread <id> --host-session-id <id> --authorize [--stream <id>] [--target-harvested] [--goal <text>] [--workspace <dir>] [--limit <chars>] [--attachment] [--attachment-parts]
  thp ingest --project <id> --thread <id> --stream <id> (--file <path>... | --text <str>) [--base-anchor <anchor_id>] [--host-window-epoch <n>] [--authorize] [--ack-batch <batch_id> --ack-msgs m1,m2] [--workspace <dir>] [--transcript-file <path>] [--machine <host>] [--machine-fingerprint <fp>] [--cloud-host <provider>] [--remote-uri <url>] [--host-session-id <id>] [--upload-transcript <path>]
  thp out --project <id> --thread <id> [--stream <id>] [--migrate-to-host-session-id <id>] [--source <stream>... | --brief <text>... | --brief-file <path>... | --brief-json <json>...] [--absorb] [--target-stream <id>] [--new-target-stream <id>] [--session-beacon <thp-sid>] [--reuse-session]  # 出：续聊/迁移/合并/拆活
  thp fork batch --project <id> --thread <id> (--brief <text> | --brief-file <path> | --brief-json <json>) [...repeat per brief]
  --brief-json schema (repeatable): {"taskBrief":"...","workspaceDir":"...","permissionBoundary":["..."],"expectedArtifacts":["..."],"grantId":"...","workerStreamId":"...","sessionBeacon":"thp-sid-...","accountScope":"...","transcriptFilePath":"...","machineHostname":"...","machineFingerprint":"...","cloudProvider":"...","remoteUri":"...","hostSessionId":"...","uploadedTranscriptText":"...","uploadedTranscriptFilename":"...","transcriptNote":"..."}; --workspace is the batch fallback when a brief omits workspaceDir.
  thp relay prepare --project <id> --thread <id> [--item <label>=<file_or_dir>...] [--source s1,s2,...] [--absorb] [briefs...] [--target-stream <id>] [--new-target-stream <id>] [--goal <text>] [--workspace <dir>] [--limit <chars>] [--attachment] [--attachment-parts]
  thp relay commit --project <id> --thread <id> --pack <envelope_id> [briefs...] [--target-stream <id>] [--new-target-stream <id>] --authorize [--goal <text>] [--require-disaster-redundant] [--workspace <dir>] [--limit <chars>] [--attachment] [--attachment-parts]
    两步完成直接合并或合并后再派发：prepare 先校验输入、按需批量导入外部文件并生成合并草稿；commit 由本人确认原样保存并按 briefs 派发子流（不传 brief 则只合并；同时传 --item 与 --source 时一起并入；单流吸收需传 --absorb；不支持 --act-as-main）。
  thp decide --project <id> --thread <id> --decision <branch_abandoned|result_accepted|result_rejected> --stream <id> [--reason <text>] --authorize   # 支线结案（废弃或驳回后不可再并入）
  thp abdicate --project <id> --thread <id> --to <successor_stream> [--reason <text>] --authorize                                                     # 切换主线（把 Main 权限移交给指定流，原流保留）
  thp fork --project <id> --thread <id> --task <brief> [--origin <stream>] [--source-anchor <anchor_id>] [--worker <stream>] [--grant <id>] [--authorize] [--workspace <dir>] [--limit <chars>] [--attachment] [--attachment-parts] [--act-as-main] [--require-disaster-redundant] [--transcript-file <path>] [--machine <host>] [--machine-fingerprint <fp>] [--cloud-host <provider>] [--remote-uri <url>] [--host-session-id <id>] [--upload-transcript <path>] [--transcript-note <text>]
  thp grant issue --project <id> --thread <id> --grantee <stream> --max-spawns <n> [--issuer <stream>] [--parent-grant <id>] [--max-depth <n>] [--can-redelegate] [--authorize]
  thp grant revoke --project <id> --thread <id> --grant <id> [--reason <text>] [--authorize]
  thp mailbox send --project <id> --thread <id> --from <stream> --to <stream> (--text <msg> | --file <path> | stdin) [--authorize]
  thp lifecycle observe --project <id> --thread <id> --stream <id> --state <active|suspected_unavailable|unavailable|recovered> [--source <source>] [--evidence-json <json>]
  thp lifecycle status --project <id> --thread <id> --stream <id>
  thp recover --project <id> --thread <id> --stream <id> [--recovery-stream <id>] [--source-anchor <anchor_id>] [--reason <text>]
  thp harvest --project <id> --thread <id> --stream <id> [--roots <dir1>${path.delimiter}<dir2>...] [--max-events <n>] [--host <product>]
  thp native-resume plan --project <id> --thread <id> --stream <id> --anchor <id> --target <path> --write-file <path> --host-version-fingerprint <fp>
  thp native-resume write --project <id> --thread <id> --stream <id> --anchor <id> --target <path> --write-file <path> --host-version-fingerprint <fp> --authorize
  thp peek --project <id> --thread <id> --stream <id> [--from-event <id>] [--to-event <id>]
  thp grep --project <id> --thread <id> [--stream <id> | --session <thp-sid>] --query <text> [--max-hits <n>] [--max-output-bytes <n>] [--cursor <c>]
  thp locate --project <id> --thread <id> [--stream <id>] [--session-beacon <thp-sid>] [--roots <dir1>${path.delimiter}<dir2>...] [--dry-run]
  thp fsck --project <id> --thread <id> [--rebuild]
  thp sync export --project <id> --thread <id> --out <dir>
  thp sync import --project <id> --thread <id> --package <dir> [--trust-evidence <root_auth_hash>]
  thp profile list | status --project <id> --thread <id> | set --project <id> --thread <id> --profile <local-offline|online-consensus|shared-log-cloud-object> | mirror --project <id> --thread <id>
  thp migrate consensus --project <id> --thread <id> --out <dir>
  thp migrate shared-log --project <id> --thread <id> --out <dir>
  thp disaster verify --project <id> --thread <id> --package <dir> --replica-identity <id> --replica-channel <channel>
  thp disaster drill --project <id> --thread <id> --package <dir> --replica-identity <id> --replica-channel <channel>
  thp disaster status --project <id> --thread <id>
  thp gc --project <id> --thread <id> [--grace-ms <ms>]
  thp device show | pin --project <id> --device <id> --pubkey <b64> [--thread <id>] [--authorize] | revoke --project <id> --device <id> [--thread <id>] [--pin-txns t1,t2] [--authorize] | retire --project <id> --device <id> [--thread <id>] [--pin-txns t1,t2] [--authorize]
  thp host list | probe [--product <id>] | route [--product <id>]
  thp web [--project <id>] [--thread <id>] [--idle-ms <ms>]
`);
}

async function main(): Promise<void> {
  const parsed = parseCliArgs(process.argv.slice(2));
  const { positional, flags } = parsed;
  if (positional.length === 0 || flags.help || positional[0] === 'help') {
    printHelp();
    return;
  }

  const cmd = positional[0];
  const sub = positional[1];
  const commandKey = COMMAND_FLAGS[`${cmd} ${sub}`] ? `${cmd} ${sub}` : cmd;
  assertFlagsAllowed(commandKey, flags);
  if (
    [flags['confirm-topics'] !== undefined, flags['confirm-all'] === true, flags['no-confirm-conflicts'] === true].filter(Boolean)
      .length > 1
  ) {
    throw new Error('--confirm-topics, --confirm-all and --no-confirm-conflicts are mutually exclusive');
  }

  const svc = new ThreadPassService();

  if (cmd === 'projects') {
    console.log(JSON.stringify({ projects: svc.listProjects() }, null, 2));
    return;
  }

  if (cmd === 'threads') {
    console.log(JSON.stringify({ project_id: reqFlag(flags, 'project'), threads: svc.listThreads(reqFlag(flags, 'project')) }, null, 2));
    return;
  }

  if (cmd === 'streams') {
    const projectId = reqFlag(flags, 'project');
    const threadId = reqFlag(flags, 'thread');
    console.log(JSON.stringify({ project_id: projectId, thread_id: threadId, streams: svc.listStreams(projectId, threadId) }, null, 2));
    return;
  }

  if (cmd === 'init') {
    const tOpts = readTranscriptOptions(flags);
    const summary = strFlag(flags, 'summary');
    const summaryText = summary ?? 'Initialize ThreadPass Main coordination stream.';
    const proof = await maybeIssueCliConfirmationProof(svc, flags, summaryText);
    const out = svc.initThread({
      projectId: reqFlag(flags, 'project'),
      threadId: strFlag(flags, 'thread'),
      mainStreamId: strFlag(flags, 'main'),
      workspaceDir: strFlag(flags, 'workspace'),
      summary,
      confirmationProof: proof,
      ...tOpts,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'status') {
    const out = svc.getStatus(reqFlag(flags, 'project'), reqFlag(flags, 'thread'));
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'prompt' && sub === 'adopt-extract') {
    console.log(
      svc.getAdoptExtractPrompt(strFlag(flags, 'source'), {
        sessionBeacon: strFlag(flags, 'session-beacon'),
      }),
    );
    return;
  }

  if (cmd === 'prompt' && sub === 'checkpoint') {
    const out = svc.getCheckpointPrompt(
      reqFlag(flags, 'project'),
      reqFlag(flags, 'thread'),
      strFlag(flags, 'stream'),
      {
        sessionBeacon: strFlag(flags, 'session-beacon'),
        hostSessionId: strFlag(flags, 'host-session-id'),
      },
    );
    console.log(out.prompt);
    return;
  }

  if (cmd === 'abdicate') {
    const successor = reqFlag(flags, 'to');
    const threadId = reqFlag(flags, 'thread');
    const projectId = reqFlag(flags, 'project');
    const reason = strFlag(flags, 'reason') ?? '';
    // the authorization text binds the exact incumbent/epoch/journal-head at ceremony time —
    // the service recomputes it fail-closed, so a drifted thread silently signing a stale
    // abdication is impossible
    const probe = svc.engine.openExistingStore(projectId, threadId);
    let authorizationText;
    try {
      const row = probe.getSpace(threadId);
      if (!row) throw new Error(`Thread ${threadId} not found`);
      authorizationText = `coordinator-abdication:${threadId}:${row.coordinator_lineage_id}:${successor}:${row.coordinator_epoch + 1}:${row.journal_head_id ?? 'null'}`;
    } finally {
      probe.close();
    }
    const proof = await maybeIssueCliConfirmationProof(svc, flags, authorizationText, 'authorize_instruction');
    const out = svc.abdicateCoordinator({
      projectId,
      threadId,
      successorStreamId: successor,
      reason: reason || undefined,
      confirmationProof: proof,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'decide') {
    const decision = strFlag(flags, 'decision');
    if (decision !== 'result_accepted' && decision !== 'result_rejected' && decision !== 'branch_abandoned') {
      throw new Error('thp decide requires --decision result_accepted|result_rejected|branch_abandoned');
    }
    const targetStream = reqFlag(flags, 'stream');
    const reason = strFlag(flags, 'reason') ?? '';
    const threadId = reqFlag(flags, 'thread');
    const authorizationText = `branch-lifecycle-decision:${decision}:${threadId}:${targetStream}:${reason}`;
    const proof = await maybeIssueCliConfirmationProof(svc, flags, authorizationText, 'authorize_instruction');
    const out = svc.decideBranchLifecycle({
      projectId: reqFlag(flags, 'project'),
      threadId,
      decision,
      targetStreamId: targetStream,
      reason: reason || undefined,
      confirmationProof: proof,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'adopt') {
    const rawText = readInputText(parsed);
    const proof = await maybeIssueCliConfirmationProof(svc, flags, rawText, 'accept_import');
    const tOpts = readTranscriptOptions(flags);
    const out = svc.adoptExternal({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      sourceLabel: strFlag(flags, 'source') ?? 'external_ai',
      rawText,
      confirmationProof: proof,
      allowForeignCanonical: flags['foreign-canonical'] === true,
      workspaceDir: strFlag(flags, 'workspace'),
      ...tOpts,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'reconcile' && sub === 'pack') {
    const sourcesCsv = strFlag(flags, 'sources');
    const out = svc.packReconcile({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      allowSingleSourceAbsorb: flags.absorb === true ? true : undefined,
      healDivergence: flags['heal-divergence'] === true ? true : undefined,
      targetStreamId: strFlag(flags, 'target-stream'),
      newTargetStreamId: strFlag(flags, 'new-target-stream'),
      sourceStreamIds: sourcesCsv ? sourcesCsv.split(',').filter(Boolean) : undefined,
      mainGoal: strFlag(flags, 'goal'),
      workspaceDir: strFlag(flags, 'workspace'),
      sessionBeacon: strFlag(flags, 'session-beacon'),
      budget: readBudgetOption(flags),
      writeAttachment: flags.attachment === true,
      writePartAttachments: flags['attachment-parts'] === true,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'reconcile' && sub === 'commit') {
    const rawText = readInputText(parsed);
    const confirmTopicsForAuth = strFlag(flags, 'confirm-topics')
      ?.split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const confirmAllForAuth =
      flags['confirm-all'] === true ? true : flags['no-confirm-conflicts'] === true ? false : undefined;
    const proof = await maybeIssueCliConfirmationProof(
      svc,
      flags,
      reconcileAuthorizationContent(rawText, confirmTopicsForAuth, confirmAllForAuth),
      'accept_import',
    );
    const tOpts = readTranscriptOptions(flags);
    const sourcesStr = strFlag(flags, 'sources');
    const confirmTopicsStr = strFlag(flags, 'confirm-topics');
    const out = svc.commitReconcile({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      sourceStreamIds: sourcesStr ? sourcesStr.split(',').filter(Boolean) : [],
      packEnvelopeId: strFlag(flags, 'pack'),
      receiptRawText: rawText,
      confirmedConflictTopics: confirmTopicsStr
        ? confirmTopicsStr.split(',').map((s) => s.trim()).filter(Boolean)
        : undefined,
      confirmAllConflicts:
        flags['confirm-all'] === true ? true : flags['no-confirm-conflicts'] === true ? false : undefined,
      confirmationProof: proof,
      targetStreamId: strFlag(flags, 'target-stream'),
      newTargetStreamId: strFlag(flags, 'new-target-stream'),
      workspaceDir: strFlag(flags, 'workspace'),
      ...tOpts,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'handoff' && sub === 'pack') {
    const migrateToHostSessionId = strFlag(flags, 'migrate-to-host-session-id');
    if (migrateToHostSessionId) {
      const desc = svc.describeHostWindowMigration({
        projectId: reqFlag(flags, 'project'),
        threadId: reqFlag(flags, 'thread'),
        streamId: strFlag(flags, 'stream'),
        hostSessionId: migrateToHostSessionId,
      });
      const proof = await maybeIssueCliConfirmationProof(svc, flags, desc.confirmation_text);
      if (!proof) {
        throw new Error('handoff pack --migrate-to-host-session-id is a certified operation and requires --authorize (interactive human review)');
      }
      const migrated = svc.migrateHostWindow({
        projectId: reqFlag(flags, 'project'),
        threadId: reqFlag(flags, 'thread'),
        streamId: desc.stream_id,
        hostSessionId: desc.host_session_id,
        confirmationProof: proof,
        targetHarvested: flags['target-harvested'] === true,
        goalOverride: strFlag(flags, 'goal'),
        workspaceDir: strFlag(flags, 'workspace'),
        sessionBeacon: strFlag(flags, 'session-beacon'),
        budget: readBudgetOption(flags),
        writeAttachment: flags.attachment === true,
        writePartAttachments: flags['attachment-parts'] === true,
      });
      console.log(JSON.stringify(migrated, null, 2));
      return;
    }
    if (flags['target-harvested'] === true) {
      throw new Error('handoff pack --target-harvested is a migration-handoff safety attestation and is meaningless without --migrate-to-host-session-id; it would be silently ignored. Add --migrate-to-host-session-id or drop the flag.');
    }
    const out = svc.packHandoff({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      streamId: strFlag(flags, 'stream'),
      goalOverride: strFlag(flags, 'goal'),
      workspaceDir: strFlag(flags, 'workspace'),
      sessionBeacon: strFlag(flags, 'session-beacon'),
      reuseSession: flags['reuse-session'] === true,
      budget: readBudgetOption(flags),
      writeAttachment: flags.attachment === true,
      writePartAttachments: flags['attachment-parts'] === true,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'save') {
    const tOpts = readTranscriptOptions(flags);
    if (flags['from-host'] === true) {
      let stdinPayload = '';
      if (!process.stdin.isTTY) {
        try { stdinPayload = fs.readFileSync(0, 'utf8'); } catch { stdinPayload = ''; }
      }
      if (parsed.files.length > 0 || strFlag(flags, 'text') !== undefined || stdinPayload.trim() !== '') {
        throw new Error('thp save --from-host harvests from the host transcript store — --file/--text/stdin inputs are silently meaningless in this shape; drop them or run a plain thp save');
      }
      if (strFlag(flags, 'source') !== undefined || strFlag(flags, 'base-anchor') !== undefined || strFlag(flags, 'host-session-id') !== undefined || flags['foreign-canonical'] === true) {
        throw new Error('thp save --from-host: --source/--base-anchor/--host-session-id/--foreign-canonical are silently meaningless in the harvest shape — refusing to swallow shape parameters');
      }
      const hostProduct = strFlag(flags, 'host');
      if (hostProduct) {
        const adapter = bundledHostAdapters().find(
          (a) => a.descriptor.identity.product === hostProduct || a.descriptor.descriptor_id === hostProduct,
        );
        if (!adapter) throw new Error(`No bundled host adapter matches --host ${hostProduct}`);
        const route = evaluateExtensionRoute(adapter.descriptor, adapter.extension, {
          transcript_roots: adapter.transcript_roots,
          binary_name: adapter.binary_name,
        });
        if (!route.harvest_allowed) {
          throw new Error(`harvest route for host ${hostProduct} is closed: ${route.reasons.join('; ')}`);
        }
      }
      const rootsRaw = strFlag(flags, 'roots');
      const out = svc.saveFromHost({
        projectId: reqFlag(flags, 'project'),
        threadId: reqFlag(flags, 'thread'),
        streamId: reqFlag(flags, 'stream'),
        roots: rootsRaw ? splitRootList(rootsRaw) : undefined,
        maxEvents: intFlag(flags, 'max-events', 1),
      });
      console.log(JSON.stringify(out, null, 2));
      return;
    }
    const rawText = readInputText(parsed);
    const proof = await maybeIssueCliConfirmationProof(svc, flags, rawText, 'accept_import');
    const out = svc.saveUnified({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      rawText,
      sourceLabel: strFlag(flags, 'source'),
      streamId: strFlag(flags, 'stream'),
      hostSessionId: strFlag(flags, 'host-session-id'),
      expectedBaseAnchorId: strFlag(flags, 'base-anchor'),
      confirmationProof: proof,
      allowForeignCanonical: flags['foreign-canonical'] === true,
      workspaceDir: strFlag(flags, 'workspace'),
      ...tOpts,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'reconcile' && sub === 'batch-pack') {
    const items = collectBatchItems(parsed);
    const out = svc.reconcileBatchPack({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      items,
      mainGoal: strFlag(flags, 'goal'),
      targetStreamId: strFlag(flags, 'target-stream'),
      newTargetStreamId: strFlag(flags, 'new-target-stream'),
      workspaceDir: strFlag(flags, 'workspace'),
      budget: readBudgetOption(flags),
      writeAttachment: flags.attachment === true,
      writePartAttachments: flags['attachment-parts'] === true,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'relay' && sub === 'prepare') {
    if (flags['act-as-main'] === true) {
      throw new Error(
        'relay compound gesture explicitly rejects actAsMain: per-position coordinator epoch ceremonies cannot embed in a single gesture; use thp fork --act-as-main for a single fork instead',
      );
    }
    const sourceCsv = strFlag(flags, 'source');
    const sourceStreamIds = sourceCsv ? sourceCsv.split(',').map((s) => s.trim()).filter(Boolean) : undefined;
    const hasItemArgs = parsed.items.length > 0;
    // Mixed shape legal since xiaoA round-2: --item wild files are atomically adopted first,
    // then unioned with --source existing streams as merge input — one coherent gesture.
    if (!hasItemArgs && !sourceStreamIds) {
      throw new Error('thp relay prepare requires either repeatable --item <label>=<file> (入N) or --source s1,s2 (existing in-thread streams, many-to-one mechanical union)');
    }
    const items = hasItemArgs ? collectBatchItems(parsed) : undefined;
    const briefSpecs = collectCliBriefSpecs(parsed);
    const relayWorkspace = strFlag(flags, 'workspace');
    const briefs = briefSpecs.map((spec) => ({
      ...(relayWorkspace ? { workspaceDir: relayWorkspace } : {}),
      ...spec,
    }));
    const prepare = svc.relayPrepare({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      ...(items ? { items } : {}),
      ...(sourceStreamIds ? { sourceStreamIds } : {}),
      targetStreamId: strFlag(flags, 'target-stream'),
      newTargetStreamId: strFlag(flags, 'new-target-stream'),
      ...(flags.absorb === true ? { allowSingleSourceAbsorb: true } : {}),
      briefs,
      mainGoal: strFlag(flags, 'goal'),
      workspaceDir: relayWorkspace,
      budget: readBudgetOption(flags),
      writeAttachment: flags.attachment === true,
      writePartAttachments: flags['attachment-parts'] === true,
    });
    const packEnvelopeId = typeof prepare.pack?.envelope_id === 'string' ? prepare.pack.envelope_id : '';
    process.stderr.write(
      `\n[ThreadPass Relay Prepare — phase 1 complete]\n` +
        `  pack envelope: ${packEnvelopeId || '(missing!)'}\n` +
        `  sources      : ${prepare.source_stream_ids.join(', ')}\n` +
        `  shape        : ${briefs.length > 0 ? `many-to-many (merge + fan-out of ${briefs.length} briefs)` : 'many-to-one merge-only (terminal merge, no fan-out)'}\n` +
        `  next         : thp relay commit --project <id> --thread <id> --pack ${packEnvelopeId} --authorize (re-supply the SAME briefs/goal; the draft is deterministically rebuilt and byte-compared — editing is banned)\n`,
    );
    console.log(JSON.stringify(prepare, null, 2));
    return;
  }

  if (cmd === 'relay' && sub === 'commit') {
    if (flags['act-as-main'] === true) {
      throw new Error(
        'relay compound gesture explicitly rejects actAsMain: per-position coordinator epoch ceremonies cannot embed in a single gesture; use thp fork --act-as-main for a single fork instead',
      );
    }
    const packEnvelopeId = reqFlag(flags, 'pack');
    const briefSpecs = collectCliBriefSpecs(parsed);
    const relayWorkspace = strFlag(flags, 'workspace');
    const briefs = briefSpecs.map((spec) => ({
      ...(relayWorkspace ? { workspaceDir: relayWorkspace } : {}),
      ...spec,
    }));
    const projectId = reqFlag(flags, 'project');
    const threadId = reqFlag(flags, 'thread');
    const layout = svc.engine.getLayout(projectId, threadId);
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(packEnvelopeId) || packEnvelopeId.includes('..')) {
      throw new Error(`invalid pack_envelope_id '${packEnvelopeId}': envelope ids are plain identifiers, not paths — refusing to resolve outside the reconcile-packs store`);
    }
    const packPath = path.join(layout.reconcilePacksDir, `${packEnvelopeId}.pack.json`);
    if (!fs.existsSync(packPath)) {
      throw new Error(`relay commit: reconcile pack ${packEnvelopeId} not found at ${packPath}; run thp relay prepare first`);
    }
    const manifest = JSON.parse(fs.readFileSync(packPath, 'utf8')) as { sources?: Array<{ lineage_id: string }> };
    const packSources = (manifest.sources ?? []).map((s) => s.lineage_id);
    const mainGoal = strFlag(flags, 'goal');
    const receiptDraft = buildMechanicalUnionReceiptDraft(
      manifest as Parameters<typeof buildMechanicalUnionReceiptDraft>[0],
      mainGoal,
      briefs,
    );
    process.stderr.write(
      `\n[ThreadPass Relay Signing Document — deterministic mechanical union, editing banned, full text below]\n` +
        `${receiptDraft}\n` +
        `[end of relay signing document]\n` +
        `[this document is byte-rebuilt from the pack and your briefs; the service re-computes and byte-compares it fail-closed. The ceremony is never skipped, zero conflicts included]\n`,
    );
    const proof = await maybeIssueCliConfirmationProof(svc, flags, receiptDraft, 'accept_import');
    if (!proof) {
      throw new Error(
        'relay commit requires --authorize interactive human review of the exact deterministic signing document; the ceremony degrades to one-key confirm with zero conflicts but is never skipped',
      );
    }
    const out = svc.relayCommit({
      projectId,
      threadId,
      packEnvelopeId,
      sourceStreamIds: packSources,
      targetStreamId: strFlag(flags, 'target-stream'),
      newTargetStreamId: strFlag(flags, 'new-target-stream'),
      receiptRawText: receiptDraft,
      confirmationProof: proof,
      briefs,
      mainGoal,
      requireDisasterRedundant: flags['require-disaster-redundant'] === true,
      budget: readBudgetOption(flags),
      workspaceDir: relayWorkspace,
      writeAttachment: flags.attachment === true,
      writePartAttachments: flags['attachment-parts'] === true,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'relay') {
    throw new Error('thp relay is a two-phase gesture: use thp relay prepare (validate + batch 入N + deterministic draft) then thp relay commit --pack <envelope_id> --authorize (ceremony + merge + fan-out); if prepare already adopted your items, re-run only the commit phase — re-adoption is not needed');
  }

  if (cmd === 'handoff' && sub === 'migrate') {
    const desc = svc.describeHostWindowMigration({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      streamId: strFlag(flags, 'stream'),
      hostSessionId: reqFlag(flags, 'host-session-id'),
    });
    const proof = await maybeIssueCliConfirmationProof(svc, flags, desc.confirmation_text);
    if (!proof) {
      throw new Error('handoff migrate is a certified operation and requires --authorize (interactive human review)');
    }
    const out = svc.migrateHostWindow({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      streamId: desc.stream_id,
      hostSessionId: desc.host_session_id,
      confirmationProof: proof,
      targetHarvested: flags['target-harvested'] === true,
      goalOverride: strFlag(flags, 'goal'),
      workspaceDir: strFlag(flags, 'workspace'),
      sessionBeacon: strFlag(flags, 'session-beacon'),
      budget: readBudgetOption(flags),
      writeAttachment: flags.attachment === true,
      writePartAttachments: flags['attachment-parts'] === true,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'ingest') {
    const rawText = readInputText(parsed);
    const proof = await maybeIssueCliConfirmationProof(svc, flags, rawText, 'accept_import');
    const ackBatch = strFlag(flags, 'ack-batch');
    const ackMsgs = strFlag(flags, 'ack-msgs');
    const tOpts = readTranscriptOptions(flags);
    const out = svc.ingestReply({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      streamId: reqFlag(flags, 'stream'),
      rawText,
      expectedBaseAnchorId: strFlag(flags, 'base-anchor'),
      hostWindowEpoch: parseHostWindowEpochFlag(strFlag(flags, 'host-window-epoch')),
      confirmationProof: proof,
      ackBatchId: ackBatch,
      ackMessageIds: ackMsgs ? ackMsgs.split(',').filter(Boolean) : undefined,
      workspaceDir: strFlag(flags, 'workspace'),
      ...tOpts,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'fork' && sub === 'batch') {
    if (flags['act-as-main'] === true) {
      throw new Error('thp fork batch explicitly rejects --act-as-main: each actAsMain dispatch requires its own one-to-one operation ceremony and cannot embed in a batch gesture; use thp fork --act-as-main per position instead');
    }
    const briefSpecs = collectCliBriefSpecs(parsed);
    if (briefSpecs.length === 0) throw new Error('thp fork batch requires at least one --brief, --brief-file, or --brief-json');
    const topWorkspace = strFlag(flags, 'workspace');
    const items = [];
    for (const spec of briefSpecs) {
      const effective = {
        ...(topWorkspace ? { workspaceDir: topWorkspace } : {}),
        ...spec,
      };
      const proof = await maybeIssueCliConfirmationProof(svc, flags, canonicalDispatchBriefText(effective));
      items.push({
        ...effective,
        confirmationProof: proof,
      });
    }
    const out = svc.forkBatch({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      originStreamId: strFlag(flags, 'origin'),
      sourceAnchorId: strFlag(flags, 'source-anchor'),
      briefs: items,
      requireDisasterRedundant: flags['require-disaster-redundant'] === true,
      budget: readBudgetOption(flags),
      writeAttachment: flags.attachment === true,
      writePartAttachments: flags['attachment-parts'] === true,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'out') {
    const sourceStreamIds = parsed.multi.source?.length ? parsed.multi.source : undefined;
    const briefSpecs = collectCliBriefSpecs(parsed);
    if (sourceStreamIds && briefSpecs.length > 0) {
      throw new Error('Ambiguous 出 shape: --source and a task brief were both supplied. For merge use only repeated --source; for fan-out use only --brief/--brief-file/--brief-json; for continuation use neither.');
    }
    let proof;
    if (!sourceStreamIds && briefSpecs.length === 0 && strFlag(flags, 'migrate-to-host-session-id')) {
      const desc = svc.describeHostWindowMigration({
        projectId: reqFlag(flags, 'project'),
        threadId: reqFlag(flags, 'thread'),
        streamId: strFlag(flags, 'stream'),
        hostSessionId: reqFlag(flags, 'migrate-to-host-session-id'),
      });
      proof = await maybeIssueCliConfirmationProof(svc, flags, desc.confirmation_text);
    }
    const briefs = [];
    const outTopWorkspace = strFlag(flags, 'workspace');
    for (const spec of briefSpecs) {
      const effective = {
        ...(outTopWorkspace ? { workspaceDir: outTopWorkspace } : {}),
        ...spec,
      };
      briefs.push({ ...effective, confirmationProof: await maybeIssueCliConfirmationProof(svc, flags, canonicalDispatchBriefText(effective)) });
    }
    const out = svc.outUnified({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      streamId: strFlag(flags, 'stream'),
      migrateToHostSessionId: strFlag(flags, 'migrate-to-host-session-id'),
      sourceStreamIds,
      allowSingleSourceAbsorb: flags.absorb === true ? true : undefined,
      targetStreamId: strFlag(flags, 'target-stream'),
      newTargetStreamId: strFlag(flags, 'new-target-stream'),
      goal: strFlag(flags, 'goal'),
      briefs: briefs.length > 0 ? briefs : undefined,
      confirmationProof: proof,
      ...(flags['target-harvested'] === true ? { targetHarvested: true } : {}),
      ...(flags['require-disaster-redundant'] === true ? { requireDisasterRedundant: true } : {}),
      workspaceDir: strFlag(flags, 'workspace'),
      sessionBeacon: strFlag(flags, 'session-beacon'),
      ...(flags['reuse-session'] === true ? { reuseSession: true } : {}),
      budget: readBudgetOption(flags),
      attachment: flags.attachment === true,
      attachmentParts: flags['attachment-parts'] === true,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'fork') {
    const taskBrief = reqFlag(flags, 'task');
    const actAsMain = flags['act-as-main'] === true;
    let workerStreamId = strFlag(flags, 'worker');
    let operationProof;
    let proof;
    const tOpts = readTranscriptOptions(flags);
    if (actAsMain) {
      if (flags.authorize !== true) {
        throw new Error('--act-as-main requires --authorize interactive operation review');
      }
      const desc = svc.describeForkActAsMainOperation({
        projectId: reqFlag(flags, 'project'),
        threadId: reqFlag(flags, 'thread'),
        originStreamId: strFlag(flags, 'origin'),
        sourceAnchorId: strFlag(flags, 'source-anchor'),
        workerStreamId,
        taskBrief,
        workspaceDir: strFlag(flags, 'workspace'),
        grantId: strFlag(flags, 'grant'),
        ...tOpts,
      });
      workerStreamId = desc.worker_stream_id;
      operationProof = await maybeIssueCliConfirmationProof(svc, flags, desc.authorization_text);
    } else {
      proof = await maybeIssueCliConfirmationProof(
        svc,
        flags,
        canonicalDispatchBriefText({
          taskBrief,
          workerStreamId,
          workspaceDir: strFlag(flags, 'workspace'),
          permissionBoundary: undefined,
          expectedArtifacts: undefined,
          grantId: strFlag(flags, 'grant'),
          sessionBeacon: strFlag(flags, 'session-beacon'),
          accountScope: strFlag(flags, 'account-scope'),
          transcriptFilePath: strFlag(flags, 'transcript-file'),
          machineHostname: strFlag(flags, 'machine'),
          machineFingerprint: strFlag(flags, 'machine-fingerprint'),
          cloudProvider: strFlag(flags, 'cloud-host'),
          remoteUri: strFlag(flags, 'remote-uri'),
          hostSessionId: strFlag(flags, 'host-session-id'),
          uploadedTranscriptSha256: tOpts.uploadedTranscriptText === undefined ? undefined : sha256Hex(tOpts.uploadedTranscriptText),
          uploadedTranscriptFilename: tOpts.uploadedTranscriptFilename,
          transcriptNote: tOpts.transcriptNote,
        }),
      );
    }
    const out = svc.forkDispatch({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      originStreamId: strFlag(flags, 'origin'),
      sourceAnchorId: strFlag(flags, 'source-anchor'),
      workerStreamId,
      grantId: strFlag(flags, 'grant'),
      taskBrief,
      confirmationProof: proof,
      operationProof,
      workspaceDir: strFlag(flags, 'workspace'),
      budget: readBudgetOption(flags),
      writeAttachment: flags.attachment === true,
      writePartAttachments: flags['attachment-parts'] === true,
      requireDisasterRedundant: flags['require-disaster-redundant'] === true,
      actAsMain,
      ...tOpts,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'grant' && sub === 'issue') {
    const maxSpawns = intFlag(flags, 'max-spawns', 1);
    if (maxSpawns === undefined) {
      throw new Error('Missing required option --max-spawns');
    }
    const maxDepth = intFlag(flags, 'max-depth', 0);
    const grantParams = {
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      issuerStreamId: strFlag(flags, 'issuer'),
      granteeStreamId: reqFlag(flags, 'grantee'),
      parentGrantId: strFlag(flags, 'parent-grant'),
      maxTotalSpawns: maxSpawns,
      maxDepth,
      canRedelegate: flags['can-redelegate'] === true,
    };
    const desc = svc.describeGrantIssueOperation(grantParams);
    const operationProof = await maybeIssueCliConfirmationProof(svc, flags, desc.authorization_text);
    const out = svc.issueDispatchGrant({
      ...grantParams,
      operationProof,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'grant' && sub === 'revoke') {
    const revokeParams = {
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      grantId: reqFlag(flags, 'grant'),
      reason: strFlag(flags, 'reason'),
    };
    const desc = svc.describeGrantRevokeOperation(revokeParams);
    const operationProof = await maybeIssueCliConfirmationProof(svc, flags, desc.authorization_text);
    const out = svc.revokeDispatchGrant({
      ...revokeParams,
      operationProof,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'gc') {
    const graceMs = intFlag(flags, 'grace-ms', 0) ?? 0;
    const out = svc.engine.gcOrphanBlobs(
      reqFlag(flags, 'project'),
      reqFlag(flags, 'thread'),
      {
        gracePeriodMs: graceMs,
      },
    );
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'mailbox' && sub === 'send') {
    const msgText = readInputText(parsed);
    if (!msgText.trim()) throw new Error('Mailbox message text must not be empty');
    const proof = await maybeIssueCliConfirmationProof(svc, flags, msgText);
    const out = svc.sendMailboxMessage({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      fromStreamId: reqFlag(flags, 'from'),
      targetStreamId: reqFlag(flags, 'to'),
      text: msgText,
      confirmationProof: proof,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'locate') {
    const rootsRaw = strFlag(flags, 'roots');
    const out = svc.locateTranscript({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      streamId: strFlag(flags, 'stream'),
      sessionBeacon: strFlag(flags, 'session-beacon'),
      roots: rootsRaw ? splitRootList(rootsRaw) : undefined,
      dryRun: flags['dry-run'] === true,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'grep') {
    const out = svc.grepMemory({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      streamId: strFlag(flags, 'stream'),
      sessionBeacon: strFlag(flags, 'session'),
      query: reqFlag(flags, 'query'),
      maxHits: intFlag(flags, 'max-hits', GREP_DEFAULTS.minMaxHits),
      maxOutputBytes: intFlag(flags, 'max-output-bytes', GREP_DEFAULTS.minOutputBytes),
      maxSnippetChars: intFlag(flags, 'max-snippet-chars', GREP_DEFAULTS.minSnippetChars),
      cursor: strFlag(flags, 'cursor'),
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'lifecycle' && sub === 'observe') {
    const rawEvidence = strFlag(flags, 'evidence-json');
    let evidence: Record<string, unknown> | undefined;
    if (rawEvidence !== undefined) {
      const parsedEvidence: unknown = JSON.parse(rawEvidence);
      if (!parsedEvidence || typeof parsedEvidence !== 'object' || Array.isArray(parsedEvidence)) {
        throw new Error('--evidence-json must be a JSON object');
      }
      evidence = parsedEvidence as Record<string, unknown>;
    }
    const out = svc.observeLifecycle({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      streamId: reqFlag(flags, 'stream'),
      state: reqFlag(flags, 'state') as never,
      source: strFlag(flags, 'source'),
      ...(evidence ? { evidence } : {}),
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'lifecycle' && sub === 'status') {
    const out = svc.getLifecycleStatus(
      reqFlag(flags, 'project'),
      reqFlag(flags, 'thread'),
      reqFlag(flags, 'stream'),
    );
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'recover') {
    const out = svc.recoverStream({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      streamId: reqFlag(flags, 'stream'),
      recoveryStreamId: strFlag(flags, 'recovery-stream'),
      sourceAnchorId: strFlag(flags, 'source-anchor'),
      reason: strFlag(flags, 'reason'),
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'harvest') {
    const hostProduct = strFlag(flags, 'host');
    if (hostProduct) {
      const adapter = bundledHostAdapters().find(
        (a) => a.descriptor.identity.product === hostProduct || a.descriptor.descriptor_id === hostProduct,
      );
      if (!adapter) throw new Error(`No bundled host adapter matches --host ${hostProduct}`);
      const route = evaluateExtensionRoute(adapter.descriptor, adapter.extension, {
        transcript_roots: adapter.transcript_roots,
        binary_name: adapter.binary_name,
      });
      if (!route.harvest_allowed) {
        throw new Error(`harvest route for host ${hostProduct} is closed: ${route.reasons.join('; ')}`);
      }
    }
    const rootsRaw = strFlag(flags, 'roots');
    const out = svc.harvestTranscript({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      streamId: reqFlag(flags, 'stream'),
      roots: rootsRaw ? splitRootList(rootsRaw) : undefined,
      maxEvents: intFlag(flags, 'max-events', 1),
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'native-resume' && sub === 'plan') {
    const out = svc.planNativeResume({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      streamId: reqFlag(flags, 'stream'),
      anchorId: reqFlag(flags, 'anchor'),
      targetPath: reqFlag(flags, 'target'),
      writeText: fs.readFileSync(reqFlag(flags, 'write-file'), 'utf8'),
      hostVersionFingerprint: reqFlag(flags, 'host-version-fingerprint'),
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'native-resume' && sub === 'write') {
    const planInput = {
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      streamId: reqFlag(flags, 'stream'),
      anchorId: reqFlag(flags, 'anchor'),
      targetPath: reqFlag(flags, 'target'),
      writeText: fs.readFileSync(reqFlag(flags, 'write-file'), 'utf8'),
      hostVersionFingerprint: reqFlag(flags, 'host-version-fingerprint'),
    };
    const plan = svc.planNativeResume(planInput);
    let proof;
    if (flags.authorize === true) {
      proof = await maybeIssueCliConfirmationProof(svc, { authorize: true }, plan.operation_text);
    }
    const out = svc.writeNativeResume({ ...planInput, confirmationProof: proof });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'peek') {
    const out = svc.peekStream(
      reqFlag(flags, 'project'),
      reqFlag(flags, 'thread'),
      reqFlag(flags, 'stream'),
      {
        ...(strFlag(flags, 'from-event') ? { fromEventId: strFlag(flags, 'from-event')! } : {}),
        ...(strFlag(flags, 'to-event') ? { toEventId: strFlag(flags, 'to-event')! } : {}),
      },
    );
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'profile' && sub === 'list') {
    console.log(JSON.stringify(svc.listDeploymentProfiles(), null, 2));
    return;
  }

  if (cmd === 'profile' && sub === 'status') {
    console.log(JSON.stringify(svc.getDeploymentProfile(reqFlag(flags, 'project'), reqFlag(flags, 'thread')), null, 2));
    return;
  }

  if (cmd === 'profile' && sub === 'set') {
    const profile = reqFlag(flags, 'profile') as 'local-offline' | 'online-consensus' | 'shared-log-cloud-object';
    const out = svc.setDeploymentProfile(reqFlag(flags, 'project'), reqFlag(flags, 'thread'), profile);
    console.log(JSON.stringify({ ...out, honesty_notice: profile === 'local-offline' ? 'local persistent authority' : 'selected backend is an in-memory simulation mirror, not a production distributed backend' }, null, 2));
    return;
  }

  if (cmd === 'profile' && sub === 'mirror') {
    console.log(JSON.stringify(svc.mirrorDeploymentProfile(reqFlag(flags, 'project'), reqFlag(flags, 'thread')), null, 2));
    return;
  }

  if (cmd === 'migrate' && (sub === 'consensus' || sub === 'shared-log')) {
    const out = runProfileMigrationDrill(svc, sub, reqFlag(flags, 'project'), reqFlag(flags, 'thread'), reqFlag(flags, 'out'));
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'sync' && sub === 'export') {
    const out = svc.exportSyncPackage(reqFlag(flags, 'project'), reqFlag(flags, 'thread'), reqFlag(flags, 'out'));
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'sync' && sub === 'import') {
    const trustRefs = (strFlag(flags, 'trust-evidence') ?? '').split(',').map((x) => x.trim()).filter(Boolean);
    const out = svc.importSyncPackage(reqFlag(flags, 'project'), reqFlag(flags, 'thread'), reqFlag(flags, 'package'), trustRefs);
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'disaster' && sub === 'verify') {
    const out = svc.verifyDisasterReplica({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      packageDir: reqFlag(flags, 'package'),
      replicaIdentity: reqFlag(flags, 'replica-identity'),
      replicaChannel: reqFlag(flags, 'replica-channel'),
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'disaster' && sub === 'drill') {
    const out = svc.drillDisasterReplica({
      projectId: reqFlag(flags, 'project'),
      threadId: reqFlag(flags, 'thread'),
      packageDir: reqFlag(flags, 'package'),
      replicaIdentity: reqFlag(flags, 'replica-identity'),
      replicaChannel: reqFlag(flags, 'replica-channel'),
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'disaster' && sub === 'status') {
    const out = svc.getDisasterStatus(reqFlag(flags, 'project'), reqFlag(flags, 'thread'));
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'fsck') {
    const out = svc.runFsck(reqFlag(flags, 'project'), reqFlag(flags, 'thread'), {
      rebuildSqlite: flags.rebuild === true,
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === 'device') {
    if (sub === 'show') {
      console.log(
        JSON.stringify(
          {
            device_id: svc.engine.identity.device_id,
            machine_fingerprint: svc.engine.machine.machine_fingerprint,
            machine_hostname: svc.engine.machine.hostname,
            fingerprint_source: svc.engine.machine.fingerprint_source,
            public_key_spki_b64: svc.engine.identity.public_key_spki_b64,
            home_dir: svc.engine.homeDir,
            trusted_keys: loadTrustedDeviceKeys(svc.engine.homeDir).keys,
          },
          null,
          2,
        ),
      );
      return;
    }
    if (sub === 'pin') {
      const pinParams = {
        projectId: reqFlag(flags, 'project'),
        deviceId: reqFlag(flags, 'device'),
        publicKeySpkiB64: reqFlag(flags, 'pubkey'),
        threadId: strFlag(flags, 'thread'),
      };
      const desc = svc.describeDevicePinOperation(pinParams);
      const operationProof = await maybeIssueCliConfirmationProof(svc, flags, desc.authorization_text);
      const out = svc.pinDeviceKey(
        pinParams.projectId,
        pinParams.deviceId,
        pinParams.publicKeySpkiB64,
        pinParams.threadId,
        operationProof,
      );
      console.log(JSON.stringify(out, null, 2));
      return;
    }
    if (sub === 'revoke' || sub === 'retire') {
      const pinnedTxnIds = (strFlag(flags, 'pin-txns') ?? '')
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean);
      const revokeParams = {
        projectId: reqFlag(flags, 'project'),
        deviceId: reqFlag(flags, 'device'),
        status: sub === 'revoke' ? ('revoked' as const) : ('retired' as const),
        pinnedTxnIds,
        threadId: strFlag(flags, 'thread'),
      };
      const desc = svc.describeDeviceRevokeOperation(revokeParams);
      const operationProof = await maybeIssueCliConfirmationProof(svc, flags, desc.authorization_text);
      const out = svc.revokeOrRetireDeviceKey(
        revokeParams.projectId,
        revokeParams.deviceId,
        revokeParams.status,
        pinnedTxnIds,
        operationProof,
        revokeParams.threadId,
      );
      console.log(JSON.stringify(out, null, 2));
      return;
    }
  }

  if (cmd === 'host') {
    const adapters = bundledHostAdapters();
    const selected = strFlag(flags, 'product')
      ? adapters.filter(
          (a) =>
            a.descriptor.identity.product === strFlag(flags, 'product') ||
            a.descriptor.descriptor_id === strFlag(flags, 'product'),
        )
      : adapters;
    if (selected.length === 0) throw new Error(`No bundled host adapter matches --product ${strFlag(flags, 'product')}`);
    if (sub === 'list') {
      console.log(
        JSON.stringify(
          adapters.map((a) => ({
            descriptor_id: a.descriptor.descriptor_id,
            product: a.descriptor.identity.product,
            binary: a.binary_name,
            transcript_roots: a.transcript_roots,
            validation: validateHostDescriptor(a.descriptor).valid ? 'valid' : 'invalid',
          })),
          null,
          2,
        ),
      );
      return;
    }
    if (sub === 'probe' || sub === 'route') {
      const reports = selected.map((a) => {
        const report = routeHostWithProbe(a.descriptor, {
          transcript_roots: a.transcript_roots,
          binary_name: a.binary_name,
        });
        return {
          descriptor_id: a.descriptor.descriptor_id,
          product: a.descriptor.identity.product,
          binary_found: report.probe?.binary_found ?? false,
          probe_details: report.probe?.details ?? [],
          decision: report.decision,
        };
      });
      console.log(JSON.stringify(sub === 'probe' ? reports.map(({ decision: _d, ...rest }) => rest) : reports, null, 2));
      return;
    }
  }

  if (cmd === 'web') {
    const idleMs = intFlag(flags, 'idle-ms', 0) ?? 15 * 60 * 1000;
    const handle = await startThreadPassWeb({
      service: svc,
      initialProjectId: strFlag(flags, 'project'),
      initialThreadId: strFlag(flags, 'thread'),
      idleTimeoutMs: idleMs,
    });
    console.log(`ThreadPass temporary local Web shell running (ephemeral, NOT a daemon):`);
    console.log(`  URL: ${handle.url}`);
    console.log(`  Bound to 127.0.0.1:${handle.port}; closes on idle or Quit.`);
    return;
  }

  throw new Error(`Unknown command: ${positional.join(' ')}`);
}

main().catch((err) => {
  {
    const serialized = serializeShellError(err);
    console.error(`thp error: ${serialized.error}`);
    const extra = Object.keys(serialized).filter((k) => k !== 'error' && k !== 'error_type');
    if (extra.length > 0) {
      console.error(`thp error details: ${JSON.stringify(serialized, null, 2)}`);
    }
  }
  process.exit(1);
});

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { newId, sha256Hex } from '../../core/canonical.js';

interface WindowsDaclEntry {
  type: string;
  flags: string;
  rights: string;
  principal: string;
}

interface WindowsAclSnapshot {
  protectedDacl: boolean;
  entries: WindowsDaclEntry[];
}

interface WindowsUserIdentity {
  accountName: string;
  sid: string;
  isLocalMachineAccount: boolean;
}

let cachedWindowsUserIdentity: WindowsUserIdentity | undefined;

function currentWindowsUserIdentity(): WindowsUserIdentity {
  if (cachedWindowsUserIdentity) return cachedWindowsUserIdentity;
  // resolve via System32 absolute path, never PATH: in hook/shim execution contexts
  // (e.g. Claude Code UserPromptSubmit) git-bash shadows GNU coreutils earlier in
  // PATH, and GNU whoami.exe does not understand the Windows /user /fo flags —
  // probe-verified failure in the memory inject-shim hook path
  const whoamiExe = path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'whoami.exe');
  const out = execFileSync(whoamiExe, ['/user', '/fo', 'csv'], {
    encoding: 'utf8',
    timeout: 5_000,
    windowsHide: true,
  });
  const row = out.split(/\r?\n/).find((line) => line.startsWith('"') && /","S-1-/.test(line));
  const match = row?.match(/^"([^"]+)","(S-1-[^"]+)"\s*$/);
  if (!match) {
    throw new Error('Unable to determine current Windows user for exclusive ACL.');
  }
  const accountName = match[1];
  const accountDomain = accountName.split('\\')[0]?.toLowerCase();
  cachedWindowsUserIdentity = {
    accountName,
    sid: match[2],
    isLocalMachineAccount: accountDomain === os.hostname().toLowerCase(),
  };
  return cachedWindowsUserIdentity;
}

function windowsUserSidAliases(identity: WindowsUserIdentity): string[] {
  const sid = identity.sid.toLowerCase();
  const staticAliases: Record<string, string> = {
    's-1-5-18': 'SY',
    's-1-5-19': 'LS',
    's-1-5-20': 'NS',
  };
  const staticAlias = staticAliases[sid];
  if (staticAlias) return [staticAlias];
  if (!identity.isLocalMachineAccount || !sid.startsWith('s-1-5-21-')) return [];
  if (sid.endsWith('-500')) return ['LA'];
  if (sid.endsWith('-501')) return ['LG'];
  return [];
}

function readWindowsAclSnapshot(targetPath: string): WindowsAclSnapshot {
  const savePath = path.join(os.tmpdir(), `.thp-acl-${newId('acl', 8)}.tmp`);
  try {
    execFileSync('icacls', [targetPath, '/save', savePath], {
      stdio: 'pipe',
      timeout: 5_000,
      windowsHide: true,
    });
    const text = fs.readFileSync(savePath, 'utf16le');
    const descriptor = text.split(/\r?\n/).find((line) => line.startsWith('D:'));
    if (!descriptor) throw new Error(`icacls save did not emit a DACL for ${targetPath}`);
    const flags = descriptor.match(/^D:([A-Z]*)/)?.[1] ?? '';
    const daclEnd = descriptor.indexOf('S:');
    const daclText = descriptor.slice(0, daclEnd >= 0 ? daclEnd : undefined);
    const entries: WindowsDaclEntry[] = [];
    for (const match of daclText.matchAll(/\(([^()]*)\)/g)) {
      const parts = match[1].split(';');
      if (parts.length !== 6 || !parts[5]) {
        throw new Error(`Unparseable Windows DACL entry for ${targetPath}: ${match[1]}`);
      }
      entries.push({ type: parts[0], flags: parts[1], rights: parts[2], principal: parts[5] });
    }
    return { protectedDacl: flags.includes('P'), entries };
  } finally {
    try {
      fs.rmSync(savePath, { force: true });
    } catch {
      // best-effort metadata cleanup
    }
  }
}

export function isOwnerExclusiveWindowsAcl(
  snapshot: WindowsAclSnapshot,
  kind: 'dir' | 'file',
  expectedSid: string,
  expectedSidAliases: readonly string[] = [],
): boolean {
  if (!snapshot.protectedDacl || snapshot.entries.length !== 1) return false;
  const [entry] = snapshot.entries;
  const expectedPrincipal = entry.principal.toLowerCase();
  return (
    entry.type === 'A' &&
    entry.rights === 'FA' &&
    entry.flags === (kind === 'dir' ? 'OICI' : '') &&
    (expectedPrincipal === expectedSid.toLowerCase() ||
      expectedSidAliases.some((alias) => expectedPrincipal === alias.toLowerCase()))
  );
}

function removeWindowsAclPrincipals(targetPath: string, principals: Iterable<string>): void {
  for (const principal of new Set(principals)) {
    for (const mode of ['/remove:g', '/remove:d']) {
      try {
        execFileSync('icacls', [targetPath, mode, `*${principal}`], {
          stdio: 'pipe',
          timeout: 5_000,
          windowsHide: true,
        });
      } catch {
        // Final verification below is authoritative; continue removing the remaining principals.
      }
    }
  }
}

export class ImmutableTargetCorruptedError extends Error {
  constructor(
    public readonly targetPath: string,
    public readonly expectedSha256: string,
    public readonly actualSha256: string,
  ) {
    super(
      `Immutable target already exists with mismatched content (fail-closed): ${targetPath} expected=${expectedSha256} actual=${actualSha256}`,
    );
    this.name = 'ImmutableTargetCorruptedError';
  }
}

export class FilesystemUnsupportedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FilesystemUnsupportedError';
  }
}

export interface PublishFaultHooks {
  afterTempWriteBeforeFsync?: (tmpPath: string, targetPath: string) => void;
  afterFsyncBeforeLink?: (tmpPath: string, targetPath: string) => void;
  afterLinkBeforeUnlink?: (tmpPath: string, targetPath: string) => void;
}

/** fs.writeSync may legally return after a partial write; durability-critical files must loop. */
export function writeAllToFd(fd: number, content: Uint8Array | string, position?: number): void {
  const bytes = typeof content === 'string' ? Buffer.from(content, 'utf8') : content;
  let offset = 0;
  while (offset < bytes.length) {
    const written = position === undefined
      ? fs.writeSync(fd, bytes, offset, bytes.length - offset)
      : fs.writeSync(fd, bytes, offset, bytes.length - offset, position + offset);
    if (written <= 0) throw new Error(`writeSync made no progress after ${offset}/${bytes.length} bytes`);
    offset += written;
  }
}

/**
 * Enforces owner-exclusive permissions on sensitive storage directories/files.
 * POSIX: 0700 / 0600.
 * Windows: icacls removing inheritance, granting exclusive access to the current user,
 * and normalizing object ownership to that user.
 */
export function ensureExclusiveAcl(
  targetPath: string,
  kind: 'dir' | 'file' = 'dir',
): void {
  if (kind === 'dir') {
    fs.mkdirSync(targetPath, { recursive: true });
  }
  if (process.platform === 'win32') {
    const identity = currentWindowsUserIdentity();
    const sid = identity.sid;
    const sidAliases = windowsUserSidAliases(identity);
    const perm = kind === 'dir' ? `*${sid}:(OI)(CI)F` : `*${sid}:F`;
    const icacls = (args: string[]) => execFileSync('icacls', args, {
      stdio: 'pipe',
      timeout: 5_000,
      windowsHide: true,
    });
    icacls([targetPath, '/inheritance:r']);
    icacls([targetPath, '/grant:r', perm]);
    // Windows object ownership carries implicit control even when the DACL is
    // owner-exclusive, so sensitive ThreadPass-owned objects must be owned by
    // the current user rather than merely list that user as the sole ACE.
    icacls([targetPath, '/setowner', `*${sid}`]);

    let snapshot = readWindowsAclSnapshot(targetPath);
    if (!isOwnerExclusiveWindowsAcl(snapshot, kind, sid, sidAliases)) {
      const nonConforming = snapshot.entries
        .filter((entry) => !isOwnerExclusiveWindowsAcl({ protectedDacl: true, entries: [entry] }, kind, sid, sidAliases))
        .map((entry) => entry.principal);
      removeWindowsAclPrincipals(targetPath, nonConforming);
      snapshot = readWindowsAclSnapshot(targetPath);
    }
    if (!isOwnerExclusiveWindowsAcl(snapshot, kind, sid, sidAliases)) {
      removeWindowsAclPrincipals(targetPath, snapshot.entries.map((entry) => entry.principal));
      icacls([targetPath, '/grant:r', perm]);
      snapshot = readWindowsAclSnapshot(targetPath);
    }
    if (!isOwnerExclusiveWindowsAcl(snapshot, kind, sid, sidAliases)) {
      throw new Error(`Windows ACL verification failed for ${targetPath}`);
    }
    return;
  }

  fs.chmodSync(targetPath, kind === 'dir' ? 0o700 : 0o600);
}

/**
 * Startup filesystem probe verifying hard-link (`fs.linkSync`) and atomic `EEXIST`
 * semantics on the target filesystem. Refuses to silently degrade to overwriting rename.
 */
export function probeHardLinkSupport(baseDir: string): void {
  fs.mkdirSync(baseDir, { recursive: true });
  const probeId = newId('probe', 6);
  const srcPath = path.join(baseDir, `.${probeId}.src`);
  const dstPath = path.join(baseDir, `.${probeId}.dst`);
  const dupPath = path.join(baseDir, `.${probeId}.dup`);
  try {
    fs.writeFileSync(srcPath, 'probe-a', 'utf8');
    fs.writeFileSync(dupPath, 'probe-b', 'utf8');
    fs.linkSync(srcPath, dstPath);
    let caughtEexist = false;
    try {
      fs.linkSync(dupPath, dstPath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'EEXIST') {
        caughtEexist = true;
      } else {
        throw err;
      }
    }
    if (!caughtEexist) {
      throw new FilesystemUnsupportedError(
        `Filesystem at ${baseDir} failed atomic EEXIST check during linkSync.`,
      );
    }
  } catch (err) {
    if (err instanceof FilesystemUnsupportedError) throw err;
    throw new FilesystemUnsupportedError(
      `Filesystem at ${baseDir} does not support required atomic hard links (PublishImmutable): ${(err as Error).message}`,
    );
  } finally {
    for (const p of [srcPath, dstPath, dupPath]) {
      try {
        if (fs.existsSync(p)) fs.unlinkSync(p);
      } catch {
        // best-effort probe cleanup
      }
    }
  }
}

/**
 * Minimal Win32 directory-flush helper, compiled once per machine into a cache directory.
 * NTFS directory handles open fine via CreateFile+FILE_FLAG_BACKUP_SEMANTICS and
 * FlushFileBuffers on them succeeds (probed on Windows Server 2022); PostgreSQL relies on
 * this exact path for directory fsync in production on Windows. The only gap is the Node
 * API surface — fs.openSync of a directory + fsyncSync fails EPERM on win32 — so the flush
 * goes through this helper. csc.exe ships with .NET Framework 4.x, a component of Windows
 * itself, so compilation needs no toolchain install. Measured cost: ~40ms per invocation
 * on Windows Server 2022 (process spawn dominates); a PowerShell P/Invoke variant measured
 * ~2500ms and was rejected.
 */
const WINDOWS_DIR_SYNC_CS = `
using System;
using System.Runtime.InteropServices;

public static class DirSyncTool {
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  static extern IntPtr CreateFile(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool FlushFileBuffers(IntPtr h);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool CloseHandle(IntPtr h);

  public static int Main(string[] args) {
    if (args.Length != 1) return 64;
    const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
    IntPtr h = CreateFile(args[0], 0xC0000000, 7, IntPtr.Zero, 3, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
    if (h == IntPtr.Zero || h.ToInt64() == -1) return 1;
    bool ok = FlushFileBuffers(h);
    CloseHandle(h);
    return ok ? 0 : 2;
  }
}
`;

let cachedDirSyncExe: string | undefined;

function windowsDirSyncExe(): string {
  if (cachedDirSyncExe) return cachedDirSyncExe;
  const srcHash = sha256Hex(WINDOWS_DIR_SYNC_CS).slice(0, 16);
  const cacheDir = path.join(os.tmpdir(), 'threadpass-dirsync');
  const exe = path.join(cacheDir, `DirSync-${srcHash}.exe`);
  if (!fs.existsSync(exe)) {
    fs.mkdirSync(cacheDir, { recursive: true });
    const srcPath = path.join(cacheDir, `DirSync-${srcHash}.cs`);
    fs.writeFileSync(srcPath, WINDOWS_DIR_SYNC_CS, 'utf8');
    const candidates = [
      'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe',
      'C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\csc.exe',
    ];
    const csc = candidates.find((c) => fs.existsSync(c));
    if (!csc) {
      throw new Error(
        'certified_durable cannot be promised on this Windows host: csc.exe (.NET Framework 4.x, a Windows component) not found, so the directory-fsync helper cannot be compiled — refusing to silently skip the durability barrier',
      );
    }
    // Compile to a unique temporary output and publish atomically: two processes compiling
    // concurrently must never observe a partially written executable — and a corrupt cache
    // entry is permanent, because existsSync(exe) suppresses recompilation forever
    // (xiaob 10r-r3 self-review). The rename is same-directory, hence same-volume atomic.
    const tmpExe = path.join(cacheDir, `.dirsync-${process.pid}-${Date.now()}.tmp.exe`);
    execFileSync(csc, ['-nologo', `-out:${tmpExe}`, srcPath], { timeout: 30_000, windowsHide: true });
    try {
      fs.renameSync(tmpExe, exe);
    } catch (error) {
      // A concurrent compiler won the race and published first — its content is identical
      // (same source hash), so losing is benign as long as the target now exists.
      if (!fs.existsSync(exe)) throw error;
    } finally {
      try { fs.rmSync(tmpExe, { force: true }); } catch { /* best-effort cleanup */ }
    }
  }
  cachedDirSyncExe = exe;
  return exe;
}

/**
 * Flushes the parent directory so the directory-entry mutation (link/rename/create) is
 * durable — the POSIX half of every commit point in this engine.
 *
 * Windows parity (Gap-3(d), implemented): the flush is real, not a no-op. Node cannot
 * fsync directory handles on win32 (EPERM — API limitation, not platform), so the flush
 * goes through a compiled Win32 helper hitting CreateFile+FILE_FLAG_BACKUP_SEMANTICS+
 * FlushFileBuffers, the same path PostgreSQL uses in production on Windows. Cost is
 * measured at ~40ms per call; it is paid because certified_durable means what it says.
 * If the helper cannot be compiled or the flush fails, this throws — silently skipping
 * the barrier would void the durability contract.
 */
export function fsyncDirAbsolute(dirPath: string): void {
  if (process.platform === 'win32') {
    execFileSync(windowsDirSyncExe(), [dirPath], { timeout: 10_000, windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'] });
    return;
  }
  const dirFd = fs.openSync(dirPath, 'r');
  try {
    fs.fsyncSync(dirFd);
  } finally {
    fs.closeSync(dirFd);
  }
}

export function syncParentDirIfSupported(targetPath: string): void {
  fsyncDirAbsolute(path.dirname(targetPath));
}

/**
 * `PublishImmutable` primitive:
 * 1. Create unique temp file on same filesystem (inside stagingDir under same mount)
 * 2. Write complete bytes
 * 3. `fsync(tmp)`
 * 4. Atomic no-replace `fs.link(tmp, targetPath)` (returns EEXIST if target exists)
 * 5. `unlink(tmp)` + POSIX parent directory `fsync`
 *
 * On `EEXIST`: reads existing target and compares SHA-256.
 * - Identical hash -> idempotent success.
 * - Mismatched hash -> throws `ImmutableTargetCorruptedError` (never overwrites).
 */
export function publishImmutable(
  stagingDir: string,
  targetPath: string,
  content: Uint8Array | string,
  expectedSha256?: string,
  faultHooks?: PublishFaultHooks,
  dirSyncBatch?: Set<string>,
): { sha256: string; status: 'created' | 'idempotent_hit' } {
  const bytes =
    typeof content === 'string' ? Buffer.from(content, 'utf8') : Buffer.from(content);
  const digest = expectedSha256 ?? sha256Hex(bytes);
  if (expectedSha256 && sha256Hex(bytes) !== expectedSha256) {
    throw new Error(
      `PublishImmutable payload hash mismatch before write for ${targetPath}`,
    );
  }

  // idempotent pre-check: when the target already exists with the exact digest, nothing
  // new is being published — the full ceremony (temp write + fd fsync + link + parent
  // dir fsync) would persist zero new bytes. The existing file was made durable by its
  // own original publish, so skipping the ceremony changes no durability semantics.
  // Measured (pca-bench, sync import n=1000): re-import was paying ~75% of full cost on
  // pure idempotent hits before this check.
  if (!faultHooks && fs.existsSync(targetPath)) {
    const existingHash = sha256Hex(fs.readFileSync(targetPath));
    if (existingHash === digest) {
      return { sha256: digest, status: 'idempotent_hit' };
    }
  }

  fs.mkdirSync(stagingDir, { recursive: true });
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });

  const tmpPath = path.join(stagingDir, `.pub-${newId('tmp', 8)}.tmp`);
  const fd = fs.openSync(tmpPath, 'wx', 0o600);
  let fdClosed = false;
  try {
    writeAllToFd(fd, bytes);
    if (faultHooks?.afterTempWriteBeforeFsync) {
      fs.closeSync(fd);
      fdClosed = true;
      faultHooks.afterTempWriteBeforeFsync(tmpPath, targetPath);
    } else {
      fs.fsyncSync(fd);
      fs.closeSync(fd);
      fdClosed = true;
    }

    if (faultHooks?.afterFsyncBeforeLink) {
      faultHooks.afterFsyncBeforeLink(tmpPath, targetPath);
    }

    try {
      fs.linkSync(tmpPath, targetPath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'EEXIST') {
        const existingBytes = fs.readFileSync(targetPath);
        const existingHash = sha256Hex(existingBytes);
        if (existingHash === digest) {
          return { sha256: digest, status: 'idempotent_hit' };
        }
        throw new ImmutableTargetCorruptedError(targetPath, digest, existingHash);
      }
      throw err;
    }

    if (faultHooks?.afterLinkBeforeUnlink) {
      faultHooks.afterLinkBeforeUnlink(tmpPath, targetPath);
    }

    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // harmless if temp already cleaned
    }
    if (dirSyncBatch) {
      // batched directory sync: the caller collects unique parent directories across a
      // batch of publishes and fsyncs each once at the end. File DATA durability is
      // unaffected (per-file fd fsync above is unconditional); what defers is only the
      // directory-ENTRY durability, and only until the caller's end-of-batch flush.
      // Semantically sound for batch operations (sync import, multi-file publish) whose
      // meaningful commit point is the end of the batch — a half-completed batch is
      // invalid regardless of per-file entry durability, and re-running it is idempotent.
      // Measured (pca-bench): on Windows each dir fsync costs ~40ms through the Win32
      // helper, and an n=1000 sync import publishes ~3 files per txn — collapsing n
      // per-file flushes into a handful of per-directory flushes is the dominant win.
      dirSyncBatch.add(path.dirname(targetPath));
    } else {
      syncParentDirIfSupported(targetPath);
    }
    return { sha256: digest, status: 'created' };
  } finally {
    if (!fdClosed) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      if (fs.existsSync(tmpPath)) {
        fs.unlinkSync(tmpPath);
      }
    } catch {
      // ignore
    }
  }
}

/**
 * Publishes an already-written and already-fsynced temporary file on the same
 * filesystem via atomic no-replace `fs.linkSync`, avoiding duplicate write+fsync I/O
 * when executed inside a tight lock window (e.g. Finalize under SQLite `BEGIN IMMEDIATE`).
 */
export function linkPreparedImmutable(
  preparedTmpPath: string,
  targetPath: string,
  expectedSha256: string,
): { sha256: string; status: 'created' | 'idempotent_hit' } {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  try {
    fs.linkSync(preparedTmpPath, targetPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'EEXIST') {
      const existingBytes = fs.readFileSync(targetPath);
      const existingHash = sha256Hex(existingBytes);
      if (existingHash === expectedSha256) {
        return { sha256: expectedSha256, status: 'idempotent_hit' };
      }
      throw new ImmutableTargetCorruptedError(
        targetPath,
        expectedSha256,
        existingHash,
      );
    }
    throw err;
  }

  try {
    if (fs.existsSync(preparedTmpPath)) {
      fs.unlinkSync(preparedTmpPath);
    }
  } catch {
    // harmless
  }
  syncParentDirIfSupported(targetPath);
  return { sha256: expectedSha256, status: 'created' };
}

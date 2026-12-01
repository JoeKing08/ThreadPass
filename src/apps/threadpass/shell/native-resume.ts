import fs from 'node:fs';
import path from 'node:path';
import { sha256Hex } from '../../../core/canonical.js';

/**
 * Native Resume writeback primitives, per host-extensions-and-native-resume spec section 4.
 * Everything here is fail-closed: any gate failure must abort before touching the host target,
 * and any mid-write failure rolls back from the preflight backup or is marked unknown.
 */

export interface NativeResumeTarget {
  /** Absolute path of the host session file/db to write into. */
  target_path: string;
  /** Host version fingerprint captured at plan time; write aborts if it changes. */
  host_version_fingerprint: string;
}

export interface NativeResumePlan {
  operation_text: string;
  target_path: string;
  backup_path: string;
  write_bytes: number;
  pre_write_sha256: string;
  host_version_fingerprint: string;
  risks: string[];
}

export type NativeResumeResult =
  | { status: 'written'; post_write_sha256: string; backup_path: string }
  | { status: 'aborted'; reason: string }
  | { status: 'rolled_back'; reason: string; backup_path: string }
  | { status: 'native_write_unknown'; reason: string; backup_path: string };

export function fileSha256OrMissing(filePath: string): string | null {
  try {
    return sha256Hex(fs.readFileSync(filePath));
  } catch {
    return null;
  }
}

/**
 * Creates the preflight backup of the write target inside the ThreadPass-managed backup dir.
 * Backup failure is a hard gate: no backup, no write.
 */
export function createPreflightBackup(params: {
  targetPath: string;
  backupDir: string;
  operationId: string;
}): { backup_path: string; pre_write_sha256: string; byte_length: number } {
  const stat = fs.statSync(params.targetPath);
  if (!stat.isFile()) throw new Error(`Native resume target ${params.targetPath} is not a regular file`);
  const bytes = fs.readFileSync(params.targetPath);
  const sha = sha256Hex(bytes);
  fs.mkdirSync(params.backupDir, { recursive: true });
  const backupPath = path.join(params.backupDir, `${params.operationId}.backup`);
  const tmp = `${backupPath}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, bytes);
  fs.renameSync(tmp, backupPath);
  if (sha256Hex(fs.readFileSync(backupPath)) !== sha) {
    throw new Error('Preflight backup verification failed: backup hash mismatch');
  }
  return { backup_path: backupPath, pre_write_sha256: sha, byte_length: bytes.length };
}

/**
 * Atomic file write: same-directory temp file + fsync + rename. Never half-overwrites the target.
 */
export function atomicWriteFile(targetPath: string, bytes: Buffer | string): void {
  const dir = path.dirname(targetPath);
  const tmp = path.join(dir, `.thp-native-write-${process.pid}-${Date.now()}.tmp`);
  const fd = fs.openSync(tmp, 'w');
  try {
    fs.writeSync(fd, typeof bytes === 'string' ? Buffer.from(bytes, 'utf8') : bytes);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, targetPath);
}

export function rollbackFromBackup(backupPath: string, targetPath: string): void {
  atomicWriteFile(targetPath, fs.readFileSync(backupPath));
}

/**
 * Executes the write transaction for append-oriented host transcript targets:
 * 1. concurrency check — target hash must still equal the planned pre-write hash, otherwise a
 *    concurrent writer touched the host and we abort without overwriting;
 * 2. atomic write of the transformed content;
 * 3. post-verify — re-read and compare against expected post-write hash; mismatch triggers
 *    rollback, and rollback failure is surfaced as `native_write_unknown`.
 */
export function executeNativeWrite(params: {
  targetPath: string;
  backupPath: string;
  expectedPreWriteSha256: string;
  writeBytes: Buffer;
  expectedPostWriteSha256: string;
  verify: (afterBytes: Buffer) => boolean;
}): NativeResumeResult {
  const current = fileSha256OrMissing(params.targetPath);
  if (current !== params.expectedPreWriteSha256) {
    return {
      status: 'aborted',
      reason: `target changed since plan (pre-write hash mismatch: expected ${params.expectedPreWriteSha256}, found ${current ?? 'missing'}); concurrent host write suspected`,
    };
  }
  try {
    atomicWriteFile(params.targetPath, params.writeBytes);
  } catch (err) {
    return {
      status: 'rolled_back',
      reason: `write failed before completion: ${err instanceof Error ? err.message : String(err)}`,
      backup_path: params.backupPath,
    };
  }
  const after = fs.readFileSync(params.targetPath);
  const afterSha = sha256Hex(after);
  if (afterSha !== params.expectedPostWriteSha256 || !params.verify(after)) {
    try {
      rollbackFromBackup(params.backupPath, params.targetPath);
      const restored = fileSha256OrMissing(params.targetPath);
      if (restored === params.expectedPreWriteSha256) {
        return {
          status: 'rolled_back',
          reason: `post-verify mismatch (hash ${afterSha}); target restored from backup`,
          backup_path: params.backupPath,
        };
      }
      return {
        status: 'native_write_unknown',
        reason: 'post-verify mismatch and rollback restoration could not be confirmed; do not open the host until manual inspection',
        backup_path: params.backupPath,
      };
    } catch (err) {
      return {
        status: 'native_write_unknown',
        reason: `post-verify mismatch and rollback failed: ${err instanceof Error ? err.message : String(err)}; do not open the host until manual inspection`,
        backup_path: params.backupPath,
      };
    }
  }
  return { status: 'written', post_write_sha256: afterSha, backup_path: params.backupPath };
}

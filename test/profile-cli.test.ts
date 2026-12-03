import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const cliPath = path.resolve(process.cwd(), 'dist', 'src', 'apps', 'threadpass', 'shell', 'cli.js');
function home(): string { return fs.mkdtempSync(path.join(os.tmpdir(), 'tp-profile-cli-')); }
function run(homeDir: string, args: string[]): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [cliPath, ...args], {
    encoding: 'utf8',
    env: { ...process.env, THREADPASS_HOME: homeDir },
  });
  if (res.status !== 0) throw new Error(`thp ${args.join(' ')} failed: ${res.stderr}\n${res.stdout}`);
  return { status: res.status ?? 1, stdout: res.stdout, stderr: res.stderr };
}
function init(homeDir: string): void {
  run(homeDir, ['init', '--project', 'pcli', '--thread', 'tcli', '--main', 'main']);
}

test('profile CLI persists selection and new transactions are mirrored through honest in-memory consensus simulation', () => {
  const h = home();
  try {
    init(h);
    const set = JSON.parse(run(h, ['profile', 'set', '--project', 'pcli', '--thread', 'tcli', '--profile', 'online-consensus']).stdout) as { backend: string; honesty_notice: string };
    assert.equal(set.backend, 'in-memory-quorum-simulation');
    assert.match(set.honesty_notice, /not a production distributed backend/);
    run(h, ['lifecycle', 'observe', '--project', 'pcli', '--thread', 'tcli', '--stream', 'main', '--state', 'active', '--source', 'profile-cli-test']);
    const status = JSON.parse(run(h, ['profile', 'status', '--project', 'pcli', '--thread', 'tcli']).stdout) as {
      profile: string; backend: string; honesty_notice: string; last_mirror?: { status: string; imported_txn_count: number; activated_txn_count: number };
    };
    assert.equal(status.profile, 'online-consensus');
    assert.equal(status.backend, 'in-memory-quorum-simulation');
    assert.match(status.honesty_notice, /in-memory simulation mirror/);
    assert.equal(status.last_mirror?.status, 'ok');
    assert.equal(status.last_mirror?.imported_txn_count, 2);
    assert.equal(status.last_mirror?.activated_txn_count, 2);
    const list = JSON.parse(run(h, ['profile', 'list']).stdout) as Record<string, { profile: string }>;
    assert.equal(list['pcli/tcli']?.profile, 'online-consensus');
  } finally { fs.rmSync(h, { recursive: true, force: true }); }
});

test('migrate consensus CLI runs lossless round-trip drill and writes honest report', () => {
  const h = home();
  try {
    init(h);
    const out = path.join(h, 'migration-consensus');
    const report = JSON.parse(run(h, ['migrate', 'consensus', '--project', 'pcli', '--thread', 'tcli', '--out', out]).stdout) as {
      backend: string; authority_boundary: string; lossless_roundtrip: boolean;
    };
    assert.equal(report.backend, 'in-memory quorum simulation (non-production, process-local)');
    assert.match(report.authority_boundary, /does not create a production distributed deployment/);
    assert.equal(report.lossless_roundtrip, true);
    assert.equal(fs.existsSync(path.join(out, 'migration-report.json')), true);
  } finally { fs.rmSync(h, { recursive: true, force: true }); }
});

test('migrate shared-log CLI runs lossless round-trip drill with explicit simulated backend wording', () => {
  const h = home();
  try {
    init(h);
    const out = path.join(h, 'migration-shared');
    const report = JSON.parse(run(h, ['migrate', 'shared-log', '--project', 'pcli', '--thread', 'tcli', '--out', out]).stdout) as {
      backend: string; lossless_roundtrip: boolean;
    };
    assert.equal(report.backend, 'in-memory conditional object/shared-log simulation (non-production, process-local)');
    assert.equal(report.lossless_roundtrip, true);
  } finally { fs.rmSync(h, { recursive: true, force: true }); }
});

test('handoff pack --target-harvested without --migrate-to-host-session-id fails closed instead of silent swallow (xaudit4 r12)', () => {
  const h = home();
  try {
    init(h);
    assert.throws(
      () => run(h, ['handoff', 'pack', '--project', 'pcli', '--thread', 'tcli', '--target-harvested']),
      /meaningless without --migrate-to-host-session-id/,
    );
  } finally { fs.rmSync(h, { recursive: true, force: true }); }
});

test('fork batch --act-as-main fails closed with guided rejection, not silent swallow (xaudit4 r14)', () => {
  const h = home();
  try {
    init(h);
    assert.throws(
      () => run(h, ['fork', 'batch', '--project', 'pcli', '--thread', 'tcli', '--act-as-main', '--brief', 'x']),
      /explicitly rejects --act-as-main/,
    );
  } finally { fs.rmSync(h, { recursive: true, force: true }); }
});

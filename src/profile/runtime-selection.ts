import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { canonicalJson } from '../core/canonical.js';
import type { LocalOfflineEngine } from './local-offline/txn-engine.js';
import { loadTrustedDeviceKeys } from './local-offline/crypto-keys.js';
import { exportSyncPackage } from './local-offline/sync-package.js';
import { MemoryCloudBackend } from './shared-log-cloud-object/backend.js';
import { SharedLogCloudObjectProfile } from './shared-log-cloud-object/profile.js';
import { MemoryQuorumBackend } from './online-consensus/backend.js';
import { OnlineConsensusProfile } from './online-consensus/profile.js';
import { importSyncPackageToConsensus, importSyncPackageToSharedLog } from './migration.js';

export type DeploymentProfileKind = 'local-offline' | 'online-consensus' | 'shared-log-cloud-object';
export interface SpaceProfileConfig {
  profile: DeploymentProfileKind;
  backend: 'local-file-acid' | 'in-memory-quorum-simulation' | 'in-memory-cloud-object-simulation';
  updated_at: string;
  last_mirror?: {
    at: string;
    status: 'ok' | 'error';
    imported_txn_count?: number;
    activated_txn_count?: number;
    error?: string;
  };
}
interface ProfileConfigFile {
  schema_version: 'threadpass.deployment-profiles.1';
  spaces: Record<string, SpaceProfileConfig>;
}

function configPath(homeDir: string): string { return path.join(homeDir, 'deployment-profiles.json'); }
function spaceKey(namespaceId: string, spaceId: string): string { return `${namespaceId}/${spaceId}`; }
function now(): string { return new Date().toISOString(); }
function backendFor(profile: DeploymentProfileKind): SpaceProfileConfig['backend'] {
  if (profile === 'online-consensus') return 'in-memory-quorum-simulation';
  if (profile === 'shared-log-cloud-object') return 'in-memory-cloud-object-simulation';
  return 'local-file-acid';
}

function readConfig(homeDir: string): ProfileConfigFile {
  const file = configPath(homeDir);
  if (!fs.existsSync(file)) return { schema_version: 'threadpass.deployment-profiles.1', spaces: {} };
  const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as ProfileConfigFile;
  if (parsed.schema_version !== 'threadpass.deployment-profiles.1' || typeof parsed.spaces !== 'object' || !parsed.spaces) {
    throw new Error('invalid deployment profile config');
  }
  return parsed;
}
function writeConfig(homeDir: string, config: ProfileConfigFile): void {
  fs.mkdirSync(homeDir, { recursive: true });
  const file = configPath(homeDir);
  const tmp = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, `${canonicalJson(config)}\n`, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

export function getSpaceProfile(homeDir: string, namespaceId: string, spaceId: string): SpaceProfileConfig {
  return readConfig(homeDir).spaces[spaceKey(namespaceId, spaceId)] ?? {
    profile: 'local-offline', backend: 'local-file-acid', updated_at: '',
  };
}
export function listSpaceProfiles(homeDir: string): Record<string, SpaceProfileConfig> {
  return { ...readConfig(homeDir).spaces };
}
export function setSpaceProfile(homeDir: string, namespaceId: string, spaceId: string, profile: DeploymentProfileKind): SpaceProfileConfig {
  if (!['local-offline', 'online-consensus', 'shared-log-cloud-object'].includes(profile)) throw new Error(`unsupported deployment profile ${profile}`);
  const config = readConfig(homeDir);
  const key = spaceKey(namespaceId, spaceId);
  const next: SpaceProfileConfig = { ...(config.spaces[key] ?? {}), profile, backend: backendFor(profile), updated_at: now() };
  config.spaces[key] = next;
  writeConfig(homeDir, config);
  return next;
}

/** Mirror a locally finalized canonical closure through the configured simulated alternative Profile. */
export function mirrorSpaceThroughConfiguredProfile(
  engine: LocalOfflineEngine,
  namespaceId: string,
  spaceId: string,
): Record<string, unknown> | null {
  const selected = getSpaceProfile(engine.homeDir, namespaceId, spaceId);
  if (selected.profile === 'local-offline') return null;
  const started = now();
  let scratch = '';
  try {
    // mkdtemp belongs inside the try: if scratch creation itself fails (disk full,
    // permissions), the catch below must still record the error — otherwise the mirror
    // status silently vanishes and downstream cannot tell recording-apart from recorded.
    scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'threadpass-profile-mirror-'));
    const packageDir = path.join(scratch, 'package');
    const exportReport = exportSyncPackage(engine, namespaceId, spaceId, packageDir);
    const keys = loadTrustedDeviceKeys(engine.homeDir).keys;
    let migration: { imported_txn_ids: string[]; activated_txn_ids: string[]; preserved_wire_records: number; unknown_wire_records: number };
    let backendDescription: string;
    if (selected.profile === 'online-consensus') {
      const backend = MemoryQuorumBackend.create(3);
      migration = importSyncPackageToConsensus(packageDir, new OnlineConsensusProfile(backend), keys, ['core:', 'threadpass:']);
      backendDescription = 'in-memory quorum simulation (non-production, process-local)';
    } else {
      const backend = new MemoryCloudBackend();
      migration = importSyncPackageToSharedLog(packageDir, new SharedLogCloudObjectProfile(backend), keys, ['core:', 'threadpass:']);
      backendDescription = 'in-memory conditional object/shared-log simulation (non-production, process-local)';
    }
    const config = readConfig(engine.homeDir);
    const key = spaceKey(namespaceId, spaceId);
    config.spaces[key] = {
      ...selected,
      last_mirror: { at: now(), status: 'ok', imported_txn_count: migration.imported_txn_ids.length, activated_txn_count: migration.activated_txn_ids.length },
    };
    writeConfig(engine.homeDir, config);
    return {
      profile: selected.profile,
      backend: backendDescription,
      runtime_mode: 'local commit first, then full canonical-closure mirror through Profile submit/activate',
      authority_boundary: 'Local-Offline remains the persistent authority in this simulation; the alternative backend is ephemeral and must not be represented as production distribution.',
      imported_txn_count: migration.imported_txn_ids.length,
      activated_txn_count: migration.activated_txn_ids.length,
      preserved_wire_records: migration.preserved_wire_records,
      unknown_wire_records_preserved: migration.unknown_wire_records,
      export_excluded_count: exportReport.excluded.length,
      export_excluded: exportReport.excluded,
      started_at: started,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    // Best-effort status recording: a corrupt config or failing disk must not replace
    // the original mirror error with a recording error, or the original diagnosis is lost.
    try {
      const config = readConfig(engine.homeDir);
      const key = spaceKey(namespaceId, spaceId);
      config.spaces[key] = { ...selected, last_mirror: { at: now(), status: 'error', error: message } };
      writeConfig(engine.homeDir, config);
    } catch { /* recording failure must never mask the original mirror error */ }
    throw error;
  } finally {
    if (scratch) fs.rmSync(scratch, { recursive: true, force: true });
  }
}

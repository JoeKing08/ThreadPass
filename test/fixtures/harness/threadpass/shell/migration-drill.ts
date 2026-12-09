import fs from 'node:fs';
import path from 'node:path';
import { loadTrustedDeviceKeys } from '../../../../../src/profile/local-offline/crypto-keys.js';
import { MemoryQuorumBackend } from '../../../../../src/profile/online-consensus/backend.js';
import { OnlineConsensusProfile } from '../../../../../src/profile/online-consensus/profile.js';
import { MemoryCloudBackend } from '../../../../../src/profile/shared-log-cloud-object/backend.js';
import { SharedLogCloudObjectProfile } from '../../../../../src/profile/shared-log-cloud-object/profile.js';
import {
  exportConsensusArtifacts,
  exportSharedLogArtifacts,
  importSyncPackageToConsensus,
  importSyncPackageToSharedLog,
  verifyRoundTripArtifacts,
} from '../../../../../src/profile/migration.js';
import type { ThreadPassService } from './service.js';

export function runProfileMigrationDrill(
  svc: ThreadPassService,
  kind: 'consensus' | 'shared-log',
  projectId: string,
  threadId: string,
  outDir: string,
): Record<string, unknown> {
  if (!outDir.trim()) throw new Error('migration drill requires a safe --out directory');
  if (fs.existsSync(outDir) && fs.readdirSync(outDir).length > 0) {
    throw new Error(`migration output directory already exists and is non-empty: ${outDir}`);
  }
  fs.mkdirSync(outDir, { recursive: true });
  const packageDir = path.join(outDir, 'local-sync-package');
  const roundtripDir = path.join(outDir, 'roundtrip-artifacts');
  const exportReport = svc.exportSyncPackage(projectId, threadId, packageDir);
  const keys = loadTrustedDeviceKeys(svc.engine.homeDir).keys;
  let migration: { imported_txn_ids: string[]; activated_txn_ids: string[]; preserved_wire_records: number; unknown_wire_records: number };
  let files: string[];
  let backend: string;
  if (kind === 'consensus') {
    const quorum = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(quorum);
    migration = importSyncPackageToConsensus(packageDir, profile, keys, ['core:', 'threadpass:']);
    files = exportConsensusArtifacts(profile, projectId, threadId, roundtripDir);
    backend = 'in-memory quorum simulation (non-production, process-local)';
  } else {
    const cloud = new MemoryCloudBackend();
    const profile = new SharedLogCloudObjectProfile(cloud);
    migration = importSyncPackageToSharedLog(packageDir, profile, keys, ['core:', 'threadpass:']);
    files = exportSharedLogArtifacts(profile, projectId, threadId, roundtripDir);
    backend = 'in-memory conditional object/shared-log simulation (non-production, process-local)';
  }
  const lossless = verifyRoundTripArtifacts(packageDir, roundtripDir);
  const report = {
    drill: `local-offline-to-${kind}-roundtrip`,
    project_id: projectId,
    thread_id: threadId,
    backend,
    authority_boundary: 'drill validates migration semantics using simulated backends; it does not create a production distributed deployment or migrate live authority',
    export: exportReport,
    migration,
    roundtrip_file_count: files.length,
    lossless_roundtrip: lossless,
  };
  fs.writeFileSync(path.join(outDir, 'migration-report.json'), `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 });
  return report;
}

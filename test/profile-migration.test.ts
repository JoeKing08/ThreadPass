import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ThreadPassService } from '../src/apps/threadpass/shell/service.js';
import { loadTrustedDeviceKeys } from '../src/profile/local-offline/crypto-keys.js';
import { MemoryQuorumBackend } from '../src/profile/online-consensus/backend.js';
import { OnlineConsensusProfile } from '../src/profile/online-consensus/profile.js';
import { exportConsensusArtifacts, importSyncPackageToConsensus, verifyRoundTripArtifacts } from '../src/profile/migration.js';

test('Local-Offline to Online-Consensus migration round-trip preserves immutable artifacts byte-for-byte', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-profile-migration-'));
  try {
    const svc = new ThreadPassService({ homeDir: home });
    svc.initThread({ projectId: 'proj_mig', threadId: 'thr_mig', mainStreamId: 'strm_main' });
    const exportDir = path.join(home, 'sync-export');
    const report = svc.exportSyncPackage('proj_mig', 'thr_mig', exportDir);
    assert.equal(report.included_txn_ids.length, 1);

    const backend = MemoryQuorumBackend.create(3);
    const profile = new OnlineConsensusProfile(backend);
    const keys = loadTrustedDeviceKeys(home).keys;
    const migration = importSyncPackageToConsensus(exportDir, profile, keys, ['core:', 'threadpass:']);
    assert.deepEqual(migration.activated_txn_ids, report.included_txn_ids);
    assert.equal(migration.preserved_wire_records > 0, true);

    const roundtripDir = path.join(home, 'roundtrip-export');
    const files = exportConsensusArtifacts(profile, 'proj_mig', 'thr_mig', roundtripDir);
    assert.equal(files.includes('transactions/committed/' + report.included_txn_ids[0] + '.manifest.json'), true);
    assert.equal(verifyRoundTripArtifacts(exportDir, roundtripDir), true);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

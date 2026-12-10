import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ThreadPassService } from './dist/test/fixtures/harness/threadpass/shell/service.js';
import { SharedLogCloudObjectProfile } from './dist/src/profile/shared-log-cloud-object/profile.js';
import { MemoryCloudBackend } from './dist/src/profile/shared-log-cloud-object/backend.js';
import { readCommittedCert } from './dist/src/profile/local-offline/committed-cert.js';
import { loadTrustedDeviceKeys } from './dist/src/profile/local-offline/crypto-keys.js';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'dbg-'));
const svc = new ThreadPassService({ homeDir: home });
const init = svc.initThread({ projectId: 'proj_cloud', threadId: 'thr_cloud' });
const layout = svc.engine.getLayout('proj_cloud', 'thr_cloud');
const certPayload = readCommittedCert(layout.txnsCommittedDir, init.txn_id);
const manifest = certPayload.embeddedManifest;
console.log('shards:', JSON.stringify(manifest.shards, null, 1).slice(0, 400));
const objects = {};
for (const shard of manifest.shards) objects[shard.relative_path] = fs.readFileSync(path.join(layout.rootDir, ...shard.relative_path.split('/')));
if (manifest.journal_shard) objects[manifest.journal_shard.relative_path] = fs.readFileSync(path.join(layout.rootDir, ...manifest.journal_shard.relative_path.split('/')));
const bundle = { manifest, certificate: certPayload.cert, objects, trustedKeys: loadTrustedDeviceKeys(home).keys };
const backend = new MemoryCloudBackend();
const profile = new SharedLogCloudObjectProfile(backend);
profile.setActivationTrustedKeys(bundle.trustedKeys);
try {
  const r = profile.submitTransaction(bundle);
  console.log('submit:', r.state);
  const keys = backend.list('spaces/').map(o => o.key);
  console.log('stored keys:', keys);
  const act = profile.activate('proj_cloud', 'thr_cloud', init.txn_id);
  console.log('activate:', JSON.stringify(act).slice(0, 200));
} catch (e) {
  console.log('ERR:', e.message);
}
fs.rmSync(home, { recursive: true, force: true });

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ThreadPassService } from './dist/test/fixtures/harness/threadpass/shell/service.js';
import { OnlineConsensusProfile } from './dist/src/profile/online-consensus/profile.js';
import { MemoryQuorumBackend } from './dist/src/profile/online-consensus/backend.js';
import { readCommittedCert } from './dist/src/profile/local-offline/committed-cert.js';
import { loadTrustedDeviceKeys } from './dist/src/profile/local-offline/crypto-keys.js';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'dbg3-'));
const svc = new ThreadPassService({ homeDir: home });
const init = svc.initThread({ projectId: 'proj_online', threadId: 'thr_online', mainStreamId: 'strm_main' });
const layout = svc.engine.getLayout('proj_online', 'thr_online');
const certPayload = readCommittedCert(layout.txnsCommittedDir, init.txn_id);
const manifest = certPayload.embeddedManifest;
const objects = {};
for (const shard of manifest.shards) objects[shard.relative_path] = fs.readFileSync(path.join(layout.rootDir, ...shard.relative_path.split('/')));
if (manifest.journal_shard) objects[manifest.journal_shard.relative_path] = fs.readFileSync(path.join(layout.rootDir, ...manifest.journal_shard.relative_path.split('/')));
const bundle = { manifest, certificate: certPayload.cert, objects, trustedKeys: loadTrustedDeviceKeys(home).keys };
const backend = MemoryQuorumBackend.create(3);
const p1 = new OnlineConsensusProfile(backend);
p1.setActivationTrustedKeys(bundle.trustedKeys);
try {
  p1.submitTransaction(bundle);
  const act = p1.activate('proj_online', 'thr_online', init.txn_id);
  console.log('activate:', JSON.stringify(act));
  console.log('head p1:', p1.getLineageHead('proj_online', 'thr_online', 'strm_main'));
  console.log('jhead p1:', p1.getJournalHead('proj_online', 'thr_online'));
  const p2 = new OnlineConsensusProfile(backend);
  console.log('jhead p2:', p2.getJournalHead('proj_online', 'thr_online'));
  console.log('head p2:', p2.getLineageHead('proj_online', 'thr_online', 'strm_main'));
  const keys = backend.listObjects('spaces/').value.map(o => o.key);
  console.log('keys:', keys.filter(k => !k.includes('extent')).slice(0, 8));
} catch (e) {
  console.log('ERR:', e.message.slice(0, 200));
}
fs.rmSync(home, { recursive: true, force: true });

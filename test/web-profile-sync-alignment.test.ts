import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ThreadPassService } from '../src/apps/threadpass/shell/service.js';
import { startThreadPassWeb } from '../src/apps/threadpass/shell/web.js';

function makeTempHome(label: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-web-deploy-${label}-`));
}

test('Web parity: profile, sync, disaster, and migration drill endpoints expose honest operational controls', async () => {
  const home = makeTempHome('profile-sync');
  const svc = new ThreadPassService({ homeDir: home });
  svc.initThread({ projectId: 'proj_wpa', threadId: 'thr_wpa', mainStreamId: 'strm_main' });
  const web = await startThreadPassWeb({ service: svc, idleTimeoutMs: 60_000, confirmationMode: 'legacy_test' });
  const hdrs = { 'Content-Type': 'application/json', 'X-ThreadPass-Token': web.token };
  const post = async (endpoint: string, body: Record<string, unknown>) => {
    const res = await fetch(`http://127.0.0.1:${web.port}${endpoint}`, {
      method: 'POST',
      headers: hdrs,
      body: JSON.stringify(body),
    });
    return { status: res.status, json: (await res.json()) as Record<string, unknown> };
  };
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-web-deploy-scratch-'));
  try {
    const html = await (await fetch(`http://127.0.0.1:${web.port}/?token=${web.token}`)).text();
    for (const id of [
      'panel-deploy',
      'profileKind', 'profileSummary',
      'syncOutDir', 'syncPackageDir', 'syncTrustRefs',
      'disPackageDir', 'disReplicaIdentity', 'disReplicaChannel', 'disasterSummary',
      'migrateKind', 'migrateOutDir', 'deployOut',
    ]) {
      assert.ok(html.includes(`id="${id}"`), `Missing Web UI element id="${id}"`);
    }
    assert.ok(html.includes('process-local in-memory simulation mirror'));
    assert.ok(html.includes('Local-Offline 仍是持久权威'));
    assert.equal(html.toLowerCase().includes('innerhtml'), false);

    const list = await post('/api/profile/list', {});
    assert.equal(list.status, 200, JSON.stringify(list.json));
    assert.equal(typeof list.json, 'object');

    const initialProfile = await post('/api/profile/status', { projectId: 'proj_wpa', threadId: 'thr_wpa' });
    assert.equal(initialProfile.status, 200);
    assert.equal(initialProfile.json.profile, 'local-offline');
    assert.match(String(initialProfile.json.honesty_notice), /local-offline/);

    const badProfile = await post('/api/profile/set', {
      projectId: 'proj_wpa', threadId: 'thr_wpa', profile: 'production-consensus',
    });
    assert.equal(badProfile.status, 400);

    const setProfile = await post('/api/profile/set', {
      projectId: 'proj_wpa', threadId: 'thr_wpa', profile: 'online-consensus',
    });
    assert.equal(setProfile.status, 200, JSON.stringify(setProfile.json));
    assert.equal(setProfile.json.backend, 'in-memory-quorum-simulation');
    assert.match(String(setProfile.json.honesty_notice), /in-memory simulation mirror/);
    assert.match(String(setProfile.json.honesty_notice), /not a production distributed backend/);

    const mirror = await post('/api/profile/mirror', { projectId: 'proj_wpa', threadId: 'thr_wpa' });
    assert.equal(mirror.status, 200, JSON.stringify(mirror.json));
    assert.equal(mirror.json.profile, 'online-consensus');
    assert.match(String(mirror.json.backend), /in-memory quorum simulation/);
    assert.match(String(mirror.json.authority_boundary), /Local-Offline remains the persistent authority/);

    const exportDir = path.join(scratch, 'sync-package');
    const exported = await post('/api/sync/export', {
      projectId: 'proj_wpa', threadId: 'thr_wpa', outDir: exportDir,
    });
    assert.equal(exported.status, 200, JSON.stringify(exported.json));
    assert.ok(fs.existsSync(path.join(exportDir, 'sync-package.manifest.json')));

    const disasterBefore = await post('/api/disaster/status', { projectId: 'proj_wpa', threadId: 'thr_wpa' });
    assert.equal(disasterBefore.status, 200);
    assert.equal(disasterBefore.json.state, 'local_committed');
    assert.equal(disasterBefore.json.evidence_count, 0);

    const drill = await post('/api/disaster/drill', {
      projectId: 'proj_wpa', threadId: 'thr_wpa', packageDir: exportDir,
      replicaIdentity: 'web-test-independent-replica', replicaChannel: 'web-test-channel',
    });
    assert.equal(drill.status, 200, JSON.stringify(drill.json));
    assert.equal(drill.json.state, 'disaster_redundant');
    assert.equal(drill.json.txn_id, undefined, 'drill must not commit evidence');

    const verify = await post('/api/disaster/verify', {
      projectId: 'proj_wpa', threadId: 'thr_wpa', packageDir: exportDir,
      replicaIdentity: 'web-test-independent-replica', replicaChannel: 'web-test-channel',
    });
    assert.equal(verify.status, 200, JSON.stringify(verify.json));
    assert.equal(verify.json.state, 'disaster_redundant');
    assert.ok(typeof verify.json.txn_id === 'string', 'verify must commit durability evidence');

    const disasterAfter = await post('/api/disaster/status', { projectId: 'proj_wpa', threadId: 'thr_wpa' });
    assert.equal(disasterAfter.status, 200);
    assert.equal(disasterAfter.json.state, 'disaster_redundant');
    assert.equal(disasterAfter.json.evidence_count, 1);

    const importParams = {
      projectId: 'proj_wpa', threadId: 'thr_wpa', packageDir: exportDir,
      trustedRootAuthorizationRefs: [] as string[],
    };
    const unconfirmedImport = await post('/api/sync/import', importParams);
    assert.equal(unconfirmedImport.status, 400);
    assert.match(String(unconfirmedImport.json.error), /operation confirmation challenge/);

    const importDesc = await post('/api/sync/import/describe', importParams);
    assert.equal(importDesc.status, 200);
    assert.ok(typeof importDesc.json.authorization_text === 'string');
    assert.match(String(importDesc.json.authorization_text), /offline_sync_import/);

    const prep = await post('/api/confirm/prepare', {
      contentText: importDesc.json.authorization_text as string,
      purpose: 'authorize_instruction',
    });
    assert.equal(prep.status, 200);
    const imported = await post('/api/sync/import', {
      ...importParams,
      operationConfirmChallengeId: prep.json.challenge_id,
      operationConfirmContentSha256: prep.json.content_sha256,
    });
    assert.equal(imported.status, 200, JSON.stringify(imported.json));
    assert.ok(['imported_verified', 'imported_partial'].includes(String(imported.json.status)));

    // If the package bytes change after operator review, the exact manifest hash binding must reject the proof.
    const tamperedDir = path.join(scratch, 'sync-package-tampered');
    fs.cpSync(exportDir, tamperedDir, { recursive: true });
    const tamperedParams = { ...importParams, packageDir: tamperedDir };
    const tamperedDesc = await post('/api/sync/import/describe', tamperedParams);
    assert.equal(tamperedDesc.status, 200);
    const tamperedPrep = await post('/api/confirm/prepare', {
      contentText: tamperedDesc.json.authorization_text as string,
      purpose: 'authorize_instruction',
    });
    assert.equal(tamperedPrep.status, 200);
    fs.appendFileSync(path.join(tamperedDir, 'sync-package.manifest.json'), '\n');
    const mutatedImport = await post('/api/sync/import', {
      ...tamperedParams,
      operationConfirmChallengeId: tamperedPrep.json.challenge_id,
      operationConfirmContentSha256: tamperedPrep.json.content_sha256,
    });
    assert.equal(mutatedImport.status, 400);
    assert.match(String(mutatedImport.json.error), /content SHA-256 mismatch/);

    for (const kind of ['consensus', 'shared-log'] as const) {
      const outDir = path.join(scratch, `migration-${kind}`);
      const migration = await post('/api/migrate', {
        projectId: 'proj_wpa', threadId: 'thr_wpa', kind, outDir,
      });
      assert.equal(migration.status, 200, JSON.stringify(migration.json));
      assert.equal(migration.json.lossless_roundtrip, true);
      assert.match(String(migration.json.backend), /in-memory/);
      assert.match(String(migration.json.authority_boundary), /does not create a production distributed deployment/);
      assert.ok(fs.existsSync(path.join(outDir, 'migration-report.json')));
    }

    const badMigration = await post('/api/migrate', {
      projectId: 'proj_wpa', threadId: 'thr_wpa', kind: 'production-cloud', outDir: path.join(scratch, 'bad-migration'),
    });
    assert.equal(badMigration.status, 400);
  } finally {
    await web.close();
    fs.rmSync(scratch, { recursive: true, force: true });
    fs.rmSync(home, { recursive: true, force: true });
  }
});

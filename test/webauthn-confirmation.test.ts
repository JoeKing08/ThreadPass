import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { ThreadPassService } from '../src/apps/threadpass/shell/service.js';
import { startThreadPassWeb } from '../src/apps/threadpass/shell/web.js';

function makeTempHome(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `thp-${prefix}-`));
}

test('web confirmation defaults to WebAuthn: passkey registration is required and unverified challenges cannot authorize mutations', async () => {
  const home = makeTempHome('webauthn-confirm');
  const svc = new ThreadPassService({ homeDir: home });
  const web = await startThreadPassWeb({ service: svc, idleTimeoutMs: 60_000 });
  const headers = { 'Content-Type': 'application/json', 'X-ThreadPass-Token': web.token };
  const post = async (endpoint: string, body: Record<string, unknown>) => {
    const res = await fetch(`http://127.0.0.1:${web.port}${endpoint}`, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
    });
    return { status: res.status, json: (await res.json()) as Record<string, unknown> };
  };
  try {
    const init = await post('/api/init', { projectId: 'proj_wa', threadId: 'thr_wa' });
    assert.equal(init.status, 200);

    const rawText = 'assistant: requires real passkey verification';
    const firstPrep = await post('/api/confirm/prepare', {
      contentText: rawText,
      purpose: 'authorize_instruction',
    });
    assert.equal(firstPrep.status, 200);
    assert.equal(firstPrep.json.requires_registration, true);
    assert.equal(firstPrep.json.webauthn_required, true);
    assert.equal(firstPrep.json.webauthn_options, undefined);

    const unregisteredMutation = await post('/api/adopt', {
      projectId: 'proj_wa',
      threadId: 'thr_wa',
      sourceLabel: 'wa_unverified',
      rawText,
      confirmChallengeId: firstPrep.json.challenge_id,
      confirmContentSha256: firstPrep.json.content_sha256,
    });
    assert.equal(unregisteredMutation.status, 400);

    const regPrep = await post('/api/webauthn/register/prepare', {});
    assert.equal(regPrep.status, 200);
    const regOptions = regPrep.json.options as {
      rp?: { id?: string };
      authenticatorSelection?: { userVerification?: string };
      challenge?: string;
    };
    assert.equal(regOptions.rp?.id, 'localhost');
    assert.equal(regOptions.authenticatorSelection?.userVerification, 'required');
    assert.ok(regOptions.challenge);

    const badRegVerify = await post('/api/webauthn/register/verify', {
      registrationId: regPrep.json.registration_id,
      response: { id: 'bad', rawId: 'bad', type: 'public-key', response: {} },
    });
    assert.equal(badRegVerify.status, 400);

    // Seed only the credential metadata shape needed to exercise the fail-closed mutation path.
    // Real registration/assertion verification still requires a browser authenticator.
    fs.writeFileSync(
      path.join(home, 'webauthn-credentials.json'),
      JSON.stringify({
        schema_version: 'threadpass-webauthn-credentials-v1',
        credentials: [{
          id: 'dGVzdC1jcmVkZW50aWFs',
          public_key_b64url: Buffer.alloc(32, 7).toString('base64url'),
          counter: 0,
          created_at: new Date().toISOString(),
        }],
      }),
    );
    const prepared = await post('/api/confirm/prepare', {
      contentText: rawText,
      purpose: 'authorize_instruction',
    });
    assert.equal(prepared.status, 200);
    assert.equal(prepared.json.requires_registration, undefined);
    const authOptions = prepared.json.webauthn_options as { challenge?: string; userVerification?: string };
    assert.ok(authOptions.challenge);
    assert.equal(authOptions.userVerification, 'required');

    const badAssertion = await post('/api/confirm/verify', {
      challengeId: prepared.json.challenge_id,
      response: { id: 'dGVzdC1jcmVkZW50aWFs', rawId: 'dGVzdC1jcmVkZW50aWFs', type: 'public-key', response: {} },
    });
    assert.equal(badAssertion.status, 400);

    const unverifiedMutation = await post('/api/adopt', {
      projectId: 'proj_wa',
      threadId: 'thr_wa',
      sourceLabel: 'wa_unverified',
      rawText,
      confirmChallengeId: prepared.json.challenge_id,
      confirmContentSha256: prepared.json.content_sha256,
    });
    assert.equal(unverifiedMutation.status, 400);
    assert.match(String(unverifiedMutation.json.error), /verified WebAuthn user gesture/);

    const list = await post('/api/webauthn/credentials/list', {});
    assert.equal(list.status, 200);
    assert.equal((list.json.credentials as unknown[]).length, 1);
    const directRevoke = await post('/api/webauthn/credentials/revoke', {
      credentialId: 'dGVzdC1jcmVkZW50aWFs',
    });
    assert.equal(directRevoke.status, 400);
  } finally {
    await web.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});


test('webauthn credential lifecycle revocation requires a consumed confirmation challenge', async () => {
  const home = makeTempHome('webauthn-lifecycle');
  const svc = new ThreadPassService({ homeDir: home });
  fs.writeFileSync(
    path.join(home, 'webauthn-credentials.json'),
    JSON.stringify({
      schema_version: 'threadpass-webauthn-credentials-v1',
      credentials: [{ id: 'cred-1', public_key_b64url: Buffer.alloc(32, 1).toString('base64url'), counter: 0, created_at: new Date().toISOString() }],
    }),
  );
  const web = await startThreadPassWeb({ service: svc, idleTimeoutMs: 60_000, confirmationMode: 'legacy_test' });
  const headers = { 'Content-Type': 'application/json', 'X-ThreadPass-Token': web.token };
  const post = async (endpoint: string, body: Record<string, unknown>) => {
    const res = await fetch(`http://127.0.0.1:${web.port}${endpoint}`, { method: 'POST', headers, body: JSON.stringify(body) });
    return { status: res.status, json: (await res.json()) as Record<string, unknown> };
  };
  try {
    const desc = await post('/api/webauthn/credentials/describe-revoke', { credentialId: 'cred-1' });
    assert.equal(desc.status, 200);
    const authText = String(desc.json.authorization_text);
    const prep = await post('/api/confirm/prepare', { contentText: authText, purpose: 'authorize_instruction' });
    assert.equal(prep.status, 200);
    const revoke = await post('/api/webauthn/credentials/revoke', {
      credentialId: 'cred-1',
      operationConfirmChallengeId: prep.json.challenge_id,
      operationConfirmContentSha256: prep.json.content_sha256,
    });
    assert.equal(revoke.status, 200);
    const list = await post('/api/webauthn/credentials/list', {});
    assert.equal((list.json.credentials as unknown[]).length, 0);
  } finally {
    await web.close();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

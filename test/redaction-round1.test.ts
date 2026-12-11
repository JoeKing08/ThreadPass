import test from 'node:test';
import assert from 'node:assert/strict';
import { SlidingWindowRedactor } from '../src/profile/local-offline/redaction.js';

test('redaction marker prefix must not smuggle plaintext secrets through kv_secret (s2 round-1 probe)', () => {
  // the kv_secret value regex carries a `(?!\[REDACTED:)` negative lookahead whose purpose is
  // idempotency (do not re-redact the marker the first pass emitted). But the lookahead is
  // PREFIX-wide, not exact-marker-wide: any secret VALUE starting with the literal text
  // `[REDACTED:` is exempted from redaction entirely — so embedding the real secret behind
  // the marker prefix smuggles it through the egress filter in plaintext.
  const redactor = new SlidingWindowRedactor();
  const secret = 'hunter2hunter2';
  const evil = `password="[REDACTED:${secret}"`;
  const out = redactor.sanitizeText(evil);
  assert.equal(
    out.sanitized.includes(secret),
    false,
    `secret must not survive in plaintext behind a redaction-marker prefix — got: ${out.sanitized}`,
  );

  // control 1: honest redaction idempotency — an already-redacted marker must not double-redact
  const once = redactor.sanitizeText('password="hunter2hunter2"');
  const twice = redactor.sanitizeText(once.sanitized);
  assert.equal(twice.sanitized, once.sanitized, 'idempotency must survive the fix');
  // control 2: normal secrets still redact
  assert.equal(once.sanitized.includes('hunter2hunter2'), false);
});

test('kv_secret must catch underscore-prefixed key shapes (db_password/aws_secret_access_key) — word-boundary blindspot leaks the commonest config secrets (xiaoc series-2 round-2 probe)', () => {
  const redactor = new SlidingWindowRedactor();
  // the commonest real-world config shapes use underscore-prefixed key names — `\b` before
  // the key name requires a non-word boundary, but `_` is a word character in regex, so
  // db_password/aws_secret_access_key/prod_api_key shapes never matched at all: the egress
  // filter silently passed exactly the secrets it most often encounters
  for (const leak of [
    'db_password="supersecret123"',
    'aws_secret_access_key="wJalrXUtnFEMIK7MDENGPXfi"',
    'prod_api_key="supersecret123"',
    'stripe_secret_key="supersecret123"',
  ]) {
    const r = redactor.sanitizeText(leak);
    assert.equal(
      r.sanitized.includes('supersecret') || r.sanitized.includes('wJalrXUtnFEMIK7MDENGPXfi'),
      false,
      `underscored key shape must redact: ${leak.split('=')[0]} — got ${r.sanitized}`,
    );
    assert.ok(r.redactedCount >= 1, `expected redaction for ${leak.split('=')[0]}`);
  }
  // controls: exact key shapes still redact, non-secret lookalikes untouched
  const exact = redactor.sanitizeText('password="supersecret123"');
  assert.equal(exact.sanitized.includes('supersecret'), false);
  const benign = redactor.sanitizeText('passwordless authentication is enabled');
  assert.equal(benign.redactedCount, 0, `benign text must not false-positive: ${benign.sanitized}`);
  const plural = redactor.sanitizeText('passwords are rotated quarterly');
  assert.equal(plural.redactedCount, 0, `plural prose must not false-positive: ${plural.sanitized}`);
});

test('bare token must not destroy legitimate OAuth/OIDC config keys — over-redaction is data destruction in a lossless store (xiaob s2 round-3 probe)', () => {
  // xiaoc's s2r2 compound-key fix correctly closed the underscore blindspot but overshot:
  // bare `token` as a signal word redacts token_endpoint/token_uri — standard non-secret
  // OIDC configuration fields. In a lossless store redaction is DESTRUCTIVE: the original
  // bytes never enter history, so over-redaction is permanent data destruction of honest
  // config — worse than the under-redaction residual it traded against.
  const redactor = new SlidingWindowRedactor();
  // legitimate non-secret OIDC config must survive verbatim
  for (const legit of [
    'token_endpoint="https://auth.example.com/oauth/token"',
    'token_uri: "https://auth.example.com/oauth2/token"',
    'token_endpoint_auth_method="client_secret_basic"',
  ]) {
    const out = redactor.sanitizeText(legit);
    assert.equal(out.redactedCount, 0, `legitimate config must not be redacted: ${legit.slice(0, 40)} -> ${out.sanitized.slice(0, 50)}`);
  }
  // actual secret-bearing token fields must still redact
  for (const secret of [
    'access_token="eyJhbGciOiJIUzI1NiIsInR5cCI6"',
    'refresh_token: "dGhpc2lzYXJlZnJlc2h0b2tlbg"',
    'auth_token = "xoxb-1234567890abcdef"',
    'aws_secret_access_key="wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY"',
    'db_password="hunter2hunter2"',
  ]) {
    const out = redactor.sanitizeText(secret);
    assert.equal(out.redactedCount > 0, true, `secret must redact: ${secret.slice(0, 40)}`);
  }
});

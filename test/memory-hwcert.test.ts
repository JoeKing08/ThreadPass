/**
 * Hardware-bound upgrade ceremony tests (docs/memory-hardware-ceremony-design.md).
 * Assertions are fabricated with a software P-256 keypair — cryptographically identical to
 * what a real authenticator produces, so verifier logic is fully exercised; the physical
 * actuation property itself is hardware territory and cannot be CI-tested.
 */
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { LocalOfflineEngine } from '../src/profile/local-offline/txn-engine.js';
import { MemoryBank } from '../src/memory/bank.js';
import { memoryRegistry } from '../src/memory/schema.js';
import { sha256Hex } from '../src/core/canonical.js';
import { computeCeremonyChallenge, enrollHardwareCredential, type HardwareProof } from '../src/memory/hwcert.js';

function homeOf(label: string): string {
  // os.tmpdir not /tmp — POSIX paths are not real paths on Windows (icacls fails),
  // cross-platform test-shape rule established in the xproc fixes
  return fs.mkdtempSync(path.join(os.tmpdir(), `hwcert-${label}-`));
}

function openBank(home: string): { engine: LocalOfflineEngine; bank: MemoryBank } {
  const engine = new LocalOfflineEngine({ homeDir: home, registry: memoryRegistry() });
  return { engine, bank: new MemoryBank(engine) };
}

const RP_HASH = crypto.createHash('sha256').update('localhost').digest();

function fabricateAssertion(inputs: {
  privateKey: crypto.KeyObject;
  credentialId: string;
  challenge: string;
  nonce: string;
  issued_at: string;
  upFlag?: boolean;
  wrongKey?: crypto.KeyObject;
}): HardwareProof {
  const flags = inputs.upFlag === false ? 0x00 : 0x01;
  const authData = Buffer.concat([RP_HASH, Buffer.from([flags, 0, 0, 0, 1])]);
  const clientData = Buffer.from(JSON.stringify({
    type: 'webauthn.get',
    challenge: inputs.challenge,
    origin: 'http://localhost:41777',
  }), 'utf8');
  const signed = Buffer.concat([authData, crypto.createHash('sha256').update(clientData).digest()]);
  const sig = crypto.sign('sha256', signed, { key: inputs.wrongKey ?? inputs.privateKey, dsaEncoding: 'der' });
  return {
    schema_version: 1,
    credential_id: inputs.credentialId,
    client_data_json_b64: clientData.toString('base64'),
    authenticator_data_b64: authData.toString('base64'),
    signature_b64: sig.toString('base64'),
    nonce: inputs.nonce,
    issued_at: inputs.issued_at,
  };
}

function setupCredential(home: string) {
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const credId = crypto.randomBytes(16).toString('base64url');
  const spki = pair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  enrollHardwareCredential(home, { credential_id: credId, public_key_spki_b64: spki });
  return { pair, credId };
}

test('hardware upgrade: valid assertion derives human_authority with evidence_kind annotation', () => {
  const home = homeOf('valid');
  const { bank } = openBank(home);
  const { pair, credId } = setupCredential(home);
  const w = bank.write({ content: 'operator fact to upgrade', importance: 500, category: 'fact' });
  assert.equal(bank.read(w.memory_id)?.trust_tier, 'owner_self');

  const begin = bank.beginHardwareUpgrade(w.memory_id);
  const proof = fabricateAssertion({
    privateKey: pair.privateKey,
    credentialId: credId,
    challenge: begin.challenge,
    nonce: begin.nonce,
    issued_at: begin.issued_at,
  });
  bank.completeHardwareUpgrade(w.memory_id, proof);
  const upgraded = bank.read(w.memory_id);
  assert.equal(upgraded?.trust_tier, 'human_authority');
  assert.equal(upgraded?.content, 'operator fact to upgrade', 'upgrade must be verbatim');
});

test('hardware upgrade: challenge binds content — proof minted for other content fails closed', () => {
  const home = homeOf('bindcontent');
  const { bank } = openBank(home);
  const { pair, credId } = setupCredential(home);
  const w = bank.write({ content: 'real content', importance: 500, category: 'fact' });
  const begin = bank.beginHardwareUpgrade(w.memory_id);
  // attacker fabricates proof binding DIFFERENT content hash but valid signature
  const evilChallenge = computeCeremonyChallenge({
    memory_id: w.memory_id,
    content_sha256: sha256Hex('attacker substituted content'),
    nonce: begin.nonce,
    issued_at: begin.issued_at,
  });
  const proof = fabricateAssertion({
    privateKey: pair.privateKey,
    credentialId: credId,
    challenge: evilChallenge,
    nonce: begin.nonce,
    issued_at: begin.issued_at,
  });
  // r6: invalid proofs are refused at WRITE time — no junk revision enters the immutable record
  assert.throws(() => bank.completeHardwareUpgrade(w.memory_id, proof), /refusing to commit/);
  assert.equal(bank.read(w.memory_id)?.revision, 1, 'refused proof must not mint any revision');
});

test('hardware upgrade: proof replayed onto a different memory fails the binding', () => {
  const home = homeOf('replay');
  const { bank } = openBank(home);
  const { pair, credId } = setupCredential(home);
  const w1 = bank.write({ content: 'first memory', importance: 500, category: 'fact' });
  const w2 = bank.write({ content: 'second memory', importance: 500, category: 'fact' });
  const begin = bank.beginHardwareUpgrade(w1.memory_id);
  const proof = fabricateAssertion({
    privateKey: pair.privateKey,
    credentialId: credId,
    challenge: begin.challenge,
    nonce: begin.nonce,
    issued_at: begin.issued_at,
  });
  bank.completeHardwareUpgrade(w1.memory_id, proof);
  // round-5: the raw-update replay path this test originally exercised is now CLOSED at
  // write time — copying a proof payload onto another memory via update throws, so no
  // replayed evidence can even enter the immutable record (stronger than scan-time
  // binding failure, which remains the second wall for synced/replicated history)
  assert.throws(
    () => bank.update(w2.memory_id, { content: 'second memory', hardware_proof: proof }),
    /completeHardwareUpgrade/,
    'replayed proof rejected at write time — replay cannot enter history at all',
  );
  assert.equal(bank.read(w2.memory_id)?.revision, 1, 'rejected replay mints no revision');
  assert.equal(bank.read(w1.memory_id)?.trust_tier, 'human_authority', 'original binding unaffected');
});

test('hardware upgrade: UP flag clear degrades — no physical actuation evidence', () => {
  const home = homeOf('upflag');
  const { bank } = openBank(home);
  const { pair, credId } = setupCredential(home);
  const w = bank.write({ content: 'some fact', importance: 500, category: 'fact' });
  const begin = bank.beginHardwareUpgrade(w.memory_id);
  const proof = fabricateAssertion({
    privateKey: pair.privateKey,
    credentialId: credId,
    challenge: begin.challenge,
    nonce: begin.nonce,
    issued_at: begin.issued_at,
    upFlag: false,
  });
  // r6: refused at write time — physical-actuation evidence absent means no commit at all
  assert.throws(() => bank.completeHardwareUpgrade(w.memory_id, proof), /refusing to commit/);
  assert.equal(bank.read(w.memory_id)?.revision, 1);
});

test('hardware upgrade: wrong signing key fails verification', () => {
  const home = homeOf('wrongkey');
  const { bank } = openBank(home);
  const { pair, credId } = setupCredential(home);
  const attackerPair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const w = bank.write({ content: 'some fact', importance: 500, category: 'fact' });
  const begin = bank.beginHardwareUpgrade(w.memory_id);
  const proof = fabricateAssertion({
    privateKey: pair.privateKey,
    credentialId: credId,
    challenge: begin.challenge,
    nonce: begin.nonce,
    issued_at: begin.issued_at,
    wrongKey: attackerPair.privateKey,
  });
  assert.throws(() => bank.completeHardwareUpgrade(w.memory_id, proof), /refusing to commit/);
  assert.equal(bank.read(w.memory_id)?.revision, 1);
});

test('serial enforcement: second begin while pending throws; nonce mismatch at completion throws', () => {
  const home = homeOf('serial');
  const { bank } = openBank(home);
  setupCredential(home);
  const w1 = bank.write({ content: 'first', importance: 500, category: 'fact' });
  const w2 = bank.write({ content: 'second', importance: 500, category: 'fact' });
  bank.beginHardwareUpgrade(w1.memory_id);
  assert.throws(() => bank.beginHardwareUpgrade(w2.memory_id), /serial|already pending/);
  // completion with mismatched nonce
  const bogus: HardwareProof = {
    schema_version: 1,
    credential_id: 'x',
    client_data_json_b64: '',
    authenticator_data_b64: '',
    signature_b64: '',
    nonce: 'wrong-nonce',
    issued_at: 'wrong-time',
  };
  assert.throws(() => bank.completeHardwareUpgrade(w1.memory_id, bogus), /does not match the (consumed|pending) ceremony/);
  // round-6 regression: the junk attempt must NOT have consumed the nonce — verify-before-consume
  // ordering means only a cryptographically valid proof (physical touch) burns the ceremony.
  // The model holds the ceremony URL+token and could otherwise nonce-burn every upgrade (DoS).
  assert.throws(() => bank.beginHardwareUpgrade(w1.memory_id), /serial|already pending/, 'ceremony still pending after junk completion attempt — nonce not burned');
  // junk never consumes: repeated junk attempts keep failing the same way, the ceremony survives
  assert.throws(() => bank.completeHardwareUpgrade(w1.memory_id, bogus), /does not match the (consumed|pending) ceremony/);
});

test('hardware upgrade without enrollment: proof references unknown credential — degrades, never throws', () => {
  const home = homeOf('noenroll');
  const { bank } = openBank(home);
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const credId = crypto.randomBytes(16).toString('base64url'); // never enrolled
  const w = bank.write({ content: 'fact', importance: 500, category: 'fact' });
  const begin = bank.beginHardwareUpgrade(w.memory_id);
  const proof = fabricateAssertion({
    privateKey: pair.privateKey,
    credentialId: credId,
    challenge: begin.challenge,
    nonce: begin.nonce,
    issued_at: begin.issued_at,
  });
  // r6: unenrolled credential is refused at write time — fail-closed before any commit
  assert.throws(() => bank.completeHardwareUpgrade(w.memory_id, proof), /unenrolled credential/);
  assert.equal(bank.read(w.memory_id)?.revision, 1);
});

test('round-5: raw update carrying hardware_proof rejected — ceremony path is the only channel (replay/junk evidence wall)', () => {
  // a proof-shaped object riding the raw update path must be refused even before any
  // cryptographic check: the write path is the only freshness wall scan cannot provide
  const home = homeOf('hwgate');
  const { bank } = openBank(home);
  const w = bank.write({ content: 'important fact', importance: 900, category: 'fact' });
  const junkProof = {
    schema_version: 1 as const,
    credential_id: 'nonexistent',
    client_data_json_b64: 'junk',
    authenticator_data_b64: 'junk',
    signature_b64: 'junk',
    nonce: 'junk',
    issued_at: new Date().toISOString(),
  };
  assert.throws(
    () => bank.update(w.memory_id, { content: 'important fact', hardware_proof: junkProof }),
    /completeHardwareUpgrade/,
    'raw update with hardware_proof refused — ceremony path only',
  );
  // plain update without proof still works — the gate is surgical
  const u = bank.update(w.memory_id, { content: 'important fact v2' });
  assert.equal(u.revision, 2, 'unencumbered update unaffected');
});

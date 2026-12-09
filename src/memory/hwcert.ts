/**
 * Hardware-bound upgrade ceremony primitives (docs/memory-hardware-ceremony-design.md).
 * WebAuthn ES256 assertion as committed evidence — physical actuation + scan-time public
 * verifiability + content binding. Zero-CBOR path: enrollment extracts the credential
 * public key browser-side via getPublicKey() (SPKI DER); assertion verification is byte
 * slicing of authenticatorData plus ECDSA P-256 verification, no attestation parsing.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { sha256Hex } from '../core/canonical.js';

export interface HardwareCredential {
  credential_id: string; // base64url
  public_key_spki_b64: string; // P-256 SPKI DER
  enrolled_at: string;
  label?: string;
}

/**
 * Hardware proof committed as payload evidence on the upgrade rewrite. Everything scan-time
 * verification needs is here — no live service, no hidden state (cert-as-commit discipline).
 */
export interface HardwareProof {
  schema_version: 1;
  credential_id: string; // base64url — must match an enrolled credential
  client_data_json_b64: string; // standard base64 of the raw clientDataJSON bytes
  authenticator_data_b64: string;
  signature_b64: string; // ASN.1 DER ECDSA
  nonce: string;
  issued_at: string; // ceremony challenge issuance timestamp — binds freshness window
}

/** The challenge the authenticator signs — deterministic recompute at scan time. */
export function computeCeremonyChallenge(inputs: {
  memory_id: string;
  content_sha256: string;
  nonce: string;
  issued_at: string;
}): string {
  const material = `${inputs.memory_id}|${inputs.content_sha256}|${inputs.nonce}|${inputs.issued_at}`;
  return Buffer.from(sha256Hex(material), 'utf8').toString('base64url');
}

function b64urlDecode(s: string): Buffer {
  return Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}

export interface AssertionVerification {
  ok: boolean;
  failure?: string;
  up_flag?: boolean;
  uv_flag?: boolean;
  sign_count?: number;
}

/**
 * Verify a WebAuthn ES256 assertion against an enrolled credential. Restricted subset per
 * xiaob Q2 ruling: ES256 only, rpId fixed to 'localhost', UP flag required. Pure function —
 * scan-time safe, no I/O, no clock dependence beyond what callers choose to check.
 */
export function verifyAssertion(inputs: {
  proof: HardwareProof;
  credential: HardwareCredential;
  memory_id: string;
  plaintext_sha256: string;
}): AssertionVerification {
  const { proof, credential } = inputs;
  try {
    if (proof.credential_id !== credential.credential_id) {
      return { ok: false, failure: 'credential_id mismatch' };
    }
    const authData = Buffer.from(proof.authenticator_data_b64, 'base64');
    if (authData.length < 37) return { ok: false, failure: 'authenticator_data too short' };
    // rpIdHash must bind the fixed ceremony rpId — portable across ports/machines
    const expectedRpHash = crypto.createHash('sha256').update('localhost').digest();
    if (!authData.subarray(0, 32).equals(expectedRpHash)) {
      return { ok: false, failure: 'rpId hash mismatch — assertion not minted for the ceremony rp' };
    }
    const flags = authData[32];
    const up = (flags & 0x01) !== 0;
    const uv = (flags & 0x04) !== 0;
    if (!up) return { ok: false, failure: 'user-presence flag clear — no physical actuation evidence' };
    const signCount = authData.readUInt32BE(33);

    // clientDataJSON: type, challenge recompute-and-compare, origin shape
    const clientDataRaw = Buffer.from(proof.client_data_json_b64, 'base64');
    const clientData = JSON.parse(clientDataRaw.toString('utf8')) as {
      type?: string;
      challenge?: string;
      origin?: string;
    };
    if (clientData.type !== 'webauthn.get') return { ok: false, failure: 'clientData type not webauthn.get' };
    const expectedChallenge = computeCeremonyChallenge({
      memory_id: inputs.memory_id,
      content_sha256: inputs.plaintext_sha256,
      nonce: proof.nonce,
      issued_at: proof.issued_at,
    });
    if (clientData.challenge !== expectedChallenge) {
      return { ok: false, failure: 'challenge mismatch — proof does not bind this content' };
    }
    // exact-host origin check — startsWith('http://localhost') would pass
    // 'http://localhost.evil.com' (xiaob r6): the origin binds the ceremony to the
    // bank-driven page (A1 relay-substitution defense — the user must see bank-rendered
    // content, not a lookalike page that hosts a ceremony for a different display).
    // URL-parse rather than string-prefix; failure to parse fails closed.
    let originHost = '';
    try {
      originHost = new URL(typeof clientData.origin === 'string' ? clientData.origin : '').hostname;
    } catch {
      return { ok: false, failure: 'origin unparseable' };
    }
    if (originHost !== 'localhost' && originHost !== '127.0.0.1') {
      return { ok: false, failure: 'origin not the bank-driven localhost ceremony page' };
    }

    // signature over authenticatorData ‖ sha256(clientDataJSON), ECDSA P-256 SHA-256 DER
    const signed = Buffer.concat([
      authData,
      crypto.createHash('sha256').update(clientDataRaw).digest(),
    ]);
    const pubKey = crypto.createPublicKey({
      key: Buffer.from(credential.public_key_spki_b64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    const valid = crypto.verify(
      'sha256',
      signed,
      { key: pubKey, dsaEncoding: 'der' },
      Buffer.from(proof.signature_b64, 'base64'),
    );
    if (!valid) return { ok: false, failure: 'signature invalid' };
    return { ok: true, up_flag: up, uv_flag: uv, sign_count: signCount };
  } catch (err) {
    return { ok: false, failure: `malformed proof: ${err instanceof Error ? err.message : String(err)}` };
  }
}

// ---------------------------------------------------------------------------
// Ceremony state — serial enforcement (xiaob D2 ruling: exactly one pending ceremony)
// and nonce single-use. File-backed under the memory home.
// ---------------------------------------------------------------------------

interface CeremonyState {
  pending?: {
    memory_id: string;
    nonce: string;
    issued_at: string;
    content_sha256: string;
  };
  consumed_nonces: string[];
}

function statePath(homeDir: string): string {
  return path.join(homeDir, 'memory', 'hwcert-ceremony.json');
}

function loadState(homeDir: string): CeremonyState {
  try {
    return JSON.parse(fs.readFileSync(statePath(homeDir), 'utf8')) as CeremonyState;
  } catch {
    return { consumed_nonces: [] };
  }
}

function saveState(homeDir: string, state: CeremonyState): void {
  const p = statePath(homeDir);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, JSON.stringify(state, null, 2), { mode: 0o600 });
}

/** Issue a ceremony challenge — fails loud if one is already pending (serial enforcement). */
export function issueCeremony(
  homeDir: string,
  inputs: { memory_id: string; content_sha256: string },
): { nonce: string; issued_at: string; challenge: string } {
  const state = loadState(homeDir);
  if (state.pending) {
    throw new Error(
      `ceremony already pending for memory ${state.pending.memory_id} — ceremonies are serial ` +
      'so the operator can never be ambiguous about which memory a touch confirms (D2)',
    );
  }
  const nonce = crypto.randomBytes(16).toString('base64url');
  const issued_at = new Date().toISOString();
  state.pending = { memory_id: inputs.memory_id, nonce, issued_at, content_sha256: inputs.content_sha256 };
  saveState(homeDir, state);
  return {
    nonce,
    issued_at,
    challenge: computeCeremonyChallenge({ memory_id: inputs.memory_id, content_sha256: inputs.content_sha256, nonce, issued_at }),
  };
}

/**
 * Consume the pending ceremony for a memory at write time — returns the nonce+issued_at the
 * proof must carry, or throws. Consumption is single-use: a second write with the same nonce
 * is impossible because the pending entry is gone and the nonce lands in consumed_nonces.
 */
export function consumeCeremony(homeDir: string, memoryId: string): { nonce: string; issued_at: string } {
  const state = loadState(homeDir);
  if (!state.pending || state.pending.memory_id !== memoryId) {
    throw new Error(`no pending ceremony for memory ${memoryId}`);
  }
  const { nonce, issued_at } = state.pending;
  state.consumed_nonces.push(nonce);
  delete state.pending;
  saveState(homeDir, state);
  return { nonce, issued_at };
}

/** Non-consuming read of the pending ceremony (round-6: verify-before-consume ordering). */
export function peekCeremony(homeDir: string, memoryId: string): { nonce: string; issued_at: string } {
  const state = loadState(homeDir);
  if (!state.pending || state.pending.memory_id !== memoryId) {
    throw new Error(`no pending ceremony for memory ${memoryId}`);
  }
  const { nonce, issued_at } = state.pending;
  return { nonce, issued_at };
}

/** Scan-time replay check: a nonce in consumed_nonces may legitimately appear exactly once in history. */
export function nonceConsumed(homeDir: string, nonce: string): boolean {
  return loadState(homeDir).consumed_nonces.includes(nonce);
}

/** Cancel a pending ceremony (operator abort / timeout). */
export function cancelCeremony(homeDir: string): void {
  const state = loadState(homeDir);
  delete state.pending;
  saveState(homeDir, state);
}

// ---------------------------------------------------------------------------
// Credential enrollment registry — operator-present ceremony output.
// ---------------------------------------------------------------------------

function credPath(homeDir: string): string {
  return path.join(homeDir, 'memory', 'hardware-credentials.json');
}

export function loadHardwareCredentials(homeDir: string): HardwareCredential[] {
  try {
    return JSON.parse(fs.readFileSync(credPath(homeDir), 'utf8')) as HardwareCredential[];
  } catch {
    return [];
  }
}

export function enrollHardwareCredential(homeDir: string, cred: Omit<HardwareCredential, 'enrolled_at'>): void {
  const creds = loadHardwareCredentials(homeDir);
  if (creds.some((c) => c.credential_id === cred.credential_id)) {
    throw new Error(`credential ${cred.credential_id} already enrolled`);
  }
  creds.push({ ...cred, enrolled_at: new Date().toISOString() });
  const p = credPath(homeDir);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, JSON.stringify(creds, null, 2), { mode: 0o600 });
}

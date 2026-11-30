import fs from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';
import path from 'node:path';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { canonicalJson, newHighEntropyToken, sha256Hex } from '../../../core/canonical.js';
import { ensureExclusiveAcl } from '../../../profile/local-offline/acl-and-fs.js';

export type WebAuthnRegistrationResponse = Parameters<typeof verifyRegistrationResponse>[0]['response'];
export type WebAuthnAuthenticationResponse = Parameters<typeof verifyAuthenticationResponse>[0]['response'];

export interface StoredWebAuthnCredential {
  id: string;
  public_key_b64url: string;
  counter: number;
  transports?: string[];
  device_type?: string;
  backed_up?: boolean;
  created_at: string;
}

interface WebAuthnCredentialFile {
  schema_version: string;
  credentials: StoredWebAuthnCredential[];
}

const RP_NAME = 'ThreadPass Local Shell';
const RP_ID = 'localhost';

function credentialFilePath(homeDir: string): string {
  return path.join(homeDir, 'webauthn-credentials.json');
}

export function loadWebAuthnCredentials(homeDir: string): StoredWebAuthnCredential[] {
  const file = credentialFilePath(homeDir);
  if (!fs.existsSync(file)) return [];
  const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as Partial<WebAuthnCredentialFile>;
  return Array.isArray(parsed.credentials) ? parsed.credentials : [];
}

function saveWebAuthnCredentials(homeDir: string, credentials: StoredWebAuthnCredential[]): void {
  const file = credentialFilePath(homeDir);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}-${newHighEntropyToken(6)}`;
  const payload: WebAuthnCredentialFile = { schema_version: 'threadpass-webauthn-credentials-v1', credentials };
  fs.writeFileSync(tmp, `${canonicalJson(payload)}\n`, 'utf8');
  fs.renameSync(tmp, file);
  ensureExclusiveAcl(file, 'file');
}

function credentialLockPath(homeDir: string): string {
  return `${credentialFilePath(homeDir)}.lock`;
}

async function acquireCredentialStoreLock(homeDir: string): Promise<() => void> {
  fs.mkdirSync(homeDir, { recursive: true });
  const lockPath = credentialLockPath(homeDir);
  const started = Date.now();
  for (;;) {
    try {
      const fd = fs.openSync(lockPath, 'wx', 0o600);
      try {
        fs.writeSync(fd, canonicalJson({ pid: process.pid, acquired_at: new Date().toISOString() }));
      } finally {
        fs.closeSync(fd);
      }
      let released = false;
      return () => {
        if (released) return;
        released = true;
        try {
          fs.unlinkSync(lockPath);
        } catch {
          // Best-effort lock cleanup; a stale lock expires by age.
        }
      };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
      try {
        const ageMs = Date.now() - fs.statSync(lockPath).mtimeMs;
        if (ageMs > 30_000) fs.unlinkSync(lockPath);
      } catch {
        // Another process may have released or replaced the lock concurrently.
      }
      if (Date.now() - started > 10_000) {
        throw new Error('Timed out waiting for WebAuthn credential store lock');
      }
      await delay(10);
    }
  }
}

async function withCredentialStoreLock<T>(homeDir: string, operation: () => Promise<T>): Promise<T> {
  const release = await acquireCredentialStoreLock(homeDir);
  try {
    return await operation();
  } finally {
    release();
  }
}

function toLibraryCredential(credential: StoredWebAuthnCredential) {
  return {
    id: credential.id,
    publicKey: Buffer.from(credential.public_key_b64url, 'base64url'),
    counter: credential.counter,
    transports: credential.transports,
  };
}

function contentBoundChallenge(challengeId: string, contentSha256: string, serverNonce: string): Uint8Array<ArrayBuffer> {
  return Buffer.from(
    sha256Hex(canonicalJson({
      threadpass_webauthn_confirmation: true,
      challenge_id: challengeId,
      content_sha256: contentSha256,
      server_nonce: serverNonce,
    })),
    'hex',
  ) as Uint8Array<ArrayBuffer>;
}

export async function prepareWebAuthnRegistration(homeDir: string, operatorLabel: string) {
  const credentials = loadWebAuthnCredentials(homeDir);
  const serverNonce = newHighEntropyToken(16);
  const userId = Buffer.from(sha256Hex(`threadpass:${operatorLabel}`), 'hex');
  const options = await generateRegistrationOptions({
    rpName: RP_NAME,
    rpID: RP_ID,
    userName: operatorLabel,
    userID: userId,
    userDisplayName: `ThreadPass operator ${operatorLabel}`,
    challenge: serverNonce,
    attestationType: 'none',
    excludeCredentials: credentials.map((credential) => ({
      id: credential.id,
      transports: credential.transports,
    })),
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'required',
    },
  });
  return { server_nonce: serverNonce, options };
}

export async function verifyWebAuthnRegistration(
  homeDir: string,
  response: WebAuthnRegistrationResponse,
  expectedChallenge: string,
  expectedOrigin: string,
): Promise<{ credential_id: string }> {
  return withCredentialStoreLock(homeDir, async () => {
  const verification = await verifyRegistrationResponse({
    response,
    expectedChallenge,
    expectedOrigin,
    expectedRPID: RP_ID,
    requireUserPresence: true,
    requireUserVerification: true,
  });
  if (!verification.verified || !verification.registrationInfo) {
    throw new Error('WebAuthn registration verification failed');
  }
  const info = verification.registrationInfo;
  const credentials = loadWebAuthnCredentials(homeDir).filter((credential) => credential.id !== info.credential.id);
  credentials.push({
    id: info.credential.id,
    public_key_b64url: Buffer.from(info.credential.publicKey).toString('base64url'),
    counter: info.credential.counter,
    transports: info.credential.transports,
    device_type: info.credentialDeviceType,
    backed_up: info.credentialBackedUp,
    created_at: new Date().toISOString(),
  });
  saveWebAuthnCredentials(homeDir, credentials);
  return { credential_id: info.credential.id };
  });
}

export async function prepareWebAuthnAuthentication(
  homeDir: string,
  challengeId: string,
  contentSha256: string,
) {
  const credentials = loadWebAuthnCredentials(homeDir);
  if (credentials.length === 0) {
    return { requires_registration: true as const };
  }
  const serverNonce = newHighEntropyToken(16);
  const challenge = contentBoundChallenge(challengeId, contentSha256, serverNonce);
  const options = await generateAuthenticationOptions({
    rpID: RP_ID,
    challenge,
    allowCredentials: credentials.map((credential) => ({
      id: credential.id,
      transports: credential.transports,
    })),
    userVerification: 'required',
  });
  return {
    requires_registration: false as const,
    options,
  };
}


export async function revokeWebAuthnCredential(homeDir: string, credentialId: string): Promise<{ revoked: true }> {
  return withCredentialStoreLock(homeDir, async () => {
    const credentials = loadWebAuthnCredentials(homeDir);
    if (!credentials.some((credential) => credential.id === credentialId)) {
      throw new Error(`WebAuthn credential ${credentialId} is not registered for this ThreadPass home`);
    }
    saveWebAuthnCredentials(
      homeDir,
      credentials.filter((credential) => credential.id !== credentialId),
    );
    return { revoked: true as const };
  });
}

export async function verifyWebAuthnAuthentication(
  homeDir: string,
  response: WebAuthnAuthenticationResponse,
  expectedChallenge: string,
  expectedOrigin: string,
): Promise<{ credential_id: string; user_verified: boolean }> {
  return withCredentialStoreLock(homeDir, async () => {
  const credentials = loadWebAuthnCredentials(homeDir);
  const stored = credentials.find((credential) => credential.id === response.id);
  if (!stored) {
    throw new Error('WebAuthn credential is not registered for this ThreadPass home');
  }
  const verification = await verifyAuthenticationResponse({
    response,
    expectedChallenge,
    expectedOrigin,
    expectedRPID: RP_ID,
    credential: toLibraryCredential(stored),
    requireUserVerification: true,
  });
  if (!verification.verified || !verification.authenticationInfo.userVerified) {
    throw new Error('WebAuthn user verification failed');
  }
  stored.counter = verification.authenticationInfo.newCounter;
  saveWebAuthnCredentials(homeDir, credentials);
  return {
    credential_id: verification.authenticationInfo.credentialID,
    user_verified: verification.authenticationInfo.userVerified,
  };
  });
}

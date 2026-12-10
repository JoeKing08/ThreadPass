/**
 * Memory bank v1 record schema (docs/memory-bank-contract.md).
 * Application-layer control record types in the `mem` namespace — Pure Core carries them
 * as opaque payload facts; all memory semantics live here.
 */
import { type RecordTypeDefinition, RecordTypeRegistry } from '../core/registry.js';
import { coreRecordTypes } from '../core/core-types.js';
import { HIGHEST_TIERS, type OperationPolicy } from '../core/types.js';

export const MEM_WRITE = 'mem:write';
export const MEM_UPDATE = 'mem:update';
export const MEM_FORGET = 'mem:forget';
export const MEM_PROJECTION = 'mem:projection';
export const MEM_ENDORSE = 'mem:endorse';

export const MEMORY_NAMESPACE = 'memory';
export const MEMORY_DEFAULT_SPACE = 'bank';
export const MEMORY_LINEAGE = 'mem_main';

const monotonic: OperationPolicy = { policy: 'monotonic', latency: 'sync' };

export const MEM_CONTROL_POLICIES = {
  [MEM_WRITE]: monotonic,
  [MEM_UPDATE]: monotonic,
  [MEM_FORGET]: monotonic,
  [MEM_PROJECTION]: monotonic,
  [MEM_ENDORSE]: monotonic,
} as const satisfies Record<string, OperationPolicy>;

export interface MemWritePayload {
  type: 'mem:write' | 'mem:update';
  memory_id: string;
  revision: number;
  /** Present on mem:update — the revision this record supersedes. */
  supersedes_revision?: number;
  aad_sha256: string;
  nonce_b64: string;
  ciphertext_b64: string;
  encoding: 'utf8';
  importance: number;
  category: string;
  tags: string[];
  /** Canonical entity names extracted from the content (P4 entity channel) — lowercase proper-noun
   *  strings (people/projects/places/orgs). Query-side matching is lexical subset, zero-dependency. */
  entities?: string[];
  valid_from: string | null;
  valid_to: string | null;
  source?: string;
  /** Set on the update that resolves a divergent-revision conflict — explicit reconciliation evidence. */
  resolves_conflict?: boolean;
  /**
   * Optional operator confirmation proof (human-authority ceremony). The proof's
   * content_sha256 must bind the PLAINTEXT content hash — the operator confirms what
   * they see. Scan-time tier derivation verifies binding equality + signature.
   */
  confirmation_proof?: import('../core/types.js').ConfirmationProof;
  delegation_cert?: import('./trust.js').DelegationCertificate;
  /** Hardware-bound upgrade evidence (memory-hardware-ceremony-design.md) — rides the rewrite payload. */
  hardware_proof?: import('./hwcert.js').HardwareProof;
}

export interface MemUpdatePayload extends MemWritePayload {
  supersedes_revision: number;
}

export interface MemForgetPayload {
  type: 'mem:forget';
  memory_id: string;
  forget_up_to_revision: number;
  reason: string;
  key_shredded: true;
  /**
   * Delegated erasure evidence (round-19): forgets mediated by the model previously
   * signed with the OWNER key — provenance fraud indistinguishable from operator-initiated
   * erasure. The cert rides the tombstone exactly as it rides writes/projections.
   */
  delegation_cert?: import('./trust.js').DelegationCertificate;
}

export interface MemProjectionPayload {
  type: 'mem:projection';
  projection_id: string;
  covers: Array<{ memory_id: string; up_to_revision: number }>;
  aad_sha256: string;
  nonce_b64: string;
  ciphertext_b64: string;
  encoding: 'utf8';
  importance: number;
  category: string;
  tags: string[];
  /** Entity channel carried through compression — union of covered entities when present. */
  entities?: string[];
  valid_from: string | null;
  valid_to: string | null;
  source?: string;
  /**
   * Delegated compression evidence (round-7): projections are the distiller's main
   * battlefield — without cert plumbing they sign owner_self and launder trust.
   */
  delegation_cert?: import('./trust.js').DelegationCertificate;
}

/**
 * Owner endorsement of a delegation certificate (r4 endorsement ruling, xiaob refinement):
 * a committed record embedding the cert_id, signed by the cert's owner device itself.
 * Scan accepts a delegation cert only when its endorsement exists in history — minting
 * one is cryptographically impossible without the owner key, and a self-endorsed attack
 * cert delegates authority the attacker already had (zero incremental grant). Carries no
 * memory content: never enters recall, projections or the live bank view.
 */
export interface MemEndorsePayload {
  type: 'mem:endorse';
  cert_id: string;
  delegate_device_id: string;
  owner_device_id: string;
  endorsed_at: string;
}

export type MemControlPayload = MemWritePayload | MemUpdatePayload | MemForgetPayload | MemProjectionPayload | MemEndorsePayload;

const hex64 = (v: unknown): v is string => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
const isoOrNull = (v: unknown): boolean =>
  v === null || (typeof v === 'string' && !Number.isNaN(Date.parse(v)));
const boundedString = (v: unknown, max: number): v is string =>
  typeof v === 'string' && v.trim().length > 0 && v.length <= max;
const tagsValid = (v: unknown): v is string[] =>
  Array.isArray(v) && v.length <= 64 && v.every((t) => boundedString(t, 128));
const importanceValid = (v: unknown): v is number =>
  Number.isSafeInteger(v) && (v as number) >= 0 && (v as number) <= 1000;

/** entities are canonical lowercase names — bounded count and length, hostile-federation discipline */
const entitiesValid = (v: unknown): v is string[] =>
  Array.isArray(v) && v.length <= 16 && v.every((e) => typeof e === 'string' && e.length >= 1 && e.length <= 64);

function validateEncryptedBody(p: {
  aad_sha256?: unknown; nonce_b64?: unknown; ciphertext_b64?: unknown; encoding?: unknown;
}): boolean {
  if (!hex64(p.aad_sha256)) return false;
  if (!boundedString(p.nonce_b64, 128)) return false;
  if (!boundedString(p.ciphertext_b64, 8 * 1024 * 1024)) return false;
  return p.encoding === 'utf8';
}

function validateMetadata(p: {
  importance?: unknown; category?: unknown; tags?: unknown; entities?: unknown; valid_from?: unknown; valid_to?: unknown;
}): boolean {
  if (!importanceValid(p.importance)) return false;
  if (!boundedString(p.category, 128)) return false;
  if (!tagsValid(p.tags)) return false;
  if (p.entities !== undefined && !entitiesValid(p.entities)) return false;
  if (!isoOrNull(p.valid_from) || !isoOrNull(p.valid_to)) return false;
  if (
    typeof p.valid_from === 'string' && typeof p.valid_to === 'string' &&
    Date.parse(p.valid_to) < Date.parse(p.valid_from)
  ) return false;
  return true;
}

function validateWriteShape(type: 'mem:write' | 'mem:update') {
  return (payload: MemWritePayload): void => {
    const ok =
      payload.type === type &&
      boundedString(payload.memory_id, 128) &&
      // safe key-tree path component charset (r1-F1): memory_id becomes a filename in the
      // key tree — anything else is a hostile-federation shape, rejected at write time here
      // and quarantined at scan time in the bank (defense in depth, both directions)
      /^[A-Za-z0-9_-]+$/.test(payload.memory_id) &&
      Number.isSafeInteger(payload.revision) && payload.revision >= 1 &&
      (type === 'mem:write'
        ? payload.revision === 1 && payload.supersedes_revision === undefined
        : Number.isSafeInteger(payload.supersedes_revision) &&
          (payload.supersedes_revision as number) === payload.revision - 1) &&
      validateEncryptedBody(payload) &&
      validateMetadata(payload) &&
      (payload.resolves_conflict === undefined || typeof payload.resolves_conflict === 'boolean') &&
      (payload.confirmation_proof === undefined ||
        (typeof payload.confirmation_proof === 'object' && payload.confirmation_proof !== null &&
          typeof (payload.confirmation_proof as { content_sha256?: unknown }).content_sha256 === 'string')) &&
      (payload.source === undefined || boundedString(payload.source, 256)) &&
      (payload.delegation_cert === undefined ||
        (typeof payload.delegation_cert === 'object' && payload.delegation_cert !== null &&
          boundedString((payload.delegation_cert as { delegate_device_id?: unknown }).delegate_device_id, 128) &&
          typeof (payload.delegation_cert as { signature_b64?: unknown }).signature_b64 === 'string'));
    if (!ok) throw new Error(`${type} requires a structurally valid memory payload`);
  };
}

function memControl<T extends MemControlPayload>(
  type: T['type'],
  validate: (payload: never) => void,
): RecordTypeDefinition<T> {
  return {
    domain: 'control',
    type,
    namespace: 'mem',
    contract_version: 'mem.record.1',
    policy: MEM_CONTROL_POLICIES[type],
    // Same durability basis as core/threadpass control types — signed commit-intent proofs,
    // synchronous=FULL sqlite, rename+fsync commit point (POSIX; Windows caveat per core audit).
    tiers: { ...HIGHEST_TIERS },
    validate,
  };
}

const confirmationEvidence = (payload: { confirmation_proof?: import('../core/types.js').ConfirmationProof }) =>
  payload.confirmation_proof ? [payload.confirmation_proof] : [];

export const MEMORY_RECORD_TYPES: readonly RecordTypeDefinition[] = [
  {
    ...memControl<MemWritePayload>(MEM_WRITE, validateWriteShape('mem:write') as never),
    // operator confirmation nonces are single-use — consumed atomically with the commit
    // by the engine's evidence machinery, so a ceremony cannot be reused even at write time
    evidence: confirmationEvidence as never,
  },
  {
    ...memControl<MemUpdatePayload>(MEM_UPDATE, validateWriteShape('mem:update') as never),
    evidence: confirmationEvidence as never,
  },
  memControl<MemForgetPayload>(MEM_FORGET, ((payload: MemForgetPayload): void => {
    const ok =
      payload.type === MEM_FORGET &&
      boundedString(payload.memory_id, 128) &&
      /^[A-Za-z0-9_-]+$/.test(payload.memory_id) &&
      Number.isSafeInteger(payload.forget_up_to_revision) && payload.forget_up_to_revision >= 1 &&
      boundedString(payload.reason, 512) &&
      payload.key_shredded === true &&
      (payload.delegation_cert === undefined ||
        (typeof payload.delegation_cert === 'object' && payload.delegation_cert !== null &&
          boundedString((payload.delegation_cert as { delegate_device_id?: unknown }).delegate_device_id, 128) &&
          typeof (payload.delegation_cert as { signature_b64?: unknown }).signature_b64 === 'string'));
    if (!ok) throw new Error('mem:forget requires a structurally valid forget payload');
  }) as never),
  memControl<MemProjectionPayload>(MEM_PROJECTION, ((payload: MemProjectionPayload): void => {
    const ok =
      payload.type === MEM_PROJECTION &&
      boundedString(payload.projection_id, 128) &&
      /^[A-Za-z0-9_-]+$/.test(payload.projection_id) &&
      Array.isArray(payload.covers) && payload.covers.length > 0 && payload.covers.length <= 4096 &&
      payload.covers.every(
        (c) => boundedString(c?.memory_id, 128) && Number.isSafeInteger(c?.up_to_revision) && c.up_to_revision >= 1,
      ) &&
      validateEncryptedBody(payload) &&
      validateMetadata(payload) &&
      (payload.delegation_cert === undefined ||
        (typeof payload.delegation_cert === 'object' && payload.delegation_cert !== null &&
          boundedString((payload.delegation_cert as { delegate_device_id?: unknown }).delegate_device_id, 128) &&
          typeof (payload.delegation_cert as { signature_b64?: unknown }).signature_b64 === 'string'));
    if (!ok) throw new Error('mem:projection requires a structurally valid projection payload');
  }) as never),
  memControl<MemEndorsePayload>(MEM_ENDORSE, ((payload: MemEndorsePayload): void => {
    const ok =
      payload.type === MEM_ENDORSE &&
      boundedString(payload.cert_id, 128) &&
      boundedString(payload.delegate_device_id, 128) &&
      boundedString(payload.owner_device_id, 128) &&
      boundedString(payload.endorsed_at, 64);
    if (!ok) throw new Error('mem:endorse requires a structurally valid endorsement payload');
  }) as never),
];

export function memoryRegistry(): RecordTypeRegistry {
  return new RecordTypeRegistry([...coreRecordTypes(), ...MEMORY_RECORD_TYPES]);
}

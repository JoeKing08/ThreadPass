/**
 * ThreadPass application-layer vocabulary for concepts that Pure Core carries
 * as opaque strings. Core never interprets these values; they are ThreadPass's
 * business semantics layered on top of the generic kernel primitives.
 */
import type { DispatchRecoveryCapsule } from '../../../../../src/core/types.js';

/** ThreadPass trust classification, carried opaquely in core `trust_tier` fields. */
export type TrustTier =
  | 'human_authority'
  | 'unverified_import'
  | 'untrusted_peer'
  | 'untrusted_observation'
  | 'untrusted_unknown';

/** ThreadPass confirmation purposes, carried opaquely in core `purpose` fields. */
export type ConfirmationPurpose = 'accept_import' | 'authorize_instruction';

/** ThreadPass adoption classification, carried opaquely in core `source_kind` fields. */
export type AdoptedSourceKind = 'unmanaged_external' | 'foreign_canonical';

/**
 * ThreadPass's typed view of the recovery capsule's application payload:
 * the business fields of a dispatch (what the worker is asked to do, where,
 * and what it must return) that Pure Core intentionally does not model.
 */
export interface ThreadPassCapsulePayload {
  task_brief: string;
  source_trust_tier: TrustTier;
  target_workspace_id: string;
  expected_artifacts: string[];
  continuity_level: string;
}

export function writeCapsulePayload(payload: ThreadPassCapsulePayload): Record<string, unknown> {
  return { ...payload };
}

export function readCapsulePayload(capsule: DispatchRecoveryCapsule): ThreadPassCapsulePayload {
  return (capsule.application_payload ?? {}) as unknown as ThreadPassCapsulePayload;
}

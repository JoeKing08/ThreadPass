/**
 * Tier-vs-profile capability validation (baseline 0.1.2.6 pt.7, Gap-3c).
 *
 * A record type's declared degradation tiers are a guarantee consumers may rely on;
 * the hosting profile must be able to DELIVER at least that guarantee. This module
 * is the binding point where registered types meet the profile's physical reality.
 *
 * Under-delivery (declared stronger than the profile can deliver) is evidence fraud
 * and rejected fail-closed. Over-delivery is adjudicated per dimension: attestation
 * and durability:async_buffered over-delivery harm only capacity/performance reasoning
 * and are surfaced explicitly, never silent; durability:ephemeral over-delivery is not
 * over-delivery at all but a breach of volatility — a positive semantic promise — and
 * is rejected at admission.
 */

import type { DegradationTiers } from '../../core/types.js';

/** Strength ordering of what a profile can physically deliver per dimension. */
export const ATTESTATION_DELIVERY_STRENGTH: Record<DegradationTiers['attestation'], number> = {
  none: 0,
  epoch_batch: 1,
  per_record: 2,
};

export const DURABILITY_DELIVERY_STRENGTH: Record<DegradationTiers['durability'], number> = {
  ephemeral: 0,
  async_buffered: 1,
  certified_durable: 2,
};

/**
 * Conflict-evidence delivery strength: preserve_receipt requires the profile to actually
 * retain losing-branch records in the log (no silent compaction or GC of conflict history);
 * deterministic requires nothing of the substrate. Unlike the other dimensions this is a
 * retention property of the profile's log, not arbitration machinery — a profile whose
 * storage drops losing branches cannot deliver preserve_receipt no matter what the type declares.
 */
export const CONFLICT_EVIDENCE_DELIVERY_STRENGTH: Record<DegradationTiers['conflict_evidence'], number> = {
  deterministic: 0,
  preserve_receipt: 1,
};

export interface ProfileTierCapabilities {
  /** Strongest attestation the profile actually provides to every committed record. */
  attestation: DegradationTiers['attestation'];
  /** Strongest durability the profile actually provides to every committed record. */
  durability: DegradationTiers['durability'];
  /**
   * Strongest conflict-evidence retention the profile's log delivers. preserve_receipt means
   * losing-branch records are never silently compacted away; deterministic-only means the
   * profile makes no retention guarantee beyond the winning projection.
   */
  conflict_evidence: DegradationTiers['conflict_evidence'];
}

export interface TierDivergence {
  dimension: 'attestation' | 'durability' | 'conflict_evidence';
  declared: string;
  delivered: string;
}

/**
 * Fail-closed delivery check: throws when a type declares a stronger tier than the
 * profile can deliver — the type's guarantee would be fraudulent evidence.
 * Returns the list of over-delivery divergences (declared weaker than delivered)
 * for explicit surfacing; an empty list means the declaration matches reality.
 */
export function assessTierDelivery(
  typeName: string,
  tiers: DegradationTiers | undefined,
  capabilities: ProfileTierCapabilities,
): TierDivergence[] {
  if (!tiers) return [];
  if (ATTESTATION_DELIVERY_STRENGTH[tiers.attestation] > ATTESTATION_DELIVERY_STRENGTH[capabilities.attestation]) {
    throw new Error(
      `record type ${typeName} declares attestation:${tiers.attestation} but the hosting profile can only deliver attestation:${capabilities.attestation}; ` +
      `the declared guarantee would be evidence fraud and is rejected fail-closed`,
    );
  }
  if (CONFLICT_EVIDENCE_DELIVERY_STRENGTH[tiers.conflict_evidence] > CONFLICT_EVIDENCE_DELIVERY_STRENGTH[capabilities.conflict_evidence]) {
    throw new Error(
      `record type ${typeName} declares conflict_evidence:${tiers.conflict_evidence} but the hosting profile can only deliver conflict_evidence:${capabilities.conflict_evidence}; ` +
      `the declared guarantee would be evidence fraud and is rejected fail-closed`,
    );
  }
  if (DURABILITY_DELIVERY_STRENGTH[tiers.durability] > DURABILITY_DELIVERY_STRENGTH[capabilities.durability]) {
    throw new Error(
      `record type ${typeName} declares durability:${tiers.durability} but the hosting profile can only deliver durability:${capabilities.durability}; ` +
      `the declared guarantee would be evidence fraud and is rejected fail-closed`,
    );
  }
  // durability:ephemeral is not a mere weaker guarantee — vanishing is the tier's
  // positive semantic promise (session keys, transient credentials rely on it).
  // A profile that persists everything cannot honor volatility, so admitting the
  // declaration would silently breach it: rejected, not annotated. By contrast
  // attestation/conflict over-delivery harms nobody's safety semantics — only
  // capacity/performance reasoning — so those divergences are surfaced, not rejected.
  if (tiers.durability === 'ephemeral' && DURABILITY_DELIVERY_STRENGTH[capabilities.durability] > DURABILITY_DELIVERY_STRENGTH.ephemeral) {
    throw new Error(
      `record type ${typeName} declares durability:ephemeral but the hosting profile persists every committed record ` +
      `(delivers durability:${capabilities.durability}); volatility is a positive semantic promise the profile cannot honor — admission rejected`,
    );
  }
  const divergences: TierDivergence[] = [];
  if (ATTESTATION_DELIVERY_STRENGTH[tiers.attestation] < ATTESTATION_DELIVERY_STRENGTH[capabilities.attestation]) {
    divergences.push({ dimension: 'attestation', declared: tiers.attestation, delivered: capabilities.attestation });
  }
  if (tiers.durability === 'async_buffered' && DURABILITY_DELIVERY_STRENGTH[capabilities.durability] > DURABILITY_DELIVERY_STRENGTH.async_buffered) {
    divergences.push({ dimension: 'durability', declared: tiers.durability, delivered: capabilities.durability });
  }
  if (CONFLICT_EVIDENCE_DELIVERY_STRENGTH[tiers.conflict_evidence] < CONFLICT_EVIDENCE_DELIVERY_STRENGTH[capabilities.conflict_evidence]) {
    divergences.push({ dimension: 'conflict_evidence' as TierDivergence['dimension'], declared: tiers.conflict_evidence, delivered: capabilities.conflict_evidence });
  }
  return divergences;
}

/**
 * The Local-Offline profile delivers maximum-strength attestation and durability to
 * every committed record: all records are covered by the signed commit-intent proof
 * at birth (per the attestation-at-birth adjudication) and the commit chain fsyncs
 * the authoritative store before acknowledgement. (On Windows the directory-entry
 * fsync gap documented in acl-and-fs applies — detected by fsck as incomplete,
 * never silent corruption; parity proof is a Gap-3 ledger item.)
 */
export const LOCAL_OFFLINE_TIER_CAPABILITIES: ProfileTierCapabilities = {
  attestation: 'per_record',
  durability: 'certified_durable',
  // the immutable append-only shard log never compacts losing branches away — full retention
  conflict_evidence: 'preserve_receipt',
};


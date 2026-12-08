import type { DegradationTiers } from './types.js';

/**
 * Evidence grade of a record, derived from its type's declared degradation tiers
 * (baseline §0.1.2.6 pt.5). `unknown` applies to legacy types that have not yet
 * backfilled their tier declaration (pt.4 transition clause): consumers must not
 * treat them as highest-tier evidence.
 */
export type EvidenceGrade = 'full' | 'degraded' | 'ephemeral' | 'unknown';

export interface EvidenceAssessment {
  grade: EvidenceGrade;
  /** Human-auditable reasons the grade is below `full`; empty for `full`. */
  reasons: string[];
}

/**
 * Derives the evidence grade. `tiers` undefined means the type never declared its
 * degradation tiers — per the transition clause that is `unknown`, NOT the highest
 * tier, even though the tier defaults apply to behavior.
 */
export function assessEvidence(tiers: DegradationTiers | undefined): EvidenceAssessment {
  if (!tiers) {
    return { grade: 'unknown', reasons: ['degradation tiers not declared (legacy type pending audit backfill)'] };
  }
  if (tiers.durability === 'ephemeral') {
    return { grade: 'ephemeral', reasons: ['durability: ephemeral — no persistent log, record vanishes with the process'] };
  }
  const reasons: string[] = [];
  if (tiers.attestation === 'none') {
    reasons.push('attestation: none — no per-record cryptographic attestation (single trust domain only)');
  } else if (tiers.attestation === 'epoch_batch') {
    reasons.push('attestation: epoch_batch — intermediate states not yet covered by an epoch certificate are non-final');
  }
  if (tiers.durability === 'async_buffered') {
    reasons.push('durability: async_buffered — crash may lose the unflushed window');
  }
  // Defensive: values outside the declared enums can arrive from untyped boundaries even
  // though registration validation rejects them — unrecognized tier values must degrade
  // the grade, never silently pass as full evidence.
  if (tiers.attestation !== undefined && !['per_record', 'epoch_batch', 'none'].includes(tiers.attestation)) {
    reasons.push(`attestation: unrecognized tier ${JSON.stringify(tiers.attestation)}`);
  }
  if (tiers.conflict_evidence !== undefined && !['preserve_receipt', 'deterministic'].includes(tiers.conflict_evidence)) {
    reasons.push(`conflict_evidence: unrecognized tier ${JSON.stringify(tiers.conflict_evidence)}`);
  }
  if (tiers.durability !== undefined && !['certified_durable', 'async_buffered', 'ephemeral'].includes(tiers.durability)) {
    reasons.push(`durability: unrecognized tier ${JSON.stringify(tiers.durability)}`);
  }
  if (tiers.attestation === undefined || tiers.conflict_evidence === undefined || tiers.durability === undefined) {
    reasons.push('incomplete tier declaration (one or more dimensions missing)');
  }
  if (reasons.length === 0) return { grade: 'full', reasons: [] };
  return { grade: 'degraded', reasons };
}

/**
 * §0.1.2.6 pt.5 pollution isolation: certified certificate issuance, escrow deduction
 * and arbitration inputs must not treat low-evidence records as trusted causal
 * dependencies. Returns true when the grade is below `full` (including `unknown`).
 */
export function isLowEvidence(assessment: EvidenceAssessment): boolean {
  return assessment.grade !== 'full';
}

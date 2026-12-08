import { newId } from './canonical.js';
import type { ArbiterPort, ArbitrationRequest } from './ports.js';
import type { ArbitrationCertificate, ConflictReceipt } from './types.js';
import { compareHlc, type HlcTimestamp } from './hlc.js';
import type { EvidenceGrade } from './evidence.js';

/** A fact competing in deterministic arbitration, carrying its HLC timestamp. */
export interface DeterministicFact {
  fact_id: string;
  hlc: HlcTimestamp;
  outcome: string;
  /**
   * Evidence grade of the record this fact was derived from (§0.1.2.6 pt.5 pollution
   * isolation). Absent means the producer supplied no grade — treated as `unknown`,
   * the weakest input, never silently full.
   */
  evidence_grade?: EvidenceGrade;
}

/**
 * Evidence strength ordering for grade-floor comparisons: a certified outcome is only
 * as strong as the weakest fact it is built on. `unknown` is weakest (unevaluable),
 * `ephemeral` above it only in that its weakness is at least evaluated.
 */
const GRADE_STRENGTH: Record<EvidenceGrade, number> = {
  unknown: 0,
  ephemeral: 1,
  degraded: 2,
  full: 3,
};

export function evidenceGradeMeetsFloor(grade: EvidenceGrade, floor: EvidenceGrade): boolean {
  return GRADE_STRENGTH[grade] >= GRADE_STRENGTH[floor];
}

export interface DeterministicEvidence {
  /** Must match the deterministic rule reference declared at type registration. */
  rule_ref: string;
  facts: readonly DeterministicFact[];
}

export const HLC_LWW_RULE_REF = 'core:deterministic-rule:hlc-lww' as const;

/**
 * Deterministic rule arbiter (baseline §0.1.2.1 principle 4, extended in §0.1.2.6 pt.3):
 * resolves conflicts by a pure function of the facts — greatest HLC wins, ties broken
 * by fact id bytes — requiring no external evidence, no leader, and no coordination.
 *
 * The arbiter certifies the request iff the requested outcome is exactly what the rule
 * selects over the evidence facts, and the request's fact set matches the evidence.
 * Anything else yields a ConflictReceipt: the deterministic rule is not a rubber stamp,
 * it is a verification that the claimed outcome is the rule's unique result.
 *
 * Facts carry self-declared HLC wall times with no drift bound: classic LWW timestamp
 * poisoning (a far-future timestamp always wins) is not defended here. That trust is
 * warranted by the tier preconditions of §0.1.2.6 — the deterministic tier is legal only
 * for i_confluent types (outcome-insensitive) or loss-tolerant types (the domain already
 * tolerates the worst loss poisoning can cause). Never reuse this arbiter outside those
 * preconditions.
 */
export class DeterministicRuleArbiter implements ArbiterPort<DeterministicEvidence> {
  readonly kind = 'deterministic_rule' as const;

  constructor(
    private readonly opts: {
      arbiterId: string;
      /** Registry-level rule reference this instance enforces (e.g. HLC_LWW_RULE_REF). */
      ruleRef: string;
      /**
       * §0.1.2.6 pt.5 execution arm: the minimum evidence grade every competing fact
       * must meet for a certificate to be issued. When set, a fact below the floor
       * (or carrying no grade at all) yields a ConflictReceipt — a certified outcome
       * must never silently rest on low-evidence input. When unset the arbiter issues
       * without a floor, which is only appropriate for tiers whose preconditions
       * already guarantee fact provenance.
       *
       * Honesty bound: the grade is self-declared by the fact producer, so the
       * floor's strength never exceeds the trustworthiness of the fact source —
       * inside the tier preconditions' trust domain that is warranted; outside
       * it the floor is not a substitute for provenance verification.
       */
      minFactEvidenceGrade?: EvidenceGrade;
      now: () => string;
    },
  ) {
    if (!opts.ruleRef.trim()) throw new Error('deterministic arbiter ruleRef must be non-empty');
  }

  /** The deterministic winner: greatest HLC; exact HLC equality broken by larger fact id. */
  static selectWinner(facts: readonly DeterministicFact[]): DeterministicFact | undefined {
    let winner: DeterministicFact | undefined;
    for (const fact of facts) {
      if (!winner) {
        winner = fact;
        continue;
      }
      const cmp = compareHlc(fact.hlc, winner.hlc);
      if (cmp > 0 || (cmp === 0 && fact.fact_id > winner.fact_id)) {
        winner = fact;
      }
    }
    return winner;
  }

  arbitrate(req: ArbitrationRequest, evidence: DeterministicEvidence): ArbitrationCertificate | ConflictReceipt {
    const receipt = (reason: string): ConflictReceipt => ({
      kind: 'conflict_receipt',
      receipt_id: newId('crc', 8),
      arbiter_kind: this.kind,
      resource_id: req.resource_id,
      epoch: req.epoch,
      fact_ids: [...req.fact_ids],
      reason,
      issued_at: this.opts.now(),
    });
    if (!evidence || evidence.rule_ref !== this.opts.ruleRef) {
      return receipt('evidence does not carry the declared deterministic rule reference');
    }
    if (!evidence.facts?.length) return receipt('no competing facts supplied');
    for (const fact of evidence.facts) {
      if (!fact.fact_id || !fact.hlc || typeof fact.hlc.wall_ms !== 'number' || typeof fact.hlc.counter !== 'number' || !fact.hlc.node_id) {
        return receipt('fact is missing a well-formed HLC timestamp');
      }
      // NaN/Infinity make compareHlc non-total (NaN !== NaN), which turns winner selection
      // input-order-dependent — the exact non-determinism this arbiter exists to eliminate.
      if (!Number.isFinite(fact.hlc.wall_ms) || !Number.isFinite(fact.hlc.counter)) {
        return receipt('fact carries a non-finite HLC component: non-finite values break the total order the deterministic rule depends on');
      }
      if (this.opts.minFactEvidenceGrade) {
        const grade = fact.evidence_grade ?? 'unknown';
        if (!evidenceGradeMeetsFloor(grade, this.opts.minFactEvidenceGrade)) {
          return receipt(
            `fact ${fact.fact_id} evidence grade ${grade} is below the certified floor ${this.opts.minFactEvidenceGrade}: a certified outcome must not rest on weaker dependency evidence`,
          );
        }
      }
    }
    const evidenceIds = evidence.facts.map((f) => f.fact_id).sort();
    const requestIds = [...req.fact_ids].sort();
    if (evidenceIds.length !== requestIds.length || evidenceIds.some((id, i) => id !== requestIds[i])) {
      return receipt('request fact set does not match the arbitration evidence facts');
    }
    const winner = DeterministicRuleArbiter.selectWinner(evidence.facts);
    if (!winner) return receipt('deterministic rule selected no winner');
    if (winner.outcome !== req.outcome) {
      return receipt('requested outcome is not the deterministic rule result');
    }
    return {
      kind: 'arbitration_certificate',
      certificate_id: newId('acert', 8),
      arbiter_kind: this.kind,
      arbiter_id: this.opts.arbiterId,
      resource_id: req.resource_id,
      epoch: req.epoch,
      fact_ids: [...req.fact_ids],
      outcome: req.outcome,
      content_sha256: req.content_sha256,
      rule_ref: this.opts.ruleRef,
      issued_at: this.opts.now(),
    };
  }
}

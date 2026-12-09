import { newId } from '../../../../../src/core/canonical.js';
import type { ArbiterPort, ArbitrationRequest } from '../../../../../src/core/ports.js';
import type { ArbitrationCertificate, ConfirmationProof, ConflictReceipt } from '../../../../../src/core/types.js';

/**
 * `ArbiterPort` backed by an explicit human `ConfirmationProof` over the request's
 * `content_sha256`. The proof itself is verified by the injected `verify` callback.
 */
export class HumanArbiter implements ArbiterPort<{ proof?: ConfirmationProof }> {
  readonly kind = 'human' as const;

  constructor(
    private readonly opts: {
      arbiterId: string;
      now: () => string;
      verify: (proof: ConfirmationProof, contentSha256: string) => { accepted: boolean; warning?: string };
    },
  ) {}

  arbitrate(
    req: ArbitrationRequest,
    evidence: { proof?: ConfirmationProof },
  ): ArbitrationCertificate | ConflictReceipt {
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
    if (!evidence.proof) return receipt('missing human ConfirmationProof');
    if (evidence.proof.content_sha256 !== req.content_sha256) {
      return receipt('ConfirmationProof does not cover this arbitration request');
    }
    const v = this.opts.verify(evidence.proof, req.content_sha256);
    if (!v.accepted) return receipt(v.warning ?? 'ConfirmationProof rejected (not human_authority)');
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
      proof_nonce: evidence.proof.nonce,
      issued_at: this.opts.now(),
    };
  }
}

export function isArbitrationCertificate(
  x: ArbitrationCertificate | ConflictReceipt,
): x is ArbitrationCertificate {
  return x.kind === 'arbitration_certificate';
}

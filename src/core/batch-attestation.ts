import { canonicalJson, canonicalSha256, sha256Hex } from './canonical.js';

/**
 * Pure Core batch attestation machinery — the `epoch_batch` tier's building block
 * (baseline §0.1.2.2 proof amortization, §0.1.2.6 attestation dimension).
 *
 * Per spec hard boundaries: Core never perceives micro-states; single-trust-domain local ordering
 * is valid only inside that domain; cross-domain visibility requires a checkpoint certificate;
 * uncovered intermediate states are never recoverable facts. This module implements the Hot Path
 * Sequencer, Batch Proof Builder, Checkpoint emission, Release Barrier verification, and honest
 * tail-loss recovery semantics. It carries no application vocabulary — applications bind their own
 * resource scopes and register their own checkpoint record types.
 *
 * This machinery is profile-agnostic: it was hoisted out of the Low-Latency Directory
 * profile because batch attestation is a charter-level (cross-profile) concept — any
 * profile implementing the `epoch_batch` attestation tier builds on these primitives.
 * The algorithm identifier is core-namespaced; no profile or application owns it.
 */

export const BATCH_PROOF_ALGORITHM = 'core.batchproof.sha256-binary-merkle.1';

export interface MicroTransition {
  tick: number;
  state_root_sha256: string;
  /**
   * Engine record ids written at this tick (sorted, unique). They enter the leaf hash,
   * so the merkle root cryptographically binds exactly which records this batch covers —
   * certificate coverage is then derivable from the proof itself rather than issuer-asserted
   * (xiaob 5r-r4 probe: caller-supplied coverage lists were unverifiable inflation surface).
   */
  record_ids?: readonly string[];
}

export interface BatchProofBlob {
  algorithm: typeof BATCH_PROOF_ALGORITHM;
  trust_domain_id: string;
  resource_scope: string;
  start_tick: number;
  end_tick: number;
  transition_sha256s: string[];
  merkle_nodes: string[];
  state_root_sha256: string;
  /**
   * Plaintext transitions (including record_ids) — required for audit: leaf hashes alone
   * cannot disclose which records the batch binds, so consumers could never cross-check
   * certificate coverage against proof content. Each leaf in transition_sha256s must
   * recompute as the canonical hash of the transition at the same index.
   */
  transitions: MicroTransition[];
  /** Sorted union of all transition record_ids — the exact coverage this proof binds. */
  covered_record_ids: string[];
}

function assertSha256(value: unknown, name: string): asserts value is string {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) {
    throw new Error(`${name} must be lowercase sha256 hex`);
  }
}

function merkleRoot(leaves: readonly string[]): { root: string; nodes: string[] } {
  if (leaves.length === 0) throw new Error('cannot build a batch proof over zero transitions');
  const nodes: string[] = [];
  let level = [...leaves];
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : level[i];
      const parent = sha256Hex(`${left}${right}`);
      nodes.push(parent);
      next.push(parent);
    }
    level = next;
  }
  return { root: level[0], nodes };
}

export interface InclusionProof {
  algorithm: typeof BATCH_PROOF_ALGORITHM;
  tick: number;
  leaf_index: number;
  leaf_sha256: string;
  /** sibling hashes bottom-up; position tells which side the sibling sat on */
  path: Array<{ position: 'left' | 'right'; sha256: string }>;
  leaf_count: number;
}

/**
 * Builds a single-transition inclusion proof for the leaf at `leafIndex` (0-based position within the
 * blob's transition list, which is strictly tick-ordered). The tick is carried for the
 * verifier's convenience but the cryptographic binding is leaf-position + leaf hash.
 */
export function buildInclusionProof(blob: BatchProofBlob, leafIndex: number, tick: number): InclusionProof {
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= blob.transition_sha256s.length) {
    throw new Error(`leaf index ${leafIndex} out of range`);
  }
  const leaves = blob.transition_sha256s;
  const path: Array<{ position: 'left' | 'right'; sha256: string }> = [];
  // replay the same pairing schedule as merkleRoot: odd nodes pair with themselves
  let level: Array<{ index: number; hash: string }> = leaves.map((hash, index) => ({ index, hash }));
  let cursor = leafIndex;
  while (level.length > 1) {
    const isRightChild = cursor % 2 === 1;
    const siblingPos = isRightChild ? cursor - 1 : (cursor + 1 < level.length ? cursor + 1 : cursor);
    const sibling = level[siblingPos]!;
    path.push({ position: isRightChild ? 'left' : 'right', sha256: sibling.hash });
    const next: Array<{ index: number; hash: string }> = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = i + 1 < level.length ? level[i + 1]! : left;
      next.push({ index: i / 2, hash: sha256Hex(`${left.hash}${right.hash}`) });
    }
    cursor = Math.floor(cursor / 2);
    level = next;
  }
  return {
    algorithm: BATCH_PROOF_ALGORITHM,
    tick,
    leaf_index: leafIndex,
    leaf_sha256: leaves[leafIndex]!,
    path,
    leaf_count: leaves.length,
  };
}

export interface InclusionProofVerification {
  ok: boolean;
  reason?: string;
}

/**
 * Shared path-folding core of inclusion proof verification: folds a leaf hash through
 * the sibling path, enforcing position consistency against the leaf index at every level.
 * This is the cryptographic heart of both single-transition verification (where the leaf
 * is recomputed from transition content) and whole-blob deep verification (where only
 * leaf hashes are available). Returns the folded root or a failure reason.
 */
function foldInclusionPath(
  leafSha256: string,
  leafIndex: number,
  path: Array<{ position: 'left' | 'right'; sha256: string }>,
): { ok: true; root: string } | { ok: false; reason: string } {
  let acc = leafSha256;
  let cursor = leafIndex;
  for (const step of path) {
    const isRightChild = cursor % 2 === 1;
    if ((step.position === 'left') !== isRightChild) {
      return { ok: false, reason: `proof path position inconsistency at level for index ${cursor}` };
    }
    acc = isRightChild ? sha256Hex(`${step.sha256}${acc}`) : sha256Hex(`${acc}${step.sha256}`);
    cursor = Math.floor(cursor / 2);
  }
  return { ok: true, root: acc };
}

/**
 * Verifies a single-transition inclusion proof against a checkpoint artifact root —
 * the verifier needs only the artifact's state_root_sha256, not the blob. The leaf
 * hash is recomputed from the claimed transition so a proof carrying a mismatched
 * tick/root pair fails closed.
 */
export function verifyInclusionProof(
  proof: InclusionProof,
  transition: { tick: number; state_root_sha256: string; record_ids?: readonly string[] },
  expectedRootSha256: string,
): InclusionProofVerification {
  if (proof.algorithm !== BATCH_PROOF_ALGORITHM) {
    return { ok: false, reason: `unsupported proof algorithm: ${proof.algorithm}` };
  }
  if (proof.tick !== transition.tick) {
    return { ok: false, reason: `proof tick ${proof.tick} does not match transition tick ${transition.tick}` };
  }
  const leaf = canonicalSha256({ tick: transition.tick, state_root_sha256: transition.state_root_sha256, record_ids: [...(transition.record_ids ?? [])].sort() });
  if (leaf !== proof.leaf_sha256) {
    return { ok: false, reason: 'proof leaf hash does not match the recomputed transition hash' };
  }
  const folded = foldInclusionPath(proof.leaf_sha256, proof.leaf_index, proof.path);
  if (!folded.ok) return { ok: false, reason: folded.reason };
  if (folded.root !== expectedRootSha256) {
    return { ok: false, reason: 'inclusion proof does not resolve to the checkpoint root' };
  }
  return { ok: true };
}

/**
 * Deep consistency verification of a batch proof blob — the fsck-grade audit pass.
 * Beyond verifyBatchProofBlob's root recomputation this pass:
 *  1. reads `merkle_nodes` and requires them to equal the recomputed tree level-for-level
 *     exactly (a blob carrying forged or truncated nodes is not a faithful audit trail);
 *  2. rebuilds the inclusion proof of every leaf through buildInclusionProof and folds it
 *     through the same path-folding core as verifyInclusionProof, requiring resolution to
 *     the blob root — the production execution of the inclusion-proof machinery over
 *     leaf hashes. (Single-transition verifyInclusionProof additionally re-binds the leaf
 *     to transition content, which only a consumer holding the transition can perform.)
 * Self-consistency only: the tick content of transitions is not stored in the blob, so
 * per-transition content binding remains the light-verifier-side check.
 */
export function verifyProofBlobDeep(blobBytes: Uint8Array): { ok: boolean; reason?: string } {
  let blob: BatchProofBlob;
  try {
    blob = JSON.parse(new TextDecoder().decode(blobBytes)) as BatchProofBlob;
  } catch {
    return { ok: false, reason: 'proof blob is not parseable' };
  }
  if (blob.algorithm !== BATCH_PROOF_ALGORITHM) {
    return { ok: false, reason: `unsupported proof algorithm ${String(blob.algorithm)}` };
  }
  if (!Array.isArray(blob.transition_sha256s) || blob.transition_sha256s.length === 0) {
    return { ok: false, reason: 'proof blob covers zero transitions' };
  }
  if (blob.transition_sha256s.some((h) => typeof h !== 'string' || !/^[0-9a-f]{64}$/.test(h))) {
    return { ok: false, reason: 'proof blob carries a malformed leaf hash' };
  }
  const recomputed = merkleRoot(blob.transition_sha256s);
  if (recomputed.root !== blob.state_root_sha256) {
    return { ok: false, reason: 'merkle root does not recompute' };
  }
  if (!Array.isArray(blob.merkle_nodes) || blob.merkle_nodes.length !== recomputed.nodes.length
    || blob.merkle_nodes.some((n, i) => n !== recomputed.nodes[i])) {
    return { ok: false, reason: 'stored merkle_nodes diverge from the recomputed tree — the audit trail is not faithful' };
  }
  for (let i = 0; i < blob.transition_sha256s.length; i++) {
    const proof = buildInclusionProof(blob, i, blob.start_tick);
    const folded = foldInclusionPath(proof.leaf_sha256, proof.leaf_index, proof.path);
    if (!folded.ok || folded.root !== blob.state_root_sha256) {
      return { ok: false, reason: `inclusion proof fold for leaf ${i} does not resolve to the blob root` };
    }
  }
  // Coverage binding (xiaob 5r-r4): the plaintext transitions must recompute to exactly the
  // leaf hashes they claim, and covered_record_ids must be exactly the union of transition
  // record ids — otherwise a certificate's coverage claim is unverifiable issuer assertion
  // and consumers cannot cross-check it against proof content.
  if (!Array.isArray(blob.transitions) || blob.transitions.length !== blob.transition_sha256s.length) {
    return { ok: false, reason: 'proof blob plaintext transitions missing or length-mismatched against leaves' };
  }
  for (let i = 0; i < blob.transitions.length; i++) {
    const t = blob.transitions[i]!;
    if (!Number.isSafeInteger(t.tick) || typeof t.state_root_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(t.state_root_sha256)
      || (t.record_ids !== undefined && (!Array.isArray(t.record_ids) || t.record_ids.some((id) => typeof id !== 'string' || !id.trim())))) {
      return { ok: false, reason: `plaintext transition ${i} malformed` };
    }
    const leafHash = canonicalSha256({ tick: t.tick, state_root_sha256: t.state_root_sha256, record_ids: [...(t.record_ids ?? [])].sort() });
    if (leafHash !== blob.transition_sha256s[i]) {
      return { ok: false, reason: `plaintext transition ${i} does not recompute to its leaf hash — coverage content is not bound to the proof` };
    }
  }
  // xiaoc series-2 round-1: tick structure binding. Pre-fix the transitions' tick content
  // was never validated against anything — start_tick/end_tick were decorative claims, and
  // worse: the duplicate-pairing schedule (odd nodes pair with themselves) collides the
  // merkle root of any batch with the batch-plus-a-copy-of-its-final-leaf, so the root did
  // NOT commit to the transition set — a malicious sequencer could equivocate coverage to
  // different verifiers under one root, and cross-domain trust in proofs is the entire
  // reason this machinery exists. Strictly-increasing ticks make duplicate leaves impossible
  // (distinct ticks => distinct leaf hashes), which collapses the practical collision class
  // without an algorithm-version change or compatibility break; the endpoint bindings make
  // the range claim auditable against leaf content. Honest construction already satisfies
  // every clause (sequencer record() enforces strict increase; sealPending derives the
  // endpoints from the first/last transition), so this is validation-only hardening.
  if (!Number.isSafeInteger(blob.start_tick) || !Number.isSafeInteger(blob.end_tick) || blob.end_tick < blob.start_tick) {
    return { ok: false, reason: 'batch tick range malformed' };
  }
  for (let i = 0; i < blob.transitions.length; i++) {
    const t = blob.transitions[i]!;
    if (i > 0 && t.tick <= blob.transitions[i - 1]!.tick) {
      return { ok: false, reason: `transition ${i} tick ${t.tick} does not strictly increase — duplicate-pairing collision defense` };
    }
  }
  if (blob.transitions[0]!.tick !== blob.start_tick) {
    return { ok: false, reason: `batch start_tick ${blob.start_tick} does not match the first transition tick ${blob.transitions[0]!.tick} — range claims must bind leaf content` };
  }
  if (blob.transitions[blob.transitions.length - 1]!.tick !== blob.end_tick) {
    return { ok: false, reason: `batch end_tick ${blob.end_tick} does not match the last transition tick ${blob.transitions[blob.transitions.length - 1]!.tick} — range claims must bind leaf content` };
  }
  const union = [...new Set(blob.transitions.flatMap((t) => t.record_ids ?? []))].sort();
  if (!Array.isArray(blob.covered_record_ids) || blob.covered_record_ids.length !== union.length
    || blob.covered_record_ids.some((id, i) => id !== union[i])) {
    return { ok: false, reason: 'covered_record_ids diverge from the transition-bound union — the coverage claim is inflated or malformed' };
  }
  return { ok: true };
}

/**
 * Hot Path Sequencer: total ordering of micro-states inside exactly one trust domain.
 * It never claims cross-domain consensus; ordering is a local optimization of fact production.
 */
export class HotPathSequencer {
  private lastTick = -1;
  private pending: MicroTransition[] = [];
  private checkpointedTick = -1;

  constructor(
    public readonly trust_domain_id: string,
    public readonly resource_scope: string,
  ) {
    if (!trust_domain_id.trim() || !resource_scope.trim()) {
      throw new Error('trust_domain_id and resource_scope are required');
    }
  }

  /** Records one micro-state. Ticks must strictly increase within the domain; anything else is a sequencing fault. */
  record(tick: number, stateRootSha256: string, recordIds: readonly string[] = []): void {
    if (!Number.isSafeInteger(tick) || tick < 0) throw new Error('tick must be a non-negative safe integer');
    assertSha256(stateRootSha256, 'state_root_sha256');
    if (tick <= this.lastTick) {
      throw new Error(`hot path sequencing fault in ${this.trust_domain_id}: tick ${tick} does not strictly follow ${this.lastTick}`);
    }
    if (recordIds.some((id) => typeof id !== 'string' || !id.trim())) {
      throw new Error('record ids must be non-empty strings');
    }
    this.lastTick = tick;
    this.pending.push({ tick, state_root_sha256: stateRootSha256, record_ids: [...new Set(recordIds)].sort() });
  }

  /** Transitions since the last checkpoint, in order. */
  pendingTransitions(): readonly MicroTransition[] {
    return this.pending;
  }

  /**
   * Computes the checkpoint range over the current pending transitions WITHOUT consuming
   * them. A destructive seal would make persistence failure silent: the transitions would
   * be gone from the sequencer yet never checkpointed — neither recoverable nor reportable
   * as tail loss, the exact silent-gap semantics this machinery exists to forbid. The seal
   * is only consumed by acknowledgeCheckpoint once the checkpoint artifact is durably
   * persisted. Recording may continue while a seal is outstanding; the new transitions
   * simply form the next range. Returns null when empty.
   */
  sealPending(): { start_tick: number; end_tick: number; transitions: MicroTransition[] } | null {
    if (this.pending.length === 0) return null;
    const transitions = [...this.pending];
    return {
      start_tick: transitions[0].tick,
      end_tick: transitions[transitions.length - 1].tick,
      transitions,
    };
  }

  /**
   * Consumes the pending prefix through `endTick` after the checkpoint artifact covering it
   * has been durably persisted. The end tick must match the current pending range exactly —
   * acknowledging a partial or stale seal would strand transitions outside any checkpoint.
   */
  acknowledgeCheckpoint(endTick: number): void {
    if (endTick < this.checkpointedTick) {
      throw new Error(
        `checkpoint acknowledgment end_tick ${endTick} is below the already-acknowledged waterline ${this.checkpointedTick}: stale acknowledgments are rejected`,
      );
    }
    const idx = this.pending.findIndex((t) => t.tick === endTick);
    if (idx === -1) {
      throw new Error(
        `checkpoint acknowledgment end_tick ${endTick} is not a tick boundary in the pending range: ` +
        'persist the artifact for exactly the sealed range before acknowledging — partial or fabricated acknowledgments are rejected',
      );
    }
    // Consume the prefix through endTick. Recording may have continued while the artifact
    // was being persisted — that overlap is the entire reason this machinery exists (stopping
    // the hot path for persistence would defeat it), so trailing transitions simply form the
    // next range rather than invalidating the acknowledgment (xiaob review r3 probe).
    this.checkpointedTick = endTick;
    this.pending = this.pending.slice(idx + 1);
  }

  /**
   * Crash semantics: un-checkpointed tail states are honestly lost — including any sealed but
   * unacknowledged range, which was never durable. Returns the count of dropped micro-states
   * so callers can record the loss explicitly instead of silently continuing.
   */
  crashDropUncheckpointedTail(): { dropped: number; resumed_from_tick: number } {
    const dropped = this.pending.length;
    this.pending = [];
    // The dropped tail never became a recoverable fact, so resuming must rewind the
    // high-water mark to the last checkpoint: re-producer ticks below the crash
    // waterline are regeneration, not forks. Without this rewind the sequencer
    // rejects the only coherent recovery path as a sequencing fault (xiaoc review
    // r1 probe) — or worse, invites continuing past lost intermediate states.
    this.lastTick = this.checkpointedTick;
    return { dropped, resumed_from_tick: this.checkpointedTick };
  }

  /**
   * Resumes a fresh sequencer from the latest committed checkpoint tick — the production
   * open-path equivalent of crash recovery (hot-path session wiring). Any transitions
   * produced but never checkpointed before the previous process ended were never
   * recoverable facts by design, so nothing is dropped here; the waterlines simply
   * move to the committed checkpoint, making re-recording at or below it a sequencing
   * fault and regeneration above it legal. Rejects resumption on a sequencer that has
   * already recorded or checkpointed anything — resuming mid-production would fork.
   */
  resumeFromCommittedCheckpoint(committedEndTick: number): void {
    if (!Number.isSafeInteger(committedEndTick) || committedEndTick < 0) {
      throw new Error('committed checkpoint tick must be a non-negative safe integer');
    }
    if (this.lastTick !== -1 || this.checkpointedTick !== -1 || this.pending.length !== 0) {
      throw new Error('cannot resume a sequencer that has already produced or checkpointed transitions');
    }
    this.lastTick = committedEndTick;
    this.checkpointedTick = committedEndTick;
  }

  get lastCheckpointedTick(): number {
    return this.checkpointedTick;
  }
}

export interface CheckpointArtifact {
  resource_scope: string;
  trust_domain_id: string;
  start_tick: number;
  end_tick: number;
  state_root_sha256: string;
  proof_blob_ref: string;
  proof_blob_bytes: Uint8Array;
  batch_id: string;
  proof_algorithm: typeof BATCH_PROOF_ALGORITHM;
}

/** Builds the batch proof blob and checkpoint artifact for a sealed tick range. */
export function buildCheckpointArtifact(params: {
  trust_domain_id: string;
  resource_scope: string;
  start_tick: number;
  end_tick: number;
  transitions: readonly MicroTransition[];
}): CheckpointArtifact {
  if (!Number.isSafeInteger(params.start_tick) || !Number.isSafeInteger(params.end_tick) || params.end_tick < params.start_tick) {
    throw new Error('invalid tick range');
  }
  if (params.transitions.length === 0) throw new Error('cannot checkpoint an empty transition set');
  // The artifact claims coverage of [start_tick, end_tick]: without binding the transitions
  // to that claim the builder emits internally consistent garbage — a proof for ticks 7,2
  // inside a [1,3] checkpoint verifies fine and corrupts tail-loss recovery accounting.
  // Sparse ticks are legal (micro-states need not exist at every tick); disorder, endpoints
  // mismatch, and out-of-range content are not.
  for (let i = 0; i < params.transitions.length; i++) {
    const t = params.transitions[i]!;
    if (i > 0 && t.tick <= params.transitions[i - 1]!.tick) {
      throw new Error(`transitions must be strictly increasing in tick order: tick ${t.tick} follows ${params.transitions[i - 1]!.tick}`);
    }
    if (t.tick < params.start_tick || t.tick > params.end_tick) {
      throw new Error(`transition tick ${t.tick} lies outside the claimed range [${params.start_tick}, ${params.end_tick}]`);
    }
  }
  if (params.transitions[0]!.tick !== params.start_tick || params.transitions[params.transitions.length - 1]!.tick !== params.end_tick) {
    throw new Error('transition endpoints must match the claimed start_tick and end_tick exactly');
  }
  const hashTransition = (t: MicroTransition) =>
    canonicalSha256({ tick: t.tick, state_root_sha256: t.state_root_sha256, record_ids: [...(t.record_ids ?? [])].sort() });
  const transitionHashes = params.transitions.map(hashTransition);
  const { root, nodes } = merkleRoot(transitionHashes);
  const covered = [...new Set(params.transitions.flatMap((t) => t.record_ids ?? []))].sort();
  const blob: BatchProofBlob = {
    algorithm: BATCH_PROOF_ALGORITHM,
    trust_domain_id: params.trust_domain_id,
    resource_scope: params.resource_scope,
    start_tick: params.start_tick,
    end_tick: params.end_tick,
    transition_sha256s: transitionHashes,
    merkle_nodes: nodes,
    state_root_sha256: root,
    transitions: params.transitions.map((t) => ({ tick: t.tick, state_root_sha256: t.state_root_sha256, record_ids: [...(t.record_ids ?? [])].sort() })),
    covered_record_ids: covered,
  };
  const blobBytes = new TextEncoder().encode(canonicalJson(blob));
  return {
    resource_scope: params.resource_scope,
    trust_domain_id: params.trust_domain_id,
    start_tick: params.start_tick,
    end_tick: params.end_tick,
    state_root_sha256: root,
    proof_blob_ref: sha256Hex(blobBytes),
    proof_blob_bytes: blobBytes,
    batch_id: `batch_${params.resource_scope}_${params.start_tick}_${params.end_tick}`,
    proof_algorithm: BATCH_PROOF_ALGORITHM,
  };
}

export type ProofVerification =
  | { ok: true; state_root_sha256: string; end_tick: number }
  | { ok: false; reason: string };

/** Verifies a proof blob against the claimed checkpoint fact. Unknown algorithms fail closed. */
export function verifyBatchProofBlob(blobBytes: Uint8Array, expected: {
  trust_domain_id: string;
  resource_scope: string;
  start_tick: number;
  end_tick: number;
  state_root_sha256: string;
}): ProofVerification {
  let blob: BatchProofBlob;
  try {
    blob = JSON.parse(new TextDecoder().decode(blobBytes)) as BatchProofBlob;
  } catch {
    return { ok: false, reason: 'proof blob is not parseable' };
  }
  if (blob.algorithm !== BATCH_PROOF_ALGORITHM) {
    return { ok: false, reason: `unsupported proof algorithm ${String(blob.algorithm)}` };
  }
  if (blob.trust_domain_id !== expected.trust_domain_id) {
    return { ok: false, reason: `proof trust domain ${String(blob.trust_domain_id)} does not match expected ${expected.trust_domain_id}` };
  }
  if (blob.resource_scope !== expected.resource_scope) return { ok: false, reason: 'resource scope mismatch' };
  if (blob.start_tick !== expected.start_tick || blob.end_tick !== expected.end_tick) {
    return { ok: false, reason: 'tick range mismatch' };
  }
  if (!Array.isArray(blob.transition_sha256s) || blob.transition_sha256s.length === 0) {
    return { ok: false, reason: 'proof blob covers zero transitions' };
  }
  if (!Array.isArray(blob.transitions) || !Array.isArray(blob.covered_record_ids)) {
    return { ok: false, reason: 'proof blob missing plaintext transitions or coverage binding' };
  }
  const recomputed = merkleRoot(blob.transition_sha256s).root;
  if (recomputed !== blob.state_root_sha256) return { ok: false, reason: 'merkle root does not recompute' };
  if (blob.state_root_sha256 !== expected.state_root_sha256) return { ok: false, reason: 'state root mismatch with checkpoint fact' };
  return { ok: true, state_root_sha256: blob.state_root_sha256, end_tick: blob.end_tick };
}

/**
 * Release barrier: cross-domain consumers (reads, recovery, external effects) may consume a
 * checkpoint only when the certificate fact and the full dependency closure are present and the
 * proof verifies. Anything less is explicitly not a recoverable fact.
 */
export function releaseBarrierCheck(params: {
  checkpoint_present: boolean;
  proof_blob_bytes: Uint8Array | null;
  trust_domain_id: string;
  resource_scope: string;
  start_tick: number;
  end_tick: number;
  state_root_sha256: string;
}): { release: true } | { release: false; reason: string } {
  if (!params.checkpoint_present) return { release: false, reason: 'checkpoint fact is not certified/present' };
  if (!params.proof_blob_bytes) return { release: false, reason: 'proof blob missing: dependency closure is broken' };
  const verification = verifyBatchProofBlob(params.proof_blob_bytes, {
    trust_domain_id: params.trust_domain_id,
    resource_scope: params.resource_scope,
    start_tick: params.start_tick,
    end_tick: params.end_tick,
    state_root_sha256: params.state_root_sha256,
  });
  if (!verification.ok) return { release: false, reason: verification.reason };
  return { release: true };
}

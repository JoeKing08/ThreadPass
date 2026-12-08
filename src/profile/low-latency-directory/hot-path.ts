/**
 * Low-Latency Directory Profile hot-path machinery.
 *
 * The machinery itself lives in Pure Core (`core/batch-attestation.ts`) — batch
 * attestation is the charter-level `epoch_batch` building block, not profile-specific
 * logic (baseline §0.1.2.2 / §0.1.2.6). This module re-exports it so the profile's
 * import surface stays stable; the wire algorithm identifier is the core-namespaced
 * `core.batchproof.sha256-binary-merkle.1`.
 */
export {
  BATCH_PROOF_ALGORITHM,
  buildCheckpointArtifact,
  HotPathSequencer,
  releaseBarrierCheck,
  verifyBatchProofBlob,
} from '../../core/batch-attestation.js';
export type {
  BatchProofBlob,
  CheckpointArtifact,
  MicroTransition,
  ProofVerification,
} from '../../core/batch-attestation.js';

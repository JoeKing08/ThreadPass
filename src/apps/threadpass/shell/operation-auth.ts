import { canonicalJson } from '../../../core/canonical.js';

/**
 * Canonical, human-reviewable operation authorization object.
 * The signed ConfirmationProof binds this exact normalized JSON text, not merely a boolean flag.
 */
export function renderOperationAuthorization(payload: Record<string, unknown>): string {
  return canonicalJson({
    operation_authorization: true,
    ...payload,
  });
}

/** Deterministic authorization encoding of a dispatch brief's FULL semantics.
 * The signed proof must bind text + workspace + permission boundary + expected artifacts + grant
 * + explicit worker/session/account/host routing identity, so post-signing tampering with security
 * or routing fields breaks the hash. Encoding must be reproducible byte-identically in the browser shell:
 * sorted arrays, canonicalJson key order. */
export function canonicalDispatchBriefText(brief: {
  taskBrief: string;
  workerStreamId?: string;
  workspaceDir?: string;
  permissionBoundary?: string[];
  expectedArtifacts?: string[];
  grantId?: string;
  sessionBeacon?: string;
  accountScope?: string;
  transcriptFilePath?: string;
  machineHostname?: string;
  machineFingerprint?: string;
  cloudProvider?: string;
  remoteUri?: string;
  hostSessionId?: string;
}): string {
  return canonicalJson({
    dispatch_brief_authorization: true,
    task_brief: brief.taskBrief,
    worker_stream_id: brief.workerStreamId ?? '',
    workspace_dir: brief.workspaceDir ?? '',
    permission_boundary: brief.permissionBoundary === undefined ? null : [...brief.permissionBoundary].sort(),
    expected_artifacts: brief.expectedArtifacts === undefined ? null : [...brief.expectedArtifacts].sort(),
    grant_id: brief.grantId ?? '',
    session_beacon: brief.sessionBeacon ?? '',
    account_scope: brief.accountScope ?? '',
    transcript_file_path: brief.transcriptFilePath ?? '',
    machine_hostname: brief.machineHostname ?? '',
    machine_fingerprint: brief.machineFingerprint ?? '',
    cloud_provider: brief.cloudProvider ?? '',
    remote_uri: brief.remoteUri ?? '',
    host_session_id: brief.hostSessionId ?? '',
  });
}

export interface OperationAuthorizationDescription {
  authorization_text: string;
  content_sha256: string;
}

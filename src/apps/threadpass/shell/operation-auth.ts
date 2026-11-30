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

export interface OperationAuthorizationDescription {
  authorization_text: string;
  content_sha256: string;
}

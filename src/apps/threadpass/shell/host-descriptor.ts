export interface HostDescriptor {
  descriptor_version: 'threadpass.hostdesc.1';
  descriptor_id: string;
  identity: {
    host_kind: 'cli' | 'desktop_ide' | 'web_chat' | 'cloud_sandbox' | 'other';
    product: string;
    product_version?: string;
    version_fingerprint_sha256?: string;
    runtime?: string;
  };
  source_capabilities: Array<{
    kind: 'manual_paste' | 'transcript_file_scan' | 'account_export_slice' | 'passive_harvest' | 'sqlite_readonly_copy' | 'framework_hook';
    confidence: 'exact' | 'estimated' | 'unverified';
    constraints?: Record<string, string | number | boolean>;
  }>;
  target_capabilities: {
    manual_prompt_paste: boolean;
    attachment_upload: boolean;
    max_chars_per_turn?: number;
    max_attachment_bytes?: number;
    native_write?: {
      supported: boolean;
      requires_host_version_fingerprint: boolean;
      requires_lock_probe: boolean;
      adapter_contract_version?: string;
    };
  };
  budget_profile: {
    effective_context_budget: number;
    per_turn_input_limit: number;
    budget_confidence: 'exact' | 'estimated' | 'heuristic';
  };
  isolation_lock_profile: {
    machine_scope: 'local' | 'remote' | 'cloud' | 'unknown';
    host_lock_kind: 'none' | 'file_lock' | 'sqlite_writer' | 'process_exclusive' | 'unknown';
    safe_while_host_running: boolean;
    filesystem_visibility: 'local' | 'shared_mount' | 'none' | 'unknown';
  };
  metadata: {
    source: 'bundled_adapter' | 'operator_config' | 'host_self_report' | 'model_report';
    observed_at: string;
    adapter_version: string;
    probe_max_age_ms?: number;
  };
}

export interface HostDynamicProbe {
  version_fingerprint_matches?: boolean;
  lock_clear?: boolean;
  paths_contained?: boolean;
  probe_age_ms?: number;
  backup_writable?: boolean;
  rollback_available?: boolean;
  operator_authorized?: boolean;
  envelope_chars?: number;
  attachment_bytes?: number;
}

export interface HostRouteDecision {
  source_route: 'manual_paste' | 'passive_harvest' | 'account_export_slice' | 'unavailable';
  target_route: 'manual_prompt' | 'manual_attachment' | 'native_write_candidate';
  reasons: string[];
}

const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/;
const HOST_KINDS = new Set(['cli', 'desktop_ide', 'web_chat', 'cloud_sandbox', 'other']);
const SOURCE_KINDS = new Set(['manual_paste', 'transcript_file_scan', 'account_export_slice', 'passive_harvest', 'sqlite_readonly_copy', 'framework_hook']);
const CONFIDENCE = new Set(['exact', 'estimated', 'unverified']);
const BUDGET_CONFIDENCE = new Set(['exact', 'estimated', 'heuristic']);
const MACHINE_SCOPE = new Set(['local', 'remote', 'cloud', 'unknown']);
const LOCK_KIND = new Set(['none', 'file_lock', 'sqlite_writer', 'process_exclusive', 'unknown']);
const FS_VISIBILITY = new Set(['local', 'shared_mount', 'none', 'unknown']);
const METADATA_SOURCE = new Set(['bundled_adapter', 'operator_config', 'host_self_report', 'model_report']);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function hasUnsafeString(value: unknown, depth = 0): boolean {
  if (typeof value === 'string') return CONTROL_RE.test(value);
  if (depth > 8) return true;
  if (Array.isArray(value)) return value.some((item) => hasUnsafeString(item, depth + 1));
  if (isPlainObject(value)) {
    if (Object.keys(value).length > 64) return true;
    return Object.entries(value).some(([key, item]) => CONTROL_RE.test(key) || hasUnsafeString(item, depth + 1));
  }
  return false;
}

function validPositiveInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

function validOptionalPositiveInt(value: unknown): boolean {
  return value === undefined || validPositiveInt(value);
}

function validConstraints(value: unknown): boolean {
  if (value === undefined) return true;
  if (!isPlainObject(value) || Object.keys(value).length > 32) return false;
  return Object.values(value).every((item) =>
    (typeof item === 'string' && item.length <= 512) ||
    (typeof item === 'number' && Number.isFinite(item)) ||
    typeof item === 'boolean',
  );
}

/** Validates a declared host descriptor. Validation never turns the declaration into a security proof. */
export function validateHostDescriptor(input: unknown): { valid: true; descriptor: HostDescriptor } | { valid: false; reasons: string[] } {
  const reasons: string[] = [];
  const fail = (reason: string) => reasons.push(reason);
  if (!isPlainObject(input)) return { valid: false, reasons: ['descriptor must be an object'] };
  const d = input as Partial<HostDescriptor>;
  if (d.descriptor_version !== 'threadpass.hostdesc.1') fail('unsupported descriptor_version');
  if (typeof d.descriptor_id !== 'string' || !d.descriptor_id.trim()) fail('descriptor_id required');
  if (!isPlainObject(d.identity)) fail('identity required');
  else {
    if (!HOST_KINDS.has(d.identity.host_kind ?? '')) fail('identity.host_kind invalid');
    if (typeof d.identity.product !== 'string' || !d.identity.product.trim()) fail('identity.product required');
    if (d.identity.version_fingerprint_sha256 !== undefined && !/^[0-9a-f]{64}$/.test(d.identity.version_fingerprint_sha256)) {
      fail('identity.version_fingerprint_sha256 must be lowercase sha256 hex');
    }
  }
  if (!Array.isArray(d.source_capabilities) || d.source_capabilities.length === 0) fail('source_capabilities required');
  else {
    const kinds = new Set<string>();
    for (const cap of d.source_capabilities) {
      if (!isPlainObject(cap) || !SOURCE_KINDS.has(String(cap.kind)) || !CONFIDENCE.has(String(cap.confidence))) {
        fail('source capability has unknown kind/confidence');
        continue;
      }
      if (kinds.has(cap.kind)) fail(`duplicate source capability ${cap.kind}`);
      kinds.add(cap.kind);
      if (!validConstraints(cap.constraints)) fail(`constraints for ${cap.kind} are invalid`);
    }
  }
  if (!isPlainObject(d.target_capabilities)) fail('target_capabilities required');
  else {
    const t = d.target_capabilities;
    if (typeof t.manual_prompt_paste !== 'boolean' || typeof t.attachment_upload !== 'boolean') fail('target capability booleans required');
    if (!validOptionalPositiveInt(t.max_chars_per_turn) || !validOptionalPositiveInt(t.max_attachment_bytes)) fail('target limits must be positive integers');
    if (t.native_write !== undefined) {
      if (!isPlainObject(t.native_write) || typeof t.native_write.supported !== 'boolean') fail('native_write invalid');
      else if (
        typeof t.native_write.requires_host_version_fingerprint !== 'boolean' ||
        typeof t.native_write.requires_lock_probe !== 'boolean'
      ) fail('native_write probe requirements must be explicit booleans');
      else if (t.native_write.supported && (!t.native_write.requires_host_version_fingerprint || !t.native_write.requires_lock_probe)) {
        fail('native_write cannot declare support without version and lock gates');
      }
    }
  }
  if (!isPlainObject(d.budget_profile)) fail('budget_profile required');
  else if (
    !validPositiveInt(d.budget_profile.effective_context_budget) ||
    !validPositiveInt(d.budget_profile.per_turn_input_limit) ||
    !BUDGET_CONFIDENCE.has(d.budget_profile.budget_confidence ?? '') ||
    d.budget_profile.per_turn_input_limit > d.budget_profile.effective_context_budget
  ) fail('budget_profile invalid');
  if (!isPlainObject(d.isolation_lock_profile)) fail('isolation_lock_profile required');
  else if (
    !MACHINE_SCOPE.has(d.isolation_lock_profile.machine_scope ?? '') ||
    !LOCK_KIND.has(d.isolation_lock_profile.host_lock_kind ?? '') ||
    typeof d.isolation_lock_profile.safe_while_host_running !== 'boolean' ||
    !FS_VISIBILITY.has(d.isolation_lock_profile.filesystem_visibility ?? '') ||
    (d.isolation_lock_profile.filesystem_visibility === 'none' && d.isolation_lock_profile.safe_while_host_running)
  ) fail('isolation_lock_profile invalid');
  if (!isPlainObject(d.metadata)) fail('metadata required');
  else if (
    !METADATA_SOURCE.has(d.metadata.source ?? '') ||
    typeof d.metadata.observed_at !== 'string' ||
    !d.metadata.observed_at.trim() ||
    typeof d.metadata.adapter_version !== 'string' ||
    !d.metadata.adapter_version.trim() ||
    !validOptionalPositiveInt(d.metadata.probe_max_age_ms)
  ) fail('metadata invalid');
  if (hasUnsafeString(input)) fail('descriptor contains control, zero-width, or bidi-control characters');
  return reasons.length > 0 ? { valid: false, reasons } : { valid: true, descriptor: d as HostDescriptor };
}

function probeUsable(descriptor: HostDescriptor, probe: HostDynamicProbe): string[] {
  const reasons: string[] = [];
  if (probe.version_fingerprint_matches !== true) reasons.push('host version fingerprint is not dynamically verified');
  if (
    probe.lock_clear !== true &&
    (probe.lock_clear !== false || !descriptor.isolation_lock_profile.safe_while_host_running)
  ) {
    reasons.push('host lock state is not safely clear');
  }
  if (probe.paths_contained !== true) reasons.push('host paths are not containment-verified');
  if (!Number.isFinite(probe.probe_age_ms) || (probe.probe_age_ms ?? -1) < 0) reasons.push('dynamic probe age is unknown');
  else if (descriptor.metadata.probe_max_age_ms !== undefined && (probe.probe_age_ms ?? 0) > descriptor.metadata.probe_max_age_ms) {
    reasons.push('dynamic probe is stale');
  }
  return reasons;
}

/** Fail-closed host capability routing. Unknown probe fields always select the manual paste fallback. */
export function routeHostCapabilities(input: unknown, probe: HostDynamicProbe = {}): HostRouteDecision {
  const parsed = validateHostDescriptor(input);
  if (!parsed.valid) {
    return { source_route: 'manual_paste', target_route: 'manual_prompt', reasons: parsed.reasons };
  }
  const d = parsed.descriptor;
  const reasons: string[] = [];
  const trustedDeclaration = d.metadata.source === 'bundled_adapter' || d.metadata.source === 'operator_config';
  if (!trustedDeclaration) reasons.push(`${d.metadata.source} cannot auto-enable enhanced host capabilities`);
  const probeReasons = probeUsable(d, probe);

  let sourceRoute: HostRouteDecision['source_route'] = 'manual_paste';
  if (d.isolation_lock_profile.filesystem_visibility === 'none') {
    sourceRoute = 'unavailable';
    reasons.push('host filesystem is not visible');
  } else if (trustedDeclaration && probeReasons.length === 0) {
    if (d.source_capabilities.some((cap) => cap.kind === 'passive_harvest' && cap.confidence !== 'unverified')) {
      sourceRoute = 'passive_harvest';
    } else if (d.source_capabilities.some((cap) => cap.kind === 'account_export_slice' && cap.confidence !== 'unverified')) {
      sourceRoute = 'account_export_slice';
    }
  } else {
    reasons.push(...probeReasons);
  }

  let targetRoute: HostRouteDecision['target_route'] = 'manual_prompt';
  const maxChars = d.target_capabilities.max_chars_per_turn;
  const envelopeFits = probe.envelope_chars === undefined || maxChars === undefined || probe.envelope_chars <= maxChars;
  if (!envelopeFits) reasons.push('envelope exceeds declared per-turn budget');
  if (
    trustedDeclaration &&
    probeReasons.length === 0 &&
    envelopeFits &&
    d.target_capabilities.attachment_upload &&
    (d.target_capabilities.max_attachment_bytes === undefined ||
      probe.attachment_bytes === undefined ||
      probe.attachment_bytes <= d.target_capabilities.max_attachment_bytes)
  ) {
    targetRoute = 'manual_attachment';
  }
  if (
    trustedDeclaration &&
    probeReasons.length === 0 &&
    d.target_capabilities.native_write?.supported === true &&
    probe.backup_writable === true &&
    probe.rollback_available === true &&
    probe.operator_authorized === true
  ) {
    targetRoute = 'native_write_candidate';
  } else if (d.target_capabilities.native_write?.supported === true) {
    reasons.push('native write gates not satisfied; using manual fallback');
  }
  return { source_route: sourceRoute, target_route: targetRoute, reasons: [...new Set(reasons)] };
}

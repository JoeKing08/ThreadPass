import type { HostDescriptor } from './host-descriptor.js';
import { routeHostWithProbe, type HostProbeOptions, type HostRouteReport } from './host-probe.js';

/**
 * Versioned HostExtensionDescriptor contract: the execution-level declaration of one concrete
 * optional extension adapter (passive harvest / native resume write). Per spec it refines but can
 * never widen the generic HostDescriptor gates — any inconsistency resolves to the more
 * conservative route, and unverifiable fields are treated as unknown.
 */

export interface HostExtensionDescriptor {
  descriptor_version: 'threadpass.hostext.1';
  host_kind: string;
  host_product: string;
  supported_versions: Array<{ min?: string; max?: string; fingerprint_rules: string[] }>;
  source_capabilities: Array<'transcript_file_scan' | 'sqlite_readonly_copy' | 'account_export_slice' | 'framework_hook'>;
  target_capabilities: Array<'none' | 'native_resume_write'>;
  lock_profile: {
    kind: 'none' | 'file_lock' | 'sqlite_writer' | 'process_exclusive' | 'unknown';
    probe: string;
    safe_while_host_running: boolean;
  };
  isolation_profile: {
    machine_scope: 'local' | 'remote' | 'cloud';
    requires_operator_confirmation: boolean;
    may_contain_secrets: boolean;
  };
  budget_profile_ref?: string;
  adapter_version: string;
}

const EXT_SOURCE_KINDS = new Set(['transcript_file_scan', 'sqlite_readonly_copy', 'account_export_slice', 'framework_hook']);
const EXT_TARGET_KINDS = new Set(['none', 'native_resume_write']);
const EXT_LOCK_KINDS = new Set(['none', 'file_lock', 'sqlite_writer', 'process_exclusive', 'unknown']);
const EXT_MACHINE_SCOPE = new Set(['local', 'remote', 'cloud']);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function validateHostExtensionDescriptor(
  input: unknown,
): { valid: true; descriptor: HostExtensionDescriptor } | { valid: false; reasons: string[] } {
  const reasons: string[] = [];
  if (!isPlainObject(input)) return { valid: false, reasons: ['extension descriptor must be an object'] };
  const d = input as Partial<HostExtensionDescriptor>;
  if (d.descriptor_version !== 'threadpass.hostext.1') reasons.push('unsupported descriptor_version');
  if (typeof d.host_kind !== 'string' || !d.host_kind.trim()) reasons.push('host_kind required');
  if (typeof d.host_product !== 'string' || !d.host_product.trim()) reasons.push('host_product required');
  if (!Array.isArray(d.supported_versions) || d.supported_versions.length === 0) reasons.push('supported_versions required');
  else {
    for (const rule of d.supported_versions) {
      if (!isPlainObject(rule) || !Array.isArray(rule.fingerprint_rules)) {
        reasons.push('supported_versions entries require fingerprint_rules array');
        break;
      }
    }
  }
  if (!Array.isArray(d.source_capabilities) || d.source_capabilities.some((c) => !EXT_SOURCE_KINDS.has(String(c)))) {
    reasons.push('source_capabilities invalid');
  }
  if (!Array.isArray(d.target_capabilities) || d.target_capabilities.length === 0 || d.target_capabilities.some((c) => !EXT_TARGET_KINDS.has(String(c)))) {
    reasons.push('target_capabilities invalid');
  }
  if (!isPlainObject(d.lock_profile) || !EXT_LOCK_KINDS.has(String(d.lock_profile.kind)) || typeof d.lock_profile.probe !== 'string' || typeof d.lock_profile.safe_while_host_running !== 'boolean') {
    reasons.push('lock_profile invalid');
  }
  if (!isPlainObject(d.isolation_profile) || !EXT_MACHINE_SCOPE.has(String(d.isolation_profile.machine_scope)) || typeof d.isolation_profile.requires_operator_confirmation !== 'boolean' || typeof d.isolation_profile.may_contain_secrets !== 'boolean') {
    reasons.push('isolation_profile invalid');
  }
  if (typeof d.adapter_version !== 'string' || !d.adapter_version.trim()) reasons.push('adapter_version required');
  return reasons.length > 0 ? { valid: false, reasons } : { valid: true, descriptor: d as HostExtensionDescriptor };
}

/**
 * Consistency cross-check between a generic host descriptor and an extension descriptor.
 * Returns the list of inconsistencies; an empty list means the two declarations agree.
 */
export function crossCheckExtensionConsistency(host: HostDescriptor, ext: HostExtensionDescriptor): string[] {
  const reasons: string[] = [];
  if (host.identity.host_kind !== ext.host_kind) {
    reasons.push(`host_kind mismatch: host=${host.identity.host_kind} ext=${ext.host_kind}`);
  }
  if (host.identity.product !== ext.host_product) {
    reasons.push(`product mismatch: host=${host.identity.product} ext=${ext.host_product}`);
  }
  if (ext.target_capabilities.includes('native_resume_write') && host.target_capabilities.native_write?.supported !== true) {
    reasons.push('extension declares native_resume_write but host descriptor does not support native write');
  }
  if (ext.lock_profile.kind !== host.isolation_lock_profile.host_lock_kind) {
    reasons.push(`lock kind mismatch: host=${host.isolation_lock_profile.host_lock_kind} ext=${ext.lock_profile.kind}`);
  }
  if (ext.lock_profile.safe_while_host_running && !host.isolation_lock_profile.safe_while_host_running) {
    reasons.push('extension claims safe_while_host_running but host descriptor denies it');
  }
  if (ext.isolation_profile.machine_scope !== host.isolation_lock_profile.machine_scope) {
    reasons.push(`machine scope mismatch: host=${host.isolation_lock_profile.machine_scope} ext=${ext.isolation_profile.machine_scope}`);
  }
  return reasons;
}

export interface ExtensionRouteReport {
  host_report: HostRouteReport;
  extension_valid: boolean;
  extension_reasons?: string[];
  consistency_reasons: string[];
  harvest_allowed: boolean;
  native_write_allowed: boolean;
  reasons: string[];
}

/**
 * Conservative combined routing: an extension path is open only when both the generic host route
 * and the extension declaration agree, they are mutually consistent, and the dynamic probe passed.
 */
export function evaluateExtensionRoute(
  hostInput: unknown,
  extInput: unknown,
  probeOptions: HostProbeOptions,
): ExtensionRouteReport {
  const hostReport = routeHostWithProbe(hostInput, probeOptions);
  const extParsed = validateHostExtensionDescriptor(extInput);
  const reasons: string[] = [];
  let consistency: string[] = [];
  if (!extParsed.valid) {
    reasons.push(...extParsed.reasons);
  } else if (hostReport.descriptor_valid) {
    const hostDescriptor = (hostInput as HostDescriptor);
    consistency = crossCheckExtensionConsistency(hostDescriptor, extParsed.descriptor);
    reasons.push(...consistency);
  }

  const ext = extParsed.valid ? extParsed.descriptor : undefined;
  const consistent = extParsed.valid && consistency.length === 0 && hostReport.descriptor_valid;

  const harvestAllowed = Boolean(
    consistent &&
    ext &&
    (hostReport.decision.source_route === 'passive_harvest' || hostReport.decision.source_route === 'account_export_slice') &&
    (ext.source_capabilities.includes('transcript_file_scan') ||
      ext.source_capabilities.includes('sqlite_readonly_copy') ||
      ext.source_capabilities.includes('account_export_slice')),
  );
  if (!harvestAllowed) reasons.push('harvest path not open: route, consistency, or probe gate unmet');

  const nativeWriteAllowed = Boolean(
    consistent &&
    ext &&
    hostReport.decision.target_route === 'native_write_candidate' &&
    ext.target_capabilities.includes('native_resume_write'),
  );
  if (!nativeWriteAllowed) reasons.push('native write path not open: route, consistency, or probe gate unmet');

  return {
    host_report: hostReport,
    extension_valid: extParsed.valid,
    extension_reasons: extParsed.valid ? undefined : extParsed.reasons,
    consistency_reasons: consistency,
    harvest_allowed: harvestAllowed,
    native_write_allowed: nativeWriteAllowed,
    reasons: [...new Set(reasons)],
  };
}

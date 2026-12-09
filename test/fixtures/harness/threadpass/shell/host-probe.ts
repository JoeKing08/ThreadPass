import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sha256Hex } from '../../../../../src/core/canonical.js';
import {
  routeHostCapabilities,
  validateHostDescriptor,
  type HostDescriptor,
  type HostDynamicProbe,
  type HostRouteDecision,
} from './host-descriptor.js';

/**
 * Dynamic host probing. A HostDescriptor is only a declaration; this module verifies, at execution
 * time, the facts routing depends on: binary presence/version fingerprint, transcript-root path
 * containment, and lock state. Anything that cannot be positively verified is reported as unknown,
 * and unknown always routes to the manual paste fallback.
 */

export interface HostProbeOptions {
  /** Transcript roots declared for this host (absolute, already home-expanded). */
  transcript_roots: string[];
  /** CLI binary name used for the version probe. */
  binary_name?: string;
  /** Base directories roots must be contained in. Defaults to the user home directory. */
  allowed_bases?: string[];
  /** Injectable version executor for tests. Returns raw `--version` output or null when unavailable. */
  exec_version?: (binary: string) => string | null;
  now?: () => number;
}

export interface HostProbeReport {
  probe: HostDynamicProbe;
  binary_found: boolean;
  version_output_sha256?: string;
  contained_roots: string[];
  details: string[];
}

function defaultExecVersion(binary: string): string | null {
  try {
    const out = execFileSync(binary, ['--version'], {
      timeout: 3000,
      stdio: ['ignore', 'pipe', 'ignore'],
      encoding: 'utf8',
    });
    return typeof out === 'string' && out.trim() ? out.trim() : null;
  } catch {
    return null;
  }
}

function realpathDeepestExisting(target: string): string | null {
  let current = path.resolve(target);
  for (;;) {
    try {
      return fs.realpathSync(current);
    } catch {
      const parent = path.dirname(current);
      if (parent === current) return null;
      current = parent;
    }
  }
}

function isContainedIn(resolved: string, base: string): boolean {
  const rel = path.relative(base, resolved);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function checkPathsContained(roots: string[], allowedBases: string[]): { contained: boolean; ok_roots: string[]; details: string[] } {
  const details: string[] = [];
  const okRoots: string[] = [];
  const resolvedBases = allowedBases
    .map((base) => realpathDeepestExisting(base))
    .filter((base): base is string => Boolean(base));
  if (resolvedBases.length === 0) return { contained: false, ok_roots: [], details: ['no allowed base directory resolves'] };
  let allContained = true;
  for (const root of roots) {
    const resolved = realpathDeepestExisting(root);
    if (!resolved) {
      allContained = false;
      details.push(`root ${root} does not resolve`);
      continue;
    }
    if (!resolvedBases.some((base) => isContainedIn(resolved, base))) {
      allContained = false;
      details.push(`root ${root} is outside allowed bases`);
      continue;
    }
    okRoots.push(root);
  }
  return { contained: allContained, ok_roots: okRoots, details };
}

function probeLock(descriptor: HostDescriptor, roots: string[]): { lock_clear?: boolean; details: string[] } {
  const details: string[] = [];
  switch (descriptor.isolation_lock_profile.host_lock_kind) {
    case 'none':
      return { lock_clear: true, details };
    case 'file_lock': {
      for (const root of roots) {
        let entries: fs.Dirent[] = [];
        try {
          entries = fs.readdirSync(root, { withFileTypes: true });
        } catch {
          continue;
        }
        const lockFiles = entries.filter((entry) => entry.isFile() && entry.name.endsWith('.lock')).map((entry) => entry.name);
        if (lockFiles.length > 0) {
          details.push(`lock files present in ${root}: ${lockFiles.join(',')}`);
          return { lock_clear: false, details };
        }
      }
      return { lock_clear: true, details };
    }
    default:
      details.push(`lock kind ${descriptor.isolation_lock_profile.host_lock_kind} cannot be probed`);
      return { lock_clear: undefined, details };
  }
}

/** Runs all dynamic checks for one descriptor. Never throws; unverifiable facts stay unknown. */
export function probeHost(descriptor: HostDescriptor, options: HostProbeOptions): HostProbeReport {
  const details: string[] = [];
  const execVersion = options.exec_version ?? defaultExecVersion;
  const allowedBases = options.allowed_bases ?? [os.homedir()];

  let binaryFound = false;
  let versionHash: string | undefined;
  let versionMatches: boolean | undefined;
  if (options.binary_name) {
    const versionOut = execVersion(options.binary_name);
    if (versionOut !== null) {
      binaryFound = true;
      versionHash = sha256Hex(versionOut);
      const declared = descriptor.identity.version_fingerprint_sha256;
      versionMatches = declared !== undefined ? versionHash === declared : true;
      if (declared !== undefined && versionHash !== declared) details.push('version fingerprint mismatch');
    } else {
      versionMatches = false;
      details.push(`binary ${options.binary_name} not found or version probe failed`);
    }
  }

  const containment = checkPathsContained(options.transcript_roots, allowedBases);
  details.push(...containment.details);
  const lock = probeLock(descriptor, options.transcript_roots);
  details.push(...lock.details);

  return {
    probe: {
      version_fingerprint_matches: versionMatches,
      lock_clear: lock.lock_clear,
      paths_contained: containment.contained,
      probe_age_ms: 0,
    },
    binary_found: binaryFound,
    version_output_sha256: versionHash,
    contained_roots: containment.ok_roots,
    details,
  };
}

export interface HostRouteReport {
  decision: HostRouteDecision;
  probe?: HostProbeReport;
  descriptor_valid: boolean;
  validation_reasons?: string[];
}

/** Full fail-closed routing pipeline: validate declaration, dynamically probe, then route. */
export function routeHostWithProbe(input: unknown, options: HostProbeOptions): HostRouteReport {
  const parsed = validateHostDescriptor(input);
  if (!parsed.valid) {
    return {
      decision: { source_route: 'manual_paste', target_route: 'manual_prompt', reasons: parsed.reasons },
      descriptor_valid: false,
      validation_reasons: parsed.reasons,
    };
  }
  const probe = probeHost(parsed.descriptor, options);
  const decision = routeHostCapabilities(parsed.descriptor, probe.probe);
  return { decision, probe, descriptor_valid: true };
}

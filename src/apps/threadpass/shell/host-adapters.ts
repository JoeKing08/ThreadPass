import os from 'node:os';
import path from 'node:path';
import type { HostDescriptor } from './host-descriptor.js';
import type { HostExtensionDescriptor } from './host-extension.js';

/**
 * Bundled host adapters: shipped declarations of well-known AI CLI hosts. Per spec these are
 * declarations, never security proofs — every enhanced route still requires a fresh dynamic probe.
 * None of the JSONL-transcript CLI hosts declares native write support: their transcript files are
 * host-owned and may be rewritten or truncated by the host at any time, so honest routing keeps the
 * manual prompt/attachment path as the only write path.
 */

function jsonlTranscriptHost(params: {
  descriptor_id: string;
  product: string;
  binary: string;
  transcript_roots: string[];
  observed_at: string;
}): HostDescriptor {
  return {
    descriptor_version: 'threadpass.hostdesc.1',
    descriptor_id: params.descriptor_id,
    identity: {
      host_kind: 'cli',
      product: params.product,
      runtime: 'cli_binary',
    },
    source_capabilities: [
      { kind: 'manual_paste', confidence: 'exact' },
      {
        kind: 'transcript_file_scan',
        confidence: 'exact',
        constraints: {
          transcript_roots: params.transcript_roots.join(';'),
          binary_name: params.binary,
        },
      },
      {
        kind: 'passive_harvest',
        confidence: 'estimated',
        constraints: {
          transcript_roots: params.transcript_roots.join(';'),
          binary_name: params.binary,
          format: 'jsonl_or_plaintext',
        },
      },
    ],
    target_capabilities: {
      manual_prompt_paste: true,
      attachment_upload: false,
    },
    budget_profile: {
      effective_context_budget: 160000,
      per_turn_input_limit: 32000,
      budget_confidence: 'heuristic',
    },
    isolation_lock_profile: {
      machine_scope: 'local',
      host_lock_kind: 'none',
      safe_while_host_running: true,
      filesystem_visibility: 'local',
    },
    metadata: {
      source: 'bundled_adapter',
      observed_at: params.observed_at,
      adapter_version: 'threadpass.bundled.1',
      probe_max_age_ms: 5 * 60 * 1000,
    },
  };
}

export interface BundledHostInfo {
  descriptor: HostDescriptor;
  extension: HostExtensionDescriptor;
  binary_name: string;
  transcript_roots: string[];
}

function jsonlTranscriptExtension(params: {
  product: string;
  binary: string;
  transcript_roots: string[];
}): HostExtensionDescriptor {
  return {
    descriptor_version: 'threadpass.hostext.1',
    host_kind: 'cli',
    host_product: params.product,
    supported_versions: [{ fingerprint_rules: [] }],
    source_capabilities: ['transcript_file_scan'],
    target_capabilities: ['none'],
    lock_profile: {
      kind: 'none',
      probe: 'append-only JSONL transcript files carry no host lock; reads never interfere',
      safe_while_host_running: true,
    },
    isolation_profile: {
      machine_scope: 'local',
      requires_operator_confirmation: true,
      may_contain_secrets: true,
    },
    adapter_version: 'threadpass.bundled.1',
  };
}

/** Bundled adapters for known CLI hosts. Roots are absolute after home expansion. */
export function bundledHostAdapters(homeDir = os.homedir(), observedAt = new Date().toISOString()): BundledHostInfo[] {
  const specs: Array<{ id: string; product: string; binary: string; roots: string[] }> = [
    {
      id: 'bundled.claude-code',
      product: 'claude-code',
      binary: 'claude',
      roots: [path.join(homeDir, '.claude', 'projects')],
    },
    {
      id: 'bundled.codex',
      product: 'codex',
      binary: 'codex',
      roots: [path.join(homeDir, '.codex', 'sessions'), path.join(homeDir, '.codex', 'archived_sessions')],
    },
    {
      id: 'bundled.gemini-cli',
      product: 'gemini-cli',
      binary: 'gemini',
      roots: [path.join(homeDir, '.gemini')],
    },
    {
      id: 'bundled.grok',
      product: 'grok',
      binary: 'grok',
      roots: [path.join(homeDir, '.grok')],
    },
  ];
  return specs.map((spec) => ({
    extension: jsonlTranscriptExtension({ product: spec.product, binary: spec.binary, transcript_roots: spec.roots }),
    descriptor: jsonlTranscriptHost({
      descriptor_id: spec.id,
      product: spec.product,
      binary: spec.binary,
      transcript_roots: spec.roots,
      observed_at: observedAt,
    }),
    binary_name: spec.binary,
    transcript_roots: spec.roots,
  }));
}

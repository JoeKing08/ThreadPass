import fs from 'node:fs';
import path from 'node:path';
import type { TrustedDeviceKey, LineageAnchor, LineageShardLine, TransactionFinalizationCertificate, TransactionManifest } from '../core/types.js';
import type { SyncPackageManifest } from './local-offline/sync-package.js';
import type { ConsensusTransactionBundle, OnlineConsensusProfile } from './online-consensus/profile.js';
import { SharedLogCloudObjectProfile, type CloudTransactionBundle } from './shared-log-cloud-object/profile.js';

export interface ProfileMigrationReport {
  imported_txn_ids: string[];
  activated_txn_ids: string[];
  preserved_wire_records: number;
  unknown_wire_records: number;
  exported_files: string[];
  lossless_roundtrip: boolean;
}

function readJson<T>(file: string): T { return JSON.parse(fs.readFileSync(file, 'utf8')) as T; }
function packagePath(packageDir: string, rel: string): string { return path.join(packageDir, ...rel.split('/')); }

function countWireRecords(packageDir: string, manifest: SyncPackageManifest, knownTypePrefixes: readonly string[] = ['core:']): { total: number; unknown: number } {
  let total = 0;
  let unknown = 0;
  const known = new RegExp(`^(${knownTypePrefixes.map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`);
  for (const entry of manifest.artifact_entries.filter((e) => e.path.endsWith('.jsonl'))) {
    for (const line of fs.readFileSync(packagePath(packageDir, entry.path), 'utf8').split(/\r?\n/)) {
      if (!line.trim()) continue;
      total += 1;
      try {
        const rec = JSON.parse(line) as { payload?: { type?: string }; event_type?: string };
        const type = rec.payload?.type ?? rec.event_type ?? '';
        if (type && !known.test(type)) unknown += 1;
      } catch { unknown += 1; }
    }
  }
  return { total, unknown };
}

function anchorsIn(bundle: ConsensusTransactionBundle): Set<string> {
  const out = new Set<string>();
  for (const shard of bundle.manifest.shards) {
    const bytes = bundle.objects[shard.relative_path];
    if (!bytes) continue;
    for (const line of new TextDecoder().decode(bytes).trim().split(/\r?\n/).filter(Boolean)) {
      try {
        const rec = JSON.parse(line) as LineageShardLine;
        if (rec.kind === 'control' && rec.payload.type === 'core:anchor') out.add((rec.payload as { anchor: LineageAnchor }).anchor.anchor_id);
      } catch { /* validation owns malformed artifact reporting */ }
    }
  }
  return out;
}

function causalOrder(bundles: ConsensusTransactionBundle[]): ConsensusTransactionBundle[] {
  const remaining = [...bundles];
  const produced = new Set<string>();
  const out: ConsensusTransactionBundle[] = [];
  while (remaining.length > 0) {
    const index = remaining.findIndex((bundle) => Object.values(bundle.manifest.expected_parent_heads).every((head) => head === null || produced.has(head)));
    if (index < 0) throw new Error('migration artifact causal closure is cyclic or incomplete');
    const [next] = remaining.splice(index, 1);
    out.push(next);
    for (const anchor of anchorsIn(next)) produced.add(anchor);
  }
  return out;
}

function loadMigrationPackage(
  packageDir: string,
  trustedKeys: readonly TrustedDeviceKey[],
  knownTypePrefixes?: readonly string[],
): { manifest: SyncPackageManifest; bundles: CloudTransactionBundle[]; wire: { total: number; unknown: number } } {
  const manifest = readJson<SyncPackageManifest>(path.join(packageDir, 'sync-package.manifest.json'));
  if (manifest.schema_version !== 'threadpass.syncpkg.1') throw new Error('unsupported sync package schema');
  const wire = countWireRecords(packageDir, manifest, knownTypePrefixes);
  const artifacts: Record<string, Uint8Array> = {};
  for (const entry of manifest.artifact_entries) {
    if (entry.kind === 'trust_evidence') continue;
    artifacts[entry.path] = fs.readFileSync(packagePath(packageDir, entry.path));
  }
  const bundles: CloudTransactionBundle[] = manifest.included_txn_ids.map((txnId) => {
    const manifestRel = `transactions/committed/${txnId}.manifest.json`;
    const certRel = `transactions/committed/${txnId}.finalized.json`;
    if (!artifacts[manifestRel] || !artifacts[certRel]) throw new Error(`missing migration transaction closure ${txnId}`);
    return {
      manifest: JSON.parse(new TextDecoder().decode(artifacts[manifestRel])) as TransactionManifest,
      certificate: JSON.parse(new TextDecoder().decode(artifacts[certRel])) as TransactionFinalizationCertificate,
      objects: artifacts,
      trustedKeys,
    };
  });
  return { manifest, bundles, wire };
}

/** Import a verified Local-Offline sync package into Online-Consensus without importing local SQLite/lease/pid state. */
export function importSyncPackageToConsensus(
  packageDir: string,
  profile: OnlineConsensusProfile,
  trustedKeys: readonly TrustedDeviceKey[],
  knownTypePrefixes?: readonly string[],
): Omit<ProfileMigrationReport, 'exported_files' | 'lossless_roundtrip'> {
  const { manifest, bundles, wire } = loadMigrationPackage(packageDir, trustedKeys, knownTypePrefixes);
  profile.setActivationTrustedKeys(trustedKeys);
  const activated: string[] = [];
  for (const bundle of causalOrder(bundles)) {
    profile.submitTransaction(bundle);
    const result = profile.activate(manifest.namespace_id, manifest.space_id, bundle.manifest.txn_id);
    if (result.state !== 'active_committed') throw new Error(`migration activation failed for ${bundle.manifest.txn_id}: ${result.state}`);
    activated.push(bundle.manifest.txn_id);
  }
  return { imported_txn_ids: [...manifest.included_txn_ids], activated_txn_ids: activated, preserved_wire_records: wire.total, unknown_wire_records: wire.unknown };
}

/** Import a verified Local-Offline sync package into Shared-Log / Cloud-Object without importing local SQLite/lease/pid state. */
export function importSyncPackageToSharedLog(
  packageDir: string,
  profile: SharedLogCloudObjectProfile,
  trustedKeys: readonly TrustedDeviceKey[],
  knownTypePrefixes?: readonly string[],
): Omit<ProfileMigrationReport, 'exported_files' | 'lossless_roundtrip'> {
  const { manifest, bundles, wire } = loadMigrationPackage(packageDir, trustedKeys, knownTypePrefixes);
  profile.setActivationTrustedKeys(trustedKeys);
  const activated: string[] = [];
  for (const bundle of causalOrder(bundles)) {
    profile.submitTransaction(bundle);
    const result = profile.activate(manifest.namespace_id, manifest.space_id, bundle.manifest.txn_id);
    if (result.state !== 'local_observed' && result.state !== 'durable_replicated') {
      throw new Error(`migration activation failed for ${bundle.manifest.txn_id}: ${result.state}`);
    }
    activated.push(bundle.manifest.txn_id);
  }
  return { imported_txn_ids: [...manifest.included_txn_ids], activated_txn_ids: activated, preserved_wire_records: wire.total, unknown_wire_records: wire.unknown };
}

/** Export shared-log/cloud-object-resident canonical objects back to a filesystem artifact tree. */
export function exportSharedLogArtifacts(profile: SharedLogCloudObjectProfile, namespaceId: string, spaceId: string, outDir: string): string[] {
  const prefix = `spaces/${namespaceId}/${spaceId}/objects/`;
  const rows = profile.backend.list(prefix);
  fs.rmSync(outDir, { recursive: true, force: true });
  const files: string[] = [];
  for (const row of rows) {
    const rel = row.key.slice(prefix.length);
    if (!rel || rel.includes('..') || rel.startsWith('/')) throw new Error(`unsafe shared-log export path ${rel}`);
    const target = path.join(outDir, ...rel.split('/'));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, row.bytes);
    files.push(rel);
  }
  return files.sort();
}

/** Export consensus-resident canonical objects back to a filesystem artifact tree for round-trip comparison. */
export function exportConsensusArtifacts(profile: OnlineConsensusProfile, namespaceId: string, spaceId: string, outDir: string): string[] {
  const prefix = `spaces/${namespaceId}/${spaceId}/objects/`;
  const rows = profile.backend.listObjects(prefix).value;
  fs.rmSync(outDir, { recursive: true, force: true });
  const files: string[] = [];
  for (const row of rows) {
    const rel = row.key.slice(prefix.length);
    if (!rel || rel.includes('..') || rel.startsWith('/')) throw new Error(`unsafe consensus export path ${rel}`);
    const target = path.join(outDir, ...rel.split('/'));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, row.bytes);
    files.push(rel);
  }
  return files.sort();
}

/** Byte-for-byte round-trip check: every packaged immutable artifact must survive migration unchanged. */
export function verifyRoundTripArtifacts(packageDir: string, exportedDir: string): boolean {
  const manifest = readJson<SyncPackageManifest>(path.join(packageDir, 'sync-package.manifest.json'));
  for (const entry of manifest.artifact_entries.filter((e) => e.kind !== 'trust_evidence')) {
    const target = path.join(exportedDir, ...entry.path.split('/'));
    if (!fs.existsSync(target)) return false;
    if (!fs.readFileSync(target).equals(fs.readFileSync(packagePath(packageDir, entry.path)))) return false;
  }
  return true;
}

import fs from 'node:fs';
import path from 'node:path';
import type { TrustedDeviceKey, LineageAnchor, LineageShardLine, TransactionFinalizationCertificate, TransactionManifest } from '../core/types.js';
import { entryClosure, kindForPath, txnForPath, type SyncPackageManifest } from './local-offline/sync-package.js';
import { canonicalJson, canonicalSha256, sha256Hex } from '../core/canonical.js';
import type { ConsensusTransactionBundle, OnlineConsensusProfile } from './online-consensus/profile.js';
import { SharedLogCloudObjectProfile, type CloudTransactionBundle } from './shared-log-cloud-object/profile.js';
import { parseCertFilePayload } from './local-offline/committed-cert.js';
import { materializeSegmentObjects } from './local-offline/segments.js';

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

function lastJournalEventId(bundle: ConsensusTransactionBundle): string | null {
  if (!bundle.manifest.journal_shard) return null;
  const bytes = bundle.objects[bundle.manifest.journal_shard.relative_path];
  if (!bytes) return null;
  const lines = new TextDecoder().decode(bytes).trim().split(/\r?\n/).filter(Boolean);
  if (lines.length === 0) return null;
  try {
    return (JSON.parse(lines[lines.length - 1]) as { journal_event_id?: string }).journal_event_id ?? null;
  } catch { return null; }
}

function causalOrder(bundles: ConsensusTransactionBundle[]): ConsensusTransactionBundle[] {
  // xiaoc 10r2-r7 probe: lineage-parent constraints alone do not determine a migratable
  // order. The journal head chain is linear in the source's commit order and every submit
  // enforces it strictly — so a multi-lineage package (the fork shapes that are the normal
  // workflow, not an edge case) migrated in merely lineage-causal order fails with a journal
  // head CAS conflict even when the export order is the honest commit order, because the
  // lineage constraints admit interleavings the journal chain forbids. The journal chain is
  // therefore a first-class ordering constraint: a bundle expecting journal head H must be
  // emitted after the bundle whose journal shard ends at H, when that producer is in the
  // package. (A producer outside the package means the migration target cannot reconstruct
  // the chain from scratch either way — the submit-time check reports that honestly.)
  const journalProducer = new Map<string, number>();
  bundles.forEach((bundle, idx) => {
    const last = lastJournalEventId(bundle);
    if (last) journalProducer.set(last, idx);
  });
  const remaining = [...bundles];
  const produced = new Set<string>();
  const producedJournal = new Set<string>();
  const out: ConsensusTransactionBundle[] = [];
  while (remaining.length > 0) {
    // The shared-log fencing gate (strictly increasing epochs along the log) adds a third
    // implicit constraint: wherever the causal constraints admit several candidates, the
    // lowest-epoch one must go first or any inversion is rejected outright. For the normal
    // single-device package this reconstructs exactly the source commit order, since the
    // device clock is the commit order. Cross-device packages with colliding/interleaving
    // epoch sequences can be genuinely unschedulable — that is the fencing gate's documented
    // cross-device meaninglessness (10r2-r3 family), not something migration order can fix.
    let index = -1;
    let bestEpoch = Infinity;
    for (let i = 0; i < remaining.length; i++) {
      const bundle = remaining[i];
      const parentsOk = Object.values(bundle.manifest.expected_parent_heads).every((head) => head === null || produced.has(head));
      if (!parentsOk) continue;
      const expectedJournal = bundle.manifest.expected_journal_head ?? null;
      if (expectedJournal !== null && journalProducer.has(expectedJournal) && !producedJournal.has(expectedJournal)) continue;
      const epoch = Number(bundle.certificate.commit_intent_proof.fencing_epoch ?? Infinity);
      if (epoch < bestEpoch) { bestEpoch = epoch; index = i; }
    }
    if (index < 0) throw new Error('migration artifact causal closure is cyclic or incomplete');
    const [next] = remaining.splice(index, 1);
    out.push(next);
    for (const anchor of anchorsIn(next)) produced.add(anchor);
    const last = lastJournalEventId(next);
    if (last) producedJournal.add(last);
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
    if (!artifacts[certRel]) throw new Error(`missing migration transaction closure ${txnId}`);
    // dual-shape: new packages carry the manifest embedded in the cert wrapper, old ones
    // ship a separate .manifest.json artifact — accept both (both shapes persist forever
    // in immutable ledgers and their sync packages)
    const certPayload = parseCertFilePayload(new TextDecoder().decode(artifacts[certRel]));
    const manifestBytes = artifacts[manifestRel];
    const embedded = certPayload.embeddedManifest;
    if (!embedded && !manifestBytes) throw new Error(`missing migration transaction closure ${txnId}`);
    return {
      manifest: embedded ?? (JSON.parse(new TextDecoder().decode(manifestBytes!)) as TransactionManifest),
      certificate: certPayload.cert,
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
  // xiaob 10r2-r8 probe: a non-authoritative (quorum-less) read silently exported whatever
  // the reachable minority member happened to hold — members that missed writes while
  // partitioned yield a SHORTER object list, and the silently incomplete artifact tree then
  // migrates elsewhere as authoritative history, losing committed transactions. Export is a
  // migration-input-producing operation: it must be fail-closed on read authority.
  const listing = profile.backend.listObjects(prefix);
  if (!listing.authoritative) {
    throw new Error(`consensus export requires an authoritative quorum read — refusing to export a potentially incomplete artifact set (stale_read=${listing.stale_read})`);
  }
  // quorum availability alone is not sufficient: listObjects unions keys across ALL members
  // (including unreachable ones) and consumes each key's read value while dropping its per-key
  // authority — an object that never reached quorum replication (written through a partition,
  // or stranded on a minority member) would still be exported as authoritative history.
  // Migration input must be quorum-backed key by key; anything less is an operator-visible
  // replication-health failure, not silent data.
  const rows: Array<{ key: string; bytes: Uint8Array }> = [];
  const nonAuthoritative: string[] = [];
  for (const row of listing.value) {
    const perKey = profile.backend.readObject(row.key);
    if (!perKey.authoritative) {
      nonAuthoritative.push(row.key);
      continue;
    }
    rows.push(row);
  }
  if (nonAuthoritative.length > 0) {
    throw new Error(`consensus export refusing non-quorum-backed objects (heal replication first): ${nonAuthoritative.join(', ')}`);
  }
  fs.rmSync(outDir, { recursive: true, force: true });
  // migration-boundary reassembly (shard consolidation 2′, xiaoc ruling): segment content
  // replicated as extent objects must be reassembled into whole segment files for the
  // round-trip — byte-for-byte identity with the source layout is the L8 doctrine, and
  // the manifest range pins automatically re-verify the reassembled bytes downstream.
  // Extent gaps mean incomplete migration: the segment is absent from the export, which
  // downstream closure validation treats as missing evidence (fail-closed).
  const objectsMap: Record<string, Uint8Array> = {};
  for (const row of rows) {
    const rel = row.key.slice(prefix.length);
    if (!rel || rel.includes('..') || rel.startsWith('/')) throw new Error(`unsafe consensus export path ${rel}`);
    objectsMap[rel] = row.bytes;
  }
  materializeSegmentObjects(objectsMap);
  const files: string[] = [];
  for (const [rel, bytes] of Object.entries(objectsMap)) {
    const target = path.join(outDir, ...rel.split('/'));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, bytes);
    files.push(rel);
  }
  return files.sort();
}

/** Byte-for-byte round-trip check: every packaged immutable artifact must survive migration unchanged. */
export function verifyRoundTripArtifacts(packageDir: string, exportedDir: string): boolean {
  // L8 ledger: bidirectional — the packaged set must survive unchanged AND the export must
  // not carry extra files. A superset export is not benign noise: migration input consumers
  // treat every file as authoritative history, so unaccounted content is exactly the shape
  // smuggled or stale artifacts would take.
  const manifest = readJson<SyncPackageManifest>(path.join(packageDir, 'sync-package.manifest.json'));
  const packaged = new Set(manifest.artifact_entries.filter((e) => e.kind !== 'trust_evidence').map((e) => e.path));
  for (const rel of packaged) {
    const target = path.join(exportedDir, ...rel.split('/'));
    if (!fs.existsSync(target)) return false;
    if (!fs.readFileSync(target).equals(fs.readFileSync(packagePath(packageDir, rel)))) return false;
  }
  const exported = new Set<string>();
  const walk = (dir: string, relPrefix: string): void => {
    if (!fs.existsSync(dir)) return;
    for (const name of fs.readdirSync(dir)) {
      const full = path.join(dir, name);
      const rel = relPrefix ? `${relPrefix}/${name}` : name;
      if (fs.statSync(full).isDirectory()) walk(full, rel);
      else exported.add(rel);
    }
  };
  walk(exportedDir, '');
  for (const rel of exported) if (!packaged.has(rel)) return false;
  return true;
}

/**
 * L7 ledger: cloud-to-local return path. `exportConsensusArtifacts` produces a bare artifact
 * tree that no sync-package consumer can read — the "round-trip" was one-way-only. This
 * envelope upgrade writes the SAME authoritative artifacts in full sync-package format
 * (manifest + closure + .complete marker), so a cloud-resident thread can migrate back into
 * a local-offline home through the standard `importSyncPackage` path.
 *
 * Honest boundary: trust evidence does not live in the cloud object store at all (it is
 * home-local material by design), so the package carries an empty trust-evidence set and the
 * importing side must supply trust roots out-of-band — exactly like the forward direction
 * already requires trustedKeys as an explicit parameter. Exclusion bookkeeping is thinner
 * than the local export's by construction: unfinalized content never reaches cloud object
 * storage, so the excluded list is honestly empty rather than copied.
 */
export function exportConsensusArtifactsAsSyncPackage(
  profile: OnlineConsensusProfile,
  namespaceId: string,
  spaceId: string,
  outDir: string,
  meta: { createdByDeviceId: string; sourceFormatFingerprint: string },
): { package_id: string; artifact_count: number; included_txn_ids: string[] } {
  const files = exportConsensusArtifacts(profile, namespaceId, spaceId, outDir);
  const entries: SyncPackageManifest['artifact_entries'] = [];
  const included: string[] = [];
  for (const rel of files) {
    const kind = kindForPath(rel);
    if (!kind) throw new Error(`non-canonical artifact path in cloud export: ${rel}`);
    const bytes = fs.readFileSync(path.join(outDir, ...rel.split('/')));
    const txnId = txnForPath(rel);
    entries.push({
      path: rel,
      sha256: sha256Hex(bytes),
      byte_length: bytes.length,
      kind,
      ...(txnId ? { txn_id: txnId } : {}),
    });
// the finalization certificate is the shape-invariant inclusion signal — it exists in
    // both artifact layouts, while the separate manifest file vanishes post-consolidation
    if ((kind === 'finalization_certificate' || kind === 'transaction_manifest') && txnId) included.push(txnId);
  }
  const packageId = `syncpkg_cloud_${Date.now().toString(16)}`;
  const manifest: SyncPackageManifest = {
    schema_version: 'threadpass.syncpkg.1',
    package_id: packageId,
    namespace_id: namespaceId,
    space_id: spaceId,
    created_by_device_id: meta.createdByDeviceId,
    created_at: new Date().toISOString(),
    source_format_fingerprint: meta.sourceFormatFingerprint,
    artifact_entries: entries,
    included_txn_ids: [...new Set(included)].sort(),
    excluded: [],
    trust_evidence_refs: [],
    closure_sha256: entryClosure(entries),
  };
  fs.writeFileSync(path.join(outDir, 'sync-package.manifest.json'), `${canonicalJson(manifest)}\n`, { mode: 0o600 });
  fs.writeFileSync(path.join(outDir, '.complete'), `${canonicalSha256(manifest)}\n`, { mode: 0o600 });
  return { package_id: packageId, artifact_count: entries.length, included_txn_ids: manifest.included_txn_ids };
}

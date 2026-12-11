import fs from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { canonicalJson, canonicalSha256, newId, sha256Hex } from '../../core/canonical.js';
import { fsyncDirAbsolute, publishImmutable, syncParentDirIfSupported } from './acl-and-fs.js';
import { SEGMENT_FILE_RE } from './segments.js';
import { canonicalObjectHash, loadTrustedDeviceKeys, verifyCommitIntentProofSignature } from './crypto-keys.js';
import { certBindsManifest, parseCertFilePayload } from './committed-cert.js';
import type { LocalOfflineEngine } from './txn-engine.js';
import { admitTrustEvidence, trustAuthorizationPath, trustDomainId, trustTransitionPath, type DeviceTrustAdminAuthorization, type DeviceTrustTransition } from './trust-evidence.js';

export interface SyncPackageManifest {
  schema_version: 'threadpass.syncpkg.1';
  package_id: string;
  namespace_id: string;
  space_id: string;
  created_by_device_id: string;
  created_at: string;
  source_format_fingerprint: string;
  artifact_entries: Array<{
    path: string;
    sha256: string;
    byte_length: number;
    kind: 'transaction_manifest' | 'finalization_certificate' | 'history_shard' | 'journal_shard' | 'blob' | 'trust_evidence';
    txn_id?: string;
  }>;
  included_txn_ids: string[];
  excluded: Array<{ ref: string; reason: string }>;
  trust_evidence_refs: string[];
  /** L9 structural wire annotation: records crossing the boundary as unattested observations,
   *  content-hash bound to their exact wire lines. Import pins these records at evidence grade
   *  unknown for their lifetime — the birth attestation reality cannot be retroactively
   *  upgraded by any local registration, however strong. */
  unattested_observation_records?: UnattestedObservationRef[];
  closure_sha256: string;
}

export interface SyncExportReport {
  package_id: string;
  package_dir: string;
  manifest_path: string;
  included_txn_ids: string[];
  artifact_count: number;
  blob_count: number;
  trust_evidence_count: number;
  trust_evidence_refs: string[];
  trust_admin_authorization_refs: string[];
  excluded: Array<{ ref: string; reason: string }>;
  closure_sha256: string;
}

export interface SyncImportReport {
  package_id: string;
  status: 'imported_verified' | 'imported_quarantined' | 'partial_blobs_local_only' | 'package_partial' | 'import_invalid';
  imported_files: number;
  idempotent_files: number;
  missing_pieces: string[];
  unexpected_pieces: string[];
  corrupt_pieces: string[];
  trust_evidence: Array<{ ref: string; status: 'accepted' | 'quarantined'; reason?: string }>;
  trust_stale_unknown: boolean;
  uninterpreted_remote_records: number;
  fsck_ok: boolean;
  fsck_statuses: Array<{ txn_id: string; status: string; reason?: string }>;
  errors: string[];
}

function safeRelPath(value: string): boolean {
  return Boolean(value) &&
    !value.includes('\\') &&
    !value.startsWith('/') &&
    !/^[A-Za-z]:/.test(value) &&
    !value.split('/').some((part) => !part || part === '.' || part === '..' || /[\u0000-\u001f\u007f]/.test(part));
}

export function kindForPath(rel: string): SyncPackageManifest['artifact_entries'][number]['kind'] | null {
  if (/^transactions\/committed\/[^/]+\.manifest\.json$/.test(rel)) return 'transaction_manifest';
  if (/^transactions\/committed\/[^/]+\.finalized\.json$/.test(rel)) return 'finalization_certificate';
  if (/^history\/committed\/[^/]+\/[^/]+\.jsonl$/.test(rel)) return 'history_shard';
  if (/^coordination\/journal\/committed\/[^/]+\.jsonl$/.test(rel)) return 'journal_shard';
  if (/^blobs\/objects\/[0-9a-f]{2}\/[0-9a-f]{64}$/.test(rel)) return 'blob';
  if (rel.startsWith('trust-evidence/')) return 'trust_evidence';
  return null;
}

export function txnForPath(rel: string): string | undefined {
  const base = path.posix.basename(rel);
  const m = /^(.+?)\.(?:manifest|finalized)\.json$/.exec(base) ?? /^[0-9]+_(.+?)\.jsonl$/.exec(base);
  return m?.[1];
}

function copyFileAtomicBytes(src: string, dst: string): void {
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  const tmp = `${dst}.tmp-${process.pid}-${Math.random().toString(16).slice(2)}`;
  fs.copyFileSync(src, tmp);
  fs.renameSync(tmp, dst);
}

export function entryClosure(entries: SyncPackageManifest['artifact_entries']): string {
  return canonicalSha256(entries.map((e) => ({ ...e })).sort((a, b) => a.path.localeCompare(b.path)));
}

function readJsonFile<T>(file: string): T | null {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')) as T; } catch { return null; }
}

function listFiles(root: string): string[] {
  const out: string[] = [];
  const walk = (dir: string) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(p);
      else if (ent.isFile()) out.push(path.relative(root, p).split(path.sep).join('/'));
    }
  };
  if (fs.existsSync(root)) walk(root);
  return out.sort();
}

function validateManifestShape(manifest: unknown): manifest is SyncPackageManifest {
  if (!manifest || typeof manifest !== 'object') return false;
  const m = manifest as SyncPackageManifest;
  return m.schema_version === 'threadpass.syncpkg.1' &&
    typeof m.package_id === 'string' && typeof m.namespace_id === 'string' && typeof m.space_id === 'string' &&
    typeof m.created_by_device_id === 'string' && typeof m.created_at === 'string' &&
    typeof m.source_format_fingerprint === 'string' && Array.isArray(m.artifact_entries) &&
    Array.isArray(m.included_txn_ids) && Array.isArray(m.excluded) && Array.isArray(m.trust_evidence_refs) &&
    typeof m.closure_sha256 === 'string';
}

/** Export a finalized, closure-verified canonical artifact set as an atomic offline sync package directory. */

/**
 * Baseline §0.1.2.6 pt.5 trust-boundary enforcement: records of types declared
 * `attestation: none` are valid only inside a single physical trust domain. A sync
 * package crossing to another device IS a trust-domain crossing. Until re-endorsement
 * machinery exists, exporting them is a contract violation and must fail closed
 * (they may not silently ride along, and silently dropping them would corrupt shard closure).
 */
function scanPackageRecords(engine: LocalOfflineEngine, root: string, visit: (def: { type: string; tiers?: import('../../core/types.js').DegradationTiers }) => void): void {
  for (const rel of listFiles(root).filter((r) => r.endsWith('.jsonl') && !r.startsWith('trust-evidence/'))) {
    const isJournal = rel.startsWith('coordination/journal/');
    for (const line of fs.readFileSync(path.join(root, rel), 'utf8').split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        const rec = JSON.parse(line) as { kind?: string; payload?: { type?: string }; event_type?: string };
        const def = isJournal && rec.event_type
          ? engine.registry.find('journal', rec.event_type)
          : (rec.kind === 'event' || rec.kind === 'control') && rec.payload?.type
            ? engine.registry.find(rec.kind, rec.payload.type)
            : undefined;
        if (def) visit(def);
      } catch { /* malformed pieces are fsck's domain, not the boundary checker's */ }
    }
  }
}

export const UNATTESTED_OBSERVATION_FIELD = 'unattested_observation';

export interface UnattestedObservationRef {
  record_id: string;
  type: string;
  /** sha256 of the exact wire line carrying the record — binds the annotation to the content. */
  content_sha256: string;
}

/**
 * §0.1.2.6 pt.5 export boundary, path 2 of the adjudicated semantics (L9, amended shape —
 * xiaob-approved after probe evidence): records of types declared attestation:none cross the
 * trust boundary only as explicitly annotated unattested observations. The annotation is a
 * structural wire section of the package manifest — NOT a mutation of the record bytes,
 * because shard content hashes are bound into the transaction closure at commit time and
 * committed artifacts are immutable (probe-verified: in-place rewriting breaks the shard
 * sha256 chain). Binding is by content hash of the exact wire line. Stripping the annotation
 * only turns the record back into an un-annotated crossing, which import refuses — there is
 * no profitable forgery direction for a downgrade.
 */
function collectUnattestedObservationRefs(engine: LocalOfflineEngine, root: string, pinnedIds?: Set<string>): UnattestedObservationRef[] {
  const refs: UnattestedObservationRef[] = [];
  scanPackageRecordLines(root, (line, rec, domain, type, recordId) => {
    if (!recordId) return;
    const def = engine.registry.find(domain, type);
    // xiaoc 10r-r3: pins must propagate. A record pinned on THIS device crosses every later
    // boundary as an unattested observation even when the type is registered stronger here —
    // otherwise re-export is an evidence-laundering path that strips the pin and upgrades the
    // record to whatever the next device claims, defeating the never-upgrade property.
    const pinned = pinnedIds?.has(recordId) === true;
    if (def?.tiers?.attestation !== 'none' && !pinned) return;
    refs.push({ record_id: recordId, type, content_sha256: sha256Hex(Buffer.from(`${line}\n`, 'utf8')) });
  });
  return refs.sort((a, b) => a.record_id.localeCompare(b.record_id));
}

function readLocalPinLedger(spaceRoot: string): Set<string> {
  const pins = new Set<string>();
  const ledgerPath = path.join(spaceRoot, 'sync-meta', 'unattested-observations.jsonl');
  if (!fs.existsSync(ledgerPath)) return pins;
  for (const line of fs.readFileSync(ledgerPath, 'utf8').split(/\r?\n/)) {
    if (!line.trim()) continue;
    try {
      const id = (JSON.parse(line) as { record_id?: string }).record_id;
      if (typeof id === 'string' && id) pins.add(id);
    } catch { /* malformed ledger lines are fsck's domain */ }
  }
  return pins;
}

/** Line-level package record walker shared by the boundary checks. */
function scanPackageRecordLines(
  root: string,
  visit: (line: string, rec: { kind?: string; payload?: { type?: string }; event_type?: string; event_id?: string; control_id?: string; journal_event_id?: string }, domain: 'journal' | 'event' | 'control', type: string, recordId: string | undefined) => void,
): void {
  for (const rel of listFiles(root).filter((r) => r.endsWith('.jsonl') && !r.startsWith('trust-evidence/'))) {
    const isJournal = rel.startsWith('coordination/journal/');
    for (const line of fs.readFileSync(path.join(root, rel), 'utf8').split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        const rec = JSON.parse(line) as { kind?: string; payload?: { type?: string }; event_type?: string; event_id?: string; control_id?: string; journal_event_id?: string };
        const type = isJournal && rec.event_type ? rec.event_type : (rec.kind === 'event' || rec.kind === 'control') ? rec.payload?.type : undefined;
        if (!type) continue;
        const domain = isJournal ? 'journal' as const : (rec.kind as 'event' | 'control');
        const recordId = isJournal ? rec.journal_event_id : rec.kind === 'event' ? rec.event_id : rec.control_id;
        visit(line, rec, domain, type, recordId);
      } catch { /* malformed pieces are fsck's domain, not the boundary checker's */ }
    }
  }
}

/**
 * Import-side fail-closed check: records of types THIS device declares attestation:none must
 * carry the structural annotation (manifest membership by record_id), or the crossing is a
 * contract violation — the export-side annotation cannot be relied upon (the exporter's
 * registry may not declare the type, or the package may be hand-crafted).
 */
function collectUnannotatedUnattestedRecords(engine: LocalOfflineEngine, root: string, annotatedIds: Set<string>): Map<string, number> {
  const offenders = new Map<string, number>();
  scanPackageRecordLines(root, (_line, _rec, domain, type, recordId) => {
    const def = engine.registry.find(domain, type);
    if (def?.tiers?.attestation !== 'none') return;
    if (recordId && annotatedIds.has(recordId)) return;
    offenders.set(type, (offenders.get(type) ?? 0) + 1);
  });
  return offenders;
}

/**
 * Gap-3c import-side volatility enforcement: records a package carries get PERSISTED
 * on the importing device, so a locally-registered durability:ephemeral type arriving
 * in a package is the same volatility breach the commit-time admission rejects —
 * the boundary must fail closed here too, or import becomes the admission bypass.
 */
function collectVolatileRecords(engine: LocalOfflineEngine, root: string): Map<string, number> {
  const offenders = new Map<string, number>();
  scanPackageRecords(engine, root, (def) => {
    if (def.tiers?.durability === 'ephemeral') {
      offenders.set(def.type, (offenders.get(def.type) ?? 0) + 1);
    }
  });
  return offenders;
}

function boundaryError(direction: string, offenders: Map<string, number>): Error {
  const detail = [...offenders.entries()].map(([t, n]) => `${t} (${n} record(s))`).join(', ');
  return new Error(
    `sync ${direction} refuses trust-boundary crossing: record type(s) declared attestation:none are confined to a single physical trust domain and crossed without the structural unattested-observation annotation — ${detail}`,
  );
}

export function exportSyncPackage(
  engine: LocalOfflineEngine,
  namespaceId: string,
  spaceId: string,
  outDir: string,
  options: {
    /**
     * Delta-sync mode: artifact paths the target is already known to hold (typically
     * from a previous export's manifest) are skipped instead of re-copied. Correctness
     * never depends on the caller's accuracy here — import is idempotent either way;
     * skipping is pure bandwidth/IO savings. Skipped artifacts are reported in the
     * manifest exclusions with reason delta_already_synced so the target can audit
     * the delta contract rather than silently trusting it.
     */
    skipArtifactPaths?: readonly string[];
  } = {},
): SyncExportReport {
  const layout = engine.getLayout(namespaceId, spaceId);
  const whitelist = engine.collectSyncableWhitelist(namespaceId, spaceId);
  const packageId = newId('syncpkg', 8);
  const finalDir = path.resolve(outDir);
  if (fs.existsSync(finalDir) && fs.readdirSync(finalDir).length > 0) {
    throw new Error(`sync export output directory already exists and is non-empty: ${finalDir}`);
  }
  const stagingDir = path.join(path.dirname(finalDir), `.threadpass-sync-staging-${packageId}`);
  fs.rmSync(stagingDir, { recursive: true, force: true });
  fs.mkdirSync(stagingDir, { recursive: true });
  const entries: SyncPackageManifest['artifact_entries'] = [];
  const excluded = [
    ...whitelist.excludedLocalOnlyBlobs.map((ref) => ({ ref, reason: 'sync_policy_not_approved' })),
    ...whitelist.excludedUnfinalizedTxns.map((ref) => ({ ref, reason: 'unfinalized_transaction' })),
    ...whitelist.excludedInvalidTxns.map((ref) => ({ ref, reason: 'invalid_or_broken_closure_transaction' })),
  ];
  try {
    const skipPaths = new Set(options.skipArtifactPaths ?? []);
    for (const rel of whitelist.files) {
      if (!safeRelPath(rel) || rel.startsWith('trust-evidence/')) throw new Error(`unsafe sync artifact path ${rel}`);
      const kind = kindForPath(rel);
      if (!kind) throw new Error(`non-canonical sync artifact path ${rel}`);
      const src = path.join(layout.rootDir, ...rel.split('/'));
      if (!fs.existsSync(src) || !fs.statSync(src).isFile()) throw new Error(`missing export artifact ${rel}`);
      // shard consolidation 2′: history shards are dual-shape. Legacy per-transaction
      // files are immutable and as skippable as manifests/certs/blobs — a path the target
      // holds is byte-identical by publication immutability. Per-writer SEGMENTS are
      // append-only growth files: the path the target holds is a PREFIX, never the final
      // shape, so delta-skip must never apply — open segments retransmit every round
      // (ratified cost in the v2 design; import converges idempotently via prefix-merge).
      // Journal shards are segments now too, same rule.
      const fileName = rel.split('/').pop() ?? '';
      const isUnskippableShard = kind === 'journal_shard' || SEGMENT_FILE_RE.test(fileName);
      if (skipPaths.has(rel) && !isUnskippableShard) {
        excluded.push({ ref: rel, reason: 'delta_already_synced' });
        continue;
      }
      const bytes = fs.readFileSync(src);
      copyFileAtomicBytes(src, path.join(stagingDir, ...rel.split('/')));
      entries.push({ path: rel, sha256: sha256Hex(bytes), byte_length: bytes.length, kind, ...(txnForPath(rel) ? { txn_id: txnForPath(rel) } : {}) });
    }
    const trustRoot = path.join(engine.homeDir, 'trust-evidence');
    const trustRefs: string[] = [];
    const authRefs: string[] = [];
    if (fs.existsSync(trustRoot)) {
      const expectedDomain = trustDomainId(namespaceId, spaceId);
      for (const rel of listFiles(trustRoot).map((r) => path.posix.join('trust-evidence', r))) {
        if (!safeRelPath(rel)) continue;
        const src = path.join(engine.homeDir, ...rel.split('/'));
        const obj = readJsonFile<DeviceTrustTransition | DeviceTrustAdminAuthorization>(src);
        if (obj?.trust_domain_id !== expectedDomain) continue;
        const expectedPath = obj.schema_version === 'threadpass.device-trust.1'
          ? trustTransitionPath(obj as DeviceTrustTransition)
          : obj.schema_version === 'threadpass.trust-admin-auth.1'
            ? trustAuthorizationPath(obj as DeviceTrustAdminAuthorization)
            : '';
        if (!expectedPath || expectedPath !== rel) continue;
        const bytes = fs.readFileSync(src);
        copyFileAtomicBytes(src, path.join(stagingDir, ...rel.split('/')));
        entries.push({ path: rel, sha256: sha256Hex(bytes), byte_length: bytes.length, kind: 'trust_evidence' });
        const ref = (obj as DeviceTrustTransition | undefined)?.transition_id ?? (obj as DeviceTrustAdminAuthorization | undefined)?.authorization_id;
        if (ref) trustRefs.push(ref);
        if ((obj as { schema_version?: string; parent_authorization_ref?: string } | null)?.schema_version === 'threadpass.trust-admin-auth.1' &&
          !(obj as { parent_authorization_ref?: string }).parent_authorization_ref) {
          authRefs.push(canonicalObjectHash(obj as never));
        }
      }
    }
    // L9 path 2: collect the annotation set for the manifest instead of refusing.
    const observationRefs = collectUnattestedObservationRefs(engine, stagingDir, readLocalPinLedger(layout.rootDir));
    entries.sort((a, b) => a.path.localeCompare(b.path));
    const included = [...new Set(entries.filter((e) => e.txn_id && e.kind !== 'trust_evidence').map((e) => e.txn_id!))].sort();
    const manifest: SyncPackageManifest = {
      schema_version: 'threadpass.syncpkg.1',
      package_id: packageId,
      namespace_id: namespaceId,
      space_id: spaceId,
      created_by_device_id: engine.identity.device_id,
      created_at: engine.clock.wallIso(),
      source_format_fingerprint: engine.getFormatFingerprint(),
      artifact_entries: entries,
      included_txn_ids: included,
      excluded,
      trust_evidence_refs: [...new Set(trustRefs)].sort(),
      ...(observationRefs.length > 0 ? { unattested_observation_records: observationRefs } : {}),
      closure_sha256: entryClosure(entries),
    };
    fs.writeFileSync(path.join(stagingDir, 'sync-package.manifest.json'), `${canonicalJson(manifest)}\n`, { mode: 0o600 });
    fs.writeFileSync(path.join(stagingDir, '.complete'), `${canonicalSha256(manifest)}\n`, { mode: 0o600 });
    // Windows cannot rename a directory over ANY existing directory, even an empty one
    // (EPERM; probe-verified — POSIX rename onto an empty directory is legal). The guard
    // above explicitly admits a pre-existing empty output directory, so it must be removed
    // before the rename or export is entirely unusable on Windows for the natural
    // `mkdir out` usage. The re-check keeps the non-empty rejection race-free.
    if (fs.existsSync(finalDir)) {
      if (fs.readdirSync(finalDir).length > 0) {
        throw new Error(`sync export output directory became non-empty before publish: ${finalDir}`);
      }
      fs.rmSync(finalDir, { recursive: true, force: true });
    }
    fs.renameSync(stagingDir, finalDir);
    return {
      package_id: packageId,
      package_dir: finalDir,
      manifest_path: path.join(finalDir, 'sync-package.manifest.json'),
      included_txn_ids: included,
      artifact_count: entries.length,
      blob_count: entries.filter((e) => e.kind === 'blob').length,
      trust_evidence_count: entries.filter((e) => e.kind === 'trust_evidence').length,
      trust_evidence_refs: manifest.trust_evidence_refs,
      trust_admin_authorization_refs: [...new Set(authRefs)].sort(),
      excluded,
      closure_sha256: manifest.closure_sha256,
    };
  } catch (error) {
    fs.rmSync(stagingDir, { recursive: true, force: true });
    throw error;
  }
}

function scanUnknownRecordTypes(engine: LocalOfflineEngine, root: string): number {
  let count = 0;
  for (const rel of listFiles(root).filter((r) => r.endsWith('.jsonl') && !r.startsWith('trust-evidence/'))) {
    const isJournal = rel.startsWith('coordination/journal/');
    for (const line of fs.readFileSync(path.join(root, rel), 'utf8').split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        const rec = JSON.parse(line) as { kind?: string; payload?: { type?: string }; event_type?: string };
        if (isJournal) {
          if (rec.event_type && !engine.registry.find('journal', rec.event_type)) count++;
        } else if ((rec.kind === 'event' || rec.kind === 'control') && rec.payload?.type && !engine.registry.find(rec.kind, rec.payload.type)) count++;
      } catch { /* fsck owns malformed-piece reporting */ }
    }
  }
  return count;
}

function copyPackageIntoIsolatedStaging(sourceDir: string, stagingDir: string): void {
  fs.mkdirSync(stagingDir, { recursive: true });
  const walk = (src: string, dst: string) => {
    for (const ent of fs.readdirSync(src, { withFileTypes: true })) {
      const sp = path.join(src, ent.name);
      const dp = path.join(dst, ent.name);
      if (ent.isSymbolicLink()) throw new Error(`sync package contains symlink ${ent.name}`);
      if (ent.isDirectory()) {
        fs.mkdirSync(dp, { recursive: true });
        walk(sp, dp);
      } else if (ent.isFile()) {
        fs.copyFileSync(sp, dp);
      }
    }
  };
  walk(sourceDir, stagingDir);
}

/** Import an offline sync package with manifest closure validation, immutable no-replace publication and independent fsck. */
export function importSyncPackage(
  engine: LocalOfflineEngine,
  namespaceId: string,
  spaceId: string,
  packageDirInput: string,
  options: { trustedRootAuthorizationRefs?: readonly string[] } = {},
): SyncImportReport {
  const sourcePackageDir = path.resolve(packageDirInput);
  const stagingPackageDir = path.join(engine.homeDir, 'sync-import-staging', `pkg-${newId('import', 8)}`);
  const errors: string[] = [];
  try {
    copyPackageIntoIsolatedStaging(sourcePackageDir, stagingPackageDir);
  } catch (error) {
    return {
      package_id: path.basename(sourcePackageDir),
      status: 'import_invalid',
      imported_files: 0,
      idempotent_files: 0,
      missing_pieces: [],
      unexpected_pieces: [],
      corrupt_pieces: [],
      trust_evidence: [],
      trust_stale_unknown: false,
      uninterpreted_remote_records: 0,
      fsck_ok: false,
      fsck_statuses: [],
      errors: [`failed to isolate sync package staging: ${(error as Error).message}`],
    };
  }
  const packageDir = stagingPackageDir;
  const missing: string[] = [];
  const unexpected: string[] = [];
  const corrupt: string[] = [];
  const trustReport: SyncImportReport['trust_evidence'] = [];
  const manifestPath = path.join(packageDir, 'sync-package.manifest.json');
  const manifest = fs.existsSync(manifestPath) ? readJsonFile<SyncPackageManifest>(manifestPath) : null;
  const baseReport = {
    package_id: manifest?.package_id ?? path.basename(packageDir),
    imported_files: 0,
    idempotent_files: 0,
    missing_pieces: missing,
    unexpected_pieces: unexpected,
    corrupt_pieces: corrupt,
    trust_evidence: trustReport,
    trust_stale_unknown: false,
    uninterpreted_remote_records: 0,
    fsck_ok: false,
    fsck_statuses: [] as SyncImportReport['fsck_statuses'],
    errors,
  };
  const completeMarker = fs.existsSync(path.join(packageDir, '.complete'))
    ? fs.readFileSync(path.join(packageDir, '.complete'), 'utf8').trim()
    : '';
  if (!manifest || !validateManifestShape(manifest) || !completeMarker) {
    errors.push('missing/invalid sync package manifest or commit marker');
    return { ...baseReport, status: 'import_invalid' };
  }
  if (completeMarker !== canonicalSha256(manifest)) {
    errors.push('sync package commit marker does not match manifest');
    return { ...baseReport, package_id: manifest.package_id, status: 'import_invalid' };
  }
  if (manifest.namespace_id !== namespaceId || manifest.space_id !== spaceId) {
    errors.push(`package scope mismatch ${manifest.namespace_id}/${manifest.space_id}`);
    return { ...baseReport, package_id: manifest.package_id, status: 'import_invalid' };
  }
  const seen = new Set<string>();
  for (const entry of manifest.artifact_entries) {
    if (!safeRelPath(entry.path) || seen.has(entry.path) || kindForPath(entry.path) !== entry.kind || !/^[0-9a-f]{64}$/.test(entry.sha256) || !Number.isSafeInteger(entry.byte_length) || entry.byte_length < 0) {
      errors.push(`invalid manifest entry ${entry.path}`);
      continue;
    }
    seen.add(entry.path);
    const p = path.join(packageDir, ...entry.path.split('/'));
    if (!fs.existsSync(p)) missing.push(entry.path);
    else {
      const bytes = fs.readFileSync(p);
      if (bytes.length !== entry.byte_length || sha256Hex(bytes) !== entry.sha256) corrupt.push(entry.path);
    }
  }
  for (const rel of listFiles(packageDir).filter((r) => r !== 'sync-package.manifest.json' && r !== '.complete' && !seen.has(r))) {
    unexpected.push(rel);
  }
  if (entryClosure(manifest.artifact_entries) !== manifest.closure_sha256) errors.push('closure_sha256 mismatch');
  const manifestEvidenceRefs = [...manifest.trust_evidence_refs].sort();
  const packageEvidenceRefs: string[] = [];
  for (const entry of manifest.artifact_entries.filter((e) => e.kind === 'trust_evidence' && !missing.includes(e.path) && !corrupt.includes(e.path))) {
    const obj = readJsonFile<DeviceTrustTransition | DeviceTrustAdminAuthorization>(path.join(packageDir, ...entry.path.split('/')));
    const ref = (obj as DeviceTrustTransition | undefined)?.transition_id ?? (obj as DeviceTrustAdminAuthorization | undefined)?.authorization_id;
    if (ref) packageEvidenceRefs.push(ref);
  }
  packageEvidenceRefs.sort();
  if (new Set(manifestEvidenceRefs).size !== manifestEvidenceRefs.length ||
    new Set(packageEvidenceRefs).size !== packageEvidenceRefs.length ||
    canonicalJson(manifestEvidenceRefs) !== canonicalJson(packageEvidenceRefs)) {
    errors.push('trust_evidence_refs do not exactly match packaged trust evidence primary keys');
  }
  if (missing.length || unexpected.length || corrupt.length || errors.length) {
    return { ...baseReport, package_id: manifest.package_id, status: missing.length || unexpected.length || corrupt.length ? 'package_partial' : 'import_invalid' };
  }

  // Baseline §0.1.2.6 pt.5 trust boundary is bidirectional: a package carrying records
  // of types THIS device declares attestation:none must fail closed before any artifact
  // is published — the export-side check cannot be relied upon (the exporter's registry
  // may not declare the type, or the package may be hand-crafted).
  // L9: annotated unattested observations are legal crossings; UN-annotated attestation:none
  // records fail closed. The annotation set travels with every package — idempotent re-import
  // re-validates against the same complete set (xiaob amendment confirmation point).
  // xiaoc 10r-r4: the annotation's content_sha256 binding must actually be enforced at
  // import — membership-only checking lets in-transit tampering of an unattested record's
  // wire bytes sail through under the cover of its own annotation, and the permanent pin
  // would then seal tampered content. Fail closed on any hash mismatch.
  const annotationRefs = manifest.unattested_observation_records ?? [];
  if (annotationRefs.length > 0) {
    const wireHashes = new Map<string, string>();
    scanPackageRecordLines(packageDir, (line, _rec, _domain, _type, recordId) => {
      if (recordId) wireHashes.set(recordId, sha256Hex(Buffer.from(`${line}\n`, 'utf8')));
    });
    for (const ref of annotationRefs) {
      const actual = wireHashes.get(ref.record_id);
      if (actual !== undefined && actual !== ref.content_sha256) {
        errors.push(
          `unattested observation annotation content hash mismatch for record '${ref.record_id}': ` +
          'the wire bytes were altered in transit — the annotation binds exact bytes and cannot cover modified content',
        );
        return { ...baseReport, package_id: manifest.package_id, status: 'import_invalid' };
      }
    }
  }
  const annotatedIds = new Set(annotationRefs.map((r) => r.record_id));
  const inboundOffenders = collectUnannotatedUnattestedRecords(engine, packageDir, annotatedIds);
  if (inboundOffenders.size > 0) {
    errors.push(boundaryError('import', inboundOffenders).message);
    return { ...baseReport, package_id: manifest.package_id, status: 'import_invalid' };
  }
  const inboundVolatile = collectVolatileRecords(engine, packageDir);
  if (inboundVolatile.size > 0) {
    const detail = [...inboundVolatile.entries()].map(([t, n]) => `${t} (${n} record(s))`).join(', ');
    errors.push(
      `sync import refuses volatility breach: record type(s) declared durability:ephemeral would be persisted on this device, ` +
      `violating the tier's positive vanishing promise — ${detail}`,
    );
    return { ...baseReport, package_id: manifest.package_id, status: 'import_invalid' };
  }

  const layout = engine.getLayout(namespaceId, spaceId);
  layout.ensureDirectories();
  const importStaging = stagingPackageDir;
  let imported = 0;
  let idempotent = 0;
  try {
    // L9 pin persistence FIRST (xiaob 10r-r1): the pin must be durable before any artifact
    // byte lands — the reverse order is fail-open (a crash between artifact publication and
    // pin persistence loses the pin while the records stay, and grading then upgrades them
    // to whatever the local registration claims — exactly the direction the pin exists to
    // forbid). A pin pointing at a not-yet-published record is harmless by contrast. The
    // ledger rewrite is atomic: temp file + fsync + rename, plus a parent-directory fsync
    // fence so the directory entry itself survives power loss.
    const refs = manifest.unattested_observation_records ?? [];
    if (refs.length > 0) {
      const metaDir = path.join(layout.rootDir, 'sync-meta');
      fs.mkdirSync(metaDir, { recursive: true });
      const ledgerPath = path.join(metaDir, 'unattested-observations.jsonl');
      const existingLines: string[] = [];
      const existing = new Set<string>();
      if (fs.existsSync(ledgerPath)) {
        for (const line of fs.readFileSync(ledgerPath, 'utf8').split(/\r?\n/)) {
          if (!line.trim()) continue;
          existingLines.push(line);
          try {
            existing.add((JSON.parse(line) as { record_id?: string }).record_id ?? '');
          } catch { /* ignore malformed ledger lines */ }
        }
      }
      const additions = refs.filter((r) => !existing.has(r.record_id));
      if (additions.length > 0) {
        const content = [...existingLines, ...additions.map((r) => JSON.stringify(r))].join('\n') + '\n';
        const tmpPath = path.join(metaDir, `.pin-${Date.now()}-${Math.random().toString(36).slice(2, 8)}.tmp`);
        const fd = fs.openSync(tmpPath, 'wx', 0o600);
        try {
          fs.writeSync(fd, content);
          fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
        fs.renameSync(tmpPath, ledgerPath);
        // xiaob 10r-r2: the directory fence must go through the L5 shim — a bare open+fsync
        // on a directory EPERM-throws on Windows, and swallowing that in a catch made the
        // fence deterministically never fire there (fail-open, silently).
        syncParentDirIfSupported(ledgerPath);
      }
    }
    // batched directory fsync (pca-bench: per-file dir flushes dominated sync import —
    // 166s for n=1000 on Windows). Unique parent dirs are collected across all artifact
    // publishes and flushed once per directory after the loop. File data durability is
    // unchanged (per-file fd fsync is unconditional inside publishImmutable); the import's
    // meaningful commit point is the completed batch — a partial import is invalid either
    // way and re-import is idempotent.
    // xiaob 10+10 round-2: segment replication must be pin-aware. Pre-fix the prefix-merge
    // wrote incoming growth bytes before any verification and never rolled back — a malicious
    // sync source extended the victim writer's segment with a garbage tail (unpinned by
    // design), and every honest future growth diverged at those offsets: permanent sync
    // wedge, with the poison package even reporting imported_verified. Post-fix the only
    // bytes that may land in a segment replica are cryptographically verified pinned ranges,
    // written at their exact offsets; everything outside verified pins is noise — never
    // written, never compared (orphan bytes are zero-credit noise by design; their
    // byte-identity is not a convergence requirement).
    const verifiedRangesBySeg = new Map<string, Array<{ offset: number; length: number }>>();
    {
      const trustedKeys = loadTrustedDeviceKeys(engine.homeDir).keys;
      const certEntries = manifest.artifact_entries.filter((e) => e.kind === 'finalization_certificate');
      // xiaoc 10+10 round-2: delta-skip x pin-aware merge convergence wedge. Certificates are
      // immutable and delta-skippable on export, but segments always retransmit — so once a cert
      // has landed locally, later packages carry the segment WITHOUT the cert that authorizes
      // its pins. Pre-fix the verification loop only consulted package certs: a receiver that
      // imported before pinning (zero verified ranges, bytes correctly rejected) could never
      // heal after pinning, because the cert never re-arrives — permanent convergence wedge in
      // honest operations. The authorizing evidence is the same whether the cert travels in
      // this package or already resides in the local committed dir — verify the union.
      const certRaws: string[] = [];
      const packageTxnIds = new Set<string>();
      for (const certEntry of certEntries) {
        try {
          certRaws.push(fs.readFileSync(path.join(packageDir, ...certEntry.path.split('/')), 'utf8'));
          const base = certEntry.path.split('/').pop() ?? '';
          if (base.endsWith('.finalized.json')) packageTxnIds.add(base.slice(0, -'.finalized.json'.length));
        } catch { /* unreadable package certs earn nothing — the local scan still runs */ }
      }
      try {
        for (const f of fs.readdirSync(layout.txnsCommittedDir)) {
          if (!f.endsWith('.finalized.json')) continue;
          const txnId = f.slice(0, -'.finalized.json'.length);
          if (packageTxnIds.has(txnId)) continue;
          try {
            certRaws.push(fs.readFileSync(path.join(layout.txnsCommittedDir, f), 'utf8'));
          } catch { /* unreadable local certs are fsck's domain */ }
        }
      } catch { /* no local committed transactions yet */ }
      for (const certRaw of certRaws) {
        try {
          const payload = parseCertFilePayload(certRaw);
          const txnId = (payload.cert as { txn_id?: string }).txn_id ?? '';
          if (!txnId) continue;
          let man: Record<string, unknown> | null = payload.embeddedManifest as unknown as Record<string, unknown> | null;
          if (!man) {
            const manEntry = manifest.artifact_entries.find((e) => e.kind === 'transaction_manifest' && e.txn_id === txnId);
            if (manEntry) man = JSON.parse(fs.readFileSync(path.join(packageDir, ...manEntry.path.split('/')), 'utf8')) as Record<string, unknown>;
          }
          // dual-shape fallback for the union-verification (xiaoc round-2): legacy bare-cert
          // transactions carry the manifest in a separate file — which is itself delta-skippable,
          // so for locally-resident certs it may only exist in the local committed dir.
          if (!man) {
            try {
              const localManPath = path.join(layout.txnsCommittedDir, `${txnId}.manifest.json`);
              if (fs.existsSync(localManPath)) man = JSON.parse(fs.readFileSync(localManPath, 'utf8')) as Record<string, unknown>;
            } catch { /* unreadable local manifest earns nothing */ }
          }
          if (!man) continue;
          if (!certBindsManifest(payload.cert as { manifest_hash?: unknown }, man)) continue;
          const sigCheck = verifyCommitIntentProofSignature(
            (payload.cert as unknown as { commit_intent_proof?: import('../../core/types.js').CommitIntentProof }).commit_intent_proof!,
            trustedKeys,
            txnId,
            namespaceId,
            spaceId,
          );
          if (!sigCheck.valid) continue;
          const shardList = [
            ...((man.shards as Array<{ relative_path?: string; byte_offset?: number; byte_length?: number; range_sha256?: string }> | undefined) ?? []),
            ...((man.journal_shard as { relative_path?: string; byte_offset?: number; byte_length?: number; range_sha256?: string } | undefined) ? [man.journal_shard as { relative_path?: string; byte_offset?: number; byte_length?: number; range_sha256?: string }] : []),
          ];
          for (const shard of shardList) {
            if (!shard?.relative_path) continue;
            const fileName = shard.relative_path.split('/').pop() ?? '';
            if (!SEGMENT_FILE_RE.test(fileName)) continue;
            if (typeof shard.byte_offset !== 'number' || typeof shard.byte_length !== 'number' || typeof shard.range_sha256 !== 'string') continue;
            const segPkgEntry = manifest.artifact_entries.find((e) => e.path === shard.relative_path);
            if (!segPkgEntry) continue;
            const segBytes = fs.readFileSync(path.join(packageDir, ...shard.relative_path.split('/')));
            if (shard.byte_offset < 0 || shard.byte_length <= 0 || shard.byte_offset + shard.byte_length > segBytes.length) continue;
            const rangeBytes = segBytes.subarray(shard.byte_offset, shard.byte_offset + shard.byte_length);
            if (createHash('sha256').update(rangeBytes).digest('hex') !== shard.range_sha256) continue;
            if (!verifiedRangesBySeg.has(shard.relative_path)) verifiedRangesBySeg.set(shard.relative_path, []);
            verifiedRangesBySeg.get(shard.relative_path)!.push({ offset: shard.byte_offset, length: shard.byte_length });
          }
        } catch { /* unverifiable proof artifacts earn no pinned ranges */ }
      }
    }
    const dirSyncBatch = new Set<string>();
    let inFlightError = false;
    try {
      try {
        for (const entry of manifest.artifact_entries.filter((e) => e.kind !== 'trust_evidence')) {
          const bytes = fs.readFileSync(path.join(packageDir, ...entry.path.split('/')));
          const targetPath = path.join(layout.rootDir, ...entry.path.split('/'));
          const fileName = entry.path.split('/').pop() ?? '';
          if (SEGMENT_FILE_RE.test(fileName)) {
            // pin-aware segment replication (xiaob round-2): only cryptographically verified
            // pinned ranges land, written at their exact offsets. Positions already holding
            // the correct bytes are idempotent no-ops; a mismatch at a verified position is
            // the real federation invariant violation (one side's pinned bytes were tampered).
            // Noise outside verified pins is never written and never compared.
            const ranges = verifiedRangesBySeg.get(entry.path) ?? [];
            if (ranges.length === 0) {
              // nothing in this package verifiably pins any byte of this segment — writing
              // the container wholesale would admit unattested noise (the wedge vector).
              idempotent++;
              continue;
            }
            fs.mkdirSync(path.dirname(targetPath), { recursive: true });
            const fd = fs.openSync(targetPath, fs.existsSync(targetPath) ? 'r+' : 'w+', 0o600);
            try {
              let wrote = false;
              // divergence comparison is bounded by the pre-existing file size: writes at
              // higher offsets zero-fill the gap, and those zeros must never be mistaken
              // for committed local content (they are unwritten noise, not evidence).
              const initialSize = fs.fstatSync(fd).size;
              for (const range of ranges) {
                const want = bytes.subarray(range.offset, range.offset + range.length);
                const overlapLen = Math.max(0, Math.min(range.length, initialSize - range.offset));
                if (overlapLen > 0) {
                  const cur = Buffer.alloc(overlapLen);
                  fs.readSync(fd, cur, 0, overlapLen, range.offset);
                  if (!cur.equals(want.subarray(0, overlapLen))) {
                    throw new Error(`segment pinned bytes diverge for ${entry.path} at offset ${range.offset} — verified same-writer bytes differ across replicas (federation invariant violation)`);
                  }
                  if (overlapLen === range.length) continue;
                }
                let off = 0;
                while (off < want.length) off += fs.writeSync(fd, want, off, want.length - off, range.offset + off);
                wrote = true;
              }
              fs.fsyncSync(fd);
              dirSyncBatch.add(path.dirname(targetPath));
              if (wrote) imported++; else idempotent++;
            } finally { fs.closeSync(fd); }
            continue;
          }
          const result = publishImmutable(importStaging, targetPath, bytes, entry.sha256, undefined, dirSyncBatch);
          if (result.status === 'created') imported++; else idempotent++;
        }
      } catch (loopError) {
        inFlightError = true;
        throw loopError;
      }
    } finally {
      // captured rather than thrown-in-finally: masking the in-flight import error behind a
      // flush failure would invert which failure the operator sees (xiaoc bookkeeping)
      try {
        for (const dir of dirSyncBatch) fsyncDirAbsolute(dir);
      } catch (flushError) {
        if (!inFlightError) throw flushError;
      }
      dirSyncBatch.clear();
    }
  } catch (error) {
    errors.push((error as Error).message);
    return { ...baseReport, package_id: manifest.package_id, status: 'import_invalid' };
  }

  // Admit trust evidence before preserving it locally; invalid evidence remains only in the package/quarantine report.
  const evidenceObjects: Array<DeviceTrustTransition | DeviceTrustAdminAuthorization> = [];
  for (const entry of manifest.artifact_entries.filter((e) => e.kind === 'trust_evidence')) {
    const obj = readJsonFile<DeviceTrustTransition | DeviceTrustAdminAuthorization>(path.join(packageDir, ...entry.path.split('/')));
    const ref = (obj as DeviceTrustTransition | undefined)?.transition_id ?? (obj as DeviceTrustAdminAuthorization | undefined)?.authorization_id;
    const expectedPath = obj?.schema_version === 'threadpass.device-trust.1'
      ? trustTransitionPath(obj as DeviceTrustTransition)
      : obj?.schema_version === 'threadpass.trust-admin-auth.1'
        ? trustAuthorizationPath(obj as DeviceTrustAdminAuthorization)
        : '';
    if (!obj || !ref || !manifest.trust_evidence_refs.includes(ref) || !expectedPath || expectedPath !== entry.path) {
      trustReport.push({ ref: entry.path, status: 'quarantined', reason: 'malformed, unreferenced, or non-canonical trust evidence' });
    } else {
      evidenceObjects.push(obj);
    }
  }
  const trustDirSyncBatch = new Set<string>();
  // flush-error capture (xiaoc bookkeeping): a throwing flush inside finally would mask the
  // original in-flight exception. Capture instead — it rethrows only when the body completed
  // without its own error, so the louder failure always wins and nothing is silently masked.
  let trustFlushError: Error | null = null;
  const existingTxnIds = fs.existsSync(layout.txnsCommittedDir)
    ? fs.readdirSync(layout.txnsCommittedDir).filter((f) => f.endsWith('.finalized.json')).map((f) => f.slice(0, -'.finalized.json'.length))
    : [];
  const preTrustFsck = engine.runFsck(namespaceId, spaceId, { rebuildSqlite: false, requireTrustedSignature: false });
  const closureVerifiedTxnIds = preTrustFsck.txn_reports.filter((r) => r.status === 'verified').map((r) => r.txn_id);
  const admission = admitTrustEvidence(engine.homeDir, namespaceId, spaceId, evidenceObjects, [...new Set([...existingTxnIds, ...manifest.included_txn_ids])], { ...options, closureVerifiedTxnIds });
  const quarantineByRef = new Map(admission.quarantined.map((q) => [q.ref, q.reason]));
  // symmetric with the main artifact loop (xiaoc bookkeeping): the flush lives in a
  // finally — a non-captured escape from the loop body must not skip the durability fence.
  try {
    for (const entry of manifest.artifact_entries.filter((e) => e.kind === 'trust_evidence')) {
      const obj = readJsonFile<DeviceTrustTransition | DeviceTrustAdminAuthorization>(path.join(packageDir, ...entry.path.split('/')));
      const ref = (obj as DeviceTrustTransition | undefined)?.transition_id ?? (obj as DeviceTrustAdminAuthorization | undefined)?.authorization_id;
      if (!obj || !ref) continue;
      if (!admission.accepted.includes(ref)) {
        if (!trustReport.some((r) => r.ref === entry.path)) trustReport.push({ ref, status: 'quarantined', reason: quarantineByRef.get(ref) ?? 'trust evidence not admitted' });
        continue;
      }
      const target = path.join(engine.homeDir, ...entry.path.split('/'));
      try {
        publishImmutable(importStaging, target, fs.readFileSync(path.join(packageDir, ...entry.path.split('/'))), entry.sha256, undefined, trustDirSyncBatch);
        trustReport.push({ ref, status: 'accepted' });
      } catch (error) {
        trustReport.push({ ref, status: 'quarantined', reason: (error as Error).message });
      }
    }
  } finally {
    try {
      for (const dir of trustDirSyncBatch) fsyncDirAbsolute(dir);
    } catch (e) {
      trustFlushError = e as Error;
    }
    trustDirSyncBatch.clear();
  }
  if (trustFlushError) throw trustFlushError;

  const fsck = engine.runFsck(namespaceId, spaceId, { rebuildSqlite: true });
  const unknownCount = scanUnknownRecordTypes(engine, layout.rootDir);
  const partial = fsck.txn_reports.some((r) => r.missing_local_only_blobs.length > 0) || manifest.excluded.some((e) => e.reason === 'sync_policy_not_approved');
  // round-10: resident revoked/retired residue is incident-response aftermath — visible in
  // fsck_statuses forever (never hidden) but NOT fresh quarantine signal; otherwise every
  // post-incident import reports quarantined forever and operators learn to ignore the
  // report exactly when a NEW corruption tier arrives.
  const quarantined = fsck.txn_reports.some((r) =>
    r.status !== 'verified' && r.status !== 'resident_revoked_unverified_txn' && r.status !== 'resident_retired_unverified_txn');
  return {
    ...baseReport,
    package_id: manifest.package_id,
    status: quarantined ? 'imported_quarantined' : partial ? 'partial_blobs_local_only' : 'imported_verified',
    imported_files: imported,
    idempotent_files: idempotent,
    trust_evidence: trustReport,
    trust_stale_unknown: trustReport.some((r) => r.status === 'quarantined'),
    uninterpreted_remote_records: unknownCount,
    fsck_ok: fsck.ok,
    fsck_statuses: fsck.txn_reports.map((r) => ({ txn_id: r.txn_id, status: r.status, ...(r.reason ? { reason: r.reason } : {}) })),
  };
}

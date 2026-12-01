import os from 'node:os';
import { DatabaseSync } from 'node:sqlite';
import { canonicalJson, canonicalSha256, sha256Hex } from '../../core/canonical.js';
import type {
  CertifiedProjectionWriteMeta,
  CertifiedProjectionWriteResult,
  ProjectionConflict,
  ProjectionConflictParticipant,
  ProjectionStore,
} from '../../core/registry.js';
import type { ClockPort } from '../../core/ports.js';
import type {
  ConfirmationProof,
  FsckTxnStatus,
  JournalEventRecord,
  LeaseInfo,
  LeaseState,
  LineageAnchor,
  LineageProjectionHealth,
} from '../../core/types.js';

export class SystemClock implements ClockPort {
  private readonly domainId: string;
  private readonly bootEpochId: string;

  constructor(clockDomainId?: string, bootEpoch?: string) {
    this.domainId =
      clockDomainId ??
      `clk_${sha256Hex(`${os.hostname()}|${os.platform()}|${os.arch()}`).slice(0, 12)}`;
    // Quantize approximate OS boot wall-time to 30s bucket so normal jitter keeps same boot_epoch
    // while genuine reboots produce a distinct epoch.
    const approxBootBucket = Math.floor((Date.now() - os.uptime() * 1000) / 30000);
    this.bootEpochId = bootEpoch ?? `boot_${approxBootBucket}`;
  }

  clockDomainId(): string {
    return this.domainId;
  }

  bootEpoch(): string {
    return this.bootEpochId;
  }

  monotonicNs(): bigint {
    return process.hrtime.bigint();
  }

  wallIso(): string {
    return new Date().toISOString();
  }

  isClockContinuityUncertain(
    recordedClockDomainId: string,
    recordedBootEpoch: string,
  ): boolean {
    return (
      recordedClockDomainId !== this.domainId ||
      recordedBootEpoch !== this.bootEpochId
    );
  }
}

export interface LineageRow {
  lineage_id: string;
  space_id: string;
  head_anchor_id: string | null;
  last_seq: number;
  health: LineageProjectionHealth;
  is_coordinator: number;
  created_at: string;
}

export interface TxnLogRow {
  txn_id: string;
  space_id: string;
  state: 'preparing' | 'committed_pending_publish' | 'published' | 'aborted';
  owner_token: string;
  fencing_epoch: number;
  clock_domain_id: string;
  boot_epoch: string;
  lease_until_mono_ns: string;
  lease_state: LeaseState;
  pid: number;
  manifest_hash: string | null;
  affected_lineages_json: string;
  expected_parent_heads_json: string;
  expected_journal_head: string | null;
  created_at: string;
  updated_at: string;
}

export const STATE_SCHEMA_DDL = `
      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS spaces (
        space_id TEXT PRIMARY KEY,
        namespace_id TEXT NOT NULL,
        coordinator_lineage_id TEXT NOT NULL,
        coordinator_epoch INTEGER NOT NULL DEFAULT 1,
        journal_head_id TEXT,
        journal_last_seq INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS lineages (
        lineage_id TEXT PRIMARY KEY,
        space_id TEXT NOT NULL,
        head_anchor_id TEXT,
        last_seq INTEGER NOT NULL DEFAULT 0,
        health TEXT NOT NULL DEFAULT 'complete',
        is_coordinator INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS anchors (
        anchor_id TEXT PRIMARY KEY,
        space_id TEXT NOT NULL,
        lineage_id TEXT NOT NULL,
        commit_txn_id TEXT NOT NULL,
        parents_json TEXT NOT NULL,
        anchor_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS lineage_edges (
        child_anchor_id TEXT NOT NULL,
        parent_anchor_id TEXT NOT NULL,
        PRIMARY KEY (child_anchor_id, parent_anchor_id)
      );

      CREATE TABLE IF NOT EXISTS txn_log (
        txn_id TEXT PRIMARY KEY,
        space_id TEXT NOT NULL,
        state TEXT NOT NULL,
        owner_token TEXT NOT NULL,
        fencing_epoch INTEGER NOT NULL,
        clock_domain_id TEXT NOT NULL,
        boot_epoch TEXT NOT NULL,
        lease_until_mono_ns TEXT NOT NULL,
        lease_state TEXT NOT NULL DEFAULT 'active',
        pid INTEGER NOT NULL,
        manifest_hash TEXT,
        affected_lineages_json TEXT NOT NULL,
        expected_parent_heads_json TEXT NOT NULL,
        expected_journal_head TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS lineage_leases (
        lineage_id TEXT PRIMARY KEY,
        txn_id TEXT NOT NULL,
        owner_token TEXT NOT NULL,
        fencing_epoch INTEGER NOT NULL,
        clock_domain_id TEXT NOT NULL,
        boot_epoch TEXT NOT NULL,
        lease_until_mono_ns TEXT NOT NULL,
        lease_state TEXT NOT NULL DEFAULT 'active',
        pid INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS journal_events_proj (
        journal_event_id TEXT PRIMARY KEY,
        space_id TEXT NOT NULL,
        coordinator_lineage_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        actor_lineage_id TEXT NOT NULL,
        commit_txn_id TEXT NOT NULL,
        coordinator_epoch INTEGER NOT NULL,
        seq INTEGER NOT NULL,
        event_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS mailbox_proj (
        message_id TEXT PRIMARY KEY,
        from_lineage_id TEXT NOT NULL,
        target_lineage_id TEXT NOT NULL,
        status TEXT NOT NULL,
        batch_id TEXT,
        lease_until_mono_ns TEXT,
        payload_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS blobs_index (
        sha256 TEXT PRIMARY KEY,
        byte_length INTEGER NOT NULL,
        sync_policy TEXT NOT NULL,
        manifest_json TEXT NOT NULL,
        ref_count INTEGER NOT NULL DEFAULT 1,
        orphan_since TEXT
      );

      CREATE TABLE IF NOT EXISTS resource_epochs (
        resource_id TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        txn_id TEXT NOT NULL,
        claimed_at TEXT NOT NULL,
        PRIMARY KEY (resource_id, epoch)
      );

      CREATE TABLE IF NOT EXISTS event_fingerprints (
        event_id TEXT PRIMARY KEY,
        namespace_id TEXT NOT NULL,
        space_id TEXT NOT NULL,
        lineage_id TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS fsck_quarantine (
        txn_id TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        reason TEXT NOT NULL,
        detected_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS projections (
        space_id TEXT NOT NULL,
        projection_name TEXT NOT NULL,
        proj_key TEXT NOT NULL,
        value_json TEXT NOT NULL,
        txn_id TEXT NOT NULL,
        PRIMARY KEY (space_id, projection_name, proj_key)
      );

      CREATE TABLE IF NOT EXISTS projection_certified_writes (
        space_id TEXT NOT NULL,
        projection_name TEXT NOT NULL,
        proj_key TEXT NOT NULL,
        resource_id TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        certificate_sha256 TEXT NOT NULL,
        outcome TEXT NOT NULL,
        value_canonical_sha256 TEXT NOT NULL,
        value_json TEXT NOT NULL,
        txn_id TEXT NOT NULL,
        PRIMARY KEY (
          space_id, projection_name, proj_key, resource_id, epoch,
          certificate_sha256, outcome, value_canonical_sha256, txn_id
        )
      );

      CREATE TABLE IF NOT EXISTS consumed_confirmation_nonces (
        nonce TEXT PRIMARY KEY,
        content_sha256 TEXT NOT NULL,
        purpose TEXT NOT NULL,
        channel TEXT NOT NULL,
        consumed_at TEXT NOT NULL
      );
`;

/** Hash of the storage layout; a root written under any other layout is refused, never migrated. */
export const STATE_FORMAT_FINGERPRINT = sha256Hex(STATE_SCHEMA_DDL.replace(/\s+/g, ' ').trim()).slice(0, 16);

export class StorageFormatMismatchError extends Error {
  constructor(dbPath: string, found: string | null, expected = STATE_FORMAT_FINGERPRINT) {
    super(
      `Storage at ${dbPath} uses format ${found ?? '(unknown)'}, this build expects ${expected}; ` +
        're-init or adopt into a fresh THREADPASS_HOME (old layouts are not migrated)',
    );
    this.name = 'StorageFormatMismatchError';
  }
}

export class StateStore {
  public readonly db: DatabaseSync;

  constructor(public readonly dbPath: string, private readonly expectedFormatFingerprint = STATE_FORMAT_FINGERPRINT) {
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA synchronous = FULL;');
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.migrate();
  }

  private migrate(): void {
    const hasTables =
      Number(
        (this.db.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'table'").get() as { n: number })
          .n,
      ) > 0;
    if (hasTables) {
      const hasMeta = this.db
        .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'")
        .get();
      const row = hasMeta
        ? (this.db.prepare("SELECT value FROM meta WHERE key = 'format_fingerprint'").get() as
            | { value: string }
            | undefined)
        : undefined;
      if (row?.value !== this.expectedFormatFingerprint) {
        this.db.close();
        throw new StorageFormatMismatchError(this.dbPath, row?.value ?? null, this.expectedFormatFingerprint);
      }
      return;
    }
    this.db.exec(STATE_SCHEMA_DDL);
    this.db
      .prepare("INSERT INTO meta(key, value) VALUES ('format_fingerprint', ?)")
      .run(this.expectedFormatFingerprint);
  }

  close(): void {
    this.db.close();
  }

  runImmediate<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const res = fn();
      this.db.exec('COMMIT;');
      return res;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  nextFencingEpoch(): number {
    const row = this.db
      .prepare("SELECT value FROM meta WHERE key = 'global_fencing_epoch'")
      .get() as { value: string } | undefined;
    const next = row ? Number(row.value) + 1 : 1;
    this.db
      .prepare(
        "INSERT INTO meta(key, value) VALUES ('global_fencing_epoch', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      )
      .run(String(next));
    return next;
  }

  getSpace(spaceId: string): {
    space_id: string;
    namespace_id: string;
    coordinator_lineage_id: string;
    coordinator_epoch: number;
    journal_head_id: string | null;
    journal_last_seq: number;
  } | null {
    const row = this.db
      .prepare('SELECT * FROM spaces WHERE space_id = ?')
      .get(spaceId) as
      | {
          space_id: string;
          namespace_id: string;
          coordinator_lineage_id: string;
          coordinator_epoch: number;
          journal_head_id: string | null;
          journal_last_seq: number;
        }
      | undefined;
    return row ?? null;
  }

  listSpaces(): Array<{
    space_id: string;
    namespace_id: string;
    coordinator_lineage_id: string;
    coordinator_epoch: number;
    journal_head_id: string | null;
    journal_last_seq: number;
  }> {
    return this.db.prepare('SELECT * FROM spaces ORDER BY created_at').all() as Array<{
      space_id: string;
      namespace_id: string;
      coordinator_lineage_id: string;
      coordinator_epoch: number;
      journal_head_id: string | null;
      journal_last_seq: number;
    }>;
  }

  getLineage(lineageId: string): LineageRow | null {
    const row = this.db
      .prepare('SELECT * FROM lineages WHERE lineage_id = ?')
      .get(lineageId) as LineageRow | undefined;
    return row ?? null;
  }

  listLineages(spaceId?: string): LineageRow[] {
    if (spaceId) {
      return this.db
        .prepare('SELECT * FROM lineages WHERE space_id = ? ORDER BY created_at')
        .all(spaceId) as unknown as LineageRow[];
    }
    return this.db
      .prepare('SELECT * FROM lineages ORDER BY created_at')
      .all() as unknown as LineageRow[];
  }

  getAnchor(anchorId: string): LineageAnchor | null {
    const row = this.db
      .prepare('SELECT anchor_json FROM anchors WHERE anchor_id = ?')
      .get(anchorId) as { anchor_json: string } | undefined;
    return row ? (JSON.parse(row.anchor_json) as LineageAnchor) : null;
  }

  listAnchors(spaceId?: string): LineageAnchor[] {
    const rows = (spaceId
      ? this.db
          .prepare('SELECT anchor_json FROM anchors WHERE space_id = ? ORDER BY created_at')
          .all(spaceId)
      : this.db.prepare('SELECT anchor_json FROM anchors ORDER BY created_at').all()) as Array<{
      anchor_json: string;
    }>;
    return rows.map((r) => JSON.parse(r.anchor_json) as LineageAnchor);
  }

  getTxn(txnId: string): TxnLogRow | null {
    const row = this.db
      .prepare('SELECT * FROM txn_log WHERE txn_id = ?')
      .get(txnId) as TxnLogRow | undefined;
    return row ?? null;
  }

  listPendingTxns(): TxnLogRow[] {
    return this.db
      .prepare(
        "SELECT * FROM txn_log WHERE state IN ('preparing', 'committed_pending_publish') ORDER BY created_at",
      )
      .all() as unknown as TxnLogRow[];
  }

  listJournalEvents(spaceId: string): JournalEventRecord[] {
    const rows = this.db
      .prepare(
        'SELECT event_json FROM journal_events_proj WHERE space_id = ? ORDER BY seq ASC',
      )
      .all(spaceId) as Array<{ event_json: string }>;
    return rows.map((r) => JSON.parse(r.event_json) as JournalEventRecord);
  }

  /** Highest claimed generation of a fenced resource (0 when never claimed). */
  currentResourceEpoch(resourceId: string): number {
    const row = this.db
      .prepare('SELECT MAX(epoch) AS e FROM resource_epochs WHERE resource_id = ?')
      .get(resourceId) as { e: number | null } | undefined;
    return Number(row?.e ?? 0);
  }

  /** Claims `epoch` for `resourceId`; false when another transaction already holds it. */
  claimResourceEpoch(resourceId: string, epoch: number, txnId: string, claimedAt: string): boolean {
    const r = this.db
      .prepare(
        'INSERT OR IGNORE INTO resource_epochs(resource_id, epoch, txn_id, claimed_at) VALUES (?, ?, ?, ?)',
      )
      .run(resourceId, epoch, txnId, claimedAt);
    return Number(r.changes) > 0;
  }

  lookupEventFingerprints(eventIds: readonly string[]): Array<{
    event_id: string;
    namespace_id: string;
    space_id: string;
    lineage_id: string;
  }> {
    if (eventIds.length === 0) return [];
    const results: Array<{
      event_id: string;
      namespace_id: string;
      space_id: string;
      lineage_id: string;
    }> = [];
    const stmt = this.db.prepare(
      'SELECT event_id, namespace_id, space_id, lineage_id FROM event_fingerprints WHERE event_id = ?',
    );
    for (const id of eventIds) {
      const row = stmt.get(id) as
        | {
            event_id: string;
            namespace_id: string;
            space_id: string;
            lineage_id: string;
          }
        | undefined;
      if (row) results.push(row);
    }
    return results;
  }

  markLeaseUnknown(txnId: string, nowIso: string): void {
    this.runImmediate(() => {
      this.db
        .prepare("UPDATE txn_log SET lease_state = 'unknown', updated_at = ? WHERE txn_id = ?")
        .run(nowIso, txnId);
      this.db
        .prepare("UPDATE lineage_leases SET lease_state = 'unknown' WHERE txn_id = ?")
        .run(txnId);
    });
  }

  listQuarantined(): Array<{
    txn_id: string;
    status: FsckTxnStatus;
    reason: string;
    detected_at: string;
  }> {
    return this.db.prepare('SELECT * FROM fsck_quarantine').all() as Array<{
      txn_id: string;
      status: FsckTxnStatus;
      reason: string;
      detected_at: string;
    }>;
  }

  getLeaseInfo(txnId: string): LeaseInfo | null {
    const row = this.getTxn(txnId);
    if (!row) return null;
    return {
      txn_id: row.txn_id,
      owner_token: row.owner_token,
      clock_domain_id: row.clock_domain_id,
      boot_epoch: row.boot_epoch,
      lease_until_mono_ns: row.lease_until_mono_ns,
      fencing_epoch: row.fencing_epoch,
      pid: row.pid,
      state: row.lease_state,
    };
  }

  private refreshCertifiedProjection(
    spaceId: string,
    projection: string,
    key: string,
  ): { maxEpoch: number; conflicted: boolean } {
    const rows = this.db
      .prepare(
        `SELECT resource_id, epoch, certificate_sha256, outcome, value_canonical_sha256, value_json, txn_id
         FROM projection_certified_writes
         WHERE space_id = ? AND projection_name = ? AND proj_key = ?
         ORDER BY epoch DESC, resource_id, certificate_sha256, outcome, value_canonical_sha256, txn_id`,
      )
      .all(spaceId, projection, key) as Array<{
      resource_id: string;
      epoch: number;
      certificate_sha256: string;
      outcome: string;
      value_canonical_sha256: string;
      value_json: string;
      txn_id: string;
    }>;
    if (rows.length === 0) {
      this.db
        .prepare('DELETE FROM projections WHERE space_id = ? AND projection_name = ? AND proj_key = ?')
        .run(spaceId, projection, key);
      return { maxEpoch: 0, conflicted: false };
    }
    const maxEpoch = rows[0].epoch;
    const maxRows = rows.filter((r) => r.epoch === maxEpoch);
    const semanticWrites = new Map<string, typeof maxRows>();
    for (const row of maxRows) {
      const semanticKey = canonicalJson([
        row.resource_id,
        row.certificate_sha256,
        row.outcome,
        row.value_canonical_sha256,
      ]);
      const bucket = semanticWrites.get(semanticKey) ?? [];
      bucket.push(row);
      semanticWrites.set(semanticKey, bucket);
    }
    if (semanticWrites.size > 1) {
      this.db
        .prepare('DELETE FROM projections WHERE space_id = ? AND projection_name = ? AND proj_key = ?')
        .run(spaceId, projection, key);
      return { maxEpoch, conflicted: true };
    }
    const winner = [...semanticWrites.values()][0][0];
    this.db
      .prepare(
        `INSERT INTO projections(space_id, projection_name, proj_key, value_json, txn_id) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(space_id, projection_name, proj_key) DO UPDATE SET value_json = excluded.value_json, txn_id = excluded.txn_id`,
      )
      .run(spaceId, projection, key, winner.value_json, winner.txn_id);
    return { maxEpoch, conflicted: false };
  }

  private putCertifiedProjection(
    spaceId: string,
    txnId: string,
    projection: string,
    key: string,
    value: unknown,
    meta: CertifiedProjectionWriteMeta,
  ): CertifiedProjectionWriteResult {
    if (!meta.resource_id || !meta.certificate_sha256 || !meta.outcome) {
      throw new Error('certified projection writes require resource_id, certificate_sha256, and outcome');
    }
    if (!Number.isInteger(meta.epoch) || meta.epoch < 0) {
      throw new Error(`certified projection epoch for ${meta.resource_id} must be a non-negative integer`);
    }
    const valueJson = canonicalJson(value);
    const valueHash = canonicalSha256(value);
    const inserted = this.db
      .prepare(
        `INSERT OR IGNORE INTO projection_certified_writes(
          space_id, projection_name, proj_key, resource_id, epoch,
          certificate_sha256, outcome, value_canonical_sha256, value_json, txn_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        spaceId,
        projection,
        key,
        meta.resource_id,
        meta.epoch,
        meta.certificate_sha256,
        meta.outcome,
        valueHash,
        valueJson,
        txnId,
      );
    const state = this.refreshCertifiedProjection(spaceId, projection, key);
    if (Number(inserted.changes) === 0) return { status: 'idempotent_replay' };
    if (state.conflicted && state.maxEpoch === meta.epoch) return { status: 'quarantined_conflict' };
    if (state.maxEpoch > meta.epoch) return { status: 'lower_epoch' };
    return { status: 'activated' };
  }

  private certifiedProjectionConflicts(spaceId?: string, projection?: string): ProjectionConflict[] {
    const clauses: string[] = [];
    const args: string[] = [];
    if (spaceId !== undefined) {
      clauses.push('space_id = ?');
      args.push(spaceId);
    }
    if (projection !== undefined) {
      clauses.push('projection_name = ?');
      args.push(projection);
    }
    const where = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
    const rows = this.db
      .prepare(
        `SELECT space_id, projection_name, proj_key, resource_id, epoch, certificate_sha256, outcome,
                value_canonical_sha256, txn_id
         FROM projection_certified_writes
         ${where}
         ORDER BY space_id, projection_name, proj_key, resource_id, epoch,
                  certificate_sha256, outcome, value_canonical_sha256, txn_id`,
      )
      .all(...args) as Array<{
      space_id: string;
      projection_name: string;
      proj_key: string;
      resource_id: string;
      epoch: number;
      certificate_sha256: string;
      outcome: string;
      value_canonical_sha256: string;
      txn_id: string;
    }>;
    const groups = new Map<string, typeof rows>();
    for (const row of rows) {
      const groupKey = canonicalJson([
        row.space_id,
        row.projection_name,
        row.proj_key,
        row.epoch,
      ]);
      const bucket = groups.get(groupKey) ?? [];
      bucket.push(row);
      groups.set(groupKey, bucket);
    }
    const conflicts: ProjectionConflict[] = [];
    for (const bucket of groups.values()) {
      const semanticKeys = new Set(
        bucket.map((row) =>
          canonicalJson([row.certificate_sha256, row.outcome, row.value_canonical_sha256]),
        ),
      );
      if (semanticKeys.size <= 1) continue;
      const first = bucket[0];
      const participants: ProjectionConflictParticipant[] = bucket.map((row) => ({
        resource_id: row.resource_id,
        epoch: row.epoch,
        certificate_sha256: row.certificate_sha256,
        outcome: row.outcome,
        value_canonical_sha256: row.value_canonical_sha256,
        txn_id: row.txn_id,
      }));
      conflicts.push({
        space_id: first.space_id,
        projection_name: first.projection_name,
        key: first.proj_key,
        resource_id: first.resource_id,
        epoch: first.epoch,
        conflict_sha256: canonicalSha256({
          space_id: first.space_id,
          projection_name: first.projection_name,
          key: first.proj_key,
          resource_id: first.resource_id,
          epoch: first.epoch,
          participants,
        }),
        participants,
      });
    }
    return conflicts;
  }

  /**
   * Generic projection view of one space. Without `spaceId` it is a read-only view over every space
   * in this store; writes need a space and the committing transaction id.
   */
  projections(spaceId?: string, txnId?: string): ProjectionStore {
    const db = this.db;
    const scope = spaceId === undefined ? '' : ' AND space_id = ?';
    const scopeArgs = spaceId === undefined ? [] : [spaceId];
    const writable = (): { space: string; txn: string } => {
      if (spaceId === undefined || txnId === undefined) {
        throw new Error('projection writes require a space and a transaction id');
      }
      return { space: spaceId, txn: txnId };
    };
    return {
      get: <T>(projection: string, key: string): T | undefined => {
        const row = db
          .prepare(
            `SELECT value_json FROM projections WHERE projection_name = ? AND proj_key = ?${scope} ORDER BY space_id LIMIT 1`,
          )
          .get(projection, key, ...scopeArgs) as { value_json: string } | undefined;
        return row ? (JSON.parse(row.value_json) as T) : undefined;
      },
      list: <T>(projection: string) =>
        (
          db
            .prepare(
              `SELECT proj_key, value_json FROM projections WHERE projection_name = ?${scope} ORDER BY space_id, proj_key`,
            )
            .all(projection, ...scopeArgs) as Array<{ proj_key: string; value_json: string }>
        ).map((r) => ({ key: r.proj_key, value: JSON.parse(r.value_json) as T })),
      put: (projection, key, value) => {
        const w = writable();
        db.prepare(
          `INSERT INTO projections(space_id, projection_name, proj_key, value_json, txn_id) VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(space_id, projection_name, proj_key) DO UPDATE SET value_json = excluded.value_json, txn_id = excluded.txn_id`,
        ).run(w.space, projection, key, canonicalJson(value), w.txn);
      },
      putCertified: (projection, key, value, meta) => {
        const w = writable();
        return this.putCertifiedProjection(w.space, w.txn, projection, key, value, meta);
      },
      listCertifiedConflicts: (projection) => this.certifiedProjectionConflicts(spaceId, projection),
      delete: (projection, key) => {
        const w = writable();
        db.prepare('DELETE FROM projections WHERE space_id = ? AND projection_name = ? AND proj_key = ?').run(
          w.space,
          projection,
          key,
        );
      },
      claimEpoch: (resourceId, epoch) => {
        const w = writable();
        this.claimResourceEpoch(resourceId, epoch, w.txn, '');
      },
    };
  }

  hasConsumedConfirmationNonce(nonce: string): boolean {
    const row = this.db
      .prepare('SELECT 1 AS found FROM consumed_confirmation_nonces WHERE nonce = ?')
      .get(nonce) as { found: number } | undefined;
    return Boolean(row?.found);
  }

  consumeConfirmationNonce(proof: ConfirmationProof, consumedAt: string): void {
    this.db
      .prepare(
        `INSERT OR IGNORE INTO consumed_confirmation_nonces(
          nonce, content_sha256, purpose, channel, consumed_at
        ) VALUES (?, ?, ?, ?, ?)`,
      )
      .run(proof.nonce, proof.content_sha256, proof.purpose, proof.channel, consumedAt);
  }

  /**
   * Atomically claims a confirmation nonce via SQLite PRIMARY KEY enforcement.
   * Returns `true` iff this statement inserted the nonce for the first time.
   */
  claimConfirmationNonceStrict(proof: ConfirmationProof, consumedAt: string): boolean {
    const info = this.db
      .prepare(
        `INSERT OR IGNORE INTO consumed_confirmation_nonces(
          nonce, content_sha256, purpose, channel, consumed_at
        ) VALUES (?, ?, ?, ?, ?)`,
      )
      .run(proof.nonce, proof.content_sha256, proof.purpose, proof.channel, consumedAt);
    return Number(info.changes) === 1;
  }
}

/**
 * Device-wide SQLite nonce ledger (`<homeDir>/confirmation-nonces.sqlite`) enforcing
 * strict single-use ConfirmationProof consumption across ALL namespaces, spaces, and concurrent processes.
 */
export class GlobalConfirmationNonceStore {
  public readonly db: DatabaseSync;

  constructor(dbPath: string) {
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA synchronous = FULL;');
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS global_consumed_confirmation_nonces (
        nonce TEXT PRIMARY KEY,
        namespace_id TEXT NOT NULL,
        space_id TEXT NOT NULL,
        txn_id TEXT NOT NULL,
        content_sha256 TEXT NOT NULL,
        purpose TEXT NOT NULL,
        channel TEXT NOT NULL,
        consumed_at TEXT NOT NULL
      );
    `);
  }

  close(): void {
    this.db.close();
  }

  hasConsumed(nonce: string): boolean {
    const row = this.db
      .prepare('SELECT 1 AS found FROM global_consumed_confirmation_nonces WHERE nonce = ?')
      .get(nonce) as { found: number } | undefined;
    return Boolean(row?.found);
  }

  /**
   * Atomically claims every proof nonce in a single `BEGIN IMMEDIATE` transaction.
   * Fails closed (rolling back all claims in this batch) if any nonce was already consumed
   * by another transaction, space, or namespace.
   */
  claimStrictBatch(
    proofs: readonly ConfirmationProof[],
    scope: { namespaceId: string; spaceId: string; txnId: string; consumedAt: string },
  ): { ok: true } | { ok: false; conflictingNonce: string } {
    if (proofs.length === 0) return { ok: true };
    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const insertStmt = this.db.prepare(
        `INSERT OR IGNORE INTO global_consumed_confirmation_nonces(
          nonce, namespace_id, space_id, txn_id, content_sha256, purpose, channel, consumed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      const ownerStmt = this.db.prepare(
        `SELECT namespace_id, space_id, txn_id FROM global_consumed_confirmation_nonces WHERE nonce = ?`,
      );
      for (const proof of proofs) {
        const info = insertStmt.run(
          proof.nonce,
          scope.namespaceId,
          scope.spaceId,
          scope.txnId,
          proof.content_sha256,
          proof.purpose,
          proof.channel,
          scope.consumedAt,
        );
        if (Number(info.changes) !== 1) {
          const existing = ownerStmt.get(proof.nonce) as
            | { namespace_id: string; space_id: string; txn_id: string }
            | undefined;
          const sameTxn =
            existing &&
            existing.namespace_id === scope.namespaceId &&
            existing.space_id === scope.spaceId &&
            existing.txn_id === scope.txnId;
          if (!sameTxn) {
            this.db.exec('ROLLBACK;');
            return { ok: false, conflictingNonce: proof.nonce };
          }
        }
      }
      this.db.exec('COMMIT;');
      return { ok: true };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  recordIdempotentBatch(
    entries: ReadonlyArray<{ proof: ConfirmationProof; consumedAt: string }>,
    scope: { namespaceId: string; spaceId: string; txnId: string },
  ): void {
    if (entries.length === 0) return;
    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const insertStmt = this.db.prepare(
        `INSERT OR IGNORE INTO global_consumed_confirmation_nonces(
          nonce, namespace_id, space_id, txn_id, content_sha256, purpose, channel, consumed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const { proof, consumedAt } of entries) {
        insertStmt.run(
          proof.nonce,
          scope.namespaceId,
          scope.spaceId,
          scope.txnId,
          proof.content_sha256,
          proof.purpose,
          proof.channel,
          consumedAt,
        );
      }
      this.db.exec('COMMIT;');
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // ignore
      }
      throw err;
    }
  }
}

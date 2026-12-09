import { generateKeyPairSync, createPrivateKey, createPublicKey, sign as edSign, verify as edVerify } from 'node:crypto';
import { canonicalJson, canonicalSha256, newId, sha256Hex } from '../../core/canonical.js';

export class QuorumUnavailableError extends Error {
  constructor(message = 'online consensus quorum unavailable') { super(message); this.name = 'QuorumUnavailableError'; }
}
export class QuorumCertificateError extends Error {
  constructor(message = 'invalid quorum certificate') { super(message); this.name = 'QuorumCertificateError'; }
}
export class QuorumConflictError extends Error {
  constructor(message: string) { super(message); this.name = 'QuorumConflictError'; }
}
export class LeaderFencingError extends Error {
  constructor(message = 'stale leader fencing epoch rejected') { super(message); this.name = 'LeaderFencingError'; }
}

export interface ConsensusMemberConfig {
  member_id: string;
  public_key_spki_b64: string;
}
export interface ConsensusConfig {
  quorum_epoch: number;
  members: ConsensusMemberConfig[];
  threshold: number;
}
export interface ConsensusMemberIdentity extends ConsensusMemberConfig {
  private_key_pkcs8_b64: string;
}
export interface QuorumCertificate {
  kind: 'quorum_certificate';
  quorum_epoch: number;
  config_hash: string;
  subject_hash: string;
  signatures: Array<{ member_id: string; signature_b64: string }>;
}
export interface LeaderLease {
  leader_id: string;
  fencing_epoch: number;
  clock_domain_id: string;
  boot_epoch: string;
  state: 'active' | 'unknown' | 'expired';
}
export interface QuorumRead<T> {
  value: T;
  authoritative: boolean;
  stale_read: boolean;
  as_of_certificate?: string;
}

function bytes(text: string): Uint8Array { return new TextEncoder().encode(text); }
function configHash(config: ConsensusConfig): string {
  return canonicalSha256({ quorum_epoch: config.quorum_epoch, threshold: config.threshold, members: config.members });
}
function signaturePayload(memberId: string, quorumEpoch: number, configDigest: string, subjectHash: string): string {
  return canonicalJson({ kind: 'quorum_signature', member_id: memberId, quorum_epoch: quorumEpoch, config_hash: configDigest, subject_hash: subjectHash });
}
function makeMember(): ConsensusMemberIdentity {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    member_id: newId('qmem', 8),
    public_key_spki_b64: Buffer.from(publicKey.export({ type: 'spki', format: 'der' })).toString('base64'),
    private_key_pkcs8_b64: Buffer.from(privateKey.export({ type: 'pkcs8', format: 'der' })).toString('base64'),
  };
}

/** In-memory quorum message/heartbeat/signature simulator. It is a test backend, not a trusted security boundary. */
export class MemoryQuorumBackend {
  private identities = new Map<string, ConsensusMemberIdentity>();
  private objects = new Map<string, Map<string, { bytes: Uint8Array; certificate_hash: string }>>();
  private logs = new Map<string, Map<string, Array<{ bytes: Uint8Array; certificate_hash: string }>>>();
  private reachable = new Set<string>();
  private leaderLeaseValue: LeaderLease;
  private latestCertHash: string | undefined;
  private issuedCertificateHashes = new Set<string>();

  constructor(private config: ConsensusConfig, members: ConsensusMemberIdentity[]) {
    if (config.threshold < Math.floor(config.members.length / 2) + 1) throw new Error('quorum threshold must be a majority');
    for (const member of members) {
      this.identities.set(member.member_id, member);
      this.reachable.add(member.member_id);
    }
    this.leaderLeaseValue = {
      leader_id: members[0]?.member_id ?? 'none', fencing_epoch: 1,
      clock_domain_id: 'memory-clock', boot_epoch: newId('boot', 6), state: 'active',
    };
  }

  static create(memberCount = 3): MemoryQuorumBackend {
    const members = Array.from({ length: memberCount }, () => makeMember());
    const config: ConsensusConfig = {
      quorum_epoch: 1,
      members: members.map(({ member_id, public_key_spki_b64 }) => ({ member_id, public_key_spki_b64 })),
      threshold: Math.floor(memberCount / 2) + 1,
    };
    return new MemoryQuorumBackend(config, members);
  }

  getConfig(): ConsensusConfig { return structuredClone(this.config); }
  getLeaderLease(): LeaderLease { return { ...this.leaderLeaseValue }; }
  setLeaderLease(lease: LeaderLease): void { this.leaderLeaseValue = { ...lease }; }
  setReachableMembers(memberIds: readonly string[]): void {
    this.reachable = new Set(memberIds.filter((id) => this.identities.has(id)));
  }
  resetReachable(): void { this.reachable = new Set(this.config.members.map((m) => m.member_id)); }
  reachableMembers(): string[] { return this.config.members.map((m) => m.member_id).filter((id) => this.reachable.has(id)); }
  quorumAvailable(): boolean { return this.reachableMembers().length >= this.config.threshold; }
  memberIds(): string[] { return this.config.members.map((m) => m.member_id); }

  private requireLeaderFencing(lease?: LeaderLease): void {
    if (!lease) return;
    if (lease.state !== 'active' || lease.leader_id !== this.leaderLeaseValue.leader_id || lease.fencing_epoch < this.leaderLeaseValue.fencing_epoch) {
      throw new LeaderFencingError();
    }
  }

  requestCertificate(subject: unknown, lease?: LeaderLease): QuorumCertificate {
    this.requireLeaderFencing(lease);
    const reachable = this.reachableMembers();
    if (reachable.length < this.config.threshold) throw new QuorumUnavailableError();
    const subjectHash = canonicalSha256(subject);
    const cfgHash = configHash(this.config);
    const signatures = reachable.map((memberId) => {
      const identity = this.identities.get(memberId)!;
      const key = createPrivateKey({ key: Buffer.from(identity.private_key_pkcs8_b64, 'base64'), format: 'der', type: 'pkcs8' });
      const sig = edSign(null, Buffer.from(signaturePayload(memberId, this.config.quorum_epoch, cfgHash, subjectHash)), key);
      return { member_id: memberId, signature_b64: sig.toString('base64') };
    });
    const cert: QuorumCertificate = { kind: 'quorum_certificate', quorum_epoch: this.config.quorum_epoch, config_hash: cfgHash, subject_hash: subjectHash, signatures };
    this.latestCertHash = canonicalSha256(cert);
    this.issuedCertificateHashes.add(this.latestCertHash);
    return cert;
  }

  verifyCertificate(cert: QuorumCertificate, subject: unknown): boolean {
    if (cert.kind !== 'quorum_certificate' || cert.quorum_epoch !== this.config.quorum_epoch) return false;
    if (cert.config_hash !== configHash(this.config) || cert.subject_hash !== canonicalSha256(subject)) return false;
    const allowed = new Map(this.config.members.map((m) => [m.member_id, m.public_key_spki_b64]));
    const seen = new Set<string>();
    let valid = 0;
    for (const sig of cert.signatures) {
      if (seen.has(sig.member_id)) return false;
      seen.add(sig.member_id);
      const publicB64 = allowed.get(sig.member_id);
      if (!publicB64) continue;
      try {
        const key = createPublicKey({ key: Buffer.from(publicB64, 'base64'), format: 'der', type: 'spki' });
        const payload = signaturePayload(sig.member_id, cert.quorum_epoch, cert.config_hash, cert.subject_hash);
        if (edVerify(null, Buffer.from(payload), key, Buffer.from(sig.signature_b64, 'base64'))) valid += 1;
      } catch { return false; }
    }
    return valid >= this.config.threshold;
  }

  certificateHash(cert: QuorumCertificate): string { return canonicalSha256(cert); }

  private requireIssuedCertificate(cert: QuorumCertificate): void {
    if (cert.quorum_epoch !== this.config.quorum_epoch || !this.issuedCertificateHashes.has(canonicalSha256(cert))) {
      throw new QuorumCertificateError('mutation certificate was not issued by current quorum');
    }
  }

  putIfAbsent(key: string, value: Uint8Array, cert: QuorumCertificate): void {
    this.requireIssuedCertificate(cert);
    if (!this.quorumAvailable()) throw new QuorumUnavailableError();
    const digest = sha256Hex(value);
    const certHash = canonicalSha256(cert);
    let saw = false;
    for (const member of this.reachableMembers()) {
      const existing = this.objects.get(member)?.get(key);
      if (existing) {
        saw = true;
        if (sha256Hex(existing.bytes) !== digest) throw new QuorumConflictError(`object conflict: ${key}`);
      }
    }
    if (saw) return;
    for (const member of this.reachableMembers()) {
      if (!this.objects.has(member)) this.objects.set(member, new Map());
      this.objects.get(member)!.set(key, { bytes: new Uint8Array(value), certificate_hash: certHash });
    }
  }

  casObject(key: string, expected: Uint8Array | null, value: Uint8Array, cert: QuorumCertificate): void {
    this.requireIssuedCertificate(cert);
    if (!this.quorumAvailable()) throw new QuorumUnavailableError();
    const certHash = canonicalSha256(cert);
    const expectedHash = expected ? sha256Hex(expected) : null;
    for (const member of this.reachableMembers()) {
      const existing = this.objects.get(member)?.get(key);
      const actualHash = existing ? sha256Hex(existing.bytes) : null;
      if (actualHash !== expectedHash) throw new QuorumConflictError(`object CAS conflict: ${key}`);
    }
    for (const member of this.reachableMembers()) {
      if (!this.objects.has(member)) this.objects.set(member, new Map());
      this.objects.get(member)!.set(key, { bytes: new Uint8Array(value), certificate_hash: certHash });
    }
  }

  appendIfSeq(logId: string, expectedNextSeq: number, value: Uint8Array, cert: QuorumCertificate): { seq: number } {
    this.requireIssuedCertificate(cert);
    if (!this.quorumAvailable()) throw new QuorumUnavailableError();
    const certHash = canonicalSha256(cert);
    const reachable = this.reachableMembers();
    const lengths = reachable.map((member) => this.logs.get(member)?.get(logId)?.length ?? 0);
    const actual = Math.max(...lengths, 0) + 1;
    if (actual !== expectedNextSeq) throw new QuorumConflictError(`quorum log seq conflict on ${logId}: expected=${expectedNextSeq} actual=${actual}`);
    for (const member of reachable) {
      if (!this.logs.has(member)) this.logs.set(member, new Map());
      if (!this.logs.get(member)!.has(logId)) this.logs.get(member)!.set(logId, []);
      this.logs.get(member)!.get(logId)!.push({ bytes: new Uint8Array(value), certificate_hash: certHash });
    }
    this.indexLogEntry(logId, expectedNextSeq, value);
    return { seq: expectedNextSeq };
  }

  objectVersions(key: string): Array<{ bytes: Uint8Array; certificate_hash: string }> {
    const out: Array<{ bytes: Uint8Array; certificate_hash: string }> = [];
    for (const member of this.config.members.map((m) => m.member_id)) {
      if (!this.reachable.has(member)) continue;
      const obj = this.objects.get(member)?.get(key);
      if (obj) out.push({ bytes: new Uint8Array(obj.bytes), certificate_hash: obj.certificate_hash });
    }
    return out;
  }

  readObject(key: string): QuorumRead<Uint8Array | null> {
    const versions = this.objectVersions(key);
    if (versions.length === 0) return { value: null, authoritative: this.quorumAvailable(), stale_read: !this.quorumAvailable(), ...(this.latestCertHash ? { as_of_certificate: this.latestCertHash } : {}) };
    const firstHash = sha256Hex(versions[0].bytes);
    if (!versions.every((v) => sha256Hex(v.bytes) === firstHash)) throw new QuorumConflictError(`divergent object replicas: ${key}`);
    const authoritative = versions.length >= this.config.threshold && this.quorumAvailable();
    return { value: versions[0].bytes, authoritative, stale_read: !authoritative, ...(this.latestCertHash ? { as_of_certificate: this.latestCertHash } : {}) };
  }

  listObjects(prefix: string): QuorumRead<Array<{ key: string; bytes: Uint8Array }>> {
    const keys = new Set<string>();
    for (const objects of this.objects.values()) for (const key of objects.keys()) if (key.startsWith(prefix)) keys.add(key);
    const rows: Array<{ key: string; bytes: Uint8Array }> = [];
    for (const key of [...keys].sort()) {
      const read = this.readObject(key);
      if (read.value) rows.push({ key, bytes: read.value });
    }
    const authoritative = this.quorumAvailable();
    return { value: rows, authoritative, stale_read: !authoritative, ...(this.latestCertHash ? { as_of_certificate: this.latestCertHash } : {}) };
  }

  // L6 (ledger implementation): log-entry index. Query paths like isActivated previously
  // scanned every entry of every log on every miss — fine for the simulator's scale, but the
  // interface semantics it stands in for (a real backend's indexed lookup) were nowhere in
  // the code. The memory backend now maintains a real secondary index keyed by entry kind
  // and txn_id, populated at append and state-transfer time, so consumers exercise the same
  // access shape a production backend would offer. Kind-less or unparseable entries are
  // simply absent from the index; the scan fallback remains for entries that predate it.
  private logEntryIndex = new Map<string, Array<{ seq: number; bytes: Uint8Array }>>();

  private indexLogEntry(logId: string, seq: number, bytes: Uint8Array): void {
    try {
      const parsed = JSON.parse(new TextDecoder().decode(bytes)) as { kind?: string; txn_id?: string };
      if (!parsed.kind) return;
      const key = `${logId}${parsed.kind}${parsed.txn_id ?? ''}`;
      if (!this.logEntryIndex.has(key)) this.logEntryIndex.set(key, []);
      const list = this.logEntryIndex.get(key)!;
      if (!list.some((e) => e.seq === seq)) list.push({ seq, bytes: new Uint8Array(bytes) });
    } catch { /* unparseable entries are not indexed */ }
  }

  /** Indexed lookup of log entries by kind (and optionally txn_id). Falls back to a scan for entries predating the index. */
  findLogEntries(logId: string, kind: string, txnId?: string): Array<{ seq: number; bytes: Uint8Array }> {
    const key = `${logId}${kind}${txnId ?? ''}`;
    const indexed = this.logEntryIndex.get(key) ?? [];
    const scanned: Array<{ seq: number; bytes: Uint8Array }> = [];
    const entries = this.readLog(logId).value;
    entries.forEach((bytes, idx) => {
      try {
        const parsed = JSON.parse(new TextDecoder().decode(bytes)) as { kind?: string; txn_id?: string };
        if (parsed.kind !== kind) return;
        if (txnId !== undefined && parsed.txn_id !== txnId) return;
        if (!indexed.some((e) => e.seq === idx + 1)) scanned.push({ seq: idx + 1, bytes });
      } catch { /* not a matching entry */ }
    });
    return [...indexed, ...scanned];
  }

  readLog(logId: string): QuorumRead<Uint8Array[]> {
    let best: Array<{ bytes: Uint8Array; certificate_hash: string }> = [];
    let copies = 0;
    for (const member of this.config.members.map((m) => m.member_id)) {
      if (!this.reachable.has(member)) continue;
      const log = this.logs.get(member)?.get(logId) ?? [];
      if (log.length > 0) copies += 1;
      if (log.length > best.length) best = log;
    }
    const authoritative = copies >= this.config.threshold && this.quorumAvailable();
    return { value: best.map((entry) => new Uint8Array(entry.bytes)), authoritative, stale_read: !authoritative, ...(this.latestCertHash ? { as_of_certificate: this.latestCertHash } : {}) };
  }

  listLogIds(): string[] {
    const ids = new Set<string>();
    for (const memberLogs of this.logs.values()) for (const id of memberLogs.keys()) ids.add(id);
    return [...ids];
  }

  makeReconfiguration(memberCount = this.config.members.length): { config: ConsensusConfig; members: ConsensusMemberIdentity[]; subject: unknown } {
    const members = Array.from({ length: memberCount }, () => makeMember());
    const config: ConsensusConfig = {
      quorum_epoch: this.config.quorum_epoch + 1,
      members: members.map(({ member_id, public_key_spki_b64 }) => ({ member_id, public_key_spki_b64 })),
      threshold: Math.floor(memberCount / 2) + 1,
    };
    return { config, members, subject: { kind: 'quorum_reconfiguration', new_config_hash: configHash(config), from_quorum_epoch: this.config.quorum_epoch } };
  }

  applyReconfiguration(candidate: { config: ConsensusConfig; members: ConsensusMemberIdentity[]; subject: unknown }, cert: QuorumCertificate): void {
    if (!this.verifyCertificate(cert, candidate.subject)) throw new QuorumCertificateError('reconfiguration is not certified by old quorum');
    const expected = canonicalSha256({ kind: 'quorum_reconfiguration', new_config_hash: configHash(candidate.config), from_quorum_epoch: this.config.quorum_epoch });
    if (cert.subject_hash !== expected) throw new QuorumCertificateError('reconfiguration subject mismatch');
    // xiaoc 10r2-r6 probe: reconfiguration without state transfer is total committed-state
    // amnesia — objects and logs are keyed per member, so brand-new members start empty and
    // every read path iterating the new config sees nothing. Probe-verified consequences:
    // post-reconfig a fresh reader reports committed+activated transactions as never
    // activated and heads as absent; worse, the ORIGINAL genesis re-certifies at seq=1
    // (idempotency scan blind, null-parent preconditions match the empty state) and
    // re-activates — the consensus log restarts from scratch and history forks. State
    // continuity across membership change is THE safety property of reconfiguration, so the
    // new members must catch up with the union of all prior replicas before serving.
    const unionObjects = new Map<string, { bytes: Uint8Array; certificate_hash: string }>();
    for (const memberObjects of this.objects.values()) {
      for (const [key, value] of memberObjects) if (!unionObjects.has(key)) unionObjects.set(key, value);
    }
    const unionLogs = new Map<string, Array<{ bytes: Uint8Array; certificate_hash: string }>>();
    for (const memberLogs of this.logs.values()) {
      for (const [id, entries] of memberLogs) {
        const current = unionLogs.get(id) ?? [];
        if (entries.length > current.length) unionLogs.set(id, entries);
      }
    }
    // L1+L2 (ledger implementation): the transfer source is restricted to the OUTGOING
    // config's legitimate members — anything stranded on members removed in an earlier
    // reconfiguration is not a valid source of truth, since only the last config's quorum
    // could have certified the most recent state. And every transferred object/log entry is
    // hash-verified against the set of certificates this quorum actually issued (the hash
    // chain is the simulator's stand-in for merkle-proof catch-up in a real backend):
    // entries whose certificate_hash was never quorum-issued are refused transfer outright
    // rather than silently laundered into the new epoch's replicas.
    const outgoingMembers = new Set(this.config.members.map((m) => m.member_id));
    const legitObjects = new Map<string, { bytes: Uint8Array; certificate_hash: string }>();
    for (const [member, memberObjects] of this.objects) {
      if (!outgoingMembers.has(member)) continue;
      for (const [key, value] of memberObjects) if (!legitObjects.has(key)) legitObjects.set(key, value);
    }
    const legitLogs = new Map<string, Array<{ bytes: Uint8Array; certificate_hash: string }>>();
    for (const [member, memberLogs] of this.logs) {
      if (!outgoingMembers.has(member)) continue;
      for (const [id, entries] of memberLogs) {
        const current = legitLogs.get(id) ?? [];
        if (entries.length > current.length) legitLogs.set(id, entries);
      }
    }
    const unverifiable: string[] = [];
    for (const [key, value] of legitObjects) {
      if (!this.issuedCertificateHashes.has(value.certificate_hash)) unverifiable.push(`object ${key}`);
    }
    for (const [id, entries] of legitLogs) {
      for (const entry of entries) {
        if (!this.issuedCertificateHashes.has(entry.certificate_hash)) unverifiable.push(`log ${id} entry`);
      }
    }
    if (unverifiable.length > 0) {
      throw new QuorumCertificateError(
        `reconfiguration state transfer refusing ${unverifiable.length} entries whose certificate hashes were never issued by any quorum — catch-up must not launder uncertified state into the new config`,
      );
    }
    for (const member of candidate.members) {
      this.objects.set(member.member_id, new Map([...legitObjects].map(([key, value]) => [key, { bytes: new Uint8Array(value.bytes), certificate_hash: value.certificate_hash }])));
      this.logs.set(member.member_id, new Map([...legitLogs].map(([id, entries]) => [id, entries.map((entry) => ({ bytes: new Uint8Array(entry.bytes), certificate_hash: entry.certificate_hash }))])));
    }
    for (const [id, entries] of legitLogs) entries.forEach((entry, idx) => this.indexLogEntry(id, idx + 1, entry.bytes));
    this.config = structuredClone(candidate.config);
    this.identities = new Map(candidate.members.map((m) => [m.member_id, m]));
    this.reachable = new Set(candidate.members.map((m) => m.member_id));
    this.leaderLeaseValue = { leader_id: candidate.members[0].member_id, fencing_epoch: this.leaderLeaseValue.fencing_epoch + 1, clock_domain_id: 'memory-clock', boot_epoch: newId('boot', 6), state: 'active' };
  }

  advanceFencingEpoch(): void { this.leaderLeaseValue.fencing_epoch += 1; }
}

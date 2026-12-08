import { UndeclaredOperationPolicyError } from './consistency.js';
import type { ConfirmationProof, DegradationTiers, OperationPolicy } from './types.js';

/** Where a record lives: Coordinator Journal, lineage control stream, or lineage event stream. */
export type RecordDomain = 'journal' | 'control' | 'event';

export interface CertifiedProjectionWriteMeta {
  resource_id: string;
  epoch: number;
  certificate_sha256: string;
  outcome: string;
}

export interface CertifiedProjectionWriteResult {
  status: 'activated' | 'idempotent_replay' | 'lower_epoch' | 'quarantined_conflict';
}

export interface ProjectionConflictParticipant extends CertifiedProjectionWriteMeta {
  txn_id: string;
  value_canonical_sha256: string;
}

export interface ProjectionConflict {
  space_id: string;
  projection_name: string;
  key: string;
  resource_id: string;
  epoch: number;
  conflict_sha256: string;
  participants: ProjectionConflictParticipant[];
}

/** Generic key/value projection over `(space_id, projection_name, key)` with deterministic JSON values. */
export interface ProjectionStore {
  get<T>(projection: string, key: string): T | undefined;
  list<T>(projection: string): Array<{ key: string; value: T }>;
  put(projection: string, key: string, value: unknown): void;
  putCertified(
    projection: string,
    key: string,
    value: unknown,
    meta: CertifiedProjectionWriteMeta,
  ): CertifiedProjectionWriteResult;
  listCertifiedConflicts(projection?: string): ProjectionConflict[];
  delete(projection: string, key: string): void;
  /** Records that `resourceId` reached `epoch` (idempotent; feeds the commit-lock epoch CAS). */
  claimEpoch(resourceId: string, epoch: number): void;
}

export interface ProjectionContext {
  namespace_id: string;
  space_id: string;
  txn_id: string;
  recorded_at: string;
  store: ProjectionStore;
}

export interface EpochClaim {
  resource_id: string;
  expected_epoch: number;
}

/** Everything the Core and Profile need to know about one application record type (baseline §0.1.3). */
export interface RecordTypeDefinition<P = any> {
  domain: RecordDomain;
  /** Canonical wire type; new registrations must use `namespace:type`. */
  type: string;
  /** Owning application namespace, e.g. `core` or `app`. */
  namespace: string;
  /** Explicit semantic contract revision; bump when validation, projection, evidence, or recovery behavior changes. */
  contract_version: string;
  policy: OperationPolicy;
  sanitize?(payload: P, scrub: (s: string) => string): P;
  /** Single-use confirmation proofs that must be consumed atomically with the record. */
  evidence?(payload: P): ConfirmationProof[];
  /** Required when `policy.requires_certificate`; throws when the record's certificate or epoch claims don't match. */
  /**
   * Commit-time certificate verification hook. Structural limitation, honestly noted:
   * the port receives the payload and epoch claims only — no read access to arbitration
   * facts or the store — so it cannot verify deterministic-arbitration certificates,
   * whose correctness is re-running the rule over the competing facts. Until the port
   * is extended with fact/store access, deterministic-tier types must not rely on this
   * hook for rule-result verification (baseline §0.1.2.6, review-round ledger).
   */
  verifyCertificate?(payload: P, claims: readonly EpochClaim[]): void;
  /** Deterministic structural contract check; throws before a malformed record can enter a transaction. */
  validate?(payload: P): void;
  /** Content-addressed blob references this record requires for complete recovery/replay. */
  requiredBlobRefs?(payload: P): string[];
  /** Pure, deterministic projector; replay order must not change the result. */
  project?(payload: P, ctx: ProjectionContext): void;
  /**
   * Baseline §0.1.2.6 degradation tiers. Absent means the type is a legacy registration
   * pending audit backfill — its evidence grade derives as `unknown` (never trusted as
   * highest-tier), per the pt.4 transition clause. Declaring tiers is the audit act.
   */
  tiers?: DegradationTiers;
}

export class RecordTypeRegistry {
  private readonly defs = new Map<string, RecordTypeDefinition>();

  constructor(defs: readonly RecordTypeDefinition[] = []) {
    for (const d of defs) this.register(d);
  }

  private static key(domain: RecordDomain, namespace: string, type: string): string {
    return `${domain}:${namespace}:${type}`;
  }

  private static readonly NAME_RE = /^[a-z0-9][a-z0-9_.-]*$/;

  static isCanonicalQualifiedType(type: string): boolean {
    const idx = type.indexOf(':');
    if (idx <= 0 || idx !== type.lastIndexOf(':')) return false;
    return (
      RecordTypeRegistry.NAME_RE.test(type.slice(0, idx)) &&
      RecordTypeRegistry.NAME_RE.test(type.slice(idx + 1))
    );
  }

  private static splitQualifiedType(type: string): { namespace?: string; type: string } {
    const idx = type.indexOf(':');
    if (idx <= 0) return { type };
    return { namespace: type.slice(0, idx), type: type.slice(idx + 1) };
  }

  private static assertValidDefinition(def: RecordTypeDefinition): void {
    if (!RecordTypeRegistry.NAME_RE.test(def.namespace)) {
      throw new Error(`Record namespace ${JSON.stringify(def.namespace)} must match ${RecordTypeRegistry.NAME_RE}`);
    }
    if (!def.contract_version.trim()) {
      throw new Error(`Record type ${def.type} has an empty contract_version`);
    }
    if (!RecordTypeRegistry.isCanonicalQualifiedType(def.type)) {
      throw new Error(`Record type ${def.type} must use canonical namespace:type wire format`);
    }
    const qualified = RecordTypeRegistry.splitQualifiedType(def.type);
    if (qualified.namespace !== def.namespace) {
      throw new Error(
        `Record type ${def.type} is qualified as ${qualified.namespace} but registered under ${def.namespace}`,
      );
    }
    RecordTypeRegistry.assertValidPolicyCombination(def);
    RecordTypeRegistry.assertValidTiers(def);
  }

  /**
   * Baseline §0.1.2.6 tier combination validation. Contradictions fail closed at
   * registration time, never at the write path where the exposure already happened.
   */
  private static assertValidTiers(def: RecordTypeDefinition): void {
    const tiers = def.tiers;
    if (!tiers) return;
    const label = `Record type ${def.type}`;
    // Field presence and enum membership are validated explicitly: TypeScript types do
    // not protect the runtime boundary, and every downstream consumer (evidence grading,
    // boundary enforcement) keys on exact tier values — an absent or misspelled tier must
    // never fall through validation and silently grade as full evidence.
    const ATTESTATION = ['per_record', 'epoch_batch', 'none'];
    const CONFLICT = ['preserve_receipt', 'deterministic'];
    const DURABILITY = ['certified_durable', 'async_buffered', 'ephemeral'];
    if (!ATTESTATION.includes(tiers.attestation)) {
      throw new Error(`${label} declares missing or unknown attestation tier ${JSON.stringify(tiers.attestation)}: must be one of ${ATTESTATION.join('/')}`);
    }
    if (!CONFLICT.includes(tiers.conflict_evidence)) {
      throw new Error(`${label} declares missing or unknown conflict_evidence tier ${JSON.stringify(tiers.conflict_evidence)}: must be one of ${CONFLICT.join('/')}`);
    }
    if (!DURABILITY.includes(tiers.durability)) {
      throw new Error(`${label} declares missing or unknown durability tier ${JSON.stringify(tiers.durability)}: must be one of ${DURABILITY.join('/')}`);
    }
    if (tiers.deterministic_justification !== undefined && !['i_confluence', 'loss_tolerant'].includes(tiers.deterministic_justification)) {
      throw new Error(`${label} declares unknown deterministic_justification ${JSON.stringify(tiers.deterministic_justification)}: must be i_confluence or loss_tolerant`);
    }
    const deterministic = tiers.conflict_evidence === 'deterministic';
    if (deterministic && !tiers.deterministic_rule_ref?.trim()) {
      throw new Error(`${label} declares conflict_evidence deterministic without deterministic_rule_ref: the arbitration rule must be explicitly named at registration`);
    }
    if (deterministic && !tiers.deterministic_justification) {
      throw new Error(`${label} declares conflict_evidence deterministic without deterministic_justification: registration must declare whether legitimacy derives from i_confluence or loss_tolerant semantics`);
    }
    if (!deterministic && (tiers.deterministic_rule_ref !== undefined || tiers.deterministic_justification !== undefined)) {
      throw new Error(`${label} carries deterministic rule metadata while conflict_evidence is preserve_receipt: dead declarations are silently meaningless`);
    }
    if (tiers.durability === 'ephemeral') {
      if (def.policy?.policy === 'certified') {
        throw new Error(`${label} declares certified + ephemeral: certificate-as-commit semantics require the commit record to survive process death`);
      }
      if (def.policy?.requires_certificate === true) {
        throw new Error(`${label} declares requires_certificate + ephemeral: certificate precedence is meaningless when neither record nor certificate persists`);
      }
      if (def.policy?.policy === 'escrow') {
        throw new Error(`${label} declares escrow + ephemeral: escrow accounting must survive crashes or partitioned overdraft becomes undetectable`);
      }
    }
    if (deterministic && def.policy?.arbiter !== undefined && def.policy.arbiter !== 'deterministic_rule') {
      throw new Error(`${label} declares conflict_evidence deterministic but arbitrates via ${def.policy.arbiter}: the deterministic rule reference is dead weight when certificates are issued by another arbiter kind`);
    }
    if (tiers.attestation === 'none' && def.policy?.requires_certificate === true) {
      throw new Error(`${label} declares attestation none + requires_certificate: an unattested record cannot carry a verifiable certificate chain`);
    }
    if (tiers.attestation === 'none' && def.policy?.policy === 'certified') {
      // L7 adjudication: a certified type's correctness semantics depend on the commit-time
      // certificate verification chain, which is itself at-birth endorsement machinery of
      // per_record strength. Declaring attestation:none is not "I don't want endorsement" —
      // it is lying about machinery that must exist. Distinct from a monotonic type's
      // over-delivery, where endorsement is a profile bonus that may be annotated: here the
      // endorsement is semantically required, so the honest declaration is per_record.
      throw new Error(
        `${label} declares certified + attestation none: the certificate chain the certified policy requires is itself per_record-strength at-birth endorsement — ` +
        `the endorsement is semantically required, not a profile bonus, so attestation:none is a false declaration; declare attestation per_record`,
      );
    }
  }

  /**
   * Spec §latency/policy orthogonality: the two axes are not a free cartesian product.
   * These combinations are contract violations and must fail closed at registration time,
   * not at some later write path where the exposure already happened.
   */
  private static assertValidPolicyCombination(def: RecordTypeDefinition): void {
    const policy = def.policy;
    if (!policy) return;
    // Mirror of the engine's commit-time rule, enforced at registration per this module's
    // fail-closed-at-registration principle: certificate-requiring declarations without a
    // verifier can never accept a single write — every commit throws — so they are dead on
    // arrival. Two dead shapes: requires_certificate with no hook at all, and certified
    // arbitrated outside the implicit sync owner-lease path with no hook (the engine's
    // implicit certification exists only for that one path).
    if (policy.requires_certificate === true && !def.verifyCertificate) {
      throw new UndeclaredOperationPolicyError(
        `Record type ${def.type} declares requires_certificate but registers no verifyCertificate hook: the type could never accept a commit`,
      );
    }
    // Honest vacuity note (xiaob 10r-r1 adjudication): `provisional` and `async_bounded`
    // (with monotonic + compensation_evidence) are legal declarations in the policy space,
    // but the Local-Offline profile implements ZERO execution semantics for them — no
    // post-recovery certificate backfill, no timeout rollback, no compensation machinery.
    // Registration stays legal because the policy space is a declaration vocabulary and
    // execution semantics belong to each profile's acceptance contract; consumers must
    // not read local-offline behavior of such types as evidence of those semantics.
    if ((policy.policy === 'certified' || policy.policy === 'escrow') && policy.arbiter === undefined) {
      throw new UndeclaredOperationPolicyError(
        `Record type ${def.type} declares ${policy.policy} without naming an arbiter: certificate-as-commit and escrow accounting semantics are incomplete contracts when the arbitration authority is undeclared`,
      );
    }
    if (
      policy.policy === 'certified' &&
      !def.verifyCertificate &&
      (policy.arbiter !== 'owner_lease' || policy.latency !== 'sync')
    ) {
      throw new UndeclaredOperationPolicyError(
        `Record type ${def.type} declares certified arbitration outside the implicit sync owner-lease path but registers no verifyCertificate hook: the type could never accept a commit`,
      );
    }
    if (policy.latency !== 'async_bounded') return;
    if (policy.policy === 'certified') {
      throw new UndeclaredOperationPolicyError(
        `Record type ${def.type} declares certified + async_bounded: certificate-before-activation is a hard contract — the type must either fail closed as sync or explicitly redesign as compensable provisional; async must never weaken certified semantics`,
      );
    }
    if (policy.requires_certificate === true) {
      throw new UndeclaredOperationPolicyError(
        `Record type ${def.type} declares requires_certificate + async_bounded: certificate precedence forbids pre-certificate active state; async_bounded must not weaken that constraint`,
      );
    }
    if (policy.policy === 'monotonic' && !policy.compensation_evidence?.trim()) {
      throw new UndeclaredOperationPolicyError(
        `Record type ${def.type} declares monotonic + async_bounded without a compensation_evidence declaration: the type must declare what evidence compensates the pre-confirmation exposure`,
      );
    }
  }

  register(def: RecordTypeDefinition): this {
    RecordTypeRegistry.assertValidDefinition(def);
    const qualified = RecordTypeRegistry.splitQualifiedType(def.type);
    const k = RecordTypeRegistry.key(def.domain, def.namespace, qualified.type);
    if (this.defs.has(k)) throw new Error(`Record type ${k} is already registered`);
    this.defs.set(k, def);
    return this;
  }

  /**
   * Finds a record definition. `type` may be bare (`status`) or namespace-qualified
   * (`app:status`). Bare names remain accepted for the current wire format, but
   * become fail-closed once multiple namespaces register the same bare type.
   */
  find(domain: RecordDomain, type: string, namespace?: string): RecordTypeDefinition | undefined {
    const qualified = RecordTypeRegistry.splitQualifiedType(type);
    const ns = namespace ?? qualified.namespace;
    if (ns) return this.defs.get(RecordTypeRegistry.key(domain, ns, qualified.type));
    const matches = [...this.defs.values()].filter(
      (def) =>
        def.domain === domain &&
        RecordTypeRegistry.splitQualifiedType(def.type).type === qualified.type,
    );
    if (matches.length > 1) {
      throw new UndeclaredOperationPolicyError(
        `${domain} record type ${JSON.stringify(type)} is ambiguous across namespaces ${matches
          .map((m) => JSON.stringify(m.namespace))
          .join(', ')}; use a namespace-qualified type`,
      );
    }
    return matches[0];
  }

  get(domain: RecordDomain, type: string, namespace?: string): RecordTypeDefinition {
    const def = this.find(domain, type, namespace);
    if (!def) {
      throw new UndeclaredOperationPolicyError(
        `${domain} record type ${JSON.stringify(type)} is not registered`,
      );
    }
    return def;
  }

  list(): RecordTypeDefinition[] {
    return [...this.defs.values()];
  }
}

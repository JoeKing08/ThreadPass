import { UndeclaredOperationPolicyError } from './consistency.js';
import type { ConfirmationProof, OperationPolicy } from './types.js';

/** Where a record lives: Coordinator Journal, lineage control stream, or lineage event stream. */
export type RecordDomain = 'journal' | 'control' | 'event';

/** Generic key/value projection over `(space_id, projection_name, key)` with deterministic JSON values. */
export interface ProjectionStore {
  get<T>(projection: string, key: string): T | undefined;
  list<T>(projection: string): Array<{ key: string; value: T }>;
  put(projection: string, key: string, value: unknown): void;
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
  type: string;
  /** Owning application, e.g. `core` or `threadpass`. */
  namespace: string;
  policy: OperationPolicy;
  sanitize?(payload: P, scrub: (s: string) => string): P;
  /** Single-use confirmation proofs that must be consumed atomically with the record. */
  evidence?(payload: P): ConfirmationProof[];
  /** Required when `policy.requires_certificate`; throws when the record's certificate or epoch claims don't match. */
  verifyCertificate?(payload: P, claims: readonly EpochClaim[]): void;
  /** Pure, deterministic projector; replay order must not change the result. */
  project?(payload: P, ctx: ProjectionContext): void;
}

export class RecordTypeRegistry {
  private readonly defs = new Map<string, RecordTypeDefinition>();

  constructor(defs: readonly RecordTypeDefinition[] = []) {
    for (const d of defs) this.register(d);
  }

  register(def: RecordTypeDefinition): this {
    const k = `${def.domain}:${def.type}`;
    if (this.defs.has(k)) throw new Error(`Record type ${k} is already registered`);
    this.defs.set(k, def);
    return this;
  }

  find(domain: RecordDomain, type: string): RecordTypeDefinition | undefined {
    return this.defs.get(`${domain}:${type}`);
  }

  get(domain: RecordDomain, type: string): RecordTypeDefinition {
    const def = this.find(domain, type);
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

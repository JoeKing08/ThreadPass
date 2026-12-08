import { canonicalJson } from './canonical.js';
import type {
  GrantIssuedData,
  GrantRevokedData,
  JournalEventRecord,
  LifecycleObservation,
  LifecycleProjectionValue,
  CoordinatorDesignationData,
  NotifyReceiptRecord,
  ResultDecisionData,
  ResultReceiptData,
} from './types.js';

export interface JournalConflict {
  kind:
    | 'coordinator_designation_conflict'
    | 'result_decision_conflict'
    | 'grant_quota_exceeded'
    | 'grant_scope_expanded'
    | 'revoked_grant_used'
    | 'offline_dispatch_vs_revocation'
    | 'duplicate_event_identity'
    | 'duplicate_receipt_identity';
  target_id: string;
  event_ids: string[];
  detail: string;
}

export interface EscrowGrantState {
  grant: GrantIssuedData;
  remaining_spawns: number;
  revoked: boolean;
  revoked_by_event_ids: string[];
  children_grant_ids: string[];
  used_dispatch_ids: string[];
}

export interface ProjectedJournalState {
  space_id: string;
  coordinator_lineage_ids: string[];
  has_blocking_conflict: boolean;
  conflicts: JournalConflict[];
  receipts: Map<string, ResultReceiptData>;
  decisions: Map<string, { status: 'accepted' | 'rejected' | 'abandoned'; event_id: string }>;
  grants: Map<string, EscrowGrantState>;
  revoked_grant_ids: Set<string>;
}

/**
 * Pure CALM + I-Confluence Journal projector.
 * Monotone fact sets (receipts, grant_revoked tombstones) converge order-independently.
 * Non-monotone uniqueness/mutex invariants (coordinator_designated, result decisions, Escrow bounds)
 * raise explicit blocking conflicts rather than resolving by wall-clock or epoch ordering.
 */
export function projectJournalState(
  spaceId: string,
  events: readonly JournalEventRecord[],
): ProjectedJournalState {
  const conflicts: JournalConflict[] = [];
  // xiaoc 10r-r7: conflict evidence is a cross-replica audit object — every multi-event
  // id list and embedded enumeration must be merge-order-invariant, so all outputs are
  // lexicographically sorted rather than input-order dependent.
  const sortIds = (ids: readonly string[]): string[] => [...ids].sort();
  const mainCandidates = new Map<string, string[]>();
  const receipts = new Map<string, ResultReceiptData>();
  const receiptVariants = new Map<string, { variants: Map<string, ResultReceiptData>; eventIds: string[] }>();
  const decisions = new Map<
    string,
    { status: 'accepted' | 'rejected' | 'abandoned'; event_id: string }
  >();
  const decisionEventsByTarget = new Map<
    string,
    Array<{ status: 'accepted' | 'rejected' | 'abandoned'; event_id: string; data: unknown }>
  >();

  const grants = new Map<string, EscrowGrantState>();
  const grantIssuerEventIds = new Map<string, string>();
  const seenEventIds = new Set<string>();
  const uniqueEvents: JournalEventRecord[] = [];
  const revokedGrantIds = new Set<string>();
  const revocationsByGrant = new Map<string, Array<{ event_id: string; causal: Set<string> }>>();
  const journalPredsById = new Map<string, readonly string[]>();

  const computeCausalAncestors = (startId: string): Set<string> => {
    const visited = new Set<string>();
    const queue = [...(journalPredsById.get(startId) ?? [])];
    while (queue.length > 0) {
      const cur = queue.shift()!;
      if (visited.has(cur)) continue;
      visited.add(cur);
      for (const p of journalPredsById.get(cur) ?? []) {
        if (!visited.has(p)) queue.push(p);
      }
    }
    return visited;
  };

  // Pass 1: Deduplicate by journal_event_id; collect monotone tombstones, main candidates & grants.
  // Dedup is content-aware (xiaoc 10r-r8 probe): byte-identical retransmission of the same
  // event id collapses silently, but the same id carrying divergent content cannot be
  // first-wins — that made the retained copy depend on merge order, a semantic-layer
  // divergence across replicas (worse than the r6/r7 representation-layer ones). The
  // system cannot distinguish retransmission from forgery, so divergent duplicates are
  // excluded from projection entirely and surface as a blocking conflict.
  const eventsById = new Map<string, { canonical: string; event: JournalEventRecord }[]>();
  for (const ev of events) {
    if (ev.space_id !== spaceId) continue;
    const canonical = canonicalJson(ev);
    const list = eventsById.get(ev.journal_event_id) ?? [];
    if (!list.some((e) => e.canonical === canonical)) list.push({ canonical, event: ev });
    eventsById.set(ev.journal_event_id, list);
  }
  for (const ev of events) {
    if (ev.space_id !== spaceId) continue;
    if (seenEventIds.has(ev.journal_event_id)) continue;
    seenEventIds.add(ev.journal_event_id);
    const variants = eventsById.get(ev.journal_event_id)!;
    if (variants.length > 1) {
      conflicts.push({
        kind: 'duplicate_event_identity',
        target_id: ev.journal_event_id,
        event_ids: [ev.journal_event_id],
        detail: `journal_event_id ${ev.journal_event_id} carries ${variants.length} divergent contents — retransmission is byte-identical, so divergence is indistinguishable from forgery; all copies excluded from projection`,
      });
      continue;
    }
    uniqueEvents.push(ev);
    journalPredsById.set(ev.journal_event_id, ev.causal_predecessors);

    if (ev.event_type === 'core:coordinator_designated') {
      const data = ev.data as unknown as CoordinatorDesignationData;
      const list = mainCandidates.get(data.coordinator_lineage_id) ?? [];
      list.push(ev.journal_event_id);
      mainCandidates.set(data.coordinator_lineage_id, list);
    } else if (ev.event_type === 'core:result_receipt_recorded') {
      const data = ev.data as unknown as ResultReceiptData;
      // xiaoc 10r-r9 probe: receipt identity is a second dedup layer the journal-id
      // dedup cannot reach (distinct journal events may carry the same receipt_id).
      // Last-wins made the retained receipt depend on merge order — semantic divergence.
      // Byte-identical retransmission collapses; divergent content under one receipt_id
      // is indistinguishable from forgery and blocks with all copies excluded.
      const list = receiptVariants.get(data.receipt_id) ?? { variants: new Map<string, ResultReceiptData>(), eventIds: [] };
      const key = canonicalJson(data);
      if (!list.variants.has(key)) {
        list.variants.set(key, data);
        list.eventIds.push(ev.journal_event_id);
      }
      receiptVariants.set(data.receipt_id, list);
    } else if (ev.event_type === 'core:grant_revoked') {
      const data = ev.data as unknown as GrantRevokedData;
      revokedGrantIds.add(data.grant_id);
      const revList = revocationsByGrant.get(data.grant_id) ?? [];
      revList.push({
        event_id: ev.journal_event_id,
        causal: new Set(ev.causal_predecessors),
      });
      revocationsByGrant.set(data.grant_id, revList);
    } else if (ev.event_type === 'core:grant_issued') {
      const data = ev.data as unknown as GrantIssuedData;
      const prevGrantEvent = grantIssuerEventIds.get(data.grant_id);
      if (prevGrantEvent) {
        conflicts.push({
          kind: 'grant_scope_expanded',
          target_id: data.grant_id,
          event_ids: sortIds([prevGrantEvent, ev.journal_event_id]),
          detail: `Duplicate grant_issued with colliding grant_id ${data.grant_id}`,
        });
      } else {
        grantIssuerEventIds.set(data.grant_id, ev.journal_event_id);
        grants.set(data.grant_id, {
          grant: data,
          remaining_spawns: data.max_total_spawns,
          revoked: false,
          revoked_by_event_ids: [],
          children_grant_ids: [],
          used_dispatch_ids: [],
        });
      }
    } else if (
      ev.event_type === 'core:result_accepted' ||
      ev.event_type === 'core:result_rejected' ||
      ev.event_type === 'core:branch_abandoned'
    ) {
      const data = ev.data as unknown as ResultDecisionData;
      const targetId = data.target_id || data.receipt_id;
      const status =
        ev.event_type === 'core:result_accepted'
          ? 'accepted'
          : ev.event_type === 'core:result_rejected'
            ? 'rejected'
            : 'abandoned';
      const arr = decisionEventsByTarget.get(targetId) ?? [];
      arr.push({ status, event_id: ev.journal_event_id, data });
      decisionEventsByTarget.set(targetId, arr);
    }
  }

  // Resolve receipt identity variants: single-content ids project; divergent ids block.
  for (const [receiptId, list] of receiptVariants.entries()) {
    if (list.variants.size === 1) {
      receipts.set(receiptId, [...list.variants.values()][0]);
    } else {
      conflicts.push({
        kind: 'duplicate_receipt_identity',
        target_id: receiptId,
        event_ids: sortIds(list.eventIds),
        detail: `receipt_id ${receiptId} carried by ${list.variants.size} divergent contents across journal events — retransmission is byte-identical, so divergence is indistinguishable from forgery; all copies excluded from projection`,
      });
    }
  }

  // Check coordinator_designated uniqueness invariant — epoch/causal-aware (spec: coordinator
  // abdication). A causally-later redesignation is legal succession, NOT a conflict: the
  // invariant bites only when two designations of DIFFERENT lineages are causally unordered
  // (concurrent split-brain) — neither lies in the other's causal ancestry.
  const designationEvents: Array<{ lineage: string; event_id: string }> = [];
  for (const [lineage, eventIds] of mainCandidates.entries()) {
    for (const eid of eventIds) designationEvents.push({ lineage, event_id: eid });
  }
  const journalAncestry = (eventId: string): Set<string> => {
    const acc = new Set<string>();
    const stack = [...(journalPredsById.get(eventId) ?? [])];
    while (stack.length > 0) {
      const cur = stack.pop()!;
      if (acc.has(cur)) continue;
      acc.add(cur);
      for (const p of journalPredsById.get(cur) ?? []) stack.push(p);
    }
    return acc;
  };
  const concurrentPairs: string[] = [];
  for (let i = 0; i < designationEvents.length; i++) {
    for (let j = i + 1; j < designationEvents.length; j++) {
      const a = designationEvents[i];
      const b = designationEvents[j];
      if (a.lineage === b.lineage) continue;
      const aBeforeB = journalAncestry(b.event_id).has(a.event_id);
      const bBeforeA = journalAncestry(a.event_id).has(b.event_id);
      if (!aBeforeB && !bBeforeA) concurrentPairs.push(sortIds([a.event_id, b.event_id]).join('~'));
    }
  }
  if (concurrentPairs.length > 0) {
    const coordinatorLineageIds = [...new Set(designationEvents.map((d) => d.lineage))];
    conflicts.push({
      kind: 'coordinator_designation_conflict',
      target_id: spaceId,
      event_ids: sortIds(designationEvents.map((d) => d.event_id)),
      detail: `Concurrent conflicting coordinator designations in space ${spaceId} (lineages ${[...coordinatorLineageIds].sort().join(', ')}; unordered pairs: ${[...concurrentPairs].sort().join(', ')}) — causally ordered redesignation is legal succession and not a conflict`,
    });
  }

  // Check decision mutex invariant. The mutex is one decision per target, not one
  // distinct status per target (xiaob 10r-r6 probe): two concurrent accepts of the same
  // target previously produced zero conflict and the projected event_id flipped with
  // input order — a CALM violation, since replicas merging in different orders diverge.
  // Idempotent redelivery of the same decision reuses the deterministic event id and is
  // already deduped in pass 1, so distinct event ids are distinct decision acts. Exact
  // duplicates in content (same status + same payload, e.g. an operator retry after an
  // uncertain crash) collapse to a single deterministic projection keyed by the smallest
  // event id; any content divergence — including same-status different-payload — is a
  // blocking conflict, because the system cannot distinguish retry from split-brain.
  for (const [targetId, decs] of decisionEventsByTarget.entries()) {
    const distinctContent = new Set(decs.map((d) => `${d.status}${canonicalJson(d.data)}`));
    if (distinctContent.size > 1) {
      const distinctStatuses = new Set(decs.map((d) => d.status));
      conflicts.push({
        kind: 'result_decision_conflict',
        target_id: targetId,
        event_ids: sortIds(decs.map((d) => d.event_id)),
        detail: distinctStatuses.size > 1
          ? `Conflicting non-monotone decisions (${[...distinctStatuses].sort().join(' vs ')}) on ${targetId}`
          : `Multiple distinct ${[...distinctStatuses][0]} decisions on ${targetId} — same-status content divergence is indistinguishable from split-brain`,
      });
    } else if (decs.length > 0) {
      const operative = [...decs].sort((a, b) => (a.event_id < b.event_id ? -1 : 1))[0];
      decisions.set(targetId, operative);
    }
  }

  // Propagate monotone irreversible revocations down delegation tree
  let changed = true;
  while (changed) {
    changed = false;
    for (const [grantId, gState] of grants.entries()) {
      const directRev = revocationsByGrant.get(grantId);
      const parentState =
        gState.grant.parent_grant_id !== undefined
          ? grants.get(gState.grant.parent_grant_id)
          : undefined;
      const parentRevoked =
        gState.grant.parent_grant_id !== undefined &&
        revokedGrantIds.has(gState.grant.parent_grant_id);
      if ((directRev && directRev.length > 0) || parentRevoked) {
        const mergedRevIds = [
          ...new Set([
            ...(directRev ? directRev.map((r) => r.event_id) : []),
            ...(parentState?.revoked_by_event_ids ?? []),
            ...gState.revoked_by_event_ids,
          ]),
        ];
        if (!gState.revoked || mergedRevIds.length !== gState.revoked_by_event_ids.length) {
          gState.revoked = true;
          revokedGrantIds.add(grantId);
          gState.revoked_by_event_ids = mergedRevIds;
          changed = true;
        }
      }
    }
  }

  // Validate Escrow split / delegation conservation and offline dispatch vs revocation
  for (const ev of uniqueEvents) {
    if (ev.event_type === 'core:grant_issued') {
      if (grantIssuerEventIds.get((ev.data as unknown as GrantIssuedData).grant_id) !== ev.journal_event_id) {
        continue;
      }
      const data = ev.data as unknown as GrantIssuedData;
      if (!Number.isInteger(data.max_total_spawns) || data.max_total_spawns < 0) {
        conflicts.push({
          kind: 'grant_quota_exceeded',
          target_id: data.grant_id,
          event_ids: [ev.journal_event_id],
          detail: `Grant ${data.grant_id} declares invalid max_total_spawns=${data.max_total_spawns}`,
        });
      }
      if (!Number.isInteger(data.max_depth) || data.max_depth < 0) {
        conflicts.push({
          kind: 'grant_scope_expanded',
          target_id: data.grant_id,
          event_ids: [ev.journal_event_id],
          detail: `Grant ${data.grant_id} declares invalid max_depth=${data.max_depth}`,
        });
      }
      if (data.parent_grant_id) {
        const parent = grants.get(data.parent_grant_id);
        if (!parent) {
          conflicts.push({
            kind: 'grant_scope_expanded',
            target_id: data.grant_id,
            event_ids: [ev.journal_event_id],
            detail: `Child grant ${data.grant_id} references unknown parent grant ${data.parent_grant_id}`,
          });
          continue;
        }
        parent.children_grant_ids.push(data.grant_id);
        if (parent.grant.grantee_lineage_id !== data.issuer_lineage_id) {
          conflicts.push({
            kind: 'grant_scope_expanded',
            target_id: data.grant_id,
            event_ids: [ev.journal_event_id],
            detail: `Child grant ${data.grant_id} issuer ${data.issuer_lineage_id} does not hold parent grant ${parent.grant.grant_id}`,
          });
        }
        if (parent.revoked) {
          const grantAncestors = computeCausalAncestors(ev.journal_event_id);
          const explicitlyAfterRevIds: string[] = [];
          const concurrentRevIds: string[] = [];
          for (const revId of parent.revoked_by_event_ids) {
            if (grantAncestors.has(revId)) {
              explicitlyAfterRevIds.push(revId);
            } else {
              const revAncestors = computeCausalAncestors(revId);
              if (!revAncestors.has(ev.journal_event_id)) {
                concurrentRevIds.push(revId);
              }
            }
          }
          if (explicitlyAfterRevIds.length > 0) {
            conflicts.push({
              kind: 'revoked_grant_used',
              target_id: data.grant_id,
              event_ids: sortIds([ev.journal_event_id, ...explicitlyAfterRevIds]),
              detail: `Child grant ${data.grant_id} redelegated from already-revoked parent grant ${parent.grant.grant_id}`,
            });
          } else if (concurrentRevIds.length > 0 || parent.revoked_by_event_ids.length === 0) {
            conflicts.push({
              kind: 'offline_dispatch_vs_revocation',
              target_id: data.grant_id,
              event_ids: sortIds([ev.journal_event_id, ...concurrentRevIds]),
              detail: `Child grant ${data.grant_id} redelegated from parent grant ${parent.grant.grant_id} concurrently with revocation; fail-closed reconciliation required`,
            });
          }
        }
        const parentActions = new Set(parent.grant.allowed_actions);
        const invalidActions = data.allowed_actions.filter((a) => !parentActions.has(a));
        const parentWs = new Set(parent.grant.workspace_scope);
        const invalidWs = parentWs.has('*')
          ? []
          : data.workspace_scope.filter((w) => !parentWs.has(w));
        if (
          !parent.grant.can_redelegate ||
          invalidActions.length > 0 ||
          invalidWs.length > 0 ||
          data.max_depth >= parent.grant.max_depth
        ) {
          conflicts.push({
            kind: 'grant_scope_expanded',
            target_id: data.grant_id,
            event_ids: [ev.journal_event_id],
            detail: `Child grant ${data.grant_id} exceeds parent ${parent.grant.grant_id} scope/depth/redelegation`,
          });
        }
        parent.remaining_spawns -= data.max_total_spawns;
        if (parent.remaining_spawns < 0) {
          conflicts.push({
            kind: 'grant_quota_exceeded',
            target_id: parent.grant.grant_id,
            event_ids: [ev.journal_event_id],
            detail: `Escrow quota exceeded on grant ${parent.grant.grant_id} during split to ${data.grant_id}`,
          });
        }
      }
    } else if (ev.event_type === 'core:dispatch_committed') {
      const data = ev.data as { dispatch_id: string; grant_id?: string };
      if (data.grant_id) {
        const g = grants.get(data.grant_id);
        if (!g) {
          conflicts.push({
            kind: 'revoked_grant_used',
            target_id: data.dispatch_id,
            event_ids: [ev.journal_event_id],
            detail: `Dispatch ${data.dispatch_id} uses unknown grant ${data.grant_id}`,
          });
          continue;
        }
        g.used_dispatch_ids.push(data.dispatch_id);
        g.remaining_spawns -= 1;
        if (g.remaining_spawns < 0) {
          conflicts.push({
            kind: 'grant_quota_exceeded',
            target_id: g.grant.grant_id,
            event_ids: [ev.journal_event_id],
            detail: `Escrow quota exhausted on grant ${g.grant.grant_id} by dispatch ${data.dispatch_id}`,
          });
        }
        if (g.revoked) {
          const dispAncestors = computeCausalAncestors(ev.journal_event_id);
          const explicitlyAfterRevIds: string[] = [];
          const concurrentRevIds: string[] = [];
          for (const revId of g.revoked_by_event_ids) {
            if (dispAncestors.has(revId)) {
              explicitlyAfterRevIds.push(revId);
            } else {
              const revAncestors = computeCausalAncestors(revId);
              if (!revAncestors.has(ev.journal_event_id)) {
                concurrentRevIds.push(revId);
              }
            }
          }
          if (explicitlyAfterRevIds.length > 0) {
            conflicts.push({
              kind: 'revoked_grant_used',
              target_id: data.dispatch_id,
              event_ids: sortIds([ev.journal_event_id, ...explicitlyAfterRevIds]),
              detail: `Dispatch ${data.dispatch_id} used already-revoked grant ${g.grant.grant_id}`,
            });
          } else if (concurrentRevIds.length > 0 || g.revoked_by_event_ids.length === 0) {
            conflicts.push({
              kind: 'offline_dispatch_vs_revocation',
              target_id: data.dispatch_id,
              event_ids: sortIds([ev.journal_event_id, ...concurrentRevIds]),
              detail: `Dispatch ${data.dispatch_id} used grant ${g.grant.grant_id} concurrently with revocation; fail-closed reconciliation required`,
            });
          }
        }
      }
    }
  }

  // succession-aware projection: the operative coordinator is the lineage of the causally
  // LATEST designation — one whose event is not an ancestor of any other designation event.
  // Concurrent tips (split-brain) are all reported alongside the conflict above.
  const tipLineages: string[] = [];
  for (const cand of designationEvents) {
    const isAncestorOfAnother = designationEvents.some(
      (other) => other.event_id !== cand.event_id && journalAncestry(other.event_id).has(cand.event_id),
    );
    if (!isAncestorOfAnother && !tipLineages.includes(cand.lineage)) tipLineages.push(cand.lineage);
  }
  // Projection output must be byte-identical across merge orders (xiaob 10r-r7 probe:
  // revoked_by_event_ids flipped with input order even after conflict evidence was fixed).
  // Every collected list inside grant state is sorted at emission; the set semantics are
  // unchanged — only the representation becomes canonical.
  for (const gState of grants.values()) {
    gState.revoked_by_event_ids.sort();
    gState.children_grant_ids.sort();
    gState.used_dispatch_ids.sort();
  }
  const canonicalConflicts = [...conflicts].sort((a, b) =>
    `${a.kind}${a.target_id}${a.event_ids.join(',')}${a.detail}`.localeCompare(
      `${b.kind}${b.target_id}${b.event_ids.join(',')}${b.detail}`,
    ),
  );
  return {
    space_id: spaceId,
    coordinator_lineage_ids: tipLineages.sort(),
    has_blocking_conflict: canonicalConflicts.length > 0,
    conflicts: canonicalConflicts,
    receipts,
    decisions,
    grants,
    revoked_grant_ids: revokedGrantIds,
  };
}

/**
 * Computes causal Lifecycle Projection from monotone Lifecycle Observations.
 * Concurrent contradictory observations deterministically yield `'concurrent'`
 * without selecting winners by wall-clock timestamps.
 */
export function projectLifecycle(
  observations: readonly LifecycleObservation[],
): LifecycleProjectionValue {
  if (observations.length === 0) {
    return 'unknown';
  }
  // xiaob 10r-r9 probe extension (same CALM class as the journal dedup): duplicate
  // observation ids with divergent content made the peeler's remaining-count depend on
  // iteration order — validity of the id flipped with input order and the projection
  // diverged semantically (probe: active vs retired under permutation). Byte-identical
  // retransmission collapses; divergent duplicates are quarantined entirely — consistent
  // with this function's existing causal-honesty exclusion semantics (it has no conflict
  // channel; exclusion is the fail-closed option).
  const contentById = new Map<string, Set<string>>();
  for (const obs of observations) {
    const set = contentById.get(obs.observation_id) ?? new Set<string>();
    set.add(canonicalJson(obs));
    contentById.set(obs.observation_id, set);
  }
  const divergentIds = new Set<string>();
  for (const [id, set] of contentById) {
    if (set.size > 1) divergentIds.add(id);
  }
  const deduped = new Map<string, LifecycleObservation>();
  const inputs: LifecycleObservation[] = [];
  for (const obs of observations) {
    if (divergentIds.has(obs.observation_id)) continue;
    if (deduped.has(obs.observation_id)) continue;
    deduped.set(obs.observation_id, obs);
    inputs.push(obs);
  }
  const byId = new Map<string, LifecycleObservation>();
  for (const obs of inputs) {
    byId.set(obs.observation_id, obs);
  }
  // Causal honesty for the lifecycle predecessor graph (spec §1.1): observations with dangling
  // predecessors or in/after reference cycles are semantically quarantined — a state projected
  // from causally invalid inputs would be a fiction. Peel the DAG; only fully peeled,
  // fully-resolving observations participate in the projection.
  const valid = new Set<string>();
  const remaining = new Map<string, number>();
  const dependents = new Map<string, string[]>();
  for (const obs of inputs) {
    const inGraphPreds = obs.causal_predecessors.filter((p) => byId.has(p));
    const hasDangling = obs.causal_predecessors.some((p) => !byId.has(p));
    if (hasDangling) {
      // dangling predecessors never peel — exclude from projection entirely
      remaining.set(obs.observation_id, Number.POSITIVE_INFINITY);
    } else {
      remaining.set(obs.observation_id, inGraphPreds.length);
    }
    for (const p of inGraphPreds) {
      const list = dependents.get(p) ?? [];
      list.push(obs.observation_id);
      dependents.set(p, list);
    }
  }
  const queue: string[] = [];
  for (const [id, count] of remaining) if (count === 0) queue.push(id);
  while (queue.length > 0) {
    const id = queue.pop()!;
    if (valid.has(id)) continue;
    valid.add(id);
    for (const dep of dependents.get(id) ?? []) {
      if (remaining.get(dep) === Number.POSITIVE_INFINITY) continue;
      const left = (remaining.get(dep) ?? 0) - 1;
      remaining.set(dep, left);
      if (left === 0) queue.push(dep);
    }
  }
  const projectionInputs = inputs.filter((o) => valid.has(o.observation_id));
  if (projectionInputs.length === 0) {
    return 'unknown';
  }
  const referencedValid = new Set<string>();
  for (const obs of projectionInputs) {
    for (const p of obs.causal_predecessors) referencedValid.add(p);
  }
  const heads = projectionInputs.filter((o) => !referencedValid.has(o.observation_id));
  if (heads.length === 0) {
    return 'unknown';
  }
  const headStates = new Set(heads.map((h) => h.state));
  if (headStates.size === 1) {
    return heads[0].state;
  }
  return 'concurrent';
}

export interface MailboxMessageStatus {
  message_id: string;
  status: 'pending' | 'offered' | 'committed_receipt';
  offered_batch_id?: string;
}

/**
 * Projects three-state asynchronous mailbox state purely from immutable
 * cross_stream_message records and target-stream notify_receipt records.
 */
export function projectMailboxState(
  targetLineageId: string,
  outboundMessageIds: readonly string[],
  targetReceipts: readonly NotifyReceiptRecord[],
): {
  messages: Map<string, MailboxMessageStatus>;
  validOfferedBatches: Map<string, Set<string>>;
} {
  const messages = new Map<string, MailboxMessageStatus>();
  for (const id of outboundMessageIds) {
    messages.set(id, { message_id: id, status: 'pending' });
  }

  // xiaoc 10r-r10 probe: a message offered in overlapping batches took the FIRST batch
  // seen — input-order dependent (55/100 permutations diverged), and mailbox receipts
  // arrive from remote lineages so overlapping offers are a natural distributed failure
  // mode, not just malice. Assignment is canonicalized instead of first-wins: each
  // message binds the lexicographically smallest batch that offers/commits it — a
  // deterministic convergence point that does not over-penalize natural retries the way
  // wholesale exclusion would.
  const validOfferedBatches = new Map<string, Set<string>>();
  for (const rec of targetReceipts) {
    if (rec.target_lineage_id !== targetLineageId) continue;
    if (rec.receipt_type === 'offered') {
      const set = validOfferedBatches.get(rec.batch_id) ?? new Set<string>();
      for (const mid of rec.message_ids) {
        set.add(mid);
      }
      validOfferedBatches.set(rec.batch_id, set);
    }
  }

  const offerCandidates = new Map<string, string[]>();
  for (const [batchId, set] of validOfferedBatches) {
    for (const mid of set) {
      const list = offerCandidates.get(mid) ?? [];
      list.push(batchId);
      offerCandidates.set(mid, list);
    }
  }
  for (const [mid, batches] of offerCandidates) {
    const cur = messages.get(mid);
    if (cur && cur.status === 'pending') {
      cur.status = 'offered';
      cur.offered_batch_id = batches.sort()[0];
    }
  }

  const commitCandidates = new Map<string, string[]>();
  for (const rec of targetReceipts) {
    if (rec.target_lineage_id !== targetLineageId) continue;
    if (rec.receipt_type === 'committed_receipt') {
      const offeredSet = validOfferedBatches.get(rec.batch_id);
      if (!offeredSet) {
        // Forged or unmatched batch_id: ignore safely
        continue;
      }
      for (const mid of rec.message_ids) {
        if (!offeredSet.has(mid)) continue;
        const list = commitCandidates.get(mid) ?? [];
        if (!list.includes(rec.batch_id)) list.push(rec.batch_id);
        commitCandidates.set(mid, list);
      }
    }
  }
  for (const [mid, batches] of commitCandidates) {
    const cur = messages.get(mid);
    if (cur) {
      cur.status = 'committed_receipt';
      cur.offered_batch_id = batches.sort()[0];
    }
  }

  return { messages, validOfferedBatches };
}

/**
 * Validates whether a claimed batch receipt matches an offered batch bound to target_lineage_id.
 */
export function verifyMailboxReceiptAck(
  targetLineageId: string,
  batchId: string,
  ackedMessageIds: readonly string[],
  targetReceipts: readonly NotifyReceiptRecord[],
): { valid: boolean; acceptedMessageIds: string[]; reason?: string } {
  const { messages, validOfferedBatches } = projectMailboxState(
    targetLineageId,
    ackedMessageIds,
    targetReceipts,
  );
  const offeredSet = validOfferedBatches.get(batchId);
  if (!offeredSet) {
    return {
      valid: false,
      acceptedMessageIds: [],
      reason: `Batch ${batchId} was never offered to target lineage ${targetLineageId}`,
    };
  }
  const stale = ackedMessageIds.filter((id) => messages.get(id)?.status === 'committed_receipt');
  if (stale.length > 0) {
    return {
      valid: false,
      acceptedMessageIds: [],
      reason: `message_ids ${stale.join(', ')} were already acknowledged by a prior committed receipt — re-acknowledging them is stale bookkeeping, not fresh evidence of receipt`,
    };
  }
  const accepted = ackedMessageIds.filter((id) => offeredSet.has(id));
  if (accepted.length === 0) {
    return {
      valid: false,
      acceptedMessageIds: [],
      reason: `None of the acknowledged message_ids belong to offered batch ${batchId}`,
    };
  }
  return { valid: true, acceptedMessageIds: accepted };
}

/**
 * Topological pre-analysis helper over verified Lineage anchors.
 * Computes ancestor closures A(p), common ancestors, and maximal common ancestors.
 * Does NOT imply semantic mergeability.
 */
export function computeAncestorClosure(
  anchorId: string,
  lookupParents: (id: string) => readonly string[] | null,
): { ancestors: Set<string>; missingParents: string[] } {
  const ancestors = new Set<string>();
  const missingParents: string[] = [];
  const queue: string[] = [anchorId];
  const visited = new Set<string>();

  while (queue.length > 0) {
    const cur = queue.shift()!;
    if (visited.has(cur)) continue;
    visited.add(cur);
    const parents = lookupParents(cur);
    if (parents === null) {
      missingParents.push(cur);
      continue;
    }
    ancestors.add(cur);
    for (const p of parents) {
      if (!visited.has(p)) {
        queue.push(p);
      }
    }
  }
  return { ancestors, missingParents };
}

export function analyzeCommonAncestors(
  anchorIds: readonly string[],
  lookupParents: (id: string) => readonly string[] | null,
): {
  union: Set<string>;
  common: Set<string>;
  maximalCommon: string[];
  perAnchor: Map<string, Set<string>>;
} {
  const perAnchor = new Map<string, Set<string>>();
  const union = new Set<string>();
  for (const id of anchorIds) {
    const { ancestors } = computeAncestorClosure(id, lookupParents);
    perAnchor.set(id, ancestors);
    for (const a of ancestors) union.add(a);
  }
  const common = new Set<string>();
  if (anchorIds.length > 0) {
    const first = perAnchor.get(anchorIds[0])!;
    for (const cand of first) {
      if (anchorIds.every((id) => perAnchor.get(id)!.has(cand))) {
        common.add(cand);
      }
    }
  }
  // An ancestor in `common` is maximal if no other node in `common` has it as a strict parent
  const nonMaximal = new Set<string>();
  for (const c of common) {
    const parents = lookupParents(c) ?? [];
    for (const p of parents) {
      if (common.has(p)) nonMaximal.add(p);
    }
  }
  const maximalCommon = [...common].filter((c) => !nonMaximal.has(c)).sort();
  return { union, common, maximalCommon, perAnchor };
}

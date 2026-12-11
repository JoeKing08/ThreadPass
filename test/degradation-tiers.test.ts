import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { threadpassRegistry } from '../test/fixtures/harness/threadpass/registry.js';
import { canonicalJson, canonicalSha256 } from '../src/core/canonical.js';
import { assessEvidence, isLowEvidence } from '../src/core/evidence.js';
import { DeterministicRuleArbiter, HLC_LWW_RULE_REF, type DeterministicEvidence } from '../src/core/deterministic-arbiter.js';
import { compareHlc, HybridLogicalClock } from '../src/core/hlc.js';
import { coreRecordTypes } from '../src/core/core-types.js';

import { RecordTypeRegistry } from '../src/core/registry.js';
import { HIGHEST_TIERS, type DegradationTiers, type JournalEventRecord, type OperationPolicy } from '../src/core/types.js';
import { wavevmPageStatusType } from './fixtures/heterogeneous-records.js';
import { LocalOfflineEngine, collectEpochBatchCoverage, manifestDigestPayload } from '../src/profile/local-offline/txn-engine.js';
import { ThreadPassService } from '../test/fixtures/harness/threadpass/shell/service.js';
import { pinTrustedDeviceKey, loadTrustedDeviceKeys, canonicalObjectHash } from '../src/profile/local-offline/crypto-keys.js';
import { recoverCommittedCheckpointTick } from '../src/profile/low-latency-directory/hot-path-session.js';
import { trustDomainId, issueTrustAdminAuthorization, issueTrustTransition, readTrustEvidence } from '../src/profile/local-offline/trust-evidence.js';
import { readCommittedManifest } from '../src/profile/local-offline/committed-cert.js';
import { buildCheckpointArtifact } from '../src/core/batch-attestation.js';
import { sha256Hex } from '../src/core/canonical.js';
import { setSpaceProfile, getSpaceProfile } from '../src/profile/runtime-selection.js';
import { exportSyncPackage, importSyncPackage } from '../src/profile/local-offline/sync-package.js';
import { SCHEMA_VERSION } from '../src/core/types.js';

const monotonic = { policy: 'monotonic', latency: 'sync' } as const;
const baseDef = {
  domain: 'event' as const,
  namespace: 'wavevm',
  contract_version: 'test.1',
  policy: monotonic,
};
const detTiers = (over: Partial<DegradationTiers> = {}): DegradationTiers => ({
  attestation: 'none',
  conflict_evidence: 'deterministic',
  durability: 'ephemeral',
  deterministic_rule_ref: HLC_LWW_RULE_REF,
  deterministic_justification: 'loss_tolerant',
  ...over,
});

test('registry accepts a fully declared deterministic+ephemeral type', () => {
  const r = new RecordTypeRegistry([{ ...baseDef, type: 'wavevm:cache_cell', tiers: detTiers() }]);
  assert.equal(r.get('event', 'wavevm:cache_cell').tiers?.conflict_evidence, 'deterministic');
});

test('deterministic tier requires rule ref and justification at registration', () => {
  assert.throws(
    () => new RecordTypeRegistry([{ ...baseDef, type: 'wavevm:a', tiers: detTiers({ deterministic_rule_ref: undefined }) }]),
    /deterministic_rule_ref/,
  );
  assert.throws(
    () => new RecordTypeRegistry([{ ...baseDef, type: 'wavevm:b', tiers: detTiers({ deterministic_justification: undefined }) }]),
    /deterministic_justification/,
  );
});

test('preserve_receipt rejects dead deterministic rule metadata', () => {
  const tiers: DegradationTiers = {
    ...HIGHEST_TIERS,
    deterministic_rule_ref: HLC_LWW_RULE_REF,
    deterministic_justification: 'i_confluence',
  };
  assert.throws(
    () => new RecordTypeRegistry([{ ...baseDef, type: 'wavevm:c', tiers }]),
    /silently meaningless/,
  );
});

test('ephemeral rejects certified, requires_certificate and escrow policies', () => {
  const mk = (policy: OperationPolicy, type: string) => ({ ...baseDef, type, policy, tiers: detTiers(), verifyCertificate: () => {} });
  assert.throws(
    () => new RecordTypeRegistry([mk({ policy: 'certified', latency: 'sync', arbiter: 'owner_lease' }, 'wavevm:d')]),
    /certified \+ ephemeral/,
  );
  assert.throws(
    () => new RecordTypeRegistry([mk({ policy: 'monotonic', latency: 'sync', requires_certificate: true }, 'wavevm:e')]),
    /requires_certificate \+ ephemeral/,
  );
  assert.throws(
    () => new RecordTypeRegistry([mk({ policy: 'escrow', latency: 'sync', arbiter: 'owner_lease' }, 'wavevm:f')]),
    /escrow \+ ephemeral/,
  );
});

test('deterministic tier rejects arbitration by a non-deterministic_rule arbiter (dead rule ref)', () => {
  assert.throws(
    () => new RecordTypeRegistry([{
      ...baseDef,
      type: 'wavevm:h',
      policy: { policy: 'certified', latency: 'sync', arbiter: 'human' },
      tiers: detTiers({ durability: 'certified_durable', attestation: 'per_record' }),
      verifyCertificate: () => {},
    }]),
    /dead weight/,
  );
  // the consistent combination (deterministic_rule arbiter) passes
  const ok = new RecordTypeRegistry([{
    ...baseDef,
    type: 'wavevm:i',
    policy: { policy: 'certified', latency: 'sync', arbiter: 'deterministic_rule' },
    tiers: detTiers({ durability: 'certified_durable', attestation: 'per_record' }),
    // certified outside the implicit owner-lease path requires a verifier hook —
    // deterministic-arbitration certificate verification is the type's own contract
    verifyCertificate: () => {},
  }]);
  assert.equal(ok.get('event', 'wavevm:i').tiers?.conflict_evidence, 'deterministic');
});

test('attestation none rejects requires_certificate combination', () => {
  const tiers: DegradationTiers = { attestation: 'none', conflict_evidence: 'preserve_receipt', durability: 'certified_durable' };
  assert.throws(
    () => new RecordTypeRegistry([{ ...baseDef, type: 'wavevm:g', policy: { policy: 'monotonic', latency: 'sync', requires_certificate: true }, tiers, verifyCertificate: () => {} }]),
    /attestation none \+ requires_certificate/,
  );
});

test('evidence assessment derives grades and never trusts undeclared types', () => {
  assert.deepEqual(assessEvidence({ ...HIGHEST_TIERS }), { grade: 'full', reasons: [] });
  assert.equal(assessEvidence(undefined).grade, 'unknown');
  assert.equal(isLowEvidence(assessEvidence(undefined)), true);
  assert.equal(assessEvidence(detTiers()).grade, 'ephemeral');
  const degraded = assessEvidence({ attestation: 'epoch_batch', conflict_evidence: 'preserve_receipt', durability: 'async_buffered' });
  assert.equal(degraded.grade, 'degraded');
  assert.equal(degraded.reasons.length, 2);
});

test('all core and threadpass types are audit-backfilled at the highest tier (full grade)', () => {
  const registry = threadpassRegistry();
  const missing = registry.list().filter((d) => !d.tiers).map((d) => d.type);
  assert.deepEqual(missing, [], `types missing tier declaration: ${missing.join(', ')}`);
  for (const def of registry.list()) {
    const a = assessEvidence(def.tiers);
    assert.equal(a.grade, 'full', `${def.type} should audit to full, got ${a.grade}: ${a.reasons.join('; ')}`);
  }
});

test('heterogeneous fixtures without tier declaration surface as unknown (not full)', () => {
  assert.equal(assessEvidence((wavevmPageStatusType as { tiers?: DegradationTiers }).tiers).grade, 'unknown');
});

test('HLC ticks monotonically and merges remote timestamps correctly', () => {
  let wall = 1000;
  const clock = new HybridLogicalClock('node-a', () => wall);
  const t1 = clock.tick();
  const t2 = clock.tick();
  assert.ok(compareHlc(t1, t2) < 0, 'same-wall ticks must increase via counter');
  wall = 2000;
  const t3 = clock.tick();
  assert.equal(t3.counter, 0);
  assert.ok(compareHlc(t2, t3) < 0);
  // merge a remote timestamp in the future of local wall clock
  const remote = { wall_ms: 5000, counter: 7, node_id: 'node-b' };
  const merged = clock.merge(remote);
  assert.equal(merged.wall_ms, 5000);
  assert.equal(merged.counter, 8);
  // total order tie-break by node id
  assert.notEqual(compareHlc({ wall_ms: 1, counter: 0, node_id: 'a' }, { wall_ms: 1, counter: 0, node_id: 'b' }), 0);
});

function arbiterReq(facts: { id: string; outcome: string; wall: number; node?: string }[]) {
  const evidence: DeterministicEvidence = {
    rule_ref: HLC_LWW_RULE_REF,
    facts: facts.map((f) => ({ fact_id: f.id, outcome: f.outcome, hlc: { wall_ms: f.wall, counter: 0, node_id: f.node ?? 'n1' } })),
  };
  const winner = facts.reduce((a, b) => (b.wall >= a.wall ? b : a));
  return {
    req: {
      resource_id: 'page-1',
      epoch: 3,
      fact_ids: facts.map((f) => f.id),
      outcome: winner.outcome,
      policy: 'certified' as const,
      content_sha256: 'abc',
    },
    evidence,
    winner,
  };
}

test('deterministic arbiter certifies exactly the rule outcome, order-independently', () => {
  const arbiter = new DeterministicRuleArbiter({ arbiterId: 'det-1', ruleRef: HLC_LWW_RULE_REF, now: () => '2026-01-01T00:00:00Z' });
  const facts = [
    { id: 'f1', outcome: 'owner-x', wall: 100 },
    { id: 'f2', outcome: 'owner-y', wall: 300 },
    { id: 'f3', outcome: 'owner-z', wall: 200 },
  ];
  const forward = arbiterReq(facts);
  const cert = arbiter.arbitrate(forward.req, forward.evidence);
  assert.equal(cert.kind, 'arbitration_certificate');
  assert.equal(cert.outcome, 'owner-y');
  // reverse order: same deterministic outcome
  const reversed = arbiterReq([...facts].reverse());
  const cert2 = arbiter.arbitrate(reversed.req, reversed.evidence);
  assert.equal(cert2.kind, 'arbitration_certificate');
  assert.equal(cert2.outcome, 'owner-y');
});

test('deterministic arbiter issues receipts for wrong outcome, mismatched facts, wrong rule ref', () => {
  const arbiter = new DeterministicRuleArbiter({ arbiterId: 'det-1', ruleRef: HLC_LWW_RULE_REF, now: () => '2026-01-01T00:00:00Z' });
  const { req, evidence } = arbiterReq([
    { id: 'f1', outcome: 'owner-x', wall: 100 },
    { id: 'f2', outcome: 'owner-y', wall: 300 },
  ]);
  const wrongOutcome = arbiter.arbitrate({ ...req, outcome: 'owner-x' }, evidence);
  assert.equal(wrongOutcome.kind, 'conflict_receipt');
  assert.match((wrongOutcome as { reason: string }).reason, /not the deterministic rule result/);
  const wrongFacts = arbiter.arbitrate({ ...req, fact_ids: ['f1'] }, evidence);
  assert.equal(wrongFacts.kind, 'conflict_receipt');
  const wrongRule = arbiter.arbitrate(req, { ...evidence, rule_ref: 'core:deterministic-rule:other' });
  assert.equal(wrongRule.kind, 'conflict_receipt');
  // tie-break determinism: same hlc, larger fact id wins
  const tie = arbiterReq([
    { id: 'fa', outcome: 'A', wall: 100 },
    { id: 'fb', outcome: 'B', wall: 100 },
  ]);
  // arbiterReq picks the reduce winner by wall which is fb here; the rule tie-breaks by fact id: fb > fa
  const tieCert = arbiter.arbitrate(tie.req, tie.evidence);
  assert.equal(tieCert.kind, 'arbitration_certificate');
  assert.equal(tieCert.outcome, 'B');
});

test('deterministic arbiter enforces the certified dependency evidence grade floor (gap-3a)', () => {
  const floored = new DeterministicRuleArbiter({ arbiterId: 'det-f', ruleRef: HLC_LWW_RULE_REF, minFactEvidenceGrade: 'degraded', now: () => '2026-01-01T00:00:00Z' });
  // a fact carrying no grade at all is treated as unknown — below any floor
  const ungraded = arbiterReq([
    { id: 'f1', outcome: 'owner-x', wall: 100 },
    { id: 'f2', outcome: 'owner-y', wall: 300 },
  ]);
  const r1 = floored.arbitrate(ungraded.req, ungraded.evidence);
  assert.equal(r1.kind, 'conflict_receipt');
  assert.match((r1 as { reason: string }).reason, /below the certified floor/);
  // facts meeting the floor are certified normally
  const graded = arbiterReq([
    { id: 'f1', outcome: 'owner-x', wall: 100 },
    { id: 'f2', outcome: 'owner-y', wall: 300 },
  ]);
  graded.evidence.facts.forEach((f, i) => { (f as { evidence_grade?: string }).evidence_grade = i === 0 ? 'full' : 'degraded'; });
  const r2 = floored.arbitrate(graded.req, graded.evidence);
  assert.equal(r2.kind, 'arbitration_certificate');
  // one weak fact contaminates the whole outcome even when the winner itself is strong
  const mixed = arbiterReq([
    { id: 'f1', outcome: 'owner-x', wall: 100 },
    { id: 'f2', outcome: 'owner-y', wall: 300 },
  ]);
  (mixed.evidence.facts[0] as { evidence_grade?: string }).evidence_grade = 'ephemeral';
  (mixed.evidence.facts[1] as { evidence_grade?: string }).evidence_grade = 'full';
  const r3 = floored.arbitrate(mixed.req, mixed.evidence);
  assert.equal(r3.kind, 'conflict_receipt');
  assert.match((r3 as { reason: string }).reason, /f1.*ephemeral/);
  // a stricter full floor rejects even degraded dependencies
  const strict = new DeterministicRuleArbiter({ arbiterId: 'det-s', ruleRef: HLC_LWW_RULE_REF, minFactEvidenceGrade: 'full', now: () => '2026-01-01T00:00:00Z' });
  const r4 = strict.arbitrate(graded.req, graded.evidence);
  assert.equal(r4.kind, 'conflict_receipt');
  // no floor configured: ungraded facts certify (precondition-guaranteed usage, backward compatible)
  const unfloored = new DeterministicRuleArbiter({ arbiterId: 'det-u', ruleRef: HLC_LWW_RULE_REF, now: () => '2026-01-01T00:00:00Z' });
  assert.equal(unfloored.arbitrate(ungraded.req, ungraded.evidence).kind, 'arbitration_certificate');
});

test('tier delivery check rejects under-delivery and reports over-delivery (gap-3c)', async () => {
  const { assessTierDelivery, LOCAL_OFFLINE_TIER_CAPABILITIES } = await import('../src/profile/local-offline/tier-capability.js');
  // exact match: no divergences, no throw
  assert.deepEqual(
    assessTierDelivery('x:t', { attestation: 'per_record', conflict_evidence: 'preserve_receipt', durability: 'certified_durable' }, LOCAL_OFFLINE_TIER_CAPABILITIES),
    [],
  );
  // attestation over-delivery: declared weaker than delivered — reported, not rejected
  const div = assessTierDelivery('x:hot', { attestation: 'none', conflict_evidence: 'deterministic', durability: 'async_buffered' }, LOCAL_OFFLINE_TIER_CAPABILITIES);
  assert.equal(div.length, 3);
  assert.deepEqual(div[0], { dimension: 'attestation', declared: 'none', delivered: 'per_record' });
  assert.deepEqual(div[1], { dimension: 'durability', declared: 'async_buffered', delivered: 'certified_durable' });
  assert.deepEqual(div[2], { dimension: 'conflict_evidence', declared: 'deterministic', delivered: 'preserve_receipt' });
  // durability:ephemeral is volatility — a positive semantic promise a persisting
  // profile cannot honor: admission rejected, not annotated (xiaob adjudication)
  assert.throws(
    () => assessTierDelivery('x:volatile', { attestation: 'none', conflict_evidence: 'deterministic', durability: 'ephemeral' }, LOCAL_OFFLINE_TIER_CAPABILITIES),
    /volatility is a positive semantic promise/,
  );
  // ephemeral is legal in a profile that genuinely does not persist
  assert.deepEqual(
    assessTierDelivery('x:volatile-ok', { attestation: 'none', conflict_evidence: 'deterministic', durability: 'ephemeral' }, { attestation: 'none', durability: 'ephemeral', conflict_evidence: 'deterministic' }),
    [],
  );
  // under-delivery: declared stronger than deliverable — fail closed
  assert.throws(
    () => assessTierDelivery('x:fraud', { attestation: 'per_record', conflict_evidence: 'preserve_receipt', durability: 'certified_durable' }, { attestation: 'none', durability: 'ephemeral', conflict_evidence: 'deterministic' }),
    /evidence fraud/,
  );
  assert.throws(
    () => assessTierDelivery('x:fraud2', { attestation: 'none', conflict_evidence: 'deterministic', durability: 'certified_durable' }, { attestation: 'per_record', durability: 'async_buffered', conflict_evidence: 'preserve_receipt' }),
    /durability/,
  );
  // undeclared tiers pass through vacuously (legacy transition)
  assert.deepEqual(assessTierDelivery('x:legacy', undefined, LOCAL_OFFLINE_TIER_CAPABILITIES), []);
});

test('core record types all carry explicit tier declarations', () => {
  for (const def of coreRecordTypes()) {
    assert.ok(def.tiers, `${def.type} must declare tiers`);
    assert.equal(def.tiers?.attestation, 'per_record');
    assert.equal(def.tiers?.durability, 'certified_durable');
  }
});


test('sync export annotates attestation:none records as unattested observations instead of refusing (L9)', () => {
  const homeA = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-tier-export-'));
  const transfer = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-tier-export-out-'));
  try {
    const hotType = {
      domain: 'event' as const,
      type: 'wavevm:hot_page_status',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: {
        attestation: 'none' as const,
        conflict_evidence: 'deterministic' as const,
        durability: 'async_buffered' as const,
        deterministic_rule_ref: HLC_LWW_RULE_REF,
        deterministic_justification: 'loss_tolerant' as const,
      },
    };
    const hotControl = { ...hotType, domain: 'control' as const, type: 'wavevm:hot_control' };
    const hotJournal = { ...hotType, domain: 'journal' as const, type: 'wavevm:hot_journal' };
    const engineA = new LocalOfflineEngine({
      homeDir: homeA,
      registry: threadpassRegistry().register(hotType).register(hotControl).register(hotJournal),
    });
    const now = new Date().toISOString();
    engineA.executeTransaction('proj_tier', {
      space_id: 'thr_tier',
      is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main',
        expected_parent_head: null,
        anchor: {
          anchor_id: 'anc_tier_1', space_id: 'thr_tier', lineage_id: 'strm_main', parents: [],
          workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
          head_event_ids: [], created_at: now,
        },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event' as const, event_id: 'evt_tier_1', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation' as const,
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now,
          payload: { type: 'wavevm:hot_page_status', page_id: 'pg1', state: 'resident' },
        }],
        controls: [{
          schema_version: SCHEMA_VERSION, kind: 'control', control_id: 'ctrl_tier_1', lineage_id: 'strm_main',
          commit_txn_id: 'pending', created_at: now,
          payload: { type: 'wavevm:hot_control', note: 'x' },
        } as never],
      }],
      journal_events: [{
        schema_version: SCHEMA_VERSION,
        journal_event_id: 'je_tier_1',
        space_id: 'thr_tier',
        coordinator_lineage_id: 'strm_main',
        event_type: 'wavevm:hot_journal',
        actor_lineage_id: 'strm_main',
        causal_predecessors: [],
        commit_txn_id: 'pending',
        coordinator_epoch: 1,
        created_at: now,
        data: {},
      } as never],
    });
    // L9 path 2: export no longer refuses — it annotates unattested records structurally,
    // across all three registry lookup branches (event / control / journal)
    const report = exportSyncPackage(engineA, 'proj_tier', 'thr_tier', path.join(transfer, 'pkg'));
    assert.ok(report.package_id);
    const manifest = JSON.parse(fs.readFileSync(path.join(transfer, 'pkg', 'sync-package.manifest.json'), 'utf8'));
    const refs = manifest.unattested_observation_records ?? [];
    const annotatedTypes = [...new Set(refs.map((r: { type: string }) => r.type))].sort();
    assert.ok(annotatedTypes.includes('wavevm:hot_page_status'), `event domain annotation missing: ${annotatedTypes}`);
    assert.ok(annotatedTypes.includes('wavevm:hot_control'), 'control domain annotation missing');
    assert.ok(annotatedTypes.includes('wavevm:hot_journal'), 'journal domain annotation missing');
    // amended shape: record bytes stay byte-identical to the committed closure — the
    // annotation binds by content hash in the manifest, never by mutation
    assert.ok(refs.every((r: { content_sha256: string }) => /^[0-9a-f]{64}$/.test(r.content_sha256)), 'content-hash binding required');
    for (const rel of fs.readdirSync(path.join(transfer, 'pkg', 'history', 'committed', 'strm_main'))) {
      const content = fs.readFileSync(path.join(transfer, 'pkg', 'history', 'committed', 'strm_main', rel), 'utf8');
      assert.equal(content.includes('unattested_observation'), false, 'no inline mutation of committed bytes');
    }
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(transfer, { recursive: true, force: true });
  }
});


test('certified + attestation:none is rejected at registration as a false declaration (L7)', () => {
  // the certificate chain certified requires is itself per_record-strength endorsement —
  // declaring none lies about machinery that must exist
  assert.throws(
    () => new RecordTypeRegistry([{
      ...baseDef, type: 'wavevm:cert-none',
      policy: { policy: 'certified', latency: 'sync', arbiter: 'owner_lease' },
      tiers: {
        attestation: 'none', conflict_evidence: 'preserve_receipt', durability: 'certified_durable',
      } as never,
    }]),
    /certified \+ attestation none/,
  );
  // the honest declaration — per_record — registers fine
  const ok = new RecordTypeRegistry([{
    ...baseDef, type: 'wavevm:cert-honest',
    policy: { policy: 'certified', latency: 'sync', arbiter: 'owner_lease' },
    tiers: {
      attestation: 'per_record', conflict_evidence: 'preserve_receipt', durability: 'certified_durable',
    } as never,
  }]);
  assert.equal(ok.get('event', 'wavevm:cert-honest').tiers?.attestation, 'per_record');
  // monotonic + attestation:none stays legal — endorsement there is a profile bonus, not a semantic requirement
  const mono = new RecordTypeRegistry([{ ...baseDef, type: 'wavevm:mono-none2', tiers: detTiers() }]);
  assert.equal(mono.get('event', 'wavevm:mono-none2').tiers?.attestation, 'none');
});

test('certified and escrow policies must name their arbiter at registration (xiaoc r1 f1)', () => {
  assert.throws(
    () => new RecordTypeRegistry([{ ...baseDef, type: 'wavevm:noarb1', policy: { policy: 'certified', latency: 'sync' } }]),
    /without naming an arbiter/,
  );
  assert.throws(
    () => new RecordTypeRegistry([{ ...baseDef, type: 'wavevm:noarb2', policy: { policy: 'escrow', latency: 'sync' } }]),
    /without naming an arbiter/,
  );
});

test('non-finite HLC components fail closed instead of silently breaking determinism (xiaoc r1 f2)', () => {
  const arbiter = new DeterministicRuleArbiter({ arbiterId: 'det-1', ruleRef: HLC_LWW_RULE_REF, now: () => '2026-01-01T00:00:00Z' });
  const nanEvidence: DeterministicEvidence = {
    rule_ref: HLC_LWW_RULE_REF,
    facts: [
      { fact_id: 'f1', outcome: 'A', hlc: { wall_ms: NaN, counter: 0, node_id: 'n1' } },
      { fact_id: 'f2', outcome: 'B', hlc: { wall_ms: 100, counter: 0, node_id: 'n1' } },
    ],
  };
  const res = arbiter.arbitrate(
    { resource_id: 'r', epoch: 1, fact_ids: ['f1', 'f2'], outcome: 'B', policy: 'certified', content_sha256: 'x' },
    nanEvidence,
  );
  assert.equal(res.kind, 'conflict_receipt');
  assert.match((res as { reason: string }).reason, /non-finite/);
  const infEvidence: DeterministicEvidence = {
    rule_ref: HLC_LWW_RULE_REF,
    facts: [{ fact_id: 'f1', outcome: 'A', hlc: { wall_ms: 100, counter: Infinity, node_id: 'n1' } }],
  };
  const res2 = arbiter.arbitrate(
    { resource_id: 'r', epoch: 1, fact_ids: ['f1'], outcome: 'A', policy: 'certified', content_sha256: 'x' },
    infEvidence,
  );
  assert.equal(res2.kind, 'conflict_receipt');
});


test('HLC merge and tick reject non-finite inputs instead of suffering clock death (xiaob r2-f1)', () => {
  let wall = 1000;
  const clock = new HybridLogicalClock('node-a', () => wall);
  clock.tick();
  assert.throws(() => clock.merge({ wall_ms: NaN, counter: 0, node_id: 'node-b' }), /malformed or non-finite/);
  assert.throws(() => clock.merge({ wall_ms: Infinity, counter: 0, node_id: 'node-b' }), /malformed or non-finite/);
  assert.throws(() => clock.merge({ wall_ms: 100, counter: NaN, node_id: 'node-b' }), /malformed or non-finite/);
  // rejected merges must not poison local state: the clock keeps producing finite monotonic timestamps
  wall = 1001;
  const t = clock.tick();
  assert.ok(Number.isFinite(t.wall_ms) && Number.isFinite(t.counter));
  // a non-finite local clock source is equally rejected
  wall = NaN;
  assert.throws(() => clock.tick(), /non-finite/);
  // large finite remote values are legitimate drift and still merge
  wall = 2000;
  const merged = clock.merge({ wall_ms: 1e15, counter: 3, node_id: 'node-b' });
  assert.equal(merged.wall_ms, 1e15);
});

test('deterministic arbitration certificates carry the rule reference they were issued under (xiaob r2-f3)', () => {
  const arbiter = new DeterministicRuleArbiter({ arbiterId: 'det-1', ruleRef: HLC_LWW_RULE_REF, now: () => '2026-01-01T00:00:00Z' });
  const { req, evidence } = arbiterReq([{ id: 'f1', outcome: 'owner-x', wall: 100 }]);
  const cert = arbiter.arbitrate(req, evidence);
  assert.equal(cert.kind, 'arbitration_certificate');
  assert.equal((cert as { rule_ref?: string }).rule_ref, HLC_LWW_RULE_REF);
});

test('sync import fails closed when the importing device declares a packaged type attestation:none (xiaob r2-f2)', () => {
  const homeA = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-tier-imp-src-'));
  const homeB = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-tier-imp-dst-'));
  const transfer = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-tier-imp-out-'));
  try {
    // exporter knows the type but has NOT audited its tiers (legacy transition state): export passes
    const unauditedType = {
      domain: 'event' as const,
      type: 'wavevm:hot_page_status',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
    };
    // importer HAS audited it as attestation:none — the boundary must hold on this side
    const auditedNoneType = {
      ...unauditedType,
      tiers: {
        attestation: 'none' as const,
        conflict_evidence: 'deterministic' as const,
        durability: 'ephemeral' as const,
        deterministic_rule_ref: HLC_LWW_RULE_REF,
        deterministic_justification: 'loss_tolerant' as const,
      },
    };
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: threadpassRegistry().register(unauditedType) });
    const now = new Date().toISOString();
    engineA.executeTransaction('proj_tierimp', {
      space_id: 'thr_tierimp',
      is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main',
        expected_parent_head: null,
        anchor: {
          anchor_id: 'anc_tierimp_1', space_id: 'thr_tierimp', lineage_id: 'strm_main', parents: [],
          workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
          head_event_ids: [], created_at: now,
        },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event' as const, event_id: 'evt_tierimp_1', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation' as const,
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now,
          payload: { type: 'wavevm:hot_page_status', page_id: 'pg1', state: 'resident' },
        }],
      }],
    });
    const pkg = exportSyncPackage(engineA, 'proj_tierimp', 'thr_tierimp', path.join(transfer, 'pkg'));

    const svcB = new ThreadPassService({ homeDir: homeB, registry: threadpassRegistry().register(auditedNoneType) });
    pinTrustedDeviceKey(homeB, {
      device_id: engineA.identity.device_id,
      namespace_id: 'proj_tierimp',
      public_key_spki_b64: engineA.identity.public_key_spki_b64,
      status: 'active',
    });
    const report = svcB.importSyncPackage('proj_tierimp', 'thr_tierimp', pkg.package_dir);
    assert.equal(report.status, 'import_invalid');
    // control: the same package imported by a device that does NOT declare the type
    // attestation:none must NOT be boundary-rejected — isolating the boundary as cause
    const homeC = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-tier-imp-ctrl-'));
    try {
      const svcC = new ThreadPassService({ homeDir: homeC, registry: threadpassRegistry().register(unauditedType) });
      pinTrustedDeviceKey(homeC, {
        device_id: engineA.identity.device_id,
        namespace_id: 'proj_tierimp',
        public_key_spki_b64: engineA.identity.public_key_spki_b64,
        status: 'active',
      });
      const control = svcC.importSyncPackage('proj_tierimp', 'thr_tierimp', pkg.package_dir);
      assert.notEqual(control.status, 'import_invalid', 'control import must not be boundary-rejected');
    } finally {
      fs.rmSync(homeC, { recursive: true, force: true });
    }
    // and nothing of the offending records may have landed in the importing layout
    const dstRoot = path.join(homeB, 'namespaces', 'proj_tierimp', 'spaces', 'thr_tierimp');
    const landed = fs.existsSync(dstRoot)
      ? fs.readdirSync(dstRoot, { recursive: true }).filter((f) => String(f).endsWith('.jsonl'))
      : [];
    assert.deepEqual(landed, []);
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
    fs.rmSync(transfer, { recursive: true, force: true });
  }
});


test('committing an ephemeral-declared type into a persisting profile throws at admission (gap-3c wiring)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-tier-adm-'));
  try {
    const volatileType = {
      domain: 'event' as const,
      type: 'wavevm:hot_admission_probe',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: {
        attestation: 'per_record' as const,
        conflict_evidence: 'deterministic' as const,
        durability: 'ephemeral' as const,
        deterministic_rule_ref: HLC_LWW_RULE_REF,
        deterministic_justification: 'loss_tolerant' as const,
      },
    };
    const engine = new LocalOfflineEngine({ homeDir: home, registry: threadpassRegistry().register(volatileType) });
    const now = new Date().toISOString();
    assert.throws(
      () => engine.executeTransaction('proj_adm', {
        space_id: 'thr_adm',
        is_new_space: true,
        affected_lineages: [{
          lineage_id: 'strm_main',
          expected_parent_head: null,
          anchor: {
            anchor_id: 'anc_adm_1', space_id: 'thr_adm', lineage_id: 'strm_main', parents: [],
            workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
            head_event_ids: [], created_at: now,
          },
          events: [{
            schema_version: SCHEMA_VERSION, kind: 'event' as const, event_id: 'evt_adm_1', lineage_id: 'strm_main', seq: 1,
            commit_txn_id: 'pending', trust_tier: 'untrusted_observation' as const,
            provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
            created_at: now,
            payload: { type: 'wavevm:hot_admission_probe', k: 1 },
          }],
        }],
      }),
      /volatility is a positive semantic promise/,
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});


test('sync import fails closed when a packaged type is locally declared durability:ephemeral (gap-3c volatility)', () => {
  const homeA = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-tier-vol-src-'));
  const homeB = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-tier-vol-dst-'));
  const transfer = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-tier-vol-out-'));
  try {
    const unauditedType = {
      domain: 'event' as const,
      type: 'wavevm:hot_session_key',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
    };
    // importer audited it as ephemeral-but-attested: the attestation boundary passes,
    // isolating the volatility check as the rejected cause
    const auditedVolatileType = {
      ...unauditedType,
      tiers: {
        attestation: 'per_record' as const,
        conflict_evidence: 'deterministic' as const,
        durability: 'ephemeral' as const,
        deterministic_rule_ref: HLC_LWW_RULE_REF,
        deterministic_justification: 'loss_tolerant' as const,
      },
    };
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: threadpassRegistry().register(unauditedType) });
    const now = new Date().toISOString();
    engineA.executeTransaction('proj_vol', {
      space_id: 'thr_vol',
      is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main',
        expected_parent_head: null,
        anchor: {
          anchor_id: 'anc_vol_1', space_id: 'thr_vol', lineage_id: 'strm_main', parents: [],
          workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
          head_event_ids: [], created_at: now,
        },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event' as const, event_id: 'evt_vol_1', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation' as const,
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now,
          payload: { type: 'wavevm:hot_session_key', key_id: 'k1' },
        }],
      }],
    });
    const pkg = exportSyncPackage(engineA, 'proj_vol', 'thr_vol', path.join(transfer, 'pkg'));
    const svcB = new ThreadPassService({ homeDir: homeB, registry: threadpassRegistry().register(auditedVolatileType) });
    pinTrustedDeviceKey(homeB, {
      device_id: engineA.identity.device_id,
      namespace_id: 'proj_vol',
      public_key_spki_b64: engineA.identity.public_key_spki_b64,
      status: 'active',
    });
    const report = svcB.importSyncPackage('proj_vol', 'thr_vol', pkg.package_dir);
    assert.equal(report.status, 'import_invalid');
    assert.ok(report.errors.some((e) => e.includes('volatility breach')), `expected volatility rejection, got: ${report.errors.join(' | ')}`);
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
    fs.rmSync(transfer, { recursive: true, force: true });
  }
});


test('certified transactions cannot silently depend on low-evidence records (xiaob review r1-f1)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-depev-'));
  try {
    // low-evidence journal type: attestation:none+async_buffered is legal to commit post-(c) — grade degraded
    const lowType = {
      domain: 'journal' as const,
      type: 'wavevm:low_evidence_note',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: {
        attestation: 'none' as const,
        conflict_evidence: 'deterministic' as const,
        durability: 'async_buffered' as const,
        deterministic_rule_ref: HLC_LWW_RULE_REF,
        deterministic_justification: 'loss_tolerant' as const,
      },
    };
    // certified journal type on the implicit sync owner-lease path (no verifier needed)
    const certType = {
      domain: 'journal' as const,
      type: 'wavevm:certified_ruling',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'certified' as const, latency: 'sync' as const, arbiter: 'owner_lease' as const },
      tiers: {
        attestation: 'per_record' as const,
        conflict_evidence: 'preserve_receipt' as const,
        durability: 'certified_durable' as const,
      },
    };
    const engine = new LocalOfflineEngine({ homeDir: home, registry: threadpassRegistry().register(lowType).register(certType) });
    const now = new Date().toISOString();
    const mkJournal = (id: string, type: string, preds: string[]) => ({
      schema_version: SCHEMA_VERSION,
      journal_event_id: id,
      space_id: 'thr_depev',
      coordinator_lineage_id: 'strm_main',
      event_type: type,
      actor_lineage_id: 'strm_main',
      causal_predecessors: preds,
      commit_txn_id: 'pending',
      coordinator_epoch: 1,
      created_at: now,
      data: {},
    });
    // txn1: plant the low-evidence journal record
    engine.executeTransaction('proj_depev', {
      space_id: 'thr_depev',
      is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main',
        expected_parent_head: null,
        anchor: {
          anchor_id: 'anc_depev_1', space_id: 'thr_depev', lineage_id: 'strm_main', parents: [],
          workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
          head_event_ids: [], created_at: now,
        },
        events: [],
      }],
      journal_events: [mkJournal('je_low_1', 'wavevm:low_evidence_note', [])],
    });
    const mkCertTxn = (depGrade?: string) => ({
      space_id: 'thr_depev',
      affected_lineages: [{
        lineage_id: 'strm_main',
        expected_parent_head: 'anc_depev_1',
        anchor: {
          anchor_id: 'anc_depev_2', space_id: 'thr_depev', lineage_id: 'strm_main', parents: ['anc_depev_1'],
          workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
          head_event_ids: [], created_at: now,
        },
        events: [],
      }],
      journal_events: [mkJournal('je_cert_1', 'wavevm:certified_ruling', [])],
      input_dependency_manifests: [{
        input_dependency_id: 'idm_depev_1',
        items: [{
          id: 'dep_1',
          ref_type: 'journal_event' as const,
          target_id: 'je_low_1',
          sha256: 'ab'.repeat(32),
          observability: 'exact' as const,
          required_for_recovery: false,
          ...(depGrade ? { target_evidence_grade: depGrade } : {}),
        }],
      }],
    });
    // fail-before proof shape: silent reliance is rejected
    assert.throws(
      () => engine.executeTransaction('proj_depev', mkCertTxn() as never),
      /evidence grade is degraded.*explicit target_evidence_grade annotation/s,
    );
    // a lying annotation is evidence fraud
    assert.throws(
      () => engine.executeTransaction('proj_depev', mkCertTxn('full') as never),
      /evidence fraud/,
    );
    // the honest annotation is the legal path
    const ok = engine.executeTransaction('proj_depev', mkCertTxn('degraded') as never);
    assert.ok(ok.txn_id);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});


test('sync export succeeds when the output directory pre-exists empty (xiaob review r2-f1)', () => {
  const homeA = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-expempty-'));
  const transfer = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-expempty-out-'));
  try {
    const engineA = new LocalOfflineEngine({ homeDir: homeA });
    const now = new Date().toISOString();
    engineA.executeTransaction('proj_exp', {
      space_id: 'thr_exp',
      is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main',
        expected_parent_head: null,
        anchor: {
          anchor_id: 'anc_exp_1', space_id: 'thr_exp', lineage_id: 'strm_main', parents: [],
          workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
          head_event_ids: [], created_at: now,
        },
        events: [],
      }],
    });
    // the natural usage: mkdir the output directory first, then export into it
    const outDir = path.join(transfer, 'pkg');
    fs.mkdirSync(outDir);
    const report = exportSyncPackage(engineA, 'proj_exp', 'thr_exp', outDir);
    assert.ok(fs.existsSync(report.manifest_path), 'export must publish into a pre-existing empty directory');
    // non-empty pre-existing directories are still refused
    const outDir2 = path.join(transfer, 'pkg2');
    fs.mkdirSync(outDir2);
    fs.writeFileSync(path.join(outDir2, 'occupant.txt'), 'x');
    assert.throws(() => exportSyncPackage(engineA, 'proj_exp', 'thr_exp', outDir2), /non-empty/);
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(transfer, { recursive: true, force: true });
  }
});

test('malformed target_evidence_grade vocabulary values are rejected on any transaction (xiaob review r2-f2)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-gradevocab-'));
  try {
    const engine = new LocalOfflineEngine({ homeDir: home });
    const now = new Date().toISOString();
    const mk = (grade: string) => ({
      space_id: 'thr_gv',
      is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main',
        expected_parent_head: null,
        anchor: {
          anchor_id: 'anc_gv_1', space_id: 'thr_gv', lineage_id: 'strm_main', parents: [],
          workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
          head_event_ids: [], created_at: now,
        },
        events: [],
      }],
      input_dependency_manifests: [{
        input_dependency_id: 'idm_gv',
        items: [{
          id: 'dep_1', ref_type: 'blob' as const, target_id: 'x', sha256: 'ab'.repeat(32),
          observability: 'exact' as const, required_for_recovery: false,
          target_evidence_grade: grade,
        }],
      }],
    });
    assert.throws(() => engine.executeTransaction('proj_gv', mk('ful') as never), /not a valid evidence grade/);
    assert.throws(() => engine.executeTransaction('proj_gv', mk('FULL') as never), /not a valid evidence grade/);
    assert.ok(engine.executeTransaction('proj_gv', mk('full') as never).txn_id);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('fsck surfaces low-evidence notes and over-delivery capability divergences (xiaoc rev-r3 coverage)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-fsckdiv-'));
  try {
    const weakType = {
      domain: 'event' as const,
      type: 'wavevm:weak_observation',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: {
        attestation: 'none' as const,
        conflict_evidence: 'deterministic' as const,
        durability: 'async_buffered' as const,
        deterministic_rule_ref: HLC_LWW_RULE_REF,
        deterministic_justification: 'loss_tolerant' as const,
      },
    };
    const svc = new ThreadPassService({ homeDir: home, registry: threadpassRegistry().register(weakType) });
    const now = new Date().toISOString();
    svc.engine.executeTransaction('proj_fd', {
      space_id: 'thr_fd',
      is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main',
        expected_parent_head: null,
        anchor: {
          anchor_id: 'anc_fd_1', space_id: 'thr_fd', lineage_id: 'strm_main', parents: [],
          workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
          head_event_ids: [], created_at: now,
        },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event' as const, event_id: 'evt_fd_1', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation' as const,
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now,
          payload: { type: 'wavevm:weak_observation', note: 'x' },
        }],
      }],
    });
    const report = svc.runFsck('proj_fd', 'thr_fd', { rebuildSqlite: false });
    // low-evidence annotation: attestation:none records must never present as unmarked history
    const note = report.evidence_notes.find((n) => n.type === 'wavevm:weak_observation');
    assert.ok(note, 'low-evidence type must surface in evidence_notes');
    assert.equal(note.grade, 'degraded');
    // over-delivery divergence: declared weaker than the profile delivers, surfaced not silent
    const div = report.capability_divergences.find((d) => d.type === 'wavevm:weak_observation');
    assert.ok(div, 'over-delivery divergence must surface in capability_divergences');
    assert.deepEqual(
      div.divergences.map((d: { dimension: string }) => d.dimension).sort(),
      ['attestation', 'conflict_evidence', 'durability'],
    );
    // full-tier types produce neither annotation
    assert.equal(report.evidence_notes.some((n) => n.type.startsWith('core:')), false);
    assert.equal(report.capability_divergences.some((d) => d.type.startsWith('core:')), false);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('partial or misspelled tier declarations fail closed at registration instead of grading full (xiaoc r2 f1)', () => {
  // fail-before proof: both probes registered cleanly and graded 'full' before this fix
  assert.throws(
    () => new RecordTypeRegistry([{
      ...baseDef, type: 'wavevm:partial',
      tiers: { attestation: 'per_record', conflict_evidence: 'preserve_receipt' } as never,
    }]),
    /missing or unknown durability tier/,
  );
  assert.throws(
    () => new RecordTypeRegistry([{
      ...baseDef, type: 'wavevm:badval',
      tiers: { attestation: 'sometimes', conflict_evidence: 'preserve_receipt', durability: 'certified_durable' } as never,
    }]),
    /missing or unknown attestation tier/,
  );
  assert.throws(
    () => new RecordTypeRegistry([{
      ...baseDef, type: 'wavevm:badjust',
      tiers: detTiers({ deterministic_justification: 'whatever' as never }),
    }]),
    /unknown deterministic_justification/,
  );
  // defensive grading: even bypassing registration, unrecognized values degrade rather than upgrade
  const bypassed = assessEvidence({ attestation: 'sometimes', conflict_evidence: 'preserve_receipt', durability: 'certified_durable' } as never);
  assert.equal(bypassed.grade, 'unknown');
  const partial = assessEvidence({ attestation: 'per_record' } as never);
  assert.equal(partial.grade, 'unknown');
});


test('requires_certificate without a verifyCertificate hook fails at registration, not first write (xiaoc r2 f2)', () => {
  // fail-before proof: the probe registered cleanly before this fix; every commit to such
  // a type would throw at the write path, making the declaration dead on arrival
  assert.throws(
    () => new RecordTypeRegistry([{
      ...baseDef, type: 'wavevm:reqcert_noverify',
      policy: { policy: 'monotonic', latency: 'sync', requires_certificate: true, arbiter: 'human' },
    }]),
    /requires_certificate but registers no verifyCertificate/,
  );
  // the implicit owner-lease certified path remains legal without a hook (no requires_certificate)
  const ok = new RecordTypeRegistry([{
    ...baseDef, type: 'wavevm:implicit_cert',
    policy: { policy: 'certified', latency: 'sync', arbiter: 'owner_lease' },
  }]);
  assert.ok(ok.get('event', 'wavevm:implicit_cert'));
});


test('certified outside the implicit owner-lease path without a verifier is dead on arrival (xiaob r3-f1)', () => {
  // fail-before proof: certified+deterministic_rule without verifier registered cleanly
  // before this fix while every commit would throw — the positive fixture wavevm:i in the
  // dead-weight test above originally demonstrated the hole by passing registration
  assert.throws(
    () => new RecordTypeRegistry([{
      ...baseDef, type: 'wavevm:doa1',
      policy: { policy: 'certified', latency: 'sync', arbiter: 'deterministic_rule' },
      tiers: detTiers({ durability: 'certified_durable' }),
    }]),
    /could never accept a commit/,
  );
  assert.throws(
    () => new RecordTypeRegistry([{
      ...baseDef, type: 'wavevm:doa2',
      policy: { policy: 'certified', latency: 'sync', arbiter: 'human' },
    }]),
    /could never accept a commit/,
  );
  // the implicit sync owner-lease path remains legal without a hook
  const ok = new RecordTypeRegistry([{
    ...baseDef, type: 'wavevm:implicit_ok',
    policy: { policy: 'certified', latency: 'sync', arbiter: 'owner_lease' },
  }]);
  assert.ok(ok.get('event', 'wavevm:implicit_ok'));
  // arbiter-naming diagnosis precedes the verifier diagnosis for undefined arbiters
  assert.throws(
    () => new RecordTypeRegistry([{
      ...baseDef, type: 'wavevm:doa3',
      policy: { policy: 'certified', latency: 'sync' },
    }]),
    /without naming an arbiter/,
  );
});


test('mirror succeeds for attestation:none types through the L9 annotation path (was: failure-injection vehicle)', () => {
  // Before L9 the export boundary refused attestation:none records outright, which this test
  // used as a deterministic post-commit mirror failure injection. L9's adjudicated semantics
  // annotate instead of refusing, so the mirror legitimately succeeds now — the correctness
  // regression coverage is that mirroring unattested types works end-to-end and the exported
  // package carries the structural annotation. The post-commit error-annotation machinery
  // itself (s2-r1) is unchanged but no longer covered here — no deterministic in-process
  // failure injection point remains after the whitelist pre-filters broken transactions.
  const homeA = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-mirror-l9-'));
  try {
    const hotType = {
      domain: 'event' as const,
      type: 'wavevm:hot_mirror_probe',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: {
        attestation: 'none' as const,
        conflict_evidence: 'deterministic' as const,
        durability: 'async_buffered' as const,
        deterministic_rule_ref: HLC_LWW_RULE_REF,
        deterministic_justification: 'loss_tolerant' as const,
      },
    };
    const svc = new ThreadPassService({ homeDir: homeA, registry: threadpassRegistry().register(hotType) });
    setSpaceProfile(homeA, 'proj_mirror', 'thr_mirror', 'online-consensus');
    const now = new Date().toISOString();
    const result = svc.engine.executeTransaction('proj_mirror', {
      space_id: 'thr_mirror',
      is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main',
        expected_parent_head: null,
        anchor: {
          anchor_id: 'anc_mirror_1', space_id: 'thr_mirror', lineage_id: 'strm_main', parents: [],
          workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
          head_event_ids: [], created_at: now,
        },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event' as const, event_id: 'evt_mirror_1', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation' as const,
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now,
          payload: { type: 'wavevm:hot_mirror_probe', page_id: 'pg1', state: 'resident' },
        }],
      }],
    }) as { txn_id: string; deployment_profile_mirror?: { status?: string; imported_txn_count?: number } };
    assert.ok(result.txn_id, 'commit result must reach the caller');
    assert.notEqual(result.deployment_profile_mirror?.status, 'error', 'annotated unattested records mirror legally under L9');
    assert.equal(getSpaceProfile(homeA, 'proj_mirror', 'thr_mirror').last_mirror?.status, 'ok');
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
  }
});


// xiaoc 5r-r2 fixture helper: write-time admission now rejects dangling required blob
// refs, so fixtures that need a committed certificate must stage a REAL deep-verifiable
// proof blob in the same transaction; scenarios about missing blobs are constructed as
// post-commit object loss (the realistic corruption fsck exists to catch).
const mkValidProofBlob = (scope: string, coveredIds: string[] = []): { bytes: string; sha: string } => {
  // xiaob 5r-r4 binding shape: leaf hash is the canonical hash of the plaintext transition
  // (tick + state root + sorted record_ids), and the blob must carry the plaintext
  // transitions plus the exact union as covered_record_ids.
  const stateRoot = createHash('sha256').update(`state:${scope}`).digest('hex');
  const transition = { tick: 1, state_root_sha256: stateRoot, record_ids: [...coveredIds].sort() };
  const leaf = canonicalSha256(transition);
  const blob = {
    algorithm: 'core.batchproof.sha256-binary-merkle.1',
    trust_domain_id: 'td_test',
    resource_scope: scope,
    start_tick: 1,
    end_tick: 1,
    transition_sha256s: [leaf],
    merkle_nodes: [] as string[],
    state_root_sha256: leaf,
    transitions: [transition],
    covered_record_ids: [...coveredIds].sort(),
  };
  const bytes = JSON.stringify(blob);
  return { bytes, sha: createHash('sha256').update(bytes).digest('hex') };
};
const deleteCommittedObject = (home: string, proj: string, thr: string, sha: string): void => {
  const p = path.join(home, 'namespaces', proj, 'spaces', thr, 'blobs', 'objects', sha.slice(0, 2), sha);
  fs.rmSync(p, { force: true });
};

test('epoch_batch record grading is coverage-driven in fsck and dependency resolution (L1)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-epochcov-'));
  try {
    const epochType = {
      domain: 'event' as const,
      type: 'wavevm:epoch_note',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: {
        attestation: 'epoch_batch' as const,
        conflict_evidence: 'preserve_receipt' as const,
        durability: 'certified_durable' as const,
      },
    };
    const svc = new ThreadPassService({ homeDir: home, registry: threadpassRegistry().register(epochType) });
    const now = new Date().toISOString();
    const anchor = (id: string, parents: string[] = []) => ({
      anchor_id: id, space_id: 'thr_ep', lineage_id: 'strm_main', parents,
      workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
      head_event_ids: [], created_at: now,
    });
    const commitTxn = (txnAnchor: ReturnType<typeof anchor>, events: any[], controls: any[], expectedParent: string | null = null, blobs?: Record<string, { bytes: string }>) => svc.engine.executeTransaction('proj_ep', {
      space_id: 'thr_ep',
      is_new_space: txnAnchor.anchor_id === 'anc_ep_1',
      affected_lineages: [{
        lineage_id: 'strm_main',
        expected_parent_head: expectedParent,
        anchor: txnAnchor,
        events,
        controls,
      }],
      ...(blobs ? { blobs } : {}),
    });
    commitTxn(anchor('anc_ep_1'), [{
      schema_version: SCHEMA_VERSION, kind: 'event', event_id: 'evt_ep_1', lineage_id: 'strm_main', seq: 1,
      commit_txn_id: 'pending', trust_tier: 'untrusted_observation',
      provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
      created_at: now,
      payload: { type: 'wavevm:epoch_note', note: 'x' },
    }], []);

    // before coverage: the epoch reason stands, record-level
    const before = svc.runFsck('proj_ep', 'thr_ep', { rebuildSqlite: false });
    const noteBefore = before.evidence_notes.find((n) => n.type === 'wavevm:epoch_note');
    assert.ok(noteBefore, 'uncovered epoch_batch record must surface as low evidence');
    assert.equal(noteBefore.grade, 'degraded');
    assert.ok(noteBefore.reasons.some((r: string) => r.includes('1/1 scanned records lack certificate coverage')), JSON.stringify(noteBefore.reasons));

    // commit a certificate covering the record — with a real staged proof blob
    const proof = mkValidProofBlob('wavevm:epoch_note', ['evt_ep_1']);
    commitTxn(anchor('anc_ep_2', ['anc_ep_1']), [], [{
      schema_version: SCHEMA_VERSION, kind: 'control', control_id: 'ctrl_cert_1', lineage_id: 'strm_main',
      commit_txn_id: 'pending', created_at: now,
      payload: {
        type: 'core:epoch_batch_certificate',
        certificate: {
          certificate_kind: 'epoch_batch_certificate',
          trust_domain_id: 'td_test',
          resource_scope: 'wavevm:epoch_note',
          proof_algorithm: 'core.batchproof.sha256-binary-merkle.1',
          proof_blob_ref: proof.sha,
          start_tick: 1,
          end_tick: 1,
          covered_record_ids: ['evt_ep_1'],
        },
      },
    }], 'anc_ep_1', { proof: { bytes: proof.bytes } });

    // after coverage: grade lifts — the intermediate-state reason no longer applies
    const after = svc.runFsck('proj_ep', 'thr_ep', { rebuildSqlite: false });
    assert.equal(after.evidence_notes.some((n) => n.type === 'wavevm:epoch_note'), false,
      'covered epoch_batch record must not carry the non-final annotation');

    // negative control: a certificate naming a DIFFERENT record must not lift the grade
    commitTxn(anchor('anc_ep_3', ['anc_ep_2']), [{
      schema_version: SCHEMA_VERSION, kind: 'event', event_id: 'evt_ep_2', lineage_id: 'strm_main', seq: 2,
      commit_txn_id: 'pending', trust_tier: 'untrusted_observation',
      provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
      created_at: now,
      payload: { type: 'wavevm:epoch_note', note: 'y' },
    }], [], 'anc_ep_2');
    const mixed = svc.runFsck('proj_ep', 'thr_ep', { rebuildSqlite: false });
    const noteMixed = mixed.evidence_notes.find((n) => n.type === 'wavevm:epoch_note');
    assert.ok(noteMixed, 'partially covered type must still surface');
    assert.ok(noteMixed.reasons.some((r: string) => r.includes('1/2 scanned records lack certificate coverage')), JSON.stringify(noteMixed.reasons));
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('anchor aggregate grading: weakest-ingredient rule enforced on certified dependencies (L4)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-l4anchor-'));
  try {
    const lowType = {
      domain: 'event' as const,
      type: 'wavevm:l4_low_note',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: {
        attestation: 'none' as const,
        conflict_evidence: 'deterministic' as const,
        durability: 'async_buffered' as const,
        deterministic_rule_ref: HLC_LWW_RULE_REF,
        deterministic_justification: 'loss_tolerant' as const,
      },
    };
    const certType = {
      domain: 'journal' as const,
      type: 'wavevm:l4_certified_ruling',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'certified' as const, latency: 'sync' as const, arbiter: 'owner_lease' as const },
      tiers: {
        attestation: 'per_record' as const,
        conflict_evidence: 'preserve_receipt' as const,
        durability: 'certified_durable' as const,
      },
    };
    const engine = new LocalOfflineEngine({ homeDir: home, registry: threadpassRegistry().register(lowType).register(certType) });
    const now = new Date().toISOString();
    const wm = { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] };
    const mkAnchor = (id: string, parents: string[]) => ({
      anchor_id: id, space_id: 'thr_l4', lineage_id: 'strm_main', parents,
      workspace_manifest: wm, head_event_ids: [], created_at: now,
    });
    const mkJournal = (id: string) => ({
      schema_version: SCHEMA_VERSION,
      journal_event_id: id,
      space_id: 'thr_l4',
      coordinator_lineage_id: 'strm_main',
      event_type: 'wavevm:l4_certified_ruling',
      actor_lineage_id: 'strm_main',
      causal_predecessors: [],
      commit_txn_id: 'pending',
      coordinator_epoch: 1,
      created_at: now,
      data: {},
    });
    // txn1: plant a low-evidence event — anc_l4_1 closes over it
    engine.executeTransaction('proj_l4', {
      space_id: 'thr_l4',
      is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main',
        expected_parent_head: null,
        anchor: mkAnchor('anc_l4_1', []),
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event', event_id: 'evt_l4_low', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation',
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now,
          payload: { type: 'wavevm:l4_low_note', note: 'x' },
        }],
      }],
    });
    const mkCertTxn = (depGrade?: string) => ({
      space_id: 'thr_l4',
      affected_lineages: [{
        lineage_id: 'strm_main',
        expected_parent_head: 'anc_l4_1',
        anchor: mkAnchor('anc_l4_2', ['anc_l4_1']),
        events: [],
      }],
      journal_events: [mkJournal('je_l4_cert')],
      input_dependency_manifests: [{
        input_dependency_id: 'idm_l4',
        items: [{
          id: 'dep_a1',
          ref_type: 'anchor' as const,
          target_id: 'anc_l4_1',
          sha256: 'ab'.repeat(32),
          observability: 'exact' as const,
          required_for_recovery: false,
          ...(depGrade ? { target_evidence_grade: depGrade } : {}),
        }],
      }],
    });
    // fail-before proof shape: before L4 anchor refs were exempt wholesale — no annotation needed ever
    assert.throws(() => engine.executeTransaction('proj_l4', mkCertTxn() as never), /whose evidence grade is (degraded|unknown)/,
      'unannotated dependency on an anchor aggregating low-evidence records must be rejected');
    assert.throws(() => engine.executeTransaction('proj_l4', mkCertTxn('full') as never), /evidence fraud/,
      'claiming the aggregate is full when the cone contains low-evidence records is evidence fraud');
    assert.ok(engine.executeTransaction('proj_l4', mkCertTxn('degraded') as never).txn_id,
      'honest degraded annotation is the legal path');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('annotated unattested observations import legally but stay pinned at unknown even under stronger local registration (L9)', () => {
  const homeA = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-l9-src-'));
  const homeB = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-l9-dst-'));
  const transfer = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-l9-out-'));
  try {
    const noneType = {
      domain: 'event' as const,
      type: 'wavevm:l9_note',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: {
        attestation: 'none' as const,
        conflict_evidence: 'deterministic' as const,
        durability: 'async_buffered' as const,
        deterministic_rule_ref: HLC_LWW_RULE_REF,
        deterministic_justification: 'loss_tolerant' as const,
      },
    };
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: threadpassRegistry().register(noneType) });
    const now = new Date().toISOString();
    engineA.executeTransaction('proj_l9', {
      space_id: 'thr_l9',
      is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main',
        expected_parent_head: null,
        anchor: {
          anchor_id: 'anc_l9_1', space_id: 'thr_l9', lineage_id: 'strm_main', parents: [],
          workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
          head_event_ids: [], created_at: now,
        },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event' as const, event_id: 'evt_l9_1', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation' as const,
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now,
          payload: { type: 'wavevm:l9_note', note: 'crossing' },
        }],
      }],
    });
    const pkg = exportSyncPackage(engineA, 'proj_l9', 'thr_l9', path.join(transfer, 'pkg'));

    // the importer registers the SAME type much stronger — per_record attestation.
    // The annotation must pin the imported records at unknown regardless.
    const strongType = {
      ...noneType,
      tiers: {
        attestation: 'per_record' as const,
        conflict_evidence: 'preserve_receipt' as const,
        durability: 'certified_durable' as const,
      },
    };
    const svcB = new ThreadPassService({ homeDir: homeB, registry: threadpassRegistry().register(strongType) });
    pinTrustedDeviceKey(homeB, {
      device_id: engineA.identity.device_id,
      namespace_id: 'proj_l9',
      public_key_spki_b64: engineA.identity.public_key_spki_b64,
      status: 'active',
    });
    const report = svcB.importSyncPackage('proj_l9', 'thr_l9', pkg.package_dir);
    assert.notEqual(report.status, 'import_invalid', `annotated crossing must be legal: ${report.errors.join('; ')}`);

    const fsck = svcB.runFsck('proj_l9', 'thr_l9', { rebuildSqlite: false });
    const note = fsck.evidence_notes.find((n) => n.type === 'wavevm:l9_note');
    assert.ok(note, 'the pinned annotation must surface in fsck even though the type is locally registered at highest tier');
    assert.equal(note.grade, 'unknown');
    assert.ok(note.reasons.some((r: string) => r.includes('unattested observation')), JSON.stringify(note.reasons));

    // negative control: stripping the annotation from the package makes the crossing illegal again
    const transfer2 = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-l9-strip-'));
    try {
      fs.cpSync(pkg.package_dir, path.join(transfer2, 'pkg'), { recursive: true });
      // stripping the manifest annotation turns the records back into un-annotated crossings
      const manifestPath = path.join(transfer2, 'pkg', 'sync-package.manifest.json');
      const m2 = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as Record<string, unknown>;
      delete m2.unattested_observation_records;
      fs.writeFileSync(manifestPath, JSON.stringify(m2));
      const homeD = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-l9-d-'));
      try {
        const svcD = new ThreadPassService({ homeDir: homeD, registry: threadpassRegistry().register(noneType) });
        pinTrustedDeviceKey(homeD, {
          device_id: engineA.identity.device_id,
          namespace_id: 'proj_l9',
          public_key_spki_b64: engineA.identity.public_key_spki_b64,
          status: 'active',
        });
        const strippedReport = svcD.importSyncPackage('proj_l9', 'thr_l9', path.join(transfer2, 'pkg'));
        assert.equal(strippedReport.status, 'import_invalid',
          'un-annotated attestation:none crossing must fail closed even when the package claims legitimacy');
      } finally {
        fs.rmSync(homeD, { recursive: true, force: true });
      }
    } finally {
      fs.rmSync(transfer2, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
    fs.rmSync(transfer, { recursive: true, force: true });
  }
});

test('escrow operations pass the commit-time certificate contract as their legal certified fallback (10r r1)', () => {
  // fail-before probe: before the gate fix, escrow types bypassed certificate verification
  // entirely — an escrow type carrying explicit certificate evidence but no verifier was
  // silently accepted instead of rejected as unaudited certificate data.
  const escrowType = {
    domain: 'journal' as const,
    type: 'wavevm:r1_escrow_dispatch',
    namespace: 'wavevm',
    contract_version: 'wavevm.test.1',
    policy: { policy: 'escrow' as const, latency: 'sync' as const, arbiter: 'owner_lease' as const },
    tiers: {
      attestation: 'per_record' as const,
      conflict_evidence: 'preserve_receipt' as const,
      durability: 'certified_durable' as const,
    },
  };
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-escrow-'));
  try {
    const engine = new LocalOfflineEngine({ homeDir: home, registry: threadpassRegistry().register(escrowType) });
    const now = new Date().toISOString();
    const wm = { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] };
    const mkTxn = (data: Record<string, unknown>, jid: string) => ({
      space_id: 'thr_esc',
      is_new_space: jid === 'je_esc_1',
      affected_lineages: [{
        lineage_id: 'strm_main',
        expected_parent_head: jid === 'je_esc_1' ? null : 'anc_esc_1',
        anchor: {
          anchor_id: jid === 'je_esc_1' ? 'anc_esc_1' : 'anc_esc_2', space_id: 'thr_esc', lineage_id: 'strm_main',
          parents: jid === 'je_esc_1' ? [] : ['anc_esc_1'],
          workspace_manifest: wm, head_event_ids: [], created_at: now,
        },
        events: [],
      }],
      journal_events: [{
        schema_version: SCHEMA_VERSION,
        journal_event_id: jid,
        space_id: 'thr_esc',
        coordinator_lineage_id: 'strm_main',
        event_type: 'wavevm:r1_escrow_dispatch',
        actor_lineage_id: 'strm_main',
        causal_predecessors: [],
        commit_txn_id: 'pending',
        coordinator_epoch: 1,
        created_at: now,
        data,
      }],
    });
    // the implicit owner-lease path certifies the escrow operation — legal execution
    assert.ok(engine.executeTransaction('proj_esc', mkTxn({}, 'je_esc_1') as never).txn_id);
    // explicit certificate data without a registered verifier is unaudited — must reject
    assert.throws(
      () => engine.executeTransaction('proj_esc', mkTxn({ arbitration_certificate: { fake: true } }, 'je_esc_2') as never),
      /unaudited certificate data/,
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('pin ledger persists durably with idempotent re-import merge (xiaob 10r-r1 ordering fix)', () => {
  const homeA = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-pin-src-'));
  const homeB = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-pin-dst-'));
  const transfer = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-pin-out-'));
  try {
    const noneType = {
      domain: 'event' as const,
      type: 'wavevm:pin_note',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: {
        attestation: 'none' as const,
        conflict_evidence: 'deterministic' as const,
        durability: 'async_buffered' as const,
        deterministic_rule_ref: HLC_LWW_RULE_REF,
        deterministic_justification: 'loss_tolerant' as const,
      },
    };
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: threadpassRegistry().register(noneType) });
    const now = new Date().toISOString();
    engineA.executeTransaction('proj_pin', {
      space_id: 'thr_pin',
      is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main',
        expected_parent_head: null,
        anchor: {
          anchor_id: 'anc_pin_1', space_id: 'thr_pin', lineage_id: 'strm_main', parents: [],
          workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
          head_event_ids: [], created_at: now,
        },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event' as const, event_id: 'evt_pin_1', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation' as const,
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now,
          payload: { type: 'wavevm:pin_note', note: 'x' },
        }],
      }],
    });
    const pkg = exportSyncPackage(engineA, 'proj_pin', 'thr_pin', path.join(transfer, 'pkg'));
    const svcB = new ThreadPassService({ homeDir: homeB, registry: threadpassRegistry().register(noneType) });
    pinTrustedDeviceKey(homeB, {
      device_id: engineA.identity.device_id,
      namespace_id: 'proj_pin',
      public_key_spki_b64: engineA.identity.public_key_spki_b64,
      status: 'active',
    });
    svcB.importSyncPackage('proj_pin', 'thr_pin', pkg.package_dir);
    // the pin ledger is durable space state with the exact annotated record
    const ledgerPath = path.join(homeB, 'namespaces', 'proj_pin', 'spaces', 'thr_pin', 'sync-meta', 'unattested-observations.jsonl');
    assert.ok(fs.existsSync(ledgerPath), 'pin ledger must exist after import');
    const lines = fs.readFileSync(ledgerPath, 'utf8').split(/\r?\n/).filter((l) => l.trim());
    assert.equal(lines.length, 1);
    assert.equal((JSON.parse(lines[0]) as { record_id: string }).record_id, 'evt_pin_1');
    // no temp files leak from the atomic rewrite
    assert.equal(fs.readdirSync(path.dirname(ledgerPath)).filter((f) => f.startsWith('.pin-')).length, 0);
    // re-import is idempotent — no duplicate pin lines
    svcB.importSyncPackage('proj_pin', 'thr_pin', pkg.package_dir);
    const lines2 = fs.readFileSync(ledgerPath, 'utf8').split(/\r?\n/).filter((l) => l.trim());
    assert.equal(lines2.length, 1);
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
    fs.rmSync(transfer, { recursive: true, force: true });
  }
});

test('pins propagate on re-export: a pinned record crosses later boundaries annotated even under stronger local registration (10r r3)', () => {
  // evidence-laundering probe: before the fix, device B (strong registration) re-exporting a
  // pinned record produced NO annotation — the pin vanished in transit and downstream graded
  // the record at full strength, exactly the upgrade the pin exists to forbid.
  const homeA = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-prop-a-'));
  const homeB = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-prop-b-'));
  const transfer = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-prop-out-'));
  try {
    const noneTiers = {
      attestation: 'none' as const,
      conflict_evidence: 'deterministic' as const,
      durability: 'async_buffered' as const,
      deterministic_rule_ref: HLC_LWW_RULE_REF,
      deterministic_justification: 'loss_tolerant' as const,
    };
    const strongTiers = {
      attestation: 'per_record' as const,
      conflict_evidence: 'preserve_receipt' as const,
      durability: 'certified_durable' as const,
    };
    const mkType = (tiers: DegradationTiers) => ({
      domain: 'event' as const,
      type: 'wavevm:prop_note',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers,
    });
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: threadpassRegistry().register(mkType(noneTiers)) });
    const now = new Date().toISOString();
    engineA.executeTransaction('proj_prop', {
      space_id: 'thr_prop',
      is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main',
        expected_parent_head: null,
        anchor: {
          anchor_id: 'anc_prop_1', space_id: 'thr_prop', lineage_id: 'strm_main', parents: [],
          workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
          head_event_ids: [], created_at: now,
        },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event' as const, event_id: 'evt_prop_1', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation' as const,
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now,
          payload: { type: 'wavevm:prop_note', note: 'x' },
        }],
      }],
    });
    const pkg1 = exportSyncPackage(engineA, 'proj_prop', 'thr_prop', path.join(transfer, 'pkg1'));
    // device B imports with STRONG registration — the pin ledger captures evt_prop_1
    const svcB = new ThreadPassService({ homeDir: homeB, registry: threadpassRegistry().register(mkType(strongTiers)) });
    pinTrustedDeviceKey(homeB, {
      device_id: engineA.identity.device_id,
      namespace_id: 'proj_prop',
      public_key_spki_b64: engineA.identity.public_key_spki_b64,
      status: 'active',
    });
    svcB.importSyncPackage('proj_prop', 'thr_prop', pkg1.package_dir);
    // device B re-exports: the pin must carry forward into the annotation set
    const pkg2 = exportSyncPackage(svcB.engine, 'proj_prop', 'thr_prop', path.join(transfer, 'pkg2'));
    const manifest2 = JSON.parse(fs.readFileSync(path.join(pkg2.package_dir, 'sync-package.manifest.json'), 'utf8'));
    const refs2 = manifest2.unattested_observation_records ?? [];
    assert.ok(
      refs2.some((r: { record_id: string }) => r.record_id === 'evt_prop_1'),
      `re-export must carry the pin forward — laundering probe: ${JSON.stringify(refs2)}`,
    );
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
    fs.rmSync(transfer, { recursive: true, force: true });
  }
});

test('import rejects annotation hash mismatch: in-transit tampering of an annotated unattested record fails closed (10r r4)', () => {
  const homeA = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-tamp-a-'));
  const homeB = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-tamp-b-'));
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-tamp-out-'));
  try {
    const noneTiers = {
      attestation: 'none' as const,
      conflict_evidence: 'deterministic' as const,
      durability: 'async_buffered' as const,
      deterministic_rule_ref: HLC_LWW_RULE_REF,
      deterministic_justification: 'loss_tolerant' as const,
    };
    const type = {
      domain: 'event' as const,
      type: 'wavevm:tamp_note',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: noneTiers,
    };
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: threadpassRegistry().register(type) });
    const now = new Date().toISOString();
    engineA.executeTransaction('proj_tamp', {
      space_id: 'thr_tamp',
      is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main',
        expected_parent_head: null,
        anchor: {
          anchor_id: 'anc_tamp_1', space_id: 'thr_tamp', lineage_id: 'strm_main', parents: [],
          workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
          head_event_ids: [], created_at: now,
        },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event' as const, event_id: 'evt_tamp_1', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation' as const,
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now,
          payload: { type: 'wavevm:tamp_note', note: 'honest' },
        }],
      }],
    });
    const pkg = exportSyncPackage(engineA, 'proj_tamp', 'thr_tamp', path.join(outDir, 'pkg'));
    // tamper: rewrite the wire bytes of the annotated record in place, keep annotation intact
    const committedDir = path.join(pkg.package_dir, 'history', 'committed');
    const txnDir = fs.readdirSync(committedDir)[0];
    const txnPath = path.join(committedDir, txnDir);
    const shard = fs.readdirSync(txnPath).find((f) => f.endsWith('.jsonl'))!;
    const shardPath = path.join(txnPath, shard);
    const lines = fs.readFileSync(shardPath, 'utf8').split('\n');
    const idx = lines.findIndex((l) => l.includes('evt_tamp_1'));
    lines[idx] = lines[idx].replace('honest', 'forged');
    fs.writeFileSync(shardPath, lines.join('\n'));
    const svcB = new ThreadPassService({ homeDir: homeB, registry: threadpassRegistry().register(type) });
    pinTrustedDeviceKey(homeB, {
      device_id: engineA.identity.device_id,
      namespace_id: 'proj_tamp',
      public_key_spki_b64: engineA.identity.public_key_spki_b64,
      status: 'active',
    });
    const report = svcB.importSyncPackage('proj_tamp', 'thr_tamp', pkg.package_dir);
    // probe result: tampering is ALREADY fail-closed by shard integrity (package_partial) —
    // the annotation hash enforcement is defense-in-depth on top. Assert rejection either way.
    assert.ok(report.status === 'import_invalid' || report.status === 'package_partial',
      `tampered annotated record must fail closed, got ${report.status}`);
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test('hot-path production wiring: record, checkpoint-commit, grading lift, and crash-honest session resume (xiaob deterministic/hot-path implementation)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-hotpath-prod-'));
  try {
    const epochType = {
      domain: 'event' as const,
      type: 'wavevm:epoch_note',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: {
        attestation: 'epoch_batch' as const,
        conflict_evidence: 'preserve_receipt' as const,
        durability: 'certified_durable' as const,
      },
    };
    const svc = new ThreadPassService({ homeDir: home, registry: threadpassRegistry().register(epochType) });
    const now = new Date().toISOString();
    const wsMan = { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] };
    svc.engine.executeTransaction('proj_hp', {
      space_id: 'thr_hp', is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main', expected_parent_head: null,
        anchor: { anchor_id: 'anc_1', space_id: 'thr_hp', lineage_id: 'strm_main', parents: [], workspace_manifest: wsMan, head_event_ids: [], created_at: now },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event', event_id: 'evt_hp_1', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation',
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now, payload: { type: 'wavevm:epoch_note', note: 'hot write' },
        }],
        controls: [],
      }],
    });

    // before checkpoint coverage the record grades degraded (intermediate state)
    const before = svc.runFsck('proj_hp', 'thr_hp', { rebuildSqlite: false });
    assert.ok(before.evidence_notes.some((n) => n.type === 'wavevm:epoch_note'), 'uncovered epoch record must be annotated');

    // open session, record micro-transitions, checkpoint-commit covering the record
    const opened = svc.openHotPathSession({ projectId: 'proj_hp', threadId: 'thr_hp', resourceScope: 'wavevm:epoch_note' });
    assert.equal(opened.resumed_from_tick, -1);
    svc.recordHotPathTransition({ projectId: 'proj_hp', threadId: 'thr_hp', resourceScope: 'wavevm:epoch_note', tick: 0, stateRootSha256: 'aa'.repeat(32), recordIds: ['evt_hp_1'] });
    svc.recordHotPathTransition({ projectId: 'proj_hp', threadId: 'thr_hp', resourceScope: 'wavevm:epoch_note', tick: 1, stateRootSha256: 'bb'.repeat(32) });
    svc.recordHotPathTransition({ projectId: 'proj_hp', threadId: 'thr_hp', resourceScope: 'wavevm:epoch_note', tick: 2, stateRootSha256: 'cc'.repeat(32) });
    const committed = svc.commitHotPathCheckpoint({
      projectId: 'proj_hp', threadId: 'thr_hp', streamId: 'strm_main',
      resourceScope: 'wavevm:epoch_note',
    });
    assert.equal(committed.start_tick, 0);
    assert.equal(committed.end_tick, 2);
    assert.equal(committed.transition_count, 3);

    // grading lifts: coverage certificate now names the record
    const after = svc.runFsck('proj_hp', 'thr_hp', { rebuildSqlite: false });
    assert.equal(after.ok, true, JSON.stringify({ notes: after.evidence_notes, findings: after.proof_blob_findings }));
    assert.equal(after.evidence_notes.some((n) => n.type === 'wavevm:epoch_note'), false, 'covered record must not carry the non-final annotation');
    // fsck deep-verified the production-committed proof blob through the live path
    assert.equal(after.proof_blob_findings.length, 1);
    assert.equal(after.proof_blob_findings[0].ok, true);

    // continue recording, second checkpoint
    svc.recordHotPathTransition({ projectId: 'proj_hp', threadId: 'thr_hp', resourceScope: 'wavevm:epoch_note', tick: 3, stateRootSha256: 'dd'.repeat(32), recordIds: ['evt_hp_1'] });
    const second = svc.commitHotPathCheckpoint({
      projectId: 'proj_hp', threadId: 'thr_hp', streamId: 'strm_main',
      resourceScope: 'wavevm:epoch_note',
    });
    assert.equal(second.end_tick, 3);

    // crash honesty: a fresh session resumes after the committed waterline; re-recording
    // at or below it is a sequencing fault, regeneration above it is legal
    const svc2 = new ThreadPassService({ homeDir: home, registry: threadpassRegistry().register(epochType) });
    const reopened = svc2.openHotPathSession({ projectId: 'proj_hp', threadId: 'thr_hp', resourceScope: 'wavevm:epoch_note' });
    assert.equal(reopened.resumed_from_tick, 3);
    assert.equal(reopened.certificate_count, 2);
    assert.throws(
      () => svc2.recordHotPathTransition({ projectId: 'proj_hp', threadId: 'thr_hp', resourceScope: 'wavevm:epoch_note', tick: 3, stateRootSha256: 'ee'.repeat(32) }),
      /sequencing fault/,
    );
    svc2.recordHotPathTransition({ projectId: 'proj_hp', threadId: 'thr_hp', resourceScope: 'wavevm:epoch_note', tick: 4, stateRootSha256: 'ee'.repeat(32) });
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('deterministic-tier divergent heads resolve by HLC winner instead of NULL blanking (deterministic implementation)', () => {
  // two-device divergence: copy the thread dir after the root commit, commit divergent
  // branches on both copies, merge back — same-device CAS rightly forbids divergence.
  const homeA = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-det-a-'));
  const homeB = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-det-b-'));
  try {
    const detTiers: DegradationTiers = {
      attestation: 'none',
      conflict_evidence: 'deterministic',
      durability: 'async_buffered',
      deterministic_rule_ref: HLC_LWW_RULE_REF,
      deterministic_justification: 'loss_tolerant',
    };
    const type = {
      domain: 'event' as const,
      type: 'wavevm:det_note',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: detTiers,
    };
    const registry = () => threadpassRegistry().register(type);
    const now = new Date().toISOString();
    const mkAnchor = (id: string, parents: string[]) => ({
      anchor_id: id, space_id: 'thr_det', lineage_id: 'strm_main', parents,
      workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
      head_event_ids: [], created_at: now,
    });
    const mkEvent = (id: string, note: string) => ({
      schema_version: SCHEMA_VERSION, kind: 'event' as const, event_id: id, lineage_id: 'strm_main', seq: 1,
      commit_txn_id: 'pending', trust_tier: 'untrusted_observation' as const,
      provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
      created_at: now,
      payload: { type: 'wavevm:det_note', note },
    });
    const commitTxn = (engine: LocalOfflineEngine, anchorId: string, parent: string | null, eventId: string, isNew = false) =>
      engine.executeTransaction('proj_det', {
        space_id: 'thr_det', is_new_space: isNew,
        affected_lineages: [{
          lineage_id: 'strm_main', expected_parent_head: parent,
          anchor: mkAnchor(anchorId, parent ? [parent] : []),
          events: [mkEvent(eventId, anchorId)],
        }],
      });
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: registry() });
    commitTxn(engineA, 'anc_root', null, 'evt_root', true);
    // copy thread to device B before the divergence
    const layoutA = engineA.getLayout('proj_det', 'thr_det');
    const engineB0 = new LocalOfflineEngine({ homeDir: homeB, registry: registry() });
    const layoutB = engineB0.getLayout('proj_det', 'thr_det');
    fs.mkdirSync(path.dirname(layoutB.rootDir), { recursive: true });
    fs.cpSync(layoutA.rootDir, layoutB.rootDir, { recursive: true });
    const engineB = new LocalOfflineEngine({ homeDir: homeB, registry: registry() });
    commitTxn(engineA, 'anc_a', 'anc_root', 'evt_a');
    commitTxn(engineB, 'anc_b', 'anc_root', 'evt_b');
    // merge B's committed txns back into A (device B commits after A — but HLC node id
    // tie-break decides when wall-ms ties; either way the winner is deterministic)
    pinTrustedDeviceKey(homeA, {
      device_id: engineB.identity.device_id,
      namespace_id: 'proj_det',
      space_id: 'thr_det',
      public_key_spki_b64: engineB.identity.public_key_spki_b64,
      status: 'active',
    });
    // file-level merge: committed storage is sharded per lineage (both devices write
    // into the same strm_main dir), so directory-level copy would silently skip everything
    const committedB = path.join(layoutB.rootDir, 'history', 'committed');
    for (const linDir of fs.readdirSync(committedB)) {
      for (const f of fs.readdirSync(path.join(committedB, linDir))) {
        const dstDir = path.join(layoutA.rootDir, 'history', 'committed', linDir);
        fs.mkdirSync(dstDir, { recursive: true });
        const dst = path.join(dstDir, f);
        if (!fs.existsSync(dst)) fs.copyFileSync(path.join(committedB, linDir, f), dst);
      }
    }
    // certificates live outside the history tree: a shard without its finalized cert
    // is incomplete_unverified, so the merge must carry transactions/committed too
    const txnsB = path.join(layoutB.rootDir, 'transactions', 'committed');
    for (const f of fs.readdirSync(txnsB)) {
      const dstDir = path.join(layoutA.rootDir, 'transactions', 'committed');
      fs.mkdirSync(dstDir, { recursive: true });
      const dst = path.join(dstDir, f);
      if (!fs.existsSync(dst)) fs.copyFileSync(path.join(txnsB, f), dst);
    }
    const journalB = path.join(layoutB.rootDir, 'coordination', 'journal', 'committed');
    if (fs.existsSync(journalB)) {
      for (const f of fs.readdirSync(journalB)) {
        const dstDir = path.join(layoutA.rootDir, 'coordination', 'journal', 'committed');
        fs.mkdirSync(dstDir, { recursive: true });
        const dst = path.join(dstDir, f);
        if (!fs.existsSync(dst)) fs.copyFileSync(path.join(journalB, f), dst);
      }
    }
    const svc = new ThreadPassService({ homeDir: homeA, registry: registry() });
    const fsck = svc.runFsck('proj_det', 'thr_det', { rebuildSqlite: true });
    assert.notEqual(fsck.stream_health['strm_main'], 'divergent_heads',
      `deterministic-tier divergence must resolve by rule, got ${fsck.stream_health['strm_main']}`);
    const store = svc.engine.openStore('proj_det', 'thr_det');
    const strm = store.getLineage('strm_main')!;
    assert.ok(strm.head_anchor_id === 'anc_a' || strm.head_anchor_id === 'anc_b',
      `resolution must project one of the divergent heads, got ${strm.head_anchor_id}`);
    // determinism check: same winner across independent rebuild evaluations
    const winner1 = strm.head_anchor_id;
    store.close();
    svc.runFsck('proj_det', 'thr_det', { rebuildSqlite: true });
    const store2 = svc.engine.openStore('proj_det', 'thr_det');
    assert.equal(store2.getLineage('strm_main')!.head_anchor_id, winner1, 'resolution must be deterministic across rebuilds');
    store2.close();
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('non-deterministic lineage with mixed types keeps honest divergent_heads blanking', () => {
  const homeA = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-mix-a-'));
  const homeB = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-mix-b-'));
  try {
    const detTiers: DegradationTiers = {
      attestation: 'none',
      conflict_evidence: 'deterministic',
      durability: 'async_buffered',
      deterministic_rule_ref: HLC_LWW_RULE_REF,
      deterministic_justification: 'loss_tolerant',
    };
    const receiptTiers: DegradationTiers = {
      attestation: 'none',
      conflict_evidence: 'preserve_receipt',
      durability: 'async_buffered',
    };
    const mkType = (type: string, tiers: DegradationTiers) => ({
      domain: 'event' as const, type, namespace: 'wavevm', contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const }, tiers,
    });
    const registry = () => threadpassRegistry()
      .register(mkType('wavevm:mix_det', detTiers))
      .register(mkType('wavevm:mix_rcpt', receiptTiers));
    const now = new Date().toISOString();
    const mkAnchor = (id: string, parents: string[]) => ({
      anchor_id: id, space_id: 'thr_mix', lineage_id: 'strm_main', parents,
      workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
      head_event_ids: [], created_at: now,
    });
    const mkEvent = (id: string, type: string) => ({
      schema_version: SCHEMA_VERSION, kind: 'event' as const, event_id: id, lineage_id: 'strm_main', seq: 1,
      commit_txn_id: 'pending', trust_tier: 'untrusted_observation' as const,
      provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
      created_at: now,
      payload: { type, note: 'x' },
    });
    const commitTxn = (engine: LocalOfflineEngine, anchorId: string, parent: string | null, eventId: string, type: string, isNew = false) =>
      engine.executeTransaction('proj_mix', {
        space_id: 'thr_mix', is_new_space: isNew,
        affected_lineages: [{
          lineage_id: 'strm_main', expected_parent_head: parent,
          anchor: mkAnchor(anchorId, parent ? [parent] : []),
          events: [mkEvent(eventId, type)],
        }],
      });
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: registry() });
    commitTxn(engineA, 'anc_root', null, 'evt_root', 'wavevm:mix_det', true);
    const layoutA = engineA.getLayout('proj_mix', 'thr_mix');
    const engineB0 = new LocalOfflineEngine({ homeDir: homeB, registry: registry() });
    const layoutB = engineB0.getLayout('proj_mix', 'thr_mix');
    fs.mkdirSync(path.dirname(layoutB.rootDir), { recursive: true });
    fs.cpSync(layoutA.rootDir, layoutB.rootDir, { recursive: true });
    const engineB = new LocalOfflineEngine({ homeDir: homeB, registry: registry() });
    commitTxn(engineA, 'anc_a', 'anc_root', 'evt_a', 'wavevm:mix_det');
    // divergent branch carries a preserve_receipt type — resolution must NOT apply
    commitTxn(engineB, 'anc_b', 'anc_root', 'evt_b', 'wavevm:mix_rcpt');
    pinTrustedDeviceKey(homeA, {
      device_id: engineB.identity.device_id,
      namespace_id: 'proj_mix',
      space_id: 'thr_mix',
      public_key_spki_b64: engineB.identity.public_key_spki_b64,
      status: 'active',
    });
    // file-level merge: committed storage is sharded per lineage (both devices write
    // into the same strm_main dir), so directory-level copy would silently skip everything
    const committedB = path.join(layoutB.rootDir, 'history', 'committed');
    for (const linDir of fs.readdirSync(committedB)) {
      for (const f of fs.readdirSync(path.join(committedB, linDir))) {
        const dstDir = path.join(layoutA.rootDir, 'history', 'committed', linDir);
        fs.mkdirSync(dstDir, { recursive: true });
        const dst = path.join(dstDir, f);
        if (!fs.existsSync(dst)) fs.copyFileSync(path.join(committedB, linDir, f), dst);
      }
    }
    // certificates live outside the history tree: a shard without its finalized cert
    // is incomplete_unverified, so the merge must carry transactions/committed too
    const txnsB = path.join(layoutB.rootDir, 'transactions', 'committed');
    for (const f of fs.readdirSync(txnsB)) {
      const dstDir = path.join(layoutA.rootDir, 'transactions', 'committed');
      fs.mkdirSync(dstDir, { recursive: true });
      const dst = path.join(dstDir, f);
      if (!fs.existsSync(dst)) fs.copyFileSync(path.join(txnsB, f), dst);
    }
    const journalB = path.join(layoutB.rootDir, 'coordination', 'journal', 'committed');
    if (fs.existsSync(journalB)) {
      for (const f of fs.readdirSync(journalB)) {
        const dstDir = path.join(layoutA.rootDir, 'coordination', 'journal', 'committed');
        fs.mkdirSync(dstDir, { recursive: true });
        const dst = path.join(dstDir, f);
        if (!fs.existsSync(dst)) fs.copyFileSync(path.join(journalB, f), dst);
      }
    }
    const svc = new ThreadPassService({ homeDir: homeA, registry: registry() });
    const fsck = svc.runFsck('proj_mix', 'thr_mix', { rebuildSqlite: true });
    assert.equal(fsck.stream_health['strm_main'], 'divergent_heads',
      'mixed-type lineage must keep honest divergent_heads blanking — the rule never arbitrates types that did not opt in');
    const store = svc.engine.openStore('proj_mix', 'thr_mix');
    assert.equal(store.getLineage('strm_main')!.head_anchor_id, null);
    store.close();
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
  }
});

test('scan-time coverage credit requires cert-bound manifest — forged embedded manifest earns nothing (xiaoc shard3-review probe)', () => {
  // xiaoc shard3 adversarial finding: the coverage scan hash-matched shards against the
  // committed manifest but never verified the manifest IS the one the certificate pins.
  // Rewriting the embedded manifest (cert object untouched) let forged content inherit
  // scan-time trust — fsck deep-verification catches it only when explicitly run, while the
  // trust effect was already issued at scan time. Fix: digest binding inside shardAuthentic.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-scanbind-'));
  try {
    const epochType = {
      domain: 'event' as const, type: 'wavevm:sb_note', namespace: 'wavevm', contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: { attestation: 'epoch_batch' as const, conflict_evidence: 'preserve_receipt' as const, durability: 'certified_durable' as const },
    };
    const svc = new ThreadPassService({ homeDir: home, registry: threadpassRegistry().register(epochType) });
    const now = new Date().toISOString();
    const wsMan = { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] };
    svc.engine.executeTransaction('proj_sb', {
      space_id: 'thr_sb', is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main', expected_parent_head: null,
        anchor: { anchor_id: 'anc_sb_1', space_id: 'thr_sb', lineage_id: 'strm_main', parents: [], workspace_manifest: wsMan, head_event_ids: [], created_at: now },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event', event_id: 'evt_sb_1', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation',
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now, payload: { type: 'wavevm:sb_note', note: 'target' },
        }],
        controls: [],
      }],
    });
    svc.openHotPathSession({ projectId: 'proj_sb', threadId: 'thr_sb', resourceScope: 'wavevm:sb_note' });
    svc.recordHotPathTransition({ projectId: 'proj_sb', threadId: 'thr_sb', resourceScope: 'wavevm:sb_note', tick: 0, stateRootSha256: 'aa'.repeat(32), recordIds: ['evt_sb_1'] });
    const committed = svc.commitHotPathCheckpoint({ projectId: 'proj_sb', threadId: 'thr_sb', streamId: 'strm_main', resourceScope: 'wavevm:sb_note' });

    // baseline: coverage credit legitimately earned at the scan surface itself
    const layout0 = svc.engine.getLayout('proj_sb', 'thr_sb');
    const baselineCoverage = collectEpochBatchCoverage(path.join(layout0.rootDir, 'history', 'committed')).coveredIds;
    assert.equal(baselineCoverage.has('evt_sb_1'), true, 'legitimately committed coverage must be credited before tampering');

    // attack: rewrite the checkpoint txn's embedded manifest — mutate a benign field,
    // recompute the manifest's self-hash (the attacker can — it is self-referential),
    // keep the certificate object byte-identical. Pre-fix the scan trusted this manifest;
    // post-fix the digest binding cert.manifest_hash !== digest(forged) denies all credit.
    const layout = svc.engine.getLayout('proj_sb', 'thr_sb');
    const certPath = path.join(layout.txnsCommittedDir, `${committed.txn_id}.finalized.json`);
    const wrapper = JSON.parse(fs.readFileSync(certPath, 'utf8')) as { certificate?: unknown; embedded_manifest?: Record<string, unknown> };
    assert.ok(wrapper.embedded_manifest, 'new-shape checkpoint txn must carry the embedded manifest');
    const forged = { ...wrapper.embedded_manifest, expected_parent_heads: { ...(wrapper.embedded_manifest.expected_parent_heads as object), strm_main: 'anc_attacker_controlled' } } as Record<string, unknown>;
    const { manifest_hash: _drop, ...unsignedForged } = forged;
    // recompute the self-referential hash exactly the way the write path does
    (forged as { manifest_hash?: string }).manifest_hash = manifestDigestPayload(unsignedForged as never);
    fs.writeFileSync(certPath, JSON.stringify({ certificate: wrapper.certificate, embedded_manifest: forged }), 'utf8');

    // post-fix: scan-time credit revoked — observed directly at the trust-issuing surface
    // (fsck deep validation independently quarantines the tampered txn, which would mask the
    // scan-level mechanism behind a downstream consumer; the probe must observe the scan itself)
    const committedRoot = path.join(layout.rootDir, 'history', 'committed');
    const coverage = collectEpochBatchCoverage(committedRoot).coveredIds;
    assert.equal(
      coverage.has('evt_sb_1'),
      false,
      'forged embedded manifest must not sustain scan-time coverage credit — the digest binding must revoke it',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('waterline resume scan requires cert-bound manifest — forged embedded manifest drops the waterline (xiaoc twin-probe ruling)', () => {
  // xiaoc twinfix review ruling: the coverage probe locks certBindsManifest itself, but the
  // hot-path CALL SITE regression (someone deletes the binding call or reverts to bare hash
  // matching) is invisible to it — and the call site is the very shape of the defended hole.
  // Twin probe: same fixture shape as scanbind, observed at the waterline surface directly.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-wlbind-'));
  try {
    const epochType = {
      domain: 'event' as const, type: 'wavevm:wl_note', namespace: 'wavevm', contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: { attestation: 'epoch_batch' as const, conflict_evidence: 'preserve_receipt' as const, durability: 'certified_durable' as const },
    };
    const svc = new ThreadPassService({ homeDir: home, registry: threadpassRegistry().register(epochType) });
    const now = new Date().toISOString();
    const wsMan = { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] };
    svc.engine.executeTransaction('proj_wl', {
      space_id: 'thr_wl', is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main', expected_parent_head: null,
        anchor: { anchor_id: 'anc_wl_1', space_id: 'thr_wl', lineage_id: 'strm_main', parents: [], workspace_manifest: wsMan, head_event_ids: [], created_at: now },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event', event_id: 'evt_wl_1', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation',
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now, payload: { type: 'wavevm:wl_note', note: 'target' },
        }],
        controls: [],
      }],
    });
    svc.openHotPathSession({ projectId: 'proj_wl', threadId: 'thr_wl', resourceScope: 'wavevm:wl_note' });
    svc.recordHotPathTransition({ projectId: 'proj_wl', threadId: 'thr_wl', resourceScope: 'wavevm:wl_note', tick: 0, stateRootSha256: 'aa'.repeat(32), recordIds: ['evt_wl_1'] });
    svc.recordHotPathTransition({ projectId: 'proj_wl', threadId: 'thr_wl', resourceScope: 'wavevm:wl_note', tick: 1, stateRootSha256: 'bb'.repeat(32) });
    svc.recordHotPathTransition({ projectId: 'proj_wl', threadId: 'thr_wl', resourceScope: 'wavevm:wl_note', tick: 2, stateRootSha256: 'cc'.repeat(32) });
    const committed = svc.commitHotPathCheckpoint({ projectId: 'proj_wl', threadId: 'thr_wl', streamId: 'strm_main', resourceScope: 'wavevm:wl_note' });

    const layout = svc.engine.getLayout('proj_wl', 'thr_wl');
    const committedRoot = path.join(layout.rootDir, 'history', 'committed');
    const domain = trustDomainId('proj_wl', 'thr_wl');

    // baseline: legitimate checkpoint advances the waterline
    const baseline = recoverCommittedCheckpointTick(committedRoot, 'wavevm:wl_note', domain);
    assert.equal(baseline.end_tick, 2, 'legitimate checkpoint must advance the waterline before tampering');
    assert.equal(baseline.certificate_count, 1);

    // attack: rewrite the embedded manifest (cert untouched), exactly as in scanbind
    const certPath = path.join(layout.txnsCommittedDir, `${committed.txn_id}.finalized.json`);
    const wrapper = JSON.parse(fs.readFileSync(certPath, 'utf8')) as { certificate?: unknown; embedded_manifest?: Record<string, unknown> };
    assert.ok(wrapper.embedded_manifest, 'new-shape checkpoint txn must carry the embedded manifest');
    const forged = { ...wrapper.embedded_manifest, expected_parent_heads: { ...(wrapper.embedded_manifest.expected_parent_heads as object), strm_main: 'anc_attacker_controlled' } } as Record<string, unknown>;
    const { manifest_hash: _drop, ...unsignedForged } = forged;
    (forged as { manifest_hash?: string }).manifest_hash = manifestDigestPayload(unsignedForged as never);
    fs.writeFileSync(certPath, JSON.stringify({ certificate: wrapper.certificate, embedded_manifest: forged }), 'utf8');

    // post-fix: the waterline must fall — the forged manifest cannot sustain scan-time trust
    const after = recoverCommittedCheckpointTick(committedRoot, 'wavevm:wl_note', domain);
    assert.equal(after.certificate_count, 0, 'forged embedded manifest must not sustain waterline credit');
    assert.equal(after.end_tick, -1, 'waterline must drop when the digest binding fails');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('coverage laundering across scope/domain/tick identity earns zero credit (xiaob 5r r5 f1)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-launder-'));
  try {
    const epochType = {
      domain: 'event' as const, type: 'wavevm:ld_note', namespace: 'wavevm', contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: { attestation: 'epoch_batch' as const, conflict_evidence: 'preserve_receipt' as const, durability: 'certified_durable' as const },
    };
    const svc = new ThreadPassService({ homeDir: home, registry: threadpassRegistry().register(epochType) });
    const now = new Date().toISOString();
    const anchor = (id: string, parents: string[] = []) => ({
      anchor_id: id, space_id: 'thr_ld', lineage_id: 'strm_main', parents,
      workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
      head_event_ids: [], created_at: now,
    });
    const commitTxn = (txnAnchor: ReturnType<typeof anchor>, events: any[], controls: any[], expectedParent: string | null = null, blobs?: Record<string, { bytes: string }>) => svc.engine.executeTransaction('proj_ld', {
      space_id: 'thr_ld',
      is_new_space: txnAnchor.anchor_id === 'anc_ld_1',
      affected_lineages: [{ lineage_id: 'strm_main', expected_parent_head: expectedParent, anchor: txnAnchor, events, controls }],
      ...(blobs ? { blobs } : {}),
    });
    commitTxn(anchor('anc_ld_1'), [{
      schema_version: SCHEMA_VERSION, kind: 'event', event_id: 'evt_ld_1', lineage_id: 'strm_main', seq: 1,
      commit_txn_id: 'pending', trust_tier: 'untrusted_observation',
      provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
      created_at: now, payload: { type: 'wavevm:ld_note', note: 'x' },
    }], []);
    const proof = mkValidProofBlob('scope_A', ['evt_ld_1']);
    const certControl = (id: string, scope: string, td: string) => ({
      schema_version: SCHEMA_VERSION, kind: 'control', control_id: id, lineage_id: 'strm_main',
      commit_txn_id: 'pending', created_at: now,
      payload: {
        type: 'core:epoch_batch_certificate',
        certificate: {
          certificate_kind: 'epoch_batch_certificate', trust_domain_id: td, resource_scope: scope,
          proof_algorithm: 'core.batchproof.sha256-binary-merkle.1', proof_blob_ref: proof.sha,
          start_tick: 1, end_tick: 1, covered_record_ids: ['evt_ld_1'],
        },
      },
    });
    // laundering: blob says td_test/scope_A — cert claims scope_B: zero credit despite valid blob
    commitTxn(anchor('anc_ld_2', ['anc_ld_1']), [], [certControl('ctrl_launder', 'scope_B', 'td_test')], 'anc_ld_1', { proof: { bytes: proof.bytes } });
    const laundered = svc.runFsck('proj_ld', 'thr_ld', { rebuildSqlite: false });
    assert.ok(
      laundered.evidence_notes.some((n) => n.type === 'wavevm:ld_note'),
      'cert mismatching the blob identity must not lift the low-evidence note',
    );
    // identity-matched: credit applies
    commitTxn(anchor('anc_ld_3', ['anc_ld_2']), [], [certControl('ctrl_legit', 'scope_A', 'td_test')], 'anc_ld_2');
    const legit = svc.runFsck('proj_ld', 'thr_ld', { rebuildSqlite: false });
    assert.equal(
      legit.evidence_notes.some((n) => n.type === 'wavevm:ld_note'), false,
      'identity-matched cert must credit coverage',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('epoch certificate with dangling proof blob ref is refused at admission (xiaoc 5r r2)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-escq-'));
  try {
    const engine = new LocalOfflineEngine({ homeDir: home, registry: threadpassRegistry() });
    const now = new Date().toISOString();
    const mkAnchor = (id: string, parents: string[]) => ({
      anchor_id: id, space_id: 'thr_escq', lineage_id: 'strm_main', parents,
      workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
      head_event_ids: [], created_at: now,
    });
    engine.executeTransaction('proj_escq', {
      space_id: 'thr_escq', is_new_space: true,
      affected_lineages: [{ lineage_id: 'strm_main', expected_parent_head: null, anchor: mkAnchor('anc_1', []), events: [] }],
      journal_events: [],
    });
    // probe-verified pre-fix: this committed cleanly and the coverage chain graded on its say-so
    assert.throws(
      () => engine.executeTransaction('proj_escq', {
        space_id: 'thr_escq', is_new_space: false,
        affected_lineages: [{
          lineage_id: 'strm_main', expected_parent_head: 'anc_1', anchor: mkAnchor('anc_2', ['anc_1']), events: [],
          controls: [{
            schema_version: SCHEMA_VERSION, kind: 'control' as const, control_id: 'ctrl_cert1', lineage_id: 'strm_main',
            commit_txn_id: 'pending', created_at: now,
            payload: {
              type: 'core:epoch_batch_certificate',
              certificate: {
                certificate_kind: 'epoch_batch_certificate', trust_domain_id: 'td', resource_scope: 'x',
                proof_algorithm: 'core.batchproof.sha256-binary-merkle.1', proof_blob_ref: 'a'.repeat(64),
                start_tick: 1, end_tick: 2, covered_record_ids: ['ev_x'],
              },
            },
          }],
        }],
        journal_events: [],
      }),
      /Required blob references do not resolve/,
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('orphan bytes outside pinned ranges earn zero coverage credit — appended certificate lines in segments are inert (shard consolidation 2′ probe)', () => {
  // shard consolidation 2′ security heart: range pinning must be pointwise equivalent to
  // whole-file pinning. An attacker appending forged coverage lines to a segment (outside
  // every pinned range — byte-identical append is a sync-copy-shape operation) must earn
  // exactly nothing, because the line's byte span lies outside the claiming transaction's
  // pinned range. Pre-fix shape equivalent: appended forgery broke the whole-file hash;
  // the containment check is what restores that property for shared segments.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-orphanzero-'));
  try {
    const epochType = {
      domain: 'event' as const, type: 'wavevm:oz_note', namespace: 'wavevm', contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: { attestation: 'epoch_batch' as const, conflict_evidence: 'preserve_receipt' as const, durability: 'certified_durable' as const },
    };
    const svc = new ThreadPassService({ homeDir: home, registry: threadpassRegistry().register(epochType) });
    const now = new Date().toISOString();
    const wsMan = { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] };
    svc.engine.executeTransaction('proj_oz', {
      space_id: 'thr_oz', is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main', expected_parent_head: null,
        anchor: { anchor_id: 'anc_oz_1', space_id: 'thr_oz', lineage_id: 'strm_main', parents: [], workspace_manifest: wsMan, head_event_ids: [], created_at: now },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event', event_id: 'evt_oz_1', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation',
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now, payload: { type: 'wavevm:oz_note', note: 'target' },
        }, {
          schema_version: SCHEMA_VERSION, kind: 'event', event_id: 'evt_oz_uncovered', lineage_id: 'strm_main', seq: 2,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation',
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now, payload: { type: 'wavevm:oz_note', note: 'must stay uncovered' },
        }],
        controls: [],
      }],
    });
    svc.openHotPathSession({ projectId: 'proj_oz', threadId: 'thr_oz', resourceScope: 'wavevm:oz_note' });
    svc.recordHotPathTransition({ projectId: 'proj_oz', threadId: 'thr_oz', resourceScope: 'wavevm:oz_note', tick: 0, stateRootSha256: 'aa'.repeat(32), recordIds: ['evt_oz_1'] });
    const committed = svc.commitHotPathCheckpoint({ projectId: 'proj_oz', threadId: 'thr_oz', streamId: 'strm_main', resourceScope: 'wavevm:oz_note' });

    const layout = svc.engine.getLayout('proj_oz', 'thr_oz');
    const committedRoot = path.join(layout.rootDir, 'history', 'committed');
    // baseline: legitimate coverage of evt_oz_1 only
    const baseline = collectEpochBatchCoverage(committedRoot).coveredIds;
    assert.equal(baseline.has('evt_oz_1'), true, 'legitimate checkpoint coverage must credit');
    assert.equal(baseline.has('evt_oz_uncovered'), false, 'uncovered record starts uncovered');

    // attack: append a forged certificate line claiming coverage of evt_oz_uncovered to the
    // tail of the checkpoint txn's segment — outside every pinned range. The line claims
    // the legitimate finalized checkpoint txn as its commit_txn_id, so every scan gate
    // except byte-span containment passes.
    const manifest = readCommittedManifest(layout.txnsCommittedDir, committed.txn_id) as {
      shards?: Array<{ relative_path?: string; byte_offset?: number; byte_length?: number }>;
    } | null;
    assert.ok(manifest?.shards?.[0], 'checkpoint txn must have a range-pinned shard entry');
    const shardEntry = manifest.shards[0];
    const segPath = path.join(layout.rootDir, ...shardEntry.relative_path!.split('/'));
    const originalBytes = fs.readFileSync(segPath);
    // clone the legitimate certificate line from inside the pinned range, mutating only the
    // covered id set — the strongest forgery shape: structurally valid in every way
    const pinnedText = originalBytes.subarray(shardEntry.byte_offset!, shardEntry.byte_offset! + shardEntry.byte_length!).toString('utf8');
    const certLine = pinnedText.split(/\r?\n/).find((l) => l.includes('core:epoch_batch_certificate'))!;
    assert.ok(certLine, 'fixture must contain a certificate line to clone');
    const forgedLine = certLine.replace('evt_oz_1', 'evt_oz_uncovered');
    assert.notEqual(forgedLine, certLine, 'forgery must differ from the original line');
    fs.appendFileSync(segPath, forgedLine + '\n', 'utf8');

    const after = collectEpochBatchCoverage(committedRoot).coveredIds;
    assert.equal(
      after.has('evt_oz_uncovered'),
      false,
      'appended certificate lines outside the pinned range must earn zero coverage credit — orphan bytes are inert',
    );
    assert.equal(after.has('evt_oz_1'), true, 'legitimate coverage must survive the append');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('evidence index consumes only pin-verified bytes — forged segment lines cannot fabricate full-grade history (xiaob 10+10 round-1 probe)', () => {
  // round-1 finding: the evidence index (input-dependency grading for certified transactions)
  // read lineage segment files whole with zero pin verification — the third whole-file consumer
  // after the coverage scan and apply. An attacker appending a forged event line outside every
  // pinned range fabricates a 'committed' record that resolves full-grade, letting a certified
  // transaction silently depend on nonexistent history without the mandatory annotation.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-evidx-'));
  try {
    const strongEventType = {
      domain: 'event' as const, type: 'wavevm:strong_fact', namespace: 'wavevm', contract_version: 'wavevm.test.1',
      policy: { policy: 'certified' as const, latency: 'sync' as const, arbiter: 'owner_lease' as const },
      tiers: { attestation: 'per_record' as const, conflict_evidence: 'preserve_receipt' as const, durability: 'certified_durable' as const },
    };
    const certType = {
      domain: 'journal' as const, type: 'wavevm:certified_ruling', namespace: 'wavevm', contract_version: 'wavevm.test.1',
      policy: { policy: 'certified' as const, latency: 'sync' as const, arbiter: 'owner_lease' as const },
      tiers: { attestation: 'per_record' as const, conflict_evidence: 'preserve_receipt' as const, durability: 'certified_durable' as const },
    };
    const engine = new LocalOfflineEngine({ homeDir: home, registry: threadpassRegistry().register(strongEventType).register(certType) });
    const now = new Date().toISOString();
    const wsMan = { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] };
    const mkJournal = (id: string, type: string) => ({
      schema_version: SCHEMA_VERSION, journal_event_id: id, space_id: 'thr_evidx', coordinator_lineage_id: 'strm_main',
      event_type: type, actor_lineage_id: 'strm_main', causal_predecessors: [], commit_txn_id: 'pending',
      coordinator_epoch: 1, created_at: now, data: {},
    });
    // txn1: legitimate empty bootstrap — its committed segment gives the attacker a writable file
    const txn1 = engine.executeTransaction('proj_evidx', {
      space_id: 'thr_evidx', is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main', expected_parent_head: null,
        anchor: { anchor_id: 'anc_evidx_1', space_id: 'thr_evidx', lineage_id: 'strm_main', parents: [], workspace_manifest: wsMan, head_event_ids: [], created_at: now },
        events: [],
      }],
    });
    // attack: append a forged strong-tier event line to txn1's segment, outside the pinned range.
    // The line claims txn1 as its commit_txn_id — pre-fix the evidence index treats it as committed
    // history and grades it 'full'.
    const layout = engine.getLayout('proj_evidx', 'thr_evidx');
    const manifest = readCommittedManifest(layout.txnsCommittedDir, txn1.txn_id) as {
      shards?: Array<{ relative_path?: string; byte_offset?: number; byte_length?: number }>;
    } | null;
    assert.ok(manifest?.shards?.[0], 'bootstrap txn must carry a range-pinned shard entry');
    const shardEntry = manifest.shards[0];
    const segPath = path.join(layout.rootDir, ...shardEntry.relative_path!.split('/'));
    const forgedLine = canonicalJson({
      schema_version: SCHEMA_VERSION, kind: 'event', event_id: 'evt_forged_fact', lineage_id: 'strm_main', seq: 99,
      commit_txn_id: txn1.txn_id, trust_tier: 'untrusted_observation',
      provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
      created_at: now, payload: { type: 'wavevm:strong_fact' },
    });
    fs.appendFileSync(segPath, forgedLine + '\n', 'utf8');

    // txn2: a certified transaction silently depending on the forged record — no annotation.
    // Post-fix the dependency is unresolved (the forged bytes are not committed reality) and the
    // mandatory-annotation rejection must fire. Pre-fix it committed cleanly: evidence fraud.
    const txn2Spec = {
      space_id: 'thr_evidx',
      affected_lineages: [{
        lineage_id: 'strm_main', expected_parent_head: 'anc_evidx_1',
        anchor: { anchor_id: 'anc_evidx_2', space_id: 'thr_evidx', lineage_id: 'strm_main', parents: ['anc_evidx_1'], workspace_manifest: wsMan, head_event_ids: [], created_at: now },
        events: [],
      }],
      journal_events: [mkJournal('je_evidx_cert', 'wavevm:certified_ruling')],
      input_dependency_manifests: [{
        input_dependency_id: 'idm_evidx_1',
        items: [{
          id: 'dep_1', ref_type: 'event' as const, target_id: 'evt_forged_fact',
          sha256: 'ab'.repeat(32), observability: 'exact' as const, required_for_recovery: false,
        }],
      }],
    };
    assert.throws(
      () => engine.executeTransaction('proj_evidx', txn2Spec as never),
      /cannot be resolved here|evidence grade/,
      'a dependency on pin-foreign forged bytes must never resolve — the mandatory-annotation rejection must fire',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});


test('sync import segment merge wedges permanent divergence on garbage suffix (xiaob 10+10 round-2 probe)', () => {
  // round-2 finding: the segment prefix-merge in importSyncPackage writes incoming growth
  // bytes BEFORE any verification and never rolls back. The tail of an open segment is
  // unpinned by design (orphan-tolerant), so a malicious sync source can extend the victim
  // writer's segment with garbage: it merges cleanly, then every honest future growth
  // diverges at those offsets — import permanently fails for the whole space (sync wedge).
  const homeA = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-wedgeA-'));
  const homeB = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-wedgeB-'));
  const transfer = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-wedge-xfer-'));
  try {
    const evType = {
      domain: 'event' as const, type: 'wavevm:wedge_note', namespace: 'wavevm', contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: { attestation: 'per_record' as const, conflict_evidence: 'preserve_receipt' as const, durability: 'certified_durable' as const },
    };
    const registry = threadpassRegistry().register(evType);
    const svcA = new ThreadPassService({ homeDir: homeA, registry });
    const now = new Date().toISOString();
    const wsMan = { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] };
    const mkTxn = (anchorId: string, parent: string | null, evtId: string, seq: number) => ({
      space_id: 'thr_wedge', ...(parent === null ? { is_new_space: true } : {}),
      affected_lineages: [{
        lineage_id: 'strm_main', expected_parent_head: parent,
        anchor: { anchor_id: anchorId, space_id: 'thr_wedge', lineage_id: 'strm_main', parents: parent ? [parent] : [], workspace_manifest: wsMan, head_event_ids: [], created_at: now },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event' as const, event_id: evtId, lineage_id: 'strm_main', seq,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation' as const,
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now, payload: { type: 'wavevm:wedge_note', note: evtId },
        }],
        controls: [],
      }],
    });
    svcA.engine.executeTransaction('proj_wedge', mkTxn('anc_wedge_1', null, 'evt_wedge_1', 1) as never);
    const pkg1 = exportSyncPackage(svcA.engine, 'proj_wedge', 'thr_wedge', path.join(transfer, 'pkg1'));

    const svcB = new ThreadPassService({ homeDir: homeB, registry });
    pinTrustedDeviceKey(homeB, {
      device_id: svcA.engine.identity.device_id, namespace_id: 'proj_wedge',
      public_key_spki_b64: svcA.engine.identity.public_key_spki_b64, status: 'active',
    });
    const rep1 = svcB.importSyncPackage('proj_wedge', 'thr_wedge', pkg1.package_dir);
    if (rep1.status === 'import_invalid') console.log('DBG rep1', JSON.stringify(rep1.errors), JSON.stringify(rep1.fsck_statuses), rep1.imported_files, rep1.idempotent_files);
    assert.notEqual(rep1.status, 'import_invalid', 'honest baseline import must succeed');

    // attacker fabricates a package: the honest segment extended with garbage tail bytes.
    // The sync package format is unsigned — the attacker rewrites entry sha256/byte_length
    // and re-marks the commit marker, everything internally consistent.
    const evilDir = path.join(transfer, 'pkgEvil');
    fs.cpSync(pkg1.package_dir, evilDir, { recursive: true });
    const evilManifestPath = path.join(evilDir, 'sync-package.manifest.json');
    const evilManifest = JSON.parse(fs.readFileSync(evilManifestPath, 'utf8')) as {
      artifact_entries: Array<{ path: string; sha256: string; byte_length: number }>;
    };
    const segEntry = evilManifest.artifact_entries.find((e) => /seg_.*\.jsonl$/.test(e.path));
    assert.ok(segEntry, 'fixture must carry a segment file');
    const segFileInPkg = path.join(evilDir, ...segEntry.path.split('/'));
    fs.appendFileSync(segFileInPkg, Buffer.from('GARBAGE-POISON-TAIL-BYTES-never-committed-anywhere\n', 'utf8'));
    const poisoned = fs.readFileSync(segFileInPkg);
    segEntry.sha256 = createHash('sha256').update(poisoned).digest('hex');
    segEntry.byte_length = poisoned.length;
    // the attacker recomputes the unsigned closure over entries — nothing in the format
    // requires cryptographic authority for package fabrication
    (evilManifest as { closure_sha256?: string }).closure_sha256 = canonicalSha256(
      evilManifest.artifact_entries.map((e) => ({ ...e })).sort((a, b) => a.path.localeCompare(b.path)),
    );
    fs.writeFileSync(evilManifestPath, JSON.stringify(evilManifest), 'utf8');
    fs.writeFileSync(path.join(evilDir, '.complete'), canonicalSha256(JSON.parse(fs.readFileSync(evilManifestPath, 'utf8'))), 'utf8');
    const repEvil = svcB.importSyncPackage('proj_wedge', 'thr_wedge', evilDir);
    assert.notEqual(repEvil.status, 'import_invalid', 'the poison package merges — that is the attack surface');

    // honest growth on A: txn2 extends the same open segment with real bytes
    svcA.engine.executeTransaction('proj_wedge', mkTxn('anc_wedge_2', 'anc_wedge_1', 'evt_wedge_2', 2) as never);
    const pkg2 = exportSyncPackage(svcA.engine, 'proj_wedge', 'thr_wedge', path.join(transfer, 'pkg2'));

    // convergence requirement: the honest sync must heal/arrive — pre-fix the poisoned tail
    // diverges from honest growth and the import fails permanently (sync wedge).
    const rep2 = svcB.importSyncPackage('proj_wedge', 'thr_wedge', pkg2.package_dir);
    assert.notEqual(
      rep2.status,
      'import_invalid',
      `honest growth must converge despite the earlier poison package — permanent wedge detected: ${rep2.errors.join('; ')}`,
    );
    const coverageB = collectEpochBatchCoverage(path.join(homeB, 'namespaces', 'proj_wedge', 'spaces', 'thr_wedge', 'history', 'committed'));
    void coverageB;
    const layoutB = svcB.engine.getLayout('proj_wedge', 'thr_wedge');
    void layoutB;
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
    fs.rmSync(transfer, { recursive: true, force: true });
  }
});

test('escrow quota admission: grantless dispatch is refused (xiaob 5r r1 f1)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-escq-'));
  try {
    const engine = new LocalOfflineEngine({ homeDir: home, registry: threadpassRegistry() });
    const now = new Date().toISOString();
    const mkAnchor = (id: string, parents: string[]) => ({
      anchor_id: id, space_id: 'thr_escq', lineage_id: 'strm_main', parents,
      workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
      head_event_ids: [], created_at: now,
    });
    const je = (id: string, type: string, data: object, preds: string[] = []) => ({
      schema_version: SCHEMA_VERSION, journal_event_id: id, space_id: 'thr_escq', event_type: type, data,
      causal_predecessors: preds, created_at: now, commit_txn_id: 'pending',
      coordinator_lineage_id: 'strm_main', actor_lineage_id: 'strm_main', coordinator_epoch: 1,
    } as JournalEventRecord);
    engine.executeTransaction('proj_escq', {
      space_id: 'thr_escq', is_new_space: true,
      affected_lineages: [{ lineage_id: 'strm_main', expected_parent_head: null, anchor: mkAnchor('anc_1', []), events: [] }],
      journal_events: [
        je('je_cd', 'core:coordinator_designated', { coordinator_lineage_id: 'strm_main' }),
        je('je_g1', 'core:grant_issued', {
          grant_id: 'g1', max_total_spawns: 5, max_depth: 1,
          grantee_lineage_id: 'strm_w', allowed_actions: ['fork'], workspace_scope: ['*'],
        }, ['je_cd']),
      ],
    });
    // a dispatch with no grant_id at all is NO-quota, not merely over-quota — refused
    assert.throws(
      () => engine.executeTransaction('proj_escq', {
        space_id: 'thr_escq', is_new_space: false,
        affected_lineages: [{ lineage_id: 'strm_main', expected_parent_head: 'anc_1', anchor: mkAnchor('anc_2', ['anc_1']), events: [] }],
        journal_events: [{ ...je('je_d1', 'core:dispatch_committed', { dispatch_id: 'd1' }, ['je_g1']), actor_lineage_id: 'strm_worker_x' }],
      }),
      /no grant_id/,
    );
    // within-quota bound dispatch still legal
    engine.executeTransaction('proj_escq', {
      space_id: 'thr_escq', is_new_space: false,
      affected_lineages: [{ lineage_id: 'strm_main', expected_parent_head: 'anc_1', anchor: mkAnchor('anc_2', ['anc_1']), events: [] }],
      journal_events: [je('je_d2', 'core:dispatch_committed', { dispatch_id: 'd2', grant_id: 'g1' }, ['je_g1'])],
    });
    // self-attested coordinator identity does not authorize: actor claiming to be the
    // coordinator while the projection says otherwise is refused (xiaob 5r r2 regression)
    assert.throws(
      () => engine.executeTransaction('proj_escq', {
        space_id: 'thr_escq', is_new_space: false,
        affected_lineages: [{ lineage_id: 'strm_main', expected_parent_head: 'anc_2', anchor: mkAnchor('anc_3', ['anc_2']), events: [] }],
        journal_events: [{ ...je('je_dX', 'core:dispatch_committed', { dispatch_id: 'dX' }, ['je_d2']), actor_lineage_id: 'strm_impostor', coordinator_lineage_id: 'strm_impostor' }],
      }),
      /no grant_id/,
    );
    // the real projected coordinator's grantless dispatch is the legal root-authority path
    engine.executeTransaction('proj_escq', {
      space_id: 'thr_escq', is_new_space: false,
      affected_lineages: [{ lineage_id: 'strm_main', expected_parent_head: 'anc_2', anchor: mkAnchor('anc_3', ['anc_2']), events: [] }],
      journal_events: [je('je_d3', 'core:dispatch_committed', { dispatch_id: 'd3' }, ['je_d2'])],
    });
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('escrow quota admission: nested grant with phantom parent is refused (xiaob 5r r1 f2)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-escq-'));
  try {
    const engine = new LocalOfflineEngine({ homeDir: home, registry: threadpassRegistry() });
    const now = new Date().toISOString();
    const mkAnchor = (id: string, parents: string[]) => ({
      anchor_id: id, space_id: 'thr_escq', lineage_id: 'strm_main', parents,
      workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
      head_event_ids: [], created_at: now,
    });
    const je = (id: string, type: string, data: object, preds: string[] = []) => ({
      schema_version: SCHEMA_VERSION, journal_event_id: id, space_id: 'thr_escq', event_type: type, data,
      causal_predecessors: preds, created_at: now, commit_txn_id: 'pending',
      coordinator_lineage_id: 'strm_main', actor_lineage_id: 'strm_main', coordinator_epoch: 1,
    } as JournalEventRecord);
    engine.executeTransaction('proj_escq', {
      space_id: 'thr_escq', is_new_space: true,
      affected_lineages: [{ lineage_id: 'strm_main', expected_parent_head: null, anchor: mkAnchor('anc_1', []), events: [] }],
      journal_events: [],
    });
    // nested grant claiming a nonexistent parent mints quota out of thin air — refused
    assert.throws(
      () => engine.executeTransaction('proj_escq', {
        space_id: 'thr_escq', is_new_space: false,
        affected_lineages: [{ lineage_id: 'strm_main', expected_parent_head: 'anc_1', anchor: mkAnchor('anc_2', ['anc_1']), events: [] }],
        journal_events: [je('je_g2', 'core:grant_issued', {
          grant_id: 'g_child', parent_grant_id: 'g_phantom', max_total_spawns: 99, max_depth: 2,
          grantee_lineage_id: 'strm_w', allowed_actions: ['fork'], workspace_scope: ['*'],
        })],
      }),
      /unknown parent grant/,
    );
    // legitimate chain: root grant then nested child consuming parent quota — admitted
    engine.executeTransaction('proj_escq', {
      space_id: 'thr_escq', is_new_space: false,
      affected_lineages: [{ lineage_id: 'strm_main', expected_parent_head: 'anc_1', anchor: mkAnchor('anc_2', ['anc_1']), events: [] }],
      journal_events: [
        je('je_g3', 'core:grant_issued', {
          grant_id: 'g_root', max_total_spawns: 3, max_depth: 2,
          grantee_lineage_id: 'strm_w', allowed_actions: ['fork'], workspace_scope: ['*'],
        }),
        je('je_g4', 'core:grant_issued', {
          grant_id: 'g_sub', parent_grant_id: 'g_root', max_total_spawns: 1, max_depth: 1,
          grantee_lineage_id: 'strm_w', allowed_actions: ['fork'], workspace_scope: ['*'],
        }, ['je_g3']),
      ],
    });
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('escrow quota admission enforcement: over-quota dispatch is refused at commit, not just flagged post-hoc (5r r1)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-escq-'));
  try {
    const engine = new LocalOfflineEngine({ homeDir: home, registry: threadpassRegistry() });
    const now = new Date().toISOString();
    const mkAnchor = (id: string, parents: string[]) => ({
      anchor_id: id, space_id: 'thr_escq', lineage_id: 'strm_main', parents,
      workspace_manifest: { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] },
      head_event_ids: [], created_at: now,
    });
    const je = (id: string, type: string, data: object, preds: string[] = []) => ({
      schema_version: SCHEMA_VERSION, journal_event_id: id, space_id: 'thr_escq', event_type: type, data,
      causal_predecessors: preds, created_at: now, commit_txn_id: 'pending',
      coordinator_lineage_id: 'strm_main', actor_lineage_id: 'strm_main', coordinator_epoch: 1,
    } as JournalEventRecord);
    engine.executeTransaction('proj_escq', {
      space_id: 'thr_escq', is_new_space: true,
      affected_lineages: [{ lineage_id: 'strm_main', expected_parent_head: null, anchor: mkAnchor('anc_1', []), events: [] }],
      journal_events: [je('je_g1', 'core:grant_issued', {
        grant_id: 'g1', max_total_spawns: 1, max_depth: 1,
        grantee_lineage_id: 'strm_w', allowed_actions: ['fork'], workspace_scope: ['*'],
      })],
    });
    // within-quota: exactly one dispatch is legal
    engine.executeTransaction('proj_escq', {
      space_id: 'thr_escq', is_new_space: false,
      affected_lineages: [{ lineage_id: 'strm_main', expected_parent_head: 'anc_1', anchor: mkAnchor('anc_2', ['anc_1']), events: [] }],
      journal_events: [je('je_d1', 'core:dispatch_committed', { dispatch_id: 'd1', grant_id: 'g1' }, ['je_g1'])],
    });
    // over-quota: second dispatch must be refused AT ADMISSION (probe-verified pre-fix: admitted)
    assert.throws(
      () => engine.executeTransaction('proj_escq', {
        space_id: 'thr_escq', is_new_space: false,
        affected_lineages: [{ lineage_id: 'strm_main', expected_parent_head: 'anc_2', anchor: mkAnchor('anc_3', ['anc_2']), events: [] }],
        journal_events: [je('je_d2', 'core:dispatch_committed', { dispatch_id: 'd2', grant_id: 'g1' }, ['je_d1'])],
      }),
      /exceeds escrow quota/,
      'over-quota dispatch must be refused at admission',
    );
    // unknown grant is fail-closed too
    assert.throws(
      () => engine.executeTransaction('proj_escq', {
        space_id: 'thr_escq', is_new_space: false,
        affected_lineages: [{ lineage_id: 'strm_main', expected_parent_head: 'anc_2', anchor: mkAnchor('anc_3', ['anc_2']), events: [] }],
        journal_events: [je('je_d3', 'core:dispatch_committed', { dispatch_id: 'd3', grant_id: 'g_nonexistent' }, ['je_d1'])],
      }),
      /unknown grant/,
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('watermark poisoning: foreign or appended certificate lines cannot jump the resume waterline (xiaoc 5r-r5 probe)', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-wmp-'));
  try {
    const epochType = {
      domain: 'event' as const,
      type: 'wavevm:epoch_note',
      namespace: 'wavevm',
      contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: {
        attestation: 'epoch_batch' as const,
        conflict_evidence: 'preserve_receipt' as const,
        durability: 'certified_durable' as const,
      },
    };
    const svc = new ThreadPassService({ homeDir: home, registry: threadpassRegistry().register(epochType) });
    const now = new Date().toISOString();
    const wsMan = { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] };
    svc.engine.executeTransaction('proj_hp', {
      space_id: 'thr_hp', is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main', expected_parent_head: null,
        anchor: { anchor_id: 'anc_1', space_id: 'thr_hp', lineage_id: 'strm_main', parents: [], workspace_manifest: wsMan, head_event_ids: [], created_at: now },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event', event_id: 'evt_hp_1', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation',
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now, payload: { type: 'wavevm:epoch_note', note: 'hot write' },
        }],
        controls: [],
      }],
    });
    svc.openHotPathSession({ projectId: 'proj_hp', threadId: 'thr_hp', resourceScope: 'wavevm:epoch_note' });
    svc.recordHotPathTransition({ projectId: 'proj_hp', threadId: 'thr_hp', resourceScope: 'wavevm:epoch_note', tick: 0, stateRootSha256: 'aa'.repeat(32), recordIds: ['evt_hp_1'] });
    svc.recordHotPathTransition({ projectId: 'proj_hp', threadId: 'thr_hp', resourceScope: 'wavevm:epoch_note', tick: 1, stateRootSha256: 'bb'.repeat(32), recordIds: ['evt_hp_1'] });
    svc.commitHotPathCheckpoint({ projectId: 'proj_hp', threadId: 'thr_hp', streamId: 'strm_main', resourceScope: 'wavevm:epoch_note' });

    // poison attempt: append a hand-crafted foreign certificate line to the committed shard —
    // foreign trust domain, fabricated blob ref, end_tick jumped to 999999
    const layout = svc.engine.getLayout('proj_hp', 'thr_hp');
    const committedDir = path.join(layout.rootDir, 'history', 'committed', 'strm_main');
    const shard = fs.readdirSync(committedDir).find((f) => f.endsWith('.jsonl'))!;
    const shardPath = path.join(committedDir, shard);
    const forged = JSON.stringify({
      schema_version: SCHEMA_VERSION, kind: 'control', control_id: 'ctrl_forged', lineage_id: 'strm_main',
      commit_txn_id: 'txn_never_existed', created_at: now,
      payload: {
        type: 'core:epoch_batch_certificate',
        certificate: {
          certificate_kind: 'epoch_batch_certificate', trust_domain_id: 'td_FOREIGN', resource_scope: 'wavevm:epoch_note',
          proof_algorithm: 'core.batchproof.sha256-binary-merkle.1', proof_blob_ref: 'ff'.repeat(32),
          start_tick: 0, end_tick: 999999, covered_record_ids: ['evt_hp_1'],
        },
      },
    });
    fs.appendFileSync(shardPath, forged + '\n');

    // the waterline must NOT jump: binding chain rejects the forgery on every layer
    const svc2 = new ThreadPassService({ homeDir: home, registry: threadpassRegistry().register(epochType) });
    const reopened = svc2.openHotPathSession({ projectId: 'proj_hp', threadId: 'thr_hp', resourceScope: 'wavevm:epoch_note' });
    assert.equal(reopened.resumed_from_tick, 1, `watermark must stay at the legitimate checkpoint, got ${reopened.resumed_from_tick}`);
    assert.equal(reopened.certificate_count, 1, 'forged certificate must not count');
    // honest regeneration above the real waterline stays legal
    svc2.recordHotPathTransition({ projectId: 'proj_hp', threadId: 'thr_hp', resourceScope: 'wavevm:epoch_note', tick: 2, stateRootSha256: 'cc'.repeat(32), recordIds: ['evt_hp_1'] });
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('cross-device positive path: legitimate epoch coverage uplift propagates through sync export/import (xiaob 10r2 r1 probe)', () => {
  // every coverage-chain hardening was adversarially constructed — this is the positive
  // control proving the legitimate path genuinely works end to end: write epoch record on
  // device A, checkpoint-cover it, export sync package, import on device B, and the grading
  // uplift must propagate with the proof blob deep-verified through B's own live path
  const epochType = {
    domain: 'event' as const,
    type: 'wavevm:epoch_note',
    namespace: 'wavevm',
    contract_version: 'wavevm.test.1',
    policy: { policy: 'monotonic' as const, latency: 'sync' as const },
    tiers: {
      attestation: 'epoch_batch' as const,
      conflict_evidence: 'preserve_receipt' as const,
      durability: 'certified_durable' as const,
    },
  };
  const homeA = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-xa-'));
  const homeB = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-xb-'));
  const transfer = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-xfer-'));
  try {
    const svcA = new ThreadPassService({ homeDir: homeA, registry: threadpassRegistry().register(epochType) });
    const now = new Date().toISOString();
    const wsMan = { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] };
    svcA.engine.executeTransaction('proj_x', {
      space_id: 'thr_x', is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main', expected_parent_head: null,
        anchor: { anchor_id: 'anc_1', space_id: 'thr_x', lineage_id: 'strm_main', parents: [], workspace_manifest: wsMan, head_event_ids: [], created_at: now },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event', event_id: 'evt_x1', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation',
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now, payload: { type: 'wavevm:epoch_note', note: 'cross-device' },
        }],
        controls: [],
      }],
    });
    svcA.openHotPathSession({ projectId: 'proj_x', threadId: 'thr_x', resourceScope: 'wavevm:epoch_note' });
    svcA.recordHotPathTransition({ projectId: 'proj_x', threadId: 'thr_x', resourceScope: 'wavevm:epoch_note', tick: 0, stateRootSha256: 'aa'.repeat(32), recordIds: ['evt_x1'] });
    const committed = svcA.commitHotPathCheckpoint({ projectId: 'proj_x', threadId: 'thr_x', streamId: 'strm_main', resourceScope: 'wavevm:epoch_note' });

    const pkg = exportSyncPackage(svcA.engine, 'proj_x', 'thr_x', path.join(transfer, 'pkg'));
    // the proof blob must physically travel with the package — coverage dies without it
    assert.ok(fs.existsSync(path.join(pkg.package_dir, 'blobs', 'objects', committed.proof_blob_ref.slice(0, 2), committed.proof_blob_ref)), 'proof blob must be inside the sync package');

    pinTrustedDeviceKey(homeB, {
      device_id: svcA.engine.identity.device_id,
      namespace_id: 'proj_x',
      public_key_spki_b64: svcA.engine.identity.public_key_spki_b64,
      status: 'active',
    });
    const svcB = new ThreadPassService({ homeDir: homeB, registry: threadpassRegistry().register(epochType) });
    const report = svcB.importSyncPackage('proj_x', 'thr_x', pkg.package_dir);
    assert.equal(report.status, 'imported_verified');
    const fsckB = svcB.runFsck('proj_x', 'thr_x', { rebuildSqlite: false });
    assert.equal(fsckB.ok, true, JSON.stringify({ notes: fsckB.evidence_notes, findings: fsckB.proof_blob_findings }));
    // the grading uplift propagates: no intermediate-state annotation on B
    assert.equal(fsckB.evidence_notes.some((n) => n.type === 'wavevm:epoch_note'), false,
      'covered record must not carry the non-final annotation on the importing device');
    // B deep-verified the proof blob through its own live path — credit is earned, not inherited
    assert.equal(fsckB.proof_blob_findings.length, 1);
    assert.equal(fsckB.proof_blob_findings[0].ok, true);
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
    fs.rmSync(transfer, { recursive: true, force: true });
  }
});

test('wholesale-forged committed artifacts earn zero scan-time coverage credit — commit-intent signature must gate (xiaoc 10+10 round-1 probe)', () => {
  // xiaoc round-1: the scan-time coverage machine verifies hash self-consistency only
  // (certBindsManifest) but never the commit-intent SIGNATURE. Sync import admits artifact
  // bytes without signature verification either (the read path verifies, the scan paths do
  // not). A malicious sync source can therefore fabricate an entire committed transaction
  // — segment + wrapper cert/manifest with self-consistent hashes — carrying a coverage
  // certificate line that claims coverage for arbitrary victim record ids, laundering
  // scan-time trust effects (evidence grades) with zero cryptographic authority. The probe
  // hand-crafts exactly such a foreign fixture with no honest commit at all.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-scanforgery-'));
  try {
    const spaceRoot = path.join(home, 'namespaces', 'proj_wf', 'spaces', 'thr_wf');
    const committedRoot = path.join(spaceRoot, 'history', 'committed');
    const lineageDir = path.join(committedRoot, 'strm_main');
    const txnsDir = path.join(spaceRoot, 'transactions', 'committed');
    fs.mkdirSync(lineageDir, { recursive: true });
    fs.mkdirSync(txnsDir, { recursive: true });

    // attacker-crafted valid proof blob covering a victim record the attacker never wrote
    const artifact = buildCheckpointArtifact({
      trust_domain_id: 'td_attacker', resource_scope: 'wavevm:wf_note', start_tick: 1, end_tick: 1,
      transitions: [{ tick: 1, state_root_sha256: 'bb'.repeat(32), record_ids: ['evt_victim_target'] }],
    });
    const blobPath = path.join(spaceRoot, 'blobs', 'objects', artifact.proof_blob_ref.slice(0, 2));
    fs.mkdirSync(blobPath, { recursive: true });
    fs.writeFileSync(path.join(blobPath, artifact.proof_blob_ref), Buffer.from(artifact.proof_blob_bytes));

    // fabricated segment: a coverage certificate line claiming the victim id, pinned in range
    const certLine = JSON.stringify({
      kind: 'control', commit_txn_id: 'txn_forged',
      payload: {
        type: 'core:epoch_batch_certificate',
        certificate: {
          trust_domain_id: 'td_attacker', resource_scope: 'wavevm:wf_note',
          start_tick: 1, end_tick: 1, covered_record_ids: ['evt_victim_target'],
          proof_algorithm: 'core.batchproof.sha256-binary-merkle.1', proof_blob_ref: artifact.proof_blob_ref,
        },
      },
    });
    const segBytes = Buffer.from(`${certLine}\n`, 'utf8');
    fs.writeFileSync(path.join(lineageDir, 'seg_evildrv_000001.jsonl'), segBytes);

    // self-consistent manifest+cert wrapper — every hash correct, signature absent/stale
    const shardEntry = {
      lineage_id: 'strm_main', relative_path: 'history/committed/strm_main/seg_evildrv_000001.jsonl',
      byte_offset: 0, byte_length: segBytes.length, range_sha256: sha256Hex(segBytes),
    };
    const unsignedManifest = {
      schema_version: SCHEMA_VERSION, txn_id: 'txn_forged', namespace_id: 'proj_wf', space_id: 'thr_wf',
      fencing_epoch: 1, affected_lineages: ['strm_main'], expected_parent_heads: {},
      shards: [shardEntry], blobs: [], created_at: new Date().toISOString(),
    };
    const manifestHash = manifestDigestPayload(unsignedManifest as never);
    const manifestObj = { ...unsignedManifest, manifest_hash: manifestHash };
    const certObj = {
      schema_version: SCHEMA_VERSION, txn_id: 'txn_forged', manifest_hash: manifestHash,
      commit_intent_proof: {
        proof_type: 'signed_attestation', mode: 'ed25519_signed', txn_id: 'txn_forged',
        namespace_id: 'proj_wf', space_id: 'thr_wf', manifest_hash: manifestHash,
        expected_parent_heads: {}, fencing_epoch: 1, issued_at: new Date().toISOString(),
        signer_device_id: 'evildrv', public_key_spki_b64: 'AAAA', signature_b64: 'AAAA',
      },
      publication_closure_proof: {
        txn_id: 'txn_forged', manifest_hash: manifestHash, verified_objects_count: 1,
        verified_at: new Date().toISOString(), closure_digest: sha256Hex('x'),
      },
      finalized_at: new Date().toISOString(),
    };
    fs.writeFileSync(
      path.join(txnsDir, 'txn_forged.finalized.json'),
      JSON.stringify({ certificate: certObj, embedded_manifest: manifestObj }),
    );

    const coverage = collectEpochBatchCoverage(committedRoot).coveredIds;
    assert.equal(
      coverage.has('evt_victim_target'),
      false,
      'wholesale-forged committed transaction (self-consistent hashes, invalid/absent signature) must earn zero scan-time coverage credit',
    );
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('delta-skipped certificates must not wedge segment replication — union verification heals honest convergence (xiaoc 10+10 round-2 probe)', () => {
  // xiaoc round-2: certificates are immutable and delta-skippable on export, but segments
  // always retransmit. A receiver that imports before pinning the writer key correctly
  // rejects segment bytes (zero verified ranges) — but the certs land. After pinning, every
  // later package omits the cert (delta_already_synced) while re-carrying the segment — and
  // xiaob round-2's verification consulted package certs only: zero verified ranges forever,
  // honest bytes permanently barred. Probe shape: import pre-pin, pin, re-import with the
  // cert delta-skipped — the segment bytes must arrive.
  const homeA = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-deltaA-'));
  const homeB = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-deltaB-'));
  const transfer = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-delta-xfer-'));
  try {
    const evType = {
      domain: 'event' as const, type: 'wavevm:delta_note', namespace: 'wavevm', contract_version: 'wavevm.test.1',
      policy: { policy: 'monotonic' as const, latency: 'sync' as const },
      tiers: { attestation: 'per_record' as const, conflict_evidence: 'preserve_receipt' as const, durability: 'certified_durable' as const },
    };
    const registry = threadpassRegistry().register(evType);
    const svcA = new ThreadPassService({ homeDir: homeA, registry });
    const now = new Date().toISOString();
    const wsMan = { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] };
    const committed = svcA.engine.executeTransaction('proj_delta', {
      space_id: 'thr_delta', is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main', expected_parent_head: null,
        anchor: { anchor_id: 'anc_delta_1', space_id: 'thr_delta', lineage_id: 'strm_main', parents: [], workspace_manifest: wsMan, head_event_ids: [], created_at: now },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event', event_id: 'evt_delta_1', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation',
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now, payload: { type: 'wavevm:delta_note', note: 'payload-marker' },
        }],
        controls: [],
      }],
    } as never);
    const pkg1 = exportSyncPackage(svcA.engine, 'proj_delta', 'thr_delta', path.join(transfer, 'pkg1'));

    // B imports BEFORE pinning: certs land, segment bytes correctly rejected (zero verified ranges)
    const svcB = new ThreadPassService({ homeDir: homeB, registry });
    const rep1 = svcB.importSyncPackage('proj_delta', 'thr_delta', pkg1.package_dir);
    assert.notEqual(rep1.status, 'import_invalid', 'baseline import must succeed');
    const layoutB = svcB.engine.getLayout('proj_delta', 'thr_delta');
    const segDirB0 = path.join(layoutB.rootDir, 'history', 'committed', 'strm_main');
    const segRelB = fs.existsSync(segDirB0) ? fs.readdirSync(segDirB0).filter((f) => f.startsWith('seg_')) : [];
    const segPresentBefore = segRelB.length > 0 && fs.statSync(path.join(segDirB0, segRelB[0]!)).size > 0;

    // B pins the writer key — the honest operational recovery path
    pinTrustedDeviceKey(homeB, {
      device_id: svcA.engine.identity.device_id, namespace_id: 'proj_delta',
      public_key_spki_b64: svcA.engine.identity.public_key_spki_b64, status: 'active',
    });

    // delta sync round: the cert is already target-held, so export skips it — but segments retransmit
    const certRel = `transactions/committed/${committed.txn_id}.finalized.json`;
    const manRel = `transactions/committed/${committed.txn_id}.manifest.json`;
    const pkg2 = exportSyncPackage(svcA.engine, 'proj_delta', 'thr_delta', path.join(transfer, 'pkg2'), {
      skipArtifactPaths: [certRel, manRel],
    });
    const rep2 = svcB.importSyncPackage('proj_delta', 'thr_delta', pkg2.package_dir);
    assert.notEqual(rep2.status, 'import_invalid', `delta-round import must succeed: ${rep2.errors.join('; ')}`);

    // the wedge assertion: txn1's pinned bytes must finally land — pre-fix they never do
    const segDirB = path.join(layoutB.rootDir, 'history', 'committed', 'strm_main');
    const segFiles = fs.existsSync(segDirB) ? fs.readdirSync(segDirB).filter((f) => f.startsWith('seg_')) : [];
    let found = false;
    for (const f of segFiles) {
      if (fs.readFileSync(path.join(segDirB, f), 'utf8').includes('evt_delta_1')) found = true;
    }
    assert.equal(segPresentBefore, false, 'fixture sanity: bytes must be absent after the pre-pin import (zero verified ranges is correct there)');
    assert.equal(found, true, 'post-pin delta-round must heal the segment bytes — delta-skipped certs must still authorize pins (union verification)');
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
    fs.rmSync(transfer, { recursive: true, force: true });
  }
});

test('sync trust evidence federation split wedges fleet expansion — auth chain validation must union package + locally-resident evidence (xiaob 10+10 round-3 probe)', () => {
  // federation multi-source shape of the xiaoc round-2 wedge family, one machine over: trust
  // admission resolves trust_admin_authorization_ref ONLY against the current package's
  // authorization objects. Device C pins a new device D under its delegated authorization and
  // exports — but C's evidence store carries ONLY the new transition (the authorization chain
  // lives on A and already synced to B). The transition then fails admission as 'missing
  // verified trust-admin authorization' forever, even though the importing device already holds
  // the entire chain locally — and no retransmission can heal it because C never had the chain.
  const ns = 'proj_trustw';
  const sp = 'thr_trustw';
  const homeA = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-twa-'));
  const homeB = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-twb-'));
  const homeC = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-twc-'));
  const homeD = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-twd-'));
  const transfer = fs.mkdtempSync(path.join(os.tmpdir(), 'thp-twx-'));
  try {
    const engineA = new LocalOfflineEngine({ homeDir: homeA, registry: threadpassRegistry() });
    const engineC = new LocalOfflineEngine({ homeDir: homeC, registry: threadpassRegistry() });
    const engineD = new LocalOfflineEngine({ homeDir: homeD, registry: threadpassRegistry() });
    const now = new Date().toISOString();
    const wsMan = { schema_version: SCHEMA_VERSION, workspace_id: 'ws_none', workspace_kind: 'none', vcs: 'none', dirty_files: [], untracked_files: [], status_hash: 'none', completeness: 'complete', blind_spots: [] };
    engineA.executeTransaction(ns, {
      space_id: sp, is_new_space: true,
      affected_lineages: [{
        lineage_id: 'strm_main', expected_parent_head: null,
        anchor: { anchor_id: 'anc_tw1', space_id: sp, lineage_id: 'strm_main', parents: [], workspace_manifest: wsMan, head_event_ids: [], created_at: now },
        events: [{
          schema_version: SCHEMA_VERSION, kind: 'event', event_id: 'evt_tw1', lineage_id: 'strm_main', seq: 1,
          commit_txn_id: 'pending', trust_tier: 'untrusted_observation',
          provenance: { capture_origin: 'test', verification_method: 'test', source_event_ref: 'test', adapter_version: 'test' },
          created_at: now, payload: { type: 'threadpass:human_message', text: 'trust wedge fixture' },
        }],
        controls: [],
      }],
    });

    // fleet generation 1: genesis device A delegates admin authority to device C and pins C's key
    const authC = issueTrustAdminAuthorization({
      homeDir: homeA, identity: engineA.identity, namespaceId: ns, spaceId: sp,
      granteeDeviceId: engineC.identity.device_id,
      allowedOperations: ['pin', 'retire', 'revoke', 'delegate'],
    });
    issueTrustTransition({
      homeDir: homeA, identity: engineA.identity, namespaceId: ns, spaceId: sp,
      subjectDeviceId: engineC.identity.device_id,
      subjectPublicKeySpkiB64: engineC.identity.public_key_spki_b64,
      transition: 'pin', toStatus: 'active',
    });
    const pkg1 = exportSyncPackage(engineA, ns, sp, path.join(transfer, 'pkg1'));

    // B bootstraps the genesis device key and root authorization out-of-band (the operator
    // trust root never travels inside packages — that would be self-certifying)
    pinTrustedDeviceKey(homeB, {
      device_id: engineA.identity.device_id, namespace_id: ns, space_id: sp,
      public_key_spki_b64: engineA.identity.public_key_spki_b64, status: 'active',
    });
    const rootAuth = readTrustEvidence(homeA).find((e) => (e as { schema_version?: string; parent_authorization_ref?: string }).schema_version === 'threadpass.trust-admin-auth.1' && !(e as { parent_authorization_ref?: string }).parent_authorization_ref);
    assert.ok(rootAuth, 'fixture sanity: genesis root authorization must exist on A');
    const pinnedRootRefs = [canonicalObjectHash(rootAuth as never)];
    const engineB = new LocalOfflineEngine({ homeDir: homeB, registry: threadpassRegistry() });
    const rep1 = importSyncPackage(engineB, ns, sp, pkg1.package_dir, { trustedRootAuthorizationRefs: pinnedRootRefs });
    assert.notEqual(rep1.status, 'import_invalid', `generation-1 import must succeed: ${rep1.errors.join('; ')}`);
    const keysAfterGen1 = loadTrustedDeviceKeys(homeB).keys;
    assert.ok(
      keysAfterGen1.some((k) => k.device_id === engineC.identity.device_id && k.status === 'active'),
      'fixture sanity: device C must be pinned on B after generation-1 sync',
    );

    // fleet generation 2: C pins device D under its delegated authorization. The transition is
    // written into C's OWN evidence store — the natural federation shape. C exports; its package
    // carries only the new transition because the authorization chain never entered C's store.
    issueTrustTransition({
      homeDir: homeC, identity: engineC.identity, namespaceId: ns, spaceId: sp,
      subjectDeviceId: engineD.identity.device_id,
      subjectPublicKeySpkiB64: engineD.identity.public_key_spki_b64,
      transition: 'pin', toStatus: 'active',
      authorization: authC,
    });
    const pkg2 = exportSyncPackage(engineC, ns, sp, path.join(transfer, 'pkg2'));
    const authCrel = `trust-evidence/${trustDomainId(ns, sp)}/admin-authorizations/${authC.authorization_id}.json`;
    assert.ok(!fs.existsSync(path.join(pkg2.package_dir, authCrel)), 'fixture sanity: the delegated authorization must be absent from device-C package');

    const rep2 = importSyncPackage(engineB, ns, sp, pkg2.package_dir, { trustedRootAuthorizationRefs: pinnedRootRefs });
    assert.notEqual(rep2.status, 'import_invalid', `generation-2 import must succeed: ${rep2.errors.join('; ')}`);

    // the wedge assertion: device D's pin must be admitted — pre-fix it is quarantined forever
    // because the validating authorization chain never travels in C's package, while B already
    // holds the entire chain locally from generation-1
    const keysAfterGen2 = loadTrustedDeviceKeys(homeB).keys;
    assert.ok(
      keysAfterGen2.some((k) => k.device_id === engineD.identity.device_id && k.status === 'active'),
      `device D must be pinned on B after generation-2 sync — authorization chain must validate from the union of package + locally-resident evidence (trust evidence: ${JSON.stringify(rep2.trust_evidence)})`,
    );
  } finally {
    fs.rmSync(homeA, { recursive: true, force: true });
    fs.rmSync(homeB, { recursive: true, force: true });
    fs.rmSync(homeC, { recursive: true, force: true });
    fs.rmSync(homeD, { recursive: true, force: true });
    fs.rmSync(transfer, { recursive: true, force: true });
  }
});

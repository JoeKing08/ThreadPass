import { canonicalSha256 } from '../../src/core/canonical.js';
import { CommitConflictError } from '../../src/core/errors.js';
import type { EpochClaim, ProjectionContext } from '../../src/core/registry.js';
import type { ArbitrationCertificate } from '../../src/core/types.js';

export const wavevmPageStatusType = {
  domain: 'event' as const,
  type: 'wavevm:page_status',
  namespace: 'wavevm',
  contract_version: 'wavevm.fixture.1',
  policy: { policy: 'monotonic' as const, latency: 'sync' as const },
  validate(payload: { page_id?: unknown; state?: unknown }) {
    if (typeof payload.page_id !== 'string' || !payload.page_id) throw new Error('page_id required');
    if (typeof payload.state !== 'string' || !payload.state) throw new Error('state required');
  },
  sanitize(payload: { note?: string }, scrub: (text: string) => string) {
    return { ...payload, note: payload.note ? scrub(payload.note) : payload.note };
  },
  requiredBlobRefs(payload: { snapshot_blob_ref?: string }) {
    return payload.snapshot_blob_ref ? [payload.snapshot_blob_ref] : [];
  },
  project(payload: { page_id: string; state: string }, ctx: ProjectionContext) {
    ctx.store.put('wavevm.page_state', payload.page_id, { state: payload.state });
  },
};

export const pasmCellObservationType = {
  domain: 'event' as const,
  type: 'pasm:cell_observation',
  namespace: 'pasm',
  contract_version: 'pasm.fixture.1',
  policy: { policy: 'monotonic' as const, latency: 'sync' as const },
  validate(payload: { cell_id?: unknown; tick?: unknown }) {
    if (typeof payload.cell_id !== 'string' || !payload.cell_id) throw new Error('cell_id required');
    if (typeof payload.tick !== 'number' || payload.tick < 0) throw new Error('tick required');
  },
  project(payload: { cell_id: string; tick: number }, ctx: ProjectionContext) {
    const current = ctx.store.get<{ tick: number }>('pasm.cell_tick', payload.cell_id);
    if (!current || current.tick < payload.tick) {
      ctx.store.put('pasm.cell_tick', payload.cell_id, { tick: payload.tick });
    }
  },
};


export function fixtureCertificate(params: {
  resource_id: string;
  epoch: number;
  fact_ids: string[];
  outcome: string;
  content_sha256: string;
  certificate_id?: string;
}): ArbitrationCertificate {
  return {
    kind: 'arbitration_certificate',
    certificate_id: params.certificate_id ?? `cert_${params.resource_id}_${params.epoch}`,
    arbiter_kind: 'owner_lease',
    arbiter_id: 'fixture-owner-lease',
    resource_id: params.resource_id,
    epoch: params.epoch,
    fact_ids: params.fact_ids,
    outcome: params.outcome,
    content_sha256: params.content_sha256,
    issued_at: '2026-01-01T00:00:00.000Z',
  };
}

function assertCertificateMatches(
  payload: { certificate?: ArbitrationCertificate },
  claims: readonly EpochClaim[],
  expected: {
    resource_id: string;
    epoch: number;
    outcome: string;
    content_sha256: string;
    fact_ids: string[];
  },
): void {
  if (!claims.some((c) => c.resource_id === expected.resource_id && c.expected_epoch + 1 === expected.epoch)) {
    throw new CommitConflictError(`missing epoch claim for ${expected.resource_id} at epoch ${expected.epoch}`);
  }
  const cert = payload.certificate;
  if (
    cert?.kind !== 'arbitration_certificate' ||
    cert.arbiter_kind !== 'owner_lease' ||
    cert.resource_id !== expected.resource_id ||
    cert.epoch !== expected.epoch ||
    cert.outcome !== expected.outcome ||
    cert.content_sha256 !== expected.content_sha256 ||
    !expected.fact_ids.every((id) => cert.fact_ids.includes(id))
  ) {
    throw new CommitConflictError(`missing matching owner lease certificate for ${expected.resource_id}`);
  }
}

export interface WavevmPageOwnerPayload {
  type: 'wavevm:page_owner_certified';
  page_id: string;
  owner_node_id: string;
  epoch: number;
  certificate: ArbitrationCertificate;
}

export function wavevmPageOwnerContentSha256(input: {
  page_id: string;
  owner_node_id: string;
  epoch: number;
}): string {
  return canonicalSha256({
    type: 'wavevm:page_owner_certified',
    page_id: input.page_id,
    owner_node_id: input.owner_node_id,
    epoch: input.epoch,
  });
}

export const wavevmPageOwnerCertifiedType = {
  domain: 'event' as const,
  type: 'wavevm:page_owner_certified',
  namespace: 'wavevm',
  contract_version: 'wavevm.fixture.1',
  policy: { policy: 'certified' as const, latency: 'sync' as const, arbiter: 'owner_lease' as const, requires_certificate: true },
  validate(payload: Partial<WavevmPageOwnerPayload>) {
    if (typeof payload.page_id !== 'string' || !payload.page_id) throw new Error('page_id required');
    if (typeof payload.owner_node_id !== 'string' || !payload.owner_node_id) throw new Error('owner_node_id required');
    if (!Number.isInteger(payload.epoch) || (payload.epoch ?? 0) <= 0) throw new Error('positive epoch required');
  },
  verifyCertificate(payload: WavevmPageOwnerPayload, claims: readonly EpochClaim[]) {
    assertCertificateMatches(payload, claims, {
      resource_id: `wavevm:page:${payload.page_id}`,
      epoch: payload.epoch,
      outcome: 'assign_page_owner',
      content_sha256: wavevmPageOwnerContentSha256(payload),
      fact_ids: [payload.page_id, payload.owner_node_id],
    });
  },
  project(payload: WavevmPageOwnerPayload, ctx: ProjectionContext) {
    ctx.store.putCertified('wavevm.page_owner', payload.page_id, {
      owner_node_id: payload.owner_node_id,
      epoch: payload.epoch,
      certificate_id: payload.certificate.certificate_id,
    }, {
      resource_id: `wavevm:page:${payload.page_id}`,
      epoch: payload.epoch,
      certificate_sha256: canonicalSha256(payload.certificate),
      outcome: payload.certificate.outcome,
    });
  },
};

export function wavevmFailoverContentSha256(input: {
  vm_id: string;
  new_owner_node_id: string;
  epoch: number;
}): string {
  return canonicalSha256({
    type: 'wavevm:failover_committed',
    vm_id: input.vm_id,
    new_owner_node_id: input.new_owner_node_id,
    epoch: input.epoch,
  });
}

export const wavevmFailoverJournalType = {
  domain: 'journal' as const,
  type: 'wavevm:failover_committed',
  namespace: 'wavevm',
  contract_version: 'wavevm.fixture.1',
  policy: { policy: 'certified' as const, latency: 'sync' as const, arbiter: 'owner_lease' as const, requires_certificate: true },
  validate(data: { vm_id?: unknown; new_owner_node_id?: unknown; epoch?: unknown }) {
    if (typeof data.vm_id !== 'string' || !data.vm_id) throw new Error('vm_id required');
    if (typeof data.new_owner_node_id !== 'string' || !data.new_owner_node_id) throw new Error('new_owner_node_id required');
    if (typeof data.epoch !== 'number' || !Number.isInteger(data.epoch) || data.epoch <= 0) throw new Error('positive epoch required');
  },
  verifyCertificate(data: { vm_id: string; new_owner_node_id: string; epoch: number; certificate?: ArbitrationCertificate }, claims: readonly EpochClaim[]) {
    const contentSha256 = wavevmFailoverContentSha256(data);
    assertCertificateMatches(data, claims, {
      resource_id: `wavevm:vm:${data.vm_id}`,
      epoch: data.epoch,
      outcome: 'commit_failover',
      content_sha256: contentSha256,
      fact_ids: [data.vm_id, data.new_owner_node_id],
    });
  },
};

export const wavevmMigrationProposedType = {
  domain: 'event' as const,
  type: 'wavevm:migration_proposed',
  namespace: 'wavevm',
  contract_version: 'wavevm.fixture.1',
  policy: { policy: 'provisional' as const, latency: 'sync' as const },
  validate(payload: { migration_id?: unknown; vm_id?: unknown; target_node_id?: unknown }) {
    if (typeof payload.migration_id !== 'string' || !payload.migration_id) throw new Error('migration_id required');
    if (typeof payload.vm_id !== 'string' || !payload.vm_id) throw new Error('vm_id required');
    if (typeof payload.target_node_id !== 'string' || !payload.target_node_id) throw new Error('target_node_id required');
  },
  project(payload: { migration_id: string; vm_id: string; target_node_id: string }, ctx: ProjectionContext) {
    const current = ctx.store.get<{ status: string }>('wavevm.migration', payload.migration_id);
    if (!current) {
      ctx.store.put('wavevm.migration', payload.migration_id, {
        status: 'pending',
        vm_id: payload.vm_id,
        target_node_id: payload.target_node_id,
      });
    }
  },
};

export const wavevmMigrationCommittedType = {
  domain: 'journal' as const,
  type: 'wavevm:migration_committed',
  namespace: 'wavevm',
  contract_version: 'wavevm.fixture.1',
  policy: { policy: 'certified' as const, latency: 'sync' as const, arbiter: 'owner_lease' as const, requires_certificate: true },
  validate(data: { migration_id?: unknown; vm_id?: unknown; result?: unknown; epoch?: unknown }) {
    if (typeof data.migration_id !== 'string' || !data.migration_id) throw new Error('migration_id required');
    if (typeof data.vm_id !== 'string' || !data.vm_id) throw new Error('vm_id required');
    if (typeof data.result !== 'string' || !['completed', 'aborted'].includes(data.result)) throw new Error('result must be completed|aborted');
    if (typeof data.epoch !== 'number' || !Number.isInteger(data.epoch) || data.epoch <= 0) throw new Error('positive epoch required');
  },
  verifyCertificate(data: { migration_id: string; vm_id: string; epoch: number; certificate?: ArbitrationCertificate }, claims: readonly EpochClaim[]) {
    assertCertificateMatches(data, claims, {
      resource_id: `wavevm:vm:${data.vm_id}`,
      epoch: data.epoch,
      outcome: 'commit_migration',
      content_sha256: canonicalSha256({
        type: 'wavevm:migration_committed',
        migration_id: data.migration_id,
        vm_id: data.vm_id,
        epoch: data.epoch,
      }),
      fact_ids: [data.migration_id, data.vm_id],
    });
  },
  project(data: { migration_id: string; vm_id: string; result: string }, ctx: ProjectionContext) {
    ctx.store.put('wavevm.migration', data.migration_id, {
      status: data.result,
      vm_id: data.vm_id,
    });
  },
};

export const wavevmHotPathCheckpointType = {
  domain: 'event' as const,
  type: 'wavevm:hot_path_checkpoint',
  namespace: 'wavevm',
  contract_version: 'wavevm.fixture.1',
  policy: { policy: 'monotonic' as const, latency: 'async_bounded' as const, compensation_evidence: 'batch_proof_blob' },
  validate(payload: { batch_id?: unknown; start_tick?: unknown; end_tick?: unknown; state_root_sha256?: unknown }) {
    if (typeof payload.batch_id !== 'string' || !payload.batch_id) throw new Error('batch_id required');
    if (typeof payload.start_tick !== 'number' || !Number.isInteger(payload.start_tick) || payload.start_tick < 0) throw new Error('start_tick required');
    if (typeof payload.end_tick !== 'number' || !Number.isInteger(payload.end_tick) || payload.end_tick < (payload.start_tick as number)) throw new Error('end_tick must be >= start_tick');
    if (typeof payload.state_root_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(payload.state_root_sha256)) throw new Error('state_root_sha256 must be sha256 hex');
  },
  requiredBlobRefs(payload: { proof_blob_ref?: string }) {
    return payload.proof_blob_ref ? [payload.proof_blob_ref] : [];
  },
  project(payload: { batch_id: string; end_tick: number }, ctx: ProjectionContext) {
    const current = ctx.store.get<{ end_tick: number }>('wavevm.hotpath_latest', 'hotpath');
    if (!current || current.end_tick < payload.end_tick) {
      ctx.store.put('wavevm.hotpath_latest', 'hotpath', { end_tick: payload.end_tick, batch_id: payload.batch_id });
    }
  },
};

export const pasmChunkWriteType = {
  domain: 'event' as const,
  type: 'pasm:chunk_condition_write',
  namespace: 'pasm',
  contract_version: 'pasm.fixture.1',
  policy: { policy: 'monotonic' as const, latency: 'sync' as const },
  validate(payload: { chunk_id?: unknown; expected_version?: unknown; content_sha256?: unknown }) {
    if (typeof payload.chunk_id !== 'string' || !payload.chunk_id) throw new Error('chunk_id required');
    if (typeof payload.expected_version !== 'number' || !Number.isInteger(payload.expected_version) || payload.expected_version < 1) throw new Error('positive expected_version required');
    if (typeof payload.content_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(payload.content_sha256)) throw new Error('content_sha256 must be sha256 hex');
  },
  project(payload: { chunk_id: string; expected_version: number; content_sha256: string }, ctx: ProjectionContext) {
    const current = ctx.store.get<{ version: number }>('pasm.chunk_state', payload.chunk_id);
    const currentVersion = current?.version ?? 0;
    if (payload.expected_version === currentVersion + 1) {
      ctx.store.put('pasm.chunk_state', payload.chunk_id, {
        version: payload.expected_version,
        content_sha256: payload.content_sha256,
      });
    } else {
      ctx.store.put('pasm.chunk_conflict', payload.chunk_id, {
        conflict_at_version: payload.expected_version,
        current_version: currentVersion,
      });
    }
  },
};

export const pasmAssetTransferType = {
  domain: 'journal' as const,
  type: 'pasm:asset_transfer_committed',
  namespace: 'pasm',
  contract_version: 'pasm.fixture.1',
  policy: { policy: 'certified' as const, latency: 'sync' as const, arbiter: 'owner_lease' as const, requires_certificate: true },
  validate(data: { asset_id?: unknown; to_owner?: unknown; epoch?: unknown }) {
    if (typeof data.asset_id !== 'string' || !data.asset_id) throw new Error('asset_id required');
    if (typeof data.to_owner !== 'string' || !data.to_owner) throw new Error('to_owner required');
    if (typeof data.epoch !== 'number' || !Number.isInteger(data.epoch) || data.epoch <= 0) throw new Error('positive epoch required');
  },
  verifyCertificate(data: { asset_id: string; to_owner: string; epoch: number; certificate?: ArbitrationCertificate }, claims: readonly EpochClaim[]) {
    assertCertificateMatches(data, claims, {
      resource_id: `pasm:asset:${data.asset_id}`,
      epoch: data.epoch,
      outcome: 'commit_asset_transfer',
      content_sha256: canonicalSha256({
        type: 'pasm:asset_transfer_committed',
        asset_id: data.asset_id,
        to_owner: data.to_owner,
        epoch: data.epoch,
      }),
      fact_ids: [data.asset_id, data.to_owner],
    });
  },
  project(data: { asset_id: string; to_owner: string; epoch: number; certificate?: ArbitrationCertificate }, ctx: ProjectionContext) {
    ctx.store.putCertified('pasm.asset_owner', data.asset_id, {
      owner: data.to_owner,
      epoch: data.epoch,
    }, {
      resource_id: `pasm:asset:${data.asset_id}`,
      epoch: data.epoch,
      certificate_sha256: data.certificate ? canonicalSha256(data.certificate) : 'missing',
      outcome: 'commit_asset_transfer',
    });
  },
};

export const pasmTerrainSagaStepType = {
  domain: 'event' as const,
  type: 'pasm:terrain_saga_step',
  namespace: 'pasm',
  contract_version: 'pasm.fixture.1',
  policy: { policy: 'provisional' as const, latency: 'sync' as const },
  validate(payload: { saga_id?: unknown; step_index?: unknown; chunk_id?: unknown; idempotency_key?: unknown }) {
    if (typeof payload.saga_id !== 'string' || !payload.saga_id) throw new Error('saga_id required');
    if (!Number.isInteger(payload.step_index) || (payload.step_index as number) < 0) throw new Error('non-negative step_index required');
    if (typeof payload.chunk_id !== 'string' || !payload.chunk_id) throw new Error('chunk_id required');
    if (typeof payload.idempotency_key !== 'string' || !payload.idempotency_key) throw new Error('idempotency_key required');
  },
  project(payload: { saga_id: string; step_index: number; chunk_id: string; idempotency_key: string }, ctx: ProjectionContext) {
    const stepKey = `${payload.saga_id}/${payload.step_index}`;
    if (!ctx.store.get('pasm.saga_step', stepKey)) {
      ctx.store.put('pasm.saga_step', stepKey, {
        saga_id: payload.saga_id,
        step_index: payload.step_index,
        chunk_id: payload.chunk_id,
        idempotency_key: payload.idempotency_key,
        status: 'pending',
      });
    }
    if (!ctx.store.get('pasm.saga', payload.saga_id)) {
      ctx.store.put('pasm.saga', payload.saga_id, { saga_id: payload.saga_id, status: 'pending' });
    }
  },
};

export function pasmSagaOutcomeContentSha256(input: { saga_id: string; outcome: string; epoch: number }): string {
  return canonicalSha256({
    type: 'pasm:terrain_saga_outcome',
    saga_id: input.saga_id,
    outcome: input.outcome,
    epoch: input.epoch,
  });
}

export const pasmTerrainSagaOutcomeType = {
  domain: 'journal' as const,
  type: 'pasm:terrain_saga_outcome',
  namespace: 'pasm',
  contract_version: 'pasm.fixture.1',
  policy: { policy: 'certified' as const, latency: 'sync' as const, arbiter: 'owner_lease' as const, requires_certificate: true },
  validate(data: { saga_id?: unknown; outcome?: unknown; epoch?: unknown }) {
    if (typeof data.saga_id !== 'string' || !data.saga_id) throw new Error('saga_id required');
    if (typeof data.outcome !== 'string' || !['completed', 'compensated'].includes(data.outcome)) throw new Error('outcome must be completed|compensated');
    if (typeof data.epoch !== 'number' || !Number.isInteger(data.epoch) || data.epoch <= 0) throw new Error('positive epoch required');
  },
  verifyCertificate(data: { saga_id: string; outcome: string; epoch: number; certificate?: ArbitrationCertificate }, claims: readonly EpochClaim[]) {
    assertCertificateMatches(data, claims, {
      resource_id: `pasm:saga:${data.saga_id}`,
      epoch: data.epoch,
      outcome: 'commit_saga_outcome',
      content_sha256: pasmSagaOutcomeContentSha256(data),
      fact_ids: [data.saga_id, data.outcome],
    });
  },
  project(data: { saga_id: string; outcome: string; completed_steps?: number[]; compensated_steps?: number[] }, ctx: ProjectionContext) {
    ctx.store.put('pasm.saga', data.saga_id, {
      saga_id: data.saga_id,
      status: data.outcome,
      completed_steps: data.completed_steps ?? [],
      compensated_steps: data.compensated_steps ?? [],
    });
  },
};

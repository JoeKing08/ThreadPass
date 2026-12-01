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

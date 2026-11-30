import type { ProjectionContext } from '../../src/core/registry.js';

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

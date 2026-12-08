/**
 * Hybrid Logical Clock (HLC) — combines wall-clock milliseconds with a logical
 * counter so timestamps are monotonic per node and mergeable across nodes without
 * coordination. Used by deterministic arbitration rules (baseline §0.1.2.1
 * principle 4: HLC-based deterministic ordering).
 *
 * An HLC timestamp is a pair (wallMs, counter, nodeId); the node id only participates
 * in tie-breaking, making the order total and deterministic across the whole system.
 */
export interface HlcTimestamp {
  wall_ms: number;
  counter: number;
  node_id: string;
}

/** Total deterministic order: wall time, then counter, then node id bytes. */
export function compareHlc(a: HlcTimestamp, b: HlcTimestamp): number {
  if (a.wall_ms !== b.wall_ms) return a.wall_ms - b.wall_ms;
  if (a.counter !== b.counter) return a.counter - b.counter;
  return a.node_id < b.node_id ? -1 : a.node_id > b.node_id ? 1 : 0;
}

export class HybridLogicalClock {
  private wallMs = 0;
  private counter = 0;

  constructor(
    private readonly nodeId: string,
    private readonly now: () => number,
  ) {
    if (!nodeId.trim()) throw new Error('HLC node id must be non-empty');
  }

  /** Issuing a local event timestamp. */
  tick(): HlcTimestamp {
    const wall = this.now();
    // A non-finite wall value is clock death, not clock drift: NaN would poison every
    // future timestamp (NaN !== NaN defeats the total order) and Infinity freezes the
    // clock forever. Large finite values are legitimate drift the design tolerates;
    // non-finite values are rejected unconditionally.
    if (!Number.isFinite(wall)) throw new Error('HLC wall clock source produced a non-finite value');
    if (wall > this.wallMs) {
      this.wallMs = wall;
      this.counter = 0;
    } else {
      this.counter += 1;
    }
    return { wall_ms: this.wallMs, counter: this.counter, node_id: this.nodeId };
  }

  /** Merging an observed remote timestamp (receive rule). */
  merge(remote: HlcTimestamp): HlcTimestamp {
    // Reject malformed remote input before it can poison local state: a single NaN or
    // Infinity wall_ms otherwise corrupts the clock irreversibly (see tick).
    if (!remote || !Number.isFinite(remote.wall_ms) || !Number.isFinite(remote.counter) || typeof remote.node_id !== 'string' || !remote.node_id) {
      throw new Error('HLC merge refuses a malformed or non-finite remote timestamp');
    }
    const wall = this.now();
    if (!Number.isFinite(wall)) throw new Error('HLC wall clock source produced a non-finite value');
    const maxWall = Math.max(wall, this.wallMs, remote.wall_ms);
    if (maxWall === this.wallMs && maxWall === remote.wall_ms) {
      this.counter = Math.max(this.counter, remote.counter) + 1;
    } else if (maxWall === this.wallMs) {
      this.counter += 1;
    } else if (maxWall === remote.wall_ms) {
      this.counter = remote.counter + 1;
    } else {
      this.counter = 0;
    }
    this.wallMs = maxWall;
    return { wall_ms: this.wallMs, counter: this.counter, node_id: this.nodeId };
  }
}

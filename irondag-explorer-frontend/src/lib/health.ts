// Pure helpers for the home page's stream cards. No imports, so Node tests run them as is.

export interface BlockSample {
  /** Unix seconds. */
  ts: number
  txs: number
}

export type HealthState = 'ok' | 'slow' | 'stalled' | 'none'

export interface StreamHealth {
  count: number
  /** Seconds since the newest block, or null with no blocks. */
  lastAge: number | null
  /** Mean seconds between blocks, or null with fewer than two. */
  avgInterval: number | null
  /** Transactions per block, oldest first. */
  txs: number[]
  state: HealthState
}

/** Seconds between consecutive blocks, oldest first. Blocks at the same second give 0. */
export function blockIntervals(samples: readonly BlockSample[]): number[] {
  const ts = samples.map(s => s.ts).filter(t => t > 0).sort((a, b) => a - b)
  const out: number[] = []
  for (let i = 1; i < ts.length; i++) out.push(ts[i] - ts[i - 1])
  return out
}

/**
 * How a stream is doing against its target block time: ok while the newest block is
 * younger than three targets, slow up to ten, stalled beyond that.
 */
export function streamHealth(samples: readonly BlockSample[], nowSecs: number, target: number): StreamHealth {
  const sorted = samples.filter(s => s.ts > 0).sort((a, b) => a.ts - b.ts)
  if (sorted.length === 0) return { count: 0, lastAge: null, avgInterval: null, txs: [], state: 'none' }
  const newest = sorted[sorted.length - 1].ts
  const lastAge = Math.max(0, nowSecs - newest)
  const avgInterval = sorted.length > 1 ? (newest - sorted[0].ts) / (sorted.length - 1) : null
  const state: HealthState = lastAge <= target * 3 ? 'ok' : lastAge <= target * 10 ? 'slow' : 'stalled'
  return { count: sorted.length, lastAge, avgInterval, txs: sorted.map(s => s.txs), state }
}

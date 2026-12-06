import type { RpcBlock } from '../../lib/types.ts'
import { byAge } from './layout.ts'
import { STREAMS, type DagBlock, type Stream } from './types.ts'

const hex = (h: string | undefined) => (h ? parseInt(h, 16) : 0)

export function streamOf(b: Pick<RpcBlock, 'streamType' | 'stream'>): Stream {
  const s = String(b.streamType ?? b.stream ?? '')
  return s.endsWith('B') ? 'B' : s.endsWith('C') ? 'C' : 'A'
}

/** RPC block to the view's shape. Parent hashes come from parentHashes, else parentHash. */
export function normalize(b: RpcBlock): DagBlock {
  const parents = b.parentHashes ?? (Array.isArray(b.parentHash) ? b.parentHash : b.parentHash ? [b.parentHash] : [])
  return {
    hash: b.hash,
    number: hex(b.number),
    stream: streamOf(b),
    parents: parents.filter(p => !/^0x0+$/.test(p)),
    miner: b.miner ?? '',
    timestamp: hex(b.timestamp),
    txCount: b.transactionCount ?? (Array.isArray(b.transactions) ? b.transactions.length : 0),
  }
}

export interface Merged {
  blocks: Map<string, DagBlock>
  /** Hashes new to the window that are newer than what it held: these pulse. */
  arrived: string[]
}

/**
 * Add blocks to the window and keep the newest `perStream` of each stream. Returns the
 * same map when nothing changed, so memoised layouts are reused.
 */
export function mergeWindow(prev: ReadonlyMap<string, DagBlock>, incoming: readonly DagBlock[], perStream: number): Merged {
  const fresh = incoming.filter(b => !prev.has(b.hash))
  if (fresh.length === 0) return { blocks: prev as Map<string, DagBlock>, arrived: [] }

  let newest = -1
  for (const b of prev.values()) newest = Math.max(newest, b.number)

  const all = [...prev.values(), ...fresh]
  const keep = new Map<string, DagBlock>()
  for (const stream of STREAMS) {
    const mine = all.filter(b => b.stream === stream).sort(byAge)
    for (const b of mine.slice(Math.max(0, mine.length - perStream))) keep.set(b.hash, b)
  }
  const arrived = prev.size === 0 ? [] : fresh.filter(b => b.number > newest && keep.has(b.hash)).map(b => b.hash)
  return { blocks: keep, arrived }
}

/** Per-stream block counts. */
export function countByStream(blocks: Iterable<DagBlock>): Record<Stream, number> {
  const c: Record<Stream, number> = { A: 0, B: 0, C: 0 }
  for (const b of blocks) c[b.stream]++
  return c
}

/**
 * Parents to fetch so a stream that is still short of `perStream` blocks can reach
 * further back: the missing parents of that stream's blocks, oldest first, skipping
 * hashes already `tried` (a parent fetched and then trimmed must not loop). The node
 * lists at most 100 blocks per stream, so a longer window walks back this way.
 */
export function missingParents(
  blocks: ReadonlyMap<string, DagBlock>,
  perStream: number,
  tried: ReadonlySet<string>,
  limit = 100,
): string[] {
  const counts = countByStream(blocks.values())
  const want = new Set<string>()
  for (const b of [...blocks.values()].sort(byAge)) {
    if (counts[b.stream] >= perStream) continue
    for (const p of b.parents) {
      if (!blocks.has(p) && !tried.has(p)) want.add(p)
      if (want.size >= limit) return [...want]
    }
  }
  return [...want]
}

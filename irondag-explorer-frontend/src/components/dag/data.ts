import type { HexString, RpcBlock } from '../../lib/types.ts'
import { byAge } from './layout.ts'
import { STREAMS, type DagBlock, type Stream } from './types.ts'

const hex = (h: string | undefined) => (h ? parseInt(h, 16) : 0)

export function streamOf(b: Pick<RpcBlock, 'streamType' | 'stream'>): Stream {
  const s = String(b.streamType ?? b.stream ?? '')
  return s.endsWith('B') ? 'B' : s.endsWith('C') ? 'C' : 'A'
}

/** A block's parents: parentHashes, else parentHash. The genesis block's zero hash is left out. */
export function parentsOf(b: Pick<RpcBlock, 'parentHash' | 'parentHashes'>): HexString[] {
  const parents = b.parentHashes ?? (Array.isArray(b.parentHash) ? b.parentHash : b.parentHash ? [b.parentHash] : [])
  return parents.filter(p => !/^0x0+$/.test(p))
}

/** RPC block to the view's shape. */
export function normalize(b: RpcBlock): DagBlock {
  return {
    hash: b.hash,
    number: hex(b.number),
    stream: streamOf(b),
    parents: parentsOf(b),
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

/** Blocks one request asks for. The node counts each against the visitor's burst of 50. */
const PAGE = 20

/** Where walkBack reads older blocks from. */
export interface BlockSource {
  byNumber: (numbers: number[]) => Promise<DagBlock[]>
  byHash: (hashes: string[]) => Promise<DagBlock[]>
}

/**
 * Load blocks older than `first`, the node's newest-block lists, until each stream in
 * them has `perStream`. A number names one block, on the selected chain, so the blocks
 * merged beside it are read as the parents they are. Each batch goes to `onBlocks`.
 */
export async function walkBack(
  first: readonly DagBlock[],
  perStream: number,
  source: BlockSource,
  onBlocks: (blocks: DagBlock[]) => void,
  pages = 60,
): Promise<void> {
  const known = new Map(first.map(b => [b.hash, b]))
  const add = (blocks: DagBlock[]) => {
    for (const b of blocks) known.set(b.hash, b)
    onBlocks(blocks)
  }
  const streams = STREAMS.filter(s => first.some(b => b.stream === s))
  const oldest = (s: Stream) => Math.min(...first.filter(b => b.stream === s).map(b => b.number))
  // Every block above this number is known: the lists reach at least that far.
  let floor = Math.max(...streams.map(oldest))
  const short = () => {
    const counts = countByStream([...known.values()].filter(b => b.number > floor))
    return streams.some(s => counts[s] < perStream)
  }
  while (floor >= 0 && short() && pages-- > 0) {
    const from = Math.max(0, floor - PAGE + 1)
    add(await source.byNumber(Array.from({ length: floor - from + 1 }, (_, i) => floor - i)))
    // Twice, for a merged block whose own parent was merged too.
    for (let pass = 0; pass < 2; pass++) {
      const missing = new Set([...known.values()].filter(b => b.number > from).flatMap(b => b.parents).filter(h => !known.has(h)))
      if (missing.size === 0) break
      add(await source.byHash([...missing].slice(0, PAGE)))
    }
    floor = from - 1
  }
}

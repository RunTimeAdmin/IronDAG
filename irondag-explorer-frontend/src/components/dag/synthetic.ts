import type { DagBlock, Stream } from './types.ts'

/** Deterministic pseudo-random numbers (mulberry32), so test DAGs are repeatable. */
function rng(seed: number) {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

const hashOf = (i: number) => `0x${i.toString(16).padStart(64, '0')}`

/**
 * A DAG shaped like the testnet: Stream B about twice as often as A, each block on
 * its stream's previous block, about one in four merging the other stream's tip, and
 * an occasional competing block (fork). For tests and the dev performance check.
 */
export function syntheticDag(count: number, seed = 7, startNumber = 1, startTime = 1_765_000_000): DagBlock[] {
  const rand = rng(seed)
  const blocks: DagBlock[] = []
  const byHash = new Map<string, DagBlock>()
  const tip: Partial<Record<Stream, DagBlock>> = {}
  let number = startNumber
  let time = startTime
  for (let i = 0; i < count; i++) {
    const stream: Stream = rand() < 0.34 ? 'A' : 'B'
    const other: Stream = stream === 'A' ? 'B' : 'A'
    const fork = rand() < 0.06 && tip[stream] !== undefined
    const own = fork ? byHash.get(tip[stream]!.parents[0]) : tip[stream]
    const parents = own ? [own.hash] : []
    const merge = tip[other]
    if (merge && rand() < 0.25) parents.push(merge.hash)
    const maxParent = Math.max(0, ...parents.map(p => byHash.get(p)?.number ?? 0))
    number = Math.max(number, maxParent + 1)
    time += 1 + Math.floor(rand() * 4)
    const block: DagBlock = {
      hash: hashOf(seed * 1_000_000 + i + 1),
      number: parents.length ? maxParent + 1 : number,
      stream,
      parents,
      miner: `0x${'ab'.repeat(20)}`,
      timestamp: time,
      txCount: Math.floor(rand() * 3),
    }
    blocks.push(block)
    byHash.set(block.hash, block)
    if (!fork) tip[stream] = block
  }
  return blocks
}

import { GEOM, STREAMS, type DagBlock, type DagEdge, type DagLayout, type DagNode, type DagStub, type Lane, type Stream } from './types.ts'

/** Oldest first: number, then timestamp, then hash, so the order never flickers. */
export function byAge(a: DagBlock, b: DagBlock): number {
  return a.number - b.number || a.timestamp - b.timestamp || (a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : 0)
}

/**
 * Place blocks on a grid: x from the block number (absolute, so blocks keep their
 * place as the window slides), one lane per stream, and blocks of one stream at the
 * same number stacked into sub-lanes. Pure and O(n log n).
 */
export function layoutDag(blocks: readonly DagBlock[], visible: ReadonlySet<Stream> = new Set(STREAMS)): DagLayout {
  const list = blocks.filter(b => visible.has(b.stream)).sort(byAge)

  // Sub-lane of each block, and how deep each stream's lane must be.
  const seen = new Map<string, number>()
  const depth = new Map<Stream, number>()
  const count = new Map<Stream, number>()
  const subs = list.map(b => {
    const key = `${b.stream}:${b.number}`
    const sub = seen.get(key) ?? 0
    seen.set(key, sub + 1)
    depth.set(b.stream, Math.max(depth.get(b.stream) ?? 0, sub + 1))
    count.set(b.stream, (count.get(b.stream) ?? 0) + 1)
    return sub
  })

  const lanes: Lane[] = []
  let top = 0
  for (const stream of STREAMS) {
    const d = depth.get(stream)
    if (!d) continue
    const height = d * GEOM.SUB + GEOM.LANE_PAD * 2
    lanes.push({ stream, top, height, count: count.get(stream) ?? 0 })
    top += height + GEOM.LANE_GAP
  }
  const laneTop = new Map(lanes.map(l => [l.stream, l.top]))

  const nodes: DagNode[] = list.map((b, i) => ({
    ...b,
    sub: subs[i],
    x: b.number * GEOM.COL,
    y: (laneTop.get(b.stream) ?? 0) + GEOM.LANE_PAD + subs[i] * GEOM.SUB + GEOM.SUB / 2,
  }))
  const byHash = new Map(nodes.map((n, i) => [n.hash, i]))

  const edges: DagEdge[] = []
  const stubs: DagStub[] = []
  nodes.forEach((child, to) => {
    child.parents.forEach((parent, i) => {
      const from = byHash.get(parent)
      if (from === undefined) stubs.push({ to, parent })
      else edges.push({ from, to, primary: i === 0 })
    })
  })

  return {
    nodes,
    edges,
    stubs,
    lanes,
    byHash,
    minX: nodes.length ? nodes[0].x : 0,
    maxX: nodes.length ? nodes[nodes.length - 1].x : 0,
    height: Math.max(0, top - GEOM.LANE_GAP),
    tip: nodes.length - 1,
  }
}

/** First index whose x is at least `x` (nodes are sorted by x). */
export function lowerBound(nodes: readonly DagNode[], x: number): number {
  let lo = 0
  let hi = nodes.length
  while (lo < hi) {
    const mid = (lo + hi) >> 1
    if (nodes[mid].x < x) lo = mid + 1
    else hi = mid
  }
  return lo
}

/** The node under a world point, if any. */
export function hitTest(layout: DagLayout, wx: number, wy: number, slop = 3): number {
  const { nodes } = layout
  const halfW = GEOM.NODE_W / 2 + slop
  const halfH = GEOM.NODE_H / 2 + slop
  for (let i = lowerBound(nodes, wx - halfW); i < nodes.length && nodes[i].x <= wx + halfW; i++) {
    if (Math.abs(nodes[i].y - wy) <= halfH) return i
  }
  return -1
}

/** The selected node, its ancestors and its descendants within the window. */
export function lineage(layout: DagLayout, index: number): Set<number> {
  const parents = new Map<number, number[]>()
  const children = new Map<number, number[]>()
  for (const e of layout.edges) {
    parents.set(e.to, [...(parents.get(e.to) ?? []), e.from])
    children.set(e.from, [...(children.get(e.from) ?? []), e.to])
  }
  const out = new Set<number>([index])
  for (const graph of [parents, children]) {
    const stack = [index]
    while (stack.length) {
      for (const next of graph.get(stack.pop()!) ?? []) {
        if (!out.has(next)) {
          out.add(next)
          stack.push(next)
        }
      }
    }
  }
  return out
}

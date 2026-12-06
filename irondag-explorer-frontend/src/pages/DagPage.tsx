import { useEffect, useMemo, useRef, useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { getStreams } from '@/lib/rpc'
import { hexToDecimal, streamLabel } from '@/lib/utils'
import type { RpcBlock } from '@/lib/types'

// Layout: one column per block number, Stream A in the top band, Stream B below.
// Blocks of one stream at the same number (competing branches) stack in their band.
const COL = 56
const ROW = 30
const LEFT = 40
const TOP = 40
const BAND_GAP = 50
const R = 9
const COLORS: Record<string, string> = { A: '#60a5fa', B: '#c084fc', C: '#34d399' }

interface Node {
  hash: string
  number: number
  stream: string
  parents: string[]
  miner: string
  timestamp: number
  x: number
  y: number
}

// x is measured from `anchor` (a fixed block number), not from the oldest block shown,
// so a block keeps its place when newer blocks arrive; the page slides the whole
// graph left instead.
function layout(blocks: RpcBlock[], anchor?: number) {
  const unique = new Map<string, RpcBlock>()
  for (const b of blocks) unique.set(b.hash, b)
  const list = [...unique.values()]
  if (list.length === 0) return { nodes: [] as Node[], width: 0, height: 0, bandY: 0, minN: 0 }

  const numbers = list.map(b => hexToDecimal(b.number))
  const minN = Math.min(...numbers)
  const maxN = Math.max(...numbers)
  const origin = anchor ?? minN

  // How many blocks each stream has at each number, to size the bands.
  const slots = new Map<string, number>()
  const stackOf = (stream: string, n: number) => {
    const key = `${stream}:${n}`
    const i = slots.get(key) ?? 0
    slots.set(key, i + 1)
    return i
  }
  const sorted = [...list].sort((a, b) => a.hash.localeCompare(b.hash))
  const placed = sorted.map(b => {
    const stream = streamLabel(b.streamType ?? b.stream)
    const n = hexToDecimal(b.number)
    return { b, stream, n, slot: stackOf(stream, n) }
  })
  const depthA = Math.max(1, ...placed.filter(p => p.stream === 'A').map(p => p.slot + 1))
  const bandY = TOP + depthA * ROW + BAND_GAP

  const nodes: Node[] = placed.map(({ b, stream, n, slot }) => ({
    hash: b.hash,
    number: n,
    stream,
    parents: b.parentHashes ?? [],
    miner: b.miner ?? '',
    timestamp: hexToDecimal(b.timestamp),
    x: LEFT + (n - origin) * COL,
    y: (stream === 'A' ? TOP : bandY) + slot * ROW,
  }))
  const depthB = Math.max(1, ...placed.filter(p => p.stream !== 'A').map(p => p.slot + 1))
  return {
    nodes,
    width: LEFT * 2 + (maxN - minN) * COL,
    height: bandY + depthB * ROW + TOP,
    bandY,
    minN,
  }
}

export function DagPage() {
  const [perStream, setPerStream] = useState(50)
  const navigate = useNavigate()
  const scrollRef = useRef<HTMLDivElement>(null)
  const scrolledOnce = useRef(false)

  // Fixed origin for this view: the oldest block number of the first real load.
  const anchor = useRef<{ perStream: number; n: number } | null>(null)

  const q = useQuery({
    queryKey: ['dag', perStream],
    queryFn: () => getStreams(perStream),
    refetchInterval: 4_000,
    placeholderData: keepPreviousData,
  })

  const { nodes, width, height, bandY, shift } = useMemo(() => {
    const blocks = q.data ?? []
    const first = layout(blocks)
    if (q.isPlaceholderData || blocks.length === 0) return { ...first, shift: 0 }
    if (!anchor.current || anchor.current.perStream !== perStream) {
      anchor.current = { perStream, n: first.minN }
    }
    const placed = layout(blocks, anchor.current.n)
    return { ...placed, shift: (placed.minN - anchor.current.n) * COL }
  }, [q.data, q.isPlaceholderData, perStream])
  const byHash = useMemo(() => new Map(nodes.map(n => [n.hash, n])), [nodes])

  // Competing blocks: more than one block of the same stream at one number.
  const forks = useMemo(() => {
    const seen = new Map<string, number>()
    for (const n of nodes) seen.set(`${n.stream}:${n.number}`, (seen.get(`${n.stream}:${n.number}`) ?? 0) + 1)
    return [...seen.values()].filter(c => c > 1).length
  }, [nodes])
  const merges = nodes.filter(n => n.parents.length > 1).length

  // Start at the newest blocks.
  useEffect(() => {
    if (!scrolledOnce.current && scrollRef.current && width > 0) {
      scrollRef.current.scrollLeft = scrollRef.current.scrollWidth
      scrolledOnce.current = true
    }
  }, [width])

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-2xl font-bold">DAG</h1>
          <p className="text-brand-muted text-sm mt-1">
            The newest blocks of each stream and the parents they reference. Click a block to open it.
          </p>
        </div>
        <label className="text-sm text-brand-muted flex items-center gap-2">
          Blocks per stream
          <select
            value={perStream}
            onChange={e => { setPerStream(Number(e.target.value)); scrolledOnce.current = false }}
            className="bg-brand-card border border-brand-border rounded px-2 py-1 text-white"
          >
            {[25, 50, 100].map(n => <option key={n} value={n}>{n}</option>)}
          </select>
        </label>
      </div>

      <div className="flex gap-6 text-sm text-brand-muted flex-wrap">
        <span><span style={{ color: COLORS.A }}>●</span> Stream A (Blake3)</span>
        <span><span style={{ color: COLORS.B }}>●</span> Stream B (B3MemHash)</span>
        <span>{nodes.length} blocks</span>
        <span>{merges} with more than one parent</span>
        <span>{forks} numbers with competing blocks</span>
      </div>

      <div ref={scrollRef} className="card overflow-x-auto p-0">
        {q.isLoading && <p className="p-5 text-brand-muted">Loading blocks…</p>}
        {q.isError && <p className="p-5 text-red-400">Could not reach the node: {String(q.error)}</p>}
        {nodes.length > 0 && (
          <svg key={perStream} width={width} height={height} role="img" aria-label="Block DAG">
            <text x={8} y={TOP - 18} fill="#9ca3af" fontSize={12}>Stream A</text>
            <text x={8} y={bandY - 18} fill="#9ca3af" fontSize={12}>Stream B</text>
            <g className="dag-slide" style={{ transform: `translateX(${-shift}px)` }}>
            {nodes.flatMap(child =>
              child.parents
                .map(h => byHash.get(h))
                .filter((p): p is Node => !!p)
                .map(p => (
                  <line
                    key={`${p.hash}-${child.hash}`}
                    className="fade-enter"
                    x1={p.x} y1={p.y} x2={child.x} y2={child.y}
                    stroke={COLORS[child.stream] ?? '#9ca3af'}
                    strokeOpacity={0.45}
                    strokeWidth={child.parents.length > 1 ? 1.6 : 1}
                  />
                )),
            )}
            {nodes.map(n => (
              <g key={n.hash} className="fade-enter" onClick={() => navigate(`/block/${n.hash}`)} style={{ cursor: 'pointer' }}>
                <circle cx={n.x} cy={n.y} r={R} fill={COLORS[n.stream] ?? '#9ca3af'} stroke="#0b1020" strokeWidth={2} />
                <title>
                  {`#${n.number} · Stream ${n.stream}\n${n.hash}\nparents: ${n.parents.length}\nminer: ${n.miner}\n${new Date(n.timestamp * 1000).toLocaleString()}`}
                </title>
              </g>
            ))}
            </g>
          </svg>
        )}
      </div>
    </div>
  )
}

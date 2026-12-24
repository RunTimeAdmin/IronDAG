import { useEffect, useMemo, useRef, useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { getBlocksByHashes, getBlocksByNumbers, getStreams, STREAM_LIST_MAX } from '@/lib/rpc'
import { useShareHead } from '@/lib/queries'
import { mergeWindow, normalize, walkBack } from './data'
import { syntheticDag } from './synthetic'
import type { RpcBlock } from '@/lib/types'
import type { DagBlock } from './types'

const POLL_MS = 5_000
/** Pause per block asked for: the node allows a visitor about 16 calls a second, batched or not. */
const BACKFILL_CALL_MS = 75

export interface DagData {
  blocks: DagBlock[]
  /** Hashes of the latest new blocks, with a sequence number so each batch pulses once. */
  arrived: { seq: number; hashes: string[] }
  height: number | null
  status: 'loading' | 'live' | 'error'
  error: Error | null
  updatedAt: number
  /** Loading older blocks to fill a window longer than the node lists. */
  backfilling: boolean
  synthetic: boolean
  retry: () => void
}

interface Win {
  perStream: number
  map: Map<string, DagBlock>
  arrived: { seq: number; hashes: string[] }
}

/** Dev only: `/dag?synthetic=2000` draws a generated DAG instead of the node's. */
function syntheticCount(): number {
  if (!import.meta.env.DEV) return 0
  return Number(new URLSearchParams(window.location.search).get('synthetic')) || 0
}

export function useDagData(perStream: number): DagData {
  const synthetic = useMemo(syntheticCount, [])
  const [win, setWin] = useState<Win>({ perStream, map: new Map(), arrived: { seq: 0, hashes: [] } })
  const winRef = useRef(win)
  winRef.current = win
  const [backfilling, setBackfilling] = useState(false)

  const q = useQuery({
    queryKey: ['dag', Math.min(perStream, STREAM_LIST_MAX)],
    queryFn: ({ signal }) => getStreams(perStream, signal),
    refetchInterval: POLL_MS,
    placeholderData: keepPreviousData,
    enabled: !synthetic,
  })
  useShareHead(q.data?.height, q.dataUpdatedAt)

  function merge(incoming: DagBlock[], size: number) {
    setWin(prev => {
      const base = prev.perStream === size ? prev.map : new Map<string, DagBlock>()
      const m = mergeWindow(base, incoming, size)
      if (m.blocks === prev.map) return prev
      const arrived = m.arrived.length ? { seq: prev.arrived.seq + 1, hashes: m.arrived } : prev.arrived
      return { perStream: size, map: m.blocks, arrived }
    })
  }

  // Each poll: merge the newest blocks into the window.
  useEffect(() => {
    if (q.data) merge(q.data.blocks.map(normalize), perStream)
  }, [q.data, perStream])

  // A window longer than the node's list: load older blocks, paced. It starts once the
  // window holds the first blocks, since it walks back from those.
  const ready = win.perStream === perStream && win.map.size > 0
  useEffect(() => {
    if (synthetic || perStream <= STREAM_LIST_MAX || !ready) return
    const ctrl = new AbortController()
    const paced = async (calls: number, load: Promise<RpcBlock[]>) => {
      const blocks = (await load).map(normalize)
      await new Promise(r => setTimeout(r, calls * BACKFILL_CALL_MS))
      ctrl.signal.throwIfAborted()
      return blocks
    }
    async function run() {
      setBackfilling(true)
      try {
        await walkBack([...winRef.current.map.values()], perStream, {
          byNumber: numbers => paced(numbers.length, getBlocksByNumbers(numbers, ctrl.signal)),
          byHash: hashes => paced(hashes.length, getBlocksByHashes(hashes, ctrl.signal)),
        }, blocks => merge(blocks, perStream))
      } catch {
        // Aborted or the node refused: the window simply stays shorter.
      } finally {
        if (!ctrl.signal.aborted) setBackfilling(false)
      }
    }
    void run()
    return () => {
      ctrl.abort()
      setBackfilling(false)
    }
    // Restart only when the window size changes or the first blocks arrive.
  }, [perStream, synthetic, ready])

  // Dev synthetic DAG: a fixed history plus a new block every 2.5 s.
  useEffect(() => {
    if (!synthetic) return
    let n = synthetic
    merge(syntheticDag(n), Number.MAX_SAFE_INTEGER)
    const id = window.setInterval(() => merge(syntheticDag(++n).slice(-1), Number.MAX_SAFE_INTEGER), 2_500)
    return () => window.clearInterval(id)
  }, [synthetic])

  const blocks = useMemo(() => [...win.map.values()], [win.map])
  const syntheticTip = synthetic && blocks.length ? Math.max(...blocks.map(b => b.number)) : null
  return {
    blocks,
    arrived: win.arrived,
    height: synthetic ? syntheticTip : q.data?.height ?? null,
    status: synthetic || q.data ? (q.isError ? 'error' : 'live') : q.isError ? 'error' : 'loading',
    error: q.error,
    updatedAt: synthetic ? Date.now() : q.dataUpdatedAt,
    backfilling,
    synthetic: synthetic > 0,
    retry: () => void q.refetch(),
  }
}

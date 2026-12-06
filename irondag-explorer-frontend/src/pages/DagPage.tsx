import { useEffect, useMemo, useRef, useState } from 'react'
import { Button } from '@/components/ui/Button'
import { EmptyState } from '@/components/ui/EmptyState'
import { useNetworkStats } from '@/lib/queries'
import { DagCanvas, type DagCanvasHandle } from '@/components/dag/DagCanvas'
import { DagDetailPanel } from '@/components/dag/DagDetailPanel'
import { DagHud, DagLegend, type View } from '@/components/dag/DagHud'
import { DagListView } from '@/components/dag/DagListView'
import { countByStream } from '@/components/dag/data'
import { layoutDag } from '@/components/dag/layout'
import { STREAMS, type Stream } from '@/components/dag/types'
import { useDagData } from '@/components/dag/useDagData'

/** Keys that belong to text fields, not to the graph. */
function typing(t: EventTarget | null): boolean {
  return t instanceof HTMLElement && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))
}

export function DagPage() {
  const [perStream, setPerStream] = useState(50)
  const [visible, setVisible] = useState<ReadonlySet<Stream>>(() => new Set(STREAMS))
  const [follow, setFollow] = useState(true)
  const [view, setView] = useState<View>('graph')
  const [selected, setSelected] = useState<string | null>(null)
  const canvas = useRef<DagCanvasHandle>(null)
  const pendingReveal = useRef<string | null>(null)

  const data = useDagData(perStream)
  const net = useNetworkStats()
  const layout = useMemo(() => layoutDag(data.blocks, visible), [data.blocks, visible])
  const counts = useMemo(() => countByStream(data.blocks), [data.blocks])
  const node = selected ? layout.nodes[layout.byHash.get(selected) ?? -1] : undefined

  const select = (hash: string | null) => {
    setSelected(hash)
    if (hash) canvas.current?.reveal(hash)
  }

  // Back from the list to a block: reveal it once the canvas is mounted again.
  useEffect(() => {
    if (view === 'graph' && pendingReveal.current) {
      const h = pendingReveal.current
      pendingReveal.current = null
      requestAnimationFrame(() => canvas.current?.reveal(h))
    }
  }, [view])

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.ctrlKey || e.metaKey || e.altKey || typing(e.target)) return
      if (e.key === 'Escape') setSelected(null)
      else if (view !== 'graph') return
      else if (e.key === '+' || e.key === '=') canvas.current?.zoomBy(1.4)
      else if (e.key === '-' || e.key === '_') canvas.current?.zoomBy(1 / 1.4)
      else if (e.key === '0') { canvas.current?.reset(); setFollow(true) }
      else if (e.key === 'f' || e.key === 'F') setFollow(f => !f)
      else return
      e.preventDefault()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [view])

  const toggleStream = (s: Stream) =>
    setVisible(prev => {
      const next = new Set(prev)
      if (next.has(s)) next.delete(s)
      else next.add(s)
      return next
    })

  const link = data.status === 'live' ? 'live' : data.status === 'error' ? 'down' : 'connecting'
  const empty = data.blocks.length === 0
  const label =
    `Block DAG: ${layout.nodes.length} blocks` +
    (data.height != null ? `, tip at block ${data.height}` : '') +
    `. Drag or use arrow keys to pan, plus and minus to zoom. The list view shows the same blocks as a table.`

  let overlay: JSX.Element | null = null
  if (empty && data.status === 'error') {
    overlay = (
      <EmptyState
        tone="error"
        title="Could not reach the node"
        body={data.error?.message ?? 'The RPC endpoint did not answer.'}
        action={<Button size="sm" onClick={data.retry}>Try again</Button>}
      />
    )
  } else if (empty && data.status === 'loading') {
    overlay = (
      <div role="status" className="flex flex-col items-center gap-3">
        <div className="flex gap-2" aria-hidden>
          {[0, 1, 2, 3, 4].map(i => <div key={i} className="skeleton h-[18px] w-12" style={{ opacity: 1 - i * 0.15 }} />)}
        </div>
        <span className="text-xs text-brand-muted">Loading the DAG…</span>
      </div>
    )
  } else if (empty) {
    overlay = <EmptyState title="No blocks yet" body="The node has not produced any blocks. New blocks appear here as they are mined." />
  } else if (layout.nodes.length === 0) {
    overlay = (
      <EmptyState
        title="All streams are hidden"
        action={<Button size="sm" onClick={() => setVisible(new Set(STREAMS))}>Show all streams</Button>}
      />
    )
  }

  return (
    <div className="flex flex-col h-[calc(100dvh-8.5rem)] min-h-[440px] rounded-xl border border-brand-border bg-brand-card shadow-panel">
      <h1 className="sr-only">Block DAG</h1>
      <DagHud
        link={link}
        height={data.height}
        tps={net.data?.tps ?? null}
        peers={net.data?.peers ?? null}
        backfilling={data.backfilling}
        perStream={perStream}
        onPerStream={n => { setPerStream(n); setFollow(true) }}
        visible={visible}
        counts={counts}
        onToggleStream={toggleStream}
        follow={follow}
        onFollow={() => setFollow(f => !f)}
        view={view}
        onView={setView}
        onZoom={f => canvas.current?.zoomBy(f)}
        onReset={() => { canvas.current?.reset(); setFollow(true) }}
      />
      <div className="relative flex-1 min-h-0">
        {view === 'graph' ? (
          <>
            <DagCanvas
              ref={canvas}
              layout={layout}
              arrived={data.arrived}
              selected={selected}
              onSelect={select}
              follow={follow}
              onFollowChange={setFollow}
              label={label}
            />
            {!overlay && <DagLegend />}
          </>
        ) : (
          <DagListView layout={layout} onLocate={h => { pendingReveal.current = h; setSelected(h); setView('graph') }} />
        )}
        {overlay && <div className="absolute inset-0 z-10 grid place-items-center">{overlay}</div>}
        {node && view === 'graph' && <DagDetailPanel node={node} layout={layout} onSelect={select} />}
        {data.synthetic && (
          <span className="absolute left-3 top-8 z-10 rounded bg-amber-400/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">synthetic data</span>
        )}
      </div>
    </div>
  )
}

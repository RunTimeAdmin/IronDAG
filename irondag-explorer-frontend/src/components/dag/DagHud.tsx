import { Button } from '@/components/ui/Button'
import { Tabs } from '@/components/ui/Tabs'
import { Tooltip } from '@/components/ui/Tooltip'
import { StatusDot } from '@/components/StatusDot'
import type { LinkState } from '@/lib/queries'
import { STREAMS, STREAM_COLOR, type Stream } from './types'

export const WINDOWS = [25, 50, 100, 250] as const
export type View = 'graph' | 'list'

interface Props {
  link: LinkState
  height: number | null
  tps: number | null
  peers: number | null
  backfilling: boolean
  perStream: number
  onPerStream: (n: number) => void
  visible: ReadonlySet<Stream>
  counts: Record<Stream, number>
  onToggleStream: (s: Stream) => void
  follow: boolean
  onFollow: () => void
  view: View
  onView: (v: View) => void
  onZoom: (factor: number) => void
  onReset: () => void
}

const fmt = (n: number | null, digits = 0) => (n == null ? '—' : n.toLocaleString(undefined, { maximumFractionDigits: digits, minimumFractionDigits: digits }))

export function DagHud(p: Props) {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-3 py-2 border-b border-brand-border bg-brand-card/95 rounded-t-xl">
      <div className="flex items-center gap-4 font-mono text-xs text-gray-300 tnum min-w-0">
        <StatusDot state={p.link} />
        <span><span className="text-brand-muted">Tip </span><span className="text-white">#{fmt(p.height)}</span></span>
        <span className="hidden sm:inline"><span className="text-brand-muted">TPS </span>{fmt(p.tps, 2)}</span>
        <span className="hidden sm:inline"><span className="text-brand-muted">Peers </span>{fmt(p.peers)}</span>
        {p.backfilling && <span className="text-amber-300" role="status">Loading history…</span>}
      </div>

      <div className="flex flex-wrap items-center gap-2 ml-auto">
        <Tabs
          label="Blocks per stream"
          value={p.perStream}
          onChange={p.onPerStream}
          options={WINDOWS.map(n => ({ value: n, label: String(n) }))}
        />
        <div className="flex flex-wrap items-center gap-1" role="group" aria-label="Streams shown">
          {STREAMS.map(s => (
            <Button
              key={s}
              size="sm"
              pressed={p.visible.has(s)}
              onClick={() => p.onToggleStream(s)}
              aria-label={`Stream ${s}, ${p.counts[s]} blocks`}
              className="font-mono"
            >
              <span aria-hidden className="w-2 h-2 rounded-sm" style={{ background: p.visible.has(s) ? STREAM_COLOR[s] : 'transparent', boxShadow: `inset 0 0 0 1px ${STREAM_COLOR[s]}` }} />
              {s}
              <span className="text-brand-muted tnum">{p.counts[s]}</span>
            </Button>
          ))}
        </div>
        <Tooltip text="Keep the newest block in view (F)">
          <Button size="sm" pressed={p.follow} onClick={p.onFollow} disabled={p.view === 'list'}>Follow tip</Button>
        </Tooltip>
        <div className="flex items-center gap-1" role="group" aria-label="Zoom">
          <Tooltip text="Zoom out (−)"><Button size="icon" aria-label="Zoom out" onClick={() => p.onZoom(1 / 1.4)} disabled={p.view === 'list'}>−</Button></Tooltip>
          <Tooltip text="Zoom in (+)"><Button size="icon" aria-label="Zoom in" onClick={() => p.onZoom(1.4)} disabled={p.view === 'list'}>+</Button></Tooltip>
          <Tooltip text="Reset view (0)"><Button size="icon" aria-label="Reset view" onClick={p.onReset} disabled={p.view === 'list'}>⟲</Button></Tooltip>
        </div>
        <Tabs
          label="View"
          value={p.view}
          onChange={p.onView}
          options={[{ value: 'graph', label: 'Graph' }, { value: 'list', label: 'List' }]}
        />
      </div>
    </div>
  )
}

export function DagLegend() {
  const item = 'inline-flex items-center gap-1.5'
  return (
    <div className="pointer-events-none absolute bottom-3 left-3 z-10 hidden md:flex flex-wrap items-center gap-x-3 gap-y-1 max-w-[60%] rounded-md border border-brand-border bg-brand-dark/85 backdrop-blur px-2.5 py-1.5 font-mono text-[10px] text-brand-muted">
      <span className={item}><span className="w-4 h-2 rounded-full border" style={{ borderColor: STREAM_COLOR.A, background: `${STREAM_COLOR.A}29` }} />A capsule</span>
      <span className={item}><span className="w-4 h-2 rounded-[2px] border" style={{ borderColor: STREAM_COLOR.B, background: `${STREAM_COLOR.B}29` }} />B block</span>
      <span className={item}><svg width="18" height="6" aria-hidden><path d="M1 3h16" stroke="#9AA9BF" strokeWidth="1.2" /></svg>selected parent</span>
      <span className={item}><svg width="18" height="6" aria-hidden><path d="M1 3h16" stroke="#9AA9BF" strokeWidth="1" strokeDasharray="4 3" /></svg>merge</span>
      <span className={item}><svg width="18" height="6" aria-hidden><path d="M5 3h12" stroke="#7186A3" strokeDasharray="2 3" /><circle cx="3" cy="3" r="2" fill="none" stroke="#7186A3" /></svg>parent outside window</span>
      <span className={item}><span className="w-3 h-3 rounded border-2 border-brand-orange" />selected</span>
    </div>
  )
}

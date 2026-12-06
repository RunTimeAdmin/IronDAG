import { Link } from 'react-router-dom'
import { Badge, StreamBadge } from '@/components/ui/Badge'
import { blockIntervals, streamHealth, type BlockSample, type HealthState } from '@/lib/health'
import { useNow } from '@/lib/useNow'
import type { RpcBlock } from '@/lib/types'
import { hexToDecimal } from '@/lib/utils'

const STATE: Record<HealthState, { tone: 'ok' | 'warn' | 'error' | 'neutral'; word: string }> = {
  ok: { tone: 'ok', word: 'Producing' },
  slow: { tone: 'warn', word: 'Slow' },
  stalled: { tone: 'error', word: 'Stalled' },
  none: { tone: 'neutral', word: 'No blocks' },
}

const txCount = (b: RpcBlock) => b.transactionCount ?? (Array.isArray(b.transactions) ? b.transactions.length : 0)

interface Props {
  stream: 'A' | 'B'
  name: string
  /** Target seconds between blocks. */
  target: number
  blocks: RpcBlock[] | undefined
}

/** One proof-of-work stream: is it producing on time, and what did its last blocks carry. */
export function StreamHealthCard({ stream, name, target, blocks }: Props) {
  const now = useNow()
  const samples: BlockSample[] = (blocks ?? []).map(b => ({ ts: hexToDecimal(b.timestamp), txs: txCount(b) }))
  const h = streamHealth(samples, Math.floor(now / 1000), target)
  const st = STATE[h.state]
  const newest = blocks?.reduce<RpcBlock | undefined>((m, b) => (!m || hexToDecimal(b.number) > hexToDecimal(m.number) ? b : m), undefined)
  // Seconds between consecutive blocks, drawn against the target; the scale tops out at 3x target.
  const gaps = blockIntervals(samples)
  const top = target * 3

  return (
    <section className="bg-brand-card/90 border border-brand-border rounded-xl shadow-panel p-4" aria-label={`Stream ${stream} health`}>
      <header className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <StreamBadge stream={stream} />
          <h2 className="text-sm font-semibold text-white truncate">{name}</h2>
        </div>
        {blocks ? <Badge tone={st.tone}>{st.word}</Badge> : <div className="skeleton h-5 w-16" />}
      </header>
      <dl className="mt-3 grid grid-cols-3 gap-2 text-xs">
        <div>
          <dt className="label">Last block</dt>
          <dd className="mt-1 font-mono text-sm text-gray-200 tnum">{h.lastAge == null ? '—' : `${h.lastAge}s ago`}</dd>
        </div>
        <div>
          <dt className="label">Avg interval</dt>
          <dd className="mt-1 font-mono text-sm text-gray-200 tnum">
            {h.avgInterval == null ? '—' : `${h.avgInterval.toFixed(1)}s`}
            <span className="text-brand-muted"> / {target}s</span>
          </dd>
        </div>
        <div>
          <dt className="label">Newest</dt>
          <dd className="mt-1 font-mono text-sm tnum">
            {newest ? <Link to={`/block/${newest.hash}`} className="text-brand-orange hover:text-[#FF8A3D]">#{hexToDecimal(newest.number)}</Link> : '—'}
          </dd>
        </div>
      </dl>
      <div className="mt-4 flex items-baseline justify-between text-[11px] text-brand-muted">
        <span>Seconds between blocks</span>
        <span className="font-mono tnum">target {target}s</span>
      </div>
      <div
        className="relative mt-1.5 flex items-end gap-[3px] h-12"
        role="img"
        aria-label={`Seconds between the last ${gaps.length + 1} blocks: ${gaps.join(', ')}. Target ${target}.`}
      >
        <span aria-hidden className="absolute inset-x-0 border-t border-dashed border-white/20" style={{ bottom: `${(target / top) * 100}%` }} />
        {gaps.map((g, i) => (
          <span
            key={i}
            title={`${g}s`}
            className={`flex-1 min-w-[3px] rounded-[2px] ${g >= top ? 'bg-amber-400' : stream === 'A' ? 'bg-[#60A5FA]' : 'bg-[#B48CF8]'}`}
            style={{ height: `${Math.max(6, Math.min(1, g / top) * 100)}%`, opacity: 0.85 }}
          />
        ))}
        {!blocks && <div className="skeleton h-full w-full" />}
      </div>
    </section>
  )
}

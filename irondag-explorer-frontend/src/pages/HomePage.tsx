import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { getLiveSnapshot } from '@/lib/rpc'
import { useNetworkStats, linkState } from '@/lib/queries'
import { useCountUp } from '@/lib/useCountUp'
import { useSeries } from '@/lib/useSeries'
import { useNow } from '@/lib/useNow'
import { blockIntervals } from '@/lib/health'
import { hexToDecimal } from '@/lib/utils'
import { Panel } from '@/components/ui/Panel'
import { Stat } from '@/components/ui/Stat'
import { Button } from '@/components/ui/Button'
import { EmptyState, SkeletonRows } from '@/components/ui/EmptyState'
import { StatusDot } from '@/components/StatusDot'
import { StreamHealthCard } from '@/components/StreamHealthCard'
import { BlockRow } from '@/components/BlockRow'
import { TxRow } from '@/components/TxRow'
import type { RpcTransaction } from '@/lib/types'

// Stream A targets a block every 10 s, Stream B every 5 s. One batched request per
// poll (height plus both stream lists); old data stays up while the next one loads.
const POLL_LIVE = 4_000
const LIST_ROWS = 10

export function HomePage() {
  const live = useQuery({
    queryKey: ['homeLive'],
    queryFn: ({ signal }) => getLiveSnapshot(LIST_ROWS, signal),
    refetchInterval: POLL_LIVE,
    placeholderData: keepPreviousData,
  })
  const stats = useNetworkStats()
  const now = useNow()

  const latest = live.data?.latest
  const dag = stats.data?.dag
  const height = useCountUp(live.data?.height ?? null)
  const tpsSeries = useSeries(stats.data?.tps, stats.dataUpdatedAt)
  const peerSeries = useSeries(stats.data?.peers, stats.dataUpdatedAt)

  const recentTxs: RpcTransaction[] = []
  for (const b of latest ?? []) {
    if (!Array.isArray(b.transactions)) continue
    for (const tx of b.transactions) {
      if (typeof tx === 'object' && 'hash' in tx) recentTxs.push(tx)
      if (recentTxs.length >= LIST_ROWS) break
    }
    if (recentTxs.length >= LIST_ROWS) break
  }

  const samples = (latest ?? []).map(b => ({ ts: hexToDecimal(b.timestamp), txs: 0 }))
  const intervals = blockIntervals(samples)
  const avgInterval = intervals.length ? intervals.reduce((a, b) => a + b, 0) / intervals.length : null
  const txPerBlock = [...(latest ?? [])].reverse().map(b => b.transactionCount ?? (Array.isArray(b.transactions) ? b.transactions.length : 0))

  const blue = dag?.blue_blocks
  const red = dag?.red_blocks
  const health = blue != null && red != null && blue + red > 0 ? (blue / (blue + red)) * 100 : null
  const updated = live.dataUpdatedAt ? Math.max(0, Math.round((now - live.dataUpdatedAt) / 1000)) : null
  const link = linkState(live)
  const listError = live.isError && !live.data

  return (
    <div className="space-y-6">
      <section className="flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
        <div className="min-w-0">
          <h1 className="text-2xl sm:text-[1.75rem] font-semibold text-white">
            Iron<span className="text-brand-orange">DAG</span> Explorer
          </h1>
          <p className="mt-1 text-sm text-brand-muted max-w-xl">
            Post-quantum BlockDAG testnet, chain ID 11567. Two proof-of-work streams build one DAG.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-brand-muted">
          <StatusDot state={link} />
          <span className="font-mono tnum">{updated == null ? 'Waiting for data' : `Updated ${updated}s ago`}</span>
          <Link to="/dag" className="btn-ghost text-xs">Open the DAG view</Link>
        </div>
      </section>

      <section aria-label="Network stats" className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <Stat
          label="Block height"
          value={height?.toLocaleString() ?? '—'}
          sub="Transactions per block"
          series={txPerBlock}
          accent
          loading={live.isPending}
        />
        <Stat
          label="TPS"
          value={stats.data?.tps != null ? stats.data.tps.toFixed(2) : '—'}
          sub={dag?.total_transactions != null ? `${dag.total_transactions.toLocaleString()} txs total` : 'Last 10 s'}
          series={tpsSeries}
          loading={stats.isPending}
        />
        <Stat
          label="Block time"
          value={avgInterval != null ? avgInterval.toFixed(1) : '—'}
          unit="s"
          sub="Both streams, recent blocks"
          series={intervals}
          loading={live.isPending}
        />
        <Stat
          label="DAG health"
          value={health != null ? health.toFixed(1) : '—'}
          unit="% blue"
          sub={`${stats.data?.peers ?? '—'} ${stats.data?.peers === 1 ? 'peer' : 'peers'} · ${blue ?? '—'} blue / ${red ?? '—'} red`}
          series={peerSeries}
          loading={stats.isPending}
        />
      </section>

      <div className="grid sm:grid-cols-2 gap-3">
        <StreamHealthCard stream="A" name="Blake3 PoW" target={10} blocks={live.data?.streamA} />
        <StreamHealthCard stream="B" name="B3MemHash PoW" target={5} blocks={live.data?.streamB} />
      </div>

      {/* min-w-0: a long hash must truncate, not set the column width. */}
      <div className="grid lg:grid-cols-2 gap-4 [&>*]:min-w-0">
        <Panel
          title="Latest blocks"
          meta={latest ? `${Math.min(latest.length, LIST_ROWS)} shown` : undefined}
          actions={<Link to="/blocks" className="text-xs text-gray-300 hover:text-white">View all<span aria-hidden> →</span></Link>}
          padded={false}
        >
          {live.isPending && <SkeletonRows rows={LIST_ROWS} height="h-8" />}
          {listError && <ListError onRetry={() => void live.refetch()} />}
          {latest && latest.length === 0 && <EmptyState title="No blocks yet" body="Blocks appear here as soon as a stream produces one." />}
          {latest && latest.length > 0 && (
            <ul className="px-2 py-1">{latest.slice(0, LIST_ROWS).map(b => <BlockRow key={b.hash} block={b} />)}</ul>
          )}
        </Panel>

        <Panel title="Latest transactions" meta={recentTxs.length ? `from the last ${latest?.length ?? 0} blocks` : undefined} padded={false}>
          {live.isPending && <SkeletonRows rows={LIST_ROWS} height="h-8" />}
          {listError && <ListError onRetry={() => void live.refetch()} />}
          {latest && recentTxs.length === 0 && (
            <EmptyState title="No recent transactions" body="The latest blocks carry none. Send one from the faucet or Dev Tools to see it here." />
          )}
          {recentTxs.length > 0 && <ul className="px-2 py-1">{recentTxs.map(tx => <TxRow key={tx.hash} tx={tx} />)}</ul>}
        </Panel>
      </div>
    </div>
  )
}

function ListError({ onRetry }: { onRetry: () => void }) {
  return (
    <EmptyState
      tone="error"
      title="Could not load blocks"
      body="The node did not answer. The page keeps retrying in the background."
      action={<Button size="sm" onClick={onRetry}>Retry now</Button>}
    />
  )
}

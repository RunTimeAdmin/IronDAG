import { lazy, Suspense } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { getLiveSnapshot, getTransactionsByHashes } from '@/lib/rpc'
import { useNetworkStats, useShareHead, linkState } from '@/lib/queries'
import { useCountUp } from '@/lib/useCountUp'
import { useSeries } from '@/lib/useSeries'
import { useNow } from '@/lib/useNow'
import { blockIntervals } from '@/lib/health'
import { hexToDecimal, recentTxHashes } from '@/lib/utils'
import { Panel } from '@/components/ui/Panel'
import { Stat } from '@/components/ui/Stat'
import { Button } from '@/components/ui/Button'
import { EmptyState, SkeletonRows } from '@/components/ui/EmptyState'
import { StatusDot } from '@/components/StatusDot'
import { StreamHealthCard } from '@/components/StreamHealthCard'
import { BlockRow } from '@/components/BlockRow'
import { TxRow } from '@/components/TxRow'

// The DAG renderer stays out of the first download; the hero strip loads it after.
const DagRibbon = lazy(() => import('@/components/dag/DagRibbon').then(m => ({ default: m.DagRibbon })))

// Stream A targets a block every 10 s, Stream B every 5 s. One batched request per
// poll (height plus both stream lists); old data stays up while the next one loads.
const POLL_LIVE = 4_000
const LIST_ROWS = 10
/** Blocks per stream fetched for the hero strip; the lists show the newest 10. */
const RIBBON_PER_STREAM = 24

export function HomePage() {
  const live = useQuery({
    queryKey: ['homeLive'],
    queryFn: ({ signal }) => getLiveSnapshot(RIBBON_PER_STREAM, signal),
    refetchInterval: POLL_LIVE,
    placeholderData: keepPreviousData,
  })
  useShareHead(live.data?.height, live.dataUpdatedAt)
  const stats = useNetworkStats()
  const now = useNow()

  const latest = live.data?.latest
  const dag = stats.data?.dag
  const height = useCountUp(live.data?.height ?? null)
  const tpsSeries = useSeries(stats.data?.tps, stats.dataUpdatedAt)
  const peerSeries = useSeries(stats.data?.peers, stats.dataUpdatedAt)
  const healthSeries = useSeries(dagHealth(stats.data?.dag), stats.dataUpdatedAt)

  // Blocks list their transactions as hashes, so the rows come from a second request,
  // made only when the hashes change (a transaction never changes once it is in a block).
  const txHashes = recentTxHashes(latest ?? [], LIST_ROWS)
  const txsQ = useQuery({
    queryKey: ['recentTxs', txHashes],
    queryFn: ({ signal }) => getTransactionsByHashes(txHashes, signal),
    enabled: txHashes.length > 0,
    staleTime: Infinity,
    placeholderData: keepPreviousData,
  })
  const recentTxs = txHashes.length > 0 ? txsQ.data ?? [] : []

  const samples = (latest ?? []).map(b => ({ ts: hexToDecimal(b.timestamp), txs: 0 }))
  const intervals = blockIntervals(samples)
  const avgInterval = intervals.length ? intervals.reduce((a, b) => a + b, 0) / intervals.length : null

  const blue = dag?.blue_blocks
  const red = dag?.red_blocks
  const health = dagHealth(dag)
  const peers = stats.data?.peers ?? null
  const updated = live.dataUpdatedAt ? Math.max(0, Math.round((now - live.dataUpdatedAt) / 1000)) : null
  const link = linkState(live)
  const listError = live.isError && !live.data

  return (
    <div className="space-y-6">
      <section className="grid lg:grid-cols-[minmax(0,24rem)_minmax(0,1fr)] overflow-hidden rounded-2xl border border-brand-border bg-brand-card/80 shadow-panel">
        <div className="flex flex-col justify-between gap-6 p-5 sm:p-7">
          <div>
            <p className="label">Post-quantum testnet · chain ID 11569</p>
            <h1 className="mt-3 text-[1.7rem] sm:text-[2rem] leading-[1.15] font-semibold text-white">
              Two mining streams, one block&nbsp;DAG
            </h1>
            <p className="mt-3 text-sm leading-relaxed text-gray-400">
              Stream A mines with Blake3 every 10&nbsp;s, Stream B with Argon2d (64&nbsp;MiB per hash) every 5&nbsp;s. Each block links to
              the blocks it builds on in either stream, so the chain is a graph.
            </p>
          </div>
          <div>
            <p className="label">Latest block</p>
            {live.isPending ? (
              <div className="skeleton mt-2 h-10 w-40" />
            ) : (
              <p className="mt-1 font-mono text-[2.6rem] leading-none text-brand-orange tnum">#{height?.toLocaleString() ?? '—'}</p>
            )}
            <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-brand-muted">
              <StatusDot state={link} />
              <span className="font-mono tnum">{updated == null ? 'Waiting for data' : `Updated ${updated}s ago`}</span>
            </div>
            <div className="mt-5 flex flex-wrap gap-2">
              <Link to="/dag" className="btn-primary text-sm">Open the DAG view</Link>
              <a href="https://github.com/RunTimeAdmin/IronDAG" className="btn-ghost text-sm">Source on GitHub</a>
            </div>
          </div>
        </div>
        <Link
          to="/dag"
          aria-label={`Live strip of the newest ${latest?.length ?? 0} blocks. Open the DAG view.`}
          className="group relative block h-[230px] sm:h-[260px] lg:h-auto lg:min-h-[320px] border-t lg:border-t-0 lg:border-l border-brand-border bg-brand-dark/40"
        >
          {latest && latest.length > 0 && (
            <Suspense fallback={null}>
              <DagRibbon blocks={latest} />
            </Suspense>
          )}
          {!latest && <div className="absolute inset-6 skeleton" />}
          <span className="pointer-events-none absolute bottom-3 right-3 rounded-md border border-brand-border bg-brand-dark/85 px-2 py-1 font-mono text-[11px] text-gray-300 opacity-80 transition-opacity group-hover:opacity-100 group-focus-visible:opacity-100">
            Full DAG view<span aria-hidden> →</span>
          </span>
        </Link>
      </section>

      <section aria-label="Network stats" className="grid grid-cols-2 lg:grid-cols-4 gap-3">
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
          sub={`${blue ?? '—'} blue / ${red ?? '—'} red blocks`}
          series={healthSeries}
          loading={stats.isPending}
        />
        <Stat
          label="Peers"
          value={peers ?? '—'}
          sub="Connected to the public node"
          series={peerSeries}
          loading={stats.isPending}
        />
      </section>

      <div className="grid sm:grid-cols-2 gap-3">
        <StreamHealthCard stream="A" name="Blake3 PoW" target={10} blocks={live.data?.streamA} />
        <StreamHealthCard stream="B" name="Argon2d PoW" target={5} blocks={live.data?.streamB} />
      </div>

      {/* min-w-0: a long hash must truncate, not set the column width. */}
      <div className="grid lg:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)] items-start gap-4 [&>*]:min-w-0">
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
          {latest && txHashes.length > 0 && !txsQ.data && !txsQ.isError && <SkeletonRows rows={Math.min(txHashes.length, LIST_ROWS)} height="h-8" />}
          {txHashes.length > 0 && txsQ.isError && !txsQ.data && <ListError onRetry={() => void txsQ.refetch()} />}
          {latest && txHashes.length === 0 && (
            <EmptyState
              title="No recent transactions"
              body={`None in the last ${latest.length} blocks. There is no public faucet yet, so blocks carry only their mining rewards.`}
            />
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

/** Share of blue blocks in the node's DAG stats, as a percentage. */
function dagHealth(dag: { blue_blocks?: number; red_blocks?: number } | undefined): number | null {
  const blue = dag?.blue_blocks
  const red = dag?.red_blocks
  return blue != null && red != null && blue + red > 0 ? (blue / (blue + red)) * 100 : null
}

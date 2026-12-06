import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { getLiveSnapshot, getNetworkStats } from '@/lib/rpc'
import { StatCard } from '@/components/StatCard'
import { BlockRow } from '@/components/BlockRow'
import { TxRow } from '@/components/TxRow'
import { hexToDecimal } from '@/lib/utils'
import { IconBlock, IconNetwork, IconDag, IconZap } from '@/components/icons'
import type { RpcTransaction } from '@/lib/types'

// A block arrives about every 3 s (Stream A every 10 s, Stream B every 5 s).
// One batched request per poll: the height and both stream lists (3 RPC calls).
// Old data stays on screen while the next poll loads, so nothing flashes.
const POLL_LIVE = 3_000
const POLL_SLOW = 30_000  // peers, DAG stats, TPS (3 RPC calls, one request)

export function HomePage() {
  const live = useQuery({
    queryKey: ['homeLive'],
    queryFn: () => getLiveSnapshot(10),
    refetchInterval: POLL_LIVE,
    placeholderData: keepPreviousData,
  })
  const stats = useQuery({ queryKey: ['networkStats'], queryFn: () => getNetworkStats(10), refetchInterval: POLL_SLOW })

  const latest = live.data?.latest
  const dagStats = stats.data?.dag

  // Collect recent txs from recent blocks
  const recentTxs: RpcTransaction[] = []
  if (latest) {
    for (const b of latest) {
      if (Array.isArray(b.transactions)) {
        for (const tx of b.transactions) {
          if (typeof tx === 'object' && 'hash' in tx) recentTxs.push(tx as RpcTransaction)
          if (recentTxs.length >= 10) break
        }
      }
      if (recentTxs.length >= 10) break
    }
  }

  const health = (dagStats?.blue_blocks != null && dagStats?.red_blocks != null)
    ? `${((dagStats.blue_blocks / (dagStats.blue_blocks + dagStats.red_blocks)) * 100).toFixed(1)}%`
    : '—'
  const tps = stats.data?.tps != null ? stats.data.tps.toFixed(2) : '—'

  return (
    <div className="space-y-8">
      {/* Hero */}
      <div className="text-center space-y-2 py-4">
        <h1 className="text-3xl font-bold">
          Iron<span className="text-brand-orange">DAG</span> Explorer
        </h1>
        <p className="text-brand-muted">Post-Quantum BraidCore BlockDAG · Testnet · Chain ID 11567</p>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          label="Block Height"
          value={live.data?.height.toLocaleString() ?? '—'}
          icon={<IconBlock className="w-4 h-4" />}
          accent
        />
        <StatCard
          label="Peers"
          value={stats.data?.peers ?? '—'}
          icon={<IconNetwork className="w-4 h-4" />}
        />
        <StatCard
          label="DAG Health"
          value={health}
          sub={`${dagStats?.blue_blocks ?? '—'} blue / ${dagStats?.red_blocks ?? '—'} red`}
          icon={<IconDag className="w-4 h-4" />}
        />
        <StatCard
          label="TPS"
          value={tps}
          sub={`${dagStats?.total_transactions?.toLocaleString() ?? '—'} total txs`}
          icon={<IconZap className="w-4 h-4" />}
        />
      </div>

      {/* Stream pills */}
      <div className="grid grid-cols-2 gap-4">
        {[
          { label: 'Stream A · Blake3 PoW', data: live.data?.streamA, cls: 'stream-a' },
          { label: 'Stream B · B3MemHash PoW', data: live.data?.streamB, cls: 'stream-b' },
        ].map(({ label, data, cls }) => (
          <div key={label} className="card space-y-2">
            <div className="flex items-center justify-between">
              <span className={`text-xs px-2 py-0.5 rounded font-semibold ${cls}`}>{label}</span>
              <span className="text-xs text-brand-muted">{data?.length ?? 0} recent</span>
            </div>
            {data?.slice(0, 3).map(b => (
              <div key={b.hash} className="flex items-center gap-2 text-sm row-enter">
                <Link to={`/block/${b.hash}`} className="text-brand-orange hover:text-orange-400 font-mono">
                  #{hexToDecimal(b.number)}
                </Link>
                <span className="text-brand-muted text-xs">{b.transactionCount ?? 0} txs</span>
              </div>
            ))}
            {!data && <p className="text-xs text-brand-muted">Loading…</p>}
          </div>
        ))}
      </div>

      {/* Recent blocks + txs */}
      <div className="grid lg:grid-cols-2 gap-6">
        {/* Blocks */}
        <div className="card space-y-1">
          <div className="flex items-center justify-between mb-3">
            <h2 className="font-semibold text-white">Latest Blocks</h2>
            <Link to="/blocks" className="btn-ghost text-xs">View all →</Link>
          </div>
          {live.isPending && <Skeleton rows={8} />}
          {latest?.slice(0, 10).map(b => <BlockRow key={b.hash} block={b} />)}
        </div>

        {/* Transactions */}
        <div className="card space-y-1">
          <div className="flex items-center justify-between mb-3">
            <h2 className="font-semibold text-white">Latest Transactions</h2>
          </div>
          {live.isPending && <Skeleton rows={8} />}
          {recentTxs.length === 0 && !live.isPending && (
            <p className="text-sm text-brand-muted py-4 text-center">No transactions yet</p>
          )}
          {recentTxs.map(tx => <TxRow key={tx.hash} tx={tx} />)}
        </div>
      </div>
    </div>
  )
}

function Skeleton({ rows }: { rows: number }) {
  return (
    <div className="space-y-3 animate-pulse">
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="h-10 bg-brand-border/40 rounded" />
      ))}
    </div>
  )
}

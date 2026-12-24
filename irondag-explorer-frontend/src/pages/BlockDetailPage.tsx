import { useParams, Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { getBlockByHash, getBlockByNumber } from '@/lib/rpc'
import { HashBadge } from '@/components/HashBadge'
import { TxRow } from '@/components/TxRow'
import { parentsOf } from '@/components/dag/data'
import { LoadError } from '@/components/ui/EmptyState'
import { hexToDecimal, isHash, timeAgo, formatTimestamp, streamLabel, streamClass } from '@/lib/utils'
import type { HexString } from '@/lib/types'

export function BlockDetailPage() {
  const { id } = useParams<{ id: string }>()

  const blockQ = useQuery({
    queryKey: ['block', id],
    queryFn: () => {
      if (!id) return null
      if (isHash(id)) return getBlockByHash(id)
      return /^\d+$/.test(id) ? getBlockByNumber(parseInt(id, 10)) : null
    },
    enabled: !!id,
  })

  const block = blockQ.data

  if (blockQ.isPending) return <LoadingState />
  if (blockQ.isError && !block) return <LoadError what="this block" onRetry={() => void blockQ.refetch()} />
  if (!block) return (
    <div className="card text-center py-16 space-y-3">
      <p className="text-xl text-gray-400">Block not found</p>
      <Link to="/blocks" className="btn-ghost inline-block">← Back to blocks</Link>
    </div>
  )

  const num = hexToDecimal(block.number)
  const ts  = hexToDecimal(block.timestamp)
  const gasUsed = hexToDecimal(block.gasUsed)
  const gasLimit = hexToDecimal(block.gasLimit)
  const stream = block.streamType ?? block.stream
  // The node always lists a block's transactions as hashes (RPC_API_REFERENCE.md), whatever
  // fullTxs asks for. Full objects are still shown if a node ever sends them.
  const txs = block.transactions ?? []
  const parents = parentsOf(block)

  const rows: [string, React.ReactNode][] = [
    ['Block Height', <span className="text-white font-semibold">#{num}</span>],
    ['Stream', <span className={`text-xs px-2 py-0.5 rounded font-semibold ${streamClass(stream)}`}>{streamLabel(stream) === '?' ? 'Unknown' : `Stream ${streamLabel(stream)}`}</span>],
    ['Timestamp', <span className="text-white">{formatTimestamp(ts)} <span className="text-brand-muted">({timeAgo(ts)})</span></span>],
    ['Hash', <HashBadge hash={block.hash} copyable />],
    [parents.length > 1 ? `Parents (${parents.length})` : 'Parent', parents.length === 0
      ? 'None (genesis)'
      : <div className="flex flex-wrap gap-x-4 gap-y-1">
          {parents.map(p => <HashBadge key={p} hash={p} type="block" />)}
        </div>
    ],
    ['Miner', <HashBadge hash={block.miner} type="address" chars={20} />],
    ['Difficulty', BigInt(block.difficulty).toLocaleString()],
    ['Nonce', block.nonce],
    ['Gas Used', `${gasUsed.toLocaleString()} / ${gasLimit.toLocaleString()}`],
    ['Transactions', `${txs.length}`],
  ]

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-4">
        <Link to="/blocks" className="btn-ghost text-sm">← Blocks</Link>
        <h1 className="text-2xl font-bold">Block <span className="text-brand-orange">#{num}</span></h1>
      </div>

      {/* Detail table */}
      <div className="card divide-y divide-brand-border">
        {rows.map(([label, value]) => (
          <div key={label} className="flex items-start gap-4 py-3 first:pt-0 last:pb-0">
            <span className="label w-36 shrink-0 pt-0.5">{label}</span>
            <div className="flex-1 min-w-0 text-sm">{value}</div>
          </div>
        ))}
      </div>

      {/* Transactions */}
      {txs.length > 0 && (
        <div className="card space-y-1">
          <h2 className="font-semibold text-white mb-3">
            Transactions <span className="text-brand-muted font-normal">({txs.length})</span>
          </h2>
          <ul>
            {txs.map(tx => typeof tx === 'string'
              ? <TxHashRow key={tx} hash={tx} />
              : <TxRow key={tx.hash} tx={tx} />)}
          </ul>
        </div>
      )}
    </div>
  )
}

function TxHashRow({ hash }: { hash: HexString }) {
  return (
    <li className="flex items-center gap-3 min-h-9 py-1.5 px-2 rounded-md border-b border-brand-border/60 last:border-0 hover:bg-white/[0.025] transition-colors">
      <HashBadge hash={hash} type="tx" chars={8} className="!text-xs" />
    </li>
  )
}

function LoadingState() {
  return (
    <div className="space-y-6 animate-pulse">
      <div className="h-8 w-48 bg-brand-border/40 rounded" />
      <div className="card space-y-4">
        {Array.from({ length: 10 }).map((_, i) => (
          <div key={i} className="h-8 bg-brand-border/40 rounded" />
        ))}
      </div>
    </div>
  )
}

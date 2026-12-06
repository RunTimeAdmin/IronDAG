import { shortHash } from '@/lib/utils'
import { STREAM_COLOR, STREAM_NAME, type DagNode } from './types'

export function DagTooltip({ node }: { node: DagNode }) {
  return (
    <div className="min-w-[200px] rounded-lg border border-brand-border bg-brand-raised/95 backdrop-blur px-3 py-2 shadow-pop text-xs">
      <div className="flex items-center justify-between gap-4">
        <span className="font-mono text-sm text-white tnum">#{node.number.toLocaleString()}</span>
        <span className="font-mono text-[11px]" style={{ color: STREAM_COLOR[node.stream] }}>
          Stream {node.stream} · {STREAM_NAME[node.stream]}
        </span>
      </div>
      <p className="font-mono text-brand-muted mt-1">{shortHash(node.hash, 10)}</p>
      <dl className="mt-1.5 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-gray-300">
        <dt className="text-brand-muted">Parents</dt>
        <dd className="tnum">{node.parents.length}{node.parents.length > 1 ? ' (merge)' : ''}{node.sub > 0 ? ' · competing' : ''}</dd>
        <dt className="text-brand-muted">Transactions</dt>
        <dd className="tnum">{node.txCount}</dd>
        <dt className="text-brand-muted">Time</dt>
        <dd className="tnum">{node.timestamp ? new Date(node.timestamp * 1000).toLocaleTimeString() : '—'}</dd>
      </dl>
    </div>
  )
}

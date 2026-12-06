import { useMemo } from 'react'
import { Link } from 'react-router-dom'
import { StreamBadge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { HashBadge } from '@/components/HashBadge'
import { useNow } from '@/lib/useNow'
import { formatTimestamp, shortHash, timeAgo } from '@/lib/utils'
import type { DagLayout, DagNode } from './types'

interface Props {
  node: DagNode
  layout: DagLayout
  onSelect: (hash: string | null) => void
}

/** Side panel on wide screens, bottom sheet on phones. Escape closes it (handled by the page). */
export function DagDetailPanel({ node, layout, onSelect }: Props) {
  const now = useNow()
  const children = useMemo(() => {
    const me = layout.byHash.get(node.hash)
    return layout.edges.filter(e => e.from === me).map(e => layout.nodes[e.to])
  }, [layout, node.hash])

  const ref = (hash: string) => {
    const inView = layout.byHash.has(hash)
    return (
      <li key={hash} className="flex items-center justify-between gap-2">
        {inView ? (
          <button type="button" className="hash text-xs text-left" onClick={() => onSelect(hash)}>
            #{layout.nodes[layout.byHash.get(hash)!].number} · {shortHash(hash, 6)}
          </button>
        ) : (
          <Link to={`/block/${hash}`} className="hash text-xs">{shortHash(hash, 8)}</Link>
        )}
        {!inView && <span className="text-[10px] text-brand-muted">outside window</span>}
      </li>
    )
  }

  return (
    <aside
      aria-labelledby="dag-detail-title"
      className="z-30 bg-brand-raised/95 backdrop-blur-md border border-brand-border shadow-pop animate-sheet
                 fixed inset-x-0 bottom-0 max-h-[62vh] rounded-t-2xl overflow-y-auto
                 sm:absolute sm:inset-x-auto sm:right-3 sm:top-3 sm:bottom-auto sm:w-80 sm:max-h-[calc(100%-1.5rem)] sm:rounded-xl"
    >
      <div className="sm:hidden mx-auto mt-2 h-1 w-10 rounded-full bg-brand-border" aria-hidden />
      <header className="flex items-center justify-between gap-2 px-4 pt-3 pb-2">
        <div className="flex items-center gap-2">
          <h2 id="dag-detail-title" className="font-mono text-lg text-white tnum">#{node.number.toLocaleString()}</h2>
          <StreamBadge stream={node.stream} long />
          {node.sub > 0 && <span className="text-[11px] text-amber-300">competing</span>}
        </div>
        <Button size="icon" variant="subtle" aria-label="Close details (Escape)" onClick={() => onSelect(null)}>✕</Button>
      </header>
      <dl className="px-4 pb-4 space-y-3 text-sm">
        <div>
          <dt className="label mb-1">Hash</dt>
          <dd><HashBadge hash={node.hash} chars={12} className="text-xs" /></dd>
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div>
            <dt className="label mb-1">Time</dt>
            <dd className="tnum text-gray-200" title={formatTimestamp(node.timestamp)}>{timeAgo(node.timestamp, now)}</dd>
          </div>
          <div>
            <dt className="label mb-1">Transactions</dt>
            <dd className="tnum text-gray-200">{node.txCount}</dd>
          </div>
        </div>
        <div>
          <dt className="label mb-1">Miner</dt>
          <dd>{node.miner ? <HashBadge hash={node.miner} type="address" chars={8} className="text-xs" /> : '—'}</dd>
        </div>
        <div>
          <dt className="label mb-1">Parents · {node.parents.length}{node.parents.length > 1 ? ' (merge)' : ''}</dt>
          <dd><ul className="space-y-1">{node.parents.map(ref)}</ul></dd>
        </div>
        {children.length > 0 && (
          <div>
            <dt className="label mb-1">Children in view · {children.length}</dt>
            <dd><ul className="space-y-1">{children.map(c => ref(c.hash))}</ul></dd>
          </div>
        )}
      </dl>
      <div className="px-4 pb-4">
        <Link to={`/block/${node.hash}`} className="btn-primary w-full inline-flex justify-center text-sm">Open full block</Link>
      </div>
    </aside>
  )
}

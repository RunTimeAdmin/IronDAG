import { Link } from 'react-router-dom'
import { StreamBadge } from '@/components/ui/Badge'
import { useNow } from '@/lib/useNow'
import { shortHash, timeAgo } from '@/lib/utils'
import type { DagLayout } from './types'

/** The same blocks as the graph, as a table that screen readers and keyboards can use. */
export function DagListView({ layout, onLocate }: { layout: DagLayout; onLocate: (hash: string) => void }) {
  const now = useNow()
  const rows = [...layout.nodes].reverse()
  return (
    <div className="absolute inset-0 overflow-auto">
      <table className="w-full text-sm">
        <caption className="sr-only">Blocks in the DAG window, newest first</caption>
        <thead className="sticky top-0 bg-brand-card text-left">
          <tr className="border-b border-brand-border">
            {['Block', 'Stream', 'Hash', 'Parents', 'Txs', 'Age', ''].map((h, i) => (
              <th key={i} scope="col" className={`label font-normal px-3 py-2 ${i >= 3 && i <= 4 ? 'text-right' : ''} ${i === 2 || i === 3 ? 'hidden sm:table-cell' : ''}`}>
                {h || <span className="sr-only">Actions</span>}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map(n => (
            <tr key={n.hash} className="border-b border-brand-border/60 hover:bg-white/[0.02]">
              <td className="px-3 py-1.5 font-mono tnum">
                <Link to={`/block/${n.hash}`} className="text-brand-orange hover:text-[#FF8A3D]">#{n.number}</Link>
                {n.sub > 0 && <span className="ml-1.5 text-[10px] text-amber-300">competing</span>}
              </td>
              <td className="px-3 py-1.5"><StreamBadge stream={n.stream} /></td>
              <td className="px-3 py-1.5 font-mono text-xs text-gray-400 hidden sm:table-cell">{shortHash(n.hash, 8)}</td>
              <td className="px-3 py-1.5 text-right tnum text-gray-300 hidden sm:table-cell">
                {n.parents.length}{n.parents.length > 1 && <span className="text-brand-muted"> merge</span>}
              </td>
              <td className="px-3 py-1.5 text-right tnum text-gray-300">{n.txCount}</td>
              <td className="px-3 py-1.5 tnum text-brand-muted whitespace-nowrap">{timeAgo(n.timestamp, now)}</td>
              <td className="px-3 py-1.5 text-right">
                <button type="button" className="text-xs text-gray-300 hover:text-white underline-offset-2 hover:underline" onClick={() => onLocate(n.hash)}>
                  Show in graph<span className="sr-only"> block {n.number}</span>
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

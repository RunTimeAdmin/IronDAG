import { Link } from 'react-router-dom'
import type { RpcBlock } from '@/lib/types'
import { hexToDecimal, timeAgo } from '@/lib/utils'
import { StreamBadge } from './ui/Badge'
import { HashBadge } from './HashBadge'
import { useNow } from '@/lib/useNow'

interface Props {
  block: RpcBlock
}

export function BlockRow({ block }: Props) {
  const num = hexToDecimal(block.number)
  const ts = hexToDecimal(block.timestamp)
  const txCount = block.transactionCount ?? (Array.isArray(block.transactions) ? block.transactions.length : 0)
  const now = useNow()

  return (
    <li className="flex items-center gap-3 h-9 px-2 rounded-md border-b border-brand-border/60 last:border-0 hover:bg-white/[0.025] transition-colors animate-row-in">
      <StreamBadge stream={block.streamType ?? block.stream} />
      <Link to={`/block/${block.hash}`} className="font-mono text-sm text-brand-orange hover:text-[#FF8A3D] w-16 shrink-0 tnum">
        #{num}
      </Link>
      <div className="flex-1 min-w-0 truncate">
        <HashBadge hash={block.hash} type="block" chars={8} className="!text-xs" />
      </div>
      <span className="text-xs text-gray-400 w-12 text-right shrink-0 tnum">
        {txCount} tx{txCount !== 1 ? 's' : ''}
      </span>
      <span className="text-xs text-brand-muted w-16 text-right shrink-0 tnum">{ts > 0 ? timeAgo(ts, now) : '—'}</span>
    </li>
  )
}

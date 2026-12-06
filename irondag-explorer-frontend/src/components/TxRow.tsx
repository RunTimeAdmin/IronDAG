import type { RpcTransaction } from '@/lib/types'
import { formatIdag, hexToDecimal } from '@/lib/utils'
import { HashBadge } from './HashBadge'

interface Props {
  tx: RpcTransaction
}

export function TxRow({ tx }: Props) {
  const value = BigInt(tx.value ?? '0x0')
  const blockNum = tx.blockNumber ? hexToDecimal(tx.blockNumber) : null

  return (
    <li className="flex items-center gap-3 min-h-9 py-1.5 px-2 rounded-md border-b border-brand-border/60 last:border-0 hover:bg-white/[0.025] transition-colors">
      <div className="flex-1 min-w-0">
        <HashBadge hash={tx.hash} type="tx" chars={8} className="!text-xs" />
        {blockNum !== null && <span className="ml-2 text-[11px] text-brand-muted tnum">#{blockNum}</span>}
      </div>
      <div className="text-xs text-gray-400 shrink-0 hidden sm:flex items-center gap-1">
        <HashBadge hash={tx.from} type="address" chars={4} className="!text-xs !text-gray-300" />
        <span className="text-brand-faint" aria-label="to">→</span>
        {tx.to ? (
          <HashBadge hash={tx.to} type="address" chars={4} className="!text-xs !text-gray-300" />
        ) : (
          <span className="text-emerald-300">contract</span>
        )}
      </div>
      <span className="text-xs font-mono text-right w-28 shrink-0 tnum">
        {value > 0n ? formatIdag(value, 3) : <span className="text-brand-muted">0</span>}
      </span>
    </li>
  )
}

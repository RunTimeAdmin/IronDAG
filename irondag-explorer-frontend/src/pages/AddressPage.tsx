import { useParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { getAddressTransactions, getBalance, getNonce } from '@/lib/rpc'
import { HashBadge } from '@/components/HashBadge'
import { IconCopy } from '@/components/icons'
import { LoadError } from '@/components/ui/EmptyState'
import type { AddressTransaction } from '@/lib/types'
import { addressTxKind, copyToClipboard, formatIdag, hexToDecimal, isAddress, timeAgo } from '@/lib/utils'

const HISTORY_LIMIT = 50

export function AddressPage() {
  const { address } = useParams<{ address: string }>()

  const valid = isAddress(address ?? '')

  const balanceQ = useQuery({
    queryKey: ['balance', address],
    queryFn: () => getBalance(address!),
    enabled: valid,
    refetchInterval: 15_000,
  })

  const nonceQ = useQuery({
    queryKey: ['nonce', address],
    queryFn: () => getNonce(address!),
    enabled: valid,
    refetchInterval: 15_000,
  })

  const historyQ = useQuery({
    queryKey: ['addressTransactions', address],
    queryFn: () => getAddressTransactions(address!, HISTORY_LIMIT),
    enabled: valid,
    refetchInterval: 15_000,
  })
  const history = historyQ.data

  if (!address) return null
  if (!valid) return (
    <div className="card text-center py-16">
      <p className="text-xl text-gray-400">Not an address</p>
      <p className="mt-3 text-sm text-brand-muted">An address is 0x and 40 hex characters.</p>
    </div>
  )

  const failed = <span className="text-red-300">Could not load: the node did not answer.</span>

  const rows: [string, React.ReactNode][] = [
    ['Address', (
      <span className="flex items-center gap-2">
        <span className="font-mono text-white break-all">{address}</span>
        <button
          onClick={() => copyToClipboard(address)}
          className="text-brand-muted hover:text-white transition-colors shrink-0"
          title="Copy address"
        >
          <IconCopy />
        </button>
      </span>
    )],
    ['Balance', balanceQ.isPending
      ? <span className="animate-pulse bg-brand-border/40 h-5 w-32 rounded inline-block" />
      : balanceQ.data === undefined ? failed
      : <span className="text-white font-semibold">{formatIdag(balanceQ.data)}</span>
    ],
    ['Nonce', nonceQ.isPending
      ? <span className="animate-pulse bg-brand-border/40 h-5 w-16 rounded inline-block" />
      : nonceQ.data === undefined ? failed
      : <span className="text-white">{nonceQ.data}</span>
    ],
  ]

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-4">
        <h1 className="text-2xl font-bold">Address</h1>
        <HashBadge hash={address} chars={12} className="text-base" />
      </div>

      <div className="card divide-y divide-brand-border">
        {rows.map(([label, value]) => (
          <div key={label} className="flex items-start gap-4 py-3 first:pt-0 last:pb-0">
            <span className="label w-24 shrink-0 pt-0.5">{label}</span>
            <div className="flex-1 min-w-0 text-sm">{value}</div>
          </div>
        ))}
      </div>

      {history === undefined && historyQ.isError
        ? <LoadError what="this address's transactions" onRetry={() => void historyQ.refetch()} />
        : <div className="card space-y-1">
            <h2 className="font-semibold text-white mb-3">
              Transactions
              {history !== undefined && history.length >= HISTORY_LIMIT &&
                <span className="text-brand-muted font-normal text-sm"> (newest {HISTORY_LIMIT})</span>}
            </h2>
            {history === undefined
              ? <div className="animate-pulse bg-brand-border/40 h-24 rounded" />
              : history.length === 0
                ? <p className="text-sm text-brand-muted">None yet. Mining rewards aren't transactions, so they aren't listed.</p>
                : <ul>{history.map(tx => <HistoryRow key={tx.hash} tx={tx} />)}</ul>}
          </div>}
    </div>
  )
}

function HistoryRow({ tx }: { tx: AddressTransaction }) {
  const kind = addressTxKind(tx)
  const color =
    kind === 'Received' ? 'text-emerald-300' :
    kind === 'Failed'   ? 'text-red-300' :
                          'text-gray-300'
  const incoming = tx.direction === 'incoming'
  return (
    <li className="flex flex-wrap sm:flex-nowrap items-center gap-x-3 min-h-9 py-1.5 px-2 rounded-md border-b border-brand-border/60 last:border-0 hover:bg-white/[0.025] transition-colors text-xs">
      <span className={`w-16 shrink-0 ${color}`}>{kind}</span>
      {/* On a phone the hash gets its own line, under the amount. */}
      <div className="order-last basis-full sm:order-none sm:basis-0 sm:flex-1 min-w-0">
        <HashBadge hash={tx.hash} type="tx" chars={8} className="!text-xs" />
        <span className="ml-2 text-[11px] text-brand-muted tnum">#{hexToDecimal(tx.block_number)}</span>
      </div>
      <div className="text-brand-muted shrink-0 hidden sm:flex items-center gap-1">
        {incoming ? 'from' : 'to'}
        <HashBadge hash={incoming ? tx.from : tx.to} type="address" chars={4} className="!text-xs !text-gray-300" />
      </div>
      <span className="font-mono text-right ml-auto min-w-28 shrink-0 tnum">{formatIdag(BigInt(tx.value), 3)}</span>
      <span className="text-right w-16 shrink-0 text-brand-muted tnum hidden sm:block">{timeAgo(hexToDecimal(tx.timestamp))}</span>
    </li>
  )
}

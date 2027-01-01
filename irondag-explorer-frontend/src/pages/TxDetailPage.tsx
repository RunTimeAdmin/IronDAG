import { useParams, Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { getTransactionByHash, getTransactionReceipt } from '@/lib/rpc'
import { HashBadge } from '@/components/HashBadge'
import { LoadError } from '@/components/ui/EmptyState'
import { formatGwei, formatIdag, hexToDecimal, isHash } from '@/lib/utils'

// The node answers null until a transaction is in a block, so ask again until it is.
const untilFound = (q: { state: { data?: unknown } }) => (q.state.data === null ? 5_000 : false)

export function TxDetailPage() {
  const { hash } = useParams<{ hash: string }>()
  const validHash = isHash(hash ?? '')

  const txQ = useQuery({
    queryKey: ['tx', hash],
    queryFn: () => getTransactionByHash(hash!),
    enabled: validHash,
    refetchInterval: untilFound,
  })

  const receiptQ = useQuery({
    queryKey: ['receipt', hash],
    queryFn: () => getTransactionReceipt(hash!),
    enabled: validHash,
    refetchInterval: untilFound,
  })

  const tx = txQ.data
  const receipt = receiptQ.data

  if (!validHash) return (
    <div className="card text-center py-16 space-y-3">
      <p className="text-xl text-gray-400">Transaction not found</p>
      <p className="text-sm text-brand-muted">This isn't a transaction hash: one is 0x and 64 hex digits.</p>
    </div>
  )
  if (txQ.isPending) return <Loading />
  if (txQ.isError && !tx) return <LoadError what="this transaction" onRetry={() => void txQ.refetch()} />
  if (!tx) return (
    <div className="card text-center py-16 space-y-3">
      <p className="text-xl text-gray-400">Transaction not found</p>
      <p className="text-sm text-brand-muted">If it was just sent, it shows here once it is in a block. Otherwise, check the hash.</p>
    </div>
  )

  const value = BigInt(tx.value ?? '0x0')
  const gasPrice = BigInt(tx.gasPrice ?? '0x0')
  const gas = hexToDecimal(tx.gas)
  const nonce = hexToDecimal(tx.nonce)
  const blockNum = tx.blockNumber ? hexToDecimal(tx.blockNumber) : null
  // An older node sends the block hash only in the receipt. Until the receipt
  // loads, the link goes by number, which opens the first block at that height.
  const blockHash = typeof receipt?.blockHash === 'string' ? receipt.blockHash : tx.blockHash
  const blockLink = blockHash ? `/block/${blockHash}` : `/block/${blockNum}`
  const status = receipt
    ? (receipt.status === '0x1' ? 'Success' : 'Failed')
    : receiptQ.isSuccess ? 'Pending' : receiptQ.isError ? 'Could not load' : 'Loading…'

  const rows: [string, React.ReactNode][] = [
    ['Status', <StatusBadge status={status} />],
    ['Hash', <HashBadge hash={tx.hash} copyable />],
    ...(blockNum !== null ? [['Block', <Link to={blockLink} className="text-brand-orange hover:text-orange-400 font-semibold">#{blockNum}</Link>] as [string, React.ReactNode]] : []),
    ['From', <HashBadge hash={tx.from} type="address" chars={20} />],
    ['To', tx.to
      ? <HashBadge hash={tx.to} type="address" chars={20} />
      : <span className="text-emerald-400 text-sm">Contract Creation</span>
    ],
    ['Value', formatIdag(value, 18)],
    ['Gas Limit', gas.toLocaleString()],
    ['Gas Price', formatGwei(gasPrice)],
    ['Nonce', nonce.toString()],
    ['Input Data', tx.input && tx.input !== '0x'
      ? <details className="text-xs"><summary className="cursor-pointer text-brand-muted">{((tx.input.length - 2) / 2).toLocaleString()} bytes</summary><p className="font-mono mt-2 break-all text-gray-400">{tx.input}</p></details>
      : <span className="text-brand-muted">—</span>
    ],
  ]

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-4">
        <h1 className="text-2xl font-bold">Transaction</h1>
      </div>
      <div className="card divide-y divide-brand-border">
        {rows.map(([label, value]) => (
          <div key={label} className="flex items-start gap-4 py-3 first:pt-0 last:pb-0">
            <span className="label w-28 shrink-0 pt-0.5">{label}</span>
            <div className="flex-1 min-w-0 text-sm">{value}</div>
          </div>
        ))}
      </div>
    </div>
  )
}

function StatusBadge({ status }: { status: string }) {
  const cls =
    status === 'Success' ? 'bg-emerald-900/40 text-emerald-300 border-emerald-700/50' :
    status === 'Failed'  ? 'bg-red-900/40 text-red-300 border-red-700/50' :
                           'bg-yellow-900/40 text-yellow-300 border-yellow-700/50'
  return (
    <span className={`text-xs font-semibold px-2 py-0.5 rounded border ${cls}`}>
      {status}
    </span>
  )
}

function Loading() {
  return (
    <div className="card animate-pulse space-y-4">
      {Array.from({ length: 8 }).map((_, i) => (
        <div key={i} className="h-8 bg-brand-border/40 rounded" />
      ))}
    </div>
  )
}

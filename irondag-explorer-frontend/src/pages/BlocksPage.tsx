import { useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { getBlockNumber, getBlocksByNumbers } from '@/lib/rpc'
import { BlockRow } from '@/components/BlockRow'
import { LoadError } from '@/components/ui/EmptyState'
import { useShareHead } from '@/lib/queries'

const PAGE_SIZE = 25

export function BlocksPage() {
  const [page, setPage] = useState(0)
  const tipQ = useQuery({ queryKey: ['blockNumber'], queryFn: ({ signal }) => getBlockNumber(signal), refetchInterval: 8_000 })
  useShareHead(tipQ.data, tipQ.dataUpdatedAt)
  const tip = tipQ.data ?? 0

  const startBlock = Math.max(0, tip - page * PAGE_SIZE)
  const endBlock   = Math.max(0, tip - page * PAGE_SIZE - PAGE_SIZE + 1)

  const blocksQ = useQuery({
    queryKey: ['blockPage', tip, page],
    queryFn: () => {
      const nums: number[] = []
      for (let n = startBlock; n >= endBlock; n--) nums.push(n)
      return getBlocksByNumbers(nums)
    },
    enabled: tip > 0,
    // Keep the current rows on screen while the next set loads.
    placeholderData: keepPreviousData,
  })

  const failed = (tipQ.isError && tipQ.data == null) || (blocksQ.isError && !blocksQ.data)

  const totalPages = Math.ceil((tip + 1) / PAGE_SIZE)

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold">Blocks</h1>
          <p className="text-brand-muted text-sm mt-1">
            {tip > 0 ? `${(tip + 1).toLocaleString()} blocks total` : failed ? 'The node did not answer' : 'Loading…'}
          </p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={() => setPage(p => Math.max(0, p - 1))}
            disabled={page === 0}
            className="btn-ghost"
          >
            ← Newer
          </button>
          <span className="flex items-center text-sm text-brand-muted px-2">
            {page + 1} / {totalPages || '—'}
          </span>
          <button
            onClick={() => setPage(p => p + 1)}
            disabled={page >= totalPages - 1}
            className="btn-ghost"
          >
            Older →
          </button>
        </div>
      </div>

      {failed && <LoadError what="the blocks" onRetry={() => void (tipQ.data == null ? tipQ : blocksQ).refetch()} />}

      {!failed && <div className="card">
        <div className="flex items-center gap-3 px-2 pb-3 mb-1 border-b border-brand-border
                        text-xs text-brand-muted" aria-hidden>
          <span className="w-5">Str</span>
          <span className="w-16">Height</span>
          <span className="flex-1">Hash</span>
          <span className="w-12 text-right">Txs</span>
          <span className="w-16 text-right">Age</span>
        </div>
        {blocksQ.isPending && (
          <div className="space-y-3 animate-pulse pt-2">
            {Array.from({ length: PAGE_SIZE }).map((_, i) => (
              <div key={i} className="h-10 bg-brand-border/40 rounded" />
            ))}
          </div>
        )}
        {blocksQ.data && <ul>{blocksQ.data.map(b => <BlockRow key={b.hash} block={b} />)}</ul>}
      </div>}
    </div>
  )
}

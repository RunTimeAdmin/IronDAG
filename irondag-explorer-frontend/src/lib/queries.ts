import { useEffect } from 'react'
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query'
import { getBlockNumber, getNetworkStats } from './rpc'

const HEAD_KEY = ['head']
/** When a page last handed the header a height it fetched itself. */
let sharedAt = 0

/** Tip height for the header and footer status. One small call every 8 s, skipped
 *  while the page on screen is passing on the height it fetches anyway. */
export function useChainHead() {
  const qc = useQueryClient()
  return useQuery({
    queryKey: HEAD_KEY,
    queryFn: ({ signal }) => {
      const cached = qc.getQueryData<number>(HEAD_KEY)
      // A shared height counts as current for 6 s; pages that share poll every 4 to 5 s.
      if (cached != null && Date.now() - sharedAt < 6_000) return cached
      return getBlockNumber(signal)
    },
    refetchInterval: 8_000,
    staleTime: 6_000,
    placeholderData: keepPreviousData,
  })
}

/** Pages that fetch the tip height anyway pass it to the header, so both show the same block. */
export function useShareHead(height: number | null | undefined, updatedAt: number) {
  const qc = useQueryClient()
  useEffect(() => {
    if (height == null) return
    sharedAt = Date.now()
    qc.setQueryData(HEAD_KEY, height)
  }, [qc, height, updatedAt])
}

/** Peers, DAG stats and TPS in one request, shared by every page that shows them. */
export function useNetworkStats() {
  return useQuery({
    queryKey: ['networkStats'],
    queryFn: ({ signal }) => getNetworkStats(10, signal),
    refetchInterval: 15_000,
    staleTime: 10_000,
    placeholderData: keepPreviousData,
  })
}

export type LinkState = 'live' | 'connecting' | 'down'

/** Whether the node answers: live once it has, down after a failed poll with no fresh data. */
export function linkState(q: { isError: boolean; isPending: boolean; failureCount: number }): LinkState {
  if (q.isPending) return q.failureCount > 0 ? 'down' : 'connecting'
  if (q.isError) return 'down'
  return 'live'
}

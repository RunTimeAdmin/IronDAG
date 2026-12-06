import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { getBlockNumber, getNetworkStats } from './rpc'

/** Tip height for the header and footer status. One small call every 8 s. */
export function useChainHead() {
  return useQuery({
    queryKey: ['head'],
    queryFn: ({ signal }) => getBlockNumber(signal),
    refetchInterval: 8_000,
    staleTime: 6_000,
    placeholderData: keepPreviousData,
  })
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

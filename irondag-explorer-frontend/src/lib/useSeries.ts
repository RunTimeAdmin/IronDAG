import { useEffect, useState } from 'react'

/** The last `size` distinct samples of a polled value, oldest first, for a sparkline. */
export function useSeries(value: number | null | undefined, stamp: number, size = 24): number[] {
  const [series, setSeries] = useState<number[]>([])
  useEffect(() => {
    if (value == null || !Number.isFinite(value)) return
    setSeries(prev => [...prev, value].slice(-size))
    // One sample per poll: `stamp` is the query's dataUpdatedAt.
  }, [stamp])
  return series
}

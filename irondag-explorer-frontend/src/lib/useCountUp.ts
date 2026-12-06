import { useEffect, useRef, useState } from 'react'

export const prefersReducedMotion = () =>
  typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches

/**
 * Eases a number from its previous value to `target` over `ms`. The first value
 * shows at once (no counting up from zero on load), and reduced motion skips it.
 */
export function useCountUp(target: number | null, ms = 600): number | null {
  const [shown, setShown] = useState(target)
  const from = useRef(target)

  useEffect(() => {
    if (target === null) return
    const start = from.current
    from.current = target
    if (start === null || start === target || prefersReducedMotion()) {
      setShown(target)
      return
    }
    const t0 = performance.now()
    let raf = 0
    const tick = (t: number) => {
      const k = Math.min(1, (t - t0) / ms)
      const eased = 1 - Math.pow(1 - k, 3)
      setShown(Math.round(start + (target - start) * eased))
      if (k < 1) raf = requestAnimationFrame(tick)
    }
    raf = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(raf)
  }, [target, ms])

  return shown
}

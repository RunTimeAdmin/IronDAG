import { useEffect, useMemo, useRef } from 'react'
import { useReducedMotion } from '@/lib/useReducedMotion'
import type { RpcBlock } from '@/lib/types'
import { ease, homeCamera, TIP_MARGIN, tipX } from './camera'
import { normalize } from './data'
import { layoutDag } from './layout'
import { drawScene, PULSE_MS, type RenderCache } from './renderer'
import { GEOM, type Camera, type DagLayout } from './types'

/**
 * The newest blocks as a strip of the DAG for the home page: no controls, it slides
 * left as blocks arrive and pulses each new one. Same renderer as the DAG page.
 */
export function DagRibbon({ blocks }: { blocks: RpcBlock[] }) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const reduced = useReducedMotion()
  const layout = useMemo(() => layoutDag(blocks.map(normalize)), [blocks])

  const s = useRef({
    cam: null as Camera | null,
    target: null as Camera | null,
    w: 0, h: 0, dpr: 1, raf: 0, last: 0,
    seen: new Set<string>(),
    pulses: new Map<string, number>(),
    cache: {} as RenderCache,
    layout,
    reduced,
  }).current
  s.layout = layout
  s.reduced = reduced

  const frame = (t: number) => {
    s.raf = 0
    const dt = s.last ? Math.min(64, t - s.last) : 16
    s.last = t
    const ctx = canvasRef.current?.getContext('2d')
    if (!ctx || !s.w || !s.cam) return
    let moving = false
    if (s.target) {
      const r = ease(s.cam, s.target, dt)
      s.cam = r.cam
      if (r.done) s.target = null
      else moving = true
    }
    const animating = drawScene(ctx, {
      layout: s.layout, cam: s.cam, width: s.w, height: s.h, dpr: s.dpr,
      hover: -1, selected: -1, related: null, pulses: s.pulses, now: performance.now(), reduced: s.reduced,
    }, s.cache)
    if (moving || animating) request()
    else s.last = 0
  }
  const request = () => {
    if (!s.raf) s.raf = requestAnimationFrame(frame)
  }
  const fit = () => {
    if (!s.w || s.layout.nodes.length === 0) return
    const home = ribbonCamera(s.layout, s.w, s.h)
    if (!s.cam || s.reduced) {
      s.cam = home
      s.target = null
    } else s.target = home
    request()
  }

  useEffect(() => {
    const wrap = wrapRef.current!
    const ro = new ResizeObserver(([e]) => {
      s.w = Math.round(e.contentRect.width)
      s.h = Math.round(e.contentRect.height)
      s.dpr = Math.min(2, window.devicePixelRatio || 1)
      const c = canvasRef.current!
      c.width = Math.round(s.w * s.dpr)
      c.height = Math.round(s.h * s.dpr)
      s.cam = null
      fit()
    })
    ro.observe(wrap)
    return () => {
      ro.disconnect()
      cancelAnimationFrame(s.raf)
      s.raf = 0
    }
  }, [])

  // New blocks: pulse them (not on first load) and slide the view to the new tip.
  useEffect(() => {
    const now = performance.now()
    for (const [h, t] of s.pulses) if (now - t > PULSE_MS) s.pulses.delete(h)
    const first = s.seen.size === 0
    for (const n of layout.nodes) {
      if (!s.seen.has(n.hash) && !first) s.pulses.set(n.hash, now)
      s.seen.add(n.hash)
    }
    if (s.seen.size > 2000) s.seen = new Set(layout.nodes.map(n => n.hash))
    fit()
  }, [layout])

  useEffect(() => request(), [reduced])

  return (
    <div ref={wrapRef} className="absolute inset-0">
      <canvas ref={canvasRef} aria-hidden className="absolute inset-0 h-full w-full" />
    </div>
  )
}

/** The fitted camera, zoomed out on narrow screens to show about ten blocks, never so far
 *  that block numbers drop off (the renderer labels nodes 34 px and wider). */
function ribbonCamera(layout: DagLayout, w: number, h: number): Camera {
  const fit = homeCamera(layout, w, h)
  const k = Math.min(fit.k, Math.max(34 / GEOM.NODE_W, w / (10 * GEOM.COL)))
  return { k, x: tipX(layout) - (w - TIP_MARGIN) / k, y: layout.height / 2 - h / 2 / k }
}

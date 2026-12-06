import { forwardRef, useEffect, useImperativeHandle, useRef, useState, type PointerEvent as RPointerEvent } from 'react'
import { useReducedMotion } from '@/lib/useReducedMotion'
import { ease, followTip, homeCamera, toWorld, zoomAt } from './camera'
import { hitTest, lineage } from './layout'
import { drawMinimap, minimapTransform } from './minimap'
import { drawScene, PULSE_MS, type RenderCache } from './renderer'
import { DagTooltip } from './DagTooltip'
import type { Camera, DagLayout } from './types'

export interface DagCanvasHandle {
  zoomBy: (factor: number) => void
  reset: () => void
  /** Bring a node into view. */
  reveal: (hash: string) => void
}

interface Props {
  layout: DagLayout
  arrived: { seq: number; hashes: string[] }
  selected: string | null
  onSelect: (hash: string | null) => void
  follow: boolean
  onFollowChange: (follow: boolean) => void
  label: string
  /** Space the HUD covers at the top, in CSS pixels, kept clear when fitting. */
  topInset?: number
}

const MINI_W = 168
const MINI_H = 48

export const DagCanvas = forwardRef<DagCanvasHandle, Props>(function DagCanvas(props, ref) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const miniRef = useRef<HTMLCanvasElement>(null)
  const tipRef = useRef<HTMLDivElement>(null)
  const reduced = useReducedMotion()
  const [hover, setHover] = useState(-1)
  const p = useRef(props)
  p.current = props

  // Everything the frame loop touches lives here, outside React state.
  const s = useRef({
    cam: { x: 0, y: 0, k: 1 } as Camera,
    target: null as Camera | null,
    w: 0, h: 0, dpr: 1, raf: 0, last: 0,
    homed: false, hover: -1, selected: -1,
    related: null as Set<number> | null,
    pulses: new Map<string, number>(),
    cache: {} as RenderCache,
    pointers: new Map<number, { x: number; y: number }>(),
    drag: null as null | { x: number; y: number; cam: Camera; moved: boolean },
    pinch: null as null | { dist: number; cam: Camera; mx: number; my: number },
    reduced,
  }).current
  s.reduced = reduced

  const frame = (t: number) => {
    s.raf = 0
    const dt = s.last ? Math.min(64, t - s.last) : 16
    s.last = t
    let moving = false
    if (s.target) {
      const r = ease(s.cam, s.target, dt)
      s.cam = r.cam
      if (r.done) s.target = null
      else moving = true
    }
    const ctx = canvasRef.current?.getContext('2d')
    if (!ctx || s.w === 0) return
    const scene = {
      layout: p.current.layout, cam: s.cam, width: s.w, height: s.h, dpr: s.dpr,
      hover: s.hover, selected: s.selected, related: s.related, pulses: s.pulses, now: performance.now(), reduced: s.reduced,
    }
    const animating = drawScene(ctx, scene, s.cache)
    const mctx = miniRef.current?.getContext('2d')
    if (mctx) drawMinimap(mctx, scene, MINI_W, MINI_H, s.cache)
    if (moving || animating) request()
    else s.last = 0
  }
  const request = () => {
    if (!s.raf) s.raf = requestAnimationFrame(frame)
  }
  const current = () => s.target ?? s.cam
  const setCam = (cam: Camera, animate: boolean) => {
    if (animate && !s.reduced) s.target = cam
    else {
      s.cam = cam
      s.target = null
    }
    request()
  }
  const home = () => homeCamera(p.current.layout, s.w, s.h, p.current.topInset ?? 0)

  useImperativeHandle(ref, () => ({
    zoomBy: f => setCam(zoomAt(current(), f, s.w / 2, s.h / 2), true),
    reset: () => setCam(home(), true),
    reveal: hash => {
      const i = p.current.layout.byHash.get(hash)
      if (i === undefined) return
      const n = p.current.layout.nodes[i]
      const c = current()
      const sx = (n.x - c.x) * c.k
      const sy = (n.y - c.y) * c.k
      if (sx < 40 || sx > s.w - 40 || sy < 40 || sy > s.h - 40) {
        setCam({ ...c, x: n.x - s.w / 2 / c.k, y: n.y - s.h / 2 / c.k }, true)
      }
    },
  }))

  // Size the canvases to the box and the device pixel ratio (capped at 2).
  useEffect(() => {
    const wrap = wrapRef.current!
    const ro = new ResizeObserver(([entry]) => {
      const { width, height } = entry.contentRect
      s.w = Math.round(width)
      s.h = Math.round(height)
      s.dpr = Math.min(2, window.devicePixelRatio || 1)
      const c = canvasRef.current!
      c.width = Math.round(s.w * s.dpr)
      c.height = Math.round(s.h * s.dpr)
      const m = miniRef.current
      if (m) {
        m.width = MINI_W * s.dpr
        m.height = MINI_H * s.dpr
      }
      if (!s.homed && p.current.layout.nodes.length) {
        s.cam = home()
        s.homed = true
      }
      request()
    })
    ro.observe(wrap)
    return () => {
      ro.disconnect()
      cancelAnimationFrame(s.raf)
      s.raf = 0
    }
  }, [])

  // Non-passive wheel listener, so the page does not scroll while zooming.
  useEffect(() => {
    const c = canvasRef.current!
    const onWheel = (e: WheelEvent) => {
      e.preventDefault()
      const r = c.getBoundingClientRect()
      const cam = current()
      if (!e.ctrlKey && Math.abs(e.deltaX) > Math.abs(e.deltaY)) {
        setCam({ ...cam, x: cam.x + e.deltaX / cam.k }, false)
        p.current.onFollowChange(false)
      } else {
        const scale = e.deltaMode === 1 ? 24 : 1
        setCam(zoomAt(cam, Math.exp(-e.deltaY * scale * (e.ctrlKey ? 0.01 : 0.0015)), e.clientX - r.left, e.clientY - r.top), false)
      }
    }
    c.addEventListener('wheel', onWheel, { passive: false })
    return () => c.removeEventListener('wheel', onWheel)
  }, [])

  // New layout: first fit, then keep the tip in view while following.
  useEffect(() => {
    const { layout, follow, selected } = props
    s.selected = selected ? layout.byHash.get(selected) ?? -1 : -1
    s.related = s.selected >= 0 ? lineage(layout, s.selected) : null
    if (s.hover >= layout.nodes.length) s.hover = -1
    if (layout.nodes.length && s.w) {
      if (!s.homed) {
        s.cam = home()
        s.homed = true
      } else if (follow) setCam(followTip(current(), layout, s.w), true)
    }
    request()
  }, [props.layout, props.selected, props.follow])

  useEffect(() => {
    const now = performance.now()
    for (const [h, t] of s.pulses) if (now - t > PULSE_MS) s.pulses.delete(h)
    for (const h of props.arrived.hashes) s.pulses.set(h, now)
    request()
  }, [props.arrived.seq])

  useEffect(() => request(), [reduced])

  const local = (e: { clientX: number; clientY: number }) => {
    const r = canvasRef.current!.getBoundingClientRect()
    return { x: e.clientX - r.left, y: e.clientY - r.top }
  }

  function updateHover(x: number, y: number) {
    const w = toWorld(s.cam, x, y)
    const i = hitTest(p.current.layout, w.x, w.y)
    if (tipRef.current) {
      const flip = x > s.w - 280
      tipRef.current.style.transform = `translate(${flip ? x - 14 : x + 14}px, ${y + 14}px) translateX(${flip ? '-100%' : '0'})`
    }
    if (i !== s.hover) {
      s.hover = i
      setHover(i)
      canvasRef.current!.style.cursor = i >= 0 ? 'pointer' : 'grab'
      request()
    }
  }

  function onPointerDown(e: RPointerEvent<HTMLCanvasElement>) {
    e.currentTarget.setPointerCapture(e.pointerId)
    const pt = local(e)
    s.pointers.set(e.pointerId, pt)
    if (s.pointers.size === 1) s.drag = { ...pt, cam: current(), moved: false }
    if (s.pointers.size === 2) {
      const [a, b] = [...s.pointers.values()]
      s.pinch = { dist: Math.hypot(a.x - b.x, a.y - b.y) || 1, cam: current(), mx: (a.x + b.x) / 2, my: (a.y + b.y) / 2 }
      s.drag = null
    }
  }

  function onPointerMove(e: RPointerEvent<HTMLCanvasElement>) {
    const pt = local(e)
    if (!s.pointers.has(e.pointerId)) {
      if (e.pointerType === 'mouse') updateHover(pt.x, pt.y)
      return
    }
    s.pointers.set(e.pointerId, pt)
    if (s.pinch && s.pointers.size === 2) {
      const [a, b] = [...s.pointers.values()]
      const z = zoomAt(s.pinch.cam, Math.hypot(a.x - b.x, a.y - b.y) / s.pinch.dist, s.pinch.mx, s.pinch.my)
      const mx = (a.x + b.x) / 2
      const my = (a.y + b.y) / 2
      setCam({ k: z.k, x: z.x - (mx - s.pinch.mx) / z.k, y: z.y - (my - s.pinch.my) / z.k }, false)
      p.current.onFollowChange(false)
    } else if (s.drag) {
      const dx = pt.x - s.drag.x
      const dy = pt.y - s.drag.y
      if (!s.drag.moved && Math.abs(dx) + Math.abs(dy) > 4) {
        s.drag.moved = true
        p.current.onFollowChange(false)
        canvasRef.current!.style.cursor = 'grabbing'
      }
      if (s.drag.moved) setCam({ ...s.drag.cam, x: s.drag.cam.x - dx / s.drag.cam.k, y: s.drag.cam.y - dy / s.drag.cam.k }, false)
    }
  }

  function onPointerUp(e: RPointerEvent<HTMLCanvasElement>) {
    s.pointers.delete(e.pointerId)
    if (s.pointers.size < 2) s.pinch = null
    const drag = s.drag
    s.drag = null
    if (drag && !drag.moved) {
      const pt = local(e)
      const w = toWorld(s.cam, pt.x, pt.y)
      const i = hitTest(p.current.layout, w.x, w.y, e.pointerType === 'mouse' ? 3 : 10)
      p.current.onSelect(i >= 0 ? p.current.layout.nodes[i].hash : null)
    }
    canvasRef.current!.style.cursor = s.hover >= 0 ? 'pointer' : 'grab'
  }

  function onMini(e: RPointerEvent<HTMLCanvasElement>) {
    if (e.type === 'pointerdown') e.currentTarget.setPointerCapture(e.pointerId)
    else if (e.buttons !== 1) return
    const r = e.currentTarget.getBoundingClientRect()
    const m = minimapTransform(p.current.layout, MINI_W, MINI_H)
    const c = current()
    setCam({ ...c, x: m.toWorldX(e.clientX - r.left) - s.w / 2 / c.k, y: m.toWorldY(e.clientY - r.top) - s.h / 2 / c.k }, false)
    p.current.onFollowChange(false)
  }

  const node = hover >= 0 ? props.layout.nodes[hover] : undefined
  return (
    <div ref={wrapRef} className="absolute inset-0 overflow-hidden">
      <canvas
        ref={canvasRef}
        role="img"
        aria-label={props.label}
        tabIndex={0}
        className="absolute inset-0 h-full w-full touch-none select-none cursor-grab rounded-xl focus-visible:outline-offset-[-2px]"
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerUp}
        onPointerLeave={() => { if (s.hover >= 0) { s.hover = -1; setHover(-1); request() } }}
        onDoubleClick={() => { setCam(home(), true); p.current.onFollowChange(true) }}
        onKeyDown={e => {
          const step = e.shiftKey ? 240 : 80
          const moves: Record<string, [number, number]> = { ArrowLeft: [-step, 0], ArrowRight: [step, 0], ArrowUp: [0, -step], ArrowDown: [0, step] }
          const d = moves[e.key]
          if (!d) return
          e.preventDefault()
          const c = current()
          setCam({ ...c, x: c.x + d[0] / c.k, y: c.y + d[1] / c.k }, true)
          if (d[0]) p.current.onFollowChange(false)
        }}
      />
      <div ref={tipRef} className="pointer-events-none absolute left-0 top-0 z-20" aria-hidden>
        {node && <DagTooltip node={node} />}
      </div>
      <canvas
        ref={miniRef}
        aria-label="Minimap: drag to move the view"
        className="absolute bottom-3 right-3 z-10 hidden sm:block rounded-md border border-brand-border bg-brand-dark/85 backdrop-blur cursor-crosshair touch-none"
        style={{ width: MINI_W, height: MINI_H }}
        onPointerDown={onMini}
        onPointerMove={onMini}
      />
    </div>
  )
})

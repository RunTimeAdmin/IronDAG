import { lowerBound } from './layout.ts'
import { GEOM, STREAM_COLOR, STREAM_NAME, type Camera, type DagLayout, type DagNode, type Stream } from './types.ts'

export interface Scene {
  layout: DagLayout
  cam: Camera
  /** CSS pixels. */
  width: number
  height: number
  dpr: number
  hover: number
  selected: number
  /** Lineage of the selection; everything else is dimmed. */
  related: Set<number> | null
  /** Hash to arrival time (performance.now()) for new-block pulses. */
  pulses: Map<string, number>
  now: number
  reduced: boolean
}

/** Off-screen layers reused between frames. */
export interface RenderCache {
  rails?: { key: string; canvas: HTMLCanvasElement }
  mini?: { key: string; canvas: HTMLCanvasElement }
}

export const PULSE_MS = 1400
const CARD = '#0F1629'
const MUTED = '#7186A3'
export const ACCENT = '#FF6B00'
const MONO = 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace'

export function offscreen(w: number, h: number): HTMLCanvasElement {
  const c = document.createElement('canvas')
  c.width = Math.max(1, Math.round(w))
  c.height = Math.max(1, Math.round(h))
  return c
}

function hexA(hex: string, a: number): string {
  const n = parseInt(hex.slice(1), 16)
  return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a})`
}

const radius = (s: Stream, h: number) => (s === 'A' ? h / 2 : s === 'B' ? Math.min(4, h / 3) : 0)

/** Lane bands and labels depend only on zoom and vertical position, so they are cached. */
function rails(scene: Scene, cache: RenderCache): HTMLCanvasElement {
  const { layout, cam, width, height, dpr } = scene
  const key = `${cam.k}|${cam.y}|${width}|${height}|${dpr}|${layout.lanes.map(l => `${l.stream}${l.top}${l.height}${l.count}`).join()}`
  if (cache.rails?.key === key) return cache.rails.canvas
  const canvas = cache.rails?.canvas ?? offscreen(width * dpr, height * dpr)
  canvas.width = Math.round(width * dpr)
  canvas.height = Math.round(height * dpr)
  const ctx = canvas.getContext('2d')!
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
  ctx.clearRect(0, 0, width, height)
  for (const lane of layout.lanes) {
    const y = (lane.top - cam.y) * cam.k
    const h = lane.height * cam.k
    if (y > height || y + h < 0) continue
    ctx.fillStyle = 'rgba(148,163,184,0.028)'
    ctx.fillRect(0, y, width, h)
    ctx.fillStyle = hexA(STREAM_COLOR[lane.stream], 0.55)
    ctx.fillRect(0, y, 2, h)
    if (h > 18) {
      ctx.font = `600 10px ${MONO}`
      ctx.textBaseline = 'top'
      ctx.fillStyle = MUTED
      ctx.fillText(`${lane.stream} · ${STREAM_NAME[lane.stream].toUpperCase()} · ${lane.count}`, 10, y + 6)
    }
  }
  cache.rails = { key, canvas }
  return canvas
}

/** Draw one frame. Returns true while something is still animating. */
export function drawScene(ctx: CanvasRenderingContext2D, scene: Scene, cache: RenderCache): boolean {
  const { layout, cam, width, height, dpr, related, reduced } = scene
  const { nodes, edges } = layout
  const k = cam.k
  const sx = (x: number) => (x - cam.x) * k
  const sy = (y: number) => (y - cam.y) * k
  const w = Math.max(3, GEOM.NODE_W * k)
  const h = Math.max(3, GEOM.NODE_H * k)

  ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
  ctx.clearRect(0, 0, width, height)
  ctx.drawImage(rails(scene, cache), 0, 0, width, height)
  if (nodes.length === 0) return false

  // Visible world range, with room for edges that enter from off screen.
  const left = cam.x - GEOM.COL
  const right = cam.x + width / k + GEOM.COL
  const first = lowerBound(nodes, left)
  const last = lowerBound(nodes, right)

  // Column grid and block-number axis: one path, spacing grows as you zoom out.
  const colPx = GEOM.COL * k
  const step = [1, 2, 5, 10, 20, 50, 100, 200, 500].find(s => s * colPx >= 56) ?? 1000
  const n0 = Math.floor(left / GEOM.COL / step) * step
  ctx.beginPath()
  ctx.font = `10px ${MONO}`
  ctx.textBaseline = 'top'
  ctx.fillStyle = 'rgba(113,134,163,0.75)'
  for (let n = n0; n * GEOM.COL <= right; n += step) {
    const x = Math.round(sx(n * GEOM.COL)) + 0.5
    ctx.moveTo(x, 0)
    ctx.lineTo(x, height)
    // Along the top edge, clear of the legend and minimap at the bottom.
    ctx.fillText(`#${n}`, x + 4, 6)
  }
  ctx.strokeStyle = 'rgba(148,163,184,0.06)'
  ctx.lineWidth = 1
  ctx.stroke()

  // Edges: cubic curves from the parent's right side to the child's left side.
  const visibleEdges = edges.filter(e => {
    const a = nodes[e.from].x
    const b = nodes[e.to].x
    return Math.max(a, b) >= left && Math.min(a, b) <= right
  })
  const fine = visibleEdges.length < 260 && k >= 0.5
  const arrow = k >= 0.35 ? 3 + 2.5 * Math.min(1, k) : 0
  const groups = new Map<string, Path2D>()
  const heads = new Map<string, Path2D>()
  for (const e of visibleEdges) {
    const p = nodes[e.from]
    const c = nodes[e.to]
    const lit = !related || (related.has(e.from) && related.has(e.to))
    const x1 = sx(p.x) + w / 2
    const y1 = sy(p.y)
    const x2 = sx(c.x) - w / 2 - (arrow ? 1 : 0)
    const y2 = sy(c.y)
    const dx = Math.max(10, (x2 - x1) * 0.5)
    const key = `${c.stream}|${e.primary ? 1 : 0}|${lit ? 1 : 0}`
    if (fine && lit) {
      const g = ctx.createLinearGradient(x1, y1, x2, y2)
      g.addColorStop(0, hexA(STREAM_COLOR[p.stream], related ? 0.9 : 0.5))
      g.addColorStop(1, hexA(STREAM_COLOR[c.stream], related ? 0.95 : 0.6))
      ctx.beginPath()
      ctx.moveTo(x1, y1)
      ctx.bezierCurveTo(x1 + dx, y1, x2 - dx, y2, x2, y2)
      ctx.strokeStyle = g
      ctx.lineWidth = e.primary ? 1.4 : 1
      ctx.setLineDash(e.primary ? [] : [4, 3])
      ctx.stroke()
    } else {
      const path = groups.get(key) ?? new Path2D()
      path.moveTo(x1, y1)
      path.bezierCurveTo(x1 + dx, y1, x2 - dx, y2, x2, y2)
      groups.set(key, path)
    }
    if (arrow) {
      const head = heads.get(key) ?? new Path2D()
      head.moveTo(x2 + 1, y2)
      head.lineTo(x2 + 1 - arrow, y2 - arrow * 0.62)
      head.lineTo(x2 + 1 - arrow, y2 + arrow * 0.62)
      head.closePath()
      heads.set(key, head)
    }
  }
  for (const [key, path] of groups) {
    const [stream, primary, lit] = key.split('|')
    ctx.strokeStyle = hexA(STREAM_COLOR[stream as Stream], lit === '1' ? 0.45 : 0.07)
    ctx.lineWidth = primary === '1' ? 1.2 : 0.9
    ctx.setLineDash(primary === '1' ? [] : [4, 3])
    ctx.stroke(path)
  }
  ctx.setLineDash([])
  for (const [key, path] of heads) {
    const [stream, , lit] = key.split('|')
    ctx.fillStyle = hexA(STREAM_COLOR[stream as Stream], lit === '1' ? 0.85 : 0.1)
    ctx.fill(path)
  }

  // Parents outside the window: a short dashed lead with an open end.
  const stubs = new Path2D()
  for (const s of layout.stubs) {
    const c = nodes[s.to]
    if (c.x < left || c.x > right) continue
    const x = sx(c.x) - w / 2
    const y = sy(c.y)
    stubs.moveTo(x - 2, y)
    stubs.lineTo(x - 16, y)
    stubs.moveTo(x - 16 + 2.5, y)
    stubs.arc(x - 16, y, 2.5, 0, Math.PI * 2)
  }
  ctx.setLineDash([2, 3])
  ctx.strokeStyle = 'rgba(113,134,163,0.7)'
  ctx.lineWidth = 1
  ctx.stroke(stubs)
  ctx.setLineDash([])

  // Nodes, batched by stream and by dimmed or not.
  const labels = w >= 34
  for (const dim of related ? [true, false] : [false]) {
    for (const stream of ['A', 'B', 'C'] as Stream[]) {
      const body = new Path2D()
      let any = false
      for (let i = first; i < last; i++) {
        const n = nodes[i]
        if (n.stream !== stream || (related ? related.has(i) === dim : false)) continue
        body.roundRect(sx(n.x) - w / 2, sy(n.y) - h / 2, w, h, radius(stream, h))
        any = true
      }
      if (!any) continue
      ctx.globalAlpha = dim ? 0.22 : 1
      if (k < 0.3) {
        ctx.fillStyle = STREAM_COLOR[stream]
        ctx.fill(body)
      } else {
        ctx.fillStyle = CARD
        ctx.fill(body)
        ctx.fillStyle = hexA(STREAM_COLOR[stream], 0.16)
        ctx.fill(body)
        ctx.strokeStyle = hexA(STREAM_COLOR[stream], 0.9)
        ctx.lineWidth = 1.2
        ctx.stroke(body)
      }
    }
  }
  ctx.globalAlpha = 1
  if (labels) {
    ctx.font = `500 ${Math.min(11, 9 + k)}px ${MONO}`
    ctx.textAlign = 'center'
    ctx.textBaseline = 'middle'
    for (let i = first; i < last; i++) {
      const n = nodes[i]
      ctx.fillStyle = related && !related.has(i) ? 'rgba(229,236,246,0.25)' : '#E5ECF6'
      ctx.fillText(String(n.number), sx(n.x), sy(n.y) + 0.5)
    }
    ctx.textAlign = 'start'
  }

  // Tip marker.
  const tip = nodes[layout.tip]
  const tx = Math.round(sx(tip.x) + w / 2 + 8) + 0.5
  if (tx > 0 && tx < width) {
    ctx.strokeStyle = hexA(ACCENT, 0.35)
    ctx.setLineDash([2, 4])
    ctx.beginPath()
    ctx.moveTo(tx, 0)
    ctx.lineTo(tx, height)
    ctx.stroke()
    ctx.setLineDash([])
  }

  // Hover, selection and new-block pulses: few nodes, so glow is affordable here.
  const ring = (n: DagNode, pad: number, color: string, alpha: number, blur: number, line = 1.5) => {
    ctx.save()
    ctx.globalAlpha = alpha
    ctx.shadowColor = color
    ctx.shadowBlur = blur
    ctx.strokeStyle = color
    ctx.lineWidth = line
    ctx.beginPath()
    ctx.roundRect(sx(n.x) - w / 2 - pad, sy(n.y) - h / 2 - pad, w + pad * 2, h + pad * 2, radius(n.stream, h) + pad)
    ctx.stroke()
    ctx.restore()
  }
  let animating = false
  for (const [hash, t0] of scene.pulses) {
    const i = layout.byHash.get(hash)
    const age = scene.now - t0
    if (i === undefined || age > PULSE_MS) continue
    animating = true
    const p = age / PULSE_MS
    const n = nodes[i]
    if (reduced) ring(n, 3, STREAM_COLOR[n.stream], 0.9, 0)
    else ring(n, 2 + p * 10, STREAM_COLOR[n.stream], (1 - p) * 0.9, 16 * (1 - p))
  }
  if (scene.hover >= 0 && scene.hover !== scene.selected) ring(nodes[scene.hover], 2, STREAM_COLOR[nodes[scene.hover].stream], 0.9, 12)
  if (scene.selected >= 0) ring(nodes[scene.selected], 3, ACCENT, 1, 14, 2)
  return animating
}

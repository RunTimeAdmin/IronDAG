import { offscreen, ACCENT, type RenderCache, type Scene } from './renderer.ts'
import { GEOM, STREAM_COLOR, type DagLayout } from './types.ts'

/** The whole window in miniature, with the current view as a frame. */
export function drawMinimap(ctx: CanvasRenderingContext2D, scene: Scene, mw: number, mh: number, cache: RenderCache): void {
  const { layout, cam, width, height, dpr } = scene
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
  ctx.clearRect(0, 0, mw, mh)
  if (layout.nodes.length === 0) return
  const m = minimapTransform(layout, mw, mh)
  const key = `${layout.nodes.length}|${layout.maxX}|${layout.height}|${mw}|${mh}|${dpr}|${layout.nodes[layout.tip].hash}`
  if (cache.mini?.key !== key) {
    const c = cache.mini?.canvas ?? offscreen(mw * dpr, mh * dpr)
    c.width = Math.round(mw * dpr)
    c.height = Math.round(mh * dpr)
    const g = c.getContext('2d')!
    g.setTransform(dpr, 0, 0, dpr, 0, 0)
    for (const n of layout.nodes) {
      g.fillStyle = STREAM_COLOR[n.stream]
      g.fillRect(m.x(n.x) - 1, m.y(n.y) - 1, 2, 2)
    }
    cache.mini = { key, canvas: c }
  }
  ctx.drawImage(cache.mini.canvas, 0, 0, mw, mh)
  const vx = m.x(cam.x)
  const vy = m.y(cam.y)
  ctx.strokeStyle = ACCENT
  ctx.lineWidth = 1
  ctx.fillStyle = 'rgba(255,107,0,0.08)'
  const vw = (width / cam.k) * m.sx
  const vh = (height / cam.k) * m.sy
  ctx.fillRect(vx, vy, vw, vh)
  ctx.strokeRect(Math.round(vx) + 0.5, Math.round(vy) + 0.5, Math.max(4, vw), Math.max(4, vh))
}

/** World to minimap pixels, and back. Each axis is scaled on its own: the DAG is far wider than tall. */
export function minimapTransform(layout: DagLayout, mw: number, mh: number) {
  const pad = 4
  const x0 = layout.minX - GEOM.COL
  const spanX = layout.maxX - layout.minX + GEOM.COL * 2
  const spanY = Math.max(1, layout.height)
  const sx = (mw - pad * 2) / spanX
  const sy = (mh - pad * 2) / spanY
  return {
    sx,
    sy,
    x: (wx: number) => pad + (wx - x0) * sx,
    y: (wy: number) => pad + wy * sy,
    toWorldX: (px: number) => x0 + (px - pad) / sx,
    toWorldY: (py: number) => (py - pad) / sy,
  }
}

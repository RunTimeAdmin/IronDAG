import { GEOM, type Camera, type DagLayout } from './types.ts'

export const MIN_K = 0.12
export const MAX_K = 3
/** Space kept right of the tip when following it, in screen pixels. */
export const TIP_MARGIN = 96

export const clampK = (k: number) => Math.min(MAX_K, Math.max(MIN_K, k))

export const toWorld = (cam: Camera, sx: number, sy: number) => ({ x: cam.x + sx / cam.k, y: cam.y + sy / cam.k })

/** Zoom by `factor` keeping the world point under (sx, sy) in place. */
export function zoomAt(cam: Camera, factor: number, sx: number, sy: number): Camera {
  const k = clampK(cam.k * factor)
  const w = toWorld(cam, sx, sy)
  return { k, x: w.x - sx / k, y: w.y - sy / k }
}

/** Camera with the lanes vertically centred and fitted, the tip near the right edge. */
export function homeCamera(layout: DagLayout, width: number, height: number, top = 0): Camera {
  const usable = Math.max(1, height - top)
  const k = clampK(Math.min(1, (usable - 48) / Math.max(1, layout.height)))
  return {
    k,
    x: tipX(layout) - (width - TIP_MARGIN) / k,
    y: layout.height / 2 - (top + usable / 2) / k,
  }
}

/** World x of the tip's right edge, where following keeps the view. */
export function tipX(layout: DagLayout): number {
  return layout.maxX + GEOM.NODE_W / 2
}

/** The camera moved so the tip sits at the right margin, zoom and y kept. */
export function followTip(cam: Camera, layout: DagLayout, width: number): Camera {
  return { ...cam, x: tipX(layout) - (width - TIP_MARGIN) / cam.k }
}

/** Ease `cam` toward `target`; `dt` in ms. Returns the target once close enough. */
export function ease(cam: Camera, target: Camera, dt: number): { cam: Camera; done: boolean } {
  const a = 1 - Math.pow(0.001, dt / 450)
  const next = { x: cam.x + (target.x - cam.x) * a, y: cam.y + (target.y - cam.y) * a, k: cam.k + (target.k - cam.k) * a }
  const done = Math.abs(next.x - target.x) * next.k < 0.3 && Math.abs(next.y - target.y) * next.k < 0.3 && Math.abs(next.k - target.k) < 0.0005
  return done ? { cam: target, done } : { cam: next, done }
}

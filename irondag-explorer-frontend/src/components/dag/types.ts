// Types and geometry shared by the DAG engine. No React, no DOM: the layout and data
// functions that use them run in Node for tests too.

export type Stream = 'A' | 'B' | 'C'
// Stream C is removed from the chain (its blocks are refused), so only A and B are shown.
export const STREAMS: readonly Stream[] = ['A', 'B']

export const STREAM_COLOR: Record<Stream, string> = { A: '#60A5FA', B: '#B48CF8', C: '#34D399' }
export const STREAM_NAME: Record<Stream, string> = { A: 'Blake3', B: 'Argon2d', C: 'Stream C' }

/** A block as the DAG view needs it, normalised from the RPC shape. */
export interface DagBlock {
  hash: string
  number: number
  stream: Stream
  /** Parent hashes; the first is the selected parent. */
  parents: string[]
  miner: string
  timestamp: number
  txCount: number
}

export interface DagNode extends DagBlock {
  /** Centre in world units. x grows with block number, so a block keeps its place. */
  x: number
  y: number
  /** Position among blocks of the same stream and number (0 = first seen). */
  sub: number
}

export interface DagEdge {
  /** Node indexes. */
  from: number
  to: number
  /** The child's selected parent (first parent); the rest are merge edges. */
  primary: boolean
}

/** A parent outside the loaded window. */
export interface DagStub {
  to: number
  parent: string
}

export interface Lane {
  stream: Stream
  top: number
  height: number
  count: number
}

export interface DagLayout {
  /** Sorted by x, then y. */
  nodes: DagNode[]
  edges: DagEdge[]
  stubs: DagStub[]
  lanes: Lane[]
  byHash: Map<string, number>
  /** World extent. */
  minX: number
  maxX: number
  height: number
  /** Index of the newest node, or -1. */
  tip: number
}

export const GEOM = {
  /** World units per block number. */
  COL: 64,
  NODE_W: 48,
  NODE_H: 18,
  /** Height of one sub-lane (a competing block at the same number). */
  SUB: 26,
  LANE_PAD: 16,
  LANE_GAP: 12,
} as const

/** screen = (world - {x, y}) * k */
export interface Camera {
  x: number
  y: number
  k: number
}

import type { AddressTransaction, RpcBlock, RpcTransaction, DagStats } from './types'

// nginx, or Vite's dev server, passes /rpc to the node.
export const RPC_URL = '/rpc'

let _idSeq = 1

// The caller's abort signal (React Query cancels stale requests) plus a 10 s limit.
function deadline(signal?: AbortSignal): AbortSignal {
  const timeout = AbortSignal.timeout(10_000)
  if (!signal) return timeout
  return typeof AbortSignal.any === 'function' ? AbortSignal.any([signal, timeout]) : signal
}

async function call<T>(method: string, params: unknown[] = [], signal?: AbortSignal): Promise<T> {
  const res = await fetch(RPC_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: _idSeq++, method, params }),
    signal: deadline(signal),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  const json = await res.json()
  if (json.error) throw new Error(json.error.message ?? JSON.stringify(json.error))
  return json.result as T
}

interface BatchEntry {
  result?: unknown
  error?: { message?: string }
}

// Several calls in one HTTP request (JSON-RPC 2.0 batch). The node still counts
// each entry against its rate limit, so batching saves round trips, not budget.
async function batch(calls: { method: string; params?: unknown[] }[], signal?: AbortSignal): Promise<BatchEntry[]> {
  const first = _idSeq
  _idSeq += calls.length
  const res = await fetch(RPC_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(
      calls.map((c, i) => ({ jsonrpc: '2.0', id: first + i, method: c.method, params: c.params ?? [] })),
    ),
    signal: deadline(signal),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  const json = await res.json()
  if (!Array.isArray(json)) throw new Error(json?.error?.message ?? 'Batch request refused')
  const byId = new Map<number, BatchEntry>(json.map((r: BatchEntry & { id: number }) => [r.id, r]))
  return calls.map((_, i) => byId.get(first + i) ?? { error: { message: 'Missing response' } })
}

function value<T>(entry: BatchEntry, fallback: T): T {
  return entry.error || entry.result == null ? fallback : (entry.result as T)
}

// ── Chain ────────────────────────────────────────────────────────────────────

export async function getBlockNumber(signal?: AbortSignal): Promise<number> {
  const hex = await call<string>('eth_blockNumber', [], signal)
  return parseInt(hex, 16)
}

export async function getChainId(): Promise<number> {
  const hex = await call<string>('eth_chainId')
  return parseInt(hex, 16)
}

export async function getPeerCount(): Promise<number> {
  const hex = await call<string>('net_peerCount')
  return parseInt(hex, 16)
}

// ── Blocks ────────────────────────────────────────────────────────────────────

export async function getBlockByNumber(
  n: number | 'latest',
  fullTxs = true,
): Promise<RpcBlock | null> {
  const tag = n === 'latest' ? 'latest' : `0x${n.toString(16)}`
  return call<RpcBlock | null>('eth_getBlockByNumber', [tag, fullTxs])
}

export async function getBlockByHash(hash: string, fullTxs = true): Promise<RpcBlock | null> {
  return call<RpcBlock | null>('eth_getBlockByHash', [hash, fullTxs])
}

export async function getBlocksByNumbers(numbers: number[], signal?: AbortSignal): Promise<RpcBlock[]> {
  if (numbers.length === 0) return []
  const entries = await batch(
    numbers.map(n => ({ method: 'eth_getBlockByNumber', params: [`0x${n.toString(16)}`, false] })),
    signal,
  )
  const failed = entries.find(e => e.error)
  if (failed) throw new Error(failed.error?.message ?? 'A block could not be loaded')
  return entries.map(e => value<RpcBlock | null>(e, null)).filter((b): b is RpcBlock => b !== null)
}

// Newest first: by number, then by timestamp, so competing blocks stay together.
export function newestFirst(a: RpcBlock, b: RpcBlock): number {
  return parseInt(b.number, 16) - parseInt(a.number, 16) || parseInt(b.timestamp, 16) - parseInt(a.timestamp, 16)
}

export interface LiveSnapshot {
  height: number
  streamA: RpcBlock[]
  streamB: RpcBlock[]
  /** The newest blocks of both streams, competing blocks included. */
  latest: RpcBlock[]
}

// Everything the home page shows that changes with each block, in one request.
export async function getLiveSnapshot(perStream = 10, signal?: AbortSignal): Promise<LiveSnapshot> {
  const [height, a, b] = await batch([
    { method: 'eth_blockNumber' },
    { method: 'irondag_getBlocksByStream', params: ['A', perStream] },
    { method: 'irondag_getBlocksByStream', params: ['B', perStream] },
  ], signal)
  const heightHex = value<string | null>(height, null)
  if (heightHex === null) throw new Error(height.error?.message ?? 'No block height')
  const streamA = value<RpcBlock[]>(a, [])
  const streamB = value<RpcBlock[]>(b, [])
  return { height: parseInt(heightHex, 16), streamA, streamB, latest: [...streamA, ...streamB].sort(newestFirst) }
}

/** Blocks the node returns per stream at most (MAX_STREAM_BLOCKS in irondag-blockchain/src/rpc.rs). */
export const STREAM_LIST_MAX = 25

// The newest blocks of both streams and the tip height, in one request.
export async function getStreams(perStream: number, signal?: AbortSignal): Promise<{ height: number; blocks: RpcBlock[] }> {
  const n = Math.min(perStream, STREAM_LIST_MAX)
  const [height, a, b] = await batch([
    { method: 'eth_blockNumber' },
    { method: 'irondag_getBlocksByStream', params: ['A', n] },
    { method: 'irondag_getBlocksByStream', params: ['B', n] },
  ], signal)
  const heightHex = value<string | null>(height, null)
  if (heightHex === null) throw new Error(height.error?.message ?? 'No block height')
  return {
    height: parseInt(heightHex, 16),
    blocks: [...value<RpcBlock[]>(a, []), ...value<RpcBlock[]>(b, [])],
  }
}

/** Blocks by hash in one request (at most 100: the node's batch limit). Missing ones are skipped. */
export async function getBlocksByHashes(hashes: string[], signal?: AbortSignal): Promise<RpcBlock[]> {
  if (hashes.length === 0) return []
  const entries = await batch(
    hashes.slice(0, 100).map(h => ({ method: 'eth_getBlockByHash', params: [h, false] })),
    signal,
  )
  return entries.map(e => value<RpcBlock | null>(e, null)).filter((b): b is RpcBlock => b !== null)
}

export async function getBlocksByStream(stream: string, count = 20): Promise<RpcBlock[]> {
  try {
    return await call<RpcBlock[]>('irondag_getBlocksByStream', [stream, count])
  } catch {
    return []
  }
}

// ── Transactions ──────────────────────────────────────────────────────────────

export async function getTransactionByHash(hash: string): Promise<RpcTransaction | null> {
  return call<RpcTransaction | null>('eth_getTransactionByHash', [hash])
}

/** Transactions by hash in one request, in the order asked (at most 100). Missing ones are skipped. */
export async function getTransactionsByHashes(hashes: string[], signal?: AbortSignal): Promise<RpcTransaction[]> {
  if (hashes.length === 0) return []
  const entries = await batch(
    hashes.slice(0, 100).map(h => ({ method: 'eth_getTransactionByHash', params: [h] })),
    signal,
  )
  return entries.map(e => value<RpcTransaction | null>(e, null)).filter((t): t is RpcTransaction => t !== null)
}

export async function getTransactionReceipt(hash: string): Promise<Record<string, unknown> | null> {
  return call<Record<string, unknown> | null>('eth_getTransactionReceipt', [hash])
}

// ── Address ───────────────────────────────────────────────────────────────────

export async function getBalance(address: string): Promise<bigint> {
  const hex = await call<string>('eth_getBalance', [address, 'latest'])
  return BigInt(hex)
}

/** An address's newest transactions, newest first. */
export async function getAddressTransactions(address: string, limit: number): Promise<AddressTransaction[]> {
  const history = await call<{ transactions: AddressTransaction[] }>('irondag_getAddressTransactions', [address, limit])
  return history.transactions
}

export async function getNonce(address: string): Promise<number> {
  const hex = await call<string>('eth_getTransactionCount', [address, 'latest'])
  return parseInt(hex, 16)
}

// ── DAG stats ─────────────────────────────────────────────────────────────────

export async function getDagStats(): Promise<DagStats> {
  return call<DagStats>('irondag_getDagStats', [])
}

/** irondag_getNetworkHealth: what peers have done to the node since it started. */
export interface NetworkHealth {
  node_started_at: number
  blocks_refused: Record<string, number>
  orphans_stored: number
  orphans_evicted: number
  orphan_pool_blocks: number
  orphan_pool_bytes: number
  reorgs: number
  reorg_blocks_undone: number
  reorg_depth_max: number
  peers_connected: number
  peers_banned: number
}

export async function getNetworkHealth(signal?: AbortSignal): Promise<NetworkHealth> {
  return call<NetworkHealth>('irondag_getNetworkHealth', [], signal)
}

/** The genesis block's hash, or null if the node doesn't serve block 0. */
export async function getGenesisHash(signal?: AbortSignal): Promise<string | null> {
  const block = await call<RpcBlock | null>('eth_getBlockByNumber', ['0x0', false], signal)
  return block?.hash ?? null
}

export interface NetworkStats {
  peers: number | null
  dag: DagStats
  tps: number | null
}

// Slow-changing figures for the home page, in one request.
export async function getNetworkStats(tpsWindowSecs = 10, signal?: AbortSignal): Promise<NetworkStats> {
  const [peers, dag, tps] = await batch([
    { method: 'net_peerCount' },
    { method: 'irondag_getDagStats' },
    { method: 'irondag_getTps', params: [tpsWindowSecs] },
  ], signal)
  const peersHex = value<string | null>(peers, null)
  const tpsStr = value<string | null>(tps, null)
  return {
    peers: peersHex === null ? null : parseInt(peersHex, 16),
    dag: value<DagStats>(dag, {}),
    tps: tpsStr === null ? null : parseFloat(tpsStr),
  }
}

export async function getTps(windowSecs = 10): Promise<number> {
  try {
    const s = await call<string>('irondag_getTps', [windowSecs])
    return parseFloat(s)
  } catch {
    return 0
  }
}

// ── Search ────────────────────────────────────────────────────────────────────

export type SearchResult =
  | { kind: 'block'; data: RpcBlock }
  | { kind: 'tx'; data: RpcTransaction }
  | { kind: 'address'; address: string }
  | { kind: 'notfound' }

export async function search(query: string): Promise<SearchResult> {
  const q = query.trim()

  // 66-char hex = tx or block hash
  if (/^0x[0-9a-fA-F]{64}$/.test(q)) {
    const [block, tx] = await Promise.allSettled([
      getBlockByHash(q),
      getTransactionByHash(q),
    ])
    if (tx.status === 'fulfilled' && tx.value) return { kind: 'tx', data: tx.value }
    if (block.status === 'fulfilled' && block.value) return { kind: 'block', data: block.value }
    // "Not found" needs both answers.
    if (tx.status === 'rejected') throw tx.reason
    if (block.status === 'rejected') throw block.reason
    return { kind: 'notfound' }
  }

  // 42-char hex = address
  if (/^0x[0-9a-fA-F]{40}$/.test(q)) return { kind: 'address', address: q }

  // Plain number = block height
  if (/^\d+$/.test(q)) {
    const block = await getBlockByNumber(parseInt(q, 10))
    if (block) return { kind: 'block', data: block }
    return { kind: 'notfound' }
  }

  return { kind: 'notfound' }
}

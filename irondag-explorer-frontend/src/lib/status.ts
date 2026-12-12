// Pure helpers for the testnet status page. No imports, so Node tests run them as is.

/** The era-4 genesis, from docs/testnet/POLICY.md. */
export const GENESIS_PIN = '0x71279f33ab3a423b3e5bc71dcf943219d148098c0a0cb3678af724e742993069'

/** When the no-reset run began: the era-4 genesis, 2026-12-12 06:05 UTC. */
export const NO_RESET_START_MS = Date.UTC(2026, 11, 12, 6, 5)

/** Days without a reset that roadmap 4.3 asks for. */
export const NO_RESET_GOAL_DAYS = 90

export interface NoResetProgress {
  /** Whole days since the run began, never negative. */
  days: number
  goal: number
  done: boolean
  /** When the goal is reached, in Unix milliseconds. */
  goalAtMs: number
}

export function noResetProgress(nowMs: number, startMs = NO_RESET_START_MS, goal = NO_RESET_GOAL_DAYS): NoResetProgress {
  const days = Math.max(0, Math.floor((nowMs - startMs) / 86_400_000))
  return { days, goal, done: days >= goal, goalAtMs: startMs + goal * 86_400_000 }
}

/** Whether the node's genesis block is the pinned one. Case and 0x prefix don't matter. */
export function genesisMatches(hash: string | null | undefined, pin = GENESIS_PIN): boolean {
  if (!hash) return false
  const norm = (h: string) => h.trim().toLowerCase().replace(/^0x/, '')
  return norm(hash) === norm(pin)
}

const PEER = /^(?:[0-9a-f]{64}@)?(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}$/i

/**
 * The always-on nodes' P2P addresses from /testnet-peers.json, a file the server
 * serves and the repository doesn't hold. Keeps only well-formed `IP:PORT` or
 * `NODE_ID@IP:PORT` entries, so nothing else from the file reaches the page.
 */
export function parsePeers(json: unknown): string[] {
  const list = Array.isArray(json) ? json : (json as { peers?: unknown } | null)?.peers
  if (!Array.isArray(list)) return []
  return list.filter((p): p is string => typeof p === 'string' && PEER.test(p.trim())).map(p => p.trim()).slice(0, 8)
}

/** Total refused blocks across every reason. */
export function totalRefused(byReason: Record<string, number> | undefined): number {
  if (!byReason) return 0
  return Object.values(byReason).reduce((sum, n) => sum + (Number.isFinite(n) ? n : 0), 0)
}

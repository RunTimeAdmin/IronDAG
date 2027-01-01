import type { AddressTransaction, RpcBlock } from './types'

const IDAG = 10n ** 18n
const GWEI = 10n ** 9n

/** An amount cut to `decimals`. One too small to show reads as "<0.0001 IDAG", never as 0. */
export function formatIdag(attoIdag: bigint, decimals = 4): string {
  const whole = attoIdag / IDAG
  const frac = attoIdag % IDAG
  if (frac === 0n) return `${whole} IDAG`
  const fracStr = frac.toString().padStart(18, '0').slice(0, decimals).replace(/0+$/, '')
  if (whole === 0n && !fracStr) return `<0.${'1'.padStart(decimals, '0')} IDAG`
  return `${whole}${fracStr ? '.' + fracStr : ''} IDAG`
}

/** A gas price in gwei (1e-9 IDAG), in full: the network's lowest base fee is 1 gwei. */
export function formatGwei(attoIdag: bigint): string {
  const frac = (attoIdag % GWEI).toString().padStart(9, '0').replace(/0+$/, '')
  return `${attoIdag / GWEI}${frac ? '.' + frac : ''} gwei`
}

export function formatHex(hex: string): bigint {
  return BigInt(hex)
}

export function isHash(s: string): boolean {
  return /^0x[0-9a-fA-F]{64}$/.test(s)
}

export function isAddress(s: string): boolean {
  return /^0x[0-9a-fA-F]{40}$/.test(s)
}

export function shortHash(hash: string, chars = 8): string {
  if (hash.length < chars * 2 + 2) return hash
  return `${hash.slice(0, chars + 2)}…${hash.slice(-chars)}`
}

export function shortAddress(addr: string): string {
  if (addr.length < 12) return addr
  return `${addr.slice(0, 6)}…${addr.slice(-4)}`
}

export function timeAgo(unixSecs: number, nowMs = Date.now()): string {
  // A block stamped slightly ahead of this clock reads as "0s ago", not negative.
  const diff = Math.max(0, Math.floor(nowMs / 1000) - unixSecs)
  if (diff < 60) return `${diff}s ago`
  if (diff < 600) return `${Math.floor(diff / 60)}m ${diff % 60}s ago`
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`
  return `${Math.floor(diff / 86400)}d ago`
}

export function formatTimestamp(unixSecs: number): string {
  return new Date(unixSecs * 1000).toLocaleString()
}

export function hexToDecimal(hex: string): number {
  return parseInt(hex, 16)
}

export function streamLabel(stream: string | undefined): string {
  if (!stream) return '?'
  if (stream.includes('A')) return 'A'
  if (stream.includes('B')) return 'B'
  if (stream.includes('C')) return 'C'
  return stream
}

export function streamClass(stream: string | undefined): string {
  const l = streamLabel(stream)
  if (l === 'A') return 'stream-a'
  if (l === 'B') return 'stream-b'
  if (l === 'C') return 'stream-c'
  return ''
}

/** What a transaction in an address's history was for that address. */
export function addressTxKind(tx: Pick<AddressTransaction, 'from' | 'to' | 'direction' | 'status'>): string {
  if (tx.status === '0x0') return 'Failed'
  if (tx.from === tx.to) return 'To itself'
  return tx.direction === 'incoming' ? 'Received' : 'Sent'
}

/** The params typed for an RPC call: a JSON array, or nothing for none. Null if it is anything else. */
export function parseParams(text: string): unknown[] | null {
  if (!text.trim()) return []
  try {
    const params: unknown = JSON.parse(text)
    return Array.isArray(params) ? params : null
  } catch {
    return null
  }
}

export function copyToClipboard(text: string): void {
  navigator.clipboard.writeText(text).catch(() => undefined)
}

/**
 * The newest transaction hashes in these blocks (newest block first), at most `max`, each
 * once. The node lists a block's transactions as hashes; a full object gives its hash.
 */
export function recentTxHashes(blocks: RpcBlock[], max: number): string[] {
  const seen = new Set<string>()
  for (const block of blocks) {
    for (const tx of block.transactions ?? []) {
      const hash = typeof tx === 'string' ? tx : tx?.hash
      if (hash) seen.add(hash)
      if (seen.size >= max) return [...seen]
    }
  }
  return [...seen]
}

/** What the RPC playground shows for a reply. The web server in front of the node answers
 *  some requests itself, with a page or nothing instead of JSON. */
export function rpcReplyText(status: number, body: string): string {
  try {
    return JSON.stringify(JSON.parse(body), null, 2)
  } catch {
    if (status === 429) return 'Too many requests. Wait a moment and try again.'
    if (status === 413) return 'The request is too large for this server.'
    return `The server answered HTTP ${status} and no JSON.`
  }
}

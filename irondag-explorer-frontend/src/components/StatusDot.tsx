import type { LinkState } from '@/lib/queries'

const COLOR: Record<LinkState, string> = {
  live: 'bg-emerald-400',
  connecting: 'bg-amber-400',
  down: 'bg-red-400',
}
const WORD: Record<LinkState, string> = { live: 'Live', connecting: 'Connecting', down: 'Unreachable' }

/** Node status: a dot that breathes while live, plus a word so colour is not the only cue. */
export function StatusDot({ state, label }: { state: LinkState; label?: string }) {
  return (
    <span className="inline-flex items-center gap-2 font-mono text-xs text-gray-300 tnum">
      <span className="relative inline-flex w-2 h-2">
        {state === 'live' && <span className={`absolute inset-0 rounded-full ${COLOR[state]} animate-ping2`} aria-hidden />}
        <span className={`relative w-2 h-2 rounded-full ${COLOR[state]}`} aria-hidden />
      </span>
      <span className="sr-only">{WORD[state]}</span>
      {label ?? <span aria-hidden>{WORD[state]}</span>}
    </span>
  )
}

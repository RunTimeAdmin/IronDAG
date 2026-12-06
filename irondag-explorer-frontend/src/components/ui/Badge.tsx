import type { ReactNode } from 'react'
import { streamLabel } from '@/lib/utils'

export type BadgeTone = 'neutral' | 'accent' | 'ok' | 'warn' | 'error' | 'A' | 'B' | 'C'

const TONES: Record<BadgeTone, string> = {
  neutral: 'bg-white/[0.04] text-gray-300 border-brand-border',
  accent: 'bg-brand-orange/10 text-[#FF8A3D] border-brand-orange/30',
  ok: 'bg-emerald-400/10 text-emerald-300 border-emerald-400/25',
  warn: 'bg-amber-400/10 text-amber-300 border-amber-400/25',
  error: 'bg-red-400/10 text-red-300 border-red-400/25',
  A: 'stream-a',
  B: 'stream-b',
  C: 'stream-c',
}

interface Props {
  tone?: BadgeTone
  children: ReactNode
  className?: string
  title?: string
}

export function Badge({ tone = 'neutral', children, className = '', title }: Props) {
  return (
    <span
      title={title}
      className={`inline-flex items-center gap-1 h-5 px-1.5 rounded-md border font-mono text-[11px] font-medium leading-none ${TONES[tone]} ${className}`}
    >
      {children}
    </span>
  )
}

/** Stream letter with its colour. The letter carries the meaning, the colour helps. */
export function StreamBadge({ stream, long = false }: { stream: string | undefined; long?: boolean }) {
  const l = streamLabel(stream)
  const tone: BadgeTone = l === 'A' || l === 'B' || l === 'C' ? l : 'neutral'
  return (
    <Badge tone={tone} title={`Stream ${l}`} className="justify-center min-w-[1.25rem]">
      {long ? `Stream ${l}` : l}
    </Badge>
  )
}

import type { ReactNode } from 'react'
import { Button } from './Button'

interface Props {
  title: string
  body?: ReactNode
  tone?: 'empty' | 'error'
  action?: ReactNode
  className?: string
}

export function EmptyState({ title, body, tone = 'empty', action, className = '' }: Props) {
  return (
    <div role={tone === 'error' ? 'alert' : 'status'} className={`flex flex-col items-center text-center gap-1.5 py-8 px-4 ${className}`}>
      <span
        aria-hidden
        className={`mb-1 grid place-items-center w-8 h-8 rounded-full border font-mono text-xs ${
          tone === 'error' ? 'border-red-400/40 text-red-300' : 'border-brand-border text-brand-muted'
        }`}
      >
        {tone === 'error' ? '!' : '∅'}
      </span>
      <p className="text-sm font-medium text-gray-200">{title}</p>
      {body && <p className="text-xs text-brand-muted max-w-sm">{body}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  )
}

/** For a page whose main request failed. Not the same as "not found", which is an answer. */
export function LoadError({ what, onRetry }: { what: string; onRetry: () => void }) {
  return (
    <div className="card">
      <EmptyState
        tone="error"
        title={`Could not load ${what}`}
        body="The node did not answer, or refused the request."
        action={<Button size="sm" onClick={onRetry}>Retry now</Button>}
      />
    </div>
  )
}

/** Placeholder rows shown before the first response, sized like the real rows. */
export function SkeletonRows({ rows, height = 'h-9' }: { rows: number; height?: string }) {
  return (
    <div className="space-y-2 p-3" aria-hidden>
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className={`skeleton ${height}`} style={{ opacity: 1 - i * (0.6 / rows) }} />
      ))}
    </div>
  )
}

import { useRef, type KeyboardEvent } from 'react'

interface Option<T> {
  value: T
  label: string
}

interface Props<T> {
  /** Accessible name of the group. */
  label: string
  options: Option<T>[]
  value: T
  onChange: (value: T) => void
  className?: string
}

/** A segmented control: one choice of a few, arrow keys move between them. */
export function Tabs<T extends string | number>({ label, options, value, onChange, className = '' }: Props<T>) {
  const refs = useRef<(HTMLButtonElement | null)[]>([])
  const index = Math.max(0, options.findIndex(o => o.value === value))

  function onKey(e: KeyboardEvent) {
    const step = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0
    if (!step) return
    e.preventDefault()
    const next = (index + step + options.length) % options.length
    onChange(options[next].value)
    refs.current[next]?.focus()
  }

  return (
    <div
      role="radiogroup"
      aria-label={label}
      onKeyDown={onKey}
      className={`inline-flex items-center p-0.5 rounded-lg border border-brand-border bg-brand-dark/60 ${className}`}
    >
      {options.map((o, i) => {
        const active = o.value === value
        return (
          <button
            key={String(o.value)}
            ref={el => { refs.current[i] = el }}
            type="button"
            role="radio"
            aria-checked={active}
            tabIndex={active ? 0 : -1}
            onClick={() => onChange(o.value)}
            className={`h-6 px-2 rounded-md font-mono text-xs tnum transition-colors ${
              active ? 'bg-white/[0.08] text-white' : 'text-brand-muted hover:text-gray-200'
            }`}
          >
            {o.label}
          </button>
        )
      })}
    </div>
  )
}

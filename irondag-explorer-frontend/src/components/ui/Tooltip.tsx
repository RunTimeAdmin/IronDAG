import { useId, type ReactElement, cloneElement } from 'react'

interface Props {
  text: string
  children: ReactElement
  side?: 'top' | 'bottom'
}

/** A short label shown on hover and on keyboard focus, read by screen readers too. */
export function Tooltip({ text, children, side = 'bottom' }: Props) {
  const id = useId()
  const pos = side === 'top' ? 'bottom-full mb-1.5' : 'top-full mt-1.5'
  return (
    <span className="relative inline-flex group">
      {cloneElement(children, { 'aria-describedby': id })}
      <span
        role="tooltip"
        id={id}
        className={`pointer-events-none absolute left-1/2 -translate-x-1/2 ${pos} z-30 whitespace-nowrap rounded-md border border-brand-border bg-brand-raised px-2 py-1 text-[11px] text-gray-200 shadow-pop opacity-0 transition-opacity duration-150 group-hover:opacity-100 group-focus-within:opacity-100`}
      >
        {text}
      </span>
    </span>
  )
}

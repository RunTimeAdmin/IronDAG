import type { ReactNode } from 'react'

interface Props {
  title?: ReactNode
  /** Small text after the title, such as a count or a live note. */
  meta?: ReactNode
  actions?: ReactNode
  children: ReactNode
  className?: string
  /** Body padding. Lists use `false` and pad their own rows. */
  padded?: boolean
  as?: 'section' | 'div'
}

export function Panel({ title, meta, actions, children, className = '', padded = true, as = 'section' }: Props) {
  const Tag = as
  return (
    <Tag className={`bg-brand-card/90 border border-brand-border rounded-xl shadow-panel ${className}`}>
      {(title || actions) && (
        <header className="flex items-center justify-between gap-3 px-4 h-11 border-b border-brand-border">
          <div className="flex items-baseline gap-2 min-w-0">
            {title && <h2 className="text-sm font-semibold text-white truncate">{title}</h2>}
            {meta && <span className="text-xs text-brand-muted tnum truncate">{meta}</span>}
          </div>
          {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
        </header>
      )}
      <div className={padded ? 'p-4' : ''}>{children}</div>
    </Tag>
  )
}

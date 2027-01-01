import { forwardRef, type ButtonHTMLAttributes } from 'react'

type Variant = 'primary' | 'ghost' | 'subtle'
type Size = 'sm' | 'md' | 'icon'

const VARIANTS: Record<Variant, string> = {
  primary: 'bg-brand-orange text-brand-dark hover:bg-[#FF7D1F] font-semibold',
  ghost: 'border border-brand-border text-gray-300 hover:text-white hover:border-brand-muted',
  subtle: 'text-gray-300 hover:text-white hover:bg-white/[0.05]',
}
const SIZES: Record<Size, string> = {
  sm: 'h-7 px-2.5 text-xs gap-1.5',
  md: 'h-9 px-3.5 text-sm gap-2',
  icon: 'h-7 w-7 justify-center text-sm',
}

interface Props extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant
  size?: Size
  /** For toggles: shows the pressed state and sets aria-pressed. */
  pressed?: boolean
}

export const Button = forwardRef<HTMLButtonElement, Props>(function Button(
  { variant = 'ghost', size = 'md', pressed, className = '', type = 'button', ...rest },
  ref,
) {
  // Pressed is neutral: orange is kept for the one primary action and the selection.
  const on = pressed ? 'bg-white/[0.07] text-white border-white/25' : ''
  return (
    <button
      ref={ref}
      type={type}
      aria-pressed={pressed}
      className={`inline-flex items-center rounded-lg transition-colors disabled:opacity-40 disabled:pointer-events-none ${VARIANTS[variant]} ${SIZES[size]} ${on} ${className}`}
      {...rest}
    />
  )
})

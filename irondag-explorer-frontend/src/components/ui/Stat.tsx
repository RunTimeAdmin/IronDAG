import type { ReactNode } from 'react'

interface Props {
  label: string
  value: ReactNode
  unit?: string
  sub?: ReactNode
  /** Recent values, oldest first, drawn as a sparkline. */
  series?: number[]
  /** Change since the previous sample, shown as an arrow with the sign. */
  trend?: number | null
  accent?: boolean
  loading?: boolean
}

export function Stat({ label, value, unit, sub, series, trend, accent, loading }: Props) {
  return (
    <div className="relative overflow-hidden bg-brand-card/90 border border-brand-border rounded-xl shadow-panel px-4 pt-3.5 pb-3">
      <div className="flex items-center justify-between gap-2">
        <span className="label">{label}</span>
        {trend != null && trend !== 0 && (
          <span className={`font-mono text-[11px] tnum ${trend > 0 ? 'text-emerald-300' : 'text-amber-300'}`}>
            <span aria-hidden>{trend > 0 ? '▲' : '▼'}</span>
            <span className="sr-only">{trend > 0 ? 'up' : 'down'}</span> {Math.abs(trend).toLocaleString()}
          </span>
        )}
      </div>
      {loading ? (
        <div className="skeleton h-7 w-24 mt-2 mb-1" />
      ) : (
        <p className={`mt-1.5 font-mono text-[1.65rem] leading-none tnum ${accent ? 'text-brand-orange' : 'text-white'}`}>
          {value}
          {unit && <span className="ml-1.5 text-xs text-brand-muted font-sans">{unit}</span>}
        </p>
      )}
      <div className="mt-2 flex flex-wrap items-end justify-between gap-x-3 gap-y-1 min-h-[20px]">
        <span className="min-w-0 text-xs leading-snug text-brand-muted">{sub}</span>
        {series && series.length > 1 && <Sparkline values={series} accent={accent} />}
      </div>
    </div>
  )
}

export function Sparkline({ values, accent, width = 72, height = 20 }: { values: number[]; accent?: boolean; width?: number; height?: number }) {
  const min = Math.min(...values)
  const max = Math.max(...values)
  const span = max - min || 1
  const step = (width - 3) / (values.length - 1)
  const pts = values.map((v, i) => `${(i * step).toFixed(1)},${(height - 2 - ((v - min) / span) * (height - 4)).toFixed(1)}`)
  const color = accent ? '#FF6B00' : '#7186A3'
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} aria-hidden className="shrink-0">
      <polyline points={pts.join(' ')} fill="none" stroke={color} strokeWidth={1.25} strokeLinejoin="round" strokeLinecap="round" />
      <circle cx={width - 3} cy={pts[pts.length - 1].split(',')[1]} r={1.8} fill={color} />
    </svg>
  )
}

import { cn } from '@/lib/utils'

export interface StatCardItem {
  label: string
  value: number | string
  tone?: string
  hint?: string
}

export function StatsCardGrid({
  items,
  loading,
}: {
  items: StatCardItem[]
  loading?: boolean
}) {
  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-6">
      {items.map((c) => (
        <div
          key={c.label}
          className="rounded-xl border border-border bg-card px-3.5 py-3 shadow-sm transition-transform duration-150 hover:-translate-y-0.5"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs text-muted-foreground">{c.label}</span>
          </div>
          <div className={cn('mt-1.5 font-mono text-2xl font-semibold tabular-nums', c.tone ?? 'text-foreground')}>
            {loading ? '—' : typeof c.value === 'number' ? c.value.toLocaleString() : (c.value ?? '—')}
          </div>
          {c.hint ? <div className="mt-0.5 truncate text-[10px] text-muted-foreground">{c.hint}</div> : null}
        </div>
      ))}
    </div>
  )
}

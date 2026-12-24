import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

// 情报覆盖与质量概览通栏（UI-DESIGN §5.14 CoverageStrip）：高 52px 通栏卡片；
// 左＝标题(13/600) + 说明(12/ink.5)；右＝「标签: 值」序列，标签 ink.5、
// 值 ink.3 等宽、「·」分隔。

export interface CoverageStat {
  label: string
  value: ReactNode
}

interface CoverageStripProps {
  title: ReactNode
  description?: ReactNode
  stats: CoverageStat[]
  className?: string
}

export default function CoverageStrip({ title, description, stats, className }: CoverageStripProps) {
  return (
    <section
      className={cn(
        'flex min-h-[52px] flex-wrap items-center gap-x-6 gap-y-1 rounded-card border border-line bg-s1 px-4 py-2',
        className
      )}
    >
      <div className="flex min-w-0 flex-wrap items-baseline gap-x-2">
        <span className="text-[13px] font-semibold text-ink-1">{title}</span>
        {description && <span className="text-xs text-ink-5">{description}</span>}
      </div>
      {stats.length > 0 && (
        <div className="ml-auto flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
          {stats.map((stat, idx) => (
            <span key={stat.label} className="flex items-center gap-2">
              {idx > 0 && <span className="text-ink-6" aria-hidden>·</span>}
              <span className="text-ink-5">{stat.label}:</span>
              <span className="font-mono text-ink-3">{stat.value}</span>
            </span>
          ))}
        </div>
      )}
    </section>
  )
}

import type { ReactNode } from 'react'
import { ArrowUpRight } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { cn } from '@/lib/utils'
import SeverityPill from './SeverityPill'
import type { Severity } from './types'

// Feed 列表（UI-DESIGN §5.13 FeedList）：最新收录漏洞 / 高价值发现。
// 行第一层＝严重度胶囊 + 标题(13/600 单行省略) + 右侧相对时间(12/ink.5)；
// 第二层＝VP 芯片 + 分层芯片 + 厂商/产品（chips 透传）。行间 1px line.soft。
// pillVariant：最新收录用描边态、高价值发现用实心态（§6.1）。

export interface FeedEntry {
  id: string | number
  severity?: string | Severity
  title: string
  time?: ReactNode
  /** 第二行芯片区（IdChip、MaturityPill、MetricChip、厂商名…） */
  chips?: ReactNode
  onClick?: () => void
}

interface FeedListProps {
  title: ReactNode
  icon?: LucideIcon
  /** 头部右侧动作（「查看全部 ↗」链接），组件不再自动加图标 */
  extra?: ReactNode
  items: FeedEntry[]
  loading?: boolean
  emptyText?: string
  pillVariant?: 'solid' | 'outline'
  className?: string
}

export default function FeedList({
  title,
  icon: Icon,
  extra,
  items,
  loading,
  emptyText = '暂无数据',
  pillVariant = 'solid',
  className,
}: FeedListProps) {
  return (
    <div className={cn('rounded-card border border-line bg-s1', className)}>
      <header className="flex items-center justify-between gap-3 px-4 pb-1 pt-3.5">
        <div className="flex min-w-0 items-center gap-2">
          {Icon && <Icon className="h-4 w-4 shrink-0 text-ink-4" />}
          <h3 className="truncate text-sm font-semibold text-ink-1">{title}</h3>
        </div>
        {extra && (
          <div className="flex shrink-0 items-center gap-0.5 text-xs text-ink-4">
            {extra}
            <ArrowUpRight className="h-3.5 w-3.5" aria-hidden />
          </div>
        )}
      </header>
      <div>
        {loading ? (
          <div className="space-y-2 px-4 py-4">
            <div className="h-4 w-3/4 animate-pulse rounded bg-s4 motion-reduce:animate-none" />
            <div className="h-4 w-1/2 animate-pulse rounded bg-s4 motion-reduce:animate-none" />
          </div>
        ) : items.length === 0 ? (
          <div className="px-4 py-6 text-center text-xs text-ink-5">{emptyText}</div>
        ) : (
          <ul>
            {items.map((item) => (
              <li key={item.id} className="border-b border-line-soft last:border-b-0">
                <button
                  type="button"
                  onClick={item.onClick}
                  className="flex w-full flex-col gap-1.5 px-4 py-2.5 text-left transition-colors hover:bg-s2"
                >
                  <span className="flex w-full items-center gap-2">
                    {item.severity && <SeverityPill severity={item.severity} variant={pillVariant} />}
                    <span className="min-w-0 flex-1 truncate text-[13px] font-semibold text-ink-1">
                      {item.title}
                    </span>
                    {item.time != null && (
                      <span className="shrink-0 text-xs text-ink-5">{item.time}</span>
                    )}
                  </span>
                  {item.chips != null && (
                    <span className="flex w-full flex-wrap items-center gap-1.5 text-xs text-ink-4">
                      {item.chips}
                    </span>
                  )}
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}

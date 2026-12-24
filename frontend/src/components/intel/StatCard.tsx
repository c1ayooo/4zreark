import type { ReactNode } from 'react'
import { RefreshCw } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { cn } from '@/lib/utils'

// 指标卡（UI-DESIGN §5.5 StatCard）：图标＋标签一行 → 数值(22–24/600) → 可选副行。
// 总览卡带副行高 116px，列表 KPI 无副行高 82px。数值必须来自接口：
// 加载中显示骨架，失败显示「—」和重试入口，绝不能显示成 0。

interface StatCardProps {
  icon?: LucideIcon
  label: string
  /** ReactNode：纯数字或「N / M」组合；加载/失败态组件内部接管 */
  value?: ReactNode
  /** 数值着色（如 text-ok-deep、text-sev-critical）；默认 ink.1 */
  valueClassName?: string
  /** 副行：语义色片段 + ink.5 分隔点（如「T4 验真 38 · T3 权威 200」） */
  sub?: ReactNode
  loading?: boolean
  error?: boolean
  onRetry?: () => void
  /** 可点击下钻到对应筛选的列表页（§5.5 🔶） */
  onClick?: () => void
  className?: string
}

export default function StatCard({
  icon: Icon,
  label,
  value,
  valueClassName,
  sub,
  loading,
  error,
  onRetry,
  onClick,
  className,
}: StatCardProps) {
  const clickable = typeof onClick === 'function' && !loading && !error
  const body = (
    <>
      <div className="flex items-center gap-1.5 text-xs text-ink-4">
        {Icon && <Icon className="h-4 w-4 shrink-0" aria-hidden />}
        <span className="truncate">{label}</span>
      </div>
      {loading ? (
        <div
          className="mt-2 h-7 w-20 animate-pulse rounded-md bg-s4 motion-reduce:animate-none"
          aria-hidden
        />
      ) : error ? (
        <div className="mt-1.5 flex h-7 items-center gap-2">
          <span className="text-[22px] font-semibold leading-none text-ink-4">—</span>
          {onRetry && (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation()
                onRetry()
              }}
              className="inline-flex items-center gap-1 rounded-ctl px-1.5 py-1 text-xs text-ink-4 transition-colors hover:bg-s4 hover:text-ink-2"
            >
              <RefreshCw className="h-3 w-3" />
              重试
            </button>
          )}
        </div>
      ) : (
        <div
          className={cn(
            'mt-1.5 truncate text-[22px] font-semibold leading-7 text-ink-1',
            valueClassName
          )}
        >
          {value}
        </div>
      )}
      {!loading && !error && sub != null && (
        <div className="mt-1 truncate text-xs leading-4 text-ink-5">{sub}</div>
      )}
    </>
  )

  const shell = cn(
    'flex flex-col justify-center rounded-card border border-line bg-s1 p-4 text-left',
    sub == null && !loading ? 'min-h-[82px]' : 'min-h-[116px]',
    clickable && 'cursor-pointer transition-colors hover:bg-s2',
    className
  )

  if (clickable) {
    return (
      <button type="button" onClick={onClick} className={shell}>
        {body}
      </button>
    )
  }
  return <div className={shell}>{body}</div>
}

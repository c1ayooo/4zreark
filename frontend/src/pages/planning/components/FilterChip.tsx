import type { ReactNode } from 'react'
import type { LucideIcon } from 'lucide-react'
import { cn } from '@/lib/utils'

// 筛选芯片（docs/UI-DESIGN.md §5.3）：描边 line.default、圆角 8、高 28px、字 ink.3，
// 激活态为反色（底 #E5E5E5、字 #0A0A0A）。与 pages/intel/components/FilterChip
// 同规格的本地副本——该组件目前是情报页私有，本页按约定不动别的页面目录；
// 后续收敛公共组件时以此处合并。

interface FilterChipProps {
  active?: boolean
  onClick?: () => void
  icon?: LucideIcon
  children: ReactNode
  className?: string
  /** aria 压缩态（role=checkbox 语义，§10） */
  pressed?: boolean
  /** 禁用态：后端暂不支持的筛选用，置灰不可点（悬停 title 说明原因） */
  disabled?: boolean
  /** 原生 title 悬停提示（禁用原因等） */
  title?: string
}

export default function FilterChip({
  active,
  onClick,
  icon: Icon,
  children,
  className,
  pressed,
  disabled,
  title,
}: FilterChipProps) {
  return (
    <button
      type="button"
      aria-pressed={pressed ?? Boolean(active)}
      aria-disabled={disabled || undefined}
      disabled={disabled}
      title={title}
      onClick={onClick}
      className={cn(
        'inline-flex h-7 shrink-0 items-center gap-1.5 rounded-ctl border px-2.5 text-xs leading-none transition-colors',
        active
          ? 'border-transparent bg-inverse text-inverse-fg'
          : 'border-line bg-transparent text-ink-3 hover:bg-s2',
        disabled && 'cursor-not-allowed opacity-50 hover:bg-transparent',
        className
      )}
    >
      {Icon && <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden />}
      {children}
    </button>
  )
}

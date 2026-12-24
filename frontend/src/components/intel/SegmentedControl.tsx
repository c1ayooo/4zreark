import { cn } from '@/lib/utils'

// 分段控件（docs/UI-DESIGN.md §5.2）：容器底 surface.4、圆角 8、内边距 2px、高 28px；
// 激活块底 surface.1 + 1px line.default、字 ink.1；其余字 ink.5。单选，可带计数。
// 用于：图表口径、时间范围、详情页 Tab、/watch 三段切换等互斥成组切换；
// 可带图标、可多选的场景用 FilterChip（§5.3），不在本组件实现。

export interface SegmentOption<T extends string> {
  value: T
  label: React.ReactNode
  /** 计数（渲染成「标签 (N)」） */
  count?: number
  disabled?: boolean
}

interface SegmentedControlProps<T extends string> {
  options: SegmentOption<T>[]
  value: T
  onChange: (value: T) => void
  size?: 'sm' | 'md'
  className?: string
  /** 无障碍：单选组语义（§10） */
  ariaLabel?: string
}

export default function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  size = 'md',
  className,
  ariaLabel,
}: SegmentedControlProps<T>) {
  return (
    <div
      role="radiogroup"
      aria-label={ariaLabel}
      className={cn(
        'inline-flex items-center gap-0.5 rounded-ctl bg-s4 p-0.5',
        size === 'sm' ? 'h-6' : 'h-7',
        className
      )}
    >
      {options.map((opt) => {
        const active = opt.value === value
        return (
          <button
            key={opt.value}
            type="button"
            role="radio"
            aria-checked={active}
            disabled={opt.disabled}
            onClick={() => !active && onChange(opt.value)}
            className={cn(
              'inline-flex h-full items-center gap-1 rounded-[6px] px-2.5 text-xs leading-none transition-colors',
              active
                ? 'border border-line bg-s1 text-ink-1'
                : 'border border-transparent text-ink-5 hover:text-ink-3',
              opt.disabled && 'cursor-not-allowed opacity-50'
            )}
          >
            {opt.label}
            {opt.count !== undefined && <span className="tabular-nums">({opt.count})</span>}
          </button>
        )
      })}
    </div>
  )
}

import { cn } from '@/lib/utils'

// 分段控件（docs/UI-DESIGN.md §5.2）：容器底 surface.4、圆角 8、内边距 2px、高 28px；
// 激活块底 surface.1 ＋ 1px line.default、字 ink.1；其余字 ink.5。单选、互斥成组切换
// （可多选的场景用 FilterChip，见 §5.3）。用于：严重度筛选、载体类型（全部/模板/脚本）等。

export interface SegmentedOption<V extends string = string> {
  value: V
  label: string
}

interface SegmentedControlProps<V extends string = string> {
  options: SegmentedOption<V>[]
  value: V
  onChange: (value: V) => void
  className?: string
  /** aria-label（分段控件按 §10 用单选组语义） */
  ariaLabel?: string
}

export default function SegmentedControl<V extends string = string>({
  options,
  value,
  onChange,
  className,
  ariaLabel,
}: SegmentedControlProps<V>) {
  return (
    <div
      role="radiogroup"
      aria-label={ariaLabel}
      className={cn('inline-flex h-7 items-center gap-0.5 rounded-ctl bg-s4 p-0.5', className)}
    >
      {options.map((opt) => {
        const active = opt.value === value
        return (
          <button
            key={opt.value}
            type="button"
            role="radio"
            aria-checked={active}
            onClick={() => !active && onChange(opt.value)}
            className={cn(
              'inline-flex h-6 items-center whitespace-nowrap rounded-md px-2.5 text-xs leading-none transition-colors',
              active
                ? 'border border-line bg-s1 text-ink-1'
                : 'border border-transparent text-ink-5 hover:text-ink-3'
            )}
          >
            {opt.label}
          </button>
        )
      })}
    </div>
  )
}

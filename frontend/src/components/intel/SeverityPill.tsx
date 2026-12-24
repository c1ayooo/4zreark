import { cn } from '@/lib/utils'
import { SEVERITY_LABELS, toSeverity, type Severity } from './types'

// 严重度胶囊（UI-DESIGN §2.2 / §5.4）：实心态＝底主色白字＋前置圆点；
// 描边态＝软底/描边/软字三件套（§2.2 表格列，令牌在 tailwind.config.js sev.*.soft）。
// unknown 无软胶囊，描边态用中性芯片兜底；全部带文字，不只用颜色表达（§10）。

const SOLID: Record<Severity, string> = {
  critical: 'bg-sev-critical text-white',
  high: 'bg-sev-high text-white',
  medium: 'bg-sev-medium text-inverse-fg',
  low: 'bg-sev-low text-inverse-fg',
  unknown: 'bg-sev-unknown text-inverse-fg',
}

const OUTLINE: Record<Severity, string> = {
  critical: 'border-sev-critical-soft-border bg-sev-critical-soft-bg text-sev-critical-soft-text',
  high: 'border-sev-high-soft-border bg-sev-high-soft-bg text-sev-high-soft-text',
  medium: 'border-sev-medium-soft-border bg-sev-medium-soft-bg text-sev-medium-soft-text',
  low: 'border-sev-low-soft-border bg-sev-low-soft-bg text-sev-low-soft-text',
  unknown: 'border-line-strong bg-s4 text-ink-4',
}

interface SeverityPillProps {
  /** 任意来源的严重度写法，内部统一映射（§4.6 入库映射层口径） */
  severity: string | Severity
  /** solid＝实心（列表严重度列、高价值发现）；outline＝描边（详情标题、最新收录） */
  variant?: 'solid' | 'outline'
  /** 覆盖默认中文文案（严重 / 高危 / 中危 / 低危 / 待评） */
  label?: string
  className?: string
}

export default function SeverityPill({
  severity,
  variant = 'solid',
  label,
  className,
}: SeverityPillProps) {
  const sev = toSeverity(severity)
  return (
    <span
      className={cn(
        'inline-flex h-[18px] shrink-0 items-center gap-1 rounded-full px-2 text-[11px] font-medium leading-none',
        variant === 'solid' ? SOLID[sev] : cn('border', OUTLINE[sev]),
        className
      )}
    >
      <span
        className={cn(
          'h-1 w-1 rounded-full',
          variant === 'solid' ? 'bg-current opacity-80' : 'bg-current'
        )}
      />
      {label ?? SEVERITY_LABELS[sev]}
    </span>
  )
}

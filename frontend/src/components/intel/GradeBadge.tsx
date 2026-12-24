import { Trophy } from 'lucide-react'
import { cn } from '@/lib/utils'

// 质量等级徽章（UI-DESIGN §5.4 GradeBadge）：等宽「95/S」，字 ink.4；
// 最优条目渲染成 ok.tag 徽标「🏆 最优」（§2.2 成功标签色）。

interface GradeBadgeProps {
  score?: number | string
  grade?: string
  best?: boolean
  className?: string
}

export default function GradeBadge({ score, grade, best, className }: GradeBadgeProps) {
  if (best) {
    return (
      <span
        className={cn(
          'inline-flex h-5 shrink-0 items-center gap-1 rounded-chip border border-ok-tag-border bg-ok-tag-bg px-1.5 text-[11px] leading-none text-ok-tag',
          className
        )}
      >
        <Trophy className="h-3 w-3" />
        最优
      </span>
    )
  }
  if (score === undefined && !grade) return null
  return (
    <span className={cn('font-mono text-[11px] leading-none text-ink-4', className)}>
      {score !== undefined ? score : ''}
      {grade ? `/${grade}` : ''}
    </span>
  )
}

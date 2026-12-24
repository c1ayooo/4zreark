import { cn } from '@/lib/utils'
import { TIER_LABELS, toTier, type MaturityTier } from './types'

// 成熟度胶囊（UI-DESIGN §2.2 / §5.4）：
// T4＝紫描边胶囊（描边 #5D0EC0 / 底 #1C0B39 / 字 #C4B5FD），标题旁、列表、feed 通用；
// T3–T1＝中性芯片 + tier 色文字；T0＝中性芯片（底 #222222、字 #A1A1A1）。
// 列表芯片的「T0 仅公告」这类变体文案用 label 覆盖。

const TONES: Record<MaturityTier, string> = {
  T4: 'border-tier-t4border bg-tier-t4bg text-tier-t4',
  T3: 'border-line bg-s4 text-tier-t3',
  T2: 'border-line bg-s4 text-tier-t2',
  T1: 'border-line bg-s4 text-tier-t1',
  T0: 'border-line bg-s4 text-ink-4',
}

interface MaturityPillProps {
  tier: string | number | MaturityTier
  /** 覆盖默认「Tn 中文」文案，如「T0 仅公告」 */
  label?: string
  /** 只显示 Tn 字样，不带中文 */
  short?: boolean
  className?: string
}

export default function MaturityPill({ tier, label, short, className }: MaturityPillProps) {
  const t = toTier(tier)
  const text = label ?? (short ? t : `${t} ${TIER_LABELS[t]}`)
  return (
    <span
      className={cn(
        'inline-flex h-5 shrink-0 items-center rounded-full border px-2 text-[11px] font-medium leading-none',
        TONES[t],
        className
      )}
    >
      {text}
    </span>
  )
}

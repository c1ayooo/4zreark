import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

// 通用小标签（UI-DESIGN §5.4 Tag）：圆角 6、高 20。语义色固定档：
// ai＝AI 紫（AI 速览 / AI 中文提炼）；core＝琥珀描边（核心）；neutral＝中性描边（内置）；
// inverse＝反色（当前生效）；blue/red/green＝语言与用途（Python 蓝 / Ruby·PowerShell·攻击 红 /
// Nuclei YAML·验证·已归档 绿）；script＝中性（脚本）。

export type TagTone = 'ai' | 'neutral' | 'core' | 'inverse' | 'blue' | 'red' | 'green'

const TONES: Record<TagTone, string> = {
  ai: 'border-ai-border bg-ai-bg text-ai',
  neutral: 'border-line bg-transparent text-ink-4',
  core: 'border-warn bg-transparent text-warn-text',
  inverse: 'border-inverse bg-inverse text-inverse-fg',
  blue: 'border-info-border bg-info-bg text-info',
  red: 'border-sev-high-soft-border bg-sev-high-soft-bg text-sev-high-soft-text',
  green: 'border-ok-tag-border bg-ok-tag-bg text-ok-tag',
}

interface TagProps {
  tone?: TagTone
  children: ReactNode
  className?: string
}

export default function Tag({ tone = 'neutral', children, className }: TagProps) {
  return (
    <span
      className={cn(
        'inline-flex h-5 shrink-0 items-center gap-1 rounded-chip border px-1.5 text-[11px] leading-none',
        TONES[tone],
        className
      )}
    >
      {children}
    </span>
  )
}

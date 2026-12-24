import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

// 指标芯片（UI-DESIGN §5.4 MetricChip）：等宽 12px，语义色按 §2.2 固定档位——
// EPSS（琥珀）、本地归档（绿）、CVSS（中性 #27272A/#3F3F46/ink.4）、KEV 在野（红）。

type MetricKind = 'epss' | 'archive' | 'cvss' | 'kev'

const TONES: Record<MetricKind, string> = {
  epss: 'border-epss-border bg-epss-bg text-epss',
  archive: 'border-ok-archive-border bg-ok-archive-bg text-ok-archive',
  cvss: 'border-cvss-border bg-cvss-bg text-ink-4',
  kev: 'border-kev bg-kev-bg text-kev-text',
}

interface MetricChipProps {
  kind: MetricKind
  children: ReactNode
  className?: string
}

export default function MetricChip({ kind, children, className }: MetricChipProps) {
  return (
    <span
      className={cn(
        'inline-flex h-5 shrink-0 items-center gap-1 rounded-chip border px-1.5 font-mono text-[11px] leading-none',
        TONES[kind],
        className
      )}
    >
      {children}
    </span>
  )
}

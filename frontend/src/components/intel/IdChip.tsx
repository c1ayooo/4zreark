import { cn } from '@/lib/utils'

// 编号芯片（UI-DESIGN §5.4 IdChip）：等宽、圆角 6、高 20–22、底 bg.page、描边 line。
// VP 平台编号弱化为 ink.5；CVE / GHSA / EUVD / QVD / CNVD / CNNVD 等外部编号用 ink.1。

interface IdChipProps {
  value: string
  /** true＝弱化（VP- 平台编号）；false＝正常（外部编号） */
  muted?: boolean
  className?: string
}

export default function IdChip({ value, muted = false, className }: IdChipProps) {
  return (
    <span
      title={value}
      className={cn(
        'inline-flex h-5 max-w-full items-center rounded-chip border border-line bg-page px-1.5 font-mono text-[11px] leading-none',
        muted ? 'text-ink-5' : 'text-ink-1',
        className
      )}
    >
      <span className="truncate">{value}</span>
    </span>
  )
}

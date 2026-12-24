import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

// 状态与属性面板（UI-DESIGN §5.8 KvPanel）：右栏 450px、粘性定位由父级排版控制；
// 每行＝左标签(13/ink.4) + 右值(等宽 13/ink.1/右对齐)，行间 1px line.soft；
// 值可折行、过长省略；值可以是胶囊、芯片、彩色文本。

export interface KvItem {
  label: ReactNode
  value: ReactNode
  /** 值的附加样式（如 text-ok、text-sev-critical-soft-text） */
  valueClassName?: string
}

interface KvPanelProps {
  title?: ReactNode
  items: KvItem[]
  /** 面板底部追加内容（操作按钮等） */
  footer?: ReactNode
  className?: string
}

export default function KvPanel({ title = '状态与属性', items, footer, className }: KvPanelProps) {
  return (
    <div className={cn('rounded-card border border-line bg-s1', className)}>
      <div className="px-4 pb-1 pt-3.5 text-sm font-semibold text-ink-1">{title}</div>
      <dl className="px-4 pb-2">
        {items.map((item, idx) => (
          <div
            // 值可能是组合节点，用序号兜底 key
            key={`${typeof item.label === 'string' ? item.label : 'kv'}-${idx}`}
            className="flex items-start justify-between gap-4 border-b border-line-soft py-2 last:border-b-0"
          >
            <dt className="shrink-0 text-[13px] leading-5 text-ink-4">{item.label}</dt>
            <dd
              className={cn(
                'min-w-0 truncate text-right font-mono text-[13px] leading-5 text-ink-1',
                item.valueClassName
              )}
              title={typeof item.value === 'string' ? item.value : undefined}
            >
              {item.value}
            </dd>
          </div>
        ))}
        {items.length === 0 && (
          <div className="py-4 text-center text-xs text-ink-5">暂无属性</div>
        )}
      </dl>
      {footer && <div className="px-4 pb-4">{footer}</div>}
    </div>
  )
}

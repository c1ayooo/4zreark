import { cn } from '@/lib/utils'

// 详情页 Tab 条（UI-DESIGN §5.9 TabsBar）：容器 surface.3、圆角 10；
// 激活 Tab＝surface.4 底 + 描边 + ink.1 字；其余 ink.5。文案带计数
// （如「HTTP 请求/响应 (1)」「漏洞检测 (30)」）。

export interface TabItem {
  key: string
  label: string
  count?: number
}

interface TabsBarProps {
  tabs: TabItem[]
  active: string
  onChange: (key: string) => void
  className?: string
}

export default function TabsBar({ tabs, active, onChange, className }: TabsBarProps) {
  return (
    <div role="tablist" className={cn('inline-flex items-center gap-1 rounded-[10px] bg-s3 p-1', className)}>
      {tabs.map((tab) => {
        const isActive = tab.key === active
        return (
          <button
            key={tab.key}
            type="button"
            role="tab"
            aria-selected={isActive}
            onClick={() => onChange(tab.key)}
            className={cn(
              'h-7 whitespace-nowrap rounded-lg px-3 text-[13px] leading-none transition-colors',
              isActive
                ? 'border border-line bg-s4 text-ink-1'
                : 'border border-transparent text-ink-5 hover:text-ink-3'
            )}
          >
            {tab.label}
            {typeof tab.count === 'number' ? ` (${tab.count})` : ''}
          </button>
        )
      })}
    </div>
  )
}

import type { ReactNode } from 'react'
import type { LucideIcon } from 'lucide-react'
import { cn } from '@/lib/utils'

// 区块卡片（UI-DESIGN §5.6 SectionCard 与 CardHeader）：
// 底 surface.1、描边 line.default、圆角 12；头部＝图标(14–16) + 标题(14/600)
// + 可选副标题(12/ink.5)，右侧放分段控件或动作链接。代码查看器等自带工具条的
// 内容用 flush 去掉内边距，由子组件自己铺满。

interface SectionCardProps {
  title?: ReactNode
  subtitle?: ReactNode
  icon?: LucideIcon
  /** 头部右侧动作区（分段控件、按钮、链接） */
  extra?: ReactNode
  children: ReactNode
  /** true＝内容区无内边距（代码区、表格通栏） */
  flush?: boolean
  className?: string
  bodyClassName?: string
}

export default function SectionCard({
  title,
  subtitle,
  icon: Icon,
  extra,
  children,
  flush,
  className,
  bodyClassName,
}: SectionCardProps) {
  const hasHeader = Boolean(title || extra)
  return (
    <section className={cn('rounded-card border border-line bg-s1', className)}>
      {hasHeader && (
        <header className="flex min-h-12 items-center justify-between gap-3 px-4 pb-1.5 pt-3.5">
          <div className="flex min-w-0 items-center gap-2">
            {Icon && <Icon className="h-4 w-4 shrink-0 text-ink-4" />}
            {title && <h3 className="truncate text-sm font-semibold text-ink-1">{title}</h3>}
            {subtitle && (
              <span className="truncate text-xs text-ink-5" title={typeof subtitle === 'string' ? subtitle : undefined}>
                {subtitle}
              </span>
            )}
          </div>
          {extra && <div className="flex shrink-0 items-center gap-2">{extra}</div>}
        </header>
      )}
      <div className={cn(!flush && 'px-4 pb-4', bodyClassName)}>{children}</div>
    </section>
  )
}

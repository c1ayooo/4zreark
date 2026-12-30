import type { ReactNode } from 'react'
import { Button } from 'antd'
import { X } from 'lucide-react'

// 统一列表件（UI-DESIGN §5.7 / §6.9 批量条语法的公共实现）：
// TasksPage / PlanningPage / TargetsPanel 的游标分页与选择托盘此前各写一份，
// 交互必然分叉（AGENTS §3.1「同一件事两个写入口」的教训），收敛到这里。

/** 游标分页表尾（上一页/下一页＋「第 N 页 · 本页 X 条」）。隐藏条件由调用方决定。 */
export function CursorPagination({
  page,
  count,
  hasPrev,
  hasNext,
  onPrev,
  onNext,
}: {
  page: number
  count: number
  hasPrev: boolean
  hasNext: boolean
  onPrev: () => void
  onNext: () => void
}) {
  return (
    <div className="flex items-center justify-center gap-2">
      <Button size="small" disabled={!hasPrev} onClick={onPrev}>
        上一页
      </Button>
      <span className="text-muted-foreground px-4 py-2 text-sm">
        第 {page} 页 · 本页 {count} 条
      </span>
      <Button size="small" disabled={!hasNext} onClick={onNext}>
        下一页
      </Button>
    </div>
  )
}

/**
 * 选择托盘（批量条）：`已选 N` ＋ 逐项移除 ＋ 调用方的批量按钮 ＋ 清空。
 * 批量按钮的可用性由调用方按选中子集状态计算；本组件只管选择态的呈现。
 */
export function SelectionTray({
  count,
  labels,
  onRemove,
  onClear,
  children,
}: {
  count: number
  /** id → 展示名；托盘与确认清单共用同一份（§6.9：确认框写明影响范围） */
  labels: Record<string, string>
  onRemove: (id: string) => void
  onClear: () => void
  children?: ReactNode
}) {
  if (count === 0) return null
  return (
    <div className="bg-muted/30 flex flex-wrap items-center gap-2 rounded-md border px-3 py-2 text-sm">
      <span className="text-muted-foreground">
        已选 <span className="text-foreground font-medium">{count}</span> 项
      </span>
      {Object.entries(labels)
        .slice(0, 6)
        .map(([id, label]) => (
          <span
            key={id}
            className="bg-s1 text-ink-3 line-clamp-1 inline-flex max-w-48 items-center gap-1 rounded border px-1.5 py-0.5 text-xs"
            title={label}
          >
            <span className="truncate">{label}</span>
            <button
              type="button"
              aria-label={`移除已选 ${label}`}
              className="hover:text-foreground text-muted-foreground shrink-0"
              onClick={() => onRemove(id)}
            >
              <X className="h-3 w-3" />
            </button>
          </span>
        ))}
      {count > 6 && <span className="text-muted-foreground text-xs">等 {count} 项</span>}
      {children}
      <Button size="small" onClick={onClear}>
        <X className="mr-1 h-4 w-4" />
        取消选择
      </Button>
    </div>
  )
}

/** 确认弹窗用的对象清单摘要：前 n 条真实名字 ＋「等 N 项」。 */
export function summarizeNames(names: string[], n = 8): string {
  if (names.length === 0) return ''
  const head = names.slice(0, n).join('、')
  return names.length > n ? `${head} 等 ${names.length} 项` : head
}

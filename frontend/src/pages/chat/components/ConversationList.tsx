import { useState, type ReactNode } from 'react'
import { Button, Input, Pagination, Tooltip } from 'antd'
import {
  Loader2,
  MessageSquarePlus,
  Pencil,
  Pin,
  PinOff,
  Search,
  Trash2,
} from 'lucide-react'
import ErrorPanel from '@/components/common/ErrorPanel'
import type { Conversation } from '@/api/chat'
import { cn } from '@/lib/utils'

/**
 * 会话列表（对话模块方案 §1/§2.12）：搜索（标题模糊检索）、按时间分组
 * （置顶 / 今天 / 近 7 天 / 更早——置顶是服务端排序的第一分组）、置顶、改名、
 * 删除、分页（默认 page_size=100，与旧脚本「最多 100 条」对齐）。
 * 流式生成中的会话带呼吸点：多会话并行时一眼看出谁还在跑；切换不打断生成。
 */

type GroupKey = 'pinned' | 'today' | 'week' | 'earlier'

const GROUP_ORDER: GroupKey[] = ['pinned', 'today', 'week', 'earlier']

const GROUP_LABELS: Record<GroupKey, string> = {
  pinned: '置顶',
  today: '今天',
  week: '近 7 天',
  earlier: '更早',
}

function groupOf(c: Conversation): GroupKey {
  if (c.pinned_at) return 'pinned'
  const d = new Date(c.updated_at).getTime()
  const now = new Date()
  const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime()
  if (d >= startOfToday) return 'today'
  if (now.getTime() - d < 7 * 86_400_000) return 'week'
  return 'earlier'
}

export interface ConversationListProps {
  items: Conversation[]
  total: number
  page: number
  pageSize: number
  loading: boolean
  error: unknown
  onRetry: () => void
  activeId: string | null
  streamingIds: Set<string>
  q: string
  onQChange: (v: string) => void
  onPageChange: (p: number) => void
  onSelect: (id: string) => void
  onCreate: () => void
  creating: boolean
  onRename: (id: string, title: string) => void
  onDelete: (c: Conversation) => void
  onTogglePin: (c: Conversation) => void
  /** 列表底部的插槽（当前会话的模型 / 额度信息） */
  footer?: ReactNode
}

export default function ConversationList({
  items,
  total,
  page,
  pageSize,
  loading,
  error,
  onRetry,
  activeId,
  streamingIds,
  q,
  onQChange,
  onPageChange,
  onSelect,
  onCreate,
  creating,
  onRename,
  onDelete,
  onTogglePin,
  footer,
}: ConversationListProps) {
  const [renaming, setRenaming] = useState<string | null>(null)
  const [renameText, setRenameText] = useState('')

  const groups = GROUP_ORDER.map((key) => ({
    key,
    items: items.filter((c) => groupOf(c) === key),
  })).filter((g) => g.items.length > 0)

  const commitRename = (id: string) => {
    const title = renameText.trim()
    setRenaming(null)
    if (title) onRename(id, title)
  }

  return (
    <aside className="flex w-[232px] shrink-0 flex-col border-r border-border bg-muted/20">
      {/* 搜索 + 新建 */}
      <div className="space-y-1.5 border-b border-border px-2.5 py-2">
        <div className="flex items-center gap-2">
          <span className="text-[12.5px] font-semibold">对话</span>
          <Button
            size="small"
            type="primary"
            className="ml-auto"
            icon={<MessageSquarePlus size={13} />}
            loading={creating}
            onClick={onCreate}
          >
            新建
          </Button>
        </div>
        <Input
          size="small"
          aria-label="搜索会话"
          placeholder="搜索会话标题"
          allowClear
          prefix={<Search size={12} className="text-ink-4" />}
          value={q}
          onChange={(e) => onQChange(e.target.value)}
        />
      </div>

      {/* 分组列表 */}
      <div className="min-h-0 flex-1 overflow-auto p-1.5">
        {loading && items.length === 0 && (
          <p className="flex items-center gap-1.5 px-2 py-2 text-[11.5px] text-muted-foreground">
            <Loader2 size={12} className="animate-spin" /> 加载会话…
          </p>
        )}
        {error ? (
          <div className="px-1 py-1">
            <ErrorPanel error={error} onRetry={onRetry} title="会话列表加载失败" />
          </div>
        ) : null}
        {!loading && !error && items.length === 0 && (
          <p className="px-2 py-3 text-[11.5px] leading-relaxed text-muted-foreground">
            {q ? '没有匹配的会话，换个关键词试试。' : '还没有会话。点「新建」开始；首条消息会自动成为会话标题。'}
          </p>
        )}
        {groups.map((g) => (
          <div key={g.key}>
            <p className="px-2 pb-0.5 pt-1.5 text-[10px] font-medium text-ink-4">{GROUP_LABELS[g.key]}</p>
            {g.items.map((c) => {
              const active = c.id === activeId
              const streaming = streamingIds.has(c.id)
              return (
                <div
                  key={c.id}
                  role="button"
                  tabIndex={0}
                  className={cn(
                    'group relative mb-0.5 cursor-pointer rounded-md px-2 py-1.5 transition-colors',
                    active ? 'bg-accent text-accent-foreground' : 'hover:bg-muted',
                  )}
                  onClick={() => {
                    if (renaming !== c.id) onSelect(c.id)
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && renaming !== c.id) onSelect(c.id)
                  }}
                >
                  {renaming === c.id ? (
                    <Input
                      size="small"
                      autoFocus
                      aria-label="会话改名"
                      value={renameText}
                      onChange={(e) => setRenameText(e.target.value)}
                      onPressEnter={() => commitRename(c.id)}
                      onBlur={() => commitRename(c.id)}
                      onClick={(e) => e.stopPropagation()}
                    />
                  ) : (
                    <>
                      <div className="flex items-center gap-1 pr-12">
                        {c.pinned_at && <Pin size={10} className="shrink-0 text-ink-4" />}
                        <span className="truncate text-[12.5px] leading-tight" title={c.title}>
                          {c.title || '新对话'}
                        </span>
                        {streaming && (
                          <span
                            className="ml-auto h-1.5 w-1.5 shrink-0 animate-pulse rounded-full bg-primary"
                            title="生成中"
                          />
                        )}
                      </div>
                      <div className="mt-0.5 flex items-center gap-1.5 text-[10px] text-muted-foreground">
                        <span>{c.message_count} 条</span>
                        <span>·</span>
                        <span>{shortTime(c.updated_at)}</span>
                      </div>
                      <div className="absolute right-1 top-1 hidden items-center gap-0.5 group-hover:flex">
                        <Tooltip title={c.pinned_at ? '取消置顶' : '置顶'}>
                          <button
                            type="button"
                            aria-label={c.pinned_at ? '取消置顶' : '置顶'}
                            className="rounded p-1 text-muted-foreground hover:bg-background"
                            onClick={(e) => {
                              e.stopPropagation()
                              onTogglePin(c)
                            }}
                          >
                            {c.pinned_at ? <PinOff size={11} /> : <Pin size={11} />}
                          </button>
                        </Tooltip>
                        <Tooltip title="重命名">
                          <button
                            type="button"
                            aria-label="重命名"
                            className="rounded p-1 text-muted-foreground hover:bg-background"
                            onClick={(e) => {
                              e.stopPropagation()
                              setRenaming(c.id)
                              setRenameText(c.title)
                            }}
                          >
                            <Pencil size={11} />
                          </button>
                        </Tooltip>
                        <Tooltip title="删除">
                          <button
                            type="button"
                            aria-label="删除会话"
                            className="rounded p-1 text-muted-foreground hover:bg-background hover:text-destructive"
                            onClick={(e) => {
                              e.stopPropagation()
                              onDelete(c)
                            }}
                          >
                            <Trash2 size={11} />
                          </button>
                        </Tooltip>
                      </div>
                    </>
                  )}
                </div>
              )
            })}
          </div>
        ))}
      </div>

      {/* 分页 + 底部信息 */}
      {!error && total > pageSize && (
        <div className="border-t border-border px-2 py-1.5">
          <Pagination
            simple
            size="small"
            current={page}
            pageSize={pageSize}
            total={total}
            onChange={(p) => onPageChange(p)}
            className="w-full [&_.ant-pagination-simple-pager]:w-14 [&_.ant-pagination-total-text]:hidden"
          />
        </div>
      )}
      {footer && <div className="border-t border-border px-3 py-2">{footer}</div>}
    </aside>
  )
}

function shortTime(iso: string): string {
  if (!iso) return ''
  const d = new Date(iso)
  const diff = Date.now() - d.getTime()
  if (diff < 60_000) return '刚刚'
  if (diff < 3_600_000) return `${Math.floor(diff / 60_000)} 分钟前`
  if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)} 小时前`
  return `${d.getMonth() + 1}-${d.getDate()}`
}

import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Input, Modal, Select, Switch, Table, Tag } from 'antd'
import type { TableProps } from 'antd'
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Eraser,
  RefreshCw,
  ScrollText,
  Settings,
} from 'lucide-react'

import { taskLogApi, taskLogCategories, type ActionLogRow } from '@/api/tasklogs'
import { taskApi } from '@/api/tasks'
import { projectApi } from '@/api/projects'
import { useAuthStore } from '@/store/auth'
import { useConfirm } from '@/components/common/confirm-provider'
import { useToast } from '@/components/ui/use-toast'
import { statusTagClass } from '@/components/ui/StatusTag'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { cn, formatDate } from '@/lib/utils'

const PAGE_SIZE = 50

interface TaskLogListResponse {
  code: number
  message: string
  data: ActionLogRow[]
  total: number
}

const levelLabel: Record<string, string> = {
  info: '信息',
  success: '成功',
  warn: '警告',
  warning: '警告',
  error: '错误',
}

const jobStatusLabel: Record<string, string> = {
  running: '运行中',
  done: '已完成',
  error: '失败',
  canceled: '已取消',
  queued: '排队中',
  completed: '已完成',
  failed: '失败',
  canceled_icp: '已取消',
}

/** 动作/明细行里算作“错误或警告”的级别（兼容后端可能返回的 warning）。 */
function isProblemLevel(level?: string): boolean {
  return level === 'error' || level === 'warn' || level === 'warning'
}

function actionRowKey(r: ActionLogRow): string {
  return `${r.created_at}-${r.ref}-${r.category}`
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function keywordRegex(keyword: string): RegExp | null {
  const kw = keyword.trim()
  return kw ? new RegExp(escapeRegExp(kw), 'gi') : null
}

/** 统计出现次数（关键字按字面量、忽略大小写匹配，避免用户输入的正则元字符生效）。 */
function countKeywordMatches(text: string, keyword: string): number {
  const regex = keywordRegex(keyword)
  if (!regex || !text) return 0
  let count = 0
  let match: RegExpExecArray | null
  while ((match = regex.exec(text)) !== null) {
    count += 1
    if (match[0].length === 0) regex.lastIndex += 1
  }
  return count
}

function containsKeyword(text: string, keyword: string): boolean {
  const regex = keywordRegex(keyword)
  return regex ? regex.test(text) : true
}

interface HighlightedTextProps {
  text: string
  keyword: string
  /** 本字段第一个匹配在整表/整段结果中的全局序号，用于和当前匹配比对。 */
  startIndex?: number
  /** 当前选中的匹配全局序号；-1 表示没有选中项。 */
  activeIndex?: number
}

/**
 * React 安全的文本高亮：只渲染字符串分片与 <mark> 节点，不拼接 HTML、不使用 dangerouslySetInnerHTML。
 * 关键字先经 escapeRegExp 转义，用户输入的正则元字符按普通字符匹配。
 */
function HighlightedText({ text, keyword, startIndex = 0, activeIndex = -1 }: HighlightedTextProps) {
  const regex = keywordRegex(keyword)
  if (!regex || !text) return <>{text}</>

  const parts: ReactNode[] = []
  let cursor = 0
  let matchNo = 0
  let match: RegExpExecArray | null
  while ((match = regex.exec(text)) !== null) {
    if (match[0].length === 0) {
      regex.lastIndex += 1
      continue
    }
    if (match.index > cursor) parts.push(text.slice(cursor, match.index))
    const globalIndex = startIndex + matchNo
    const active = globalIndex === activeIndex
    parts.push(
      <mark
        key={`${globalIndex}-${match.index}`}
        data-match-index={globalIndex}
        className={
          active
            ? 'rounded-sm bg-orange-400 px-0.5 font-semibold text-zinc-950 ring-2 ring-orange-300 ring-offset-1 ring-offset-background'
            : 'rounded-sm bg-amber-300/90 px-0.5 text-zinc-950'
        }
      >
        {match[0]}
      </mark>,
    )
    matchNo += 1
    cursor = match.index + match[0].length
  }
  if (parts.length === 0) return <>{text}</>
  if (cursor < text.length) parts.push(text.slice(cursor))
  return <>{parts}</>
}

interface RowMatchInfo {
  titleStart: number
  titleCount: number
  detailStart: number
  detailCount: number
}

// 运行日志：跨源聚合所有动作（task_logs / ICP 查询 / 企业采集），
// 按功能分类筛选，支持关键词检索/高亮定位与错误警告快速过滤，支持自动清空时段。
export default function TaskLogsPage() {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const { user } = useAuthStore()
  const isAdmin = user?.role === 'admin'

  const [projectId, setProjectId] = useState('0')
  const [category, setCategory] = useState('')
  const [level, setLevel] = useState('')
  const [q, setQ] = useState('')
  const debouncedQ = useDebouncedValue(q)
  const keyword = debouncedQ.trim()
  const [onlyProblems, setOnlyProblems] = useState(false)
  const [page, setPage] = useState(1)
  const [activeMatch, setActiveMatch] = useState(0)
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [retentionDays, setRetentionDays] = useState(14)
  const [detailRow, setDetailRow] = useState<ActionLogRow | null>(null)
  const tableWrapRef = useRef<HTMLDivElement>(null)

  // 筛选条件或（防抖后的）关键字变化时回到第一页，并把“当前匹配”归零。
  useEffect(() => {
    setPage(1)
    setActiveMatch(0)
  }, [category, level, projectId, keyword])

  // 本页快速过滤/翻页后匹配位置重新开始。
  useEffect(() => {
    setActiveMatch(0)
  }, [onlyProblems, page])

  const projects = useQuery({ queryKey: ['asset-projects'], queryFn: () => projectApi.list() })

  const logs = useQuery({
    queryKey: ['task-logs', projectId, category, level, keyword, page],
    queryFn: () =>
      taskLogApi.list({
        project_id: Number(projectId) || undefined,
        category: category || undefined,
        level: level || undefined,
        q: keyword || undefined,
        page,
        page_size: PAGE_SIZE,
      }) as unknown as Promise<TaskLogListResponse>,
    placeholderData: keepPreviousData,
    // 有运行中任务时自动刷新（后台任务列表同款节奏）
    refetchInterval: 10000,
  })

  const settings = useQuery({
    queryKey: ['tasklog-settings'],
    queryFn: () => taskLogApi.settings(),
    enabled: settingsOpen,
  })

  const rows = logs.data?.data ?? []
  const total = (logs.data as unknown as TaskLogListResponse)?.total ?? 0

  // 后端只有一个 level 精确筛选参数；“仅看错误/警告”先作用于当前页（全量请用上方级别下拉）。
  const visibleRows = useMemo(
    () => (onlyProblems ? rows.filter((r) => isProblemLevel(r.level)) : rows),
    [rows, onlyProblems],
  )

  // 只为当前页已渲染（且过滤后可见）的行统计匹配，并给每个字段分配全局匹配序号。
  const rowMatches = useMemo(() => {
    const byKey = new Map<string, RowMatchInfo>()
    let cursor = 0
    if (keyword) {
      for (const r of visibleRows) {
        const titleCount = countKeywordMatches(r.title || '', keyword)
        const detailCount = countKeywordMatches(r.detail || '', keyword)
        byKey.set(actionRowKey(r), {
          titleStart: cursor,
          titleCount,
          detailStart: cursor + titleCount,
          detailCount,
        })
        cursor += titleCount + detailCount
      }
    }
    return { byKey, total: cursor }
  }, [visibleRows, keyword])

  const activeMatchSafe = rowMatches.total > 0 ? Math.min(activeMatch, rowMatches.total - 1) : 0

  const emptyText =
    rows.length === 0
      ? keyword
        ? '没有匹配的运行日志'
        : '暂无日志（任务执行的动作会实时写入）'
      : onlyProblems
        ? '当前页没有错误或警告日志（可用上方“级别”筛选或翻页查看）'
        : '暂无日志'

  const findRowKeyForMatch = (index: number): string | null => {
    for (const r of visibleRows) {
      const key = actionRowKey(r)
      const info = rowMatches.byKey.get(key)
      if (info && index >= info.titleStart && index < info.detailStart + info.detailCount) return key
    }
    return null
  }

  const scrollToRow = (rowKey: string | null) => {
    if (!rowKey) return
    const wrap = tableWrapRef.current
    if (!wrap) return
    const tr = Array.from(wrap.querySelectorAll<HTMLElement>('tr[data-row-key]')).find(
      (node) => node.getAttribute('data-row-key') === rowKey,
    )
    tr?.scrollIntoView({ block: 'nearest', behavior: 'smooth' })
  }

  const goToMatch = (delta: number) => {
    if (rowMatches.total === 0) return
    const next = (activeMatchSafe + delta + rowMatches.total) % rowMatches.total
    setActiveMatch(next)
    const targetKey = findRowKeyForMatch(next)
    requestAnimationFrame(() => scrollToRow(targetKey))
  }

  const saveSettings = useMutation({
    mutationFn: () => taskLogApi.saveSettings(retentionDays),
    onSuccess: (res) => {
      toast({ title: '自动清空时段已保存', description: `按新时段清理了 ${res.data?.purged ?? 0} 条过期日志` })
      queryClient.invalidateQueries({ queryKey: ['tasklog-settings'] })
      setSettingsOpen(false)
    },
    onError: (e: any) =>
      toast({ title: '保存失败', description: e?.message, variant: 'destructive' }),
  })

  const purge = useMutation({
    mutationFn: () => taskLogApi.purge(),
    onSuccess: (res) => {
      toast({ title: '已清空', description: `${res.data?.purged ?? 0} 条日志` })
      queryClient.invalidateQueries({ queryKey: ['task-logs'] })
    },
    onError: (e: any) =>
      toast({ title: '清空失败', description: e?.message, variant: 'destructive' }),
  })

  const columns: TableProps<ActionLogRow>['columns'] = [
    {
      title: '时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 160,
      render: (_, r) => <span className="font-mono text-xs text-muted-foreground">{formatDate(r.created_at)}</span>,
    },
    {
      title: '功能',
      dataIndex: 'category',
      key: 'category',
      width: 110,
      render: (_, r) => {
        const cat = taskLogCategories.find((c) => c.value === r.category)
        return <Tag className={statusTagClass('outline')}>{cat?.label ?? r.category}</Tag>
      },
    },
    {
      title: '动作',
      dataIndex: 'title',
      key: 'title',
      render: (_, r) => {
        const info = rowMatches.byKey.get(actionRowKey(r))
        return (
          <span className="text-sm">
            <HighlightedText
              text={r.title || ''}
              keyword={keyword}
              startIndex={info?.titleStart ?? 0}
              activeIndex={activeMatchSafe}
            />
          </span>
        )
      },
    },
    {
      title: '级别',
      dataIndex: 'level',
      key: 'level',
      width: 80,
      render: (_, r) => (
        <Tag
          className={statusTagClass(
            r.level === 'error' ? 'destructive' : r.level === 'success' ? 'success' : r.level === 'warn' || r.level === 'warning' ? 'warning' : 'outline'
          )}
        >
          {levelLabel[r.level] ?? r.level}
        </Tag>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 90,
      render: (_, r) => (r.status ? <span className="text-xs text-muted-foreground">{jobStatusLabel[r.status] ?? r.status}</span> : <span className="text-muted-foreground/50">—</span>),
    },
    {
      title: '详情',
      dataIndex: 'detail',
      key: 'detail',
      // 搜索时展开详情，保证被命中的片段（以及当前匹配）不会被省略号截断。
      ellipsis: !keyword,
      render: (_, r) => {
        const info = rowMatches.byKey.get(actionRowKey(r))
        return (
          <span className="text-muted-foreground text-xs">
            {r.detail ? (
              <HighlightedText
                text={r.detail}
                keyword={keyword}
                startIndex={info?.detailStart ?? 0}
                activeIndex={activeMatchSafe}
              />
            ) : (
              '—'
            )}
          </span>
        )
      },
    },
  ]

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-bold">
            <ScrollText className="h-6 w-6" /> 运行日志
          </h1>
          <p className="text-muted-foreground mt-1 text-sm">
            跨源聚合所有动作：扫描任务运行日志、ICP 查询、企业采集；支持关键词高亮定位与错误/警告快速过滤
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button size="small" onClick={() => logs.refetch()} disabled={logs.isFetching}>
            <RefreshCw className={cn('mr-2 h-4 w-4', logs.isFetching && 'animate-spin')} /> 刷新
          </Button>
          {isAdmin && (
            <>
              <Button size="small" onClick={() => setSettingsOpen(true)}>
                <Settings className="mr-2 h-4 w-4" /> 自动清空
              </Button>
              <Button
                size="small"
                danger
                onClick={async () => {
                  if (await confirm('清空全部任务运行日志？此操作不可恢复。')) purge.mutate()
                }}
                disabled={purge.isPending}
              >
                <Eraser className="mr-2 h-4 w-4" /> 清空日志
              </Button>
            </>
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Select
          className="w-44"
          placeholder="全部功能"
          value={category || undefined}
          onChange={(v) => setCategory(v || '')}
          allowClear
          options={taskLogCategories}
        />
        <Select
          className="w-36"
          placeholder="全部资产组"
          value={projectId === '0' ? undefined : projectId}
          onChange={(v) => setProjectId(v || '0')}
          allowClear
          options={(projects.data?.data ?? []).map((p) => ({ value: String(p.id), label: p.name }))}
          showSearch
          optionFilterProp="label"
        />
        <Select
          className="w-32"
          placeholder="全部级别"
          value={level || undefined}
          onChange={(v) => setLevel(v || '')}
          allowClear
          options={[
            { value: 'info', label: '信息' },
            { value: 'success', label: '成功' },
            { value: 'warn', label: '警告' },
            { value: 'error', label: '错误' },
          ]}
        />
        <Input
          className="w-64"
          placeholder="搜索动作 / 详情（支持高亮定位）"
          value={q}
          onChange={(e) => {
            setQ(e.target.value)
            setPage(1)
          }}
          allowClear
        />
        {keyword && (
          <div className="flex items-center gap-1" role="group" aria-label="关键词匹配定位">
            <span className="text-muted-foreground min-w-[82px] text-xs tabular-nums">
              {rowMatches.total > 0 ? `${activeMatchSafe + 1} / ${rowMatches.total} 处匹配` : '0 处匹配'}
            </span>
            <Button
              size="small"
              icon={<ChevronUp className="h-3.5 w-3.5" />}
              aria-label="上一处匹配"
              title="上一处匹配"
              disabled={rowMatches.total === 0}
              onClick={() => goToMatch(-1)}
            />
            <Button
              size="small"
              icon={<ChevronDown className="h-3.5 w-3.5" />}
              aria-label="下一处匹配"
              title="下一处匹配"
              disabled={rowMatches.total === 0}
              onClick={() => goToMatch(1)}
            />
          </div>
        )}
        <Button
          size="small"
          type={onlyProblems ? 'primary' : 'default'}
          aria-pressed={onlyProblems}
          title="在当前页中只显示错误和警告级别的日志；跨页筛选请使用上方“级别”下拉"
          onClick={() => setOnlyProblems((v) => !v)}
        >
          <AlertTriangle className={cn('mr-1.5 h-3.5 w-3.5', !onlyProblems && 'text-amber-500')} />
          仅错误/警告
        </Button>
        <span className="text-muted-foreground ml-auto text-sm">
          {logs.isFetching && <span className="mr-2 text-xs">更新中…</span>}
          {onlyProblems ? `本页 ${visibleRows.length} / ${rows.length} 条 · 共 ${total} 条` : `${total} 条`}
        </span>
      </div>

      <div ref={tableWrapRef} className="rounded-lg border">
        <Table<ActionLogRow>
          columns={columns}
          dataSource={visibleRows}
          rowKey={actionRowKey}
          loading={logs.isLoading}
          size="small"
          locale={{ emptyText }}
          onRow={(r) => ({
            className: 'cursor-pointer',
            onClick: () => setDetailRow(r),
          })}
          pagination={{
            current: page,
            pageSize: PAGE_SIZE,
            total,
            showSizeChanger: false,
            onChange: (p) => setPage(p),
          }}
        />
      </div>

      <Modal open={settingsOpen} onCancel={() => setSettingsOpen(false)} title="日志自动清空" footer={null} width={420}>
        <div className="space-y-4">
          <div className="space-y-1">
            <label className="text-sm font-medium">留存时段（天）</label>
            <div className="flex items-center gap-2">
              <Input
                type="number"
                min={1}
                max={365}
                value={retentionDays}
                onChange={(e) => setRetentionDays(Number(e.target.value) || 14)}
              />
              <span className="text-muted-foreground text-sm">天前的日志自动删除</span>
            </div>
            <p className="text-muted-foreground text-xs">
              每小时自动清理一次；保存时会立即按新时段清理一次。当前设置：{settings.data?.data?.retention_days ?? 14} 天。
            </p>
          </div>
          <Button type="primary" block loading={saveSettings.isPending} onClick={() => saveSettings.mutate()}>
            保存并立即清理
          </Button>
        </div>
      </Modal>

      <Modal
        open={!!detailRow}
        onCancel={() => setDetailRow(null)}
        footer={
          <Button onClick={() => setDetailRow(null)}>关闭</Button>
        }
        title={
          <span className="flex items-center gap-2">
            <ScrollText className="h-4 w-4" />
            运行日志详情
            {detailRow && <Tag className={statusTagClass('outline')}>{detailRow.title}</Tag>}
          </span>
        }
        width={720}
      >
        {detailRow && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <Tag className={statusTagClass(
                detailRow.level === 'error' ? 'destructive' : detailRow.level === 'success' ? 'success' : detailRow.level === 'warn' || detailRow.level === 'warning' ? 'warning' : 'outline'
              )}>
                {levelLabel[detailRow.level] ?? detailRow.level}
              </Tag>
              {detailRow.status && (
                <span className="text-muted-foreground text-xs">状态：{jobStatusLabel[detailRow.status] ?? detailRow.status}</span>
              )}
              <span className="text-muted-foreground text-xs">{formatDate(detailRow.created_at)}</span>
            </div>
            {detailRow.detail && (
              <div className="text-muted-foreground rounded-md bg-muted/50 px-3 py-2 text-xs">{detailRow.detail}</div>
            )}
            {/* 运行明细（该任务的 task_logs，支持检索/高亮/仅错误警告/自动滚动） */}
            <TaskLogLines taskId={detailRow.ref} initialQuery={keyword} />
          </div>
        )}
      </Modal>
    </div>
  )
}


interface TaskLogLinesProps {
  taskId: string
  /** 主列表当前关键字，打开详情时带入；为空则展示全部。 */
  initialQuery?: string
}

// 任务运行明细：拉取该任务的 task_logs 行（后端按 created_at desc 返回最新 200 行），
// 这里反转为时间正序展示（最新在底部），以便“自动滚动到底部”跟随最新日志。
// 支持关键词高亮定位、仅错误/警告过滤（在全部已加载明细上生效）与自动滚动暂停/恢复。
function TaskLogLines({ taskId, initialQuery = '' }: TaskLogLinesProps) {
  const [q, setQ] = useState(initialQuery)
  const keyword = q.trim()
  const [onlyProblems, setOnlyProblems] = useState(false)
  const [autoScroll, setAutoScroll] = useState(true)
  const [activeMatch, setActiveMatch] = useState(0)
  const scrollRef = useRef<HTMLDivElement>(null)
  const lineEls = useRef(new Map<object, HTMLDivElement>())

  // 主列表关键字变化时同步到详情检索框。
  useEffect(() => {
    setQ(initialQuery)
  }, [initialQuery])

  const logs = useQuery({
    queryKey: ['tasklog-lines', taskId],
    queryFn: () => taskApi.getTaskLogs(taskId, { pageSize: 200 }),
    staleTime: 30_000,
  })

  const allLines = logs.data?.data?.list ?? []
  const lineList = logs.data?.data?.list

  // 时间正序：最新一条在底部。
  const chronological = useMemo(() => {
    const filtered = allLines.filter(
      (l) =>
        (!onlyProblems || isProblemLevel(l.level)) &&
        (!keyword || containsKeyword(l.message || '', keyword)),
    )
    return filtered.reverse()
  }, [allLines, onlyProblems, keyword])

  // 每行匹配计数与全局起始序号（按展示顺序统计，用于上一条/下一条定位）。
  const lineMatches = useMemo(() => {
    const counts: number[] = []
    const starts: number[] = []
    let cursor = 0
    for (const l of chronological) {
      starts.push(cursor)
      const count = keyword ? countKeywordMatches(l.message || '', keyword) : 0
      counts.push(count)
      cursor += count
    }
    return { counts, starts, total: cursor }
  }, [chronological, keyword])

  const activeMatchSafe = lineMatches.total > 0 ? Math.min(activeMatch, lineMatches.total - 1) : 0

  useEffect(() => {
    setActiveMatch(0)
  }, [keyword, onlyProblems, taskId])

  // 自动滚动：开启时，新日志到达/重新拉取后滚到底部（最新一条）；关闭即暂停并保持当前位置。
  useEffect(() => {
    if (!autoScroll) return
    const el = scrollRef.current
    if (el) el.scrollTop = el.scrollHeight
  }, [autoScroll, lineList])

  const scrollLineIntoView = (target: object | undefined) => {
    if (!target) return
    const container = scrollRef.current
    const line = lineEls.current.get(target)
    if (!container || !line) return
    const top = line.offsetTop
    const bottom = top + line.offsetHeight
    const viewTop = container.scrollTop
    const viewBottom = viewTop + container.clientHeight
    if (top < viewTop) container.scrollTop = Math.max(0, top - 4)
    else if (bottom > viewBottom) container.scrollTop = bottom - container.clientHeight + 4
  }

  const goToLineMatch = (delta: number) => {
    if (lineMatches.total === 0) return
    const next = (activeMatchSafe + delta + lineMatches.total) % lineMatches.total
    setActiveMatch(next)
    const lineIndex = lineMatches.starts.findIndex(
      (start, i) => next >= start && next < start + (lineMatches.counts[i] ?? 0),
    )
    const target = lineIndex >= 0 ? chronological[lineIndex] : undefined
    if (!target) return
    requestAnimationFrame(() => scrollLineIntoView(target))
  }

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-muted-foreground text-xs">
          运行明细（
          {chronological.length === allLines.length
            ? `${allLines.length} 行`
            : `${chronological.length} / ${allLines.length} 行`}
          <span className="ml-1 opacity-70">· 最新在底部</span>）
        </span>
        <div className="ml-auto flex flex-wrap items-center gap-1.5">
          <Input
            className="w-48"
            size="small"
            placeholder="检索日志（高亮定位）…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            allowClear
          />
          <Button
            size="small"
            type={onlyProblems ? 'primary' : 'default'}
            aria-pressed={onlyProblems}
            title="只显示错误和警告级别的运行明细"
            onClick={() => setOnlyProblems((v) => !v)}
          >
            <AlertTriangle className={cn('mr-1 h-3.5 w-3.5', !onlyProblems && 'text-amber-500')} />
            仅错误/警告
          </Button>
          <span
            className="text-muted-foreground flex items-center gap-1.5 text-xs"
            title="开启后，有新日志时自动滚动到底部（最新一条）；关闭后保持在当前位置，可随时重新开启"
          >
            <Switch
              size="small"
              checked={autoScroll}
              onChange={(checked) => setAutoScroll(checked)}
              aria-label="自动滚动到底部"
            />
            自动滚动
          </span>
        </div>
      </div>

      {keyword && (
        <div className="flex flex-wrap items-center gap-1.5 text-xs" role="group" aria-label="明细关键词匹配定位">
          <span className={cn('tabular-nums', lineMatches.total === 0 ? 'text-muted-foreground' : 'text-foreground')}>
            {lineMatches.total > 0 ? `匹配 ${activeMatchSafe + 1} / ${lineMatches.total}` : '没有匹配的明细'}
          </span>
          <Button
            size="small"
            type="text"
            className="h-6 px-1.5"
            icon={<ChevronUp className="h-3.5 w-3.5" />}
            aria-label="上一处匹配"
            title="上一处匹配"
            disabled={lineMatches.total === 0}
            onClick={() => goToLineMatch(-1)}
          />
          <Button
            size="small"
            type="text"
            className="h-6 px-1.5"
            icon={<ChevronDown className="h-3.5 w-3.5" />}
            aria-label="下一处匹配"
            title="下一处匹配"
            disabled={lineMatches.total === 0}
            onClick={() => goToLineMatch(1)}
          />
        </div>
      )}

      <div ref={scrollRef} className="relative max-h-72 space-y-1 overflow-auto rounded-md border p-2">
        {logs.isLoading ? (
          <p className="text-muted-foreground p-2 text-sm">加载中…</p>
        ) : chronological.length === 0 ? (
          <p className="text-muted-foreground p-2 text-sm">
            {allLines.length === 0
              ? '该任务暂无运行明细'
              : keyword
                ? '没有匹配的运行明细'
                : '当前没有错误或警告级别的运行明细'}
          </p>
        ) : (
          chronological.map((l, idx) => (
            <div
              key={String(l.id ?? `${l.timestamp}-${idx}`)}
              ref={(el) => {
                if (el) lineEls.current.set(l, el)
                else lineEls.current.delete(l)
              }}
              className="flex items-start gap-2 rounded px-1.5 py-1 text-xs hover:bg-muted/60"
            >
              <span className="text-muted-foreground/70 shrink-0 font-mono">{formatDate(l.timestamp)}</span>
              <span
                className={cn(
                  'shrink-0',
                  l.level === 'error'
                    ? 'text-destructive'
                    : isProblemLevel(l.level)
                      ? 'text-amber-500'
                      : 'text-muted-foreground',
                )}
              >
                {l.level === 'error' ? '✗' : isProblemLevel(l.level) ? '⚠' : '·'}
              </span>
              <span className="whitespace-pre-wrap break-all">
                <HighlightedText
                  text={l.message || ''}
                  keyword={keyword}
                  startIndex={lineMatches.starts[idx] ?? 0}
                  activeIndex={activeMatchSafe}
                />
              </span>
            </div>
          ))
        )}
      </div>
    </div>
  )
}

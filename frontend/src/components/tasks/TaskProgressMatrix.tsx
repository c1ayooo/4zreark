import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { CheckCircle2, Circle, Loader2, MinusCircle, Search, XCircle } from 'lucide-react'
import { Input, Select } from 'antd'

import {
  taskProgressApi,
  type MatrixCellStatus,
  type TaskProgressCell,
  type TaskProgressStage,
} from '@/api/taskProgress'
import { getErrorMessage } from '@/lib/errors'
import { cn } from '@/lib/utils'

const STATUS_META: Record<
  MatrixCellStatus,
  { label: string; className: string; dot: string }
> = {
  done: { label: '已完成', className: 'text-emerald-600 dark:text-emerald-400', dot: 'bg-emerald-500' },
  running: { label: '进行中', className: 'text-blue-600 dark:text-blue-400', dot: 'bg-blue-500' },
  skipped: { label: '已跳过', className: 'text-muted-foreground', dot: 'bg-muted-foreground/40' },
  pending: { label: '待执行', className: 'text-muted-foreground', dot: 'bg-muted-foreground/25' },
  failed: { label: '失败', className: 'text-destructive', dot: 'bg-destructive' },
}

function statusOf(cell: TaskProgressCell | undefined): MatrixCellStatus {
  const s = cell?.status
  if (s === 'done' || s === 'running' || s === 'skipped' || s === 'pending' || s === 'failed') {
    return s
  }
  return 'pending'
}

function StatusIcon({ status }: { status: MatrixCellStatus }) {
  const cls = cn('size-3.5 shrink-0', STATUS_META[status].className)
  if (status === 'done') return <CheckCircle2 className={cls} />
  if (status === 'running') return <Loader2 className={cn(cls, 'animate-spin')} />
  if (status === 'failed') return <XCircle className={cls} />
  if (status === 'skipped') return <MinusCircle className={cls} />
  return <Circle className={cls} />
}

/** 每个目标在哪些阶段有异常/进行中，用于首屏摘要。 */
function summarize(targets: { stages: Record<string, TaskProgressCell> }[], stageIds: string[]) {
  let done = 0
  let running = 0
  let failed = 0
  let pending = 0
  for (const t of targets) {
    for (const id of stageIds) {
      const st = statusOf(t.stages?.[id])
      if (st === 'done') done++
      else if (st === 'running') running++
      else if (st === 'failed') failed++
      else if (st === 'pending') pending++
    }
  }
  return { done, running, failed, pending }
}

export default function TaskProgressMatrix({
  taskId,
  taskStatus,
}: {
  taskId: string
  taskStatus?: string
}) {
  const [keyword, setKeyword] = useState('')
  const [statusFilter, setStatusFilter] = useState<string>('all')

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ['task-progress-matrix', taskId],
    queryFn: () => taskProgressApi.get(taskId),
    enabled: !!taskId,
    refetchInterval: taskStatus === 'running' ? 4000 : false,
  })
  const matrix = data?.data
  const stages: TaskProgressStage[] = matrix?.stages ?? []
  const targets = useMemo(() => matrix?.targets ?? [], [matrix])

  const stageIds = useMemo(() => stages.map((s) => s.id), [stages])
  const summary = useMemo(() => summarize(targets, stageIds), [targets, stageIds])

  const filtered = useMemo(() => {
    const kw = keyword.trim().toLowerCase()
    return targets.filter((t) => {
      if (kw && !t.target.toLowerCase().includes(kw)) return false
      if (statusFilter === 'all') return true
      return stageIds.some((id) => statusOf(t.stages?.[id]) === statusFilter)
    })
  }, [targets, stageIds, keyword, statusFilter])

  if (isLoading) {
    return (
      <div className="flex items-center justify-center py-16 text-sm text-muted-foreground">
        <Loader2 className="mr-2 size-4 animate-spin" />
        正在汇总进度矩阵…
      </div>
    )
  }
  if (isError) {
    return (
      <div className="px-6 py-10 text-sm text-destructive">
        进度矩阵加载失败：{getErrorMessage(error, '请稍后重试')}
      </div>
    )
  }
  if (!matrix || stages.length === 0) {
    return (
      <div className="px-6 py-14 text-center text-sm text-muted-foreground">
        尚未产生可展示的阶段矩阵（任务还没有目标或扫描模块）。
      </div>
    )
  }

  // 状态图例 + 摘要
  const summaryCards: { key: MatrixCellStatus; value: number }[] = [
    { key: 'done', value: summary.done },
    { key: 'running', value: summary.running },
    { key: 'failed', value: summary.failed },
    { key: 'pending', value: summary.pending },
  ]

  return (
    <div className="space-y-3 px-4 py-4">
      <div className="flex flex-wrap items-center gap-2">
        <div className="rounded-md border bg-background px-3 py-1.5 text-xs text-muted-foreground">
          目标 <span className="font-medium text-foreground tabular-nums">{targets.length}</span> 个
          · 阶段 <span className="font-medium text-foreground tabular-nums">{stages.length}</span> 个
          {matrix.truncated && <span className="ml-1 text-amber-600">（仅展示前 {targets.length} 个目标）</span>}
        </div>
        {summaryCards.map(({ key, value }) => (
          <div key={key} className="flex items-center gap-1.5 rounded-md border bg-background px-2.5 py-1.5 text-xs">
            <span className={cn('size-2 rounded-full', STATUS_META[key].dot)} />
            <span className="text-muted-foreground">{STATUS_META[key].label}</span>
            <span className={cn('font-medium tabular-nums', STATUS_META[key].className)}>{value}</span>
          </div>
        ))}
        <div className="ml-auto flex items-center gap-2">
          <Input
            allowClear
            size="small"
            prefix={<Search className="size-3.5 text-muted-foreground" />}
            placeholder="筛选目标"
            className="w-44"
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
          />
          <Select
            size="small"
            className="w-28"
            value={statusFilter}
            onChange={setStatusFilter}
            options={[
              { value: 'all', label: '全部状态' },
              { value: 'running', label: '含进行中' },
              { value: 'failed', label: '含失败' },
              { value: 'pending', label: '含待执行' },
              { value: 'done', label: '含已完成' },
              { value: 'skipped', label: '含已跳过' },
            ]}
          />
        </div>
      </div>

      <div className="overflow-auto rounded-lg border bg-background">
        <table className="min-w-max border-collapse text-xs">
          <thead>
            <tr className="border-b bg-muted/50">
              <th className="sticky left-0 z-20 min-w-[220px] max-w-[320px] border-r bg-muted/95 px-3 py-2 text-left font-medium backdrop-blur">
                目标
              </th>
              {stages.map((stage) => (
                <th
                  key={stage.id}
                  className="min-w-[92px] border-r px-2 py-2 text-center align-bottom font-medium last:border-r-0"
                  title={stage.group ? `${stage.group} · ${stage.label}` : stage.label}
                >
                  <div className="whitespace-nowrap">{stage.label}</div>
                  {stage.group && (
                    <div className="mt-0.5 text-[10px] font-normal text-muted-foreground">{stage.group}</div>
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {filtered.map((row, idx) => (
              <tr
                key={row.target}
                className={cn(
                  'border-b last:border-b-0 hover:bg-muted/30',
                  idx % 2 === 1 && 'bg-muted/10'
                )}
              >
                <td className="sticky left-0 z-10 max-w-[320px] truncate border-r bg-background px-3 py-2 font-mono text-[11px] backdrop-blur">
                  <span title={row.target}>{row.target}</span>
                </td>
                {stages.map((stage) => {
                  const cell = row.stages?.[stage.id]
                  const st = statusOf(cell)
                  const meta = STATUS_META[st]
                  return (
                    <td key={stage.id} className="border-r px-2 py-1.5 text-center align-middle last:border-r-0">
                      <span
                        className={cn(
                          'inline-flex max-w-[150px] items-center gap-1 rounded px-1.5 py-0.5',
                          st === 'failed' && 'bg-destructive/10',
                          st === 'running' && 'bg-blue-500/10',
                          st === 'done' && 'bg-emerald-500/10'
                        )}
                        title={[
                          stage.label,
                          `状态：${meta.label}`,
                          typeof cell?.count === 'number' ? `计数：${cell.count}` : '',
                          cell?.detail || '',
                          cell?.started_at ? `开始：${cell.started_at}` : '',
                          cell?.finished_at ? `结束：${cell.finished_at}` : '',
                        ]
                          .filter(Boolean)
                          .join('\n')}
                      >
                        <StatusIcon status={st} />
                        <span className={cn('truncate', meta.className)}>
                          {typeof cell?.count === 'number' && cell.count > 0 ? cell.count : meta.label}
                        </span>
                      </span>
                    </td>
                  )
                })}
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={stages.length + 1} className="px-4 py-10 text-center text-muted-foreground">
                  没有符合筛选条件的目标
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <div className="text-[11px] text-muted-foreground">
        说明：状态由本任务已落库的结果/阶段进度推导（已完成 / 进行中 / 失败 / 跳过 / 待执行），未执行的阶段不会显示为失败。
        {matrix.generated_at && <span className="ml-2">生成于 {matrix.generated_at}</span>}
      </div>
    </div>
  )
}

import type { ComponentType } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import {
  AlertTriangle,
  ArrowRight,
  PlayCircle,
  FilePlus2,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Target,
} from 'lucide-react'

import { dashboardApi } from '@/api/dashboard'
import { taskApi, type Task } from '@/api/tasks'
import { cn, formatDate } from '@/lib/utils'

const TASK_TYPE_LABEL: Record<string, string> = {
  info_collection: '信息收集',
  subdomain_enum: '子域枚举',
  port_scan: '端口扫描',
  service_identify: '服务识别',
  exposure_scan: '暴露面探测',
  clue_hunt: '存量线索',
  vuln_scan: '漏洞扫描',
  full_scan: '综合扫描',
  custom: '自定义',
}

function statusText(status: string): string {
  if (status === 'running') return '运行中'
  if (status === 'pending') return '排队中'
  if (status === 'failed') return '失败'
  if (status === 'paused') return '已暂停'
  if (status === 'completed') return '已完成'
  if (status === 'cancelled') return '已取消'
  return status
}

function ActionTile({
  label,
  value,
  hint,
  to,
  tone,
  loading,
  icon: Icon,
}: {
  label: string
  value: number
  hint: string
  to: string
  tone: 'default' | 'warning' | 'danger' | 'ok'
  loading?: boolean
  icon: ComponentType<{ className?: string }>
}) {
  return (
    <Link
      to={to}
      className={cn(
        'group flex flex-col justify-between rounded-xl border p-3.5 transition-colors',
        tone === 'warning'
          ? 'border-amber-500/30 bg-amber-500/[0.06] hover:bg-amber-500/10'
          : tone === 'danger'
            ? 'border-red-500/30 bg-red-500/[0.06] hover:bg-red-500/10'
            : tone === 'ok'
              ? 'border-emerald-500/25 bg-emerald-500/[0.05] hover:bg-emerald-500/10'
              : 'border-border bg-card hover:bg-muted/40'
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-muted-foreground">{label}</span>
        <Icon className="h-4 w-4 text-muted-foreground" />
      </div>
      <div className="mt-2 flex items-end justify-between gap-2">
        <span className="font-mono text-2xl font-semibold tabular-nums">
          {loading ? '…' : value.toLocaleString('zh-CN')}
        </span>
        <span className="inline-flex items-center gap-0.5 text-xs text-muted-foreground group-hover:text-foreground">
          去处理 <ArrowRight className="h-3 w-3" />
        </span>
      </div>
      <p className="mt-1.5 text-xs text-muted-foreground">{hint}</p>
    </Link>
  )
}

function TaskRow({ task, destructive }: { task: Task; destructive?: boolean }) {
  return (
    <Link
      to={`/tasks/${task.id}`}
      className="flex items-start justify-between gap-3 rounded-lg border border-border/70 px-3 py-2 transition-colors hover:bg-muted/40"
    >
      <div className="min-w-0 flex-1">
        <div className="truncate text-sm font-medium">{task.name || '未命名任务'}</div>
        <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-muted-foreground">
          <span>{TASK_TYPE_LABEL[task.type] ?? task.type}</span>
          {task.projectId ? <span>资产组 #{task.projectId}</span> : null}
          {task.status === 'running' ? <span>进度 {Math.round(task.progress || 0)}%</span> : null}
          {task.updatedAt ? <span>{formatDate(task.updatedAt)}</span> : null}
        </div>
        {destructive && task.error ? (
          <div className="mt-1 line-clamp-2 text-xs text-red-500">{task.error}</div>
        ) : null}
      </div>
      <span
        className={cn(
          'shrink-0 rounded-chip px-2 py-0.5 text-xs',
          destructive ? 'bg-red-500/10 text-red-500' : 'bg-sky-500/10 text-sky-600'
        )}
      >
        {statusText(task.status)}
      </span>
    </Link>
  )
}

/**
 * 总览工作台：把“现在该做什么”放在第一屏。
 * 数字全部来自 /dashboard/stats、/dashboard/panels 和任务列表接口，不猜 0。
 */
export default function WorkbenchView() {
  const queryClient = useQueryClient()
  const statsQuery = useQuery({
    queryKey: ['dashboard-stats'],
    queryFn: () => dashboardApi.getStats(),
    staleTime: 30_000,
  })
  const panelsQuery = useQuery({
    queryKey: ['dashboard-panels'],
    queryFn: () => dashboardApi.getPanels(),
    refetchInterval: 30_000,
  })
  const runningQuery = useQuery({
    queryKey: ['workbench-tasks', 'running'],
    queryFn: () => taskApi.getTasks({ page: 1, pageSize: 5, status: 'running' }),
    refetchInterval: 5_000,
  })
  const failedQuery = useQuery({
    queryKey: ['workbench-tasks', 'failed'],
    queryFn: () => taskApi.getTasks({ page: 1, pageSize: 5, status: 'failed' }),
  })

  const stats = statsQuery.data?.data
  const panels = panelsQuery.data?.data
  const projects = panels?.projects ?? []
  const pendingTotal = projects.reduce((sum, p) => sum + (p.pending_candidates || 0), 0)
  const runningTasks = runningQuery.data?.data?.list ?? []
  const failedTasks = failedQuery.data?.data?.list ?? []

  const statsLoading = statsQuery.isLoading || panelsQuery.isLoading
  const statsFailed = statsQuery.isError || panelsQuery.isError
  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ['dashboard-stats'] })
    queryClient.invalidateQueries({ queryKey: ['dashboard-panels'] })
    queryClient.invalidateQueries({ queryKey: ['workbench-tasks'] })
    queryClient.invalidateQueries({ queryKey: ['tasks'] })
  }

  return (
    <div className="space-y-4">
      <section className="rounded-card border border-line bg-s2 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-ink-1">我的工作台</h2>
            <p className="mt-0.5 text-xs text-ink-5">
              先处理待确认候选和异常任务，再发起下一轮采集；下方按资产组给出下一步。
            </p>
          </div>
          <button
            type="button"
            onClick={refresh}
            className="inline-flex h-7 items-center gap-1 rounded-ctl border border-line bg-s1 px-2.5 text-xs text-ink-3 hover:bg-s3"
          >
            <RefreshCw className="h-3 w-3" /> 刷新工作台
          </button>
        </div>

        {statsFailed ? (
          <div className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            工作台数据加载失败，以下数字不可信。
            <button type="button" className="underline" onClick={refresh}>
              重试
            </button>
          </div>
        ) : (
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <ActionTile
              label="待确认候选"
              value={pendingTotal}
              hint="发现候选与企业候选；确认后才会进入采集范围"
              to="/collection?type=discovery&status=pending"
              tone={pendingTotal > 0 ? 'warning' : 'default'}
              loading={statsLoading}
              icon={Sparkles}
            />
            <ActionTile
              label="运行中任务"
              value={stats?.tasks.running ?? 0}
              hint="查看进度、暂停或进入任务详情"
              to="/tasks?status=running"
              tone={(stats?.tasks.running ?? 0) > 0 ? 'ok' : 'default'}
              loading={statsLoading}
              icon={PlayCircle}
            />
            <ActionTile
              label="失败任务"
              value={stats?.tasks.failed ?? 0}
              hint="查看失败原因，修正后重新发起"
              to="/tasks?status=failed"
              tone={(stats?.tasks.failed ?? 0) > 0 ? 'danger' : 'default'}
              loading={statsLoading}
              icon={ShieldAlert}
            />
            <ActionTile
              label="最近新增资产"
              value={stats?.assets.recentlyAdded ?? 0}
              hint="去资产搜索核对新站点、查看指纹与状态"
              to="/assets"
              tone="default"
              loading={statsLoading}
              icon={Target}
            />
          </div>
        )}
      </section>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)]">
        <section className="rounded-card border border-line bg-s2 p-4">
          <div className="mb-3 flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-ink-1">资产组采集进度</h2>
              <p className="mt-0.5 text-xs text-ink-5">每个资产组的待确认数、采集状态和下一步入口</p>
            </div>
            <Link to="/collection" className="shrink-0 text-xs text-sky-600 hover:underline">
              全部采集目标
            </Link>
          </div>

          {panelsQuery.isLoading ? (
            <div className="space-y-2">
              {[0, 1, 2].map((i) => (
                <div key={i} className="h-12 animate-pulse rounded-lg bg-muted/60" />
              ))}
            </div>
          ) : panelsQuery.isError ? (
            <div className="rounded-lg border border-amber-500/30 px-3 py-3 text-xs text-amber-600">
              资产组进度加载失败，请刷新重试。
            </div>
          ) : projects.length === 0 ? (
            <div className="rounded-lg border border-dashed border-border px-4 py-6 text-center text-sm text-muted-foreground">
              还没有资产组。
              <Link to="/projects" className="ml-1 text-sky-600 hover:underline">
                先创建资产组并添加种子
              </Link>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-border text-xs text-muted-foreground">
                    <th className="pb-2 pr-3 font-medium">资产组</th>
                    <th className="pb-2 pr-3 font-medium">站点 / 种子</th>
                    <th className="pb-2 pr-3 font-medium">待确认</th>
                    <th className="pb-2 pr-3 font-medium">采集状态</th>
                    <th className="pb-2 font-medium">下一步</th>
                  </tr>
                </thead>
                <tbody>
                  {projects.map((p) => (
                    <tr key={p.id} className="border-b border-border/60 last:border-0">
                      <td className="py-2.5 pr-3">
                        <div className="max-w-[180px] truncate font-medium">{p.name}</div>
                        <div className="text-xs text-muted-foreground">{p.code || `#${p.id}`}</div>
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-xs tabular-nums">
                        {p.sites} / {p.seeds}
                      </td>
                      <td className="py-2.5 pr-3">
                        <span
                          className={cn(
                            'font-mono text-sm tabular-nums',
                            p.pending_candidates > 0 && 'font-semibold text-amber-600'
                          )}
                        >
                          {p.pending_candidates}
                        </span>
                      </td>
                      <td className="py-2.5 pr-3 text-xs">
                        {p.collecting > 0 ? (
                          <span className="inline-flex items-center gap-1 text-sky-600">
                            <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-sky-500" />
                            采集中
                          </span>
                        ) : p.last_discovery_at ? (
                          <span className="text-muted-foreground">上次发现 {formatDate(p.last_discovery_at)}</span>
                        ) : (
                          <span className="text-muted-foreground">尚无采集记录</span>
                        )}
                      </td>
                      <td className="py-2.5">
                        <div className="flex flex-wrap gap-1.5">
                          <Link
                            to={
                              p.pending_candidates > 0
                                ? `/collection?project_id=${p.id}&type=discovery&status=pending`
                                : `/projects/${p.id}`
                            }
                            className={cn(
                              'inline-flex h-6 items-center rounded-ctl border px-2 text-xs transition-colors',
                              p.pending_candidates > 0
                                ? 'border-amber-500/40 bg-amber-500/10 text-amber-700 hover:bg-amber-500/20 dark:text-amber-300'
                                : 'border-line bg-s1 text-ink-3 hover:bg-s3'
                            )}
                          >
                            {p.pending_candidates > 0 ? '确认候选' : '查看资产组'}
                          </Link>
                          {p.pending_candidates === 0 && (
                            <Link
                              to={`/collection?project_id=${p.id}&type=seed`}
                              className="inline-flex h-6 items-center rounded-ctl border border-line bg-s1 px-2 text-xs text-ink-3 hover:bg-s3"
                            >
                              采集目标
                            </Link>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <div className="space-y-4">
          <section className="rounded-card border border-line bg-s2 p-4">
            <div className="mb-2 flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-ink-1">任务动态</h2>
              <div className="flex items-center gap-2 text-xs">
                <Link to="/tasks" className="text-sky-600 hover:underline">
                  全部任务
                </Link>
                <Link
                  to="/tasks/new"
                  className="inline-flex h-6 items-center gap-1 rounded-ctl border border-line bg-s1 px-2 text-ink-3 hover:bg-s3"
                >
                  <FilePlus2 className="h-3 w-3" /> 创建任务
                </Link>
              </div>
            </div>

            <div className="space-y-3">
              <div>
                <div className="mb-1.5 flex items-center justify-between text-xs">
                  <span className="font-medium text-ink-4">运行中</span>
                  <span className="text-muted-foreground">{runningTasks.length} 条</span>
                </div>
                {runningQuery.isLoading ? (
                  <div className="h-12 animate-pulse rounded-lg bg-muted/60" />
                ) : runningTasks.length === 0 ? (
                  <div className="rounded-lg border border-dashed border-border px-3 py-3 text-xs text-muted-foreground">
                    当前没有运行中的任务。要开始新一轮采集，可以创建任务或到采集目标页添加种子。
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    {runningTasks.map((t) => (
                      <TaskRow key={t.id} task={t} />
                    ))}
                  </div>
                )}
              </div>

              <div>
                <div className="mb-1.5 flex items-center justify-between text-xs">
                  <span className="font-medium text-ink-4">需要关注的失败</span>
                  <Link to="/tasks?status=failed" className="text-muted-foreground hover:text-sky-600">
                    {stats?.tasks.failed ?? 0} 条失败
                  </Link>
                </div>
                {failedQuery.isLoading ? (
                  <div className="h-12 animate-pulse rounded-lg bg-muted/60" />
                ) : failedQuery.isError ? (
                  <div className="rounded-lg border border-amber-500/30 px-3 py-2 text-xs text-amber-600">
                    失败任务列表加载失败。
                  </div>
                ) : failedTasks.length === 0 ? (
                  <div className="rounded-lg border border-dashed border-border px-3 py-3 text-xs text-muted-foreground">
                    最近没有失败任务。
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    {failedTasks.map((t) => (
                      <TaskRow key={t.id} task={t} destructive />
                    ))}
                  </div>
                )}
              </div>
            </div>
          </section>
        </div>
      </div>
    </div>
  )
}

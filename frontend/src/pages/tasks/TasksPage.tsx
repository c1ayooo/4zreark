import { useCallback, useEffect, useState } from 'react'
import { keepPreviousData, useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { taskApi, Task } from '@/api/tasks'
import { projectApi } from '@/api/projects'
import { Button, Input, Progress, Select, Table, Tag } from 'antd'
import type { TableProps } from 'antd'
import { useToast } from '@/components/ui/use-toast'
import EmptyState from '@/components/common/EmptyState'
import { PulseDot } from '@/components/common/PulseDot'
import StatCard from '@/components/intel/StatCard'
import { cn, formatDate, getStatusColor } from '@/lib/utils'
import {
  Plus,
  Search,
  Trash2,
  Eye,
  Play,
  Pause,
  Square,
  RefreshCw,
  RotateCw,
  Activity,
  Clock,
  CheckCircle2,
  XCircle,
  ListChecks,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { Link, useNavigate } from 'react-router-dom'
import { SelectionTray, summarizeNames } from '@/components/common/list'
import {
  TASK_STATUS_LABELS,
  TASK_TYPE_LABELS,
  getListStatusLabel,
  getModuleLabel,
  getRunningStage,
  moduleFailures,
} from './taskMeta'
import { useConfirm } from '@/components/common/confirm-provider'
import { getErrorMessage } from '@/lib/errors'

// URL 状态筛选的合法值（?status=），非法值回落「全部」
const STATUS_VALUES = Object.keys(TASK_STATUS_LABELS)
// URL 任务类型筛选的合法值（?type=），非法值回落「全部」
const TYPE_VALUES = Object.keys(TASK_TYPE_LABELS)

// 指标卡定义：值来自 /tasks/stats 接口的 by_status 聚合
//（§5.5 数值必须来自接口，失败显示 — 不显示 0）；key 同时是 ?status= 的筛选值
const STAT_CARDS: { key: string; label: string; icon: LucideIcon }[] = [
  { key: 'all', label: '全部任务', icon: ListChecks },
  { key: 'running', label: '运行中', icon: Activity },
  { key: 'pending', label: '等待中', icon: Clock },
  { key: 'paused', label: '已暂停', icon: Pause },
  { key: 'completed', label: '已完成', icon: CheckCircle2 },
  { key: 'failed', label: '失败', icon: XCircle },
]

export default function TasksPage() {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()

  // 筛选状态进 URL（?q=&status=&type=&project_id=，§6.9）：初始从 URL 读，
  // 变更后回写，刷新 / 分享链接 / 从任务详情返回都还原完整视图。
  const urlQ = searchParams.get('q') || ''
  const urlStatus = searchParams.get('status')
  const urlType = searchParams.get('type')
  const urlProjectId = searchParams.get('project_id') || ''
  const [search, setSearch] = useState(urlQ)
  const [statusFilter, setStatusFilter] = useState<string>(() =>
    urlStatus && STATUS_VALUES.includes(urlStatus) ? urlStatus : 'all',
  )
  const [typeFilter, setTypeFilter] = useState<string>(() =>
    urlType && TYPE_VALUES.includes(urlType) ? urlType : '',
  )
  const [projectFilter, setProjectFilter] = useState<string>(urlProjectId)
  const [cursorStack, setCursorStack] = useState<Array<string | undefined>>([undefined])
  // 批量选择：跨页、跨筛选保留（UI-DESIGN §6.9，2026-12-30）——行名随抓取累积到
  // selectedNames 供托盘与确认清单展示；批量动作后失败的行保留选中
  const [selectedIds, setSelectedIds] = useState<string[]>([])
  const [selectedNames, setSelectedNames] = useState<Record<string, string>>({})
  const [batchPending, setBatchPending] = useState(false)
  const cursor = cursorStack[cursorStack.length - 1]
  const page = cursorStack.length

  // 归属资产组筛选下拉（?project_id=）：全量清单做映射
  const projectsQuery = useQuery({
    queryKey: ['projects'],
    queryFn: () => projectApi.list(),
    staleTime: 60_000,
  })

  // 外部入口改了 URL 上的 q（导航全局搜索等）：同步进输入框
  useEffect(() => {
    if (urlQ !== search) setSearch(urlQ)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [urlQ])

  // 回写 URL：无筛选时参数省略
  useEffect(() => {
    const next = new URLSearchParams()
    if (search) next.set('q', search)
    if (statusFilter !== 'all') next.set('status', statusFilter)
    if (typeFilter) next.set('type', typeFilter)
    if (projectFilter) next.set('project_id', projectFilter)
    setSearchParams(next, { replace: true })
  }, [search, statusFilter, typeFilter, projectFilter, setSearchParams])

  useEffect(() => {
    setCursorStack([undefined])
  }, [search, statusFilter, typeFilter, projectFilter])

  // 列表与指标卡同源刷新：任何任务状态变化后两者一起失效
  const refreshLists = useCallback(() => {
    queryClient.invalidateQueries({ queryKey: ['tasks'] })
    queryClient.invalidateQueries({ queryKey: ['task-stats'] })
  }, [queryClient])

  const { data, isLoading, refetch } = useQuery({
    queryKey: ['tasks', cursor, search, statusFilter, typeFilter, projectFilter],
    // 切筛选/翻页时保留上一份数据渲染，列表不塌陷（消除点击闪烁）
    placeholderData: keepPreviousData,
    queryFn: () =>
      taskApi.getTasks({
        cursor: cursor ?? '',
        pageSize: 10,
        search,
        status: statusFilter === 'all' ? undefined : statusFilter,
        type: typeFilter || undefined,
        projectId: projectFilter ? Number(projectFilter) : undefined,
      }),
    refetchInterval: (query) => {
      // 只有存在运行中/排队的任务才自动刷新，列表静止时不打后端
      const list = query.state.data?.data?.list
      return list?.some((t) => t.status === 'running' || t.status === 'pending') ? 5000 : false
    },
  })

  const startMutation = useMutation({
    mutationFn: taskApi.startTask,
    onSuccess: () => {
      toast({ title: '任务已启动' })
      refreshLists()
    },
    onError: (e) => {
      toast({ title: getErrorMessage(e, '启动任务失败'), variant: 'destructive' })
    },
  })

  const pauseMutation = useMutation({
    mutationFn: taskApi.pauseTask,
    onSuccess: () => {
      toast({ title: '任务已暂停' })
      refreshLists()
    },
    onError: (e) => {
      toast({ title: getErrorMessage(e, '暂停任务失败'), variant: 'destructive' })
    },
  })

  const cancelMutation = useMutation({
    mutationFn: taskApi.cancelTask,
    onSuccess: () => {
      toast({ title: '任务已取消' })
      refreshLists()
    },
    onError: (e) => {
      toast({ title: getErrorMessage(e, '取消任务失败'), variant: 'destructive' })
    },
  })

  const resumeMutation = useMutation({
    mutationFn: taskApi.resumeTask,
    onSuccess: () => {
      toast({ title: '任务已恢复' })
      refreshLists()
    },
    onError: (e) => {
      toast({ title: getErrorMessage(e, '恢复任务失败'), variant: 'destructive' })
    },
  })

  const retryMutation = useMutation({
    mutationFn: taskApi.retryTask,
    onSuccess: () => {
      toast({ title: '任务已重试' })
      refreshLists()
    },
    onError: (e) => {
      toast({ title: getErrorMessage(e, '重试任务失败'), variant: 'destructive' })
    },
  })

  const deleteMutation = useMutation({
    mutationFn: taskApi.deleteTask,
    onSuccess: () => {
      toast({ title: '删除成功' })
      refreshLists()
    },
    onError: (e) => {
      toast({ title: getErrorMessage(e, '删除任务失败'), variant: 'destructive' })
    },
  })

  const tasks = data?.data?.list || []
  const hasMore = data?.data?.hasMore ?? false
  const nextCursor = data?.data?.nextCursor ?? ''

  // 行名累积（托盘逐项移除 / 确认清单展示用）；列表轮询不回退旧名
  useEffect(() => {
    if (tasks.length === 0) return
    setSelectedNames((prev) => {
      let changed = false
      const next = { ...prev }
      for (const t of tasks) {
        if (!next[t.id]) {
          next[t.id] = t.name
          changed = true
        }
      }
      return changed ? next : prev
    })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data])

  // 指标卡（UI-DESIGN §6.9）：整卡可点＝切换对应状态筛选，再点取消；激活卡描边高亮。
  // 数值来自 /tasks/stats；列表有活跃任务时跟随列表节奏轮询，静止时不打后端。
  const statsQuery = useQuery({
    queryKey: ['task-stats'],
    queryFn: taskApi.getStats,
    refetchInterval: tasks.some((t) => t.status === 'running' || t.status === 'pending')
      ? 10000
      : false,
  })
  const stats = statsQuery.data?.data
  const byStatus = stats?.by_status ?? {}
  const statValue = (card: (typeof STAT_CARDS)[number]) =>
    card.key === 'all' ? stats?.total : (byStatus[card.key] ?? 0)
  const clickStatCard = (key: string) =>
    setStatusFilter(key === 'all' || statusFilter === key ? 'all' : key)

  // 批量操作（UI-DESIGN §6.9，2026-12-30）：统一走 POST /tasks/batch（逐项复用单任务
  // 语义）；跨页勾选的行状态本页不可知，按钮只按可见行禁用，越界行由后端逐项报错。
  const selectedTasks = tasks.filter((t) => selectedIds.includes(t.id))
  const hasOffPageSelection = selectedIds.some((id) => !tasks.some((t) => t.id === id))
  const pauseIds = selectedTasks.filter((t) => t.status === 'running').map((t) => t.id)
  const stopIds = selectedTasks.filter((t) => t.status === 'running' || t.status === 'paused').map((t) => t.id)
  // 与单行删除一致：运行中任务不可删（单行按钮 disabled）
  const deleteIds = selectedTasks.filter((t) => t.status !== 'running').map((t) => t.id)

  const runBatchAction = async (action: 'pause' | 'stop' | 'delete') => {
    const ids = action === 'pause' ? pauseIds : action === 'stop' ? stopIds : deleteIds
    if (ids.length === 0 && !hasOffPageSelection) return
    const verb = action === 'pause' ? '暂停' : action === 'stop' ? '停止' : '删除'
    const targetIds = ids.length > 0 ? ids : selectedIds
    const names = targetIds.map((id) => selectedNames[id] || id)
    const apiAction = action === 'stop' ? 'cancel' : action
    const ok = await confirm({
      title: `批量${verb} ${targetIds.length} 个任务？`,
      description:
        action === 'delete'
          ? `将删除 ${targetIds.length} 个任务（${summarizeNames(names)}），任务及其结果索引将被删除，结果历史不可恢复。`
          : `将${verb} ${targetIds.length} 个任务：${summarizeNames(names)}。`,
      destructive: action === 'delete',
    })
    if (!ok) return
    setBatchPending(true)
    try {
      const res = await taskApi.batchTasks(apiAction, targetIds)
      const results = res.data?.results ?? []
      const failedIds = results.filter((r) => !r.ok).map((r) => r.id)
      // 失败的行保留选中（UI-DESIGN §6.9），成功的行移出选择
      setSelectedIds(failedIds)
      refreshLists()
      const firstError = results.find((r) => !r.ok)?.error
      toast({
        title: res.message || `成功 ${res.data?.ok ?? 0} · 失败 ${res.data?.failed ?? 0}`,
        variant: failedIds.length > 0 ? 'destructive' : 'default',
        description: firstError,
      })
    } catch (e) {
      toast({ title: '批量操作失败', description: getErrorMessage(e, '请稍后重试'), variant: 'destructive' })
    } finally {
      setBatchPending(false)
    }
  }

  const rowSelection: TableProps<Task>['rowSelection'] = {
    selectedRowKeys: selectedIds,
    onChange: (keys) => setSelectedIds(keys as string[]),
  }

  const columns: TableProps<Task>['columns'] = [
    {
      title: '任务名称',
      dataIndex: 'name',
      key: 'name',
      render: (_, task) => (
        <div className="font-medium">
          {task.name}
          <div className="mt-1 text-[13px] tabular-nums text-muted-foreground sm:hidden">
            {task.progress}%
          </div>
        </div>
      ),
    },
    {
      title: '类型',
      dataIndex: 'type',
      key: 'type',
      width: 110,
      responsive: ['md'],
      render: (type: string) => TASK_TYPE_LABELS[type] ?? type,
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 170,
      render: (status: Task['status'], task) => {
        // 运行中拼当前阶段（UI-DESIGN §6.9）：进行中 · 子域名枚举；无阶段名只显示进行中
        const stage =
          status === 'running' ? getModuleLabel(getRunningStage(task.progressDetails)) : ''
        // 阶段异常态：completed/running 存在 failed 模块时追加点数（§6.9 2026-12-30）
        const failures = moduleFailures(task.progressDetails)
        return (
          <Tag className={cn(getStatusColor(status))}>
            {status === 'running' && <PulseDot className="mr-1.5 align-[-0.125em]" />}
            {getListStatusLabel(status)}
            {stage && <span className="ml-1 font-normal opacity-90">· {stage}</span>}
            {failures.length > 0 && (
              <span className="ml-1 font-normal opacity-90" title={failures.map(getModuleLabel).join('、')}>
                · {failures.length} 阶段异常
              </span>
            )}
          </Tag>
        )
      },
    },
    {
      title: '进度',
      dataIndex: 'progress',
      key: 'progress',
      width: 190,
      align: 'right',
      responsive: ['sm'],
      render: (_, task) => {
        // 分子/分母：取当前运行模块的 已处理/总数（total=0 为流式阶段，只显示已处理数）
        let fraction = ''
        const stage = getRunningStage(task.progressDetails)
        const mods = task.progressDetails?.modules
        if (task.status === 'running' && stage && mods?.[stage]) {
          const m = mods[stage]
          fraction = m.total > 0 ? `${m.processed}/${m.total}` : `${m.processed} 条`
        }
        return (
          <div className="w-28 text-left md:w-40">
            <Progress percent={task.progress} showInfo={false} strokeWidth={8} />
            <div className="flex justify-between text-xs text-muted-foreground mt-1">
              <span>
                {task.progress}%
                {fraction && <span className="ml-1 font-mono">({fraction})</span>}
              </span>
              {task.status === 'running' && task.progressDetails && (
                <span className="truncate ml-1" title={stage}>
                  {stage ? getModuleLabel(stage) : '扫描中...'}
                </span>
              )}
            </div>
            {task.status === 'running' && task.progressDetails?.estimated_time_left && (
              <div className="text-xs text-muted-foreground">
                剩余: {task.progressDetails.estimated_time_left}
              </div>
            )}
          </div>
        )
      },
    },
    {
      title: '创建时间',
      dataIndex: 'createdAt',
      key: 'createdAt',
      width: 170,
      align: 'right',
      className: 'tabular-nums',
      responsive: ['md'],
      render: (createdAt: string) => formatDate(createdAt),
    },
    {
      title: '操作',
      key: 'actions',
      width: 160,
      render: (_, task) => (
        <div className="flex gap-1">
          {task.status === 'pending' && (
            <Button
              type="text"
              aria-label="启动任务"
              icon={<Play className="h-4 w-4 text-primary" />}
              onClick={() => startMutation.mutate(task.id)}
            />
          )}
          {task.status === 'running' && (
            <Button
              type="text"
              aria-label="暂停任务"
              icon={<Pause className="h-4 w-4 text-amber-600" />}
              onClick={() => pauseMutation.mutate(task.id)}
            />
          )}
          {task.status === 'paused' && (
            <Button
              type="text"
              aria-label="继续任务"
              icon={<Play className="h-4 w-4 text-primary" />}
              onClick={() => resumeMutation.mutate(task.id)}
            />
          )}
          {['running', 'paused'].includes(task.status) && (
            <Button
              type="text"
              danger
              aria-label="停止任务"
              icon={<Square className="h-4 w-4" />}
              onClick={() => cancelMutation.mutate(task.id)}
            />
          )}
          {(task.status === 'failed' || task.status === 'cancelled') && (
            <Button
              type="text"
              aria-label="重试任务"
              icon={<RotateCw className="h-4 w-4 text-muted-foreground" />}
              onClick={() => retryMutation.mutate(task.id)}
            />
          )}
          <Link to={`/tasks/${task.id}`}>
            <Button type="text" aria-label="查看任务" icon={<Eye className="h-4 w-4" />} />
          </Link>
          <Button
            type="text"
            danger
            aria-label="删除任务"
            title="删除任务"
            icon={<Trash2 className="h-4 w-4" />}
            onClick={async () => {
              const ok = await confirm({
                title: `删除任务「${task.name}」？`,
                description: '任务及其结果索引将被删除，结果历史不可恢复。',
                destructive: true,
              })
              if (ok) deleteMutation.mutate(task.id)
            }}
            disabled={task.status === 'running'}
          />
        </div>
      ),
    },
  ]

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <h1 className="text-2xl font-bold">任务管理</h1>
        <div className="flex gap-2">
          <Button size="small" onClick={() => refetch()}>
            <RefreshCw className="h-4 w-4 mr-2" />
            刷新
          </Button>
          <Button type="primary" size="small" onClick={() => navigate('/tasks/new')}>
            <Plus className="h-4 w-4 mr-2" />
            创建任务
          </Button>
        </div>
      </div>

      {/* 指标卡（UI-DESIGN §6.9）：整卡可点即筛选，激活卡描边高亮 */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
        {STAT_CARDS.map((card) => {
          const active = statusFilter === card.key
          return (
            <StatCard
              key={card.key}
              icon={card.icon}
              label={card.label}
              value={statValue(card)}
              valueClassName={card.key === 'failed' ? 'text-destructive' : undefined}
              loading={statsQuery.isPending}
              error={statsQuery.isError}
              onRetry={() => statsQuery.refetch()}
              onClick={() => clickStatCard(card.key)}
              className={active ? 'border-primary ring-1 ring-primary/20' : undefined}
            />
          )
        })}
      </div>

      {/* Filters（§6.9：状态 / 任务类型 / 归属资产组 / 关键词全部写 URL） */}
      <div className="flex flex-wrap gap-4">
        <div className="relative flex-1 max-w-sm min-w-48">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
          <Input
            placeholder="搜索任务..."
            className="pl-9"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <Select
          className="w-40"
          value={statusFilter}
          placeholder="选择状态"
          onChange={(v) => setStatusFilter(v)}
          options={[
            { value: 'all', label: '全部状态' },
            ...Object.entries(TASK_STATUS_LABELS).map(([value, label]) => ({ value, label })),
          ]}
        />
        <Select
          className="w-40"
          value={typeFilter || undefined}
          placeholder="任务类型"
          allowClear
          onChange={(v) => setTypeFilter(v ?? '')}
          options={TYPE_VALUES.map((value) => ({ value, label: TASK_TYPE_LABELS[value] }))}
        />
        <Select
          className="w-44"
          value={projectFilter || undefined}
          placeholder="归属资产组"
          allowClear
          showSearch
          optionFilterProp="label"
          onChange={(v) => setProjectFilter(v ?? '')}
          options={(projectsQuery.data?.data ?? []).map((p) => ({
            value: String(p.id),
            label: p.name,
          }))}
        />
      </div>

      {/* 批量操作条（UI-DESIGN §6.9 SelectionTray）：勾选行后出现在筛选条下方 */}
      <SelectionTray
        count={selectedIds.length}
        labels={Object.fromEntries(selectedIds.map((id) => [id, selectedNames[id] || id]))}
        onRemove={(id) => setSelectedIds((prev) => prev.filter((x) => x !== id))}
        onClear={() => setSelectedIds([])}
      >
        <Button
          size="small"
          disabled={(pauseIds.length === 0 && !hasOffPageSelection) || batchPending}
          onClick={() => runBatchAction('pause')}
        >
          <Pause className="mr-1 h-4 w-4" />
          暂停
        </Button>
        <Button
          size="small"
          disabled={(stopIds.length === 0 && !hasOffPageSelection) || batchPending}
          onClick={() => runBatchAction('stop')}
        >
          <Square className="mr-1 h-4 w-4" />
          停止
        </Button>
        <Button
          size="small"
          danger
          disabled={(deleteIds.length === 0 && !hasOffPageSelection) || batchPending}
          onClick={() => runBatchAction('delete')}
        >
          <Trash2 className="mr-1 h-4 w-4" />
          删除
        </Button>
      </SelectionTray>

      {/* Table */}
      <div className="rounded-lg border">
        <Table<Task>
          columns={columns}
          dataSource={tasks}
          rowKey="id"
          loading={isLoading}
          rowSelection={rowSelection}
          locale={{
            emptyText: (
              <EmptyState
                title="还没有扫描任务"
                hints={['先到资产组或「采集目标」添加域名/公司/证书种子', '再创建任务，对目标做一次信息收集或端口/漏洞扫描']}
                actions={
                  <>
                    <Button size="small" onClick={() => navigate('/collection')}>去添加采集目标</Button>
                    <Button size="small" type="primary" onClick={() => navigate('/tasks/new')}>创建任务</Button>
                  </>
                }
                className="border-0"
              />
            ),
          }}
          pagination={false}
        />
      </div>

      {/* Pagination：游标分页（服务端无 total），保留上一页/下一页 */}
      {(page > 1 || hasMore) && (
        <div className="flex items-center justify-center gap-2">
          <Button
            size="small"
            disabled={page <= 1}
            onClick={() => setCursorStack((stack) => stack.slice(0, -1))}
          >
            上一页
          </Button>
          <span className="px-4 py-2 text-sm text-muted-foreground">
            第 {page} 页 · 本页 {tasks.length} 条
          </span>
          <Button
            size="small"
            disabled={!hasMore || !nextCursor}
            onClick={() => setCursorStack((stack) => [...stack, nextCursor])}
          >
            下一页
          </Button>
        </div>
      )}
    </div>
  )
}

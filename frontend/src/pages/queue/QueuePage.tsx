import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { queueApi, type RiverJobSnapshot, QueueCapacityStatus, QueueCapacityView, QueueTask } from '@/api/queue'
import { Button, Card, InputNumber, Progress, Table, Tabs, Tag, Tooltip } from 'antd'
import type { TableProps } from 'antd'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { useConfirm } from '@/components/common/confirm-provider'
import ErrorPanel from '@/components/common/ErrorPanel'
import RecordDetailDrawer from '@/components/common/RecordDetailDrawer'
import { cn, formatDate } from '@/lib/utils'
import {
  ListTodo,
  RefreshCw,
  Trash2,
  RotateCcw,
  Clock,
  CheckCircle,
  XCircle,
  AlertTriangle,
  Loader2,
  Server,
} from 'lucide-react'
import { statusTagClass } from '@/components/ui/StatusTag'

const statusConfig: Record<string, { label: string; variant: 'default' | 'destructive' | 'outline' | 'secondary'; icon: React.ReactNode }> = {
  pending: { label: '等待中', variant: 'outline', icon: <Clock className="h-3 w-3" /> },
  processing: { label: '处理中', variant: 'default', icon: <Loader2 className="h-3 w-3 animate-spin" /> },
  completed: { label: '已完成', variant: 'secondary', icon: <CheckCircle className="h-3 w-3" /> },
  failed: { label: '失败', variant: 'destructive', icon: <XCircle className="h-3 w-3" /> },
  deadletter: { label: '死信', variant: 'destructive', icon: <AlertTriangle className="h-3 w-3" /> },
}

// shadcn Badge variant → antd Tag 的主题配色（沿用原 CSS 变量，保持视觉不变）
const badgeCls = statusTagClass

// 上次容量应用的回显材料：申请值、被接受的生效值（可能被预算钳制）与后端说明
interface CapacityApplyEcho {
  requested: Record<string, number>
  applied: Record<string, number>
  notes: string[]
}

export default function QueuePage() {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [activeTab, setActiveTab] = useState('overview')
  const [pendingPage, setPendingPage] = useState(1)
  const [deadletterPage, setDeadletterPage] = useState(1)
  // 队列并发热调：每行一个编辑中的草稿（key=队列名）
  const [capDrafts, setCapDrafts] = useState<Record<string, number>>({})
  const [capEcho, setCapEcho] = useState<CapacityApplyEcho | null>(null)

  // 获取队列统计
  const { data: statsData, isLoading: statsLoading, refetch: refetchStats } = useQuery({
    queryKey: ['queue-stats'],
    queryFn: queueApi.getStats,
    refetchInterval: 5000, // 每5秒刷新
  })

  // 获取处理中任务（task_jobs：仅扫描任务）
  const { data: processingData } = useQuery({
    queryKey: ['queue-processing'],
    queryFn: queueApi.getProcessingTasks,
    refetchInterval: 3000,
    enabled: activeTab === 'processing',
  })

  // River 作业（跨所有队列：哨兵/情报/发布/审计等）——真实队列内容
  const { data: riverProcessing } = useQuery({
    queryKey: ['queue-river', 'processing'],
    queryFn: () => queueApi.getRiverJobs('processing'),
    refetchInterval: 3000,
    enabled: activeTab === 'processing',
  })
  const { data: riverPending } = useQuery({
    queryKey: ['queue-river', 'pending'],
    queryFn: () => queueApi.getRiverJobs('pending'),
    refetchInterval: 5000,
    enabled: activeTab === 'pending',
  })
  const riverProcessingList: RiverJobSnapshot[] = riverProcessing?.data || []
  const riverPendingList: RiverJobSnapshot[] = riverPending?.data || []
  const { data: riverFailures, isLoading: failuresLoading } = useQuery({
    queryKey: ['queue-river', 'failed'],
    queryFn: () => queueApi.getRiverJobs('failed', 500),
    refetchInterval: 10000,
    enabled: activeTab === 'failures',
  })
  const riverFailureList: RiverJobSnapshot[] = riverFailures?.data || []

  // 获取待处理任务
  const { data: pendingData, isLoading: pendingLoading } = useQuery({
    queryKey: ['queue-pending', pendingPage],
    queryFn: () => queueApi.getPendingTasks({ page: pendingPage, pageSize: 10 }),
    enabled: activeTab === 'pending',
  })

  // 获取死信队列
  const { data: deadletterData, isLoading: deadletterLoading } = useQuery({
    queryKey: ['queue-deadletter', deadletterPage],
    queryFn: () => queueApi.getDeadLetterTasks({ page: deadletterPage, pageSize: 10 }),
    enabled: activeTab === 'deadletter',
  })

  // 获取Worker状态
  const { data: workersData } = useQuery({
    queryKey: ['queue-workers'],
    queryFn: queueApi.getWorkerStatus,
    refetchInterval: 5000,
    enabled: activeTab === 'workers',
  })

  // 队列并发热调状态（概览区）：403（非 master/all 进程）不重试，页面上如实展示
  const {
    data: capData,
    isLoading: capLoading,
    isError: capIsError,
    error: capError,
    refetch: refetchCapacity,
  } = useQuery({
    queryKey: ['queue-capacity'],
    queryFn: queueApi.getCapacity,
    enabled: activeTab === 'overview',
    refetchInterval: 10000,
    retry: false,
  })

  // 应用队列容量：后端过并发预算钳制，返回每个队列实际接受的值与中文说明
  const capacityMutation = useMutation({
    mutationFn: (queues: Record<string, number>) => queueApi.setCapacity(queues),
    onSuccess: (res, requested) => {
      const applied: Record<string, number> = {}
      for (const key of Object.keys(requested)) {
        applied[key] = res.data?.queues?.[key]?.applied ?? requested[key]
      }
      setCapEcho({ requested, applied, notes: res.data?.notes ?? [] })
      const clamped = Object.keys(requested).filter((k) => applied[k] < requested[k])
      if (clamped.length > 0) {
        toast({
          title: '队列容量已应用（部分被预算钳制）',
          description: clamped.map((k) => `${k}：申请 ${requested[k]} → 生效 ${applied[k]}`).join('；'),
        })
      } else {
        toast({ title: '队列容量已应用' })
      }
      queryClient.invalidateQueries({ queryKey: ['queue-capacity'] })
    },
    onError: (e) => {
      toast({ title: getErrorMessage(e, '调整队列容量失败'), variant: 'destructive' })
    },
  })

  const saveQueueCapacity = (key: string) => {
    const v = capDrafts[key]
    if (v == null) return
    capacityMutation.mutate({ [key]: v })
  }

  // 重试死信任务
  const retryMutation = useMutation({
    mutationFn: queueApi.retryDeadLetterTask,
    onSuccess: () => {
      toast({ title: '已重新加入队列' })
      queryClient.invalidateQueries({ queryKey: ['queue-deadletter'] })
      queryClient.invalidateQueries({ queryKey: ['queue-stats'] })
    },
    onError: (e) => {
      toast({ title: getErrorMessage(e, '重试失败'), variant: 'destructive' })
    },
  })

  // 清空死信队列
  const clearDeadletterMutation = useMutation({
    mutationFn: queueApi.clearDeadLetter,
    onSuccess: () => {
      toast({ title: '已清空死信队列' })
      queryClient.invalidateQueries({ queryKey: ['queue-deadletter'] })
      queryClient.invalidateQueries({ queryKey: ['queue-stats'] })
    },
    onError: (e) => {
      toast({ title: getErrorMessage(e, '清空失败'), variant: 'destructive' })
    },
  })

  const stats = statsData?.data
  // 成功率只在有已处理样本时才有意义：0 条样本显示「-」，不能把 0/0 算成 100%。
  const processed = stats?.totalProcessed ?? 0
  const successRate = processed > 0 ? Math.round(100 - ((stats?.failed ?? 0) / processed) * 100) : null
  // 健康度看最近 24 小时的滚动窗口：累计失败是历史账本，不能代表当前处理质量。
  const recentCompleted = stats?.recentCompleted ?? 0
  const recentFailed = stats?.recentFailed ?? 0
  const recentProcessed = recentCompleted + recentFailed
  const recentSuccessRate =
    recentProcessed > 0 ? Math.round((recentCompleted / recentProcessed) * 100) : null
  const recentRateColor =
    recentSuccessRate === null
      ? 'text-muted-foreground'
      : recentSuccessRate >= 90
        ? 'text-green-600'
        : recentSuccessRate >= 70
          ? 'text-amber-600'
          : 'text-red-600'
  const processing = processingData?.data || []
  const pending = pendingData?.data?.list || []
  const pendingTotal = pendingData?.data?.total || 0
  const deadletter = deadletterData?.data?.list || []
  const deadletterTotal = deadletterData?.data?.total || 0
  const workers = workersData?.data?.workers || []

  return (
    <div className="space-y-6">
      {/* 页面头部 */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <ListTodo className="h-6 w-6 text-primary" />
          <h1 className="text-2xl font-bold">任务队列</h1>
        </div>
        <Button size="small" onClick={() => refetchStats()}>
          <RefreshCw className="h-4 w-4 mr-2" />
          刷新
        </Button>
      </div>

      {/* 统计卡片 */}
      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-5">
        <Card styles={{ body: { paddingTop: 12, paddingBottom: 12 } }}>
          <div className="flex items-center gap-2 text-sm font-medium">
            <Clock className="h-4 w-4 text-blue-500" />
            等待中
          </div>
          <div className="text-2xl font-bold text-blue-600">
            {statsLoading ? '-' : stats?.pending || 0}
          </div>
        </Card>
        <Card styles={{ body: { paddingTop: 12, paddingBottom: 12 } }}>
          <div className="flex items-center gap-2 text-sm font-medium">
            <Loader2 className="h-4 w-4 text-green-500" />
            处理中
          </div>
          <div className="text-2xl font-bold text-green-600">
            {statsLoading ? '-' : stats?.processing || 0}
          </div>
        </Card>
        <Card styles={{ body: { paddingTop: 12, paddingBottom: 12 } }}>
          <div className="flex items-center gap-2 text-sm font-medium">
            <CheckCircle className="h-4 w-4 text-gray-500" />
            已完成
          </div>
          <div className="text-2xl font-bold">
            {statsLoading ? '-' : stats?.completed || 0}
          </div>
        </Card>
        <Card styles={{ body: { paddingTop: 12, paddingBottom: 12 } }}>
          <div className="flex items-center gap-2 text-sm font-medium">
            <XCircle className="h-4 w-4 text-red-500" />
            失败
          </div>
          <div className="text-2xl font-bold text-red-600">
            {statsLoading ? '-' : stats?.failed || 0}
          </div>
        </Card>
        <Card styles={{ body: { paddingTop: 12, paddingBottom: 12 } }}>
          <div className="flex items-center gap-2 text-sm font-medium">
            <AlertTriangle className="h-4 w-4 text-orange-500" />
            死信
          </div>
          <div className="text-2xl font-bold text-orange-600">
            {statsLoading ? '-' : stats?.deadletter || 0}
          </div>
        </Card>
      </div>

      {/* Worker 状态 */}
      <Card
        title={<span className="text-sm font-medium">Worker 状态</span>}
        extra={<Tag>{stats?.workersActive || 0} / {stats?.workersTotal || 0} 活跃</Tag>}
        styles={{ body: { paddingTop: 12 } }}
      >
        <div className="space-y-2">
          <div className="flex justify-between text-sm">
            <span>平均处理时间</span>
            <span>{stats?.averageProcessTime ? `${stats.averageProcessTime}ms` : '-'}</span>
          </div>
          <Progress
            percent={stats ? (stats.workersActive / Math.max(stats.workersTotal, 1)) * 100 : 0}
            showInfo={false}
          />
        </div>
      </Card>

      {/* 标签页 */}
      <Tabs
        activeKey={activeTab}
        onChange={setActiveTab}
        items={[
          {
            key: 'overview',
            label: '概览',
            children: (
              <div className="space-y-4">
                <QueueCapacityPanel
                  status={capData?.data}
                  loading={capLoading}
                  isError={capIsError}
                  error={capError}
                  onRetry={() => refetchCapacity()}
                  drafts={capDrafts}
                  onDraftChange={(key, v) =>
                    setCapDrafts((d) => {
                      const next = { ...d }
                      if (v == null) delete next[key]
                      else next[key] = v
                      return next
                    })
                  }
                  onSave={(key) => saveQueueCapacity(key)}
                  saving={capacityMutation.isPending}
                  echo={capEcho}
                />
                <div className="grid gap-4 md:grid-cols-2">
                  <Card
                    title={
                      <div>
                        近 24 小时成功率
                        <span className="block text-xs font-normal text-muted-foreground">
                          滚动窗口，避免历史失败长期压低当前健康度
                        </span>
                      </div>
                    }
                  >
                    <div className="flex items-center gap-4">
                      <div className="flex-1">
                        <Progress percent={recentSuccessRate ?? 0} showInfo={false} />
                      </div>
                      <span className={cn('text-2xl font-bold', recentRateColor)}>
                        {recentSuccessRate === null ? '-' : `${recentSuccessRate}%`}
                      </span>
                    </div>
                    <div className="mt-2 text-xs text-muted-foreground">
                      {recentProcessed > 0
                        ? `近 24 小时成功 ${recentCompleted} / 共 ${recentProcessed} 条终态`
                        : '近 24 小时暂无完成样本'}
                      {' · '}
                      历史累计成功率 {successRate === null ? '-' : `${successRate}%`}
                    </div>
                  </Card>
                  <Card
                    title={
                      <div>
                        总处理量
                        <span className="block text-xs font-normal text-muted-foreground">
                          历史处理任务总数
                        </span>
                      </div>
                    }
                  >
                    <div className="text-3xl font-bold">
                      {stats?.totalProcessed || 0}
                    </div>
                  </Card>
                </div>
              </div>
            ),
          },
          {
            key: 'processing',
            label: (
              <>
                处理中
                {stats?.processing ? (
                  <Tag
                    className={cn(
                      'ml-2 inline-flex h-5 w-5 items-center justify-center p-0',
                      badgeCls('default')
                    )}
                  >
                    {stats.processing}
                  </Tag>
                ) : null}
              </>
            ),
            children: (
              <div className="space-y-4">
                <TaskTable
                  tasks={processing}
                  loading={false}
                  emptyText="当前没有正在处理的扫描任务"
                />
                {riverProcessingList.length > 0 && (
                  <div>
                    <div className="mb-1.5 text-xs font-medium text-muted-foreground">
                      River 队列作业（哨兵 / 情报 / 发布 / 审计等，跨所有客户端）
                    </div>
                    <div className="space-y-1">
                      {riverProcessingList.map((j) => (
                        <div key={j.id} className="flex items-center gap-2 rounded border border-border px-2.5 py-1.5 text-xs">
                          <span className="font-mono text-muted-foreground">#{j.id}</span>
                          <span className="rounded bg-blue-100 px-1.5 py-0.5 text-[10px] font-medium text-blue-700 dark:bg-blue-950 dark:text-blue-300">{j.queue}</span>
                          <span className="font-mono text-foreground">{j.kind}</span>
                          <span className="text-muted-foreground">attempt {j.attempt}/{j.max_attempt}</span>
                          {j.error ? <span className="truncate text-rose-500">{j.error}</span> : null}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ),
          },
          {
            key: 'pending',
            label: (
              <>
                等待中
                {stats?.pending ? (
                  <Tag className="ml-2 inline-flex h-5 w-5 items-center justify-center p-0">
                    {stats.pending}
                  </Tag>
                ) : null}
              </>
            ),
            children: (
              <div className="space-y-4">
                <div>
                <TaskTable
                tasks={pending}
                loading={pendingLoading}
                emptyText="队列为空"
                pagination={{
                  current: pendingPage,
                  pageSize: 10,
                  total: pendingTotal,
                  showQuickJumper: true,
                  // page_size 固定 10、无独立 pageSize 状态，不展示切换器
                  showSizeChanger: false,
                  hideOnSinglePage: true,
                  onChange: (p) => setPendingPage(p),
                }}
              />
                </div>
                {riverPendingList.length > 0 && (
                  <div>
                    <div className="mb-1.5 text-xs font-medium text-muted-foreground">
                      River 队列作业（哨兵 / 情报 / 发布 / 审计等，等待可用的 worker）
                    </div>
                    <div className="space-y-1 max-h-80 overflow-y-auto">
                      {riverPendingList.map((j) => (
                        <div key={j.id} className="flex items-center gap-2 rounded border border-border px-2.5 py-1.5 text-xs">
                          <span className="font-mono text-muted-foreground">#{j.id}</span>
                          <span className="rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:bg-amber-950 dark:text-amber-300">{j.queue}</span>
                          <span className="font-mono text-foreground">{j.kind}</span>
                          <span className="text-muted-foreground">attempt {j.attempt}/{j.max_attempt}</span>
                          {j.error ? <span className="truncate text-rose-500">{j.error}</span> : null}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ),
          },
          {
            key: 'failures',
            label: (
              <>
                失败记录
                {stats?.failed ? (
                  <Tag
                    className={cn(
                      'ml-2 inline-flex h-5 items-center justify-center px-1.5',
                      badgeCls('destructive')
                    )}
                  >
                    {stats.failed}
                  </Tag>
                ) : null}
              </>
            ),
            children: (
              <div className="space-y-3">
                <div className="text-xs text-muted-foreground">
                  失败记录包含重试耗尽（Discarded）与人工取消（Cancelled）两种非成功终态；共{' '}
                  {stats?.failed ?? 0} 条历史记录，当前展示最近 {riverFailureList.length} 条。
                </div>
                <FailureTable jobs={riverFailureList} loading={failuresLoading} />
              </div>
            ),
          },
          {
            key: 'deadletter',
            label: (
              <>
                死信队列
                {stats?.deadletter ? (
                  <Tag
                    className={cn(
                      'ml-2 inline-flex h-5 w-5 items-center justify-center p-0',
                      badgeCls('destructive')
                    )}
                  >
                    {stats.deadletter}
                  </Tag>
                ) : null}
              </>
            ),
            children: (
              <div>
                <div className="mb-4 flex justify-end">
                  <Button
                    danger
                    size="small"
                    onClick={async () => {
                      const ok = await confirm({
                        title: `清空全部 ${deadletter.length} 条死信？`,
                        description: '死信任务将永久删除，无法重试。',
                        destructive: true,
                      })
                      if (ok) clearDeadletterMutation.mutate()
                    }}
                    disabled={clearDeadletterMutation.isPending || deadletter.length === 0}
                  >
                    <Trash2 className="h-4 w-4 mr-2" />
                    清空队列
                  </Button>
                </div>
                <TaskTable
                  tasks={deadletter}
                  loading={deadletterLoading}
                  emptyText="死信队列为空"
                  showRetry
                  onRetry={(id) => retryMutation.mutate(id)}
                  pagination={{
                    current: deadletterPage,
                    pageSize: 10,
                    total: deadletterTotal,
                    showQuickJumper: true,
                    // page_size 固定 10、无独立 pageSize 状态，不展示切换器
                    showSizeChanger: false,
                    hideOnSinglePage: true,
                    onChange: (p) => setDeadletterPage(p),
                  }}
                />
              </div>
            ),
          },
          {
            key: 'workers',
            label: 'Workers',
            children: (
              <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
                {workers.map((worker) => (
                  <Card key={worker.id} styles={{ body: { paddingTop: 12 } }}>
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2 text-sm font-medium">
                        <Server className="h-4 w-4" />
                        {worker.id}
                      </div>
                      <Tag className={badgeCls(worker.status === 'busy' ? 'default' : 'outline')}>
                        {worker.status === 'busy' ? '忙碌' : '空闲'}
                      </Tag>
                    </div>
                    <div className="mt-2 space-y-2">
                      <div className="flex justify-between text-sm">
                        <span className="text-muted-foreground">已处理</span>
                        <span>{worker.processedCount}</span>
                      </div>
                      {worker.currentTask && (
                        <div className="flex justify-between text-sm">
                          <span className="text-muted-foreground">当前任务</span>
                          <span className="truncate max-w-[150px]">{worker.currentTask}</span>
                        </div>
                      )}
                      <div className="flex justify-between text-sm">
                        <span className="text-muted-foreground">启动时间</span>
                        <span>{formatDate(worker.startedAt)}</span>
                      </div>
                    </div>
                  </Card>
                ))}
                {workers.length === 0 && (
                  <div className="col-span-full text-center py-8 text-muted-foreground">
                    暂无 Worker 运行
                  </div>
                )}
              </div>
            ),
          },
        ]}
      />
    </div>
  )
}

// 任务表格组件
function TaskTable({
  tasks,
  loading,
  emptyText,
  showRetry,
  onRetry,
  pagination,
}: {
  tasks: QueueTask[]
  loading: boolean
  emptyText: string
  showRetry?: boolean
  onRetry?: (id: string) => void
  pagination?: TableProps<QueueTask>['pagination']
}) {
  // 行点击打开的详情抽屉：payload/错误信息全文在这里看，不截断
  const [detailTask, setDetailTask] = useState<QueueTask | null>(null)

  // 行点击看详情：写法同 DiscoveryCandidatesPanel 的 onRow
  const onRow: TableProps<QueueTask>['onRow'] = (t) => ({
    className: 'cursor-pointer',
    onClick: () => setDetailTask(t),
  })

  const statusLabel = detailTask
    ? (statusConfig[detailTask.status]?.label ?? detailTask.status)
    : ''
  const detailFields = detailTask
    ? [
        { label: '任务ID', value: detailTask.id },
        { label: '类型', value: detailTask.type },
        { label: '状态', value: statusLabel },
        { label: '优先级', value: String(detailTask.priority) },
        { label: '重试次数', value: `${detailTask.retries} / ${detailTask.maxRetries}` },
        { label: '创建时间', value: formatDate(detailTask.createdAt) },
        { label: '开始时间', value: detailTask.startedAt ? formatDate(detailTask.startedAt) : '' },
        {
          label: '完成时间',
          value: detailTask.completedAt ? formatDate(detailTask.completedAt) : '',
        },
        ...(detailTask.error ? [{ label: '错误信息', value: detailTask.error }] : []),
      ]
    : []

  const columns: TableProps<QueueTask>['columns'] = [
    {
      title: '任务ID',
      dataIndex: 'id',
      key: 'id',
      render: (v: string) => <span className="font-mono text-xs">{v}</span>,
    },
    {
      title: '类型',
      dataIndex: 'type',
      key: 'type',
      render: (v: string) => <Tag>{v}</Tag>,
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      render: (v: string) => {
        const status = statusConfig[v] || statusConfig.pending
        return (
          <Tag className={cn('flex w-fit items-center gap-1', badgeCls(status.variant))}>
            {status.icon}
            {status.label}
          </Tag>
        )
      },
    },
    { title: '优先级', dataIndex: 'priority', key: 'priority' },
    {
      title: '重试次数',
      key: 'retries',
      render: (_, t) => `${t.retries} / ${t.maxRetries}`,
    },
    {
      title: '创建时间',
      dataIndex: 'createdAt',
      key: 'createdAt',
      render: (v: string) => formatDate(v),
    },
  ]
  if (showRetry) {
    columns.push({
      title: '操作',
      key: 'actions',
      render: (_, t) => (
        <div className="flex gap-1">
          <Button
            type="text"
            size="small"
            title="重试"
            icon={<RotateCcw className="h-4 w-4" />}
            onClick={(e) => {
              e.stopPropagation()
              onRetry?.(t.id)
            }}
          />
        </div>
      ),
    })
  }

  return (
    <div className="overflow-hidden rounded-lg border">
      <Table<QueueTask>
        columns={columns}
        dataSource={tasks}
        rowKey="id"
        loading={loading}
        onRow={onRow}
        locale={{
          emptyText: <div className="py-8 text-center text-muted-foreground">{emptyText}</div>,
        }}
        pagination={pagination ?? false}
      />

      <RecordDetailDrawer
        open={detailTask !== null}
        onClose={() => setDetailTask(null)}
        title="队列任务详情"
        fields={detailFields}
        raw={detailTask ? { payload: detailTask.payload, result: detailTask.result } : undefined}
      />
    </div>
  )
}

// 队列并发热调面板（概览区，UI-DESIGN §6.22）：容量芯片显示生效值、悬停见配置值，
// 行内编辑容量走 PUT /api/queue/capacity（后端过连接池预算钳制，notes 原样透出）。
// scan 队列不在编辑范围——其并发由节点 max_tasks 决定、预算压减从不动 scan（AGENTS §4.4）。
function FailureTable({ jobs, loading }: { jobs: RiverJobSnapshot[]; loading: boolean }) {
  const columns: TableProps<RiverJobSnapshot>['columns'] = [
    {
      title: 'ID',
      dataIndex: 'id',
      width: 90,
      render: (v: number) => <span className="font-mono text-xs text-muted-foreground">#{v}</span>,
    },
    {
      title: '队列',
      dataIndex: 'queue',
      width: 120,
      render: (v: string) => <Tag className={cn('m-0', badgeCls('outline'))}>{v}</Tag>,
    },
    {
      title: '作业类型',
      dataIndex: 'kind',
      width: 190,
      render: (v: string) => <span className="font-mono text-xs">{v}</span>,
    },
    {
      title: '终态',
      dataIndex: 'state',
      width: 100,
      render: (v: string) =>
        v === 'discarded' ? (
          <Tag className={cn('m-0', badgeCls('destructive'))}>重试耗尽</Tag>
        ) : v === 'cancelled' ? (
          <Tag className={cn('m-0', badgeCls('outline'))}>已取消</Tag>
        ) : (
          <Tag className="m-0">{v}</Tag>
        ),
    },
    {
      title: '尝试次数',
      width: 90,
      render: (_, j) => (
        <span className="tabular-nums">
          {j.attempt} / {j.max_attempt}
        </span>
      ),
    },
    {
      title: '最近错误',
      dataIndex: 'error',
      ellipsis: true,
      render: (v?: string) =>
        v ? (
          <Tooltip title={v}>
            <span className="font-mono text-xs text-red-600 dark:text-red-400">{v}</span>
          </Tooltip>
        ) : (
          <span className="text-muted-foreground">—</span>
        ),
    },
    {
      title: '结束时间',
      dataIndex: 'finalized_at',
      width: 170,
      render: (v?: string) => (v ? formatDate(v) : '—'),
    },
  ]
  return (
    <Table<RiverJobSnapshot>
      columns={columns}
      dataSource={jobs}
      rowKey="id"
      loading={loading}
      size="small"
      scroll={{ x: 980 }}
      pagination={{ pageSize: 10, showQuickJumper: true, showSizeChanger: false, hideOnSinglePage: true }}
      locale={{ emptyText: '最近没有失败记录' }}
    />
  )
}

function QueueCapacityPanel({
  status,
  loading,
  isError,
  error,
  onRetry,
  drafts,
  onDraftChange,
  onSave,
  saving,
  echo,
}: {
  status?: QueueCapacityStatus
  loading: boolean
  isError: boolean
  error: unknown
  onRetry: () => void
  drafts: Record<string, number>
  onDraftChange: (key: string, v: number | null) => void
  onSave: (key: string) => void
  saving: boolean
  echo: CapacityApplyEcho | null
}) {
  const columns: TableProps<QueueCapacityView>['columns'] = [
    {
      title: '队列',
      dataIndex: 'label',
      key: 'label',
      render: (_, q) => (
        <div className="min-w-0">
          <p className="truncate text-sm font-medium">{q.label}</p>
          <p className="font-mono text-[11px] text-muted-foreground">{q.queue}</p>
        </div>
      ),
    },
    {
      title: '生效容量',
      dataIndex: 'current',
      key: 'current',
      width: 200,
      render: (_, q) => {
        const desired = q.current + q.pending
        const idle = q.current === 0 && q.pending === 0
        return (
          <div className="flex flex-wrap items-center gap-x-1.5 gap-y-1">
            {/* Tag 不转发 ref 的教训同样适用于行内 span：这里自带原生节点，Tooltip 可直接定位 */}
            <Tooltip
              title={idle ? '未启用（客户端未装配）' : `配置 ${desired}${q.pending > 0 ? `，其中 ${q.pending} 在排水中待生效` : ''}`}
            >
              <span className="font-mono text-sm tabular-nums">{q.current}</span>
            </Tooltip>
            {q.pending > 0 && (
              <span className="text-xs text-amber-500">→ {desired} 待生效</span>
            )}
            {q.paused && <Tag>换容量进行中</Tag>}
            {idle && <Tag>未启用</Tag>}
          </div>
        )
      },
    },
    {
      title: '可调范围',
      key: 'range',
      width: 90,
      render: (_, q) => (
        <span className="font-mono text-xs tabular-nums text-muted-foreground">
          {q.min}–{q.max}
        </span>
      ),
    },
    {
      title: '编辑容量',
      key: 'edit',
      width: 240,
      render: (_, q) => {
        if (q.queue === 'scan') {
          return <span className="text-xs text-muted-foreground">由节点 max_tasks 决定，在节点页调整</span>
        }
        const desired = q.current + q.pending
        const draft = drafts[q.queue]
        const clamped =
          echo?.requested[q.queue] != null && (echo.applied[q.queue] ?? 0) < (echo.requested[q.queue] ?? 0)
        return (
          <div className="flex flex-wrap items-center gap-2">
            <InputNumber
              size="small"
              min={q.min}
              max={q.max}
              value={draft ?? desired}
              onChange={(v) => onDraftChange(q.queue, typeof v === 'number' ? v : null)}
            />
            <Button
              size="small"
              type="primary"
              disabled={saving || draft == null || draft === desired}
              onClick={() => onSave(q.queue)}
            >
              保存
            </Button>
            {clamped && (
              <p className="w-full text-xs text-amber-500">
                申请 {echo?.requested[q.queue]} → 生效 {echo?.applied[q.queue]}（并发预算钳制）
              </p>
            )}
          </div>
        )
      },
    },
  ]

  return (
    <Card
      title={<span className="text-sm font-medium">队列并发（热调）</span>}
      extra={
        status?.budget ? (
          <Tooltip title="代入当前期望值后的并发预算总额 / pgxpool 连接池上限">
            <Tag className="font-mono tabular-nums">
              {status.budget.total} / {status.budget.max_conns}
            </Tag>
          </Tooltip>
        ) : undefined
      }
      styles={{ body: { paddingTop: 12 } }}
    >
      {isError ? (
        <ErrorPanel error={error} onRetry={onRetry} title="队列容量读取失败" />
      ) : (
        <div className="space-y-3">
          <div className="overflow-hidden rounded-lg border">
            <Table<QueueCapacityView>
              columns={columns}
              dataSource={status?.queues}
              rowKey="queue"
              loading={loading}
              pagination={false}
              size="small"
              locale={{
                emptyText: (
                  <div className="py-6 text-center text-muted-foreground">
                    当前进程没有可调队列（队列管理器仅在 master/all 角色装配）
                  </div>
                ),
              }}
            />
          </div>
          {echo?.notes?.length ? (
            <div className="space-y-1 rounded-md border bg-muted/40 p-3 text-xs text-muted-foreground">
              {echo.notes.map((n, i) => (
                <p key={i}>{n}</p>
              ))}
            </div>
          ) : null}
        </div>
      )}
    </Card>
  )
}

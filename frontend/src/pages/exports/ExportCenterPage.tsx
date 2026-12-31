import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Button,
  Card,
  Progress,
  Segmented,
  Select,
  Table,
  Tag,
  Tooltip,
} from 'antd'
import type { ColumnsType } from 'antd/es/table'
import {
  Download,
  FileSpreadsheet,
  FolderArchive,
  RefreshCw,
  RotateCcw,
  Trash2,
} from 'lucide-react'

import { exportCenterApi, type ExportJob, type ExportJobKind } from '@/api/exportCenter'
import { taskApi } from '@/api/tasks'
import { projectApi } from '@/api/projects'
import { useToast } from '@/components/ui/use-toast'
import { useConfirm } from '@/components/common/confirm-provider'
import { extractBlobError } from '@/lib/api'
import { getErrorMessage } from '@/lib/errors'
import { formatDate } from '@/lib/utils'

const PAGE_SIZE = 10

const STATUS_TAG: Record<string, { color: string; label: string }> = {
  queued: { color: 'default', label: '排队中' },
  running: { color: 'processing', label: '生成中' },
  succeeded: { color: 'success', label: '已完成' },
  failed: { color: 'error', label: '失败' },
}

function jobStatusLabel(status: string): string {
  return STATUS_TAG[status]?.label || status
}

function jobFileName(job: ExportJob): string {
  if (job.file_name) return job.file_name
  if (job.filename) return job.filename
  return job.kind === 'task' ? `task-${job.task_id || job.id}.xlsx` : `assets-${job.id}.xlsx`
}

/** 进度统一成 0-100：兼容后端给 0-1 或 0-100。 */
function jobProgress(job: ExportJob): number {
  if (job.status === 'succeeded') return 100
  const raw = typeof job.progress === 'number' ? job.progress : 0
  return Math.max(0, Math.min(100, raw > 0 && raw <= 1 ? raw * 100 : raw))
}

function formatBytes(n?: number): string {
  if (!n || n <= 0) return '—'
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / 1024 / 1024).toFixed(2)} MB`
}

const isActive = (s?: string) => s === 'queued' || s === 'running'

export default function ExportCenterPage() {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()

  const [kind, setKind] = useState<ExportJobKind>('task')
  const [taskId, setTaskId] = useState<string>('')
  const [projectId, setProjectId] = useState<number | undefined>(undefined)
  const [page, setPage] = useState(1)
  const [kindFilter, setKindFilter] = useState<string>('')
  const [statusFilter, setStatusFilter] = useState<string>('')

  const projects = useQuery({
    queryKey: ['export-projects'],
    queryFn: () => projectApi.list(),
  })
  const tasks = useQuery({
    queryKey: ['export-tasks'],
    queryFn: () => taskApi.getTasks({ page: 1, pageSize: 100 }),
    enabled: kind === 'task',
  })

  const jobs = useQuery({
    queryKey: ['export-jobs', page, kindFilter, statusFilter],
    queryFn: () =>
      exportCenterApi.list({
        page,
        page_size: PAGE_SIZE,
        kind: kindFilter || undefined,
        status: statusFilter || undefined,
      }),
    placeholderData: keepPreviousData,
    refetchInterval: (query) => {
      const items = query.state.data?.data?.items ?? query.state.data?.data?.list ?? []
      return items.some((j) => isActive(j.status)) ? 2500 : false
    },
  })

  const taskList = useMemo(() => {
    const raw = tasks.data?.data as unknown
    if (Array.isArray(raw)) return raw as { id: string; name: string; status?: string }[]
    return ((raw as { list?: { id: string; name: string; status?: string }[] })?.list ?? [])
  }, [tasks.data])

  const projectList = projects.data?.data ?? []
  const jobData = jobs.data?.data
  const jobList = jobData?.items ?? jobData?.list ?? []
  const total = jobData?.total ?? jobList.length

  const invalidateJobs = () => {
    queryClient.invalidateQueries({ queryKey: ['export-jobs'] })
  }

  const createMutation = useMutation({
    mutationFn: () => {
      if (kind === 'task') {
        if (!taskId) throw new Error('请选择要导出的任务')
        return exportCenterApi.create({ kind: 'task', task_id: taskId })
      }
      return exportCenterApi.create({
        kind: 'assets',
        params: projectId ? { project_id: projectId } : {},
      })
    },
    onSuccess: () => {
      toast({ title: '导出任务已提交', description: '工作簿在后台生成，可在下方列表查看进度并下载' })
      setPage(1)
      invalidateJobs()
    },
    onError: (e) => toast({ title: getErrorMessage(e, '创建导出任务失败'), variant: 'destructive' }),
  })

  const retryMutation = useMutation({
    mutationFn: (id: string) => exportCenterApi.retry(id),
    onSuccess: () => {
      toast({ title: '已重新提交导出任务' })
      invalidateJobs()
    },
    onError: (e) => toast({ title: getErrorMessage(e, '重试失败'), variant: 'destructive' }),
  })

  const [downloadingId, setDownloadingId] = useState<string>('')
  const handleDownload = async (job: ExportJob) => {
    setDownloadingId(job.id)
    try {
      const blob = await exportCenterApi.download(job.id)
      const url = URL.createObjectURL(blob as Blob)
      const a = document.createElement('a')
      a.href = url
      a.download = jobFileName(job)
      a.click()
      URL.revokeObjectURL(url)
      toast({ title: '下载已开始', description: jobFileName(job) })
    } catch (e) {
      let err = e
      try {
        err = await extractBlobError(e, '下载失败（文件可能已过期或尚未生成）')
      } catch {
        // 保持原始错误
      }
      toast({ title: getErrorMessage(err, '下载失败'), variant: 'destructive' })
    } finally {
      setDownloadingId('')
    }
  }

  const handleDelete = async (job: ExportJob) => {
    const ok = await confirm({
      title: '删除导出记录？',
      description: `将删除导出记录与已生成的文件：${jobFileName(job)}`,
      confirmText: '删除',
      cancelText: '取消',
      destructive: true,
    })
    if (!ok) return
    try {
      await exportCenterApi.remove(job.id)
      toast({ title: '已删除导出记录' })
      invalidateJobs()
    } catch (e) {
      toast({ title: getErrorMessage(e, '删除失败'), variant: 'destructive' })
    }
  }

  const columns: ColumnsType<ExportJob> = [
    {
      title: '类型',
      dataIndex: 'kind',
      width: 120,
      render: (v: string) =>
        v === 'task' ? (
          <span className="inline-flex items-center gap-1.5">
            <FileSpreadsheet className="size-3.5 text-blue-500" />
            任务工作簿
          </span>
        ) : (
          <span className="inline-flex items-center gap-1.5">
            <FolderArchive className="size-3.5 text-emerald-500" />
            资产工作簿
          </span>
        ),
    },
    {
      title: '对象',
      key: 'subject',
      ellipsis: true,
      render: (_, job) => {
        if (job.task_name) return job.task_name
        if (job.task_id) return <span className="font-mono text-xs">{job.task_id}</span>
        // 后端作业对象在顶层返回 project_id；params 历史/兼容形态可能是
        // project_id 或 repo.AssetQuery 的 ProjectID 字段名，三处都兼容。
        const params = job.params as { project_id?: number; ProjectID?: number } | undefined
        const pid = job.project_id || job.params && (params?.project_id || params?.ProjectID)
        if (pid) return `项目 #${pid}`
        return job.kind === 'assets' ? '全部资产' : '—'
      },
    },
    {
      title: '状态 / 进度',
      key: 'status',
      width: 190,
      render: (_, job) => (
        <div className="space-y-1">
          <Tag color={STATUS_TAG[job.status]?.color || 'default'}>{jobStatusLabel(job.status)}</Tag>
          {isActive(job.status) && (
            <Progress
              percent={Math.round(jobProgress(job))}
              size="small"
              status="active"
              showInfo={typeof job.progress === 'number'}
            />
          )}
          {(job.error || job.error_message) && (
            <Tooltip title={job.error || job.error_message}>
              <div className="max-w-[220px] truncate text-xs text-destructive">{job.error || job.error_message}</div>
            </Tooltip>
          )}
        </div>
      ),
    },
    {
      title: '文件',
      key: 'file',
      width: 180,
      render: (_, job) => (
        <div className="text-xs">
          <div className="max-w-[190px] truncate font-mono" title={jobFileName(job)}>
            {jobFileName(job)}
          </div>
          <div className="text-muted-foreground">
            {formatBytes(job.file_size ?? job.size)}
            {job.expires_at ? ` · 过期 ${job.expires_at.slice(0, 10)}` : ''}
          </div>
        </div>
      ),
    },
    {
      title: '创建时间',
      dataIndex: 'created_at',
      width: 165,
      render: (v?: string) => (v ? formatDate(v) : '—'),
    },
    {
      title: '操作',
      key: 'actions',
      width: 220,
      render: (_, job) => (
        <div className="flex flex-wrap items-center gap-1.5">
          <Button
            size="small"
            type="primary"
            icon={<Download className="size-3.5" />}
            disabled={job.status !== 'succeeded'}
            loading={downloadingId === job.id}
            onClick={() => handleDownload(job)}
          >
            下载
          </Button>
          {job.status === 'failed' && (
            <Button
              size="small"
              icon={<RotateCcw className="size-3.5" />}
              loading={retryMutation.isPending && retryMutation.variables === job.id}
              onClick={() => retryMutation.mutate(job.id)}
            >
              重试
            </Button>
          )}
          <Button
            size="small"
            danger
            icon={<Trash2 className="size-3.5" />}
            onClick={() => handleDelete(job)}
          >
            删除
          </Button>
        </div>
      ),
    },
  ]

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">导出中心</h1>
          <p className="text-muted-foreground mt-1 text-sm">
            任务工作簿按任务导出结果明细，资产工作簿按资产组导出多工作表，二者在后台异步生成，完成后在此下载并保留历史。
            资产搜索右上角的「导出」是即时下载（CSV/XLSX），不等队列、不会在本页留下记录。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link to="/assets">
            <Button icon={<Download className="size-4" />}>去资产搜索即时导出</Button>
          </Link>
          <Button icon={<RefreshCw className="size-4" />} onClick={invalidateJobs} loading={jobs.isFetching}>
            刷新
          </Button>
        </div>
      </div>

      <Card
        title="新建导出"
        styles={{ body: { paddingTop: 16, paddingBottom: 16 } }}
      >
        <div className="flex flex-wrap items-end gap-3">
          <div>
            <div className="mb-1 text-xs text-muted-foreground">导出范围</div>
            <Segmented
              value={kind}
              onChange={(v) => setKind(v as ExportJobKind)}
              options={[
                { value: 'task', label: '任务工作簿' },
                { value: 'assets', label: '资产工作簿' },
              ]}
            />
          </div>
          {kind === 'task' ? (
            <div className="min-w-[280px]">
              <div className="mb-1 text-xs text-muted-foreground">选择任务</div>
              <Select
                showSearch
                allowClear
                className="w-[320px]"
                placeholder="搜索并选择任务"
                loading={tasks.isLoading}
                value={taskId || undefined}
                onChange={(v) => setTaskId(v ?? '')}
                optionFilterProp="label"
                options={taskList.map((t) => ({
                  value: t.id,
                  label: `${t.name}（${t.id}${t.status ? ` · ${t.status}` : ''}）`,
                }))}
              />
            </div>
          ) : (
            <div className="min-w-[280px]">
              <div className="mb-1 text-xs text-muted-foreground">项目（可选，留空导出全部）</div>
              <Select
                showSearch
                allowClear
                className="w-[320px]"
                placeholder="全部项目"
                loading={projects.isLoading}
                value={projectId}
                onChange={(v) => setProjectId(v)}
                optionFilterProp="label"
                options={projectList.map((p) => ({ value: p.id, label: `${p.name}（#${p.id}）` }))}
              />
            </div>
          )}
          <Button
            type="primary"
            icon={<FileSpreadsheet className="size-4" />}
            loading={createMutation.isPending}
            onClick={() => createMutation.mutate()}
          >
            提交导出任务
          </Button>
        </div>
      </Card>

      <Card styles={{ body: { paddingTop: 12, paddingBottom: 12 } }}>
        <div className="flex flex-wrap items-center gap-2">
          <Select
            size="small"
            className="w-32"
            value={kindFilter}
            onChange={(v) => {
              setKindFilter(v)
              setPage(1)
            }}
            options={[
              { value: '', label: '全部类型' },
              { value: 'task', label: '任务工作簿' },
              { value: 'assets', label: '资产工作簿' },
            ]}
          />
          <Select
            size="small"
            className="w-32"
            value={statusFilter}
            onChange={(v) => {
              setStatusFilter(v)
              setPage(1)
            }}
            options={[
              { value: '', label: '全部状态' },
              { value: 'queued', label: '排队中' },
              { value: 'running', label: '生成中' },
              { value: 'succeeded', label: '已完成' },
              { value: 'failed', label: '失败' },
            ]}
          />
          <span className="text-xs text-muted-foreground">共 {total} 条导出记录</span>
        </div>
      </Card>

      <Card styles={{ body: { padding: 0 } }}>
        <Table<ExportJob>
          rowKey="id"
          size="small"
          loading={jobs.isLoading}
          columns={columns}
          dataSource={jobList}
          scroll={{ x: 980 }}
          pagination={{
            current: page,
            pageSize: PAGE_SIZE,
            total,
            showSizeChanger: false,
            onChange: setPage,
            showTotal: (t) => `共 ${t} 条`,
          }}
          locale={{
            emptyText: (
              <div className="space-y-2 py-4 text-center">
                <div className="text-muted-foreground">暂无导出记录。可以提交上方的工作簿，或去资产搜索即时导出。</div>
                <div className="flex flex-wrap justify-center gap-2">
                  <Link to="/assets"><Button size="small" type="primary">去资产搜索导出</Button></Link>
                  <Link to="/tasks"><Button size="small">查看任务并导出任务工作簿</Button></Link>
                </div>
              </div>
            ),
          }}
        />
      </Card>
    </div>
  )
}

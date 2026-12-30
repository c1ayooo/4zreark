/**
 * 代码审计 · 仓库（合并原「分析任务」页，2026-12-25）
 *
 * 监控仓库的采集管理 + 全局运行指标：
 *   - 每条仓库按 interval_minutes 进调度，worker 执行 git fetch + rev-list + git show，
 *     落库待判定的提交；
 *   - 指标行来自 /api/sentinel/overview（原分析任务页吸收）。
 * 判定注入哪些审计技能由提交内容按信号匹配决定，不在这里选（没有默认技能）；
 * 技能与信号的维护在 /sentinel/skills。
 */
import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { Button, Card, Form, Input, InputNumber, Modal, Switch, Table, Upload } from 'antd'
import type { TableProps } from 'antd'
import type { UploadFile } from 'antd/es/upload/interface'
import { Inbox, PlayCircle, Plus, RefreshCw, ScanSearch, Search, Trash2 } from 'lucide-react'
import { sentinelApi, SentinelRepo, SentinelRepoPayload } from '@/api/sentinel'
import { formatDate } from '@/lib/utils'
import { getErrorMessage } from '@/lib/errors'
import { safeExternalURL } from '@/lib/safeUrl'
import { useToast } from '@/components/ui/use-toast'
import { useConfirm } from '@/components/common/confirm-provider'
import { ErrorPanel, Metric, fmtNumber } from './audit/shared'

export default function SentinelReposPage() {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const { toast } = useToast()
  const confirm = useConfirm()
  const [keyword, setKeyword] = useState('')
  const [search, setSearch] = useState('')
  const [open, setOpen] = useState(false)
  const [form] = Form.useForm<SentinelRepoPayload>()

  const reposQuery = useQuery({
    queryKey: ['sentinel-repos', search],
    queryFn: () => sentinelApi.listRepos(search || undefined),
    refetchInterval: 30000,
  })
  // 引用稳定：裸 `?? []` 每次渲染都是新数组，会让下方 useMemo 依赖每次都变。
  const repos = useMemo(() => reposQuery.data?.items ?? [], [reposQuery.data])
  const cloneHosts = reposQuery.data?.clone_hosts ?? ['github.com']

  // 指标行（原分析任务页吸收）：与总览共用 ['sentinel-overview'] 缓存键
  const overviewQuery = useQuery({
    queryKey: ['sentinel-overview'],
    queryFn: () => sentinelApi.overview(),
    refetchInterval: 30000,
  })
  const overview = overviewQuery.data

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['sentinel-repos'] })
    queryClient.invalidateQueries({ queryKey: ['sentinel-overview'] })
  }

  const createMutation = useMutation({
    mutationFn: (payload: SentinelRepoPayload) => sentinelApi.createRepo(payload),
    onSuccess: () => {
      toast({ title: '仓库已创建并开始采集' })
      setOpen(false)
      form.resetFields()
      invalidate()
    },
    onError: (err) => toast({ title: getErrorMessage(err), variant: 'destructive' }),
  })

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      sentinelApi.updateRepo(id, { enabled }),
    onSuccess: () => {
      toast({ title: '已更新采集开关' })
      invalidate()
    },
    onError: (err) => toast({ title: getErrorMessage(err), variant: 'destructive' }),
  })

  const collectMutation = useMutation({
    mutationFn: (id: string) => sentinelApi.collectRepo(id),
    onSuccess: () => {
      toast({ title: '已加入采集队列' })
      invalidate()
    },
    onError: (err) => toast({ title: getErrorMessage(err), variant: 'destructive' }),
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => sentinelApi.deleteRepo(id),
    onSuccess: () => {
      toast({ title: '已删除仓库' })
      invalidate()
    },
    onError: (err) => toast({ title: getErrorMessage(err), variant: 'destructive' }),
  })

  const enabledCount = useMemo(() => repos.filter((r) => r.enabled).length, [repos])
  const metricsLoading = overviewQuery.isLoading || reposQuery.isLoading

  // 压缩包导入（后端 /repos/import-archive 已存在，此前无 UI 入口）
  const [uploadOpen, setUploadOpen] = useState(false)
  const [uploadFile, setUploadFile] = useState<File | null>(null)
  const uploadMutation = useMutation({
    mutationFn: ({ name, file }: { name: string; file: File }) => sentinelApi.importArchive(name, file),
    onSuccess: (res) => {
      toast({
        title: `导入完成：${res.full_name}`,
        description: res.synthesized
          ? `纯源码包合成单条提交，已入队 ${res.enqueued_judge} 条判定`
          : `发现 ${res.found} 个提交，新增 ${res.inserted} 个，已入队 ${res.enqueued_judge} 条判定`,
      })
      setUploadOpen(false)
      setUploadFile(null)
      invalidate()
    },
    onError: (err) => toast({ title: getErrorMessage(err), variant: 'destructive' }),
  })

  const columns: TableProps<SentinelRepo>['columns'] = [
    {
      title: '仓库',
      dataIndex: 'full_name',
      render: (value: string, row) => (
        <div className="space-y-0.5">
          <div className="font-medium">{value}</div>
          <a
            href={safeExternalURL(row.clone_url) ?? undefined}
            target="_blank"
            rel="noreferrer"
            className="text-xs text-muted-foreground hover:text-primary"
          >
            {row.clone_url}
          </a>
        </div>
      ),
    },
    {
      title: '分支',
      dataIndex: 'branch',
      width: 130,
      render: (value: string, row) => (
        <span className="font-mono text-xs">{value || row.default_branch || 'main'}</span>
      ),
    },
    {
      title: '采集间隔',
      dataIndex: 'interval_minutes',
      width: 110,
      render: (value: number) => <span className="text-xs">{value} 分钟</span>,
    },
    {
      title: '最近检查',
      dataIndex: 'last_checked_at',
      width: 180,
      render: (value: string | null, row) => (
        <div className="space-y-0.5 text-xs">
          <div className="text-muted-foreground">{value ? formatDate(value) : '尚未采集'}</div>
          {row.last_error ? <div className="text-[11px] text-red-500">{row.last_error}</div> : null}
        </div>
      ),
    },
    {
      title: '状态',
      dataIndex: 'enabled',
      width: 90,
      render: (value: boolean, row) => (
        <Switch
          size="small"
          checked={value}
          loading={toggleMutation.isPending}
          onChange={(checked) => toggleMutation.mutate({ id: row.id, enabled: checked })}
        />
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 250,
      render: (_, row) => (
        <div className="flex items-center gap-1">
          <Button
            type="link"
            size="small"
            icon={<PlayCircle className="h-3.5 w-3.5" />}
            onClick={() => collectMutation.mutate(row.id)}
          >
            立即检查
          </Button>
          <Button
            type="link"
            size="small"
            icon={<ScanSearch className="h-3.5 w-3.5" />}
            onClick={() => navigate(`/sentinel/audit?new=${row.id}`)}
          >
            发起审计
          </Button>
          <Button
            type="link"
            size="small"
            danger
            icon={<Trash2 className="h-3.5 w-3.5" />}
            onClick={async () => {
              const ok = await confirm({
                title: `删除 ${row.full_name}？`,
                description: '已采集的提交与判定会一并移除，操作不可恢复。',
                destructive: true,
              })
              if (ok) deleteMutation.mutate(row.id)
            }}
          >
            删除
          </Button>
        </div>
      ),
    },
  ]

  const pageError = reposQuery.error ?? overviewQuery.error

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight">仓库</h1>
          <p className="text-sm text-muted-foreground">
            只允许 {cloneHosts.join('、')} 的 https 地址；clone 全程用 git 参数直传，不经 shell。
          </p>
        </div>
        <Button icon={<Inbox className="h-4 w-4" />} onClick={() => setUploadOpen(true)}>
          上传压缩包
        </Button>
        <Button type="primary" icon={<Plus className="h-4 w-4" />} onClick={() => setOpen(true)}>
          新增仓库
        </Button>
      </header>

      {pageError ? (
        <ErrorPanel
          error={pageError}
          onRetry={() => {
            reposQuery.refetch()
            overviewQuery.refetch()
          }}
        />
      ) : null}

      {/* 运行指标（原分析任务页吸收） */}
      <div className="grid grid-cols-2 gap-2 md:grid-cols-3 xl:grid-cols-5">
        <Metric
          label="监控仓库"
          value={metricsLoading ? '…' : fmtNumber(overview?.repo_count)}
          hint={`${enabledCount} 个启用`}
        />
        <Metric
          label="今日提交"
          value={metricsLoading ? '…' : fmtNumber(overview?.today_commits)}
          hint="committed_at 落在今天"
        />
        <Metric
          label="累计安全修复"
          value={metricsLoading ? '…' : fmtNumber(overview?.security_fixes)}
          hint="judgment.is_security_fix"
          tone="text-sky-700 dark:text-sky-400"
        />
        <Metric
          label="待判定"
          value={metricsLoading ? '…' : fmtNumber(overview?.pending_commits)}
          hint="commit.status = pending"
          tone={overview?.pending_commits ? 'text-amber-700 dark:text-amber-400' : undefined}
        />
        <Metric
          label="队列积压"
          value={metricsLoading ? '…' : fmtNumber(overview?.queue_backlog)}
          hint="river_job 采集 + 判定"
          tone={overview?.queue_backlog ? 'text-amber-700 dark:text-amber-400' : undefined}
        />
      </div>

      <Card className="border-border/60">
        <div className="mb-4 flex flex-wrap items-center gap-2">
          <Input
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
            onPressEnter={() => setSearch(keyword.trim())}
            placeholder="搜索 owner/repo"
            prefix={<Search className="h-4 w-4 text-muted-foreground" />}
            allowClear
            className="max-w-xs"
          />
          <Button icon={<Search className="h-4 w-4" />} onClick={() => setSearch(keyword.trim())}>
            搜索
          </Button>
          <Button icon={<RefreshCw className="h-4 w-4" />} onClick={() => reposQuery.refetch()}>
            刷新
          </Button>
        </div>

        <Table<SentinelRepo>
          rowKey="id"
          size="middle"
          columns={columns}
          dataSource={repos}
          loading={reposQuery.isLoading}
          pagination={false}
          scroll={{ x: 900 }}
          locale={{ emptyText: '还没有仓库：添加一个公开仓库开始采集' }}
        />
      </Card>

      <Modal
        title="新增仓库"
        open={open}
        onCancel={() => setOpen(false)}
        onOk={() => form.submit()}
        okText="创建并采集"
        confirmLoading={createMutation.isPending}
        destroyOnHidden
      >
        <Form
          form={form}
          layout="vertical"
          initialValues={{ interval_minutes: 60, enabled: true }}
          onFinish={(values) => createMutation.mutate(values)}
        >
          <Form.Item
            name="clone_url"
            label="Clone URL"
            rules={[{ required: true, message: '请填写 https 的 clone 地址' }]}
            extra={`仅支持 https，主机需在白名单内（${cloneHosts.join('、')}）`}
          >
            <Input placeholder="https://github.com/owner/repo" />
          </Form.Item>
          <Form.Item name="full_name" label="展示名" extra="留空则从 URL 推导 owner/repo">
            <Input placeholder="owner/repo" />
          </Form.Item>
          <div className="grid grid-cols-2 gap-3">
            <Form.Item name="branch" label="分支" extra="留空跟随默认分支">
              <Input placeholder="main" />
            </Form.Item>
            <Form.Item name="interval_minutes" label="采集间隔（分钟）">
              <InputNumber min={10} max={1440} className="w-full" />
            </Form.Item>
          </div>
          <Form.Item name="enabled" label="启用采集" valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>

      {/* 压缩包导入：zip / tar.gz / tgz / bundle（≤32MiB），带 .git 保留历史、纯源码合成单提交 */}
      <Modal
        title="上传代码压缩包"
        open={uploadOpen}
        onCancel={() => {
          setUploadOpen(false)
          setUploadFile(null)
        }}
        onOk={() => {
          if (!uploadFile) {
            toast({ title: '请选择压缩包', variant: 'destructive' })
            return
          }
          const name = uploadFile.name.replace(/\.(zip|tar\.gz|tgz|bundle)$/i, '')
          uploadMutation.mutate({ name, file: uploadFile })
        }}
        okText="导入并采集"
        confirmLoading={uploadMutation.isPending}
        destroyOnHidden
      >
        <Upload.Dragger
          accept=".zip,.tar.gz,.tgz,.bundle"
          maxCount={1}
          beforeUpload={() => false}
          onChange={({ fileList }: { fileList: UploadFile[] }) => {
            const f = fileList[fileList.length - 1]?.originFileObj
            setUploadFile(f ?? null)
          }}
          onRemove={() => setUploadFile(null)}
        >
          <p className="py-4 text-sm text-muted-foreground">
            点击或拖拽压缩包到此处（zip / tar.gz / tgz / bundle，≤32MiB）
          </p>
        </Upload.Dragger>
        <p className="mt-2 text-xs text-muted-foreground">
          包内含 .git 时按提交历史逐提交判定；纯源码包会合成单条初始提交。导入后立即入队判定。
        </p>
      </Modal>
    </div>
  )
}

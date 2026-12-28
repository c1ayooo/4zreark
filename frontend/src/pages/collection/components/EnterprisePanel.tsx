import { useEffect, useMemo, useRef, useState } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import {
  Compass,
  DownloadCloud,
  Gauge,
  GitBranch,
  Link2,
  List,
  Network,
  Plus,
  RefreshCw,
  Trash2,
  Upload,
} from 'lucide-react'
import { Button, Input, Segmented, Select, Table, Tag } from 'antd'
import type { TableProps } from 'antd'

import {
  enterpriseApi,
  enterpriseStatusLabel,
  type EnterpriseEntity,
  type EnterpriseJob,
  type EnterpriseProvider,
} from '@/api/enterprise'
import { useConfirm } from '@/components/common/confirm-provider'
import ErrorPanel from '@/components/common/ErrorPanel'
import { PulseDot } from '@/components/common/PulseDot'
import { useToast } from '@/components/ui/use-toast'
import EnterpriseWizard from '@/components/enterprise/EnterpriseWizard'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { useCollectionStore } from '@/store/collection'
import { cn, formatDate } from '@/lib/utils'
import { statusTagClass } from '@/components/ui/StatusTag'
import {
  AlignedAssetsModal,
  CollectorSettingsModal,
  CollectModal,
  CreateEntityModal,
  DeepCollectModal,
  EntityTreeView,
  ImportEntitiesModal,
} from './modals'
import {
  ALL_PROJECTS,
  resolveEnterpriseProject,
  usePatchParams,
  useProjectFilter,
  useProjects,
} from '../projectFilter'

// 采集目标页「企业」页签（UI-DESIGN §6.24 / §6.16）：原 /enterprise「企业身份」页签的整体平移——
// 实体列表 / 股权树、采集任务、全部弹窗与测绘向导，功能一项不减。候选域名表并入本页
// 「采集目标」合并表（类型＝企业候选），这里不再重复一张。
// 页头与页签条由 CollectionPage 提供，本组件从工具行开始。
// 与原页的两处差异：① 进入时默认选中「最近访问的资产组」或第一个资产组，不再落到「全部」后一片空白；
// ② 采集进行中顶部显示进度行，实体列表随采集落地轮询刷新。

const PAGE_SIZE = 50
// 树形视图一次装载的上限（后端列表接口 pageSize 上限 500）
const TREE_PAGE_SIZE = 500
const JOBS_LIMIT = 30
// 采集进行中的轮询间隔：任务状态与实体列表同一周期，数据随落地增长
const RUNNING_POLL_MS = 3000

const badgeCls = statusTagClass

const JOB_STATUS_LABEL: Record<string, string> = {
  running: '采集中',
  done: '已完成',
  error: '失败',
  canceled: '已取消',
}

export default function EnterprisePanel() {
  const confirm = useConfirm()
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const [searchParams] = useSearchParams()
  const { projects, isSuccess: projectsLoaded, nameOf } = useProjects()
  const lastProjectId = useCollectionStore((s) => s.lastProjectId)

  // 默认资产组：?project_id= 深链 → 最近访问的资产组 → 第一个资产组；清单未回来前先不发请求
  const resolved = useMemo(
    () => resolveEnterpriseProject(searchParams.get('project_id'), lastProjectId, projects, projectsLoaded),
    [searchParams, lastProjectId, projects, projectsLoaded]
  )
  const ready = resolved !== undefined
  const { projectId, setProjectId } = useProjectFilter(resolved ?? ALL_PROJECTS)
  const patch = usePatchParams()

  // 候选域名的确认入口在「采集目标」合并表（类型＝企业候选），这里只留一个跳转：带上当前资产组，
  // 清掉分页与搜索，不让上一次的筛选把候选藏起来
  const goCandidates = () => patch({ tab: 'targets', type: 'enterprise', status: null, q: null, page: null })

  const [q, setQ] = useState('')
  // 防抖后才是真正发请求的关键词：逐键输入不再每字符打一次后端
  const debouncedQ = useDebouncedValue(q)
  useEffect(() => {
    setPage(1)
  }, [debouncedQ])
  const [status, setStatus] = useState('')
  const [page, setPage] = useState(1)
  // 实体展示形态：list=分页表格，tree=按采集任务分组的股权树
  const [view, setView] = useState<'list' | 'tree'>('list')

  const [wizardOpen, setWizardOpen] = useState(false)
  const [open, setOpen] = useState(false)
  const [importOpen, setImportOpen] = useState(false)
  const [collectOpen, setCollectOpen] = useState(false)
  const [deepOpen, setDeepOpen] = useState(false)
  const [limitsOpen, setLimitsOpen] = useState(false)
  const [aligned, setAligned] = useState<EnterpriseEntity | null>(null)

  const jobs = useQuery({
    queryKey: ['enterprise-jobs', projectId],
    queryFn: () => enterpriseApi.jobs(Number(projectId) || undefined, JOBS_LIMIT),
    // 「全部资产组」时 jobs 接口不带过滤，进度行照样有数据
    enabled: ready,
    refetchInterval: (query) =>
      (query.state.data?.data?.items ?? []).some((j) => j.status === 'running') ? RUNNING_POLL_MS : false,
  })
  const jobItems = jobs.data?.data?.items ?? []
  const runningJobs = jobItems.filter((j) => j.status === 'running')
  const jobsRunning = runningJobs.length > 0

  const list = useQuery({
    queryKey: ['enterprise-entities', projectId, debouncedQ, status, page],
    // 切筛选/翻页时保留上一份数据渲染，列表不塌陷（消除点击闪烁）
    placeholderData: keepPreviousData,
    enabled: ready,
    queryFn: () =>
      enterpriseApi.list({
        project_id: Number(projectId) || undefined,
        q: debouncedQ || undefined,
        status: status || undefined,
        page,
        page_size: PAGE_SIZE,
      }),
    // 采集进行中列表随落地增长；全部终态后自动停
    refetchInterval: jobsRunning ? RUNNING_POLL_MS : false,
  })
  // 树形视图的数据面：不做分页（一次拉满 500），筛选仍然生效
  const treeList = useQuery({
    queryKey: ['enterprise-entities-tree', projectId, debouncedQ, status],
    enabled: ready && view === 'tree',
    placeholderData: keepPreviousData,
    queryFn: () =>
      enterpriseApi.list({
        project_id: Number(projectId) || undefined,
        q: debouncedQ || undefined,
        status: status || undefined,
        page: 1,
        page_size: TREE_PAGE_SIZE,
      }),
    refetchInterval: jobsRunning ? RUNNING_POLL_MS : false,
  })
  const providers = useQuery({
    queryKey: ['enterprise-providers'],
    queryFn: () => enterpriseApi.providers(),
    // 弹窗要用，进度行把 provider 代号翻成中文名也要用；只在有任务在跑时顺带拉一次
    enabled: collectOpen || deepOpen || jobsRunning,
  })
  const providerList: EnterpriseProvider[] = providers.data?.data?.items ?? []

  // 采集刚结束（running → 全部终态）再刷一次：轮询停在这一刻，最后一批落地的实体要补拉
  const wasRunning = useRef(false)
  useEffect(() => {
    if (wasRunning.current && !jobsRunning) {
      queryClient.invalidateQueries({ queryKey: ['enterprise-entities'] })
      queryClient.invalidateQueries({ queryKey: ['enterprise-candidates'] })
    }
    wasRunning.current = jobsRunning
  }, [jobsRunning, queryClient])

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['enterprise-entities'] })
    queryClient.invalidateQueries({ queryKey: ['enterprise-aligned'] })
  }

  const remove = useMutation({
    mutationFn: (id: number) => enterpriseApi.remove(id),
    onSuccess: () => {
      toast({ title: '已删除' })
      invalidate()
    },
    onError: (e: any) =>
      toast({ title: '删除失败', description: e?.message, variant: 'destructive' }),
  })

  const cancelJob = useMutation({
    mutationFn: (id: string) => enterpriseApi.cancelJob(id),
    onSuccess: () => {
      toast({ title: '已请求取消' })
      queryClient.invalidateQueries({ queryKey: ['enterprise-jobs'] })
    },
    onError: (e: any) =>
      toast({ title: '取消失败', description: e?.message, variant: 'destructive' }),
  })

  const items = list.data?.data ?? []
  const total = list.data?.total ?? 0
  const treeItems = treeList.data?.data ?? []
  const treeTotal = treeList.data?.total ?? 0
  const canEdit = Number(projectId) > 0

  // 进度行（UI-DESIGN §6.24）：进行中的数据源、已完成任务数、已落地的实体 / 域名数
  const providerLabel = (name: string) => providerList.find((p) => p.Name === name)?.Label ?? name
  const runningProviders = [...new Set(runningJobs.map((j) => providerLabel(j.provider)))].join(' / ')
  const doneCount = jobItems.filter((j) => j.status === 'done').length
  const landedEntities = jobItems.reduce((sum, j) => sum + (j.entities || 0), 0)
  const landedDomains = jobItems.reduce((sum, j) => sum + (j.domains || 0), 0)

  const entityColumns: TableProps<EnterpriseEntity>['columns'] = [
    {
      title: '企业名',
      dataIndex: 'name',
      key: 'name',
      render: (_, e) => (
        <div className="text-sm font-medium">
          {e.name}
          {e.project_id > 0 && (
            <span className="ml-2 text-xs text-muted-foreground">{nameOf(e.project_id)}</span>
          )}
        </div>
      ),
    },
    {
      title: '统一信用代码',
      dataIndex: 'credit_code',
      key: 'credit_code',
      width: 170,
      render: (_, e) => <span className="font-mono text-xs">{e.credit_code || '—'}</span>,
    },
    {
      title: '法人',
      dataIndex: 'legal_person',
      key: 'legal_person',
      width: 100,
      render: (_, e) => <span className="text-sm">{e.legal_person || '—'}</span>,
    },
    {
      title: '注册资本',
      dataIndex: 'registered_capital',
      key: 'registered_capital',
      width: 130,
      sorter: (a, b) => (a.registered_capital_wan || 0) - (b.registered_capital_wan || 0),
      render: (_, e) =>
        e.registered_capital ? (
          <span className="text-sm" title={`约 ${e.registered_capital_wan || 0} 万元`}>
            {e.registered_capital}
          </span>
        ) : (
          <span className="text-sm text-muted-foreground">—</span>
        ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 90,
      render: (_, e) => (
        <Tag className={badgeCls(e.status === 'verified' ? 'secondary' : 'outline')}>
          {enterpriseStatusLabel[e.status] ?? e.status}
        </Tag>
      ),
    },
    {
      title: '备案域名',
      dataIndex: 'domains',
      key: 'domains',
      width: 90,
      render: (_, e) => <span className="text-sm">{e.domains?.length ?? 0}</span>,
    },
    {
      title: '对齐 APP',
      dataIndex: 'digital_count',
      key: 'digital_count',
      width: 90,
      render: (_, e) => <span className="text-sm">{e.digital_count}</span>,
    },
    {
      title: '来源',
      dataIndex: 'source',
      key: 'source',
      width: 90,
      render: (_, e) => <span className="text-xs text-muted-foreground">{e.source || '—'}</span>,
    },
    {
      title: '更新时间',
      dataIndex: 'updated_at',
      key: 'updated_at',
      width: 150,
      render: (_, e) => (
        <span className="text-xs text-muted-foreground">{formatDate(e.updated_at)}</span>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 120,
      render: (_, e) => (
        <div className="flex items-center gap-1">
          <Button
            type="text"
            size="small"
            title="对齐名单"
            icon={<Link2 className="h-4 w-4" />}
            onClick={() => setAligned(e)}
          />
          <Button
            type="text"
            size="small"
            title="删除"
            icon={<Trash2 className="h-4 w-4" />}
            onClick={async () => {
              if (await confirm(`删除企业线索「${e.name}」？`)) remove.mutate(e.id)
            }}
          />
        </div>
      ),
    },
  ]

  // 「全部资产组」视图下任务表多一列归属，否则分不清是哪个资产组的采集
  const jobProjectColumn: NonNullable<TableProps<EnterpriseJob>['columns']>[number] = {
    title: '资产组',
    dataIndex: 'project_id',
    key: 'project_id',
    width: 140,
    render: (_: unknown, j: EnterpriseJob) => <span className="text-xs">{nameOf(Number(j.project_id))}</span>,
  }

  const jobColumns: TableProps<EnterpriseJob>['columns'] = [
    ...(canEdit ? [] : [jobProjectColumn]),
    {
      title: '任务',
      dataIndex: 'id',
      key: 'id',
      width: 90,
      render: (_, j) => (
        <span className="font-mono text-xs" title={j.id}>
          {j.id.slice(-6)}
        </span>
      ),
    },
    {
      title: '数据源',
      dataIndex: 'provider',
      key: 'provider',
      width: 110,
      render: (_, j) => <span className="text-xs">{providerLabel(j.provider)}</span>,
    },
    {
      title: '关键词',
      dataIndex: 'keyword',
      key: 'keyword',
      render: (_, j) => <span className="text-sm">{j.keyword || '—'}</span>,
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 90,
      render: (_, j) => (
        <Tag
          className={badgeCls(
            j.status === 'error' ? 'destructive' : j.status === 'running' ? 'default' : 'outline'
          )}
          title={j.error || undefined}
        >
          {JOB_STATUS_LABEL[j.status] ?? j.status}
        </Tag>
      ),
    },
    {
      title: '节点',
      dataIndex: 'nodes',
      key: 'nodes',
      width: 70,
      render: (_, j) => <span className="text-sm">{j.nodes}</span>,
    },
    {
      title: '实体',
      dataIndex: 'entities',
      key: 'entities',
      width: 70,
      render: (_, j) => <span className="text-sm">{j.entities}</span>,
    },
    {
      title: '域名',
      dataIndex: 'domains',
      key: 'domains',
      width: 70,
      render: (_, j) => <span className="text-sm">{j.domains}</span>,
    },
    {
      title: '操作',
      key: 'actions',
      width: 80,
      render: (_, j) =>
        j.status === 'running' ? (
          <Button size="small" onClick={() => cancelJob.mutate(j.id)}>
            取消
          </Button>
        ) : null,
    },
  ]

  return (
    <div className="space-y-4">
      {/* 动作行：全部动作都只对本页签生效，归属资产组在右侧筛选 */}
      <div className="flex flex-wrap items-center gap-2">
        <Button type="primary" onClick={() => setWizardOpen(true)} title="勾选候选域名一键建成资产组">
          <Compass className="mr-2 h-4 w-4" /> 测绘向导
        </Button>
        <Button disabled={!canEdit} onClick={() => setImportOpen(true)}>
          <Upload className="mr-2 h-4 w-4" /> 批量导入
        </Button>
        <Button disabled={!canEdit} onClick={() => setCollectOpen(true)}>
          <DownloadCloud className="mr-2 h-4 w-4" /> 数据源采集
        </Button>
        <Button disabled={!canEdit} onClick={() => setDeepOpen(true)}>
          <GitBranch className="mr-2 h-4 w-4" /> 深度采集
        </Button>
        <Button
          disabled={!canEdit}
          onClick={() => setLimitsOpen(true)}
          title="子公司展开层级与节点数上限，保存后即时生效"
        >
          <Gauge className="mr-2 h-4 w-4" /> 采集上限
        </Button>
        <Button disabled={!canEdit} onClick={() => setOpen(true)}>
          <Plus className="mr-2 h-4 w-4" /> 新建线索
        </Button>
        <span className="ml-auto flex items-center gap-2">
          <Select
            className="w-44"
            value={projectId}
            onChange={(v) => {
              setProjectId(v)
              setPage(1)
            }}
            options={[
              { value: ALL_PROJECTS, label: '全部资产组' },
              ...projects.map((p) => ({ value: String(p.id), label: p.name })),
            ]}
          />
          <Button onClick={() => list.refetch()} icon={<RefreshCw className={list.isFetching ? 'animate-spin' : undefined} />}>
            刷新
          </Button>
        </span>
      </div>

      {jobsRunning && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-card border border-line bg-s1 px-4 py-2 text-xs text-ink-3">
          <span className="flex items-center gap-2 font-medium text-ink-1">
            <PulseDot className="text-primary" />
            采集中 {runningJobs.length}
          </span>
          {runningProviders && <span>数据源 {runningProviders}</span>}
          <span>已完成 {doneCount}</span>
          <span className="tabular-nums">
            已落地 实体 {landedEntities} · 域名 {landedDomains}
          </span>
        </div>
      )}

      {/* 列表控制行：形态 ｜ 搜索 ｜ 状态 ｜ 总数 */}
      <div className="flex flex-wrap items-center gap-2">
        <Segmented
          value={view}
          onChange={(v) => setView(v as 'list' | 'tree')}
          options={[
            { value: 'list', label: <span className="flex items-center gap-1"><List className="h-3.5 w-3.5" /> 列表</span> },
            { value: 'tree', label: <span className="flex items-center gap-1"><Network className="h-3.5 w-3.5" /> 股权树</span> },
          ]}
        />
        <Input
          className="w-64"
          placeholder="搜索企业名 / 信用代码 / 法人"
          value={q}
          onChange={(e) => {
            setQ(e.target.value)
            setPage(1)
          }}
        />
        <Select
          className="w-32"
          value={status || 'all'}
          onChange={(v) => {
            setStatus(v === 'all' ? '' : v)
            setPage(1)
          }}
          options={[
            { value: 'all', label: '全部状态' },
            { value: 'unverified', label: '待核对' },
            { value: 'verified', label: '已核对' },
            { value: 'ignored', label: '已忽略' },
          ]}
        />
        <span className="ml-auto text-sm text-muted-foreground tabular-nums">
          {list.isError || treeList.isError ? '—' : view === 'tree' ? treeTotal : total} 条
        </span>
      </div>

      {view === 'tree' ? (
        <>
          {treeList.isError && (
            <ErrorPanel error={treeList.error} onRetry={() => treeList.refetch()} title="企业线索加载失败" />
          )}
          <div className="rounded-md border p-4">
            <EntityTreeView
              entities={treeItems}
              jobs={jobItems}
              total={treeTotal}
              loading={treeList.isLoading}
            />
          </div>
        </>
      ) : (
        <>
          {list.isError && (
            <ErrorPanel error={list.error} onRetry={() => list.refetch()} title="企业线索加载失败" />
          )}
          <div className="rounded-md border">
            <Table<EnterpriseEntity>
              columns={entityColumns}
              dataSource={items}
              rowKey="id"
              loading={list.isLoading}
              locale={{ emptyText: '还没有企业线索（手工新建、批量导入或从数据源采集）' }}
              pagination={{
                current: page,
                pageSize: PAGE_SIZE,
                total,
                showQuickJumper: true,
                onChange: (p) => setPage(p),
              }}
            />
          </div>
        </>
      )}

      <div className="rounded-md border">
        <div className="flex items-center justify-between border-b px-4 py-2 text-sm font-medium">
          <span>采集任务</span>
          <span className="flex items-center gap-2">
            <Button type="link" size="small" className="px-0" onClick={goCandidates}>
              候选域名
            </Button>
            <Button type="text" size="small" onClick={() => jobs.refetch()}>
              <RefreshCw className={cn('mr-1 h-3.5 w-3.5', jobs.isFetching && 'animate-spin')} /> 刷新
            </Button>
          </span>
        </div>
        {jobs.isError && (
          <div className="p-3">
            <ErrorPanel error={jobs.error} onRetry={() => jobs.refetch()} title="采集任务加载失败" />
          </div>
        )}
        <Table<EnterpriseJob>
          columns={jobColumns}
          dataSource={jobItems}
          rowKey="id"
          pagination={false}
          locale={{ emptyText: '还没有采集任务' }}
        />
      </div>

      {/* 各弹窗：表单态与对应 mutation 随组件迁移，开合仍由工具行/列操作控制 */}
      <CreateEntityModal open={open} projectId={projectId} onClose={() => setOpen(false)} />
      <ImportEntitiesModal open={importOpen} projectId={projectId} onClose={() => setImportOpen(false)} />
      <CollectModal
        open={collectOpen}
        projectId={projectId}
        providers={providerList}
        onClose={() => setCollectOpen(false)}
      />
      <DeepCollectModal
        open={deepOpen}
        projectId={projectId}
        providers={providerList}
        onClose={() => setDeepOpen(false)}
      />
      <CollectorSettingsModal open={limitsOpen} onClose={() => setLimitsOpen(false)} />
      <AlignedAssetsModal entity={aligned} onClose={() => setAligned(null)} />
      <EnterpriseWizard open={wizardOpen} onClose={() => setWizardOpen(false)} />
    </div>
  )
}

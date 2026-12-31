import { useEffect, useMemo, useRef, useState, type Key } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { Button, Input, Modal, Select, Table } from 'antd'
import type { TableProps } from 'antd'
import { Crosshair, ListPlus, Plus, RefreshCw, Search } from 'lucide-react'
import { SelectionTray } from '@/components/common/list'

import { collectionApi, type CollectionTarget, type CollectionTargetSrc } from '@/api/collection'
import { discoveryApi } from '@/api/discovery'
import { seedsApi, type SeedRestartPreview } from '@/api/seeds'
import { projectApi, type PlanTriggerMode, type SeedKind } from '@/api/projects'
import { enterpriseApi } from '@/api/enterprise'
import { SegmentedControl } from '@/components/intel'
import { useConfirm } from '@/components/common/confirm-provider'
import EmptyState from '@/components/common/EmptyState'
import ErrorPanel from '@/components/common/ErrorPanel'
import RecordDetailDrawer, { type RecordDetailField } from '@/components/common/RecordDetailDrawer'
import { StatusTag, type BadgeVariant } from '@/components/ui/StatusTag'
import { useToast } from '@/components/ui/use-toast'
import { ROLE_OPS } from '@/components/layout/nav'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import {
  seedCollectible,
  seedCollectibleKind,
  useSeedCollect,
  useSeedDelete,
  useSeedSetEnabled,
} from '@/hooks/useSeedWrite'
import { getErrorMessage } from '@/lib/errors'
import { useAuthStore } from '@/store/auth'
import { formatDate } from '@/lib/utils'
import AddSeedDialog from '@/pages/projects/components/AddSeedDialog'
import BatchAddSeedDialog from '@/pages/projects/components/BatchAddSeedDialog'
import { createSeedEntry } from '@/pages/projects/seedCreate'
import { ALL_PROJECTS, usePatchParams, useProjectFilter, useProjects } from '../projectFilter'

// 采集目标合并表（UI-DESIGN §6.24）：种子 / 企业候选 / 发现候选三类「盯什么」合成一张表。
// 数据来自只读聚合 GET /api/collection/targets（服务端已按调用方可读的源过滤——user/viewer
// 只会拿到发现候选行）；写动作全部走各源既有接口，不新造语义。筛选与分页写 URL。

const PAGE_SIZE = 20

type TypeFilter = CollectionTargetSrc | ''

const SRC_LABEL: Record<CollectionTargetSrc, string> = {
  seed: '种子',
  enterprise: '企业候选',
  discovery: '发现候选',
}

const TYPE_OPTIONS: { value: CollectionTargetSrc; label: string }[] = [
  { value: 'seed', label: '种子' },
  { value: 'enterprise', label: '企业候选' },
  { value: 'discovery', label: '发现候选' },
]

// 可读源与后端 targetSourcePerm 的权限码同档：admin / operator 三源全出；user / viewer 只有
// asset:read，只见发现候选。前端没有权限码钩子，按角色档映射（与 router 的 RequireAnyPermission 一致）。
const OPS_SOURCES: CollectionTargetSrc[] = ['seed', 'enterprise', 'discovery']
const VIEWER_SOURCES: CollectionTargetSrc[] = ['discovery']

const SEED_KIND_LABEL: Record<string, string> = {
  domain: '域名',
  cidr: '网段',
  company: '企业',
  cert: '证书组织',
  repo: '仓库',
  app: '应用',
  dict: '字典',
}

const DISCOVERY_KIND_LABEL: Record<string, string> = {
  domain: '域名',
  cidr: '网段',
  company: '公司',
  cert: '证书组织',
  repo: '代码仓库',
  app: '应用',
}

const DISCOVERY_SOURCE_LABEL: Record<string, string> = {
  crtsh: '证书透明日志',
  engine: '测绘引擎',
}

/** 各源的原生状态值与文案（与后端 status 筛选值一致） */
const STATUS_OPTIONS: Record<CollectionTargetSrc, { value: string; label: string }[]> = {
  seed: [
    { value: 'enabled', label: '启用' },
    { value: 'disabled', label: '停用' },
  ],
  enterprise: [
    { value: 'candidate', label: '候选' },
    { value: 'imported', label: '已导入' },
    { value: 'rejected', label: '已忽略' },
  ],
  discovery: [
    { value: 'pending', label: '待处理' },
    { value: 'accepted', label: '已接受' },
    { value: 'rejected', label: '已拒绝' },
  ],
}

function kindLabel(t: CollectionTarget): string {
  const table = t.src === 'seed' ? SEED_KIND_LABEL : DISCOVERY_KIND_LABEL
  return table[t.kind] ?? t.kind
}

/** 来源：发现候选看来源渠道，企业候选看归属企业，种子没有来源 */
function sourceText(t: CollectionTarget): string {
  if (t.src === 'discovery') return DISCOVERY_SOURCE_LABEL[t.source] ?? t.source ?? '—'
  if (t.src === 'enterprise') return t.entity_name || '—'
  return '—'
}

function statusLabel(t: CollectionTarget): string {
  return STATUS_OPTIONS[t.src].find((o) => o.value === t.status)?.label ?? t.status
}

/** 待处理的用警示色、已完成的用成功色、已关闭的用描边——三源同一套读法 */
function statusVariant(t: CollectionTarget): BadgeVariant {
  switch (t.status) {
    case 'enabled':
    case 'accepted':
    case 'imported':
      return 'success'
    case 'candidate':
    case 'pending':
      return 'warning'
    default:
      return 'outline'
  }
}

/** 行键：三类主键类型不同，裸 id 会撞车 */
const targetKey = (t: CollectionTarget) => `${t.src}:${t.id}`

/** 这一行还有没有可做的动作（勾选只对这类行开放；已处理的候选不可再操作） */
function actionable(t: CollectionTarget): boolean {
  if (t.src === 'seed') return true
  if (t.src === 'enterprise') return t.status === 'candidate'
  return t.status === 'pending'
}

/** 按资产组分桶：候选的转种子 / 接受 / 拒绝都是按资产组的接口，「全部资产组」视图下勾选可能跨组 */
function groupByProject(rows: CollectionTarget[]): Map<number, CollectionTarget[]> {
  const byProject = new Map<number, CollectionTarget[]>()
  for (const r of rows) {
    const bucket = byProject.get(r.project_id) ?? []
    bucket.push(r)
    byProject.set(r.project_id, bucket)
  }
  return byProject
}

export default function TargetsPanel({ projectId: fixedProjectId }: { projectId?: number }) {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const role = useAuthStore((s) => s.user?.role ?? 'viewer')
  const patch = usePatchParams()
  const [searchParams] = useSearchParams()
  const { projects, nameOf } = useProjects()
  const { projectId: filterProjectId, setProjectId } = useProjectFilter(ALL_PROJECTS)
  // 详情页内嵌时传固定资产组：过滤条件由页面 URL（/projects/:id）给定，不再读全局筛选。
  const projectId = fixedProjectId != null ? String(fixedProjectId) : filterProjectId

  // —— 筛选状态以 URL 为唯一事实源 ——
  const readable = ROLE_OPS.includes(role) ? OPS_SOURCES : VIEWER_SOURCES
  const typeParam = searchParams.get('type') as TypeFilter
  const type: TypeFilter = readable.includes(typeParam as CollectionTargetSrc) ? typeParam : ''
  const status = searchParams.get('status') ?? ''
  const q = searchParams.get('q') ?? ''
  const page = Math.max(1, Number(searchParams.get('page')) || 1)

  // 搜索框是本地态，防抖后才写 URL（逐键写 URL 会让 queryKey 每字符变一次）。
  // 两个 ref 把「用户输入导致的 URL 变化」与「外部导致的 URL 变化（后退、深链）」分开：
  // 外部变化只同步输入框，不再被回写成旧值。
  const [qInput, setQInput] = useState(q)
  useEffect(() => {
    setQInput(q)
  }, [q])
  const qRef = useRef(q)
  qRef.current = q
  const appliedQ = useRef(q)
  const debouncedQ = useDebouncedValue(qInput)
  useEffect(() => {
    if (appliedQ.current === debouncedQ || debouncedQ === qRef.current) {
      appliedQ.current = debouncedQ
      return
    }
    appliedQ.current = debouncedQ
    patch({ q: debouncedQ, page: null })
  }, [debouncedQ, patch])

  const setType = (next: TypeFilter) => patch({ type: next, status: null, page: null })
  const setStatus = (next: string) => patch({ status: next, page: null })
  const clearFilters = () => patch({ q: null, status: null, type: null, page: null })

  const targetsQuery = useQuery({
    queryKey: ['collection-targets', { projectId, type, status, q, page }],
    queryFn: () =>
      collectionApi.listTargets({
        projectId: Number(projectId),
        type,
        status: status || undefined,
        q: q || undefined,
        page,
        pageSize: PAGE_SIZE,
      }),
    // 切筛选 / 翻页时保留上一份数据渲染，列表不塌陷
    placeholderData: keepPreviousData,
  })
  const rows = useMemo(() => targetsQuery.data?.data ?? [], [targetsQuery.data])
  const total = targetsQuery.data?.total

  // 勾选跨页保留（行键 src:id 唯一，UI-DESIGN §6.24 2026-12-30 混选批量条）；
  // 资产组 / 类型 / 状态 / 关键词筛选一变即清空——换了范围后旧勾选语义不再成立。
  // 批量动作仍以「当前可见行」为可操作集：已勾选但不在本页的行会在各源动作里按
  // 行数据缺失被跳过（actionable / getCheckboxProps 同口径）。
  const [selectedKeys, setSelectedKeys] = useState<Key[]>([])
  useEffect(() => {
    setSelectedKeys([])
  }, [projectId, type, status, q])
  const selectedRows = rows.filter((r) => selectedKeys.includes(targetKey(r)))

  // 选中行名累积（托盘逐项移除 / 确认清单展示）：跨页勾选的行在翻回前也有名字可看
  const [selectedNames, setSelectedNames] = useState<Record<string, string>>({})
  useEffect(() => {
    if (rows.length === 0) return
    setSelectedNames((prev) => {
      let changed = false
      const next = { ...prev }
      for (const r of rows) {
        const k = targetKey(r)
        if (!next[k]) {
          next[k] = `${SRC_LABEL[r.src]} · ${r.value}`
          changed = true
        }
      }
      return changed ? next : prev
    })
  }, [rows])

  const [detail, setDetail] = useState<CollectionTarget | null>(null)
  const canWrite = ROLE_OPS.includes(role)

  // —— 新增种子：全部资产组视图先选归属，固定资产组直接打开 ——
  const [seedOpen, setSeedOpen] = useState(false)
  const [batchOpen, setBatchOpen] = useState(false)
  const [entryProjectId, setEntryProjectId] = useState(0)
  const [pickerOpen, setPickerOpen] = useState(false)
  const [pickerMode, setPickerMode] = useState<'seed' | 'batch'>('seed')
  const [pickerProject, setPickerProject] = useState('')
  const openSeedEntry = (mode: 'seed' | 'batch') => {
    const pid = fixedProjectId ?? (Number(projectId) > 0 ? Number(projectId) : 0)
    if (pid > 0) {
      setEntryProjectId(pid)
      if (mode === 'batch') setBatchOpen(true)
      else setSeedOpen(true)
      return
    }
    if (projects.length === 0) {
      toast({ title: '还没有资产组', description: '请先创建一个资产组，再添加采集目标。', variant: 'destructive' })
      return
    }
    setPickerMode(mode)
    setPickerProject(String(projects[0].id))
    setPickerOpen(true)
  }
  const confirmSeedProject = () => {
    const pid = Number(pickerProject)
    if (!pid) return
    setProjectId(String(pid))
    setEntryProjectId(pid)
    setPickerOpen(false)
    if (pickerMode === 'batch') setBatchOpen(true)
    else setSeedOpen(true)
  }

  const invalidate = () => {
    for (const key of [
      ['collection-targets'],
      ['enterprise-candidates'],
      ['project-candidates'],
      ['project-cruise-status'],
      ['project-seeds'],
    ]) {
      queryClient.invalidateQueries({ queryKey: key })
    }
  }

  // —— 种子的写操作收在 hooks/useSeedWrite.ts（详情页「采集目标」页签另有页面私有实现） ——
  const seedDelete = useSeedDelete()
  const seedSetEnabled = useSeedSetEnabled()
  const seedCollect = useSeedCollect()

  const previewSeedMutation = useMutation({
    mutationFn: async ({
      kind,
      value,
      capability,
      live,
    }: {
      kind: SeedKind
      value: string
      capability: Record<string, unknown>
      live: boolean
    }) => {
      const res = await projectApi.previewSeed({
        project_id: entryProjectId,
        kind,
        value,
        capability,
        live,
      })
      return res.data
    },
    onError: (e) =>
      toast({ title: '预览种子失败', description: getErrorMessage(e, '未知错误'), variant: 'destructive' }),
  })

  const addSeedMutation = useMutation({
    mutationFn: (input: {
      kind: SeedKind
      value: string
      intervalHours: number
      capability: Record<string, unknown>
      triggerMode: PlanTriggerMode
      changeCooldownMinutes: number
    }) => createSeedEntry(entryProjectId, input),
    onSuccess: (outcome) => {
      if (outcome.planEnabled) {
        toast({ title: '种子已添加，监控计划已启用' })
      } else if (outcome.planRequested) {
        toast({
          title: '种子已添加，但监控计划启用失败',
          description: `${outcome.planError}。可稍后在监控计划里手动补启。`,
          variant: 'destructive',
        })
      } else if (outcome.collectRequested && outcome.collectEnqueued > 0) {
        toast({
          title: '种子已添加，本轮采集已入队',
          description: '可在资产组详情的收集队列或任务管理里查看进度。',
        })
      } else if (outcome.collectRequested) {
        toast({
          title: '种子已添加，但采集入队失败',
          description: `${outcome.collectError || '请稍后重试'}。可在列表里点击该种子的「采集」。`,
          variant: 'destructive',
        })
      } else {
        toast({ title: '种子已添加', description: '该类型暂不支持立即采集，可在监控计划中安排。' })
      }
      invalidate()
      queryClient.invalidateQueries({ queryKey: ['project-seed-collect-jobs'] })
    },
    onError: (e) =>
      toast({ title: '添加种子失败', description: getErrorMessage(e, '未知错误'), variant: 'destructive' }),
  })

  const promoteCand = useMutation({
    mutationFn: (targets: CollectionTarget[]) =>
      Promise.all(
        [...groupByProject(targets)].map(([pid, rs]) => enterpriseApi.confirmCandidates(pid, rs.map((r) => r.id)))
      ),
    onSuccess: (res) => {
      const seeded = res.reduce((sum, r) => sum + (r.data?.seeded ?? 0), 0)
      toast({ title: '已转入域名种子', description: `新增种子 ${seeded} 条` })
      setSelectedKeys([])
      invalidate()
    },
    onError: (e) =>
      toast({ title: '转种子失败', description: getErrorMessage(e, '未知错误'), variant: 'destructive' }),
  })

  const rejectCand = useMutation({
    mutationFn: (targets: CollectionTarget[]) =>
      enterpriseApi.rejectCandidates(targets.map((r) => r.id)),
    onSuccess: (res, targets) => {
      toast({ title: '已忽略候选域名', description: `${res.data?.rejected ?? targets.length} 条` })
      setSelectedKeys([])
      invalidate()
    },
    onError: (e) =>
      toast({ title: '忽略失败', description: getErrorMessage(e, '未知错误'), variant: 'destructive' }),
  })

  const decide = useMutation({
    mutationFn: ({ targets, accept }: { targets: CollectionTarget[]; accept: boolean }) =>
      Promise.all(
        [...groupByProject(targets)].map(([pid, rs]) =>
          discoveryApi.decide(pid, rs.map((r) => Number(r.id)), accept)
        )
      ),
    onSuccess: (_res, { targets, accept }) => {
      toast({
        title: accept
          ? `已接受 ${targets.length} 个候选（已转为资产组种子）`
          : `已拒绝 ${targets.length} 个候选`,
      })
      setSelectedKeys([])
      invalidate()
    },
    onError: (e) =>
      toast({ title: '处理失败', description: getErrorMessage(e, '未知错误'), variant: 'destructive' }),
  })

  const runDiscovery = useMutation({
    mutationFn: (pid: number) => discoveryApi.runDiscovery(pid),
    onSuccess: (res) => {
      const s = res.data
      toast({
        title: `发现轮完成，新增 ${s?.new_count ?? 0} 个候选`,
        description: `来源 ${s?.sources ?? 0} 个 · 证书透明日志 ${s?.from_ctlog ?? 0} · 测绘引擎 ${s?.from_engines ?? 0}`,
      })
      invalidate()
    },
    onError: (e) =>
      toast({ title: '手动发现失败', description: getErrorMessage(e, '未知错误'), variant: 'destructive' }),
  })

  // —— 单行与批量动作（删除 / 忽略 / 拒绝先过 useConfirm） ——
  const deleteSeeds = async (targets: CollectionTarget[]) => {
    const values = targets.map((t) => t.value)
    const ok = await confirm({
      title: targets.length === 1 ? `删除种子「${values[0]}」？` : `删除选中的 ${targets.length} 个种子？`,
      description: '关联的监控计划与批次一并移除。',
      confirmText: '删除',
      destructive: true,
    })
    if (!ok) return
    seedDelete.mutate(targets.map((t) => Number(t.id)))
  }

  const toggleSeed = (t: CollectionTarget, enabled?: boolean) =>
    seedSetEnabled.mutate({ ids: [Number(t.id)], enabled: enabled ?? t.status !== 'enabled' })

  const collectSeeds = (targets: CollectionTarget[]) =>
    seedCollect.mutate(targets.map((t) => ({ id: Number(t.id), kind: t.kind, status: t.status, project_id: t.project_id })))

  const rejectEnterprise = async (targets: CollectionTarget[]) => {
    const ok = await confirm({
      title: targets.length === 1 ? `忽略候选域名「${targets[0].value}」？` : `忽略选中的 ${targets.length} 条候选域名？`,
      description: '忽略后不再展示与重加。',
      confirmText: '忽略',
      destructive: true,
    })
    if (!ok) return
    rejectCand.mutate(targets)
  }

  const rejectDiscovery = async (targets: CollectionTarget[]) => {
    const ok = await confirm({
      title: targets.length === 1 ? '拒绝这个候选？' : `拒绝这 ${targets.length} 个候选？`,
      description: '拒绝后不再进入资产组种子；后续同一候选也不会重复冒出来。',
      confirmText: '拒绝',
      destructive: true,
    })
    if (!ok) return
    decide.mutate({ targets, accept: false })
  }

  const anyBusy =
    seedDelete.isPending || seedSetEnabled.isPending || seedCollect.isPending || promoteCand.isPending || rejectCand.isPending || decide.isPending

  const columns: TableProps<CollectionTarget>['columns'] = [
    {
      title: '值',
      dataIndex: 'value',
      key: 'value',
      render: (v: string) => (
        <span className="block max-w-[420px] truncate font-mono text-xs" title={v}>
          {v}
        </span>
      ),
    },
    {
      title: '类型',
      key: 'kind',
      width: 160,
      render: (_, t) => (
        <span className="flex items-center gap-1.5">
          <span className="text-muted-foreground text-xs">{SRC_LABEL[t.src]}</span>
          <span className="text-xs">{t.src === 'enterprise' ? '域名' : kindLabel(t)}</span>
        </span>
      ),
    },
    {
      title: '来源',
      key: 'source',
      width: 180,
      render: (_, t) => (
        <span className="block max-w-[180px] truncate text-xs text-muted-foreground" title={sourceText(t)}>
          {sourceText(t)}
        </span>
      ),
    },
    {
      title: '状态',
      key: 'status',
      width: 130,
      render: (_, t) => (
        <span className="flex items-center gap-1.5">
          <StatusTag variant={statusVariant(t)}>{statusLabel(t)}</StatusTag>
          {t.src === 'discovery' && <span className="text-xs text-muted-foreground">{t.confidence}%</span>}
        </span>
      ),
    },
    {
      title: '资产组',
      key: 'project',
      width: 160,
      render: (_, t) => (
        <Link
          to={`/projects/${t.project_id}`}
          className="block max-w-[160px] truncate text-xs hover:text-primary"
          onClick={(e) => e.stopPropagation()}
        >
          {nameOf(t.project_id)}
        </Link>
      ),
    },
    {
      title: '创建时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 150,
      render: (v: string) => (
        <span className="whitespace-nowrap text-xs text-muted-foreground">{formatDate(v)}</span>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 190,
      render: (_, t) => {
        const stop = (e: React.MouseEvent) => e.stopPropagation()
        if (t.src === 'seed') {
          const enabled = t.status === 'enabled'
          // 采集只对有收集路径的三类种子显示（其余后端本就跳过，不给一个永远灰着的按钮）
          const collectible = seedCollectibleKind(t.kind)
          return (
            <div className="flex items-center gap-0" onClick={stop}>
              {collectible && (
                <Button
                  type="link"
                  size="small"
                  className="px-1"
                  disabled={!enabled}
                  title={enabled ? undefined : '停用中的种子不收集，先启用'}
                  loading={seedCollect.isPending && seedCollect.variables?.some((s) => s.id === Number(t.id))}
                  onClick={() => collectSeeds([t])}
                >
                  采集
                </Button>
              )}
              <Button
                type="link"
                size="small"
                className="px-1"
                disabled={seedSetEnabled.isPending}
                onClick={() => toggleSeed(t)}
              >
                {enabled ? '停用' : '启用'}
              </Button>
              <Button
                type="link"
                size="small"
                className="px-1"
                disabled={restartLoading}
                onClick={() => openRestartDialog(t)}
              >
                重建
              </Button>
              <Button
                type="link"
                size="small"
                className="text-destructive px-1"
                disabled={seedDelete.isPending}
                onClick={() => deleteSeeds([t])}
              >
                删除
              </Button>
            </div>
          )
        }
        if (!actionable(t)) return null
        return (
          <div className="flex items-center gap-0" onClick={stop}>
            <Button
              type="link"
              size="small"
              className="px-1"
              loading={t.src === 'enterprise' ? promoteCand.isPending : decide.isPending && decide.variables?.accept === true}
              disabled={anyBusy}
              onClick={() => (t.src === 'enterprise' ? promoteCand.mutate([t]) : decide.mutate({ targets: [t], accept: true }))}
            >
              {t.src === 'enterprise' ? '转种子' : '接受'}
            </Button>
            <Button
              type="link"
              size="small"
              className="text-destructive px-1"
              loading={t.src === 'enterprise' ? rejectCand.isPending : decide.isPending && decide.variables?.accept === false}
              disabled={anyBusy}
              onClick={() => (t.src === 'enterprise' ? rejectEnterprise([t]) : rejectDiscovery([t]))}
            >
              {t.src === 'enterprise' ? '忽略' : '拒绝'}
            </Button>
          </div>
        )
      },
    },
  ]

  const detailFields = useMemo<RecordDetailField[]>(() => {
    if (!detail) return []
    const base: RecordDetailField[] = [
      { label: '值', value: detail.value },
      { label: '类型', value: `${SRC_LABEL[detail.src]} · ${detail.src === 'enterprise' ? '域名' : kindLabel(detail)}` },
      { label: '状态', value: statusLabel(detail) },
      { label: '归属资产组', value: nameOf(detail.project_id) },
      { label: '创建时间', value: formatDate(detail.created_at) },
    ]
    if (detail.src === 'seed') {
      return [
        ...base,
        { label: '能力配置（JSON）', value: detail.capability ? JSON.stringify(detail.capability, null, 2) : '' },
      ]
    }
    if (detail.src === 'enterprise') {
      return [...base, { label: '归属企业', value: detail.entity_name }, { label: '证据', value: detail.evidence }]
    }
    return [
      ...base,
      { label: '来源', value: sourceText(detail) },
      { label: '置信度', value: `${detail.confidence}%` },
      { label: '决策时间', value: detail.decided_at ? formatDate(detail.decided_at) : '' },
    ]
  }, [detail, nameOf])

  const onRow: TableProps<CollectionTarget>['onRow'] = (t) => ({
    className: 'cursor-pointer',
    onClick: (e) => {
      if ((e.target as HTMLElement).closest('.ant-table-selection-column')) return
      setDetail(t)
    },
  })

  const filtering = Boolean(q || status)
  const singleProject = Number(projectId) > 0
  const collectibleSelected = selectedRows.filter((r) => r.src === 'seed' && seedCollectible({ id: Number(r.id), kind: r.kind, status: r.status, project_id: r.project_id }))
  const enabledSelected = selectedRows.filter((r) => r.src === 'seed' && r.status === 'enabled')
  const disabledSelected = selectedRows.filter((r) => r.src === 'seed' && r.status === 'disabled')
  // 混选批量条按源分组：各自作用于可见子集（§6.24 2026-12-30）
  const seedRows = selectedRows.filter((r) => r.src === 'seed')
  const enterpriseRows = selectedRows.filter((r) => r.src === 'enterprise')
  const discoveryRows = selectedRows.filter((r) => r.src === 'discovery')

  const emptyText = filtering ? (
    <EmptyState
      className="my-8"
      icon={Crosshair}
      title="没有匹配的采集目标"
      description="换个关键词或清空筛选查看全部。"
      actions={
        <Button size="small" onClick={clearFilters}>
          清空筛选
        </Button>
      }
    />
  ) : (
    <EmptyState
      className="my-8"
      icon={Crosshair}
      title="这里还没有采集目标"
      hints={[
        '点击上方「添加种子」，可直接开始采集一次，或启用周期监控',
        '已有多个域名时用「批量添加」一次录入',
        '企业候选由「企业」页签的深度采集产出',
        '发现候选由巡航的发现轮产出',
      ]}
      actions={
        canWrite ? (
          <Button size="small" type="primary" icon={<Plus className="h-3.5 w-3.5" />} onClick={() => openSeedEntry('seed')}>
            添加第一个种子
          </Button>
        ) : (
          <Button size="small" onClick={() => navigate('/projects')}>
            查看资产组
          </Button>
        )
      }
    />
  )

  // 种子重建计划的状态与动作（自旧 SeedsPanel 平移：预览 → 确认，一次性 token 15 分钟）
  const [restartSeed, setRestartSeed] = useState<CollectionTarget | null>(null)
  const [restartPreview, setRestartPreview] = useState<SeedRestartPreview | null>(null)
  const [restartInterval, setRestartInterval] = useState('24')
  const [restartLoading, setRestartLoading] = useState(false)
  const closeRestart = () => {
    setRestartSeed(null)
    setRestartPreview(null)
  }
  const openRestartDialog = async (t: CollectionTarget) => {
    setRestartSeed(t)
    setRestartPreview(null)
    setRestartInterval('24')
    setRestartLoading(true)
    try {
      const res = await seedsApi.restartPreview(Number(t.id), {})
      setRestartPreview(res.data ?? null)
      if (res.data?.interval_hours) setRestartInterval(String(res.data.interval_hours))
    } catch (e) {
      toast({ title: '预览重建失败', description: (e as Error).message, variant: 'destructive' })
      closeRestart()
    } finally {
      setRestartLoading(false)
    }
  }
  const refreshRestartPreview = async () => {
    if (!restartSeed) return
    setRestartLoading(true)
    try {
      const res = await seedsApi.restartPreview(Number(restartSeed.id), {
        interval_hours: Math.max(1, Number(restartInterval) || 24),
      })
      setRestartPreview(res.data ?? null)
    } catch (e) {
      toast({ title: '预览重建失败', description: (e as Error).message, variant: 'destructive' })
    } finally {
      setRestartLoading(false)
    }
  }
  const confirmRestart = async () => {
    if (!restartSeed || !restartPreview) return
    const ok = await confirm({
      title: `重建「${restartSeed.value}」的监控计划？`,
      description: `将删除 ${restartPreview.plans.length} 个计划、${restartPreview.runs} 个批次、${restartPreview.run_targets} 个执行单元，然后按每 ${restartPreview.interval_hours} 小时重建。`,
      confirmText: '重建',
      destructive: true,
    })
    if (!ok) return
    setRestartLoading(true)
    try {
      await seedsApi.restart(Number(restartSeed.id), restartPreview.token)
      toast({ title: '监控计划已重建' })
      closeRestart()
      queryClient.invalidateQueries({ queryKey: ['collection-targets'] })
      queryClient.invalidateQueries({ queryKey: ['project-seeds', Number(projectId)] })
      queryClient.invalidateQueries({ queryKey: ['project-plans', Number(projectId)] })
      queryClient.invalidateQueries({ queryKey: ['project-runs', Number(projectId)] })
    } catch (e) {
      toast({ title: '重建失败', description: (e as Error).message, variant: 'destructive' })
    } finally {
      setRestartLoading(false)
    }
  }

  return (
    <div className="space-y-3">
      {canWrite && (
        <div className="flex flex-wrap items-center gap-2">
          <Button type="primary" icon={<Plus className="h-4 w-4" />} onClick={() => openSeedEntry('seed')}>
            添加种子
          </Button>
          <Button icon={<ListPlus className="h-4 w-4" />} onClick={() => openSeedEntry('batch')}>
            批量添加
          </Button>
          <span className="text-muted-foreground text-xs">
            添加时可选择「仅本次采集」或「周期监控」；已有种子可直接勾选后点「收集种子」。
          </span>
        </div>
      )}
      {/* 工具行：资产组筛选 ｜ 类型 ｜ 状态（单类型时）｜ 搜索 ｜ 总数 */}
      <div className="flex flex-wrap items-center gap-2">
        {fixedProjectId == null && (
          <Select
            className="w-[200px]"
            value={projectId}
            onChange={setProjectId}
            options={[
              { value: ALL_PROJECTS, label: '全部资产组' },
              ...projects.map((p) => ({ value: String(p.id), label: p.name })),
            ]}
          />
        )}
        <SegmentedControl<TypeFilter>
          ariaLabel="采集目标类型"
          value={type}
          onChange={setType}
          options={[{ value: '' as TypeFilter, label: '全部' }, ...TYPE_OPTIONS.filter((o) => readable.includes(o.value))]}
        />
        {type && (
          <Select
            className="w-32"
            value={status || 'all'}
            onChange={(v) => setStatus(v === 'all' ? '' : v)}
            options={[{ value: 'all', label: '全部状态' }, ...STATUS_OPTIONS[type]]}
          />
        )}
        <Input
          className="w-64"
          allowClear
          value={qInput}
          onChange={(e) => setQInput(e.target.value)}
          placeholder="搜索目标值"
          prefix={<Search className="h-4 w-4 text-muted-foreground" />}
        />
        <Button
          onClick={() => targetsQuery.refetch()}
          disabled={targetsQuery.isFetching}
          icon={<RefreshCw className={targetsQuery.isFetching ? 'animate-spin' : undefined} />}
        />
        <span className="ml-auto flex items-center gap-3">
          {type === 'discovery' && (
            <Button
              size="small"
              disabled={!singleProject}
              title={singleProject ? undefined : '先选择一个资产组'}
              loading={runDiscovery.isPending}
              onClick={() => runDiscovery.mutate(Number(projectId))}
            >
              手动发现一轮
            </Button>
          )}
          <span className="text-sm text-muted-foreground tabular-nums">
            {total === undefined ? '—' : `共 ${total} 条`}
          </span>
        </span>
      </div>

      {/* 批量动作条（UI-DESIGN §6.24 2026-12-30 混选批量条）：跨类型混选、跨页保留；
          按源分组渲染、各自作用于可见子集，空子集禁用 */}
      {selectedKeys.length > 0 && (
        <SelectionTray
          count={selectedKeys.length}
          labels={Object.fromEntries(
            selectedKeys.map((k) => [String(k), selectedNames[String(k)] || String(k)]),
          )}
          onRemove={(k) => {
            setSelectedKeys((prev) => prev.filter((x) => String(x) !== k))
            setSelectedNames((prev) => {
              const next = { ...prev }
              delete next[k]
              return next
            })
          }}
          onClear={() => setSelectedKeys([])}
        >
          {seedRows.length > 0 && (
            <>
              <Button size="small" disabled={collectibleSelected.length === 0} loading={seedCollect.isPending} onClick={() => collectSeeds(collectibleSelected)}>
                收集种子 ({collectibleSelected.length})
              </Button>
              <Button size="small" disabled={enabledSelected.length === 0} loading={seedSetEnabled.isPending} onClick={() => seedSetEnabled.mutate({ ids: enabledSelected.map((r) => Number(r.id)), enabled: false })}>
                停用 ({enabledSelected.length})
              </Button>
              <Button size="small" disabled={disabledSelected.length === 0} loading={seedSetEnabled.isPending} onClick={() => seedSetEnabled.mutate({ ids: disabledSelected.map((r) => Number(r.id)), enabled: true })}>
                启用 ({disabledSelected.length})
              </Button>
              <Button size="small" danger disabled={seedDelete.isPending} onClick={() => deleteSeeds(seedRows)}>
                删除 ({seedRows.length})
              </Button>
            </>
          )}
          {enterpriseRows.length > 0 && (
            <>
              <Button size="small" type="primary" disabled={promoteCand.isPending} onClick={() => promoteCand.mutate(enterpriseRows)}>
                转种子 ({enterpriseRows.length})
              </Button>
              <Button size="small" disabled={rejectCand.isPending} onClick={() => rejectEnterprise(enterpriseRows)}>
                忽略 ({enterpriseRows.length})
              </Button>
            </>
          )}
          {discoveryRows.length > 0 && (
            <>
              <Button size="small" type="primary" disabled={decide.isPending} onClick={() => decide.mutate({ targets: discoveryRows, accept: true })}>
                接受 ({discoveryRows.length})
              </Button>
              <Button size="small" danger disabled={decide.isPending} onClick={() => rejectDiscovery(discoveryRows)}>
                拒绝 ({discoveryRows.length})
              </Button>
            </>
          )}
        </SelectionTray>
      )}

      <div className="bg-background overflow-hidden rounded-md border">
        {targetsQuery.isError ? (
          <div className="p-3">
            <ErrorPanel error={targetsQuery.error} onRetry={() => targetsQuery.refetch()} title="采集目标加载失败" />
          </div>
        ) : (
          <Table<CollectionTarget>
            columns={columns}
            dataSource={rows}
            rowKey={targetKey}
            onRow={onRow}
            loading={targetsQuery.isLoading}
            pagination={{
              current: page,
              pageSize: PAGE_SIZE,
              total: total ?? 0,
              showSizeChanger: false,
              onChange: (p) => patch({ page: p === 1 ? null : String(p) }),
            }}
            rowSelection={{
              selectedRowKeys: selectedKeys,
              onChange: (keys) => setSelectedKeys(keys),
              columnWidth: 48,
              getCheckboxProps: (t) => ({ disabled: !actionable(t) }),
            }}
            locale={{ emptyText: emptyText }}
          />
        )}
      </div>

      <RecordDetailDrawer
        open={detail !== null}
        onClose={() => setDetail(null)}
        title={detail ? `${SRC_LABEL[detail.src]}详情 · ${detail.value}` : '采集目标详情'}
        fields={detailFields}
        raw={detail ?? undefined}
        footer={
          detail ? (
            <Button type="primary" block onClick={() => navigate(`/projects/${detail.project_id}`)}>
              进入资产组
            </Button>
          ) : null
        }
      />

      {/* 种子重建计划：预览影响面 → 确认执行（一次性 token，15 分钟有效）。从旧 SeedsPanel 平移，合并表是唯一写入口 */}
      <Modal
        open={restartSeed !== null}
        onCancel={closeRestart}
        title={restartSeed ? `重建监控计划 · ${restartSeed.value}` : '重建监控计划'}
        width={560}
        footer={
          <div className="flex justify-end gap-2">
            <Button onClick={closeRestart}>取消</Button>
            <Button onClick={refreshRestartPreview} loading={restartLoading}>重新预览</Button>
            <Button type="primary" danger disabled={!restartPreview} loading={restartLoading} onClick={confirmRestart}>确认重建</Button>
          </div>
        }
      >
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <span className="text-sm text-muted-foreground">间隔（小时）</span>
            <Input className="w-28" type="number" min={1} max={720} value={restartInterval} onChange={(e) => setRestartInterval(e.target.value)} />
            <span className="text-muted-foreground text-xs">调整后点「重新预览」刷新影响面</span>
          </div>
          {restartPreview && (
            <div className="rounded-md border bg-muted/20 p-3 text-sm">
              <p className="text-muted-foreground mb-1 text-xs">预览（一次性 token 已生成，15 分钟内有效）：</p>
              <p>
                将删除 <b>{restartPreview.plans.length}</b> 个计划、<b>{restartPreview.runs}</b> 个批次、
                <b> {restartPreview.run_targets}</b> 个执行单元，然后按每 <b>{restartPreview.interval_hours}</b> 小时重建。
              </p>
            </div>
          )}
        </div>
      </Modal>

      <AddSeedDialog
        open={seedOpen}
        onOpenChange={setSeedOpen}
        defaultMode="once"
        defaultIntervalHours={Math.max(
          1,
          Math.min(720, (projects.find((p) => p.id === entryProjectId)?.cycle_interval_days ?? 7) * 24)
        )}
        onPreview={(kind, value, capability, live) =>
          previewSeedMutation.mutateAsync({ kind, value, capability, live })
        }
        onSubmit={(kind, value, intervalHours, capability, triggerMode, cooldownMinutes) =>
          addSeedMutation.mutateAsync({
            kind,
            value,
            intervalHours,
            capability,
            triggerMode,
            changeCooldownMinutes: cooldownMinutes,
          })
        }
      />
      <BatchAddSeedDialog
        open={batchOpen}
        onOpenChange={setBatchOpen}
        projectId={entryProjectId}
        onAdded={() => {
          invalidate()
          queryClient.invalidateQueries({ queryKey: ['project-seed-collect-jobs'] })
        }}
      />
      <Modal
        open={pickerOpen}
        onCancel={() => setPickerOpen(false)}
        title={pickerMode === 'batch' ? '批量添加种子' : '添加种子'}
        width={440}
        footer={
          <div className="flex justify-end gap-2">
            <Button onClick={() => setPickerOpen(false)}>取消</Button>
            <Button type="primary" disabled={!pickerProject} onClick={confirmSeedProject}>
              下一步
            </Button>
          </div>
        }
      >
        <div className="space-y-3">
          <p className="text-muted-foreground text-sm">
            当前查看的是「全部资产组」。请选择要添加种子的归属资产组；之后仍可在列表里切换查看范围。
          </p>
          <div className="space-y-1.5">
            <label className="text-sm font-medium" htmlFor="seed-entry-project">
              归属资产组
            </label>
            <Select
              id="seed-entry-project"
              className="w-full"
              value={pickerProject || undefined}
              onChange={setPickerProject}
              options={projects.map((p) => ({ value: String(p.id), label: p.name }))}
              placeholder="选择资产组"
            />
          </div>
        </div>
      </Modal>
    </div>
  )
}

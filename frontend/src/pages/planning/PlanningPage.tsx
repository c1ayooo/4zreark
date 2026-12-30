import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Dropdown, Pagination, Tooltip } from 'antd'
import {
  CalendarClock,
  Eye,
  History,
  MoreHorizontal,
  Pencil,
  Play,
  Power,
  PowerOff,
  RefreshCw,
  Timer,
  Trash2,
} from 'lucide-react'
import {
  scheduleApi,
  scheduleKindLabel,
  scheduleSourceLabel,
  type ScheduleRow,
  type ScheduleSource,
} from '@/api/schedule'
import { cruiseApi } from '@/api/cruise'
import { projectApi } from '@/api/projects'
import Tag, { type TagTone } from '@/components/intel/Tag'
import { SegmentedControl, StatCard } from '@/components/intel'
import { SelectionTray, summarizeNames } from '@/components/common/list'
import EmptyState from '@/components/common/EmptyState'
import { StatusTag, type BadgeVariant } from '@/components/ui/StatusTag'
import { PulseDot } from '@/components/common/PulseDot'
import { useToast } from '@/components/ui/use-toast'
import { useConfirm } from '@/components/common/confirm-provider'
import { getErrorMessage } from '@/lib/errors'
import { cn, formatDate } from '@/lib/utils'
import FilterChip from './components/FilterChip'
import CruiseEditDialog from '@/components/cruise/CruiseEditDialog'
import CruiseLogsDialog from '@/components/cruise/CruiseLogsDialog'
import InspectOverviewPanel from './components/InspectOverviewPanel'
import PlanRunsPanel from './components/PlanRunsPanel'

// 巡航 /planning（docs/UI-DESIGN.md §6.7；2026-12-28 导航名与页面标题由「计划与调度」改称「巡航」，
// 路径与页内页签不变）：页内三页签——
//   计划（?tab= 省略或 cruise，默认）：三套调度面并成一张只读管理表，
//     行数据来自聚合门面 GET /api/schedule（cruise_tasks ＋ monitoring_plans/runs ＋
//     collection_plans，表不合并）；变更按 source 直调各源既有 API（cruises / plans），
//     采集计划只读、查看跳父任务详情。
//   发现与巡检（?tab=inspect）：资产巡航 v2 总览（自 /cruise 同名页签平移）。
//   计划批次（?tab=batches）：治理计划执行批次（原 /runs 页并入）。
// 页签与「计划」页签内的类型胶囊 / 状态芯片 / 翻页全部写 URL（刷新与分享后还原）；
// /cruise 旧深链的 ?tab=cruise|inspect|batches 由 App.tsx 的 QueryRedirect 原样带来。

type PlanningTab = 'cruise' | 'inspect' | 'batches'

const TAB_DEFAULT: PlanningTab = 'cruise'

function parseTab(raw: string | null): PlanningTab {
  if (raw === 'inspect' || raw === 'batches') return raw
  return TAB_DEFAULT
}

const PAGE_SIZE = 10

/** 状态筛选芯片（§6.7 单选，写 ?status=）：异常＝最近执行失败，口径在后端 */
const STATUS_CHIPS = [
  { value: '', label: '全部' },
  { value: 'enabled', label: '启用' },
  { value: 'disabled', label: '停用' },
  { value: 'failed', label: '异常' },
]

/** 类型胶囊（§6.7 语义色：巡航 info 蓝｜巡检 ok 绿｜采集 warn 琥珀，不新增颜色） */
const SOURCES: { value: ScheduleSource; tone: TagTone }[] = [
  { value: 'cruise', tone: 'blue' },
  { value: 'cycle', tone: 'green' },
  { value: 'collection', tone: 'core' },
]

/** 表格列（§6.7）：类型｜名称｜归属资产组｜节奏｜状态｜最近执行｜操作
    （操作列放巡航的 执行/启停/日志/编辑/删除/查看 六钮，§6.7 操作映射表） */
const GRID_COLS =
  'grid grid-cols-[36px_96px_minmax(0,30fr)_minmax(0,14fr)_minmax(0,24fr)_minmax(0,10fr)_minmax(0,16fr)_204px]'

const HEADERS = ['', '类型', '名称', '归属资产组', '节奏', '状态', '最近执行', '操作']

const STATUS_PILL: Record<string, { label: string; variant: BadgeVariant }> = {
  enabled: { label: '启用', variant: 'success' },
  running: { label: '执行中', variant: 'info' },
  disabled: { label: '已停用', variant: 'secondary' },
  completed: { label: '已完成', variant: 'secondary' },
  pending: { label: '等待中', variant: 'warning' },
  failed: { label: '失败', variant: 'destructive' },
  cancelled: { label: '已取消', variant: 'outline' },
}

export default function PlanningPage() {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()

  // —— 页签与筛选状态以 URL 为唯一事实源（§4：刷新与分享后还原） ——
  const tab = parseTab(searchParams.get('tab'))
  const setTab = (next: PlanningTab) => {
    const params = new URLSearchParams(searchParams)
    if (next === TAB_DEFAULT) params.delete('tab')
    else params.set('tab', next)
    setSearchParams(params, { replace: true })
  }

  const type = (searchParams.get('type') || '') as ScheduleSource | ''
  const status = searchParams.get('status') || ''
  const page = Math.max(1, Number(searchParams.get('page')) || 1)

  /** 更新 URL query；筛选变化都把 page 重置回第一页 */
  function patchParams(patch: Record<string, string | null>) {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev)
        for (const [k, v] of Object.entries(patch)) {
          if (v == null || v === '') next.delete(k)
          else next.set(k, v)
        }
        return next
      },
      { replace: true }
    )
  }

  const listQuery = useQuery({
    queryKey: ['schedule', { type, status, page }],
    queryFn: () =>
      scheduleApi.list({
        type: type || undefined,
        status: status || undefined,
        page,
        pageSize: PAGE_SIZE,
      }),
    placeholderData: keepPreviousData,
    // 「计划」是默认页签：页签不激活时不打后端
    enabled: tab === TAB_DEFAULT,
    // 自动刷新（UI-DESIGN §6.7 2026-12-30）：存在 enabled / running 行时 15s 轮询，
    // 全部停用/终态即停；对齐任务列表的条件轮询模式（§6.9）
    refetchInterval: (query) => {
      const list = query.state.data?.data ?? []
      return list.some((r) => r.status === 'enabled' || r.status === 'running') ? 15000 : false
    },
  })

  // 状态指标卡计数（§6.7 2026-12-30）：一次无筛选 page_size=100 拉取（多数实例
  // 计划数远小于 100）；total > 100 显示 ≥100 并停止下钻语义
  const countsQuery = useQuery({
    queryKey: ['schedule', 'counts'],
    queryFn: () => scheduleApi.list({ page: 1, pageSize: 100 }),
    enabled: tab === TAB_DEFAULT,
  })
  const counts = useMemo(() => {
    const list = countsQuery.data?.data ?? []
    const total = countsQuery.data?.total ?? 0
    const c = {
      all: total,
      enabled: list.filter((r) => r.status === 'enabled' || r.status === 'running').length,
      disabled: list.filter((r) => r.status === 'disabled').length,
      failed: list.filter((r) => r.status === 'failed').length,
      capped: total > 100,
    }
    return c
  }, [countsQuery.data])

  // 归属资产组名：全量清单做映射，失败只降级为 #id 显示
  const projectsQuery = useQuery({
    queryKey: ['projects'],
    queryFn: () => projectApi.list(),
    staleTime: 60_000,
  })
  const projectName = (id: number) =>
    projectsQuery.data?.data?.find((p) => p.id === id)?.name || `#${id}`

  // —— 变更走各源既有 API；成功后统一失效门面查询 ——
  const invalidate = () => queryClient.invalidateQueries({ queryKey: ['schedule'] })
  const runCruise = useMutation({
    mutationFn: (id: string) => cruiseApi.runCruise(id),
    onSuccess: () => {
      toast({ title: '巡航已触发执行' })
      invalidate()
    },
    onError: (e) => toast({ title: getErrorMessage(e, '触发巡航失败'), variant: 'destructive' }),
  })
  const toggleCruise = useMutation({
    mutationFn: ({ id, enable }: { id: string; enable: boolean }) =>
      enable ? cruiseApi.enableCruise(id) : cruiseApi.disableCruise(id),
    onSuccess: (_, { enable }) => {
      toast({ title: enable ? '巡航已启用' : '巡航已停用' })
      invalidate()
    },
    onError: (e) => toast({ title: getErrorMessage(e, '操作失败'), variant: 'destructive' }),
  })
  const deleteCruise = useMutation({
    mutationFn: (id: string) => cruiseApi.deleteCruise(id),
    onSuccess: () => {
      toast({ title: '巡航任务已删除' })
      invalidate()
    },
    onError: (e) => toast({ title: getErrorMessage(e, '删除巡航任务失败'), variant: 'destructive' }),
  })
  const triggerCycle = useMutation({
    mutationFn: (id: number) => projectApi.triggerPlan(id),
    onSuccess: () => {
      toast({ title: '巡检计划已触发，批次正在创建' })
      invalidate()
    },
    onError: (e) => toast({ title: getErrorMessage(e, '触发巡检计划失败'), variant: 'destructive' }),
  })
  // 巡检启停是计划级（PUT /api/plans/:id）：统一行的状态取 plan.enabled，
  // 项目级暂停/恢复在「发现与巡检」页签总览（§6.7 操作表）
  const toggleCycle = useMutation({
    mutationFn: ({ id, enable }: { id: number; enable: boolean }) =>
      projectApi.updatePlan(id, { enabled: enable }),
    onSuccess: (_, { enable }) => {
      toast({ title: enable ? '巡检计划已启用' : '巡检计划已停用' })
      invalidate()
    },
    onError: (e) => toast({ title: getErrorMessage(e, '操作失败'), variant: 'destructive' }),
  })

  const onDeleteCruise = async (row: ScheduleRow) => {
    const ok = await confirm({
      title: `删除巡航任务「${row.name}」？`,
      description: '执行日志将一并删除，历史不可恢复。',
      destructive: true,
    })
    if (ok) deleteCruise.mutate(row.id)
  }

  // —— 批量（§6.7 2026-12-30）：巡航走 POST /cruises/batch（逐项结果），巡检循环
  // 既有单计划接口；失败行保留选中。采集行只读不可勾选。 ——
  const [selectedIds, setSelectedIds] = useState<string[]>([])
  useEffect(() => {
    setSelectedIds([])
  }, [type, status, page, tab])
  const [batchPending, setBatchPending] = useState(false)
  const selectedRows = (listQuery.data?.data ?? []).filter(
    (r) => selectedIds.includes(r.id) && r.source !== 'collection',
  )

  const runBatch = async (action: 'run' | 'enable' | 'disable') => {
    if (selectedRows.length === 0) return
    const verb = action === 'run' ? '执行' : action === 'enable' ? '启用' : '停用'
    const names = selectedRows.map((r) => r.name)
    const ok = await confirm({
      title: `批量${verb} ${selectedRows.length} 项计划？`,
      description: summarizeNames(names),
    })
    if (!ok) return
    setBatchPending(true)
    let okCount = 0
    const failedIds: string[] = []
    let firstError = ''
    const cruiseIds = selectedRows.filter((r) => r.source === 'cruise').map((r) => r.id)
    const cycleRows = selectedRows.filter((r) => r.source === 'cycle')
    try {
      if (cruiseIds.length > 0) {
        const res = await cruiseApi.batch(action, cruiseIds)
        for (const r of res.data?.results ?? []) {
          if (r.ok) okCount++
          else {
            failedIds.push(r.id)
            firstError = firstError || r.error || ''
          }
        }
      }
      for (const row of cycleRows) {
        try {
          if (action === 'run') await projectApi.triggerPlan(Number(row.id))
          else await projectApi.updatePlan(Number(row.id), { enabled: action === 'enable' })
          okCount++
        } catch (e) {
          failedIds.push(row.id)
          firstError = firstError || getErrorMessage(e, '操作失败')
        }
      }
    } catch (e) {
      firstError = getErrorMessage(e, '批量操作失败')
    } finally {
      setBatchPending(false)
      invalidate()
      if (failedIds.length > 0) setSelectedIds(failedIds)
      else setSelectedIds([])
      toast({
        title: `成功 ${okCount} · 失败 ${failedIds.length}`,
        variant: failedIds.length > 0 ? 'destructive' : 'default',
        description: firstError || undefined,
      })
    }
  }

  // —— 巡航行编辑 / 运行日志弹窗：门面行只有聚合字段，完整配置先取巡航详情 ——
  const [cruiseDialog, setCruiseDialog] = useState<{
    kind: 'edit' | 'logs'
    id: string
    name: string
  } | null>(null)
  const cruiseDetail = useQuery({
    queryKey: ['cruises', 'detail', cruiseDialog?.id ?? ''],
    queryFn: () => cruiseApi.getCruise(cruiseDialog!.id),
    enabled: !!cruiseDialog,
  })
  const dialogCruise =
    cruiseDialog && cruiseDetail.data?.id === cruiseDialog.id ? cruiseDetail.data : null
  // 关闭即清掉巡航详情缓存（['cruises'] 全仓只有本页在用）：重开同一条时强制重取。
  // 否则 useQuery 先吐旧缓存就让弹窗开窗，而 CruiseEditDialog 的 resetForm 只依赖
  // [open, cruise.id]，后台刷新到新值也不会重置表单——二次编辑看到的是旧配置，
  // 直接保存会把旧值静默写回。
  const closeCruiseDialog = () => {
    queryClient.removeQueries({ queryKey: ['cruises'] })
    setCruiseDialog(null)
  }
  useEffect(() => {
    if (cruiseDialog && cruiseDetail.isError) {
      toast({
        title: getErrorMessage(cruiseDetail.error, '读取巡航任务失败'),
        variant: 'destructive',
      })
      setCruiseDialog(null)
    }
  }, [cruiseDialog, cruiseDetail.isError, cruiseDetail.error, toast])

  const rows = listQuery.data?.data ?? []
  const total = listQuery.data?.total ?? 0
  const busy =
    runCruise.isPending ||
    toggleCruise.isPending ||
    deleteCruise.isPending ||
    triggerCycle.isPending ||
    toggleCycle.isPending
  const filtered = type !== '' || status !== ''

  return (
    <div className="space-y-4">
      {/* 标题行 ＋ 页内页签（§6.7：计划｜发现与巡检｜计划批次，写 ?tab=）；标题不放副标题（§3 内容区 2026-12-28） */}
      <header className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <h1 className="text-xl font-semibold leading-7 text-ink-1">巡航</h1>
        <SegmentedControl<PlanningTab>
          ariaLabel="巡航页签"
          value={tab}
          onChange={setTab}
          options={[
            { value: 'cruise', label: '计划' },
            { value: 'inspect', label: '发现与巡检' },
            { value: 'batches', label: '计划批次' },
          ]}
        />
      </header>

      {/* 状态指标卡（§6.7，2026-12-30）：整卡可点＝切换对应状态芯片筛选，激活卡描边 */}
      {tab === TAB_DEFAULT && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <StatCard
            icon={CalendarClock}
            label="全部计划"
            value={counts.capped ? '≥100' : counts.all}
            loading={countsQuery.isPending}
            error={countsQuery.isError}
            onRetry={() => countsQuery.refetch()}
            onClick={() => patchParams({ status: null, page: null })}
            className={cn(status === '' && 'border-primary ring-1 ring-primary/20')}
          />
          <StatCard
            icon={Power}
            label="启用"
            value={counts.capped ? '≥' : counts.enabled}
            loading={countsQuery.isPending}
            error={countsQuery.isError}
            onRetry={() => countsQuery.refetch()}
            onClick={() => patchParams({ status: 'enabled', page: null })}
            className={cn(status === 'enabled' && 'border-primary ring-1 ring-primary/20')}
          />
          <StatCard
            icon={PowerOff}
            label="已停用"
            value={counts.capped ? '≥' : counts.disabled}
            loading={countsQuery.isPending}
            error={countsQuery.isError}
            onRetry={() => countsQuery.refetch()}
            onClick={() => patchParams({ status: 'disabled', page: null })}
            className={cn(status === 'disabled' && 'border-primary ring-1 ring-primary/20')}
          />
          <StatCard
            icon={RefreshCw}
            label="异常"
            value={counts.capped ? '≥' : counts.failed}
            valueClassName={counts.failed > 0 ? 'text-destructive' : undefined}
            loading={countsQuery.isPending}
            error={countsQuery.isError}
            onRetry={() => countsQuery.refetch()}
            onClick={() => patchParams({ status: 'failed', page: null })}
            className={cn(status === 'failed' && 'border-primary ring-1 ring-primary/20')}
          />
        </div>
      )}

      {tab === 'inspect' ? (
        <InspectOverviewPanel />
      ) : tab === 'batches' ? (
        <PlanRunsPanel />
      ) : (
        <>
          {/* 类型胶囊（点＝按类型筛选）＋ 状态芯片 ＋ 总数 ＋ 刷新 */}
          <div className="flex flex-wrap items-center gap-2">
            {SOURCES.map(({ value, tone }) => (
              <button
                key={value}
                type="button"
                title={type === value ? '取消类型筛选' : `只看${scheduleSourceLabel[value]}`}
                onClick={() => patchParams({ type: type === value ? null : value, page: null })}
                className="shrink-0 focus:outline-none"
              >
                <Tag
                  tone={tone}
                  className={cn(
                    'cursor-pointer transition-opacity',
                    filtered && (type === value ? 'ring-1 ring-ink-4' : 'opacity-45')
                  )}
                >
                  {scheduleSourceLabel[value]}
                </Tag>
              </button>
            ))}
            <span className="mx-1 h-4 w-px shrink-0 bg-line" aria-hidden />
            {STATUS_CHIPS.map((chip) => (
              <FilterChip
                key={chip.value || 'all'}
                active={status === chip.value}
                onClick={() => patchParams({ status: chip.value || null, page: null })}
              >
                {chip.label}
              </FilterChip>
            ))}
            <span className="ml-auto shrink-0 text-xs text-ink-5">
              共 {listQuery.isError ? '—' : total} 条计划
            </span>
            <button
              type="button"
              onClick={() => listQuery.refetch()}
              className="inline-flex h-7 items-center gap-1.5 rounded-ctl border border-line bg-s1 px-2.5 text-xs text-ink-3 transition-colors hover:bg-s4"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden />
              刷新
            </button>
          </div>

          {/* 批量操作条（§6.7 SelectionTray）：勾选后出现在计划表上方 */}
          {selectedIds.length > 0 && (
            <SelectionTray
              count={selectedIds.length}
              labels={Object.fromEntries(selectedIds.map((id) => [id, rows.find((r) => r.id === id)?.name || id]))}
              onRemove={(id) => setSelectedIds((prev) => prev.filter((x) => x !== id))}
              onClear={() => setSelectedIds([])}
            >
              <Button size="small" loading={batchPending} onClick={() => runBatch('run')}>
                <Play className="mr-1 h-3.5 w-3.5" />
                执行
              </Button>
              <Button size="small" loading={batchPending} onClick={() => runBatch('enable')}>
                <Power className="mr-1 h-3.5 w-3.5" />
                启用
              </Button>
              <Button size="small" loading={batchPending} onClick={() => runBatch('disable')}>
                <PowerOff className="mr-1 h-3.5 w-3.5" />
                停用
              </Button>
            </SelectionTray>
          )}

          {/* 统一计划表（§5.7）：表头 surface.2；行 surface.1、行间 line.soft、悬停 surface.2 */}
          <div className="overflow-hidden rounded-card border border-line bg-s1">
            <div className={cn(GRID_COLS, 'border-b border-line-soft bg-s2')}>
              {HEADERS.map((h, i) => (
                <div
                  key={h}
                  className={cn(
                    'flex h-9 items-center px-3 text-xs font-medium text-ink-4',
                    i === 1 && 'pl-4',
                    i === HEADERS.length - 1 && 'justify-end pr-4'
                  )}
                >
                  {h}
                </div>
              ))}
            </div>

            {listQuery.isError ? (
              <div className="flex items-center justify-between gap-3 px-4 py-6">
                <span className="text-sm text-poison-text">
                  计划列表加载失败：{getErrorMessage(listQuery.error, '未知错误')}
                </span>
                <button
                  type="button"
                  onClick={() => listQuery.refetch()}
                  className="inline-flex h-7 items-center gap-1.5 rounded-ctl border border-line bg-s1 px-2.5 text-xs text-ink-3 hover:bg-s4"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  重试
                </button>
              </div>
            ) : listQuery.isPending ? (
              <div className="space-y-3 px-4 py-5">
                {Array.from({ length: 6 }).map((_, i) => (
                  <div key={i} className="space-y-2" aria-hidden>
                    <div className="h-4 w-2/3 animate-pulse rounded bg-s4 motion-reduce:animate-none" />
                    <div className="h-3 w-1/3 animate-pulse rounded bg-s4 motion-reduce:animate-none" />
                  </div>
                ))}
              </div>
            ) : rows.length === 0 ? (
              <div className="py-10">
                {filtered ? (
                  <EmptyState
                    icon={CalendarClock}
                    title="没有匹配的计划"
                    description="调整类型胶囊或状态芯片后再试；三源计划都在各自页面照常运行。"
                  />
                ) : (
                  <EmptyState
                    icon={CalendarClock}
                    title="还没有计划"
                    description="到策略页选一档预设，或在资产组里开启巡航。"
                    actions={
                      <div className="flex gap-2">
                        <Link
                          to="/policies"
                          className="inline-flex h-7 items-center rounded-ctl border border-line px-2.5 text-xs text-ink-3 hover:bg-s4"
                        >
                          去策略页
                        </Link>
                        <Link
                          to="/projects"
                          className="inline-flex h-7 items-center rounded-ctl border border-line px-2.5 text-xs text-ink-3 hover:bg-s4"
                        >
                          去资产组
                        </Link>
                      </div>
                    }
                  />
                )}
              </div>
            ) : (
              <div>
                {rows.map((row) => (
                  <ScheduleItemRow
                    key={`${row.source}:${row.id}`}
                    row={row}
                    projectName={projectName(row.project_id)}
                    busy={busy}
                    selectable={row.source !== 'collection'}
                    selected={row.source !== 'collection' && selectedIds.includes(row.id)}
                    onSelect={() =>
                      setSelectedIds((prev) =>
                        prev.includes(row.id) ? prev.filter((x) => x !== row.id) : [...prev, row.id],
                      )
                    }
                    onRun={() =>
                      row.source === 'cruise'
                        ? runCruise.mutate(row.id)
                        : triggerCycle.mutate(Number(row.id))
                    }
                    onToggle={() =>
                      row.source === 'cruise'
                        ? toggleCruise.mutate({
                            id: row.id,
                            enable: row.status === 'disabled',
                          })
                        : toggleCycle.mutate({
                            id: Number(row.id),
                            enable: row.status === 'disabled',
                          })
                    }
                    onEdit={() => setCruiseDialog({ kind: 'edit', id: row.id, name: row.name })}
                    onLogs={() => setCruiseDialog({ kind: 'logs', id: row.id, name: row.name })}
                    onDelete={() => onDeleteCruise(row)}
                    onFilterType={() =>
                      patchParams({ type: type === row.source ? null : row.source, page: null })
                    }
                  />
                ))}
              </div>
            )}

            {/* 分页（表尾右侧，§5.7） */}
            {!listQuery.isError && !listQuery.isPending && total > PAGE_SIZE && (
              <div className="flex items-center justify-end border-t border-line-soft px-3 py-2">
                <Pagination
                  size="small"
                  current={page}
                  pageSize={PAGE_SIZE}
                  total={total}
                  showSizeChanger={false}
                  onChange={(p) => patchParams({ page: p > 1 ? String(p) : null })}
                />
              </div>
            )}
          </div>
        </>
      )}

      {/* 巡航行编辑弹窗（§6.7：编辑走既有 PUT /api/cruises/:id） */}
      {cruiseDialog?.kind === 'edit' && dialogCruise && (
        <CruiseEditDialog
          cruise={dialogCruise}
          open
          onOpenChange={(open) => {
            if (!open) {
              closeCruiseDialog()
              invalidate()
            }
          }}
        />
      )}

      {/* 巡航运行日志弹窗（§6.7：GET /api/cruises/:id/logs，复用原 CruiseLogsDialog） */}
      {cruiseDialog?.kind === 'logs' && dialogCruise && (
        <CruiseLogsDialog
          cruise={dialogCruise}
          open
          onOpenChange={(open) => !open && closeCruiseDialog()}
        />
      )}
    </div>
  )
}

/** 表格行：勾选｜类型胶囊｜名称＋类型中文｜资产组｜节奏｜状态｜最近/下次执行｜操作 */
function ScheduleItemRow({
  row,
  projectName,
  busy,
  selectable = false,
  selected = false,
  onSelect,
  onRun,
  onToggle,
  onEdit,
  onLogs,
  onDelete,
  onFilterType,
}: {
  row: ScheduleRow
  projectName: string
  busy: boolean
  /** 采集行只读不可勾选（§6.7 批量只作用于巡航 / 巡检） */
  selectable?: boolean
  selected?: boolean
  onSelect?: () => void
  onRun: () => void
  onToggle: () => void
  /** 仅巡航行：打开编辑弹窗（§6.7 操作映射） */
  onEdit: () => void
  /** 仅巡航行：打开运行日志弹窗 */
  onLogs: () => void
  /** 仅巡航行：useConfirm 确认后删除 */
  onDelete: () => void
  onFilterType: () => void
}) {
  const pill = STATUS_PILL[row.status] ?? { label: row.status, variant: 'secondary' as BadgeVariant }
  const kindLabel = scheduleKindLabel(row.source, row.kind)
  const enable = row.status === 'disabled'
  const canRun =
    (row.source === 'cruise' || row.source === 'cycle') && row.status !== 'disabled'
  const isCruise = row.source === 'cruise'
  // 「查看」：巡航 / 采集计划跳父任务详情（阶段时间线、日志都在任务页）；
  // 巡检计划跳资产组（种子与计划的配置在治理区）。
  const viewTo =
    row.source === 'cycle'
        ? `/projects/${row.project_id}`
      : row.last_task_id
        ? `/tasks/${row.last_task_id}`
        : ''

  const nav = useNavigate()

  const iconBtn =
    'inline-flex h-7 w-7 items-center justify-center rounded-ctl text-ink-4 transition-colors hover:bg-s4 hover:text-ink-1 disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:bg-transparent'

  return (
    <div
      className={cn(
        GRID_COLS,
        'border-b border-line-soft transition-colors last:border-b-0 hover:bg-s2'
      )}
    >
      {/* 勾选（§6.7 批量）：采集行不可勾选 */}
      <div className="flex items-center justify-center">
        <input
          type="checkbox"
          aria-label={`选择 ${row.name}`}
          checked={selected}
          disabled={!selectable}
          onChange={() => onSelect?.()}
          className="accent-primary h-3.5 w-3.5"
        />
      </div>

      {/* 类型：胶囊即筛选（§6.7 点胶囊＝按类型筛选） */}
      <div className="flex items-center px-3 py-3 pl-4">
        <button
          type="button"
          title={`只看${scheduleSourceLabel[row.source]}`}
          onClick={onFilterType}
          className="shrink-0 focus:outline-none"
        >
          <Tag tone={SOURCES.find((s) => s.value === row.source)?.tone ?? 'neutral'}>
            {scheduleSourceLabel[row.source]}
          </Tag>
        </button>
      </div>

      {/* 名称＋类型中文 */}
      <div className="flex min-w-0 flex-col gap-0.5 px-3 py-2.5">
        <span className="truncate text-[13px] font-semibold leading-5 text-ink-1" title={row.name}>
          {row.name}
        </span>
        <span className="truncate text-xs leading-4 text-ink-5">
          {kindLabel}
          {row.target_desc ? ` · ${row.target_desc}` : ''}
        </span>
      </div>

      {/* 归属资产组 */}
      <div className="flex min-w-0 items-center px-3 py-3">
        <Link
          to={`/projects/${row.project_id}`}
          className="truncate text-[13px] text-ink-3 hover:text-ink-1 hover:underline"
          title={projectName}
        >
          {projectName}
        </Link>
      </div>

      {/* 节奏（等宽）：采集计划无定时概念显示 — */}
      <div className="flex min-w-0 items-center px-3 py-3">
        {row.schedule_desc ? (
          <span className="truncate font-mono text-xs leading-5 text-ink-3" title={row.schedule_desc}>
            {row.schedule_desc}
          </span>
        ) : (
          <span className="text-xs text-ink-6">—</span>
        )}
      </div>

      {/* 状态 */}
      <div className="flex items-center px-3 py-3">
        <StatusTag variant={pill.variant}>
          {row.status === 'running' && <PulseDot className="mr-1.5 align-[-0.125em]" />}
          {pill.label}
        </StatusTag>
      </div>

      {/* 最近执行（＋下次执行副行） */}
      <div className="flex min-w-0 flex-col gap-0.5 px-3 py-2.5 tabular-nums">
        <span className="text-xs leading-5 text-ink-3">
          {row.last_run ? formatDate(row.last_run) : '尚未执行'}
        </span>
        {row.next_run && (
          <span className="flex items-center gap-1 text-xs leading-4 text-ink-5">
            <Timer className="h-3 w-3 shrink-0" aria-hidden />下次 {formatDate(row.next_run)}
          </span>
        )}
      </div>

      {/* 操作（§6.7 操作映射，2026-12-30 收敛）：主操作 立即执行 ＋ 更多 ▾ 下拉
          （启停 / 日志 / 编辑 / 删除 / 查看）；原有全部动作保留可达 */}
      <div className="flex items-center justify-end gap-0.5 px-3 py-2 pr-4">
        {row.source !== 'collection' && (
          <Tooltip title={canRun ? '立即执行' : '停用中的计划先启用再执行'}>
            <span>
              <button
                type="button"
                aria-label="立即执行"
                title="立即执行"
                disabled={!canRun || busy}
                onClick={onRun}
                className={iconBtn}
              >
                <Play className="h-4 w-4" aria-hidden />
              </button>
            </span>
          </Tooltip>
        )}
        <Dropdown
          trigger={['click']}
          menu={{
            items: [
              ...(row.source !== 'collection'
                ? [
                    {
                      key: 'toggle',
                      icon: enable ? <Power className="h-4 w-4" /> : <PowerOff className="h-4 w-4" />,
                      label: enable ? '启用' : '停用',
                      disabled: busy,
                    },
                  ]
                : []),
              ...(isCruise
                ? [
                    { key: 'logs', icon: <History className="h-4 w-4" />, label: '运行日志' },
                    { key: 'edit', icon: <Pencil className="h-4 w-4" />, label: '编辑' },
                    {
                      key: 'delete',
                      icon: <Trash2 className="h-4 w-4" />,
                      label: '删除',
                      danger: true,
                      disabled: busy,
                    },
                  ]
                : []),
              ...(viewTo
                ? [{ key: 'view', icon: <Eye className="h-4 w-4" />, label: '查看详情' }]
                : []),
            ],
            onClick: ({ key }) => {
              if (key === 'toggle') onToggle()
              else if (key === 'logs') onLogs()
              else if (key === 'edit') onEdit()
              else if (key === 'delete') onDelete()
              else if (key === 'view' && viewTo) nav(viewTo)
            },
          }}
        >
          <button
            type="button"
            aria-label="更多操作"
            title="更多操作"
            className={iconBtn}
          >
            <MoreHorizontal className="h-4 w-4" aria-hidden />
          </button>
        </Dropdown>
      </div>
    </div>
  )
}

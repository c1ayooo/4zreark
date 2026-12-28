import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Button, Input, Modal, Select, Table } from 'antd'
import type { TableProps } from 'antd'
import { Building2, Radar, RefreshCw } from 'lucide-react'
import {
  projectApi,
  seedKindLabel,
  type CollectJobRow,
  type Plan,
  type PlanTriggerMode,
  type Run,
  type Seed,
  type SeedKind,
} from '@/api/projects'
import { seedsApi, type SeedBatchResult, type SeedRestartPreview } from '@/api/seeds'
import {
  buildPlanColumns,
  buildRunColumns,
  buildSeedColumns,
  jobColumns,
} from '../components/columns'
import AddSeedDialog from '../components/AddSeedDialog'
import { seedCollectionApi, type SeedCollectionJob } from '@/api/seedCollection'
import { GitHubMonitorPanel } from '@/components/projects/GitHubMonitorPanel'
import { DiscoveryCandidatesPanel } from '@/components/projects/DiscoveryCandidatesPanel'
import { SegmentedControl, Tag } from '@/components/intel'
import { useConfirm } from '@/components/common/confirm-provider'
import EmptyState from '@/components/common/EmptyState'
import ErrorPanel from '@/components/common/ErrorPanel'
import { useToast } from '@/components/ui/use-toast'
import { cn } from '@/lib/utils'
import { collectableSeeds, useCollectSeeds } from './useCollectSeeds'
import {
  TARGETS_SUBS,
  TableFrame,
  flushTableCls,
  ghostIconBtn,
  secondaryBtn,
  type TargetsSub,
} from './shared'

// 「采集目标」页签（UI-DESIGN §6.12）：子分段 种子与计划｜候选｜企业采集｜GitHub 监控（写 ?sub=）。
// 种子 / 计划 / 批次的增删改触点自原详情页右侧三张卡平移到这里，列定义继续用 components/columns.tsx；
// 「候选」与「GitHub 监控」是原面板整块平移；「企业采集」自 CollectOverviewCard 并入（质量信号 ＋ 任务表）。
// 监控计划（monitoring_plans / runs）与巡航（cruise_tasks）是两套表两套接口：
// 计划的 启停 / 触发 / 删除 / 重建只在这里，巡航在头部按钮与巡航弹窗。

function SeedsPanel({
  projectId,
  cycleDays,
  onChanged,
}: {
  projectId: number
  cycleDays: number
  onChanged: () => void
}) {
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const confirm = useConfirm()
  const { mutation: collectMutation, collectSelected, collectAll } = useCollectSeeds(projectId)
  const [selectedSeedIds, setSelectedSeedIds] = useState<number[]>([])
  const [seedOpen, setSeedOpen] = useState(false)
  // 种子重建计划：预览拿一次性 token（15 分钟）→ 确认执行（POST /seeds/:id/restart）
  const [restartSeed, setRestartSeed] = useState<Seed | null>(null)
  const [restartPreview, setRestartPreview] = useState<SeedRestartPreview | null>(null)
  const [restartInterval, setRestartInterval] = useState('24')
  const [restartLoading, setRestartLoading] = useState(false)
  // 批量添加种子（POST /seeds/batch，逐条返回状态，不因一条失败中断整批）
  const [batchOpen, setBatchOpen] = useState(false)
  const [batchKind, setBatchKind] = useState<SeedKind>('domain')
  const [batchText, setBatchText] = useState('')
  const [batchSubmitting, setBatchSubmitting] = useState(false)
  const [batchResult, setBatchResult] = useState<SeedBatchResult | null>(null)

  const seedsQuery = useQuery({
    queryKey: ['project-seeds', projectId],
    queryFn: () => projectApi.seeds(projectId),
  })
  const domainCountsQuery = useQuery({
    queryKey: ['project-seed-domain-counts', projectId],
    queryFn: () => projectApi.domainCounts(projectId),
  })
  const plansQuery = useQuery({
    queryKey: ['project-plans', projectId],
    queryFn: () => projectApi.plans(projectId),
  })
  const runsQuery = useQuery({
    queryKey: ['project-runs', projectId],
    queryFn: () => projectApi.runs(projectId),
    // 只有排队 / 执行中的批次才会变：有才 30s 轮询，全部终态即停；其余时候靠表头「刷新」手动重取
    refetchInterval: (query) =>
      (query.state.data?.data ?? []).some((r) => r.status === 'queued' || r.status === 'running') ? 30000 : false,
  })
  // 种子收集队列：有进行中作业时 10s 轮询
  const collectJobsQuery = useQuery({
    queryKey: ['project-seed-collect-jobs', projectId],
    queryFn: () => seedCollectionApi.jobs(projectId),
    refetchInterval: (query) => ((query.state.data?.data?.active ?? 0) > 0 ? 10000 : false),
  })

  const seeds = seedsQuery.data?.data ?? []
  const domainCounts = domainCountsQuery.data?.data?.items ?? []
  const domainCountMap = new Map(domainCounts.map((d) => [d.seed_id, d.site_count]))
  const plans = plansQuery.data?.data ?? []
  const runs = runsQuery.data?.data ?? []
  const collectJobs = collectJobsQuery.data?.data?.items ?? []
  const collectActive = collectJobsQuery.data?.data?.active ?? 0

  const invalidateMonitoring = () => {
    queryClient.invalidateQueries({ queryKey: ['project-seeds', projectId] })
    queryClient.invalidateQueries({ queryKey: ['project-seed-domain-counts', projectId] })
    queryClient.invalidateQueries({ queryKey: ['project-plans', projectId] })
    queryClient.invalidateQueries({ queryKey: ['project-runs', projectId] })
    queryClient.invalidateQueries({ queryKey: ['project', projectId] })
    queryClient.invalidateQueries({ queryKey: ['collection-overview', projectId] })
    onChanged()
  }

  const fail = (title: string) => (e: Error) =>
    toast({ title, description: e.message || '请稍后重试', variant: 'destructive' })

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
      const res = await projectApi.previewSeed({ project_id: projectId, kind, value, capability, live })
      return res.data
    },
    onError: fail('预览种子失败'),
  })

  const addSeedMutation = useMutation({
    mutationFn: async ({
      kind,
      value,
      intervalHours,
      capability,
      triggerMode,
      changeCooldownMinutes,
    }: {
      kind: SeedKind
      value: string
      intervalHours: number
      capability: Record<string, unknown>
      triggerMode: PlanTriggerMode
      changeCooldownMinutes: number
    }) => {
      const seedRes = await projectApi.createSeed({ project_id: projectId, kind, value, capability })
      // 种子与计划分离记账：计划失败不算整体失败（种子已落库，重试会撞唯一键），由 onSuccess 如实播报
      let planEnabled = false
      let planError = ''
      if (intervalHours > 0) {
        try {
          await projectApi.createPlan({
            seed_id: seedRes.data.id,
            interval_hours: intervalHours,
            trigger_mode: triggerMode,
            change_cooldown_minutes: changeCooldownMinutes,
          })
          planEnabled = true
        } catch (e) {
          planError = (e as { message?: string })?.message || '未知原因'
        }
      }
      return { seed: seedRes.data, planEnabled, planError, planRequested: intervalHours > 0 }
    },
    onSuccess: ({ planEnabled, planError, planRequested }) => {
      if (planEnabled) {
        toast({ title: '种子已添加，监控计划已启用' })
      } else if (planRequested) {
        toast({
          title: '种子已添加，但监控计划启用失败',
          description: `${planError}。可稍后在「监控计划」列表手动补启。`,
          variant: 'destructive',
        })
      } else {
        toast({ title: '种子已添加（未启用监控计划）' })
      }
      invalidateMonitoring()
    },
    onError: fail('添加种子失败'),
  })

  const deleteSeedMutation = useMutation({
    mutationFn: (seedId: number) => projectApi.deleteSeed(seedId),
    onSuccess: () => {
      toast({ title: '种子已删除，关联计划一并移除' })
      setSelectedSeedIds([])
      invalidateMonitoring()
    },
    onError: fail('删除种子失败'),
  })

  const openRestartDialog = async (seed: Seed) => {
    setRestartSeed(seed)
    setRestartPreview(null)
    setRestartInterval('24')
    setRestartLoading(true)
    try {
      const res = await seedsApi.restartPreview(seed.id, {})
      setRestartPreview(res.data ?? null)
      if (res.data?.interval_hours) setRestartInterval(String(res.data.interval_hours))
    } catch (e) {
      toast({ title: '预览重建失败', description: (e as Error).message, variant: 'destructive' })
      setRestartSeed(null)
    } finally {
      setRestartLoading(false)
    }
  }

  const refreshRestartPreview = async () => {
    if (!restartSeed) return
    setRestartLoading(true)
    try {
      const res = await seedsApi.restartPreview(restartSeed.id, {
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
      await seedsApi.restart(restartSeed.id, restartPreview.token)
      toast({ title: '监控计划已重建' })
      setRestartSeed(null)
      setRestartPreview(null)
      invalidateMonitoring()
    } catch (e) {
      toast({ title: '重建失败', description: (e as Error).message, variant: 'destructive' })
    } finally {
      setRestartLoading(false)
    }
  }

  const submitBatch = async () => {
    const values = batchText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean)
    if (values.length === 0) return
    setBatchSubmitting(true)
    try {
      const res = await seedsApi.createBatch({
        project_id: projectId,
        items: values.map((value) => ({ kind: batchKind, value })),
      })
      setBatchResult(res.data ?? null)
      invalidateMonitoring()
      if (res.data) {
        toast({
          title: `批量添加完成：新建 ${res.data.created} 个`,
          description: [
            res.data.duplicate ? `重复 ${res.data.duplicate}` : '',
            res.data.invalid ? `非法 ${res.data.invalid}` : '',
            res.data.failed ? `失败 ${res.data.failed}` : '',
          ]
            .filter(Boolean)
            .join(' · ') || undefined,
        })
      }
    } catch (e) {
      toast({ title: '批量添加失败', description: (e as Error).message, variant: 'destructive' })
    } finally {
      setBatchSubmitting(false)
    }
  }

  const updatePlanMutation = useMutation({
    mutationFn: ({ planId, enabled }: { planId: number; enabled: boolean }) =>
      projectApi.updatePlan(planId, { enabled }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['project-plans', projectId] }),
    onError: fail('更新计划失败'),
  })
  const triggerPlanMutation = useMutation({
    mutationFn: (planId: number) => projectApi.triggerPlan(planId),
    onSuccess: (res) => {
      toast({ title: res.message || '已创建批次' })
      queryClient.invalidateQueries({ queryKey: ['project-plans', projectId] })
      queryClient.invalidateQueries({ queryKey: ['project-runs', projectId] })
    },
    onError: fail('触发计划失败'),
  })
  const deletePlanMutation = useMutation({
    mutationFn: (planId: number) => projectApi.deletePlan(planId),
    onSuccess: () => {
      toast({ title: '计划已删除' })
      queryClient.invalidateQueries({ queryKey: ['project-plans', projectId] })
    },
    onError: fail('删除计划失败'),
  })
  const executeRunMutation = useMutation({
    mutationFn: (runId: number) => projectApi.executeRun(runId),
    onSuccess: () => {
      toast({ title: '批次执行完成' })
      queryClient.invalidateQueries({ queryKey: ['project-runs', projectId] })
      queryClient.invalidateQueries({ queryKey: ['project', projectId] })
      queryClient.invalidateQueries({ queryKey: ['collection-overview', projectId] })
    },
    onError: fail('执行批次失败'),
  })

  const seedColumns = buildSeedColumns({
    domainCountMap,
    planBySeedId: new Map(plans.map((p) => [p.seed_id, p])),
    confirm,
    deleteSeedMutation,
    onRestart: (seed) => void openRestartDialog(seed),
  })
  const planColumns = buildPlanColumns({ confirm, updatePlanMutation, triggerPlanMutation, deletePlanMutation })
  const runColumns = buildRunColumns({ executeRunMutation })

  const seedsError = seedsQuery.isError || domainCountsQuery.isError
  const plansError = plansQuery.isError
  const runsError = runsQuery.isError

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <Button type="primary" size="small" onClick={() => setSeedOpen(true)}>
          添加种子
        </Button>
        <Button
          size="small"
          onClick={() => {
            setBatchOpen(true)
            setBatchResult(null)
            setBatchText('')
          }}
        >
          批量添加
        </Button>
        <span className="mx-1 h-4 w-px shrink-0 bg-line" aria-hidden />
        <Button
          type="primary"
          size="small"
          disabled={selectedSeedIds.length === 0}
          loading={collectMutation.isPending && collectMutation.variables?.all !== true}
          onClick={() => collectSelected(selectedSeedIds)}
        >
          收集{selectedSeedIds.length > 0 ? `（${selectedSeedIds.length}）` : ''}
        </Button>
        <Button
          size="small"
          loading={collectMutation.isPending && collectMutation.variables?.all === true}
          onClick={() => void collectAll()}
        >
          全部收集
        </Button>
        <span className="ml-auto text-xs text-ink-5 tabular-nums">
          {seedsError ? '—' : `${seeds.length} 个种子 · 可收集 ${collectableSeeds(seeds).length}`}
        </span>
      </div>

      <section className="space-y-2">
        {seedsError && (
          <ErrorPanel
            error={seedsQuery.error ?? domainCountsQuery.error}
            onRetry={() => {
              seedsQuery.refetch()
              domainCountsQuery.refetch()
            }}
            title="种子加载失败"
          />
        )}
        {!seedsError && seedsQuery.isLoading ? (
          <div className="space-y-2 px-1 py-1" aria-busy="true">
            {Array.from({ length: 4 }).map((_, i) => (
              <div key={i} className="h-4 w-2/3 animate-pulse rounded bg-s4 motion-reduce:animate-none" aria-hidden />
            ))}
          </div>
        ) : !seedsError && seeds.length === 0 ? (
          <EmptyState
            icon={Radar}
            title="还没有种子"
            description="种子决定持续采集的范围；添加域名、公司(ICP) 或证书组织后即可发起收集。"
            actions={
              <button type="button" className={secondaryBtn} onClick={() => setSeedOpen(true)}>
                添加种子
              </button>
            }
          />
        ) : !seedsError ? (
          <TableFrame>
            <div className={flushTableCls}>
              <Table<Seed>
                size="small"
                columns={seedColumns}
                dataSource={seeds}
                rowKey="id"
                rowSelection={{
                  selectedRowKeys: selectedSeedIds,
                  onChange: (keys) => setSelectedSeedIds(keys.map(Number).filter((n) => Number.isFinite(n))),
                  columnWidth: 48,
                }}
                pagination={{ pageSize: 10, hideOnSinglePage: true, showSizeChanger: false }}
              />
            </div>
          </TableFrame>
        ) : null}
      </section>

      {collectJobs.length > 0 && (
        <section className="space-y-2">
          <div className="flex items-center gap-2 text-xs text-ink-5">
            收集队列
            {collectActive > 0 && (
              <Tag tone="blue">
                <span className="tabular-nums">{collectActive} 进行中</span>
              </Tag>
            )}
            {collectJobsQuery.isError && (
              <button type="button" className="text-info hover:underline" onClick={() => collectJobsQuery.refetch()}>
                读取失败 · 重试
              </button>
            )}
          </div>
          <TableFrame>
            <div className={flushTableCls}>
              <Table<SeedCollectionJob>
                size="small"
                columns={jobColumns}
                dataSource={collectJobs}
                rowKey="id"
                loading={collectJobsQuery.isLoading}
                pagination={{ pageSize: 5, hideOnSinglePage: true, showSizeChanger: false }}
              />
            </div>
          </TableFrame>
        </section>
      )}

      {/* 监控计划与执行批次：并排两列（窄屏堆叠）。两套独立数据，各自三态 */}
      <div className="grid gap-4 xl:grid-cols-2">
        <section className="space-y-2">
          <h3 className="text-sm font-semibold text-ink-1">监控计划</h3>
          {plansError ? (
            <ErrorPanel error={plansQuery.error} onRetry={() => plansQuery.refetch()} title="监控计划加载失败" />
          ) : plansQuery.isLoading ? (
            <div className="space-y-2 px-1 py-1" aria-busy="true">
              {Array.from({ length: 3 }).map((_, i) => (
                <div key={i} className="h-4 w-1/2 animate-pulse rounded bg-s4 motion-reduce:animate-none" aria-hidden />
              ))}
            </div>
          ) : plans.length === 0 ? (
            <EmptyState
              title="暂无监控计划"
              description="添加种子时启用计划，或给已有种子「重建计划」。"
              className="border-0 px-4 py-6"
            />
          ) : (
            <TableFrame>
              <div className={flushTableCls}>
                <Table<Plan>
                  size="small"
                  columns={planColumns}
                  dataSource={plans}
                  rowKey="id"
                  pagination={{ pageSize: 10, hideOnSinglePage: true, showSizeChanger: false }}
                />
              </div>
            </TableFrame>
          )}
        </section>

        <section className="space-y-2">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-ink-1">执行批次</h3>
            <div className="flex items-center gap-2">
              <button
                type="button"
                aria-label="刷新执行批次"
                title="刷新执行批次"
                disabled={runsQuery.isFetching}
                onClick={() => runsQuery.refetch()}
                className={ghostIconBtn}
              >
                <RefreshCw
                  className={cn('h-3.5 w-3.5', runsQuery.isFetching && 'animate-spin motion-reduce:animate-none')}
                  aria-hidden
                />
              </button>
              <Link
                to="/planning?tab=batches"
                className="inline-flex items-center gap-1 text-xs text-ink-4 transition-colors hover:text-ink-1"
              >
                全部批次
              </Link>
            </div>
          </div>
          {runsError ? (
            <ErrorPanel error={runsQuery.error} onRetry={() => runsQuery.refetch()} title="执行批次加载失败" />
          ) : runsQuery.isLoading ? (
            <div className="space-y-2 px-1 py-1" aria-busy="true">
              {Array.from({ length: 3 }).map((_, i) => (
                <div key={i} className="h-4 w-1/2 animate-pulse rounded bg-s4 motion-reduce:animate-none" aria-hidden />
              ))}
            </div>
          ) : runs.length === 0 ? (
            <EmptyState
              title="暂无执行批次"
              description="监控计划到期或手动触发后生成批次。"
              className="border-0 px-4 py-6"
            />
          ) : (
            <TableFrame>
              <div className={flushTableCls}>
                <Table<Run>
                  size="small"
                  columns={runColumns}
                  dataSource={runs}
                  rowKey="id"
                  pagination={{ pageSize: 10, hideOnSinglePage: true, showSizeChanger: false }}
                />
              </div>
            </TableFrame>
          )}
        </section>
      </div>

      <AddSeedDialog
        open={seedOpen}
        onOpenChange={setSeedOpen}
        defaultIntervalHours={Math.max(1, Math.min(720, cycleDays * 24))}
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

      {/* 种子重建计划：预览影响面 → 确认执行（一次性 token，15 分钟有效） */}
      <Modal
        open={restartSeed !== null}
        onCancel={() => {
          setRestartSeed(null)
          setRestartPreview(null)
        }}
        title={restartSeed ? `重建监控计划 · ${restartSeed.value}` : '重建监控计划'}
        width={560}
        footer={
          <div className="flex justify-end gap-2">
            <Button
              onClick={() => {
                setRestartSeed(null)
                setRestartPreview(null)
              }}
            >
              取消
            </Button>
            <Button onClick={refreshRestartPreview} loading={restartLoading}>
              重新预览
            </Button>
            <Button type="primary" danger disabled={!restartPreview} loading={restartLoading} onClick={confirmRestart}>
              确认重建
            </Button>
          </div>
        }
      >
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <span className="text-sm text-muted-foreground">间隔（小时）</span>
            <Input
              className="w-28"
              type="number"
              min={1}
              max={720}
              value={restartInterval}
              onChange={(e) => setRestartInterval(e.target.value)}
            />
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

      {/* 批量添加种子：每行一个值，逐条入库（重复/非法不中断整批） */}
      <Modal
        open={batchOpen}
        onCancel={() => setBatchOpen(false)}
        title="批量添加种子"
        width={560}
        footer={
          <div className="flex justify-end gap-2">
            <Button onClick={() => setBatchOpen(false)}>关闭</Button>
            <Button type="primary" loading={batchSubmitting} disabled={!batchText.trim()} onClick={submitBatch}>
              提交
            </Button>
          </div>
        }
      >
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <span className="text-sm text-muted-foreground">类型</span>
            <Select
              className="w-40"
              value={batchKind}
              onChange={(v) => setBatchKind(v)}
              options={Object.entries(seedKindLabel).map(([value, label]) => ({ value, label }))}
            />
          </div>
          <Input.TextArea
            rows={6}
            placeholder={'每行一个种子值，例如：\nexample.com\nfoo.example.org'}
            value={batchText}
            onChange={(e) => setBatchText(e.target.value)}
          />
          {batchResult && (
            <div className="rounded-md border bg-muted/20 p-3 text-sm">
              <p>
                共 {batchResult.requested} 条：新建 <b>{batchResult.created}</b> · 重复{' '}
                {batchResult.duplicate} · 非法 {batchResult.invalid} · 失败 {batchResult.failed}
              </p>
              {batchResult.items
                .filter((it) => it.status !== 'created' && it.status !== 'created_plan_failed')
                .slice(0, 8)
                .map((it, i) => (
                  <p key={i} className="text-muted-foreground text-xs">
                    {it.value}: {it.status}
                    {it.error ? `（${it.error}）` : ''}
                  </p>
                ))}
            </div>
          )}
        </div>
      </Modal>
    </div>
  )
}

const jobStatusLabel: Record<string, string> = {
  running: '采集中',
  done: '已完成',
  error: '失败',
  canceled: '已取消',
}

/** 企业采集：质量信号 ＋ 采集任务表（自 CollectOverviewCard 并入）。进行中 5s 轮询 */
function EnterprisePanel({ projectId }: { projectId: number }) {
  const overview = useQuery({
    queryKey: ['collect-overview', projectId],
    queryFn: () => projectApi.collectOverview(projectId),
    refetchInterval: (query) =>
      (query.state.data?.data?.jobs ?? []).some((j) => j.status === 'running') ? 5000 : false,
  })
  const data = overview.data?.data
  const pending = data?.candidates?.candidate ?? 0
  const imported = data?.candidates?.imported ?? 0

  const jobColumnsLocal: TableProps<CollectJobRow>['columns'] = [
    { title: '数据源', dataIndex: 'provider', key: 'provider', width: 90, render: (v: string) => <span className="text-xs font-medium text-ink-1">{v}</span> },
    { title: '根企业', dataIndex: 'keyword', key: 'keyword', render: (v: string) => <span className="text-[13px] text-ink-2">{v || '—'}</span> },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 90,
      render: (v: string, j) => (
        <span title={j.error || undefined}>
          <Tag tone={v === 'running' ? 'blue' : v === 'error' ? 'red' : v === 'done' ? 'green' : 'neutral'}>
            {jobStatusLabel[v] ?? v}
          </Tag>
        </span>
      ),
    },
    {
      title: '节点 / 实体 / 域名',
      key: 'counts',
      width: 150,
      render: (_, j) => (
        <span className="font-mono text-xs text-ink-4 tabular-nums">
          {j.nodes} / {j.entities} / {j.domains}
        </span>
      ),
    },
    {
      title: '时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 220,
      render: (v: string, j) => (
        <span className="font-mono text-xs text-ink-4 tabular-nums">
          {v}
          {j.finished_at ? ` → ${j.finished_at}` : ''}
        </span>
      ),
    },
  ]

  // 「去确认候选域名」入口随详情页重排挪到这里（UI-DESIGN §6.12 / §6.24）：确认动作在采集目标页合并表的
  // 企业候选分段，带上资产组深链；没有待确认候选时只是数字
  const pendingNode =
    pending > 0 ? (
      <Link
        to={`/collection?tab=targets&project_id=${projectId}&type=enterprise&status=candidate`}
        className="text-info hover:underline"
        title="去确认候选域名"
      >
        待确认 {pending}
      </Link>
    ) : (
      `待确认 ${pending}`
    )

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        {data && (
          <span className="text-xs text-ink-5 tabular-nums">
            企业实体 <span className="text-ink-1">{data.entity_total}</span> · 域名候选{' '}
            <span className="text-ink-1">{(data.candidates?.candidate ?? 0) + imported + (data.candidates?.rejected ?? 0)}</span>
            （{pendingNode} · 已转种子 {imported}）
            {data.candidate_no_icp > 0 ? ` · 无备案 ${data.candidate_no_icp}` : ''}
          </span>
        )}
        {/* 企业测绘页已并入采集目标页「企业」页签（/enterprise 旧地址重定向，这里直接指新地址） */}
        <Link
          to={`/collection?tab=enterprise&project_id=${projectId}`}
          className="ml-auto inline-flex items-center gap-1 text-xs text-ink-4 transition-colors hover:text-ink-1"
        >
          企业测绘
        </Link>
      </div>
      {overview.isError ? (
        <ErrorPanel error={overview.error} onRetry={() => overview.refetch()} title="企业采集读取失败" />
      ) : (
        <>
          {data?.quality && data.quality.length > 0 && (
            <div className="space-y-1.5 rounded-card border border-line bg-s1 p-3">
              {data.quality.map((n, i) => (
                <div key={i} className={n.level === 'error' ? 'text-sm text-poison-text' : 'text-sm text-ink-3'}>
                  {n.message}
                </div>
              ))}
            </div>
          )}
          <TableFrame>
            <div className={flushTableCls}>
              <Table<CollectJobRow>
                size="small"
                columns={jobColumnsLocal}
                dataSource={data?.jobs ?? []}
                rowKey={(j) => `${j.provider}-${j.created_at}-${j.keyword}`}
                loading={overview.isLoading}
                pagination={false}
                locale={{ emptyText: <EmptyState icon={Building2} title="还没有企业采集任务" className="border-0 px-4 py-6" /> }}
              />
            </div>
          </TableFrame>
        </>
      )}
    </div>
  )
}

export default function TargetsTab({
  projectId,
  cycleDays,
  sub,
  onSubChange,
  onChanged,
}: {
  projectId: number
  cycleDays: number
  sub: TargetsSub
  onSubChange: (sub: TargetsSub) => void
  /** 种子 / 计划 / 批次写操作后通知页面壳失效聚合查询 */
  onChanged: () => void
}) {
  return (
    <div className="space-y-3">
      <SegmentedControl<TargetsSub>
        ariaLabel="采集目标"
        value={sub}
        onChange={onSubChange}
        options={TARGETS_SUBS}
      />
      {sub === 'seeds' ? (
        <SeedsPanel projectId={projectId} cycleDays={cycleDays} onChanged={onChanged} />
      ) : sub === 'candidates' ? (
        <DiscoveryCandidatesPanel projectId={projectId} />
      ) : sub === 'enterprise' ? (
        <EnterprisePanel projectId={projectId} />
      ) : (
        <GitHubMonitorPanel projectId={projectId} />
      )}
    </div>
  )
}

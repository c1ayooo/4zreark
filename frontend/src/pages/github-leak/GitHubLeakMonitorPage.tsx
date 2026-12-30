import { useMemo, useState } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Alert, Button, Checkbox, Drawer, Input, Pagination, Popover, Segmented, Skeleton, Tag } from 'antd'
import {
  Activity,
  AlertOctagon,
  Ban,
  CheckCircle2,
  Clock3,
  Code2,
  Download,
  ExternalLink,
  Gauge,
  Github,
  Inbox,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { githubMonitorApi, type GitHubFinding } from '@/api/githubMonitor'
import { useConfirm } from '@/components/common/confirm-provider'
import ErrorPanel from '@/components/common/ErrorPanel'
import EmptyState from '@/components/common/EmptyState'
import CodeReader from '@/components/github/CodeReader'
import RepoSuppressionsModal from '@/components/github-leak/RepoSuppressionsModal'
import { OpsBar } from '@/components/github-leak/OpsBar'
import { StatsCharts } from '@/components/github-leak/StatsCharts'
import { SuppressionCard } from '@/components/github-leak/SuppressionCard'
import { TokenPoolCard } from '@/components/github-leak/TokenPoolCard'
import { LEAK_GLOBAL_FINDINGS_KEY, LEAK_OPS_KEY } from '@/components/github-leak/shared'
import { useToast } from '@/components/ui/use-toast'
import { safeExternalURL } from '@/lib/safeUrl'
import { useAuthStore } from '@/store/auth'
import { cn, formatDate } from '@/lib/utils'

/**
 * GitHub 泄露研判工作台（UI-DESIGN §6.17，ARL 对齐）：待研判队列是主视图——
 * 每条命中就地读代码（CodeReader，脱敏原文三类高亮）、下结论（状态机流转）、屏蔽噪音源。
 * KPI / 运维条 / 图表 / Token 池 / 抑制治理保留为次级区域，后置在队列之下。
 * 状态机唯一事实源 internal/githubleak/status.go：new→triaged/false_positive/resolved、
 * triaged→false_positive/resolved/new、终态仅可回 new；非法流转按钮不渲染（后端仍校验兜底）。
 */

// ---- 状态机镜像（与 internal/githubleak/status.go statusTransitions 同笔维护）----

const STATUS_TRANSITIONS: Record<string, string[]> = {
  new: ['triaged', 'false_positive', 'resolved'],
  triaged: ['false_positive', 'resolved', 'new'],
  false_positive: ['new'],
  resolved: ['new'],
}

/** 工作台四态文案（忽略复用 resolved，落地定案见 UI-DESIGN §6.17） */
const STATUS_LABEL: Record<string, string> = {
  new: '待研判',
  triaged: '已确认',
  false_positive: '误报',
  resolved: '忽略',
}

/** 流转按钮文案：回待研判时用「回」前缀区分方向 */
const transitionLabel = (target: string, current: string) =>
  target === 'new' && current !== 'new' ? '回待研判' : STATUS_LABEL[target]

const STATUS_PILL: Record<string, string> = {
  new: 'border-epss-border bg-epss-bg text-warn-text',
  triaged: 'border-sev-high-soft-border bg-sev-high-soft-bg text-sev-high-soft-text',
  false_positive: 'border-border bg-secondary text-muted-foreground',
  resolved: 'border-line-strong bg-s3 text-ink-3',
}

const severityClass = (severity: string) => {
  switch (severity) {
    case 'critical':
      return 'border-transparent bg-sev-critical text-white'
    case 'high':
      return 'border-transparent bg-sev-high text-white'
    case 'medium':
      return 'border-transparent bg-sev-medium text-white'
    default:
      return 'border-transparent bg-secondary text-secondary-foreground'
  }
}

/** 状态分段（§5.2 分段控件语义，带计数；数据取自 /github-monitor/stats） */
const STATUS_TABS = [
  { value: '', label: '全部' },
  { value: 'new', label: '待研判' },
  { value: 'triaged', label: '已确认' },
  { value: 'false_positive', label: '误报' },
  { value: 'resolved', label: '忽略' },
]

const PAGE_SIZE = 20

export default function GitHubLeakMonitorPage() {
  // 设置页 /github/tokens 要求 settings:read（operator 无此权限），
  // 故只有 admin 展示「前往配置」链接；operator 只读查看配额消耗。
  const canConfigureTokens = useAuthStore((s) => s.user?.role === 'admin')
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()

  // ---- 筛选与选择 ----
  const [status, setStatus] = useState('new') // 默认待研判队列（工作台主视图）
  const [keyword, setKeyword] = useState('')
  const [q, setQ] = useState('')
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [reading, setReading] = useState<GitHubFinding | null>(null)
  const [suppressionsOpen, setSuppressionsOpen] = useState(false)

  const filterParams = useMemo(
    () => ({
      status: status || undefined,
      keyword: keyword.trim() || undefined,
      q: q.trim() || undefined,
    }),
    [status, keyword, q],
  )

  const findingsQuery = useQuery({
    queryKey: [...LEAK_GLOBAL_FINDINGS_KEY, { status, keyword, q, page }],
    // 切筛选/翻页时保留上一份数据渲染，列表不塌陷
    placeholderData: keepPreviousData,
    queryFn: () => githubMonitorApi.globalFindings({ ...filterParams, page, page_size: PAGE_SIZE }),
    refetchInterval: 60000,
  })
  const statsQuery = useQuery({
    queryKey: [...LEAK_OPS_KEY, 'stats'],
    queryFn: () => githubMonitorApi.stats(),
    refetchInterval: 60000,
  })
  const runtimeQuery = useQuery({
    queryKey: [...LEAK_OPS_KEY, 'runtime'],
    queryFn: () => githubMonitorApi.runtime(),
    refetchInterval: 60000,
  })

  const runtime = runtimeQuery.data?.data
  const stats = statsQuery.data?.data
  // useMemo 稳定引用：batchTargets 依赖 items，空列表时 ?? [] 每次新建会打爆 deps
  const items = useMemo(() => findingsQuery.data?.data?.items ?? [], [findingsQuery.data])
  const total = findingsQuery.data?.data?.total ?? 0

  const counts: Record<string, number | undefined> = {
    '': stats?.total,
    new: stats?.new,
    triaged: stats?.triaged,
    false_positive: stats?.false_positive,
    resolved: stats?.resolved,
  }

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: LEAK_GLOBAL_FINDINGS_KEY })
    queryClient.invalidateQueries({ queryKey: LEAK_OPS_KEY })
  }

  // ---- 单条流转（行内快捷按钮，只渲染状态机允许的目标；非法流转后端 400 兜底）----
  const transitionMutation = useMutation({
    mutationFn: ({ fid, target }: { fid: string; target: string }) =>
      githubMonitorApi.globalUpdateFindingStatus(fid, target),
    onSuccess: () => {
      toast({ title: '已更新' })
      invalidate()
    },
    onError: (e: Error) => toast({ title: '处置失败', description: e.message, variant: 'destructive' }),
  })

  // ---- 批量流转：目标按钮 = 选中命中状态机目标的交集，非法流转不出现；执行走 useConfirm ----
  const selectedItems = useMemo(() => items.filter((f) => selected.has(f.id)), [items, selected])
  const batchTargets = useMemo(() => {
    if (selectedItems.length === 0) return []
    return ['new', 'triaged', 'false_positive', 'resolved'].filter((target) =>
      selectedItems.every((f) => (STATUS_TRANSITIONS[f.status] ?? []).includes(target)),
    )
  }, [selectedItems])

  const batchMutation = useMutation({
    mutationFn: async ({ target }: { target: string }) => {
      const ids = Array.from(selected)
      const results = await Promise.allSettled(
        ids.map((fid) => githubMonitorApi.globalUpdateFindingStatus(fid, target)),
      )
      return {
        ok: results.filter((r) => r.status === 'fulfilled').length,
        fail: results.filter((r) => r.status === 'rejected').length,
      }
    },
    onSuccess: ({ ok, fail }) => {
      if (fail === 0) {
        toast({ title: `已流转 ${ok} 条命中` })
      } else {
        // 409（防迟到覆盖）等失败逐条兜底：刷新后以库内最新状态为准
        toast({
          title: `${ok} 条成功，${fail} 条失败`,
          description: '失败条目状态可能刚被其他处置更新，已刷新为最新状态',
          variant: 'destructive',
        })
      }
      setSelected(new Set())
      invalidate()
    },
  })

  const onBatch = async (target: string) => {
    const n = selected.size
    // 方向文案按选中命中的实际状态推断，不用筛选状态充当：在「全部」分段
    // （status=''）下回退 'new' 会把已确认/误报/已忽略条目的目标按钮与确认
    // 弹窗写成「待研判」，丢失「回」的方向语义。target='new' 只在选中全部
    // 非 new 时出现在 batchTargets（new 无自环流转），取首条状态即正确。
    const ok = await confirm({
      title: `批量流转 ${n} 条命中为「${transitionLabel(target, selectedItems[0]?.status ?? '')}」？`,
      description:
        target === 'false_positive'
          ? '标记误报的条目会自动按指纹前缀建静默规则，同一密钥再被扫到将不再进入队列。'
          : '逐条调用处置接口；状态已变化的条目会失败并保持原状。',
      confirmText: '确认流转',
    })
    if (ok) batchMutation.mutate({ target })
  }

  const toggleSelect = (fid: string, checked: boolean) => {
    setSelected((prev) => {
      const next = new Set(prev)
      if (checked) next.add(fid)
      else next.delete(fid)
      return next
    })
  }

  const toggleSelectAll = (checked: boolean) => {
    setSelected(checked ? new Set(items.map((f) => f.id)) : new Set())
  }

  // ---- 屏蔽此仓库（既有 suppression 能力：pattern_type=repo）----
  const suppressMutation = useMutation({
    mutationFn: (repo: string) =>
      githubMonitorApi.addSuppression({ pattern_type: 'repo', pattern: repo, note: '研判工作台屏蔽' }),
    onSuccess: () => {
      toast({ title: '已屏蔽该仓库，新命中不再进入队列' })
      invalidate()
    },
    onError: (e: Error) => toast({ title: '屏蔽失败', description: e.message, variant: 'destructive' }),
  })

  const onSuppressRepo = async (f: GitHubFinding) => {
    const ok = await confirm({
      title: `屏蔽仓库 ${f.repository}？`,
      description: '该仓库之后的新命中不再进入待研判队列；可随时在「已屏蔽仓库」里解除。',
      confirmText: '屏蔽',
      destructive: true,
    })
    if (ok) suppressMutation.mutate(f.repository)
  }

  // ---- CSV 导出（服务端分页遍历，带当前筛选；明文凭据永不导出）----
  const exportMutation = useMutation({
    mutationFn: () => githubMonitorApi.exportFindingsCsv(filterParams),
    onSuccess: (res) => {
      const blob = new Blob([res as unknown as BlobPart], { type: 'text/csv;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `github-leak-findings-${new Date().toISOString().slice(0, 10)}.csv`
      a.click()
      URL.revokeObjectURL(url)
      toast({ title: '导出完成' })
    },
    onError: (e: Error) => toast({ title: '导出失败', description: e.message, variant: 'destructive' }),
  })

  const loading = findingsQuery.isLoading

  return (
    <div className="space-y-4 p-4">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-semibold">
            <Github className="size-6 text-primary" /> 代码泄露研判
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            全局持续监控 GitHub 公开仓库的凭据泄露；待研判队列就地读代码、下结论、屏蔽噪音源。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Tag color={runtime?.running ? 'processing' : runtime?.enabled ? 'success' : 'default'} className="m-0">
            {runtime?.running ? '巡查中' : runtime?.enabled ? '监控中' : '未启用'}
          </Tag>
          <span className="text-xs text-muted-foreground">
            {runtime?.last_run_at ? `上轮 ${formatDate(runtime.last_run_at)}` : '尚未运行'}
            {runtime?.next_run_at ? ` · 下轮 ${formatDate(runtime.next_run_at)}` : ''}
          </span>
        </div>
      </div>

      {(runtime?.last_error || runtime?.last_warning) && (
        <Alert
          type={runtime?.last_error ? 'error' : 'warning'}
          showIcon
          message={runtime?.last_error || runtime?.last_warning}
          className="text-xs"
        />
      )}

      {/* ---- 仪表盘（KPI + 图表置顶，§6.17 审计改进）---- */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {[
          { label: '命中总数', value: stats?.total, icon: Inbox, tone: 'text-sky-500', hint: '全库' },
          { label: '待研判', value: stats?.new, icon: AlertOctagon, tone: 'text-amber-500', hint: '需要处理' },
          { label: '已确认', value: stats?.triaged, icon: Activity, tone: 'text-indigo-500', hint: '真实泄露' },
          { label: '误报', value: stats?.false_positive, icon: ShieldCheck, tone: 'text-orange-500', hint: '已自动静默' },
          { label: '忽略', value: stats?.resolved, icon: CheckCircle2, tone: 'text-emerald-500', hint: '记录在案' },
          {
            label: '搜索配额',
            value: runtime?.rate_remaining,
            icon: Gauge,
            tone: 'text-cyan-500',
            hint: runtime?.rate_reset_at ? `重置 ${formatDate(runtime.rate_reset_at)}` : '未采集',
          },
        ].map((c) => (
          <div
            key={c.label}
            className="rounded-xl border border-border bg-gradient-to-br from-card to-card/40 p-3 shadow-sm transition-transform duration-150 hover:-translate-y-0.5"
          >
            <div className="flex items-center justify-between">
              <span className="text-xs text-muted-foreground">{c.label}</span>
              <c.icon className={cn('size-4', c.tone)} />
            </div>
            <div className="mt-2 font-mono text-2xl font-semibold tabular-nums">
              {statsQuery.isLoading || runtimeQuery.isLoading ? '—' : (c.value ?? '—')}
            </div>
            <div className="mt-0.5 truncate text-[10px] text-muted-foreground">{c.hint}</div>
          </div>
        ))}
      </div>

      <OpsBar />
      <StatsCharts stats={stats} />

      <div className="flex flex-wrap items-center gap-x-5 gap-y-1 rounded-xl border border-border bg-card/40 px-3 py-2 text-[11px] text-muted-foreground">
        <span className="flex items-center gap-1 font-medium text-foreground">
          <Clock3 className="size-3" /> 运行态
        </span>
        <span>规则 {runtime?.rules?.length ?? 0} 条</span>
        <span>轮询 {runtime?.interval_seconds ?? 0}s</span>
        <span>请求间隔 {runtime?.request_interval_seconds ?? 0}s</span>
        <span>回溯 {runtime?.lookback_days ?? 0} 天</span>
        <span>仓库时效 {runtime?.repo_max_age_days ?? 0} 天</span>
        <span>上轮处理 {runtime?.last_processed ?? 0} / 命中 {runtime?.last_detected ?? 0}</span>
        <span>通知 {runtime?.notify_enabled ? '开' : '关'}</span>
        {runtime?.query && <span className="truncate font-mono">查询：{runtime.query}</span>}
      </div>

      {/* ---- 研判工作台（主视图）---- */}
      <section className="rounded-xl border border-border bg-card/50 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <ShieldAlert className="size-4 text-primary" /> 研判队列
            <span className="text-xs font-normal text-muted-foreground">共 {total} 条</span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button size="small" icon={<Ban className="size-3.5" />} onClick={() => setSuppressionsOpen(true)}>
              已屏蔽仓库
            </Button>
            <Button
              size="small"
              icon={<Download className="size-3.5" />}
              loading={exportMutation.isPending}
              onClick={() => exportMutation.mutate()}
            >
              导出 CSV
            </Button>
            <Button size="small" onClick={() => findingsQuery.refetch()}>
              刷新
            </Button>
          </div>
        </div>

        <div className="mb-3 flex flex-wrap items-center gap-2">
          <Segmented
            value={status}
            onChange={(v) => {
              setStatus(v as string)
              setPage(1)
              setSelected(new Set())
            }}
            options={STATUS_TABS.map((t) => ({
              value: t.value,
              label: (
                <span className="inline-flex items-center gap-1.5">
                  {t.label}
                  <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                    {counts[t.value] ?? '—'}
                  </span>
                </span>
              ),
            }))}
          />
          <Input
            size="small"
            className="w-44"
            placeholder="规则 / 仓库 / 路径"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onPressEnter={() => setPage(1)}
            allowClear
          />
          <Input
            size="small"
            className="w-40"
            placeholder="关键词精确筛选"
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
            onPressEnter={() => setPage(1)}
            allowClear
          />
        </div>

        {/* 批量流转条：只在有选中且存在共同合法目标时出现 */}
        {selected.size > 0 && batchTargets.length > 0 && (
          <div className="mb-3 flex flex-wrap items-center gap-2 rounded-ctl border border-border bg-s2 px-3 py-2">
            <span className="text-xs text-ink-3">
              已选 <span className="font-mono tabular-nums">{selected.size}</span> 条 · 流转到
            </span>
            {batchTargets.map((target) => (
              <Button
                key={target}
                size="small"
                type={target === 'triaged' ? 'primary' : target === 'false_positive' ? 'default' : 'default'}
                danger={target === 'false_positive'}
                loading={batchMutation.isPending}
                onClick={() => onBatch(target)}
              >
                {transitionLabel(target, selectedItems[0]?.status ?? '')}
              </Button>
            ))}
            <Button size="small" type="text" onClick={() => setSelected(new Set())}>
              取消选择
            </Button>
          </div>
        )}

        {findingsQuery.isError && (
          <ErrorPanel
            error={findingsQuery.error}
            onRetry={() => findingsQuery.refetch()}
            title="研判队列加载失败"
          />
        )}

        {loading ? (
          <Skeleton active paragraph={{ rows: 8 }} />
        ) : items.length === 0 ? (
          !findingsQuery.isError && (
            <EmptyState
              icon={status === 'new' ? AlertOctagon : Inbox}
              title={status === 'new' ? '待研判队列为空' : `暂无「${STATUS_LABEL[status] || '该状态'}」命中`}
              description={
                status === 'new'
                  ? '规则生效后每轮巡查自动补充；历史命中可切「全部状态」查看'
                  : '切「全部」查看其他状态的命中'
              }
              hints={
                status === 'new'
                  ? ['巡查由「系统设置 → 全局监控配置」的开关与规则驱动', '误报会在标记后自动按指纹静默，不再重复出现']
                  : undefined
              }
            />
          )
        ) : (
          <>
            <div className="mb-2 flex items-center gap-2 px-1">
              <Checkbox
                checked={items.length > 0 && items.every((f) => selected.has(f.id))}
                indeterminate={items.some((f) => selected.has(f.id)) && !items.every((f) => selected.has(f.id))}
                onChange={(e) => toggleSelectAll(e.target.checked)}
              >
                <span className="text-xs text-muted-foreground">全选本页</span>
              </Checkbox>
            </div>
            <div className="space-y-2">
              {items.map((f) => (
                <FindingCard
                  key={f.id}
                  finding={f}
                  selected={selected.has(f.id)}
                  onToggle={(checked) => toggleSelect(f.id, checked)}
                  onRead={() => setReading(f)}
                  onTransition={(target) => transitionMutation.mutate({ fid: f.id, target })}
                  onSuppress={() => onSuppressRepo(f)}
                  transitioning={transitionMutation.isPending && transitionMutation.variables?.fid === f.id}
                />
              ))}
            </div>
          </>
        )}

        <div className="mt-3 flex justify-end">
          <Pagination
            current={page}
            pageSize={PAGE_SIZE}
            total={total}
            onChange={setPage}
            showSizeChanger={false}
            hideOnSinglePage
          />
        </div>
      </section>

      {/* ---- 次级区域：Token 池 / 抑制治理（已在仪表盘下方，后置）---- */}

      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border bg-card/40 px-3 py-2 text-[11px] text-muted-foreground">
        <span>
          检索 Token 池为平台统一池，此处仅展示配额消耗；添加、启停与刷新在『系统设置 → 情报凭据 → 检索 Token 池』完成。
        </span>
        {canConfigureTokens ? (
          <Link to="/settings?tab=github-tokens" className="text-primary hover:underline">
            前往系统设置配置 →
          </Link>
        ) : (
          <span>配置需管理员权限，当前角色仅可查看</span>
        )}
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <TokenPoolCard />
        <SuppressionCard />
      </div>

      {/* 代码阅读器抽屉：脱敏原文三类高亮，行号锚点定位命中行 */}
      <Drawer
        title={
          reading ? (
            <span className="font-mono text-sm">
              {reading.repository}
              <span className="text-muted-foreground"> · {reading.path}:{reading.line}</span>
            </span>
          ) : (
            '代码阅读器'
          )
        }
        open={!!reading}
        onClose={() => setReading(null)}
        width="min(960px, 92vw)"
        styles={{ body: { padding: 12 } }}
      >
        {reading && <CodeReader key={reading.id} finding={reading} maxHeight="calc(100vh - 200px)" />}
      </Drawer>

      <RepoSuppressionsModal open={suppressionsOpen} onClose={() => setSuppressionsOpen(false)} />
    </div>
  )
}

// ---- 命中卡片：勾选、脱敏摘录、打分理由、状态机内联流转 ----

interface FindingCardProps {
  finding: GitHubFinding
  selected: boolean
  transitioning: boolean
  onToggle: (checked: boolean) => void
  onRead: () => void
  onTransition: (target: string) => void
  onSuppress: () => void
}

function FindingCard({
  finding: f,
  selected,
  transitioning,
  onToggle,
  onRead,
  onTransition,
  onSuppress,
}: FindingCardProps) {
  const fileUrl = safeExternalURL(f.html_url)
  // 只渲染状态机允许的目标（非法流转不出现；与 status.go 同笔维护）
  const targets = (STATUS_TRANSITIONS[f.status] ?? []).filter((t) => t !== f.status)

  return (
    <div
      className={cn(
        'rounded-ctl border bg-card px-3 py-2.5 transition-colors',
        selected ? 'border-primary/60' : 'border-border hover:border-line-strong',
      )}
    >
      <div className="flex items-start gap-2.5">
        <Checkbox className="mt-1" checked={selected} onChange={(e) => onToggle(e.target.checked)} />
        <div className="min-w-0 flex-1 space-y-1.5">
          {/* 第一行：类型 / 严重度 / 状态 / 打分 */}
          <div className="flex flex-wrap items-center gap-1.5">
            <Tag className={cn('m-0', severityClass(f.severity))}>{f.secret_type}</Tag>
            <span className="text-[10px] uppercase text-muted-foreground">{f.confidence}</span>
            <span className={cn('rounded-full border px-2 py-px text-[11px]', STATUS_PILL[f.status] ?? 'border-border bg-secondary text-muted-foreground')}>
              {STATUS_LABEL[f.status] ?? f.status}
            </span>
            {(f.score ?? 0) > 0 && (
              <Popover
                content={
                  <ul className="m-0 max-w-80 space-y-1 pl-4 text-xs">
                    {(f.score_reasons ?? []).map((r, i) => (
                      <li key={i}>{r}</li>
                    ))}
                  </ul>
                }
                trigger="hover"
              >
                <span className="cursor-default font-mono text-[11px] tabular-nums text-muted-foreground underline decoration-dotted underline-offset-2">
                  评分 {f.score}
                </span>
              </Popover>
            )}
            {f.verify_status && (
              <Tag className="m-0" color={f.verify_status === 'valid' ? 'success' : 'default'}>
                验证：{f.verify_status}
              </Tag>
            )}
            <span className="ml-auto font-mono text-[10px] text-muted-foreground">{f.rule_name}</span>
          </div>

          {/* 第二行：仓库 / 路径锚点 */}
          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
            {fileUrl ? (
              <a
                href={fileUrl}
                target="_blank"
                rel="noreferrer"
                className="max-w-full truncate font-mono text-foreground hover:underline"
              >
                {f.repository}
              </a>
            ) : (
              <span className="truncate font-mono text-foreground">{f.repository}</span>
            )}
            <span className="truncate font-mono text-[11px] text-muted-foreground">
              {f.path}
              {f.line ? `:${f.line}` : ''}
            </span>
            {f.keyword && <span className="text-[11px] text-muted-foreground">关键词 {f.keyword}</span>}
            {f.secret_key && (
              <span className="text-[11px] text-muted-foreground">
                字段 <code className="font-mono">{f.secret_key}</code>
              </span>
            )}
          </div>

          {/* 第三行：脱敏摘录（H4：明文不出 API，界面只见脱敏值） */}
          {f.masked_excerpt && (
            <pre className="m-0 max-h-24 overflow-auto rounded-lg border border-border bg-page px-2 py-1.5 font-mono text-[11px] leading-relaxed text-hl-text">
              {f.masked_excerpt}
            </pre>
          )}

          {/* 第四行：处置审计与时间 */}
          <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[10px] text-muted-foreground">
            <span>首见 {formatDate(f.first_seen_at ?? f.first_seen ?? '')}</span>
            <span>最近 {formatDate(f.last_seen_at ?? f.last_seen ?? '')}</span>
            {f.status_changed_at && (
              <span>
                处置 {f.status_changed_by || '—'} · {formatDate(f.status_changed_at)}
                {f.status_reason ? ` · ${f.status_reason}` : ''}
              </span>
            )}
            {f.fingerprint && <span className="font-mono">指纹 {f.fingerprint.slice(0, 16)}…</span>}
          </div>

          {/* 操作行：读代码 + 状态机内联流转 + 屏蔽仓库 + 原文 */}
          <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
            <Button size="small" icon={<Code2 className="size-3.5" />} onClick={onRead}>
              读代码
            </Button>
            {targets.map((target) => (
              <Button
                key={target}
                size="small"
                type={target === 'new' ? 'text' : 'default'}
                danger={target === 'false_positive'}
                disabled={transitioning}
                onClick={() => onTransition(target)}
              >
                {transitionLabel(target, f.status)}
              </Button>
            ))}
            <Button size="small" type="text" icon={<Ban className="size-3.5" />} onClick={onSuppress}>
              屏蔽此仓库
            </Button>
            {fileUrl && (
              <a
                href={fileUrl}
                target="_blank"
                rel="noreferrer"
                className="inline-flex h-7 items-center gap-1 px-1 text-xs text-muted-foreground hover:text-foreground"
              >
                <ExternalLink className="size-3" /> 原文
              </a>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}

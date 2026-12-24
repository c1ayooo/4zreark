import { useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  Archive,
  BarChart3,
  Clock,
  PieChart as PieChartIcon,
  RefreshCw,
  Shield,
  ShieldAlert,
} from 'lucide-react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  Rectangle,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import {
  intelStatsApi,
  type IntelFeedItem,
  type IntelTrendDays,
  type IntelTrendMetric,
} from '@/api/intel'
import {
  CoverageStrip,
  FeedList,
  IdChip,
  MaturityPill,
  MetricChip,
  SectionCard,
  SegmentedControl,
  StatCard,
  type FeedEntry,
} from '@/components/intel'
import { cn } from '@/lib/utils'
import { getErrorMessage } from '@/lib/errors'

// 首页「漏洞」视角（docs/UI-DESIGN.md §6.1，原型 P01；2026-12-24 并入统一首页，
// 页头标题/视角切换/刷新由 pages/home/HomePage 统一提供）：打开即知近期漏洞动态、
// 归档规模、风险拦截情况。四张 KPI ＋ CoverageStrip ＋ 两行 4:3 卡片；每个数据区块
// 独立加载与重试（§6.1「状态」），单卡失败不影响其他卡，失败不显示成 0。

/** 严重度 → 图表用色（§2.2 图表列；SVG 属性无法走 Tailwind 令牌类） */
const SEV_CHART: Record<string, string> = {
  critical: '#DC2626',
  high: '#F43F5E',
  medium: '#F59E0B',
  low: '#00BCFF',
  unknown: '#A1A1A1',
}

const SEV_ORDER = ['critical', 'high', 'medium', 'low'] as const
const SEV_LABELS: Record<string, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
  unknown: '待评',
}
/** 左栏统计行的双语标签（P01：严重 (Critical)） */
const SEV_RAIL_LABELS: Record<string, string> = {
  critical: '严重 (Critical)',
  high: '高危 (High)',
  medium: '中危 (Medium)',
  low: '低危 (Low)',
}

const TIER_CELLS: { tier: string; label: string; valueClass: string }[] = [
  { tier: 'T4', label: 'T4 验真', valueClass: 'text-tier-t4' },
  { tier: 'T3', label: 'T3 权威', valueClass: 'text-tier-t3' },
  { tier: 'T2', label: 'T2 归档', valueClass: 'text-tier-t2' },
  { tier: 'T1', label: 'T1 线索', valueClass: 'text-tier-t1' },
  { tier: 'T0', label: 'T0 公告', valueClass: 'text-ink-1' },
]

/** 防投毒口径图表三段（§6.1 🔶：通过 / L1 拦截 / L2 拦截） */
const POISON_TREND_KEYS = [
  { key: 'passed', label: '通过', color: '#00D492' },
  { key: 'l1_blocked', label: 'L1 拦截', color: '#F59E0B' },
  { key: 'l2_blocked', label: 'L2 拦截', color: '#F43F5E' },
] as const

/** 分布卡「投毒与评级」口径的环图三段 */
const POISON_DIST = [
  { key: 'clean', label: '干净', color: '#00D492' },
  { key: 'suspicious', label: '可疑', color: '#F59E0B' },
  { key: 'blocked', label: '拦截', color: '#DC2626' },
] as const

const pad = (n: number) => String(n).padStart(2, '0')

/** 相对时间（§8：N分钟前 / N小时前 / 今天 HH:mm，其余 YYYY-MM-DD） */
function formatRelative(v?: string): string {
  if (!v) return '—'
  const t = new Date(v).getTime()
  if (Number.isNaN(t)) return '—'
  const diff = Date.now() - t
  if (diff < 60_000) return '刚刚'
  if (diff < 3_600_000) return `${Math.floor(diff / 60_000)} 分钟前`
  if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)} 小时前`
  const d = new Date(t)
  const now = new Date()
  if (d.toDateString() === now.toDateString()) {
    return `今天 ${pad(d.getHours())}:${pad(d.getMinutes())}`
  }
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

/** 副行片段：语义色数值 ＋ ink.5 分隔点（§5.5） */
function SubSegment({ items }: { items: (React.ReactNode | null | undefined)[] }) {
  const parts = items.filter(Boolean)
  if (parts.length === 0) return null
  return (
    <span className="flex items-center gap-1.5">
      {parts.map((p, i) => (
        <span key={i} className="flex items-center gap-1.5">
          {i > 0 && (
            <span className="text-ink-6" aria-hidden>
              ·
            </span>
          )}
          {p}
        </span>
      ))}
    </span>
  )
}

/** 卡内错误占位 ＋ 重试（§7：错误不画零值图形） */
function CardError({ error, onRetry, className }: { error?: unknown; onRetry: () => void; className?: string }) {
  return (
    <div
      className={cn(
        'flex min-h-[140px] flex-col items-center justify-center gap-2 rounded-ctl border border-dashed border-poison bg-poison-bg/40 px-4 py-6 text-center',
        className
      )}
    >
      <p className="text-xs leading-5 text-ink-4">
        统计加载失败{error ? `：${getErrorMessage(error, '请稍后重试')}` : ''}
      </p>
      <button
        type="button"
        onClick={onRetry}
        className="inline-flex h-7 items-center gap-1.5 rounded-ctl border border-line bg-s1 px-2.5 text-xs text-ink-3 transition-colors hover:bg-s2"
      >
        <RefreshCw className="h-3 w-3" />
        重试
      </button>
    </div>
  )
}

/** 堆叠柱顶端圆角：只给「该柱可见的最上段」加 2px 圆角（§7.1） */
function topRoundedShape(keys: readonly string[], key: string) {
  const idx = keys.indexOf(key)
  return function Shape(props: unknown) {
    const p = props as {
      payload?: Record<string, number | undefined>
      [key: string]: unknown
    }
    const later = keys.slice(idx + 1)
    const isTop = later.every((k) => !p.payload?.[k])
    return <Rectangle {...(props as object)} radius={isTop ? [2, 2, 0, 0] : undefined} />
  }
}

const tooltipStyle: React.CSSProperties = {
  background: '#1C1C1C',
  border: '1px solid #2B2C2C',
  borderRadius: 8,
  fontSize: 12,
}

// ---------------------------------------------------------------------------
// 态势趋势分析卡（左，4:3 的 4）：口径分段 ＋ 7/14/30 天分段 ＋ 左统计栏 ＋ 按日堆叠柱
// ---------------------------------------------------------------------------

function TrendCard() {
  const [metric, setMetric] = useState<IntelTrendMetric>('severity')
  const [days, setDays] = useState<IntelTrendDays>(14)

  const { data, isPending, isError, error, refetch } = useQuery({
    queryKey: ['intel-stats', 'trends', metric, days],
    queryFn: () => intelStatsApi.trends({ days, metric }),
    // 服务层未装配时后端返回业务错误（「尚未装配」），保留重试入口。
    retry: 1,
  })

  // data 引用由 TanStack Query 保持稳定，包一层 useMemo 让 points 不随渲染产生新引用
  const points = useMemo(() => data ?? [], [data])
  const railRows = useMemo(() => {
    if (metric === 'severity') {
      return SEV_ORDER.map((sev) => ({
        key: sev,
        label: SEV_RAIL_LABELS[sev],
        value: points.reduce((sum, p) => sum + (p[sev] ?? 0), 0),
        color: SEV_CHART[sev],
      }))
    }
    return POISON_TREND_KEYS.map((k) => ({
      key: k.key,
      label: k.label,
      value: points.reduce((sum, p) => sum + (p[k.key as 'passed'] ?? 0), 0),
      color: k.color,
    }))
  }, [metric, points])

  const railTotal = railRows.reduce((s, r) => s + r.value, 0)
  const railMax = Math.max(1, ...railRows.map((r) => r.value))
  const headLabel = metric === 'severity' ? `近 ${days} 天新增漏洞` : `近 ${days} 天验真通过`
  const share =
    metric === 'severity'
      ? {
          label: '严重 + 高危占比',
          value:
            railTotal > 0
              ? `${Math.round(
                  ((railRows[0].value + railRows[1].value) / railTotal) * 100
                )}%`
              : '—',
        }
      : {
          label: '拦截占比',
          value:
            railTotal > 0
              ? `${Math.round(
                  ((railRows[1].value + railRows[2].value) / (railTotal || 1)) * 100
                )}%`
              : '—',
        }

  const chartKeys =
    metric === 'severity'
      ? SEV_ORDER.map((s) => ({ key: s, label: SEV_LABELS[s], color: SEV_CHART[s] }))
      : POISON_TREND_KEYS.map((k) => ({ key: k.key, label: k.label, color: k.color }))
  const hasBars = points.some((p) => chartKeys.some((k) => (p[k.key as 'critical'] ?? 0) > 0))

  return (
    <SectionCard
      icon={BarChart3}
      title="态势趋势分析"
      className="lg:col-span-4"
      extra={
        <div className="flex items-center gap-2">
          <SegmentedControl
            ariaLabel="趋势口径"
            value={metric}
            onChange={(v) => setMetric(v)}
            options={[
              { value: 'severity', label: '漏洞等级' },
              { value: 'poison', label: '防投毒验真' },
            ]}
          />
          <SegmentedControl<string>
            ariaLabel="时间范围"
            value={String(days)}
            onChange={(v) => setDays(Number(v) as IntelTrendDays)}
            options={[
              { value: '7', label: '7天' },
              { value: '14', label: '14天' },
              { value: '30', label: '30天' },
            ]}
          />
        </div>
      }
    >
      {isError ? (
        <CardError error={error} onRetry={() => refetch()} />
      ) : isPending ? (
        <div className="flex min-h-[260px] items-center justify-center">
          <div className="h-40 w-full max-w-md animate-pulse rounded-ctl bg-s4 motion-reduce:animate-none" />
        </div>
      ) : !hasBars ? (
        <div className="flex min-h-[260px] items-center justify-center text-xs text-ink-5">
          近 {days} 天暂无新增情报，图形将在数据入库后出现。
        </div>
      ) : (
        <div className="flex flex-col gap-4 xl:flex-row xl:gap-6">
          {/* 左统计栏（P01）：大数字 → 口径说明 → 四条横向条 → 占比小卡 */}
          <div className="w-full shrink-0 xl:w-44">
            <p className="text-xs text-ink-4">{headLabel}</p>
            <p className="mt-1 text-[28px] font-semibold leading-8 text-ink-1 tabular-nums">
              {railTotal.toLocaleString('zh-CN')}
            </p>
            <p className="text-xs text-ink-5">按真实上游公开日期统计</p>
            <div className="mt-3 space-y-2.5">
              {railRows.map((r) => (
                <div key={r.key}>
                  <div className="flex items-baseline justify-between gap-2 text-xs">
                    <span className="text-ink-3">{r.label}</span>
                    <span className="font-semibold tabular-nums" style={{ color: r.color }}>
                      {r.value.toLocaleString('zh-CN')}
                    </span>
                  </div>
                  <div className="mt-1 h-1 overflow-hidden rounded-full bg-s4">
                    <div
                      className="h-full rounded-full"
                      style={{
                        width: `${Math.max(2, (r.value / railMax) * 100)}%`,
                        background: r.color,
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
            <div className="mt-3 flex items-center justify-between rounded-ctl border border-line-soft bg-s2 px-3 py-2">
              <span className="text-xs text-ink-4">{share.label}</span>
              <span className="text-[13px] font-semibold tabular-nums text-ink-1">{share.value}</span>
            </div>
          </div>
          {/* 右：按日堆叠柱（§7.1）；图例 10px 色块 ＋ 12px 文字，绘图区右上 */}
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center justify-end gap-x-3 gap-y-1">
              {chartKeys.map((k) => (
                <span key={k.key} className="flex items-center gap-1.5 text-xs text-ink-4">
                  <span className="h-2.5 w-2.5 rounded-[2px]" style={{ background: k.color }} />
                  {k.label}
                </span>
              ))}
            </div>
            <div className="mt-1 h-[248px]" role="img" aria-label={`近 ${days} 天情报按日堆叠柱`}>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={points} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
                  <CartesianGrid vertical={false} stroke="#1F1F1F" />
                  <XAxis
                    dataKey="date"
                    tickFormatter={(v: string) => String(v).slice(5)}
                    tickLine={false}
                    axisLine={false}
                    tick={{ fontSize: 11, fill: '#7F7F7F', fontFamily: 'JetBrains Mono, monospace' }}
                    interval="preserveStartEnd"
                  />
                  <YAxis
                    width={44}
                    tickLine={false}
                    axisLine={false}
                    tick={{ fontSize: 11, fill: '#7F7F7F', fontFamily: 'JetBrains Mono, monospace' }}
                  />
                  <Tooltip
                    contentStyle={tooltipStyle}
                    cursor={{ fill: '#222222', opacity: 0.5 }}
                    itemStyle={{ fontFamily: 'JetBrains Mono, monospace' }}
                  />
                  {chartKeys.map((k) => (
                    <Bar
                      key={k.key}
                      dataKey={k.key}
                      name={k.label}
                      stackId="total"
                      fill={k.color}
                      barSize={12}
                      shape={topRoundedShape(chartKeys.map((c) => c.key), k.key)}
                    />
                  ))}
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}
    </SectionCard>
  )
}

// ---------------------------------------------------------------------------
// 结构与风险分布卡（右，4:3 的 3）：环形图 ＋ 图例 ＋ T 级五格（或 SABC）
// ---------------------------------------------------------------------------

function DistributionCard() {
  const [metric, setMetric] = useState<IntelTrendMetric>('severity')
  const { data, isPending, isError, error, refetch } = useQuery({
    queryKey: ['intel-stats', 'dist', metric],
    queryFn: () => intelStatsApi.distribution(metric),
    retry: 1,
  })

  const severityRows =
    metric === 'severity'
      ? (data?.severity ?? []).map((s) => ({
          key: String(s.key),
          label: SEV_LABELS[String(s.key)] ?? String(s.key),
          count: s.count,
          pct: s.pct,
        }))
      : []
  const tiers = data?.tiers ?? []
  const poison = data?.poison
  const grades = data?.grades ?? []

  const donutData =
    metric === 'severity'
      ? severityRows.map((r) => ({ name: r.label, value: r.count, color: SEV_CHART[r.key] ?? '#A1A1A1' }))
      : poison
        ? POISON_DIST.map((p) => ({
            name: p.label,
            value: poison[p.key as 'clean'] ?? 0,
            color: p.color,
          }))
        : []
  const donutTotal = donutData.reduce((s, d) => s + d.value, 0)
  const hasDonut = donutTotal > 0

  return (
    <SectionCard
      icon={PieChartIcon}
      title="结构与风险分布"
      className="lg:col-span-3"
      extra={
        <SegmentedControl
          ariaLabel="分布口径"
          value={metric}
          onChange={(v) => setMetric(v)}
          options={[
            { value: 'severity', label: '严重度占比' },
            { value: 'poison', label: '投毒与评级' },
          ]}
        />
      }
    >
      {isError ? (
        <CardError error={error} onRetry={() => refetch()} />
      ) : isPending ? (
        <div className="flex min-h-[240px] items-center justify-center">
          <div className="h-36 w-36 animate-pulse rounded-full bg-s4 motion-reduce:animate-none" />
        </div>
      ) : !hasDonut ? (
        <div className="flex min-h-[240px] items-center justify-center text-xs text-ink-5">
          暂无分布数据，情报入库后这里会出现结构占比。
        </div>
      ) : (
        <>
          <div className="flex items-center gap-5">
            <div className="relative h-[164px] w-[164px] shrink-0">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={donutData}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={48}
                    outerRadius={76}
                    startAngle={90}
                    endAngle={-270}
                    paddingAngle={donutData.length > 1 ? 2 : 0}
                    stroke="none"
                    isAnimationActive={false}
                  >
                    {donutData.map((d) => (
                      <Cell key={d.name} fill={d.color} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={tooltipStyle} itemStyle={{ fontFamily: 'JetBrains Mono, monospace' }} />
                </PieChart>
              </ResponsiveContainer>
              {/* 中心两行：总数（24/600）＋ 全域漏洞（12/ink.4） */}
              <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                <span className="text-2xl font-semibold tabular-nums text-ink-1">
                  {donutTotal.toLocaleString('zh-CN')}
                </span>
                <span className="text-xs text-ink-4">{metric === 'severity' ? '全域漏洞' : '已审计载体'}</span>
              </div>
            </div>
            <ul className="min-w-0 flex-1 space-y-1.5">
              {donutData.map((d) => {
                const pct = donutTotal > 0 ? (d.value / donutTotal) * 100 : 0
                return (
                  <li key={d.name} className="flex items-center gap-2 text-[13px]">
                    <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: d.color }} />
                    <span className="text-ink-1">{d.name}</span>
                    <span className="ml-auto shrink-0 font-mono font-semibold tabular-nums text-ink-1">
                      {d.value.toLocaleString('zh-CN')}
                    </span>
                    <span className="w-12 shrink-0 text-right font-mono text-xs tabular-nums text-ink-4">
                      {pct.toFixed(1)}%
                    </span>
                  </li>
                )
              })}
            </ul>
          </div>
          {/* 底行：severity → T 级五格（§6.1）；poison → S/A/B/C 等级分布（🔶） */}
          <div className="mt-3 grid grid-cols-5 gap-1.5">
            {metric === 'severity'
              ? TIER_CELLS.map((c) => {
                  const n = tiers.find((t) => String(t.tier) === c.tier)?.count
                  return (
                    <div
                      key={c.tier}
                      className="flex flex-col items-center gap-1 rounded-ctl border border-line-soft bg-s2 px-1 py-2"
                    >
                      <span className="text-xs text-ink-5">{c.label}</span>
                      <span className={cn('font-mono text-[15px] font-semibold leading-5 tabular-nums', c.valueClass)}>
                        {typeof n === 'number' ? n.toLocaleString('zh-CN') : '—'}
                      </span>
                    </div>
                  )
                })
              : ['S', 'A', 'B', 'C'].map((g) => {
                  const n = grades.find((x) => x.grade === g)?.count
                  return (
                    <div
                      key={g}
                      className="flex flex-col items-center gap-1 rounded-ctl border border-line-soft bg-s2 px-1 py-2"
                    >
                      <span className="text-xs text-ink-5">{g} 级</span>
                      <span className="font-mono text-[15px] font-semibold leading-5 tabular-nums text-ink-1">
                        {typeof n === 'number' ? n.toLocaleString('zh-CN') : '—'}
                      </span>
                    </div>
                  )
                })}
          </div>
        </>
      )}
    </SectionCard>
  )
}

// ---------------------------------------------------------------------------
// 页面
// ---------------------------------------------------------------------------

export default function OverviewPage() {
  const navigate = useNavigate()

  // —— 每张卡一个查询，互不阻塞（§6.1「各卡片独立加载与重试」）——
  const kpis = useQuery({
    queryKey: ['intel-stats', 'kpis'],
    queryFn: intelStatsApi.overviewKpis,
    retry: 1,
  })
  // severity 分布：KPI 副行（T4/T3）与 CoverageStrip 也要用；分布卡切到 poison 时缓存仍在。
  const distSeverity = useQuery({
    queryKey: ['intel-stats', 'dist', 'severity'],
    queryFn: () => intelStatsApi.distribution('severity'),
    retry: 1,
  })
  const archived = useQuery({
    queryKey: ['intel-stats', 'archived-total'],
    queryFn: () => intelStatsApi.filteredTotal({ tier: 't2t4' }),
    retry: 1,
  })
  const noCve = useQuery({
    queryKey: ['intel-stats', 'no-cve-total'],
    queryFn: () => intelStatsApi.filteredTotal({ without_cve: true }),
    retry: 1,
  })
  const poison = useQuery({
    queryKey: ['intel-stats', 'poison'],
    queryFn: intelStatsApi.poisonIntercept,
    retry: 1,
  })
  const feedLatest = useQuery({
    queryKey: ['intel-stats', 'feed', 'latest'],
    queryFn: () => intelStatsApi.feeds('latest', 3),
    retry: 1,
  })
  const feedHigh = useQuery({
    queryKey: ['intel-stats', 'feed', 'high_value'],
    queryFn: () => intelStatsApi.feeds('high_value', 3),
    retry: 1,
  })

  const k = kpis.data
  const severityMap = new Map((k?.by_severity ?? []).map((s) => [String(s.severity), s.count]))
  const tierCount = (tier: string) =>
    (distSeverity.data?.tiers ?? []).find((t) => String(t.tier) === tier)?.count

  const feedEntries = (items: IntelFeedItem[] | undefined, highValue: boolean): FeedEntry[] =>
    (items ?? []).map((it, idx) => ({
      id: it.vp_id || `${it.title}-${idx}`,
      severity: it.severity,
      title: it.title,
      time: formatRelative(it.published_at),
      chips: (
        <>
          {it.vp_id && <IdChip value={it.vp_id} muted />}
          <MaturityPill tier={it.maturity} label={highValue || it.maturity !== 'T0' ? undefined : 'T0 仅公告'} />
          {highValue && it.kev && <MetricChip kind="kev">KEV 在野</MetricChip>}
          {(it.vendor || it.product) && <span className="truncate">{it.vendor || it.product}</span>}
        </>
      ),
      onClick: it.vp_id ? () => navigate(`/intel/${encodeURIComponent(it.vp_id as string)}`) : undefined,
    }))

  return (
    <div className="space-y-3">
      {/* 4 张 KPI 卡（等宽 4 列） */}
      <section aria-label="关键指标" className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          icon={Shield}
          label="全域漏洞实体"
          loading={kpis.isPending}
          error={kpis.isError}
          onRetry={() => kpis.refetch()}
          value={k ? k.total.toLocaleString('zh-CN') : undefined}
          sub={
            k && (
              <SubSegment
                items={SEV_ORDER.map((sev) => {
                  const n = severityMap.get(sev)
                  return n === undefined ? null : (
                    <span key={sev} className={cn('font-medium tabular-nums', `text-sev-${sev}`)}>
                      {SEV_LABELS[sev]} {n.toLocaleString('zh-CN')}
                    </span>
                  )
                })}
              />
            )
          }
        />
        <StatCard
          icon={Archive}
          label="本地有效归档 PoC"
          loading={archived.isPending}
          error={archived.isError}
          onRetry={() => archived.refetch()}
          valueClassName="text-ok"
          value={archived.data?.toLocaleString('zh-CN')}
          sub={
            distSeverity.data ? (
              <SubSegment
                items={[
                  tierCount('T4') !== undefined && (
                    <span key="t4" className="font-medium tabular-nums text-tier-t4">
                      T4 验真 {tierCount('T4')}
                    </span>
                  ),
                  tierCount('T3') !== undefined && (
                    <span key="t3" className="font-medium tabular-nums text-tier-t3">
                      T3 权威 {tierCount('T3')}
                    </span>
                  ),
                  k?.archive_mb !== undefined && (
                    <span key="mb" className="tabular-nums">
                      占用 {k.archive_mb} MB
                    </span>
                  ),
                ]}
              />
            ) : undefined
          }
        />
        <StatCard
          icon={Clock}
          label="高危待捕追踪队列"
          loading={kpis.isPending}
          error={kpis.isError}
          onRetry={() => kpis.refetch()}
          value={k ? k.hunting.toLocaleString('zh-CN') : undefined}
          sub={
            k && (
              <SubSegment
                items={[
                  k.kev !== undefined && (
                    <span key="kev" className="font-medium tabular-nums text-sev-critical">
                      KEV 在野 {k.kev.toLocaleString('zh-CN')}
                    </span>
                  ),
                  <span key="tracking">持续追踪中</span>,
                ]}
              />
            )
          }
        />
        <StatCard
          icon={ShieldAlert}
          label="投毒预警 & 噪音拦截"
          loading={poison.isPending}
          error={poison.isError}
          onRetry={() => poison.refetch()}
          value={
            poison.data && (
              <>
                <span className="text-sev-high">{poison.data.intercepted.toLocaleString('zh-CN')}</span>
                <span className="text-base font-semibold text-ink-5">
                  {' / '}
                  {poison.data.total.toLocaleString('zh-CN')}
                </span>
              </>
            )
          }
          sub={
            <span className="flex items-center gap-1.5">
              <span className="h-1.5 w-1.5 rounded-full bg-ok" aria-hidden />
              L1 静态 + AI 双重防投毒审计
            </span>
          }
        />
      </section>

      {/* CoverageStrip：CVSS / EPSS 覆盖后端尚无口径，只渲染可派生的真实值 */}
      <CoverageStrip
        title="情报覆盖与质量概览"
        description="已自动完成评分补全与本地样本去重归档"
        stats={[
          { label: '全域漏洞实体', value: k ? k.total.toLocaleString('zh-CN') : '—' },
          {
            label: '无 CVE 实体',
            value: noCve.isError ? '—' : noCve.data?.toLocaleString('zh-CN') ?? '…',
          },
          {
            label: 'T4 实战验真',
            value: tierCount('T4') !== undefined ? tierCount('T4')!.toLocaleString('zh-CN') : '—',
          },
        ]}
      />

      {/* 两行 4:3 卡片 */}
      <div className="grid gap-3 lg:grid-cols-7">
        <TrendCard />
        <DistributionCard />
      </div>
      <div className="grid gap-3 lg:grid-cols-7">
        <div className="lg:col-span-4">
          {feedLatest.isError ? (
            <CardError
              error={feedLatest.error}
              onRetry={() => feedLatest.refetch()}
              className="min-h-[180px]"
            />
          ) : (
            <FeedList
              icon={Shield}
              title="最新收录漏洞"
              loading={feedLatest.isPending}
              pillVariant="outline"
              extra={<Link to="/intel?sort=first_seen">查看全部</Link>}
              items={feedEntries(feedLatest.data?.items, false)}
              emptyText="暂无最新收录漏洞"
            />
          )}
        </div>
        <div className="lg:col-span-3">
          {feedHigh.isError ? (
            <CardError
              error={feedHigh.error}
              onRetry={() => feedHigh.refetch()}
              className="min-h-[180px]"
            />
          ) : (
            <FeedList
              icon={ShieldAlert}
              title="高价值发现"
              loading={feedHigh.isPending}
              pillVariant="solid"
              extra={<Link to="/intel?sort=urgency">全部</Link>}
              items={feedEntries(feedHigh.data?.items, true)}
              emptyText="暂无高价值发现"
            />
          )}
        </div>
      </div>
    </div>
  )
}

import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Activity, ArrowUpRight, Globe2, Layers, Server, TrendingUp } from 'lucide-react'
import { Card, Table, Tag } from 'antd'
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { ReactNode } from 'react'

import { assetApi, type OverviewData } from '@/api/assets'
import { dashboardApi, type DashboardPanels, type TrendData } from '@/api/dashboard'
import { cn, formatDate, formatNumber, siteHostLabel } from '@/lib/utils'

// 首页「资产」视角（docs/UI-DESIGN.md §6.1，2026-12-24 合并）：
// 由原 /dashboard 仪表盘与 /asset-overview 资产总览合并而来——资产口径只留一份。
// 移交/删除的面板：平台内置能力（第二套导航，随导航改版删除）、漏洞严重程度 /
// 待修复漏洞 / 在线节点（跨域待办收进首页「需要处理」条）、接口面 TOP / JS 密钥
// 审计 / 测绘引擎用量 / 来源分布 / 最近活动（各自域的列表页已有入口）、
// RealTimeMonitor（系统健康监控，后续归入「系统」域，暂不在首页展示）。

const nf = new Intl.NumberFormat('zh-CN')

// 资产事件类型 → 中文标签 / 颜色
const eventLabels: Record<string, string> = {
  first_seen: '新增',
  attribute_change: '属性变化',
  content_change: '内容变更',
}
const eventTagColors: Record<string, string> = {
  first_seen: 'green',
  attribute_change: 'blue',
  content_change: 'orange',
}

function formatWhen(value?: string) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  return formatDate(date)
}

// 下钻链接基元：q 表达式按资产查询 DSL 编码，落到资产列表的过滤视图
const enc = (s: string) => encodeURIComponent(s)
const assetDrill = (expr: string) => `/assets?q=${enc(expr)}`

// ---------------------------------------------------------------------------
// 布局基元：面板统一用 Panel（antd Card）做容器，视觉一致、网格对齐。
// ---------------------------------------------------------------------------

function Panel({
  title,
  meta,
  action,
  children,
  className,
}: {
  title: string
  meta?: string
  action?: { to: string; label: string }
  children: ReactNode
  className?: string
}) {
  return (
    <Card
      size="small"
      className={cn('h-full', className)}
      title={
        <div className="flex items-baseline gap-2">
          <span className="text-[15px] font-semibold">{title}</span>
          {meta && <span className="text-[13px] font-normal text-muted-foreground">{meta}</span>}
        </div>
      }
      extra={
        action && (
          <Link
            to={action.to}
            className="inline-flex items-center gap-1 text-[13px] text-muted-foreground hover:text-foreground"
          >
            {action.label}
            <ArrowUpRight className="h-3.5 w-3.5" />
          </Link>
        )
      }
    >
      {children}
    </Card>
  )
}

// 横条分布：Panel 内使用的通用 bars（文字 + 值 + 比例条）；hrefs[key] 存在时整行可点。
function Bars({
  items,
  labels,
  hrefs,
  emptyText = '暂无数据。',
}: {
  items: Array<[string, number]>
  labels?: Record<string, string>
  hrefs?: Record<string, string>
  emptyText?: string
}) {
  if (items.length === 0) {
    return <p className="text-sm text-muted-foreground">{emptyText}</p>
  }
  const max = Math.max(1, ...items.map(([, value]) => value))
  return (
    <div className="space-y-3">
      {items.map(([key, value]) => {
        const href = hrefs?.[key]
        const row = (
          <div>
            <div className="flex items-baseline justify-between gap-3 text-sm">
              <span className="truncate">{labels?.[key] ?? key}</span>
              <span className="tabular-nums text-muted-foreground">{formatNumber(value)}</span>
            </div>
            <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-muted">
              <div
                className="h-full rounded-full bg-primary"
                style={{ width: `${Math.max(2, (value / max) * 100)}%` }}
              />
            </div>
          </div>
        )
        return (
          <div key={key}>
            {href ? (
              <Link to={href} className="block rounded transition-colors hover:text-primary">
                {row}
              </Link>
            ) : (
              row
            )}
          </div>
        )
      })}
    </div>
  )
}

function MetricTile({
  label,
  value,
  meta,
  danger,
  to,
}: {
  label: string
  value: string | number
  meta?: string
  danger?: boolean
  to?: string
}) {
  const body = (
    <>
      <p className="text-[13px] text-muted-foreground">{label}</p>
      <p
        className={cn(
          'mt-1 text-2xl font-semibold tabular-nums leading-8',
          danger && 'text-destructive'
        )}
      >
        {value}
      </p>
      {meta && <p className="mt-0.5 truncate text-[13px] text-muted-foreground">{meta}</p>}
    </>
  )
  if (!to) return <div className="min-w-0">{body}</div>
  return (
    <Link to={to} className="min-w-0 rounded-lg transition-colors hover:text-primary">
      {body}
    </Link>
  )
}

// ---------------------------------------------------------------------------
// 面板（自原 DashboardPage / AssetOverviewPage 迁移）
// ---------------------------------------------------------------------------

/** 顶部五卡（自 AssetOverviewPage）：整卡可点下钻到资产探索过滤视图 */
function OverviewCards({
  data,
  isLoading,
  isError,
}: {
  data: OverviewData | undefined
  isLoading: boolean
  isError: boolean
}) {
  const drillUrl = (expr?: string) => (expr ? `/assets?q=${enc(expr)}` : '/assets')
  const cards = [
    { icon: Layers, label: '资产总数', value: data?.assets, hint: '去重后的站点与 IP', to: drillUrl() },
    { icon: Globe2, label: '域名', value: data?.domains, hint: '按 host 归并', to: '/assets?kind=domain' },
    { icon: Server, label: '站点', value: data?.sites, hint: isError ? '已验证 —' : `已验证 ${nf.format(data?.verified_sites ?? 0)}`, to: '/assets?kind=site' },
    { icon: Activity, label: '资产记录', value: data?.record_count, hint: '含历史与多来源', to: '/assets?kind=record' },
    { icon: TrendingUp, label: '今日新增', value: data?.new_today, hint: '按首次发现时间', to: drillUrl('new_within="1d"') },
  ]
  return (
    <section aria-label="资产规模" className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
      {cards.map((card) => (
        <Link key={card.label} to={card.to} className="block rounded-lg focus-visible:outline-none">
          <Card
            className="h-full cursor-pointer transition-colors hover:border-primary"
            styles={{ body: { padding: '10px 12px' } }}
          >
            <div className="text-muted-foreground flex items-center gap-1.5 text-xs">
              <card.icon className="h-3.5 w-3.5" />
              {card.label}
            </div>
            <div className="mt-1 font-mono text-xl font-semibold tabular-nums">
              {isLoading || isError ? '—' : nf.format(card.value ?? 0)}
            </div>
            <div className="text-muted-foreground mt-0.5 text-[11px]">{card.hint}</div>
          </Card>
        </Link>
      ))}
    </section>
  )
}

/** 资产增长（自 DashboardPage）：最近 7 天资产 / 任务 / 漏洞趋势 */
function TrendPanel() {
  const { data } = useQuery({
    queryKey: ['dashboard-trends'],
    queryFn: () => dashboardApi.getTrends(7),
  })
  const trends: TrendData[] = data?.data || []
  const hasData = trends.some(
    (point) => (point.assets || 0) + (point.vulnerabilities || 0) + (point.tasks || 0) > 0
  )
  return (
    <Panel
      title="资产增长"
      meta="最近 7 天"
      action={{ to: '/assets', label: '查看资产' }}
      className="lg:col-span-2"
    >
      <div className="mb-2 flex flex-wrap items-center gap-4 text-[13px] text-muted-foreground">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-0.5 w-4 rounded-full bg-primary" />
          资产
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-0.5 w-4 rounded-full bg-muted-foreground" />
          任务
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-0.5 w-4 rounded-full bg-destructive" />
          漏洞
        </span>
      </div>
      <div className="h-[220px]" role="img" aria-label="最近 7 天资产、任务和漏洞趋势">
        {hasData ? (
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={trends} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
              <CartesianGrid vertical={false} stroke="hsl(var(--border))" strokeDasharray="2 4" />
              <XAxis
                dataKey="date"
                tickLine={false}
                axisLine={false}
                tick={{ fontSize: 12, fill: 'hsl(var(--muted-foreground))' }}
              />
              <YAxis
                width={36}
                tickLine={false}
                axisLine={false}
                tick={{ fontSize: 12, fill: 'hsl(var(--muted-foreground))' }}
              />
              <Tooltip
                contentStyle={{
                  background: 'hsl(var(--card))',
                  border: '1px solid hsl(var(--border))',
                  borderRadius: 4,
                  fontSize: 12,
                }}
              />
              <Line type="monotone" dataKey="assets" name="资产" stroke="hsl(var(--primary))" strokeWidth={2} dot={false} />
              <Line type="monotone" dataKey="tasks" name="任务" stroke="hsl(var(--muted-foreground))" strokeWidth={1.5} dot={false} />
              <Line type="monotone" dataKey="vulnerabilities" name="漏洞" stroke="hsl(var(--destructive))" strokeWidth={1.5} dot={false} />
            </LineChart>
          </ResponsiveContainer>
        ) : (
          <div className="flex h-full items-center justify-center text-sm text-muted-foreground">
            最近 7 天还没有资产变化。
          </div>
        )}
      </div>
    </Panel>
  )
}

/** 资产动态（自 DashboardPage）：近 24h 变化事件 */
function AssetChangesPanel({ panels }: { panels?: DashboardPanels }) {
  const ch = panels?.changes
  const counts = ch?.counts_24h ?? {}
  const firstSeen = counts['first_seen'] ?? 0
  const attrChange = counts['attribute_change'] ?? 0
  const contentChange = counts['content_change'] ?? 0
  const recent = ch?.recent ?? []

  return (
    <Panel title="资产动态" meta="近 24 小时" action={{ to: '/events', label: '全部事件' }}>
      <div className="grid grid-cols-3 gap-4">
        <MetricTile label="新增资产" value={formatNumber(firstSeen)} to={assetDrill('new_within="24h"')} />
        <MetricTile label="属性变化" value={formatNumber(attrChange)} to="/events?type=attribute_change" />
        <MetricTile label="内容变更" value={formatNumber(contentChange)} danger={contentChange > 0} to="/events?type=content_change" />
      </div>
      <div className="mt-4 divide-y border-t">
        {recent.length === 0 ? (
          <p className="pt-3 text-sm text-muted-foreground">暂无资产变化事件。</p>
        ) : (
          recent.map((e, i) => (
            <Link
              key={i}
              to={`/assets/${e.site_id}`}
              className="flex items-center gap-2 py-2.5 text-sm hover:text-primary"
            >
              <Tag color={eventTagColors[e.event_type] ?? 'default'} className="mr-0 shrink-0">
                {eventLabels[e.event_type] ?? e.event_type}
              </Tag>
              <span className="truncate font-medium">{e.host}</span>
              <span className="hidden shrink-0 text-[13px] text-muted-foreground sm:inline">
                {e.project}
              </span>
              <time className="ml-auto shrink-0 text-[13px] tabular-nums text-muted-foreground">
                {formatWhen(e.created_at)}
              </time>
            </Link>
          ))
        )}
      </div>
    </Panel>
  )
}

/** 新发现站点（自 DashboardPage）：自带查询，最近入库 */
function RecentSitesPanel() {
  const { data } = useQuery({
    queryKey: ['dashboard-recent-assets'],
    queryFn: () => dashboardApi.getRecentAssets(8),
  })
  const rows = data?.data ?? []

  return (
    <Panel title="新发现站点" meta="最近入库" action={{ to: '/assets', label: '查看资产' }}>
      {rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">暂无新站点，跑一轮采集后来看。</p>
      ) : (
        <div className="divide-y">
          {rows.map((s) => (
            <Link
              key={s.id}
              to={`/assets/${s.id}`}
              className="flex items-baseline gap-2 py-2.5 text-sm hover:text-primary"
            >
              <span className="truncate font-medium">{siteHostLabel(undefined, s.value)}</span>
              {s.http_status >= 400 && (
                <span className="shrink-0 text-[13px] text-destructive">{s.http_status}</span>
              )}
              <span className="ml-auto hidden shrink-0 text-[13px] text-muted-foreground sm:inline">
                {s.project_name}
              </span>
              <time className="shrink-0 text-[13px] tabular-nums text-muted-foreground">
                {formatWhen(s.first_seen)}
              </time>
            </Link>
          ))}
        </div>
      )}
    </Panel>
  )
}

/** 采集管道（自 DashboardPage）：近 24h 采集与巡检 */
function CollectionPanel({ panels }: { panels?: DashboardPanels }) {
  const c = panels?.collection
  const jobs = c?.seed_jobs ?? {}
  const done = jobs['done'] ?? 0
  const active = (jobs['queued'] ?? 0) + (jobs['running'] ?? 0)
  const failed = jobs['error'] ?? 0
  const found = c?.seed_found_24h ?? 0
  const runs = c?.discovery_runs_24h ?? 0
  const newDomains = c?.discovery_new_24h ?? 0
  const last = c?.last_discovery
  const reachable = c?.watch_reachable ?? 0
  const checked = c?.watch_checked_24h ?? 0
  const coverage = reachable > 0 ? Math.min(100, Math.round((checked / reachable) * 100)) : 0
  const changed = c?.watch_changed_24h ?? 0

  return (
    <Panel title="采集管道" meta="近 24 小时" action={{ to: '/cruise', label: '查看巡航' }}>
      <div className="grid grid-cols-2 gap-6 md:grid-cols-4">
        <MetricTile
          label="种子采集"
          value={formatNumber(done)}
          meta={`队列 ${formatNumber(active)} · 失败 ${formatNumber(failed)} · 展开 ${formatNumber(found)}`}
          to="/cruise"
        />
        <MetricTile
          label="发现轮"
          value={formatNumber(runs)}
          meta={
            last
              ? `新发现 ${formatNumber(newDomains)} · 最近 ${formatWhen(last.ran_at)}`
              : `新发现 ${formatNumber(newDomains)}`
          }
          to="/runs"
        />
        <div className="min-w-0">
          <Link to="/cruise" className="block rounded transition-colors hover:text-primary">
            <p className="text-[13px] text-muted-foreground">巡检覆盖</p>
            <p className="mt-1 text-2xl font-semibold tabular-nums leading-8">{coverage}%</p>
          </Link>
          <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-muted">
            <div
              className={cn('h-full rounded-full', coverage >= 90 ? 'bg-primary' : 'bg-amber-500')}
              style={{ width: `${Math.max(2, coverage)}%` }}
            />
          </div>
          <p className="mt-0.5 truncate text-[13px] text-muted-foreground">
            {formatNumber(checked)} / {formatNumber(reachable)} 可达站点
          </p>
        </div>
        <MetricTile
          label="内容变更站点"
          value={formatNumber(changed)}
          danger={changed > 0}
          meta="24h 内页面内容发生变化"
          to={assetDrill('changed_within="24h"')}
        />
      </div>
    </Panel>
  )
}

/** 项目资产分布（自 DashboardPage）：种子 → 站点 → 巡检 → 接口面 */
function ProjectBreakdownPanel({ panels }: { panels?: DashboardPanels }) {
  const rows = panels?.projects ?? []

  const numLink = (href: string, v: number, cls?: string) => (
    <Link
      to={href}
      className={cn('tabular-nums transition-colors hover:text-primary hover:underline', cls)}
    >
      {formatNumber(v)}
    </Link>
  )

  const columns = [
    {
      title: '资产组',
      key: 'name',
      render: (_: unknown, row: { id: number; name: string; code: string }) => (
        <Link to={`/projects/${row.id}`} className="hover:text-primary">
          {row.name}
          {row.code && <span className="ml-1.5 text-[13px] text-muted-foreground">{row.code}</span>}
        </Link>
      ),
    },
    {
      title: '种子',
      key: 'seeds',
      align: 'right' as const,
      render: (_: unknown, row: { id: number; seeds: number }) =>
        numLink(`/collection?tab=targets&project_id=${row.id}`, row.seeds),
    },
    {
      title: '站点 / 可达',
      key: 'sites',
      align: 'right' as const,
      render: (_: unknown, row: { id: number; sites: number; reachable: number }) => (
        <span className="tabular-nums">
          {numLink(`/assets?project_id=${row.id}`, row.sites)}
          <span className="text-muted-foreground">
            {' / '}
            {numLink(`/assets?project_id=${row.id}`, row.reachable)}
          </span>
        </span>
      ),
    },
    {
      title: '24h 巡检',
      key: 'checked',
      align: 'right' as const,
      render: (_: unknown, row: { id: number; checked_24h: number }) =>
        numLink(`/assets?project_id=${row.id}`, row.checked_24h),
    },
    {
      title: '内容变更',
      key: 'changed',
      align: 'right' as const,
      render: (_: unknown, row: { changed_24h: number }) => (
        <Link
          to="/events?type=content_change"
          className={cn('tabular-nums transition-colors hover:text-primary hover:underline', row.changed_24h > 0 && 'text-amber-500')}
        >
          {formatNumber(row.changed_24h)}
        </Link>
      ),
    },
    {
      title: '接口路由',
      key: 'routes',
      align: 'right' as const,
      render: (_: unknown, row: { id: number; routes: number }) =>
        numLink(`/assets?project_id=${row.id}`, row.routes),
    },
    {
      title: '待确认候选',
      key: 'pending',
      align: 'right' as const,
      render: (_: unknown, row: { id: number; pending_candidates: number }) =>
        numLink(`/projects/${row.id}`, row.pending_candidates, row.pending_candidates > 0 ? 'font-medium text-amber-500' : undefined),
    },
    {
      title: '最近发现轮',
      dataIndex: 'last_discovery_at',
      render: (v?: string) => (
        <span className="tabular-nums text-muted-foreground">{formatWhen(v)}</span>
      ),
    },
  ]

  return (
    <Panel
      title="资产组资产分布"
      meta="种子 → 站点 → 巡检 → 接口面"
      action={{ to: '/projects', label: '查看资产组' }}
    >
      <div className="overflow-x-auto">
        <Table
          size="small"
          rowKey="id"
          columns={columns}
          dataSource={rows}
          pagination={false}
          locale={{ emptyText: '暂无资产组' }}
        />
      </div>
    </Panel>
  )
}

/** 技术栈 TOP（自 DashboardPage）：指纹命中分布 */
function TechPanel({ panels }: { panels?: DashboardPanels }) {
  const items: Array<[string, number]> = (panels?.tech_top ?? []).map((t) => [t.name, t.count])
  const hrefs = Object.fromEntries(
    (panels?.tech_top ?? []).map((t) => [t.name, assetDrill(`app=="${t.name}"`)])
  )
  return (
    <Panel title="技术栈 TOP" meta="指纹命中" action={{ to: '/fingerprints', label: '指纹库' }}>
      <Bars items={items} hrefs={hrefs} emptyText="指纹命中后这里会出现技术栈分布。" />
    </Panel>
  )
}

/** 端口分布（自 DashboardPage）：暴露面 */
function PortPanel({ panels }: { panels?: DashboardPanels }) {
  const items: Array<[string, number]> = (panels?.port_top ?? []).map((p) => [`:${p.port}`, p.count])
  const hrefs = Object.fromEntries(
    (panels?.port_top ?? []).map((p) => [`:${p.port}`, assetDrill(`port=="${p.port}"`)])
  )
  return (
    <Panel title="端口分布" meta="暴露面" action={{ to: '/assets', label: '资产列表' }}>
      <Bars items={items} hrefs={hrefs} emptyText="端口扫描后这里会出现端口分布。" />
    </Panel>
  )
}

// ---------------------------------------------------------------------------

export default function AssetHomeView() {
  const overview = useQuery({
    queryKey: ['asset-overview'],
    queryFn: () => assetApi.overview(),
    refetchInterval: 60_000,
  })
  const { data: panelsData } = useQuery({
    queryKey: ['dashboard-panels'],
    queryFn: () => dashboardApi.getPanels(),
  })
  const panels = panelsData?.data

  return (
    <div className="space-y-4">
      <OverviewCards data={overview.data?.data} isLoading={overview.isLoading} isError={overview.isError} />

      <div className="grid gap-4 lg:grid-cols-3">
        <TrendPanel />
        <AssetChangesPanel panels={panels} />
      </div>

      <ProjectBreakdownPanel panels={panels} />

      <CollectionPanel panels={panels} />

      <div className="grid gap-4 lg:grid-cols-3">
        <RecentSitesPanel />
        <TechPanel panels={panels} />
        <PortPanel panels={panels} />
      </div>
    </div>
  )
}

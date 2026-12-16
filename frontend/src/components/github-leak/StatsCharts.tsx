import type { ReactNode } from 'react'
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import type { GitHubLeakStats } from '@/api/githubMonitor'
import { cn } from '@/lib/utils'

/**
 * 监控页图表行：近 30 天新增趋势 + 打分直方。
 * 数据来自 /github-monitor/stats 的可视化扩展（trend/score_buckets）；
 * 两个图共用一行高度，空数据整体不渲染（界面做减法，不留占位框）。
 */
export function StatsCharts({ stats }: { stats?: GitHubLeakStats }) {
  const trend = stats?.trend ?? []
  const buckets = stats?.score_buckets
  const hasBuckets = Array.isArray(buckets) && buckets.some((n) => n > 0)
  if (trend.length === 0 && !hasBuckets) return null

  const bucketLabels = ['<50（含未评分存量）', '50-69', '70-84（默认阈值起）', '85+']
  const bucketColors = ['hsl(var(--muted-foreground))', 'hsl(var(--chart-2))', 'hsl(var(--chart-1))', 'hsl(var(--destructive))']
  const bucketData = bucketLabels.map((label, i) => ({ name: label, count: buckets?.[i] ?? 0 }))

  return (
    <div className="grid gap-3 lg:grid-cols-5">
      <ChartCard title="近 30 天新增" hint="按首次发现日" className="lg:col-span-3">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={trend} margin={{ top: 4, right: 8, bottom: 0, left: -18 }}>
            <defs>
              <linearGradient id="leakTrendFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="hsl(var(--chart-1))" stopOpacity={0.35} />
                <stop offset="100%" stopColor="hsl(var(--chart-1))" stopOpacity={0.02} />
              </linearGradient>
            </defs>
            <CartesianGrid vertical={false} stroke="hsl(var(--border))" strokeDasharray="2 4" />
            <XAxis
              dataKey="day"
              tickFormatter={(d: string) => d.slice(5)}
              tick={{ fontSize: 10, fill: 'hsl(var(--muted-foreground))' }}
              tickLine={false}
              axisLine={false}
              minTickGap={28}
            />
            <YAxis tick={{ fontSize: 10, fill: 'hsl(var(--muted-foreground))' }} tickLine={false} axisLine={false} allowDecimals={false} width={34} />
            <Tooltip
              contentStyle={{ background: 'hsl(var(--popover))', border: '1px solid hsl(var(--border))', borderRadius: 8, fontSize: 12 }}
              labelStyle={{ color: 'hsl(var(--foreground))' }}
            />
            <Area type="monotone" dataKey="count" name="新增命中" stroke="hsl(var(--chart-1))" strokeWidth={1.5} fill="url(#leakTrendFill)" />
          </AreaChart>
        </ResponsiveContainer>
      </ChartCard>
      {hasBuckets && (
        <ChartCard title="打分分布" hint="近 90 天 · 低于阈值只入库不通知" className="lg:col-span-2">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={bucketData} margin={{ top: 4, right: 8, bottom: 0, left: -18 }}>
              <CartesianGrid vertical={false} stroke="hsl(var(--border))" strokeDasharray="2 4" />
              <XAxis dataKey="name" tick={{ fontSize: 10, fill: 'hsl(var(--muted-foreground))' }} tickLine={false} axisLine={false} interval={0} />
              <YAxis tick={{ fontSize: 10, fill: 'hsl(var(--muted-foreground))' }} tickLine={false} axisLine={false} allowDecimals={false} width={34} />
              <Tooltip
                cursor={{ fill: 'hsl(var(--muted))' }}
                contentStyle={{ background: 'hsl(var(--popover))', border: '1px solid hsl(var(--border))', borderRadius: 8, fontSize: 12 }}
                labelStyle={{ color: 'hsl(var(--foreground))' }}
              />
              <Bar dataKey="count" name="命中数" radius={[3, 3, 0, 0]}>
                {bucketData.map((_, i) => (
                  <Cell key={i} fill={bucketColors[i]} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </ChartCard>
      )}
    </div>
  )
}

function ChartCard({ title, hint, className, children }: { title: string; hint?: string; className?: string; children: ReactNode }) {
  return (
    <div className={cn('rounded-xl border border-border bg-card p-3 shadow-sm', className)}>
      <div className="mb-1 flex items-baseline justify-between">
        <span className="text-xs font-medium">{title}</span>
        {hint && <span className="text-[10px] text-muted-foreground">{hint}</span>}
      </div>
      <div className="h-44">{children}</div>
    </div>
  )
}

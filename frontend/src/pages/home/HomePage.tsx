import { Suspense, lazy, useEffect, useState } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { RefreshCw } from 'lucide-react'
import { SegmentedControl } from '@/components/intel'
import { dashboardApi } from '@/api/dashboard'
import { sentinelApi } from '@/api/sentinel'
import { useAuthStore } from '@/store/auth'
import { cn } from '@/lib/utils'

// 统一首页（docs/UI-DESIGN.md §6.1，2026-12-24 合并）：全平台只保留一个首页——
// 顶部跨域「需要处理」条 ＋ 信息收集 / 代码审计 / 威胁情报三个视角（2026-12-25 改名，
// localStorage 键与 ?view= 值不变）；旧 /dashboard、/asset-overview、/sentinel 重定向
// 到对应视角（App.tsx）。

const IntelHomeView = lazy(() => import('@/pages/intel/OverviewPage'))
const AssetHomeView = lazy(() => import('@/pages/home/AssetHomeView'))
const SentinelHomeView = lazy(() => import('@/pages/sentinel/OverviewPage'))

type HomeView = 'vuln' | 'assets' | 'sentinel'

const VIEW_OPTIONS: { value: HomeView; label: string }[] = [
  { value: 'assets', label: '信息收集' },
  { value: 'sentinel', label: '代码审计' },
  { value: 'vuln', label: '威胁情报' },
]

const VIEW_STORAGE_KEY = 'home-view'

// 每个视角的刷新键前缀（invalidateQueries 前缀匹配）：刷新只影响当前视角的数据
const REFRESH_KEYS: Record<HomeView, string[][]> = {
  vuln: [['intel-stats']],
  assets: [
    ['dashboard-stats'],
    ['dashboard-trends'],
    ['dashboard-panels'],
    ['dashboard-recent-assets'],
    ['asset-overview'],
    ['asset-projects'],
  ],
  sentinel: [['sentinel-overview'], ['sentinel-recent-hits']],
}

interface TodoChip {
  label: string
  count: number
  to: string
  danger?: boolean
}

export default function HomePage() {
  const location = useLocation()
  const queryClient = useQueryClient()
  const { user } = useAuthStore()
  const role = user?.role ?? 'viewer'

  // 初值：?view=（重定向带来）> 上次选择 > 默认漏洞（P01 是产品主口径）
  const [view, setView] = useState<HomeView>(() => {
    const param = new URLSearchParams(location.search).get('view')
    if (param === 'assets' || param === 'sentinel' || param === 'vuln') return param
    const saved = localStorage.getItem(VIEW_STORAGE_KEY)
    return saved === 'assets' || saved === 'sentinel' ? saved : 'vuln'
  })

  useEffect(() => {
    localStorage.setItem(VIEW_STORAGE_KEY, view)
  }, [view])

  // —— 需要处理（§6.1）：跨域待办汇总，各域的待办不埋在各自页面最底下 ——
  // dashboard-stats 与资产视角共用缓存；离线节点是管理员页面，非管理员不提示。
  const stats = useQuery({
    queryKey: ['dashboard-stats'],
    queryFn: () => dashboardApi.getStats(),
    staleTime: 30_000,
  })
  const sentinel = useQuery({
    queryKey: ['sentinel-overview'],
    queryFn: sentinelApi.overview,
    staleTime: 30_000,
    refetchInterval: 60_000,
  })

  const running = stats.data?.data?.tasks?.running ?? 0
  const openVulns = stats.data?.data?.vulnerabilities?.open ?? 0
  const offlineNodes = stats.data?.data?.nodes?.offline ?? 0
  const pendingCommits = sentinel.data?.pending_commits ?? 0

  const todos: TodoChip[] = []
  if (running > 0) todos.push({ label: '运行中任务', count: running, to: '/tasks' })
  if (openVulns > 0)
    todos.push({ label: '待修复漏洞', count: openVulns, to: '/vulnerabilities', danger: true })
  if (role === 'admin' && offlineNodes > 0)
    todos.push({ label: '离线节点', count: offlineNodes, to: '/nodes', danger: true })
  if (pendingCommits > 0)
    todos.push({ label: '待判定提交', count: pendingCommits, to: '/sentinel/commits' })

  const todoPending = stats.isPending || sentinel.isPending
  const todoError = stats.isError || sentinel.isError

  const refresh = () => {
    for (const key of REFRESH_KEYS[view]) queryClient.invalidateQueries({ queryKey: key })
  }

  return (
    <div className="space-y-3">
      {/* 标题行：标题 ＋ 视角切换 ＋ 刷新（§6.1 页面骨架） */}
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-ink-1">总览</h1>
          <p className="mt-1 text-xs text-ink-5">信息收集、代码审计与威胁情报的统一态势 · 记住上次视角</p>
        </div>
        <div className="flex items-center gap-2">
          <SegmentedControl
            ariaLabel="首页视角"
            value={view}
            onChange={setView}
            options={VIEW_OPTIONS}
          />
          <button
            type="button"
            onClick={refresh}
            className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-ctl border border-line bg-s1 px-3 text-xs text-ink-3 transition-colors hover:bg-s2"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            刷新
          </button>
        </div>
      </header>

      {/* 需要处理：置顶一条跨域待办；失败必须显式告警，不能让「挂了」看起来像「没有」 */}
      <section aria-label="需要处理" className="rounded-card border border-line bg-s2 px-4 py-2.5">
        {todoError ? (
          <p className="flex items-center gap-2 text-xs text-ink-4">
            待办加载失败，数字不可信。
            <button
              type="button"
              onClick={() => {
                stats.refetch()
                sentinel.refetch()
              }}
              className="inline-flex h-6 items-center gap-1 rounded-ctl border border-line bg-s1 px-2 text-ink-3 transition-colors hover:bg-s3"
            >
              <RefreshCw className="h-3 w-3" />
              重试
            </button>
          </p>
        ) : todoPending ? (
          <div className="h-5 w-48 animate-pulse rounded bg-s4 motion-reduce:animate-none" />
        ) : todos.length === 0 ? (
          <p className="text-xs text-ink-5">目前没有需要立即处理的事项。</p>
        ) : (
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-medium text-ink-4">需要处理</span>
            {todos.map((todo) => (
              <Link
                key={todo.label}
                to={todo.to}
                className="inline-flex h-7 items-center gap-1.5 rounded-chip border border-line bg-s1 px-2.5 text-xs text-ink-3 transition-colors hover:bg-s3 hover:text-ink-1"
              >
                {todo.label}
                <span
                  className={cn(
                    'font-semibold tabular-nums',
                    todo.danger ? 'text-sev-high' : 'text-ink-1'
                  )}
                >
                  {todo.count}
                </span>
              </Link>
            ))}
          </div>
        )}
      </section>

      {/* 三视角内容：路由级分包保持粒度，切视角才加载对应 chunk */}
      <Suspense
        fallback={<div className="h-64 animate-pulse rounded-card bg-s4 motion-reduce:animate-none" />}
      >
        {view === 'vuln' ? (
          <IntelHomeView />
        ) : view === 'assets' ? (
          <AssetHomeView />
        ) : (
          <SentinelHomeView />
        )}
      </Suspense>
    </div>
  )
}

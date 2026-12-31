/**
 * 4zreark - 资产侦察与漏洞管理平台
 * 作者: c1ayoo
 */

import { lazy, useEffect, useState } from 'react'
import { Routes, Route, Navigate, useLocation } from 'react-router-dom'
import { ConfirmProvider } from '@/components/common/confirm-provider'
import RoleRoute from '@/components/common/RoleRoute'
import { ROLE_ALL, ROLE_ADMIN, ROLE_OPS } from '@/components/layout/nav'
import { useAuthStore } from '@/store/auth'
import { authApi } from '@/api/auth'
import MainLayout from '@/layouts/MainLayout'
import AuthLayout from '@/layouts/AuthLayout'
import { ErrorBoundary } from '@/components/ErrorBoundary'
import NotFoundPage from '@/pages/NotFoundPage'

// 路由级分包：每个页面独立 chunk，首屏只加载登录/布局与当前路由。
const LoginPage = lazy(() => import('@/pages/auth/LoginPage'))
const SetupPage = lazy(() => import('@/pages/auth/SetupPage'))
// 统一首页（UI-DESIGN §6.1，2026-12-24 合并）：漏洞/资产/代码审计三视角 ＋ 需要处理条；
// 旧 /dashboard、/asset-overview、/sentinel 重定向到对应视角（下方路由表）。
const HomePage = lazy(() => import('@/pages/home/HomePage'))
const TasksPage = lazy(() => import('@/pages/tasks/TasksPage'))
const TaskDetailPage = lazy(() => import('@/pages/tasks/TaskDetailPage'))
const TaskCreatePage = lazy(() => import('@/pages/tasks/TaskCreatePage'))
const TaskLogsPage = lazy(() => import('@/pages/tasks/TaskLogsPage'))
// 导出中心（借鉴 ScopeSentry 的异步导出任务思路，独立实现）：任务/资产工作簿后台构建、下载与清理。
const ExportCenterPage = lazy(() => import('@/pages/exports/ExportCenterPage'))
// 敏感规则运营：规则 CRUD/启停、命中统计与原文回看。
const SensitiveRulesPage = lazy(() => import('@/pages/sensitive/SensitiveRulesPage'))
const VulnerabilitiesPage = lazy(() => import('@/pages/vulnerabilities/VulnerabilitiesPage'))
const VulnerabilityDetailPage = lazy(() => import('@/pages/vulnerabilities/VulnerabilityDetailPage'))
const POCsPage = lazy(() => import('@/pages/pocs/POCsPage'))
const ToolkitPage = lazy(() => import('@/pages/tools/ToolkitPage'))
const GitHubLeakMonitorPage = lazy(() => import('@/pages/github-leak/GitHubLeakMonitorPage'))
const NodesPage = lazy(() => import('@/pages/nodes/NodesPage'))
const UsersPage = lazy(() => import('@/pages/users/UsersPage'))
const SettingsPage = lazy(() => import('@/pages/settings/SettingsPage'))
// 个人设置（外观/资料/密码）：从头像菜单进，不占侧栏（UI-DESIGN §6.5）
const AccountPage = lazy(() => import('@/pages/account/AccountPage'))
const SentinelHighRiskFindingsPage = lazy(() => import('@/pages/sentinel/HighRiskFindingsPage'))
const SentinelReposPage = lazy(() => import('@/pages/sentinel/ReposPage'))
const SentinelCommitsPage = lazy(() => import('@/pages/sentinel/audit/CommitsPage'))
const SentinelCommitDetailPage = lazy(() => import('@/pages/sentinel/CommitDetailPage'))
// 审计任务工作区（仓级 AI 审计，UI-DESIGN §6.25）：会话列表 + 详情双栏工作台
const SentinelAuditSessionsPage = lazy(() => import('@/pages/sentinel/audit/AuditSessionsPage'))
const SentinelAuditSessionDetailPage = lazy(() => import('@/pages/sentinel/audit/AuditSessionDetailPage'))
const QueuePage = lazy(() => import('@/pages/queue/QueuePage'))
// P1 新页（UI-DESIGN §6.6–§6.8）：策略 / 巡航（原「计划与调度」，2026-12-28 改称）挂信息收集
// 「调度」工作区，MCP 中心挂系统「接入」工作区。
const PolicyPage = lazy(() => import('@/pages/policies/PolicyPage'))
const PlanningPage = lazy(() => import('@/pages/planning/PlanningPage'))
const McpCenterPage = lazy(() => import('@/pages/mcp/McpCenterPage'))
const TopologyPage = lazy(() => import('@/pages/topology/TopologyPage'))
const ProjectsPage = lazy(() => import('@/pages/projects/ProjectsPage'))
const ProjectDetailPage = lazy(() => import('@/pages/projects/ProjectDetailPage'))
const AssetsPage = lazy(() => import('@/pages/assets/AssetsPage'))
const FingerprintScorePage = lazy(() => import('@/pages/assets/FingerprintScorePage'))
// 采集目标页（UI-DESIGN §6.24，2026-12-28）：种子 / 企业候选 / 发现候选合并表 ＋ 原 /enterprise 四页签，
// 挂信息收集「采集」工作区；旧地址 /seeds /enterprise /digital-assets /local-documents 下方重定向
const CollectionPage = lazy(() => import('@/pages/collection/CollectionPage'))
const AssetDetailPage = lazy(() => import('@/pages/assets/AssetDetailPage'))
// 首页「漏洞」视角由 HomePage 直接懒加载（pages/intel/OverviewPage），不再单独占路由
const IntelListPage = lazy(() => import('@/pages/intel/IntelListPage'))
const IntelDetailPage = lazy(() => import('@/pages/intel/IntelDetailPage'))
const WatchPage = lazy(() => import('@/pages/watch/WatchPage'))
const EventsPage = lazy(() => import('@/pages/events/EventsPage'))
const RelationsPage = lazy(() => import('@/pages/relations/RelationsPage'))
const VerificationsPage = lazy(() => import('@/pages/verifications/VerificationsPage'))
const FingerprintsPage = lazy(() => import('@/pages/fingerprints/FingerprintsPage'))
const AuditPage = lazy(() => import('@/pages/audit/AuditPage'))
const SourcesPage = lazy(() => import('@/pages/sources/SourcesPage'))
const DictionariesPage = lazy(() => import('@/pages/dictionaries/DictionariesPage'))
const WorkshopFingerprintsPage = lazy(() => import('@/pages/workshop/FingerprintPublishPage'))
const WorkshopPocPublishPage = lazy(() => import('@/pages/workshop/PocPublishPage'))
const WorkshopDictPublishPage = lazy(() => import('@/pages/workshop/DictPublishPage'))
const WorkshopIntelConvertPage = lazy(() => import('@/pages/workshop/IntelConvertPage'))
const WorkshopConfigPage = lazy(() => import('@/pages/workshop/PublishConfigPage'))
const WorkshopRepoPage = lazy(() => import('@/pages/workshop/TemplateRepoPage'))
// 对话独立模块（侧栏第 2 项，紧跟总览）：会话号进 URL（/chat/:id），刷新不丢
const ChatPage = lazy(() => import('@/pages/chat/ChatPage'))
// CommitSentinel 工作台：代码审计页，共用主布局侧栏（AI 对话已退役为 /chat）
const SentinelSkillsPage = lazy(() => import('@/pages/sentinel/skills/SkillsPage'))

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { isAuthenticated } = useAuthStore()

  if (!isAuthenticated) {
    return <Navigate to="/login" replace />
  }

  return <>{children}</>
}

/** 保留原 query 的旧地址重定向：/cruise 改道 /planning，原 ?tab=cruise|inspect|batches
    三页签值由规划页同名承接（UI-DESIGN §4 / §6.7）；页级归并的旧地址可复用——
    2026-12-28 起 /seeds、/digital-assets、/local-documents 也走这里（§6.24），
    /seeds?project_id=N 的深链筛选不丢。
    to 自带 query 时（如 /collection?tab=targets）按键合并而不是字符串拼接：直接拼会得到
    /collection?tab=targets?project_id=5 两个问号，tab 值带上后半截成了非法值、project_id 也丢；
    同名键以 to 为准（目标页签是旧地址的指定去向，旧地址的 ?tab= 对新页没有意义）。 */
function mergeRedirectSearch(to: string, search: string): string {
  const [path, toSearch = ''] = to.split('?')
  const params = new URLSearchParams(search)
  for (const [k, v] of new URLSearchParams(toSearch)) params.set(k, v)
  const merged = params.toString()
  return merged ? `${path}?${merged}` : path
}

function QueryRedirect({ to }: { to: string }) {
  const location = useLocation()
  return <Navigate to={mergeRedirectSearch(to, location.search)} replace />
}

/** /enterprise → /collection 的旧地址重定向（UI-DESIGN §6.24）：原 ?tab= 四个值映射到采集目标页
    的页签名（identity→enterprise，其余同名；非法或缺省→enterprise），其余 query（?project_id= 等）
    原样保留。不能用 QueryRedirect 直接拼——那会得到 ?tab=enterprise&tab=digital 两个 tab，
    页面取首个就永远落在企业页签。 */
function LegacyEnterpriseRedirect() {
  const location = useLocation()
  const params = new URLSearchParams(location.search)
  const legacyTab = params.get('tab')
  params.delete('tab')
  const tab =
    legacyTab === 'digital' || legacyTab === 'docs' || legacyTab === 'icp' ? legacyTab : 'enterprise'
  params.set('tab', tab)
  const search = params.toString()
  return <Navigate to={`/collection${search ? `?${search}` : ''}`} replace />
}

/** /sentinel/chat 旧地址分流（QueryRedirect 模式）：?tab=skills 是原「技能库」页内页签的
    深链，改道代码审计「技能库」工作区 /sentinel/skills；其余（对话本体）重定向到独立
    模块落地页 /chat，query 不保留——/chat 没有 tab 语义。 */
function SentinelChatRedirect() {
  const location = useLocation()
  const tab = new URLSearchParams(location.search).get('tab')
  return <Navigate to={tab === 'skills' ? '/sentinel/skills' : '/chat'} replace />
}

/**
 * 首次部署引导：系统还没有任何账号时，把所有访问引导到初始化页；
 * 已有账号后再访问 /setup 会被送回登录页（后端同样会拒绝再次初始化）。
 */
function BootstrapGate({ children }: { children: React.ReactNode }) {
  const location = useLocation()
  const [state, setState] = useState<'loading' | 'bootstrap' | 'ready'>('loading')

  useEffect(() => {
    let alive = true
    authApi
      .bootstrapStatus()
      .then((res) => {
        if (alive) setState(res.data?.needs_bootstrap ? 'bootstrap' : 'ready')
      })
      // 状态接口不可用时退回正常流程，避免整站白屏。
      .catch(() => {
        if (alive) setState('ready')
      })
    return () => {
      alive = false
    }
  }, [])

  if (state === 'loading') {
    return (
      <div className="flex min-h-screen items-center justify-center text-sm text-muted-foreground">
        正在检查系统状态…
      </div>
    )
  }

  if (state === 'bootstrap') {
    if (location.pathname !== '/setup') {
      return <Navigate to="/setup" replace />
    }
    return <>{children}</>
  }

  if (location.pathname === '/setup') {
    return <Navigate to="/login" replace />
  }
  return <>{children}</>
}

function App() {
  return (
    <>
      <ErrorBoundary>
        {/* 全局确认框：替代浏览器原生 confirm()，样式与站内一致 */}
        <ConfirmProvider>
        <BootstrapGate>
        <Routes>
            {/* Auth routes */}
            <Route element={<AuthLayout />}>
              <Route path="/login" element={<LoginPage />} />
              <Route path="/setup" element={<SetupPage />} />
            </Route>

            {/* 旧 demo 地址保留，重定向到新入口（已接入真实接口，需登录） */}

            {/* Protected routes */}
            <Route
              element={
                <ProtectedRoute>
                  <MainLayout />
                </ProtectedRoute>
              }
            >
              {/* 统一首页（UI-DESIGN §6.1）：信息收集/代码审计/威胁情报三视角 ＋ 需要处理条 */}
              <Route path="/" element={<RoleRoute roles={ROLE_ALL}><HomePage /></RoleRoute>} />
              {/* 旧仪表盘地址保留跳转，通知 / MCP / 收藏里的深链不断 */}
              <Route path="/dashboard" element={<Navigate to="/?view=assets" replace />} />
              <Route path="/asset-overview" element={<Navigate to="/?view=assets" replace />} />

              {/* —— 角色档 ALL（登录即可）：信息收集·项目/资产页签，代码审计·提交/发现，威胁情报全部 —— */}
              <Route path="/projects" element={<RoleRoute roles={ROLE_ALL}><ProjectsPage /></RoleRoute>} />
              <Route path="/projects/:id" element={<RoleRoute roles={ROLE_ALL}><ProjectDetailPage /></RoleRoute>} />
              <Route path="/assets" element={<RoleRoute roles={ROLE_ALL}><AssetsPage /></RoleRoute>} />
              <Route path="/assets/:id" element={<RoleRoute roles={ROLE_ALL}><AssetDetailPage /></RoleRoute>} />
              <Route path="/assets/fingerprint-scores" element={<RoleRoute roles={ROLE_ALL}><FingerprintScorePage /></RoleRoute>} />
              <Route path="/topology" element={<RoleRoute roles={ROLE_ALL}><TopologyPage /></RoleRoute>} />
              <Route path="/relations" element={<RoleRoute roles={ROLE_ALL}><RelationsPage /></RoleRoute>} />
              <Route path="/events" element={<RoleRoute roles={ROLE_ALL}><EventsPage /></RoleRoute>} />
              <Route path="/verifications" element={<RoleRoute roles={ROLE_ALL}><VerificationsPage /></RoleRoute>} />
              {/* 采集目标页（UI-DESIGN §6.24）：ROLE_ALL 承接原 /seeds 的档位，企业等四页签在页内按角色过滤 */}
              <Route path="/collection" element={<RoleRoute roles={ROLE_ALL}><CollectionPage /></RoleRoute>} />
              {/* 种子页并入采集目标页：旧地址重定向，?project_id= 深链筛选保留 */}
              <Route path="/seeds" element={<QueryRedirect to="/collection?tab=targets" />} />
              {/* 威胁情报（所有角色登录即可用，§10 已定决策 4） */}
              <Route path="/intel" element={<RoleRoute roles={ROLE_ALL}><IntelListPage /></RoleRoute>} />
              <Route path="/intel/:vpId" element={<RoleRoute roles={ROLE_ALL}><IntelDetailPage /></RoleRoute>} />
              <Route path="/watch" element={<RoleRoute roles={ROLE_ALL}><WatchPage /></RoleRoute>} />
              {/* 对话独立模块（侧栏第 2 项，紧跟总览，所有角色登录即可用）：会话号进 URL，刷新不丢 */}
              <Route path="/chat" element={<RoleRoute roles={ROLE_ALL}><ChatPage /></RoleRoute>} />
              <Route path="/chat/:id" element={<RoleRoute roles={ROLE_ALL}><ChatPage /></RoleRoute>} />
              <Route path="/pocs" element={<RoleRoute roles={ROLE_ALL}><POCsPage /></RoleRoute>} />
              <Route path="/exports" element={<RoleRoute roles={ROLE_OPS}><ExportCenterPage /></RoleRoute>} />
              <Route path="/sensitive-rules" element={<RoleRoute roles={ROLE_OPS}><SensitiveRulesPage /></RoleRoute>} />
              {/* 代码审计·提交/发现（原分析结果/分析产物并入：ALL） */}
              <Route path="/sentinel/commits" element={<RoleRoute roles={ROLE_ALL}><SentinelCommitsPage /></RoleRoute>} />
              <Route path="/sentinel/commits/:id" element={<RoleRoute roles={ROLE_ALL}><SentinelCommitDetailPage /></RoleRoute>} />
              <Route path="/sentinel/high-risk" element={<RoleRoute roles={ROLE_ALL}><SentinelHighRiskFindingsPage /></RoleRoute>} />
              {/* 代码审计·审计任务（仓级 AI 审计）：会话列表 + 详情工作台（ALL 可见，写操作后端 sentinel:write 兜底） */}
              <Route path="/sentinel/audit" element={<RoleRoute roles={ROLE_ALL}><SentinelAuditSessionsPage /></RoleRoute>} />
              <Route path="/sentinel/audit/:id" element={<RoleRoute roles={ROLE_ALL}><SentinelAuditSessionDetailPage /></RoleRoute>} />
              {/* 原分析结果/分析产物并入提交列表与发现页：旧深链重定向 */}
              <Route path="/sentinel/audit/results" element={<Navigate to="/sentinel/commits" replace />} />
              <Route path="/sentinel/audit/artifacts" element={<Navigate to="/sentinel/high-risk?tab=artifacts" replace />} />
              {/* 通知中心并入 /watch「通知中心」页签：旧 /notify 深链重定向 */}
              <Route path="/notify" element={<Navigate to="/watch?tab=center" replace />} />

              {/* —— 角色档 OPS（admin/operator）：信息收集·调度/发现/配置页签，代码审计·仓库/AI 对话 ——
                  企业 / 数字资产 / 本地文档 / 备案查询自 2026-12-28 起是 ROLE_ALL 的 /collection 内按角色过滤的页签 —— */}
              <Route path="/tasks" element={<RoleRoute roles={ROLE_OPS}><TasksPage /></RoleRoute>} />
              <Route path="/tasks/new" element={<RoleRoute roles={ROLE_OPS}><TaskCreatePage /></RoleRoute>} />
              <Route path="/tasks/:id" element={<RoleRoute roles={ROLE_OPS}><TaskDetailPage /></RoleRoute>} />
              <Route path="/tasklogs" element={<RoleRoute roles={ROLE_OPS}><TaskLogsPage /></RoleRoute>} />
              {/* 策略 / 巡航（UI-DESIGN §6.6 / §6.7）：挂信息收集「调度」工作区 */}
              <Route path="/policies" element={<RoleRoute roles={ROLE_OPS}><PolicyPage /></RoleRoute>} />
              <Route path="/planning" element={<RoleRoute roles={ROLE_OPS}><PlanningPage /></RoleRoute>} />
              {/* 自动巡航并入巡航页（原「计划与调度」）：旧深链重定向，?tab= 原样保留 */}
              <Route path="/cruise" element={<QueryRedirect to="/planning" />} />
              {/* 原任务批次列表随 /cruise 改道巡航页「计划批次」页签；接管探测并入工具箱「接管」页签：旧深链重定向 */}
              <Route path="/runs" element={<Navigate to="/planning?tab=batches" replace />} />
              <Route path="/takeover" element={<Navigate to="/tools?tab=takeover" replace />} />
              <Route path="/vulnerabilities" element={<RoleRoute roles={ROLE_OPS}><VulnerabilitiesPage /></RoleRoute>} />
              <Route path="/vulnerabilities/:id" element={<RoleRoute roles={ROLE_OPS}><VulnerabilityDetailPage /></RoleRoute>} />
              <Route path="/github-leaks" element={<RoleRoute roles={ROLE_OPS}><GitHubLeakMonitorPage /></RoleRoute>} />
              {/* 企业测绘整页并入采集目标页（UI-DESIGN §6.24 / §6.16）：旧地址重定向并保留原 query，
                  /enterprise 的 ?tab= 值由 LegacyEnterpriseRedirect 映射到新页签名 */}
              <Route path="/digital-assets" element={<QueryRedirect to="/collection?tab=digital" />} />
              <Route path="/enterprise" element={<LegacyEnterpriseRedirect />} />
              <Route path="/local-documents" element={<QueryRedirect to="/collection?tab=docs" />} />
              <Route path="/fingerprints" element={<RoleRoute roles={ROLE_OPS}><FingerprintsPage /></RoleRoute>} />
              <Route path="/dictionaries" element={<RoleRoute roles={ROLE_OPS}><DictionariesPage /></RoleRoute>} />
              {/* 模板工坊（2026-12-30）：三个对外发布＋学习审批＋发布配置 */}
              {/* 工作区落地路径没有独立页面：进来落第一个成员页 */}
              <Route path="/workshop" element={<Navigate to="/workshop/fingerprints" replace />} />
              <Route path="/workshop/fingerprints" element={<RoleRoute roles={ROLE_OPS}><WorkshopFingerprintsPage /></RoleRoute>} />
              <Route path="/workshop/pocs" element={<RoleRoute roles={ROLE_OPS}><WorkshopPocPublishPage /></RoleRoute>} />
              <Route path="/workshop/dicts" element={<RoleRoute roles={ROLE_OPS}><WorkshopDictPublishPage /></RoleRoute>} />
              <Route path="/workshop/intel" element={<RoleRoute roles={ROLE_OPS}><WorkshopIntelConvertPage /></RoleRoute>} />
              <Route path="/workshop/config" element={<RoleRoute roles={ROLE_ADMIN}><WorkshopConfigPage /></RoleRoute>} />
              <Route path="/workshop/repo" element={<RoleRoute roles={ROLE_OPS}><WorkshopRepoPage /></RoleRoute>} />
              <Route path="/sources" element={<RoleRoute roles={ROLE_OPS}><SourcesPage /></RoleRoute>} />
              {/* CommitSentinel 工作台：数据来自 /api/sentinel/*，必须登录（JWT）；仓库/技能库为 OPS。
                  「AI 对话」退役为独立模块 /chat：旧 /sentinel/chat 重定向（?tab=skills 分流技能库） */}
              <Route path="/sentinel/repos" element={<RoleRoute roles={ROLE_OPS}><SentinelReposPage /></RoleRoute>} />
              <Route path="/sentinel/chat" element={<SentinelChatRedirect />} />
              <Route path="/sentinel/skills" element={<RoleRoute roles={ROLE_OPS}><SentinelSkillsPage /></RoleRoute>} />
              {/* 原分析任务并入仓库工作区：旧深链重定向 */}
              <Route path="/sentinel/audit/tasks" element={<Navigate to="/sentinel/audit" replace />} />

              {/* —— 角色档 ADMIN：系统模块全部 —— */}
              <Route path="/nodes" element={<RoleRoute roles={ROLE_ADMIN}><NodesPage /></RoleRoute>} />
              <Route path="/queue" element={<RoleRoute roles={ROLE_ADMIN}><QueuePage /></RoleRoute>} />
              <Route path="/tools" element={<RoleRoute roles={ROLE_ADMIN}><ToolkitPage /></RoleRoute>} />
              {/* 插件管理并入工具箱：旧深链重定向 */}
              <Route path="/plugins" element={<Navigate to="/tools" replace />} />
              <Route path="/settings" element={<RoleRoute roles={ROLE_ADMIN}><SettingsPage /></RoleRoute>} />
              <Route path="/users" element={<RoleRoute roles={ROLE_ADMIN}><UsersPage /></RoleRoute>} />
              <Route path="/audit" element={<RoleRoute roles={ROLE_ADMIN}><AuditPage /></RoleRoute>} />
              {/* MCP 中心（UI-DESIGN §6.8）：挂系统「接入」工作区 */}
              <Route path="/mcp" element={<RoleRoute roles={ROLE_ADMIN}><McpCenterPage /></RoleRoute>} />
              {/* 原始漏洞情报记录并入统一情报列表（管理员页内切换 raw）：旧深链重定向 */}
              <Route path="/vuln-intel" element={<Navigate to="/intel?tab=raw" replace />} />

              {/* —— 个人设置：外观/资料/密码，所有角色，从头像菜单进（不占侧栏） —— */}
              <Route path="/account" element={<RoleRoute roles={ROLE_ALL}><AccountPage /></RoleRoute>} />

              {/* 哨兵总览并入统一首页「代码审计」视角；/sentinel/* 子路由不受影响 */}
              <Route path="/sentinel" element={<Navigate to="/?view=sentinel" replace />} />
              {/* 兜底：未知地址给出说明与回总览的出口（此前是一片空白） */}
              <Route path="*" element={<NotFoundPage />} />
            </Route>
        </Routes>
        </BootstrapGate>
        </ConfirmProvider>
      </ErrorBoundary>
    </>
  )
}

export default App

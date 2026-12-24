import {
  Activity,
  Bell,
  BookOpen,
  Briefcase,
  Building2,
  Calendar,
  ClipboardCheck,
  Database,
  FileCode,
  FileText,
  Fingerprint,
  Flame,
  Gauge,
  GitBranch,
  GitCommitHorizontal,
  HardDrive,
  History,
  Layers,
  LayoutGrid,
  ListChecks,
  ListTodo,
  MessagesSquare,
  Network,
  Package,
  Puzzle,
  Rss,
  ScrollText,
  Server,
  Settings,
  Share2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Smartphone,
  Sparkles,
  Sprout,
  Users,
  Wrench,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'

// 域级导航模型（docs/UI-DESIGN.md §3，2026-12-24 修订）：页头 Tab 选域，
// 侧栏只渲染当前域的分组——45 项平铺侧栏收敛为每域最多 19 项。
// 角色过滤沿用基座三档（ALL / OPS / ADMIN）。

export type DomainId = 'overview' | 'recon' | 'vuln' | 'system'

export interface NavItem {
  path: string
  icon: LucideIcon
  label: string
  roles?: string[]
}

export interface NavGroup {
  id: string
  label: string
  domain: DomainId
  items: NavItem[]
}

export interface NavDomain {
  id: DomainId
  label: string
  /** 域落地页（页头 Tab 点击跳转） */
  path: string
}

const ALL = ['admin', 'operator', 'user', 'viewer']
const OPS = ['admin', 'operator']
const ADMIN = ['admin']

// 页头四域（§3）：总览 / 信息收集 / 漏洞 / 系统。代码审计哨兵归入「漏洞」域：
// 哨兵产物最终回流情报实体，是自产情报的上游，对用户是一条漏洞链路。
export const NAV_DOMAINS: NavDomain[] = [
  { id: 'overview', label: '总览', path: '/' },
  { id: 'recon', label: '信息收集', path: '/projects' },
  { id: 'vuln', label: '漏洞', path: '/intel' },
  { id: 'system', label: '系统', path: '/settings' },
]

export const NAV_GROUPS: NavGroup[] = [
  // 总览域：统一首页（三视角）之外的常用直达入口
  {
    id: 'quick',
    label: '快捷入口',
    domain: 'overview',
    items: [
      { path: '/', icon: LayoutGrid, label: '总览', roles: ALL },
      { path: '/intel', icon: Shield, label: '漏洞情报', roles: ALL },
      { path: '/assets', icon: Database, label: '资产探索', roles: ALL },
      { path: '/sentinel/high-risk', icon: Flame, label: '高危发现', roles: ALL },
      { path: '/tasks', icon: ListTodo, label: '任务管理', roles: OPS },
      { path: '/settings', icon: Settings, label: '系统设置', roles: ADMIN },
    ],
  },
  // 信息收集域
  {
    id: 'start',
    label: '起点',
    domain: 'recon',
    items: [
      { path: '/projects', icon: Briefcase, label: '项目管理', roles: ALL },
      { path: '/seeds', icon: Sprout, label: '种子', roles: ALL },
    ],
  },
  {
    id: 'assets',
    label: '资产',
    domain: 'recon',
    items: [
      { path: '/assets', icon: Database, label: '资产探索', roles: ALL },
      { path: '/topology', icon: Network, label: '资产星图', roles: ALL },
      { path: '/relations', icon: Share2, label: '关系图谱', roles: OPS },
      { path: '/assets/fingerprint-scores', icon: Gauge, label: '指纹评分', roles: ALL },
      { path: '/events', icon: History, label: '变更时间线', roles: ALL },
    ],
  },
  {
    id: 'tasks',
    label: '任务',
    domain: 'recon',
    items: [
      { path: '/tasks', icon: ListTodo, label: '任务管理', roles: OPS },
      { path: '/cruise', icon: Calendar, label: '自动巡航', roles: OPS },
      { path: '/takeover', icon: ShieldOff, label: '接管检测', roles: OPS },
      { path: '/runs', icon: Activity, label: '执行记录', roles: OPS },
      { path: '/tasklogs', icon: ScrollText, label: '任务日志', roles: OPS },
    ],
  },
  {
    id: 'footprint',
    label: '数字足迹',
    domain: 'recon',
    items: [
      { path: '/digital-assets', icon: Smartphone, label: '数字资产', roles: OPS },
      { path: '/enterprise', icon: Building2, label: '企业身份', roles: OPS },
      { path: '/local-documents', icon: FileText, label: '本地文档', roles: OPS },
      { path: '/github-leaks', icon: ShieldAlert, label: '敏感信息监控', roles: OPS },
    ],
  },
  {
    id: 'lib',
    label: '规则库',
    domain: 'recon',
    items: [
      { path: '/fingerprints', icon: Fingerprint, label: '指纹库', roles: OPS },
      { path: '/dictionaries', icon: BookOpen, label: '字典', roles: OPS },
      { path: '/sources', icon: Server, label: '数据源', roles: OPS },
    ],
  },
  // 漏洞域
  {
    id: 'intel',
    label: '情报',
    domain: 'vuln',
    items: [
      { path: '/intel', icon: Shield, label: '漏洞情报', roles: ALL },
      // 旧 /vuln-intel 源记录视图改名「原始情报」，与统一实体口径区分（UI-DESIGN §6.2）
      { path: '/vuln-intel', icon: Rss, label: '原始情报', roles: OPS },
      { path: '/watch', icon: Bell, label: '通知与订阅', roles: ALL },
      { path: '/notify', icon: Bell, label: '通知管理', roles: ADMIN },
    ],
  },
  {
    id: 'codeaudit',
    label: '代码审计',
    domain: 'vuln',
    items: [
      // 哨兵总览已并入统一首页「代码审计」视角，这里直接落工作列表
      { path: '/sentinel/high-risk', icon: Flame, label: '高危发现', roles: ALL },
      { path: '/sentinel/repos', icon: GitBranch, label: '仓库', roles: OPS },
      { path: '/sentinel/commits', icon: GitCommitHorizontal, label: '提交', roles: ALL },
      { path: '/sentinel/audit/tasks', icon: ListChecks, label: '分析任务', roles: ALL },
      { path: '/sentinel/audit/results', icon: ClipboardCheck, label: '分析结果', roles: ALL },
      { path: '/sentinel/audit/artifacts', icon: Package, label: '分析产物', roles: ALL },
      { path: '/sentinel/skills', icon: Sparkles, label: '技能库', roles: ALL },
      { path: '/sentinel/chat', icon: MessagesSquare, label: 'AI 对话', roles: ALL },
    ],
  },
  {
    id: 'vulnops',
    label: '漏洞与验证',
    domain: 'vuln',
    items: [
      { path: '/vulnerabilities', icon: Shield, label: '漏洞管理', roles: OPS },
      { path: '/pocs', icon: FileCode, label: 'POC/模板库', roles: OPS },
      { path: '/verifications', icon: ShieldCheck, label: '验证状态', roles: ALL },
    ],
  },
  // 系统域
  {
    id: 'runtime',
    label: '运行',
    domain: 'system',
    items: [
      { path: '/nodes', icon: HardDrive, label: '节点管理', roles: ADMIN },
      { path: '/queue', icon: Layers, label: '任务队列', roles: ADMIN },
      { path: '/tools', icon: Wrench, label: '工具箱', roles: ADMIN },
      { path: '/plugins', icon: Puzzle, label: '插件管理', roles: ADMIN },
    ],
  },
  {
    id: 'admin',
    label: '安全与设置',
    domain: 'system',
    items: [
      { path: '/settings', icon: Settings, label: '系统设置', roles: ADMIN },
      { path: '/users', icon: Users, label: '用户管理', roles: ADMIN },
      { path: '/audit', icon: ScrollText, label: '审计日志', roles: ADMIN },
    ],
  },
]

/** 子路径（/assets/fingerprint-scores）优先于父路径（/assets）；「/」只做全等匹配 */
export function navPathMatches(pathname: string, path: string): boolean {
  return pathname === path || (path !== '/' && pathname.startsWith(`${path}/`))
}

/** 按角色过滤后的分组（条目过滤后空组丢弃） */
export function visibleGroups(role: string): NavGroup[] {
  return NAV_GROUPS.map((group) => ({
    ...group,
    items: group.items.filter((item) => !item.roles || item.roles.includes(role)),
  })).filter((group) => group.items.length > 0)
}

/** 该域在当前角色下是否有可见内容（页头 Tab 隐藏用，如非管理员的「系统」） */
export function domainHasContent(domain: DomainId, role: string): boolean {
  return visibleGroups(role).some((group) => group.domain === domain)
}

/** 路径 → 域（最长前缀优先；不做角色过滤，保证同一路径在任何角色下归同一域）。未匹配归总览。 */
export function domainForPath(pathname: string): DomainId {
  let best: { length: number; domain: DomainId } | undefined
  for (const group of NAV_GROUPS) {
    for (const item of group.items) {
      if (!navPathMatches(pathname, item.path)) continue
      if (!best || item.path.length > best.length) best = { length: item.path.length, domain: group.domain }
    }
  }
  return best?.domain ?? 'overview'
}

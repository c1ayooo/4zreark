import { Briefcase, Flame, LayoutGrid, Settings, Shield } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'

// 导航模型（docs/UI-DESIGN.md §3，2026-12-25 三层定案）：侧栏 5 个模块（单层、不折叠）
// → 模块下的工作区（页头 Tab，≥2 个才显示）→ 工作区内的成员页面（页内页签，
// WorkspaceTabs 由 MainLayout 固定渲染在页头下方）。路由保持原址，只重排导航。
// 角色过滤沿用基座三档（ALL / OPS / ADMIN）：页面过滤后空工作区、空模块整块隐藏；
// 总览没有工作区，不受该规则影响。

export interface NavTab {
  /** 成员页面路由（工作区页内页签） */
  path: string
  label: string
  roles?: string[]
}

export interface NavWorkspace {
  /** 工作区名（页头 Tab 文案） */
  label: string
  /** 工作区落地页：点页头 Tab 跳这里；也参与工作区激活的最长前缀匹配 */
  path: string
  /** 工作区成员页面（页内页签）；单页工作区只有一个成员，WorkspaceTabs 不渲染 */
  tabs: NavTab[]
}

export interface NavModule {
  id: string
  label: string
  icon: LucideIcon
  /** 模块落地页（点侧栏模块跳这里＝第一个工作区的落地页） */
  path: string
  workspaces: NavWorkspace[]
}

/** 角色档：App.tsx 的 RoleRoute 与导航过滤共用同一份定义 */
export const ROLE_ALL = ['admin', 'operator', 'user', 'viewer']
export const ROLE_OPS = ['admin', 'operator']
export const ROLE_ADMIN = ['admin']

export const NAV_MODULES: NavModule[] = [
  {
    id: 'overview',
    label: '总览',
    icon: LayoutGrid,
    path: '/',
    workspaces: [],
  },
  {
    id: 'recon',
    label: '信息收集',
    icon: Briefcase,
    path: '/projects',
    workspaces: [
      {
        label: '项目',
        path: '/projects',
        tabs: [
          { path: '/projects', label: '项目列表', roles: ROLE_ALL },
          { path: '/seeds', label: '种子', roles: ROLE_ALL },
          { path: '/enterprise', label: '企业身份', roles: ROLE_OPS },
          { path: '/digital-assets', label: '数字资产', roles: ROLE_OPS },
          { path: '/local-documents', label: '本地文档', roles: ROLE_OPS },
        ],
      },
      {
        label: '任务',
        path: '/tasks',
        tabs: [
          { path: '/tasks', label: '任务', roles: ROLE_OPS },
          { path: '/cruise', label: '自动巡航', roles: ROLE_OPS },
          { path: '/tasklogs', label: '运行日志', roles: ROLE_OPS },
        ],
      },
      {
        label: '资产',
        path: '/assets',
        tabs: [
          { path: '/assets', label: '资产探索', roles: ROLE_ALL },
          { path: '/assets/fingerprint-scores', label: '指纹评分', roles: ROLE_ALL },
          { path: '/topology', label: '资产图谱', roles: ROLE_ALL },
          { path: '/events', label: '变更时间线', roles: ROLE_ALL },
          { path: '/verifications', label: '站点可达性', roles: ROLE_ALL },
        ],
      },
      {
        label: '发现',
        path: '/vulnerabilities',
        tabs: [
          { path: '/vulnerabilities', label: '资产漏洞', roles: ROLE_OPS },
          { path: '/github-leaks', label: '泄露监控', roles: ROLE_OPS },
        ],
      },
      {
        label: '配置',
        path: '/fingerprints',
        tabs: [
          { path: '/fingerprints', label: '指纹库', roles: ROLE_OPS },
          { path: '/dictionaries', label: '字典', roles: ROLE_OPS },
          { path: '/sources', label: '数据源', roles: ROLE_OPS },
        ],
      },
    ],
  },
  {
    id: 'codeaudit',
    label: '代码审计',
    icon: Flame,
    path: '/sentinel/repos',
    workspaces: [
      {
        label: '仓库',
        path: '/sentinel/repos',
        tabs: [{ path: '/sentinel/repos', label: '仓库', roles: ROLE_OPS }],
      },
      {
        label: '提交',
        path: '/sentinel/commits',
        tabs: [{ path: '/sentinel/commits', label: '提交', roles: ROLE_ALL }],
      },
      {
        label: '发现',
        path: '/sentinel/high-risk',
        tabs: [{ path: '/sentinel/high-risk', label: '发现', roles: ROLE_ALL }],
      },
      {
        label: 'AI 对话',
        path: '/sentinel/chat',
        tabs: [{ path: '/sentinel/chat', label: 'AI 对话', roles: ROLE_OPS }],
      },
    ],
  },
  {
    id: 'intel',
    label: '威胁情报',
    icon: Shield,
    path: '/intel',
    workspaces: [
      {
        label: '漏洞情报',
        path: '/intel',
        tabs: [{ path: '/intel', label: '漏洞情报', roles: ROLE_ALL }],
      },
      {
        label: '关注与订阅',
        path: '/watch',
        tabs: [{ path: '/watch', label: '关注与订阅', roles: ROLE_ALL }],
      },
      {
        label: 'POC/模板库',
        path: '/pocs',
        tabs: [{ path: '/pocs', label: 'POC/模板库', roles: ROLE_ALL }],
      },
    ],
  },
  {
    id: 'system',
    label: '系统',
    icon: Settings,
    path: '/nodes',
    workspaces: [
      {
        label: '节点',
        path: '/nodes',
        tabs: [{ path: '/nodes', label: '节点', roles: ROLE_ADMIN }],
      },
      {
        label: '队列',
        path: '/queue',
        tabs: [{ path: '/queue', label: '队列', roles: ROLE_ADMIN }],
      },
      {
        label: '工具箱',
        path: '/tools',
        tabs: [{ path: '/tools', label: '工具箱', roles: ROLE_ADMIN }],
      },
      {
        label: '设置',
        path: '/settings',
        tabs: [{ path: '/settings', label: '设置', roles: ROLE_ADMIN }],
      },
      {
        label: '用户',
        path: '/users',
        tabs: [{ path: '/users', label: '用户', roles: ROLE_ADMIN }],
      },
      {
        label: '审计日志',
        path: '/audit',
        tabs: [{ path: '/audit', label: '审计日志', roles: ROLE_ADMIN }],
      },
    ],
  },
]

/** 子路径（/assets/fingerprint-scores）优先于父路径（/assets）；「/」只做全等匹配 */
export function navPathMatches(pathname: string, path: string): boolean {
  return pathname === path || (path !== '/' && pathname.startsWith(`${path}/`))
}

/** 页签按角色过滤（未声明 roles 视为所有角色可见） */
export function visibleTabs(tabs: NavTab[], role: string): NavTab[] {
  return tabs.filter((tab) => !tab.roles || tab.roles.includes(role))
}

/** 按角色过滤后的模块：页面过滤后空工作区丢弃；模块下的工作区全空时整块隐藏
    （总览没有工作区，恒显示）。 */
export function visibleModules(role: string): NavModule[] {
  return NAV_MODULES.filter((module) => {
    if (module.workspaces.length === 0) return true
    return module.workspaces.some((ws) => visibleTabs(ws.tabs, role).length > 0)
  }).map((module) => ({
    ...module,
    workspaces: module.workspaces
      .map((ws) => ({ ...ws, tabs: visibleTabs(ws.tabs, role) }))
      .filter((ws) => ws.tabs.length > 0),
  }))
}

/** 工作区激活匹配：落地路径或任一成员页签路径，取最长前缀者。 */
function longestPrefixWorkspace(
  pathname: string,
  workspaces: NavWorkspace[]
): NavWorkspace | undefined {
  let best: { length: number; ws: NavWorkspace } | undefined
  for (const ws of workspaces) {
    for (const p of [ws.path, ...ws.tabs.map((t) => t.path)]) {
      if (!navPathMatches(pathname, p)) continue
      if (!best || p.length > best.length) best = { length: p.length, ws }
    }
  }
  return best?.ws
}

/** 路径 → 模块（最长前缀优先；候选含模块落地页 / 工作区落地页 / 成员页签路径）。
    不做角色过滤，保证同一路径在任何角色下归同一模块；未匹配（登录页、不在导航
    集合的路由如 /account、/relations 过渡期）返回 undefined。 */
export function moduleForPath(pathname: string): NavModule | undefined {
  let best: { length: number; module: NavModule } | undefined
  for (const module of NAV_MODULES) {
    const candidates = [
      module.path,
      ...module.workspaces.flatMap((ws) => [ws.path, ...ws.tabs.map((t) => t.path)]),
    ]
    for (const p of candidates) {
      if (!navPathMatches(pathname, p)) continue
      if (!best || p.length > best.length) best = { length: p.length, module }
    }
  }
  return best?.module
}

export interface HeaderWorkspaces {
  /** 当前模块（页头可拿来做 aria 标注） */
  module: NavModule
  /** 角色过滤后的工作区数组（页头工作区 Tab 渲染它；≥2 个才显示） */
  workspaces: NavWorkspace[]
  /** 激活工作区下标：按其落地路径或任一成员页签路径最长前缀匹配；无匹配为 -1 */
  activeIndex: number
}

/** 页头工作区页签的数据源：当前模块 ＋ 角色过滤后的工作区数组与激活下标。
    路径不属于任何模块（登录页等）返回 undefined。 */
export function headerWorkspacesFor(pathname: string, role: string): HeaderWorkspaces | undefined {
  const module = moduleForPath(pathname)
  if (!module) return undefined
  const workspaces = module.workspaces
    .map((ws) => ({ ...ws, tabs: visibleTabs(ws.tabs, role) }))
    .filter((ws) => ws.tabs.length > 0)
  const active = longestPrefixWorkspace(pathname, workspaces)
  return {
    module,
    workspaces,
    activeIndex: active ? workspaces.indexOf(active) : -1,
  }
}

/** 当前工作区的成员页签数组（未按角色过滤；WorkspaceTabs 自行用 visibleTabs 过滤）。
    总览、未匹配路径返回空数组。 */
export function workspaceTabsFor(pathname: string): NavTab[] {
  const module = moduleForPath(pathname)
  if (!module) return []
  return longestPrefixWorkspace(pathname, module.workspaces)?.tabs ?? []
}

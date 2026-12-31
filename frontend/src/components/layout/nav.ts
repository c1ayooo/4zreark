import { FileSearch, Hammer, LayoutDashboard, MessagesSquare, Radar, Server, ShieldAlert } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'

// 导航模型（docs/UI-DESIGN.md §3，2026-12-25 三层定案；2026-12-27 起工作区与成员页面按
// arl-baseline 契约 §3 的目标形态重排；2026-12-28 起侧栏第 2 项「对话」独立模块，紧跟
// 总览排第二个，无工作区——同总览，页头不留页签）：侧栏 6 个模块（单层、不折叠）
// → 模块下的工作区（页头 Tab，≥2 个才显示）→ 工作区内的成员页面（页内页签，WorkspaceTabs
// 由 MainLayout 固定渲染在页头下方）。路由保持原址，只重排导航。
// P1（2026-12-27）：新增 /policies /planning /mcp；/pocs 挪入武器库、/github-leaks 挪入
// 威胁情报、/vulnerabilities 挪入资产工作区、/users /audit /nodes /queue /tools /settings
// 归入系统「接入」「运维」两工作区；/verifications /relations /assets/fingerprint-scores
// 三条移出导航、路由保留直达（归并时才切换重定向）。
// 2026-12-28（信息收集模块重设计，UI-DESIGN §6.24）：信息收集的工作区定为 资产 / 采集 / 调度 /
// 武器库——新增「采集」工作区（/collection 采集目标，单成员：种子 / 企业候选 / 发现候选合并表 ＋
// 原 /enterprise 的四个页签，旧地址 /seeds /enterprise /digital-assets /local-documents 全部
// 重定向并保留 query，见 App.tsx）；原「任务」工作区改称「调度」，/planning 由「计划与调度」
// 改称「巡航」（路径不变）；原「测绘」工作区撤销并入「采集」。
// 2026-12-30：第四工作区「武器库」改称「配置」（只改 label，路径与成员不变）。
// 角色过滤沿用基座三档（ALL / OPS / ADMIN）：页面过滤后空工作区、空模块整块隐藏；
// 总览没有工作区，不受该规则影响。
//
// 模块图标（2026-12-27 重选；lucide 线性，Sidebar 按 20px / 1.5px 描边渲染）：比喻按模块内容选，
// 且六个剪影互不相像（窗格 / 对话气泡 / 圆 / 文档 / 盾 / 机柜）——双向气泡＝对话（与五个既有
// 模块的实物剪影都不重形），雷达＝发现资产，文件检索＝审读代码，盾牌警示＝威胁告警（沿用
// 旧盾牌的辨识习惯），机柜＝节点与运维。不用齿轮：它指的是「系统设置」
// 这一个页面（页头账户菜单里就用它），而「系统」模块还装着 MCP、用户、审计、队列。
// ScanSearch 与 FileSearch 在 20px 下结构雷同（方框里带放大镜），同列易认错，只取其一。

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
  /** 模块落地页（点侧栏模块跳这里）。UI-DESIGN §3 定死六个落地页：总览 /、对话 /chat、
      信息收集 /projects、代码审计 /sentinel/repos、威胁情报 /intel、系统 /nodes——系统的
      落地页保持 /nodes（运维工作区），与其第一个工作区「接入」的落地页 /mcp 不必一致。 */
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
    icon: LayoutDashboard,
    path: '/',
    workspaces: [],
  },
  {
    // 对话独立模块（2026-12-28）：侧栏第 2 项，紧跟总览排第二个；落地页 /chat，
    // 无工作区（同总览，页头不留页签）。对话是个人数据，所有登录角色可用（visibleModules
    // 对无工作区模块恒显示，不做角色过滤）。
    id: 'chat',
    label: '对话',
    icon: MessagesSquare,
    path: '/chat',
    workspaces: [],
  },
  {
    id: 'recon',
    label: '信息收集',
    icon: Radar,
    path: '/projects',
    workspaces: [
      {
        label: '资产',
        path: '/projects',
        tabs: [
          { path: '/projects', label: '资产组', roles: ROLE_ALL },
          { path: '/assets', label: '资产搜索', roles: ROLE_ALL },
          { path: '/events', label: '变更时间线', roles: ROLE_ALL },
          { path: '/topology', label: '资产图谱', roles: ROLE_ALL },
          { path: '/vulnerabilities', label: '资产漏洞', roles: ROLE_OPS },
        ],
      },
      {
        // 采集工作区（UI-DESIGN §6.24）：单成员，WorkspaceTabs 不渲染；页内五页签
        // （采集目标 / 企业 / 数字资产 / 本地文档 / 备案查询）由 CollectionPage 用 ?tab= 自管，
        // 后四页签仅 OPS 档——路由本身沿用原 /seeds 的 ALL 档，不收紧种子页对所有人的可见性
        label: '采集',
        path: '/collection',
        tabs: [{ path: '/collection', label: '采集目标', roles: ROLE_ALL }],
      },
      {
        label: '调度',
        path: '/tasks',
        tabs: [
          { path: '/tasks', label: '任务管理', roles: ROLE_OPS },
          { path: '/policies', label: '策略', roles: ROLE_OPS },
          { path: '/planning', label: '巡航', roles: ROLE_OPS },
          { path: '/tasklogs', label: '运行日志', roles: ROLE_OPS },
          { path: '/exports', label: '导出中心', roles: ROLE_OPS },
        ],
      },
      {
        // 2026-12-30 工作区「武器库」改称「配置」（用户拍板）：只改页头 Tab 文案，
        // 路径与成员页面不变（契约 §4 只改界面文案的惯例）。
        label: '配置',
        path: '/fingerprints',
        tabs: [
          { path: '/fingerprints', label: '指纹库', roles: ROLE_OPS },
          { path: '/sensitive-rules', label: '敏感规则', roles: ROLE_OPS },
          { path: '/pocs', label: 'POC 与模板', roles: ROLE_ALL },
          { path: '/dictionaries', label: '字典', roles: ROLE_OPS },
          { path: '/sources', label: '数据源', roles: ROLE_OPS },
        ],
      },
    ],
  },
  {
    id: 'codeaudit',
    label: '代码审计',
    icon: FileSearch,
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
        // 审计任务（仓级 AI 审计，契约 sentinel-audit.md）：与仓库/提交/发现并列的
        // 第 5 工作区；会话列表 + 详情工作台，写操作后端 sentinel:write 兜底。
        label: '审计任务',
        path: '/sentinel/audit',
        tabs: [{ path: '/sentinel/audit', label: '审计任务', roles: ROLE_ALL }],
      },
      {
        label: '发现',
        path: '/sentinel/high-risk',
        tabs: [{ path: '/sentinel/high-risk', label: '发现', roles: ROLE_ALL }],
      },
      {
        // 「AI 对话」已退役为独立模块（侧栏第 2 项「对话」，紧跟总览，落地页 /chat）：技能库顶替
        // 其工作区席位；旧 /sentinel/chat 深链在 App.tsx 重定向（?tab=skills 分流到这里）。
        label: '技能库',
        path: '/sentinel/skills',
        tabs: [{ path: '/sentinel/skills', label: '技能库', roles: ROLE_OPS }],
      },
    ],
  },
  {
    id: 'intel',
    label: '威胁情报',
    icon: ShieldAlert,
    path: '/intel',
    workspaces: [
      {
        label: '漏洞情报',
        path: '/intel',
        tabs: [{ path: '/intel', label: '漏洞情报', roles: ROLE_ALL }],
      },
      {
        label: '代码泄露',
        path: '/github-leaks',
        tabs: [{ path: '/github-leaks', label: '代码泄露', roles: ROLE_OPS }],
      },
      {
        label: '关注与订阅',
        path: '/watch',
        tabs: [{ path: '/watch', label: '关注与订阅', roles: ROLE_ALL }],
      },
    ],
  },
  {
    // 模板工坊（2026-12-30）：侧栏第 6 项，三个对外发布（learned 指纹 / PoC 载体 /
    // 学得词表）+ 被动学习的审批面（指纹候选待审 / 词表路径候选）+ 发布配置收拢成
    // 一个模块。单个工作区、四个成员页面（页内页签），发布动作仍留在上下文
    // （情报实体行 / 哨兵发现的「发布」按钮保留），管理面只此一处。
    id: 'workshop',
    label: '模板工坊',
    icon: Hammer,
    path: '/workshop/fingerprints',
    workspaces: [
      {
        label: '模板工坊',
        path: '/workshop',
        tabs: [
          { path: '/workshop/fingerprints', label: '指纹反哺', roles: ROLE_OPS },
          { path: '/workshop/pocs', label: 'PoC 发布', roles: ROLE_OPS },
          { path: '/workshop/dicts', label: '词表发布', roles: ROLE_OPS },
          { path: '/workshop/intel', label: '情报转换', roles: ROLE_OPS },
          { path: '/workshop/repo', label: '模板仓', roles: ROLE_OPS },
          { path: '/workshop/config', label: '发布配置', roles: ROLE_ADMIN },
        ],
      },
    ],
  },
  {
    id: 'system',
    label: '系统',
    icon: Server,
    path: '/nodes',
    workspaces: [
      {
        label: '接入',
        path: '/mcp',
        tabs: [
          { path: '/mcp', label: 'MCP 中心', roles: ROLE_ADMIN },
          { path: '/users', label: '用户', roles: ROLE_ADMIN },
          { path: '/audit', label: '审计日志', roles: ROLE_ADMIN },
        ],
      },
      {
        label: '运维',
        path: '/nodes',
        tabs: [
          { path: '/nodes', label: '节点', roles: ROLE_ADMIN },
          { path: '/queue', label: '队列', roles: ROLE_ADMIN },
          { path: '/tools', label: '工具箱', roles: ROLE_ADMIN },
          { path: '/settings', label: '设置', roles: ROLE_ADMIN },
        ],
      },
    ],
  },
]

/** 子路径（/assets/fingerprint-scores）优先于父路径（/assets）；「/」只做全等匹配 */
export function navPathMatches(pathname: string, path: string): boolean {
  return pathname === path || (path !== '/' && pathname.startsWith(`${path}/`))
}

/** 移出导航但语义归属明确的路径别名（路由保留直达、页面自认归属，不进导航树）。
    解析模块/页头工作区前先折算成归属路径，否则这些页面会渲染成「无模块」：
    页头工作区导航消失、侧栏高亮丢失（2026-12-30 用户报 /relations 即此症）。 */
const NAV_PATH_ALIASES: Record<string, string> = {
  // 关系图谱＝资产图谱工作区的关系视角（AssetGraphTabs 星图/关系双视角，路由级切换）
  '/relations': '/topology',
  // 站点可达性验证：资产域页面
  '/verifications': '/assets',
}

/** 导航解析用的规范路径：别名折算（无别名原样返回）。
    WorkspaceTabs 的「当前路由精确等于成员页签路径」判断也用它——/relations
    折算成 /topology 后，关系视角页内页签条才不消失（2026-12-30 用户报）。 */
export function canonicalNavPath(pathname: string): string {
  return NAV_PATH_ALIASES[pathname] ?? pathname
}

/** 页签按角色过滤（未声明 roles 视为所有角色可见） */
export function visibleTabs(tabs: NavTab[], role: string): NavTab[] {
  return tabs.filter((tab) => !tab.roles || tab.roles.includes(role))
}

/** 按角色过滤后的模块：页面过滤后空工作区丢弃；模块下的工作区全空时整块隐藏
    （总览、对话没有工作区，恒显示）。 */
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
    不做角色过滤，保证同一路径在任何角色下归同一模块；移出导航的 /relations
    /verifications 经 NAV_PATH_ALIASES 折算归属；未匹配（登录页、不在导航集合的
    路由如 /account）返回 undefined。
    例外：/assets/fingerprint-scores 虽已移出导航，但 navPathMatches 的前缀匹配把它归到 /assets
    落地路径所属的信息收集模块——页头会点亮「资产」工作区，行为可接受（它本就是资产域页面）。
    /seeds /enterprise /digital-assets /local-documents 自 2026-12-28 起是重定向（App.tsx），
    渲染前即跳走，不会以原路径进入这里。 */
export function moduleForPath(pathname: string): NavModule | undefined {
  pathname = canonicalNavPath(pathname)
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
  const module = moduleForPath(canonicalNavPath(pathname))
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
  const canonical = canonicalNavPath(pathname)
  const module = moduleForPath(canonical)
  if (!module) return []
  return longestPrefixWorkspace(canonical, module.workspaces)?.tabs ?? []
}

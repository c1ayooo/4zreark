import { useEffect, useState } from 'react'
import { cn } from '@/lib/utils'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient, keepPreviousData } from '@tanstack/react-query'
import { Button, Checkbox, Dropdown, Input, Modal, Pagination, Select, Table, Tabs, Tag, Tooltip } from 'antd'
import type { MenuProps, TableProps } from 'antd'
import {
  assetApi,
  AssetCatalog,
  AssetDimension,
  AssetKind,
  AssetScopeTier,
  AssetView,
  AssetXlsxExportParams,
  DomainRow,
  EndpointRow,
  IPRow,
  RawRecordRow,
  Site,
} from '@/api/assets'
import { useProjectGroups } from '@/pages/projects/useProjectGroups'
import EmptyState from '@/components/common/EmptyState'
import { useConfirm } from '@/components/common/confirm-provider'
import CreateTaskFromAssetsDialog from '@/components/tasks/CreateTaskFromAssetsDialog'
import ProfileDrawer, { type ProfileJumpTarget } from '@/components/assets/ProfileDrawer'
import { AssetQueryTags, useAssetSearchHelp } from '@/components/assets/AssetSearchHelp'
import {
  CertDimension,
  CipDimension,
  FileLeakDimension,
  ServiceDimension,
  StatfingerDimension,
  WihDimension,
} from '@/components/assets/dimensions'
import { useToast } from '@/components/ui/use-toast'
import { formatDate } from '@/lib/utils'
import { useAuthStore } from '@/store/auth'
import {
  ChevronDown,
  FileSpreadsheet,
  Loader2,
  RefreshCw,
  Search,
  Radar,
  Rocket,
  X,
  Eye,
  Bookmark,
  Download,
  Plus,
  Trash2,
  SlidersHorizontal,
  RotateCcw,
  Filter,
  Info,
  StickyNote,
  Building2,
} from 'lucide-react'
import { statusTagClass } from '@/components/ui/StatusTag'
import { siteLiveness } from '@/lib/siteLiveness'
import AssetDetailDrawer, { type DrawerTab } from './components/AssetDetailDrawer'
import ClusterView from './components/ClusterView'
import {
  DEFAULT_SITE_COLUMNS,
  SITE_COLUMNS,
  SITE_COLUMNS_KEY,
  activeProtection,
  buildAssetTableParts,
  loadSiteColumns,
  priorityLabel,
  type AssetRow,
  type SiteColumn,
} from './components/columns'


// shadcn Badge variant → antd Tag 的主题配色（沿用原 CSS 变量，保持视觉不变）
const badgeCls = statusTagClass

const verdictLabel: Record<string, string> = {
  reachable: '可达',
  unreachable: '不可达',
  inconclusive: '判不出（环境噪声）',
}

const KINDS: { value: AssetKind; label: string }[] = [
  { value: 'site', label: '站点' },
  { value: 'domain', label: '域名' },
  { value: 'ip', label: 'IP' },
  { value: 'record', label: '原始记录' },
]

const CATALOGS: { value: AssetCatalog; label: string }[] = [
  { value: 'all', label: '全部' },
  { value: 'verified', label: '已验证' },
  { value: 'candidates', label: '候选' },
]

// —— 12 维页签（UI-DESIGN §6.10）：页签即筛选 ——
// 站点/子域/IP/记录与端点展开共用既有 /api/assets 的 kind × site_group；
// 服务/证书/文件泄露/C段/指纹统计/WIH 六档走 /assets/dimensions/*（组件在 components/assets/dimensions/）。
// 「风险」「Nuclei」两档的数据出口 P2 设计稿未定（与端点同源问题），先不出口。
type DimTab = AssetKind | AssetDimension | 'endpoint'

const DIM_TABS: { value: DimTab; label: string }[] = [
  { value: 'site', label: '站点' },
  { value: 'domain', label: '子域' },
  { value: 'ip', label: 'IP' },
  { value: 'service', label: '服务' },
  { value: 'cert', label: '证书' },
  { value: 'fileleak', label: '文件泄露' },
  { value: 'endpoint', label: '端点' },
  { value: 'cip', label: 'C段' },
  { value: 'statfinger', label: '指纹统计' },
  { value: 'wih', label: 'WIH' },
  { value: 'record', label: '记录' },
]

const isDimensionTab = (v: string): v is AssetDimension =>
  v === 'service' || v === 'cert' || v === 'fileleak' || v === 'cip' || v === 'statfinger' || v === 'wih'

// —— 四档范围胶囊（UI-DESIGN §6.10；写 ?scope_tier=，读它并兼容 ?scope= 别名，
// 与后端 normalizeScopeParam 同一口径；默认档不写 URL）——
// project=指定资产组（默认，行为与四档引入前一致）；group=按集团（需 group_id）；
// managed=已纳管；all=全库（仅 admin/operator 可见，与后端 403 口径一致）。
const SCOPES: { value: AssetScopeTier; label: string; title?: string }[] = [
  { value: 'project', label: '指定资产组' },
  { value: 'group', label: '按集团' },
  { value: 'managed', label: '已纳管', title: '只看已确认可达的资产' },
  { value: 'all', label: '全库', title: '跨资产组全量检索，仅管理员与操作员可用' },
]

const VIEWS: { value: AssetView; label: string; title?: string }[] = [
  { value: '', label: '缺省' },
  { value: 'clues', label: '线索' },
  { value: 'lost', label: '失联' },
  {
    value: 'interfaces',
    label: '接口',
    title:
      '接口候选不要求 /api 前缀：非 GET 方法、JSON 响应、jsluice 来源、带查询串或接口路径段（graphql / gateway / rest 等）都会命中。站点粒度列出含接口的站点，切换粒度到「原始记录」可看具体 URL。',
  },
  {
    value: 'crawler',
    label: '爬虫',
    title:
      '爬虫视图收录 katana 爬出来的 URL（历史数据按爬虫特征兜底识别，目录扫描不带爬虫特征不会混入）。搜索框可用 source="katana"、is_interface="true"、method="POST"、content_type="json" 等条件继续收窄。站点粒度列出含爬虫记录的站点，切换粒度到「原始记录」可看具体 URL。',
  },
  { value: 'icons', label: '图标' },
  { value: 'technologies', label: '技术栈' },
  { value: 'ignored', label: '已忽略' },
]

// 视图域拆分：「资产检索」管浏览与定位（缺省/线索/失联/接口/爬虫），
// 「聚类与治理」管分析与人审入口（图标/技术栈聚类 + 已忽略）。
const EXPLORE_VIEW_VALUES: AssetView[] = ['', 'clues', 'lost', 'interfaces', 'crawler']
const GOVERN_VIEW_VALUES: AssetView[] = ['icons', 'technologies', 'ignored']

type AssetSort = 'first_seen' | 'risk'

const SORTS: { value: AssetSort; label: string }[] = [
  { value: 'first_seen', label: '最近发现' },
  { value: 'risk', label: '风险优先' },
]

// 保存视图只存筛选条件与粒度，不存页码/游标：资产在变，位置没有意义。
type SavedAssetView = {
  id: string
  name: string
  q: string
  projectId: string
  kind: AssetKind
  catalog: AssetCatalog
  view: AssetView
  siteGroup: boolean
  sort: AssetSort
  pageSize: number
}

const SAVED_VIEW_KEY = 'zre.asset.savedViews.v1'

function loadSavedViews(): SavedAssetView[] {
  try {
    const raw = localStorage.getItem(SAVED_VIEW_KEY)
    if (!raw) return []
    const parsed = JSON.parse(raw)
    if (!Array.isArray(parsed)) return []
    return parsed.filter((v): v is SavedAssetView =>
      v && typeof v.id === 'string' && typeof v.name === 'string'
    )
  } catch {
    return []
  }
}

function csvCell(value: unknown): string {
  let text = String(value ?? '')
  // CSV 公式注入：以这些字符开头的单元格加前缀，避免被表格软件执行。
  if (/^[=+\-@]/.test(text)) text = `'${text}`
  return `"${text.replace(/"/g, '""')}"`
}

function downloadCSV(filename: string, rows: unknown[][]) {
  const csv = '\uFEFF' + rows.map((row) => row.map(csvCell).join(',')).join('\n')
  saveBlob(filename, new Blob([csv], { type: 'text/csv;charset=utf-8' }))
}

function saveBlob(filename: string, blob: Blob) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

/** 三段切换的小控件（option 可带 title，hover 出 Tooltip 承载原视图说明条文案） */
function Segmented<T extends string>({
  value,
  options,
  onChange,
  disabled,
}: {
  value: T
  options: { value: T; label: string; title?: string }[]
  onChange: (v: T) => void
  disabled?: boolean
}) {
  return (
    <div className="inline-flex overflow-hidden rounded-md border">
      {options.map((o) => {
        const btn = (
          <button
            key={o.value || 'default'}
            type="button"
            disabled={disabled}
            onClick={() => onChange(o.value)}
            className={
              'px-3 py-1.5 text-sm transition-colors ' +
              (value === o.value
                ? 'bg-foreground text-background'
                : 'bg-background hover:bg-muted disabled:opacity-50')
            }
          >
            {o.label}
          </button>
        )
        return o.title ? (
          <Tooltip key={o.value || 'default'} title={o.title}>
            {btn}
          </Tooltip>
        ) : (
          btn
        )
      })}
    </div>
  )
}

// —— §9 宽表响应式：columns.tsx 已带 responsive 的列保持不动，这里按列标题补齐其余次要列，
// 从右往左逐级收窄（窄视口只留主列 + 状态列），375 宽下不出现横向滚动。
type ColumnResponsive = NonNullable<
  NonNullable<TableProps<AssetRow>['columns']>[number]['responsive']
>

const RESPONSIVE_BY_KIND: Record<string, Record<string, ColumnResponsive>> = {
  // 站点展开（入口粒度）：入口/连通常显
  siteExpanded: {
    资产组: ['lg'],
    最近发现: ['md'],
    记录数: ['sm'],
    协议: ['md'],
  },
  // 原始记录：记录本体 + 状态码常显
  record: {
    'IP / 服务': ['xl'],
    资产组: ['lg'],
    观察时间: ['lg'],
    标题: ['md'],
    '来源 / 方法': ['md'],
    状态码: ['sm'],
  },
  domain: {
    资产组: ['lg'],
    最近发现: ['md'],
    可达: ['md'],
    站点数: ['sm'],
  },
  ip: {
    资产组: ['lg'],
    最近发现: ['md'],
    域名数: ['sm'],
    站点数: ['sm'],
  },
}

export default function AssetsPage() {
  const { toast } = useToast()
  const confirm = useConfirm()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()
  // 全库档可见性与后端 roleAllowsAllScope 同口径：admin/operator（其余角色不出口该档）
  const canAllScope = useAuthStore((s) => s.user?.role === 'admin' || s.user?.role === 'operator')
  const [q, setQ] = useState(() => searchParams.get('q') || '')
  const [appliedQ, setAppliedQ] = useState(() => searchParams.get('q') || '')
  const [projectId, setProjectId] = useState<string>(() => searchParams.get('project_id') || '0')
  const [kind, setKind] = useState<AssetKind>(() => {
    const v = searchParams.get('kind')
    return v === 'domain' || v === 'ip' || v === 'record' ? v : 'site'
  })
  const [catalog, setCatalog] = useState<AssetCatalog>(() => {
    const v = searchParams.get('catalog')
    return v === 'verified' || v === 'candidates' ? v : 'all'
  })
  const [view, setView] = useState<AssetView>(() => (searchParams.get('view') as AssetView) || '')
  // 视图域 tab 从 view 派生（view 是唯一事实源）：深链 /assets?view=icons 直接落在聚类治理 tab。
  const [pageTab, setPageTab] = useState<'explore' | 'govern'>(() =>
    GOVERN_VIEW_VALUES.includes((searchParams.get('view') as AssetView) || '') ? 'govern' : 'explore',
  )
  const [siteGroup, setSiteGroup] = useState(() => searchParams.get('site_group') !== '0')
  // 四档范围：读 scope_tier，兼容 ?scope= 记法（UI-DESIGN §6.10 深链与后端别名同口径，
  // scope=scope 即默认 project 档）；写 URL 时统一 scope_tier。group 档需 group_id。
  const [scope, setScope] = useState<AssetScopeTier>(() => {
    const v = searchParams.get('scope_tier') ?? searchParams.get('scope')
    return v === 'group' || v === 'managed' || v === 'all' ? v : 'project'
  })
  const [groupId, setGroupId] = useState(() => searchParams.get('group_id') || '')
  // 站点笔记筛选芯片（?has_note=1/0，缺省不过滤）
  const [hasNote, setHasNote] = useState<'' | '0' | '1'>(() => {
    const v = searchParams.get('has_note')
    return v === '1' || v === '0' ? v : ''
  })
  // 六个补充维度页签（?dim=service|cert|fileleak|cip|statfinger|wih）；激活时接管内容区
  const [dim, setDim] = useState<AssetDimension | ''>(() =>
    isDimensionTab(searchParams.get('dim') || '') ? (searchParams.get('dim') as AssetDimension) : '',
  )
  // 激活维度的自有筛选（?df=JSON，仅一个维度可见所以共用一个参数；页签切换时清空）
  const [dimFilters, setDimFilters] = useState<Record<string, string>>(() => {
    try {
      const raw = searchParams.get('df')
      if (!raw) return {}
      const parsed = JSON.parse(raw)
      return parsed && typeof parsed === 'object' ? parsed : {}
    } catch {
      return {}
    }
  })
  const [starredOnly, setStarredOnly] = useState(() => searchParams.get('starred') === '1')
  const [sort, setSort] = useState<AssetSort>(() => (searchParams.get('sort') === 'risk' ? 'risk' : 'first_seen'))
  const [page, setPage] = useState(() => Math.max(1, Number(searchParams.get('page')) || 1))
  const [pageSize, setPageSize] = useState(() => {
    const n = Number(searchParams.get('page_size'))
    return [20, 50, 100, 200, 500].includes(n) ? n : 50
  })
  // 次要筛选收进「更多筛选」默认收起；深链 q/kind/catalog/view 进来时自动展开，
  // 保证外部链接带进来的条件对用户可见。四档范围与维度页签是主筛选条常驻控件
  // （§6.10），不依赖这里的展开状态。
  const [moreFiltersOpen, setMoreFiltersOpen] = useState(() => {
    if (searchParams.get('q')) return true
    if (searchParams.get('has_note')) return true
    if (searchParams.get('dim') || searchParams.get('df')) return true
    const k = searchParams.get('kind')
    if (k && k !== 'site') return true
    const c = searchParams.get('catalog')
    if (c && c !== 'all') return true
    return !!searchParams.get('view')
  })
  // 默认只给任务视图 + 简单搜索；范围、11 个维度、DSL 快捷视图和更多筛选收进「高级筛选」抽屉。
  // 外部深链带了任何高级条件时自动展开，避免链接进来后筛选条件不可见。
  const [advancedOpen, setAdvancedOpen] = useState(() => {
    const sc = searchParams.get('scope_tier') ?? searchParams.get('scope')
    return !!(
      searchParams.get('dim') ||
      searchParams.get('df') ||
      (searchParams.get('kind') && searchParams.get('kind') !== 'site') ||
      (searchParams.get('catalog') && searchParams.get('catalog') !== 'all') ||
      searchParams.get('view') ||
      (sc && sc !== 'project') ||
      searchParams.get('has_note') ||
      searchParams.get('starred') === '1' ||
      searchParams.get('sort') === 'risk'
    )
  })
  const [taskView, setTaskView] = useState<'all' | 'new' | 'lost' | 'pending'>('all')
  const [cursorStack, setCursorStack] = useState<Array<string | undefined>>([undefined])
  const [detailSite, setDetailSite] = useState<Site | null>(null)
  const [detailTab, setDetailTab] = useState<DrawerTab>('overview')
  // 资产画像抽屉（行级「画像」按钮打开，UI-DESIGN §6.10/§6.11）
  const [profileSite, setProfileSite] = useState<Site | null>(null)
  const [savedViews, setSavedViews] = useState<SavedAssetView[]>(loadSavedViews)
  const [saveViewOpen, setSaveViewOpen] = useState(false)
  const [viewName, setViewName] = useState('')
  const [siteCols, setSiteCols] = useState<Record<SiteColumn, boolean>>(loadSiteColumns)
  const [expandedSiteIDs, setExpandedSiteIDs] = useState<Set<number>>(new Set())
  const cursor = cursorStack[cursorStack.length - 1]
  const clusterView = view === 'icons' || view === 'technologies'
  // 12 维页签当前值：dim 激活时即页签；否则由 kind × site_group 推导（站点/端点共用 kind=site）
  const currentTab: DimTab = dim || (kind === 'site' ? (siteGroup ? 'site' : 'endpoint') : kind)
  // 当前 tab 可见的视图选项；view 变化时 tab 自动归位（含 kind 切换重置 view 的场景）。
  const viewOptions = VIEWS.filter((v) =>
    pageTab === 'govern' ? GOVERN_VIEW_VALUES.includes(v.value) : EXPLORE_VIEW_VALUES.includes(v.value),
  )
  const riskSort = sort === 'risk' && (kind === 'domain' || kind === 'ip' || (kind === 'site' && siteGroup))
  // 排序适用于：站点归并 / 域名 / IP，且不在聚类视图。工具栏控件按需禁用——
  // 排序在「更多筛选」面板内，展开/收起不影响第一行工具区的几何形状。
  const sortApplicable = !clusterView && (kind === 'domain' || kind === 'ip' || (kind === 'site' && siteGroup))

  // 聚类下钻：把图标/技术栈变成资产列表的过滤条件，回到站点粒度看命中的资产。
  const drillDown = (expr: string) => {
    setQ(expr)
    setAppliedQ(expr)
    setKind('site')
    setView('')
    setPage(1)
  }
  // 任务视图：把日常最常用的四种目的放在首屏，其它维度/视图仍在高级筛选里。
  const applyTaskView = (v: 'all' | 'new' | 'lost' | 'pending') => {
    setTaskView(v)
    setDim('')
    setKind('site')
    setSiteGroup(true)
    setStarredOnly(false)
    setSort('first_seen')
    if (v === 'lost') {
      setView('lost')
      setCatalog('all')
    } else if (v === 'pending') {
      setView('')
      setCatalog('candidates')
    } else {
      setView('')
      setCatalog('all')
    }
    setPage(1)
  }
  const cursorMode = !clusterView && !riskSort && (kind === 'site' ? siteGroup : true)
  // 只有真的展开了某一行才请求最近记录，正常浏览列表不付这份查询成本。
  const recentLoaded = kind === 'site' && siteGroup && expandedSiteIDs.size > 0

  // 外部入口（顶部全局搜索、分享链接）改了 q：先同步进列表状态，再让下方回写。
  const urlQ = searchParams.get('q') || ''
  useEffect(() => {
    if (urlQ !== appliedQ) {
      setQ(urlQ)
      setAppliedQ(urlQ)
      setPage(1)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [urlQ])

  // 所有筛选/分页同步进 URL：刷新、分享链接、浏览器后退都能还原完整视图。
  useEffect(() => {
    setPage(1)
    setCursorStack([undefined])
  }, [appliedQ, projectId, kind, catalog, view, siteGroup, sort, pageSize, starredOnly, scope, groupId, hasNote, dim])

  useEffect(() => {
    // URL 上的 q 还没被应用时先跳过回写，否则会把外部传来的查询条件立即冲掉。
    if (urlQ !== appliedQ) return
    const next = new URLSearchParams()
    if (appliedQ) next.set('q', appliedQ)
    if (projectId !== '0') next.set('project_id', projectId)
    if (scope !== 'project') next.set('scope_tier', scope)
    if (scope === 'group' && groupId) next.set('group_id', groupId)
    if (hasNote) next.set('has_note', hasNote)
    if (dim) {
      // 维度页签接管内容区：kind/catalog/view/site_group 不随 URL（回站点页签时由状态还原）
      next.set('dim', dim)
      if (Object.keys(dimFilters).length > 0) next.set('df', JSON.stringify(dimFilters))
    } else {
      if (kind !== 'site') next.set('kind', kind)
      if (catalog !== 'all') next.set('catalog', catalog)
      if (view) next.set('view', view)
      if (!siteGroup) next.set('site_group', '0')
    }
    if (starredOnly) next.set('starred', '1')
    if (sort === 'risk') next.set('sort', 'risk')
    if (pageSize !== 50) next.set('page_size', String(pageSize))
    if (!cursorMode && page > 1) next.set('page', String(page))
    setSearchParams(next, { replace: true })
  }, [appliedQ, urlQ, projectId, kind, catalog, view, siteGroup, sort, pageSize, page, cursorMode, starredOnly, scope, groupId, hasNote, dim, dimFilters, setSearchParams])

  const overview = useQuery({ queryKey: ['asset-overview'], queryFn: () => assetApi.overview() })
  const projects = useQuery({ queryKey: ['asset-projects'], queryFn: () => assetApi.projects() })

  // 集团下拉（按集团档才拉取）：复用 useProjectGroups 的翻页取齐——后端对
  // page_size>100 直接重置为 10，单页大 page_size 会静默截断下拉
  // （queryKey ['project-groups'] 与集团管理弹窗同缓存）。
  const groups = useProjectGroups({ enabled: scope === 'group' })

  const hasFilters = !!appliedQ || kind !== 'site' || catalog !== 'all' || !!view
  // 按集团档没选集团时不发请求（后端会 400），给选择器引导而不是报错
  const groupTierReady = scope !== 'group' || !!groupId

  // 站点默认/域名/IP 用 keyset；风险排序、展开入口和聚类仍走 page。
  const listKey = [
    'assets',
    cursorMode ? `c:${cursor ?? ''}` : `p:${page}`,
    pageSize, appliedQ, projectId, kind, catalog, view, siteGroup, riskSort,
    recentLoaded ? 'recent' : 'plain',
    starredOnly ? 'starred' : 'all',
    scope, groupId, hasNote,
  ] as const
  const list = useQuery({
    queryKey: listKey,
    enabled: !clusterView && !dim && groupTierReady,
    staleTime: 30_000,
    // 切粒度/视图/排序时保留上一份数据渲染，列表不塌陷成加载态（消除按钮点击时的页面闪烁）。
    placeholderData: keepPreviousData,
    queryFn: () =>
      assetApi.list({
        ...(cursorMode ? { cursor: cursor ?? '' } : { page }),
        page_size: pageSize,
        q: appliedQ || undefined,
        // 集团/全库档不带 project_id：集团档按 group_id 聚合，全库档无项目条件
        project_id: scope === 'group' || scope === 'all' ? undefined : Number(projectId) || undefined,
        kind,
        catalog,
        view,
        site_group: siteGroup ? 1 : 0,
        scope_tier: scope !== 'project' ? scope : undefined,
        group_id: scope === 'group' && groupId ? Number(groupId) : undefined,
        has_note: hasNote === '' ? undefined : hasNote === '1',
        sort: riskSort ? 'risk' : undefined,
        ...(recentLoaded ? { with_recent: 1 as const, recent_limit: 3 } : {}),
        starred: starredOnly || undefined,
      }),
  })


  useEffect(() => {
    setDetailTab('overview')
  }, [detailSite?.id])

  const iconClusters = useQuery({
    queryKey: ['asset-icons', projectId, appliedQ, page],
    enabled: view === 'icons',
    staleTime: 30_000,
    placeholderData: keepPreviousData,
    queryFn: () =>
      assetApi.icons({
        project_id: Number(projectId) || undefined,
        q: appliedQ || undefined,
        page,
        page_size: 60,
      }),
  })

  const techClusters = useQuery({
    queryKey: ['asset-technologies', projectId, appliedQ, page],
    enabled: view === 'technologies',
    staleTime: 30_000,
    placeholderData: keepPreviousData,
    queryFn: () =>
      assetApi.technologies({
        project_id: Number(projectId) || undefined,
        q: appliedQ || undefined,
        page,
        page_size: 60,
      }),
  })

  // 「按指纹筛选」下拉候选：指纹规则命中与技术栈名并集（低频变化，长缓存）。
  const appOptions = useQuery({
    queryKey: ['asset-app-options'],
    queryFn: () => assetApi.apps({ limit: 500 }),
    staleTime: 5 * 60_000,
  })

  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ['assets'] })
    queryClient.invalidateQueries({ queryKey: ['asset-overview'] })
  }

  // 项目筛选只改状态；URL 同步由上面的 useEffect 统一处理。
  const changeProject = (v: string) => {
    if (isDimensionTab(currentTab) && (!v || v === '0')) {
      toast({
        title: '当前维度需要具体资产组',
        description: '服务、证书、文件泄露、C 段、指纹统计和 WIH 按资产组统计，请选择一个具体资产组。',
      })
      return
    }
    setProjectId(v)
    setPage(1)
  }

  // 指纹筛选是 q 里 app="…" 条件的 UI 形态：appliedQ 是唯一事实源——技术栈下钻、
  // 保存视图、手写 DSL 设进去的 app 都会反映到下拉框。
  const activeFp = appliedQ.match(/app\s*=\s*"([^"]*)"/)?.[1] ?? ''
  const changeFp = (v: string) => {
    const rest = appliedQ
      .replace(/\s*&&\s*app\s*=\s*"[^"]*"/g, '')
      .replace(/app\s*=\s*"[^"]*"\s*&&\s*/g, '')
      .replace(/app\s*=\s*"[^"]*"/g, '')
      .trim()
    const nextQ = v ? (rest ? `app="${v}" && ${rest}` : `app="${v}"`) : rest
    setQ(nextQ)
    setAppliedQ(nextQ)
    setPage(1)
    setCursorStack([undefined])
  }

  const probe = useMutation({
    mutationFn: (site: Site) => assetApi.probe(site.id),
    onSuccess: (res) => {
      const verdict = res.data?.verdict ?? ''
      toast({
        title: `${res.data?.host ?? ''} ${verdictLabel[verdict] ?? verdict}`,
        description: [
          ...(res.data?.endpoints ?? []).map(
            (e) => `${e.scheme}:${e.port} → ${e.outcome}${e.status_code ? ` (${e.status_code})` : ''}`
          ),
          ...(res.data?.tech?.length ? [`指纹：${res.data.tech.join(' / ')}`] : []),
        ].join(' · '),
        variant: verdict === 'unreachable' ? 'destructive' : 'default',
      })
      refresh()
    },
    onError: (e: any) => toast({ title: '探测失败', description: e?.message, variant: 'destructive' }),
  })

  const verify = useMutation({
    mutationFn: ({ site, reachable }: { site: Site; reachable: boolean }) =>
      assetApi.verify(site.id, {
        reachable,
        // 只记录真实采到的状态码：人工判定不该伪造 200 污染验证历史
        status_code: reachable ? site.http_status || undefined : 0,
        reason: reachable ? '' : 'manual_failed',
      }),
    onSuccess: () => {
      toast({ title: '人工判定已记录' })
      refresh()
    },
    onError: (e: any) => toast({ title: '操作失败', description: e?.message, variant: 'destructive' }),
  })

  const protect = useMutation({
    mutationFn: (site: Site) => assetApi.protect(site.id, 90),
    onSuccess: () => toast({ title: '已设 90 天保护期，期间不会被自动归档' }),
    onError: (e: any) => toast({ title: '设置失败', description: e?.message, variant: 'destructive' }),
  })

  const unprotect = useMutation({
    mutationFn: (site: Site) => assetApi.unprotect(site.id),
    onSuccess: () => toast({ title: '已解除保护期，删除与自动归档不再被拦截' }),
    onError: (e: any) => toast({ title: '解除失败', description: e?.message, variant: 'destructive' }),
  })

  // 永久删除：成功后失效列表与总览；后端拒绝（含保护期）错误原样透传 destructive toast。
  const remove = useMutation({
    mutationFn: (site: Site) => assetApi.delete(site.id),
    onSuccess: (_, site) => {
      toast({ title: `已删除 ${site.host}` })
      refresh()
    },
    onError: (e: any) => toast({ title: '删除失败', description: e?.message, variant: 'destructive' }),
  })

  // 删除入口：无保护走一次强确认；保护期内展示到期时间，走「解除保护 → 再次确认 → 删除」两步路径，
  // 不让用户在确认后撞后端的保护期报错。
  const handleDelete = async (site: Site) => {
    const until = activeProtection(site)
    const aftermath = '将删除该站点及其验证记录、变更事件、入口与指纹命中；原始记录保留。删除后不可恢复。'
    if (!until) {
      const ok = await confirm({
        title: `删除资产 ${site.host}？`,
        description: aftermath,
        confirmText: '删除',
        destructive: true,
      })
      if (ok) remove.mutate(site)
      return
    }
    const ok = await confirm({
      title: `删除资产 ${site.host}？`,
      description: `该资产处于删除保护期，到期时间 ${until.slice(0, 19).replace('T', ' ')}。${aftermath}`,
      confirmText: '解除保护并删除',
      destructive: true,
    })
    if (!ok) return
    try {
      await assetApi.unprotect(site.id)
    } catch (e: any) {
      toast({ title: '解除保护失败', description: e?.message, variant: 'destructive' })
      return
    }
    const ok2 = await confirm({
      title: `删除资产 ${site.host}？`,
      description: `保护期已解除。${aftermath}`,
      confirmText: '删除',
      destructive: true,
    })
    if (ok2) {
      remove.mutate(site)
      return
    }
    // 最后一步取消：把刚解除的保护期按原到期时间补回去，不让保护被静默丢掉。
    const remainDays = Math.max(1, Math.ceil((new Date(until).getTime() - Date.now()) / 86400000))
    try {
      await assetApi.protect(site.id, remainDays)
    } catch (e: any) {
      toast({ title: '恢复保护期失败，请手动重新设置', description: e?.message, variant: 'destructive' })
    }
  }

  // 星标开关：本地先翻（列表不闪），失败时回滚靠失效重取。
  const star = useMutation({
    mutationFn: ({ site, starred }: { site: Site; starred: boolean }) =>
      assetApi.governance(site.id, { starred }),
    onMutate: ({ site, starred }) => {
      queryClient.setQueryData<any>(listKey, (old: any) => {
        if (!old?.data?.items) return old
        return {
          ...old,
          data: {
            ...old.data,
            items: old.data.items.map((it: any) =>
              it && typeof it === 'object' && 'id' in it && (it as Site).id === site.id ? { ...it, starred } : it,
            ),
          },
        }
      })
    },
    onError: (e: any) => {
      toast({ title: '星标操作失败', description: e?.message, variant: 'destructive' })
      queryClient.invalidateQueries({ queryKey: ['assets'] })
    },
  })

  // 忽略开关：乐观更新 + 失败回滚。「已忽略」视图下取消忽略同理。
  const ignore = useMutation({
    mutationFn: ({ site, ignored }: { site: Site; ignored: boolean }) =>
      assetApi.governance(site.id, { ignored }),
    onSuccess: (_, { ignored }) =>
      toast({ title: ignored ? '已忽略该资产（默认视图不再显示）' : '已恢复显示该资产' }),
    onError: (e: any) => {
      toast({ title: '忽略操作失败', description: e?.message, variant: 'destructive' })
      queryClient.invalidateQueries({ queryKey: ['assets'] })
    },
  })

  // 应用查询：同步输入框 → 后端 query-check 校验 → 写入 appliedQ（URL 持久化）并回到第 1 页。
  // 搜索按钮、回车、清空、动态标签移除（removeQueryCondition）都走这一条路径。
  const applyQueryText = (raw: string) => {
    const next = raw.trim()
    setQ(next)
    if (!next) {
      setAppliedQ('')
      setPage(1)
      return
    }
    assetApi
      .checkQuery(next)
      .then(() => {
        setAppliedQ(next)
        setPage(1)
      })
      .catch((e: any) => toast({ title: '查询语法错误', description: e?.message, variant: 'destructive' }))
  }
  const applyQuery = () => applyQueryText(q)
  const removeQueryCondition = (next: string) => applyQueryText(next)
  // 三段式搜索帮助（字段 → 操作符 → 值）与键盘可达性；面板是文档流卡片，不遮挡输入与结果
  const searchHelp = useAssetSearchHelp({ value: q, onApply: applyQuery, onValueChange: setQ })

  // 切换粒度会清掉视图与口径（它们对新粒度没有意义）；切换视图只保留项目与查询串
  const changeKind = (v: AssetKind) => {
    setKind(v)
    setView('')
    setCatalog('all')
    setSort('first_seen')
    setPage(1)
  }

  // 12 维页签切换：维度档接管内容区（自有筛选随之清空）；kind 档还原站点/端点/子域/IP/记录。
  const changeTab = (v: DimTab) => {
    if (isDimensionTab(v)) {
      // 维度口径不跨资产组：未选中具体资产组时先让用户选，而不是切到一个
      // 只能显示「先选择一个资产组」的空页；范围和资产组下拉就在同一块高级筛选里。
      if (scope !== 'project') {
        toast({
          title: '维度按资产组统计',
          description: '请先把范围切到「指定资产组」，再选择一个具体资产组后查看该维度。',
        })
        return
      }
      if (Number(projectId) <= 0) {
        toast({
          title: '先选择一个具体资产组',
          description: '服务、证书、文件泄露、C 段、指纹统计和 WIH 按资产组统计，请在上方资产组下拉中选择具体资产组。',
        })
        return
      }
      setDim(v)
      setDimFilters({})
      setView('')
      setCatalog('all')
      setPage(1)
      setCursorStack([undefined])
      return
    }
    setDim('')
    setDimFilters({})
    if (v === 'endpoint') {
      // 端点＝kind site 展开（site_group=0），同 kind 不重置排序
      if (kind !== 'site') changeKind('site')
      setSiteGroup(false)
    } else if (v === 'site') {
      if (kind !== 'site') changeKind('site')
      setSiteGroup(true)
    } else if (v !== kind) {
      changeKind(v as AssetKind)
      setSiteGroup(true)
    }
    setPage(1)
    setCursorStack([undefined])
  }

  const changeScope = (v: AssetScopeTier) => {
    if (v !== 'project' && isDimensionTab(dim)) {
      // 避免把上一个资产组的维度结果留在集团/全库范围下造成误解。
      setDim('')
      setDimFilters({})
      setKind('site')
      setSiteGroup(true)
      setPage(1)
      setCursorStack([undefined])
      toast({
        title: '维度按资产组统计',
        description: '已切回站点列表；查看服务等维度请把范围设为「指定资产组」并选定具体资产组。',
      })
    }
    setScope(v)
    setPage(1)
    setCursorStack([undefined])
  }
  const changeGroup = (v: string) => {
    setGroupId(v ?? '')
    setPage(1)
    setCursorStack([undefined])
  }

  // 画像条目跳转：dim/kind 跳转写本页状态（Drawer 内 onJump 接管）；站点/漏洞跳转由 Drawer 自己走路由
  const handleProfileJump = (t: ProfileJumpTarget) => {
    if (t.siteId || t.path) return
    const qv = t.q ?? ''
    setMoreFiltersOpen(true)
    if (t.dim) {
      setDim(t.dim)
      setDimFilters({ q: qv })
    } else {
      setDim('')
      setDimFilters({})
      setKind(t.kind ?? 'site')
      if ((t.kind ?? 'site') === 'site') setSiteGroup(true)
      setView('')
      setCatalog('all')
      setQ(qv)
      setAppliedQ(qv)
    }
    setPage(1)
    setCursorStack([undefined])
  }

  // 维度组件受控筛选的统一落点：六维筛选对象收进一个 Record（?df= 只服务当前激活维度）
  const applyDimFilters = (f: unknown) => setDimFilters(f as Record<string, string>)
  const changeView = (v: AssetView) => {
    setView(v)
    setCatalog('all')
    setPage(1)
  }
  // 切 tab = 把 view 归位到目标域的默认视图；view 变化经 effect 回写 tab，状态单向。
  const switchPageTab = (key: string) => {
    const t = key as 'explore' | 'govern'
    if (t === 'govern' && !GOVERN_VIEW_VALUES.includes(view)) changeView('icons')
    else if (t === 'explore' && GOVERN_VIEW_VALUES.includes(view)) changeView('')
  }
  useEffect(() => {
    setPageTab(GOVERN_VIEW_VALUES.includes(view) ? 'govern' : 'explore')
  }, [view])

  const persistSavedViews = (next: SavedAssetView[]) => {
    setSavedViews(next)
    try {
      localStorage.setItem(SAVED_VIEW_KEY, JSON.stringify(next))
    } catch {
      toast({ title: '保存失败', description: '浏览器存储不可用', variant: 'destructive' })
    }
  }

  const applySavedView = (v: SavedAssetView) => {
    // 保存的视图可能设置了收起的次要筛选（粒度/口径/项目等），展开让条件可见
    setMoreFiltersOpen(true)
    setQ(v.q)
    setAppliedQ(v.q)
    setProjectId(v.projectId)
    setKind(v.kind)
    setCatalog(v.catalog)
    setView(v.view)
    setSiteGroup(v.siteGroup)
    setSort(v.sort)
    setPageSize(v.pageSize)
    setPage(1)
    setCursorStack([undefined])
  }

  const saveCurrentView = () => {
    const name = viewName.trim()
    if (!name) return
    const saved: SavedAssetView = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      name,
      q: appliedQ,
      projectId,
      kind,
      catalog,
      view,
      siteGroup,
      sort,
      pageSize,
    }
    // 同名覆盖，避免反复保存出现一堆同名项。
    persistSavedViews([saved, ...savedViews.filter((v) => v.name !== name)])
    setSaveViewOpen(false)
    setViewName('')
    toast({ title: `已保存视图「${name}」` })
  }

  const deleteSavedView = (id: string) => {
    persistSavedViews(savedViews.filter((v) => v.id !== id))
  }

  const data = list.data?.data
  const items = data?.items ?? []
  const total = data?.total ?? 0
  const size = data?.page_size ?? pageSize
  const nextCursor = data?.next_cursor ?? ''
  const hasMore = data?.has_more ?? false
  const stats = overview.data?.data
  const policy = data?.connectivity_policy
  const busy = probe.isPending || verify.isPending || protect.isPending || unprotect.isPending || remove.isPending
  const expanded = kind === 'site' && !siteGroup

  const exportCurrent = (siteSubset?: Site[]) => {
    const stamp = new Date().toISOString().slice(0, 10)
    let rows: unknown[][] = []
    if (kind === 'site') {
      const sites = siteSubset ?? (items as Site[])
      rows = [
        ['域名', '标题', 'IP', '协议', '端口', '状态码', '状态', '风险', '记录数', '资产组'],
        ...sites.map((s) => [
          s.host, s.title, s.ip, s.protocol, s.port, s.http_status,
          siteLiveness(s).label, `${priorityLabel(s.priority)} ${s.risk_score}`,
          s.record_count, s.project_name,
        ]),
      ]
    } else if (kind === 'record') {
      rows = [
        ['URL', '方法', '接口', '爬虫', '来源', '采集器', '状态码', '主机', 'IP', '观察时间', '资产组'],
        ...(items as RawRecordRow[]).map((r) => [
          r.value, r.method || 'GET', r.is_interface ? '是' : '否', r.is_crawler ? '是' : '否',
          r.source, r.collector || '', r.status_code, `${r.host}:${r.port}`, r.ip, r.observed_at, r.project_name,
        ]),
      ]
    } else if (kind === 'domain') {
      rows = [
        ...(riskSort ? [['风险分']] : []),
        ['域名', '站点数', '可达', '资产组', '最近发现'],
        ...(items as DomainRow[]).map((d) => {
          const risk = riskSort ? (d.risk_score ? `${d.priority} · ${d.risk_score}` : '') : null
          const cells: unknown[] = risk === null ? [] : [risk]
          cells.push(d.host, d.site_count, d.reachable_count, d.project_name, d.last_seen)
          return cells
        }),
      ]
    } else if (kind === 'ip') {
      rows = [
        ...(riskSort ? [['风险分']] : []),
        ['IP', '站点数', '域名数', '最近发现'],
        ...(items as IPRow[]).map((r) => {
          const risk = riskSort ? (r.risk_score ? `${r.priority} · ${r.risk_score}` : '') : null
          const cells: unknown[] = risk === null ? [] : [risk]
          cells.push(r.ip, r.site_count, r.domain_count, r.last_seen)
          return cells
        }),
      ]
    } else {
      rows = [
        ['入口', '协议', '标题', '记录数', '状态', '资产组', '最近发现'],
        ...(items as EndpointRow[]).map((e) => [
          `${e.host}:${e.port}`, e.protocol, e.title, e.record_count, e.state, e.project_name, e.last_seen,
        ]),
      ]
    }
    if (rows.length <= 1) {
      toast({ title: '当前没有可导出的数据' })
      return
    }
    downloadCSV(`assets-${kind}-${stamp}.csv`, rows)
  }

  // 当前范围与筛选的导出参数——CSV 与 XLSX 同一份（§6.10 导出同口径）：
  // 范围档（scope_tier/group_id）与笔记筛选两者都带，不让同名下拉出现两个范围口径。
  // project 档 projectId=0（「全部项目」）不带 project_id，属显式跨项目选择。
  const exportScopeParams = (): AssetXlsxExportParams => {
    const params: AssetXlsxExportParams = {
      q: appliedQ || undefined,
      starred: starredOnly || undefined,
      has_note: hasNote === '' ? undefined : hasNote === '1',
    }
    if (scope === 'group') {
      params.scope_tier = 'group'
      if (groupId) params.group_id = Number(groupId)
    } else if (scope === 'all') {
      params.scope_tier = 'all'
    } else {
      if (scope === 'managed') params.scope_tier = 'managed'
      if (projectId !== '0') params.project_id = Number(projectId)
    }
    return params
  }

  // 导出全部：走服务端 CSV（分页遍历 + 公式注入消毒），不受当前页限制。
  const exportAll = useMutation({
    mutationFn: () => assetApi.exportCsv(exportScopeParams()),
    onSuccess: (res) => {
      saveBlob(`assets-all-${new Date().toISOString().slice(0, 10)}.csv`, new Blob([res as unknown as BlobPart], { type: 'text/csv;charset=utf-8' }))
      toast({ title: '全量导出完成' })
    },
    onError: () => {
      toast({ title: '导出失败', variant: 'destructive' })
    },
  })

  // 导出 XLSX 工作簿（ARL-Next P2）：与列表同参的服务端多工作表导出（概览/站点/子域/IP/服务/证书/文件泄露/WIH/漏洞）
  const exportXlsx = useMutation({
    mutationFn: () => {
      const params = exportScopeParams()
      params.catalog = catalog
      params.view = view || undefined
      params.sort = riskSort ? 'risk' : undefined
      return assetApi.exportAssetsXlsx(params)
    },
    onSuccess: (res) => {
      saveBlob(
        `assets-${new Date().toISOString().slice(0, 10)}.xlsx`,
        new Blob([res as unknown as BlobPart], {
          type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        }),
      )
      toast({ title: 'XLSX 工作簿已导出（超 5 万行的工作表会被截断）' })
    },
    onError: (e: any) => toast({ title: '导出失败', description: e?.message, variant: 'destructive' }),
  })

  // 资产多选：选中后可直接对这些资产派新任务（选资产 → 选类型 → 起任务）
  const [selectedHosts, setSelectedHosts] = useState<Set<string>>(new Set())
  const [createOpen, setCreateOpen] = useState(false)

  const toggleSiteExpand = (id: number) => {
    setExpandedSiteIDs((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  // 大页（>=100 行）启用 antd Table 的虚拟滚动：只渲染视口附近的站点行。
  const virtualize = kind === 'site' && !expanded && pageSize >= 100 && !clusterView && expandedSiteIDs.size === 0

  // —— 列定义：四种行形态各自的列集与行键/行事件，在 components/columns.tsx 按粒度构建 ——
  const tableParts = buildAssetTableParts({
    kind,
    expanded,
    riskSort,
    siteCols,
    expandedSiteIDs,
    busy,
    toggleSiteExpand,
    probe,
    verify,
    protect,
    unprotect,
    onDelete: (site) => void handleDelete(site),
    star,
    ignore,
    setDetailSite,
    onOpenProfile: (site) => setProfileSite(site),
    navigate,
  })
  // 按当前粒度补齐次要列的 responsive 断点（columns.tsx 已标注的列不被覆盖）
  const respMap = expanded
    ? RESPONSIVE_BY_KIND.siteExpanded
    : kind === 'record'
      ? RESPONSIVE_BY_KIND.record
      : kind === 'domain'
        ? RESPONSIVE_BY_KIND.domain
        : kind === 'ip'
          ? RESPONSIVE_BY_KIND.ip
          : undefined
  const columns = respMap
    ? (tableParts.columns ?? []).map((c) => {
        const responsive = typeof c?.title === 'string' ? respMap[c.title] : undefined
        return responsive ? { ...c, responsive } : c
      })
    : tableParts.columns
  const { rowKey, onRow } = tableParts

  // 站点归并粒度：行多选（key 与 host/value 对齐），行内展开最近记录。
  const siteMode = kind === 'site' && !expanded
  const rowSelection: TableProps<Site>['rowSelection'] = siteMode
    ? {
        selectedRowKeys: [...selectedHosts],
        // 翻页后保留其它页已选中的资产（原 Set 语义）
        preserveSelectedRowKeys: true,
        onChange: (keys) => setSelectedHosts(new Set(keys as string[])),
      }
    : undefined
  const expandable: TableProps<Site>['expandable'] = siteMode
    ? {
        // 展开入口在「记录」列与行菜单里，antd 自带的展开图标列不显示
        showExpandColumn: false,
        expandedRowKeys: (items as Site[]).filter((s) => expandedSiteIDs.has(s.id)).map((s) => s.host),
        onExpandedRowsChange: (keys) =>
          setExpandedSiteIDs(
            new Set(
              (items as Site[]).filter((s) => (keys as (string | number)[]).includes(s.host)).map((s) => s.id)
            )
          ),
        expandedRowRender: (s) => {
          const recent = s.recent_records ?? []
          return (
            <div className="space-y-2 px-3 py-2">
              <div className="flex items-center justify-between text-xs text-muted-foreground">
                <span>最近 {recent.length} 条采集证据 · 共 {s.record_count} 条</span>
                <Button
                  size="small"
                  type="text"
                  className="h-6 px-2 text-xs"
                  onClick={() => {
                    setDetailSite(s)
                    setDetailTab('records')
                  }}
                >
                  <Eye className="mr-1 h-3 w-3" /> 查看全部记录
                </Button>
              </div>
              {recent.length === 0 ? (
                <div className="text-xs text-muted-foreground">这个站点还没有原始记录。</div>
              ) : (
                <div className="space-y-1">
                  {recent.map((r) => (
                    <div key={r.id} className="flex items-start gap-2 font-mono text-xs">
                      <Tag className={`${badgeCls('outline')} shrink-0 text-[10px]`}>{r.method || 'GET'}</Tag>
                      {r.is_interface && (
                        <Tag className={`${badgeCls('secondary')} shrink-0 text-[10px]`}>接口</Tag>
                      )}
                      {r.is_crawler && (
                        <Tag className={`${badgeCls('secondary')} shrink-0 text-[10px]`}>爬虫</Tag>
                      )}
                      <span className="break-all">{r.value}</span>
                      <span className="ml-auto shrink-0 tabular-nums text-muted-foreground">
                        {r.status_code || '—'} · {formatDate(r.observed_at)}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )
        },
      }
    : undefined

  // —— 工具栏菜单 ——
  const savedViewMenuItems: MenuProps['items'] = [
    ...(savedViews.length === 0
      ? [
          {
            key: 'empty',
            disabled: true,
            label: <span className="text-sm text-muted-foreground">还没有保存的视图</span>,
          },
        ]
      : savedViews.map((v) => ({
          key: v.id,
          label: (
            <span className="flex items-center gap-2">
              <span className="flex-1 truncate">{v.name}</span>
              <button
                type="button"
                aria-label={`删除视图 ${v.name}`}
                className="rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
                onClick={(e) => {
                  e.stopPropagation()
                  deleteSavedView(v.id)
                }}
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </span>
          ),
          onClick: () => applySavedView(v),
        }))),
    { type: 'divider' as const },
    {
      key: 'save',
      label: '保存当前视图',
      icon: <Plus className="h-4 w-4" style={{ fontSize: 0 }} />,
      onClick: () => {
        setViewName('')
        setSaveViewOpen(true)
      },
    },
  ]

  const toggleSiteCol = (key: SiteColumn) => {
    const next = { ...siteCols, [key]: !siteCols[key] }
    setSiteCols(next)
    try {
      localStorage.setItem(SITE_COLUMNS_KEY, JSON.stringify(next))
    } catch { /* 存储不可用时只影响本次会话 */ }
  }

  // 常驻渲染按需禁用：切粒度时工具栏几何形状不变
  const colsApplicable = kind === 'site' && siteGroup
  const columnMenuItems: MenuProps['items'] = [
    { key: '_label', disabled: true, label: <span className="text-xs text-muted-foreground">站点列表列</span> },
    { type: 'divider' as const },
    ...SITE_COLUMNS.map((c) => ({
      key: c.key,
      label: (
        <span className="flex items-center gap-2">
          <Checkbox className="pointer-events-none" checked={siteCols[c.key]} />
          <span>{c.label}</span>
        </span>
      ),
      onClick: () => toggleSiteCol(c.key),
    })),
    { type: 'divider' as const },
    {
      key: 'reset',
      label: '恢复默认列',
      icon: <RotateCcw className="h-4 w-4" style={{ fontSize: 0 }} />,
      onClick: () => {
        setSiteCols({ ...DEFAULT_SITE_COLUMNS })
        try {
          localStorage.removeItem(SITE_COLUMNS_KEY)
        } catch { /* noop */ }
      },
    },
  ]

  // 聚类/偏移两种分页共用 total
  const offsetTotal = clusterView
    ? view === 'icons'
      ? iconClusters.data?.data.total ?? 0
      : techClusters.data?.data.total ?? 0
    : total

  // 「更多筛选」里生效中的次要条件数，给收起态的开关按钮一个一眼可见的信号
  // （范围/维度已上主筛选条，不再计入）
  const activeMoreCount =
    (activeFp ? 1 : 0) +
    (hasNote ? 1 : 0) +
    (kind !== 'site' ? 1 : 0) +
    (catalog !== 'all' ? 1 : 0) +
    (siteGroup ? 0 : 1) +
    (starredOnly ? 1 : 0) +
    (sort !== 'first_seen' ? 1 : 0) +
    (pageSize !== 50 ? 1 : 0)

  return (
    <div className="space-y-4">
      {/* 标题行：裸 h1（§3 不放说明副标题），统计与判定口径收进 Tooltip 图标 */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-1.5">
          <h1 className="text-2xl font-semibold">资产搜索</h1>
          <Tooltip
            title={
              <div className="space-y-1">
                <p>
                  原始记录 {(stats?.record_count ?? 0).toLocaleString()} 条 · 归并站点{' '}
                  {(stats?.sites ?? 0).toLocaleString()} 个 · 域名 {(stats?.domains ?? 0).toLocaleString()} 个 ·
                  可访问 {(stats?.verified_sites ?? 0).toLocaleString()} 个 · 失联{' '}
                  {(stats?.lost_count ?? 0).toLocaleString()} 个
                </p>
                {policy && (
                  <p>
                    判定口径：连续失败 {policy.failure_threshold} 次转失联 · 重试间隔 {policy.first_hours}/
                    {policy.second_hours}/{policy.repeat_hours} 小时 · 失联 {policy.cleanup_days} 天后可归档
                    {policy.auto_cleanup ? '（自动）' : '（手动）'}
                  </p>
                )}
              </div>
            }
          >
            <button
              type="button"
              aria-label="资产统计与判定口径说明"
              className="rounded-full p-1 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
            >
              <Info className="h-4 w-4" />
            </button>
          </Tooltip>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Dropdown
            trigger={['click']}
            menu={{ items: savedViewMenuItems, style: { minWidth: 240 } }}
          >
            <Button>
              <Bookmark className="mr-2 h-4 w-4" /> 保存的视图
            </Button>
          </Dropdown>
          {/* 统一导出入口：不再把「本页」和「全部」拆成两个按钮。
              默认按当前范围 + 查询条件导出全量；XLSX 额外带目录/视图口径。
              选中站点后的「导出所选」保留在选中条上，范围一目了然。 */}
          <Dropdown
            trigger={['click']}
            menu={{
              items: [
                {
                  key: 'csv',
                  label: '按当前筛选导出 CSV（站点明细）',
                  icon: <Download className="h-4 w-4" style={{ fontSize: 0 }} />,
                  onClick: () => exportAll.mutate(),
                },
                {
                  key: 'xlsx',
                  label: '按当前筛选导出 XLSX（多工作表）',
                  icon: <FileSpreadsheet className="h-4 w-4" style={{ fontSize: 0 }} />,
                  onClick: () => exportXlsx.mutate(),
                },
                ...(kind === 'site' && selectedHosts.size > 0
                  ? [
                      { type: 'divider' as const },
                      {
                        key: 'selected',
                        label: `导出已选 ${selectedHosts.size} 个站点（CSV）`,
                        icon: <Download className="h-4 w-4" style={{ fontSize: 0 }} />,
                        onClick: () =>
                          exportCurrent((items as Site[]).filter((s) => selectedHosts.has(s.host))),
                      },
                    ]
                  : []),
                { type: 'divider' as const },
                {
                  key: 'export-center',
                  label: '导出中心（异步工作簿与历史记录）',
                  icon: <FileSpreadsheet className="h-4 w-4" style={{ fontSize: 0 }} />,
                  onClick: () => navigate('/exports'),
                },
              ],
            }}
          >
            <Button
              disabled={
                exportAll.isPending ||
                exportXlsx.isPending ||
                !groupTierReady ||
                (items.length === 0 && selectedHosts.size === 0)
              }
              title={groupTierReady ? undefined : '按集团导出前先选择集团'}
            >
              <Download className="mr-2 h-4 w-4" />
              {exportAll.isPending || exportXlsx.isPending ? '导出中…' : '导出'}
              <ChevronDown className="ml-1 h-3.5 w-3.5 text-muted-foreground" />
            </Button>
          </Dropdown>
          <Button onClick={() => list.refetch()}>
            <RefreshCw className="mr-2 h-4 w-4" /> 刷新
          </Button>
          <Dropdown
            trigger={['click']}
            menu={{ items: columnMenuItems, style: { minWidth: 208 } }}
          >
            <Button disabled={!colsApplicable} title={colsApplicable ? undefined : '仅站点归并视图支持自定义列'}>
              <SlidersHorizontal className="mr-2 h-4 w-4" /> 列
            </Button>
          </Dropdown>
        </div>
      </div>

      {/* 资产统计卡（原来藏在 Tooltip 里，现在直接展示） */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        {[
          { label: '原始记录', value: stats?.record_count, tone: 'text-sky-600' },
          { label: '归并站点', value: stats?.sites, tone: 'text-emerald-600' },
          { label: '域名', value: stats?.domains, tone: 'text-indigo-600' },
          { label: '可访问', value: stats?.verified_sites, tone: 'text-cyan-600' },
          { label: '失联', value: stats?.lost_count, tone: 'text-rose-600' },
        ].map((c) => (
          <div key={c.label} className="rounded-xl border border-border bg-card px-3.5 py-3 shadow-sm">
            <div className="text-xs text-muted-foreground">{c.label}</div>
            <div className={cn('mt-1.5 font-mono text-2xl font-semibold tabular-nums', c.tone)}>
              {(c.value ?? 0).toLocaleString()}
            </div>
          </div>
        ))}
      </div>

      {/* 首屏任务视图：先回答“我现在要处理什么”，高级筛选默认收起。 */}
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-[13px] text-muted-foreground">快捷视图</span>
        <Segmented
          value={taskView}
          options={[
            { value: 'all', label: '全部' },
            { value: 'new', label: '新发现' },
            { value: 'lost', label: '失联' },
            { value: 'pending', label: '待确认' },
          ]}
          onChange={(v) => applyTaskView(v as 'all' | 'new' | 'lost' | 'pending')}
        />
        <Button
          className="ml-auto"
          onClick={() => setAdvancedOpen((v) => !v)}
          aria-expanded={advancedOpen}
          title="范围、维度、DSL 快捷视图与字段级筛选"
        >
          <Filter className="mr-2 h-4 w-4" />
          {advancedOpen ? '收起高级筛选' : '高级筛选'}
          {!advancedOpen && activeMoreCount > 0 ? ` · ${activeMoreCount}` : ''}
        </Button>
      </div>

      {/* 视图域 tab：仅作导航条（内容区隐藏），工具区/表格仍由下方统一承载 */}
      <Tabs
        activeKey={pageTab}
        onChange={switchPageTab}
        className="[&>.ant-tabs-content-holder]:hidden [&>.ant-tabs-nav]:mb-0"
        items={[
          { key: 'explore', label: '资产检索' },
          { key: 'govern', label: '聚类与治理' },
        ]}
      />

      {/* 工具区第一行：搜索 + 查询/清空 + 视图 + 计数 + 更多筛选开关（flex-wrap，窄屏换行不重叠） */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-[240px] flex-1">
          <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            className="pl-9 font-mono text-sm"
            placeholder={kind === 'record' ? '搜索主机 / URL / 标题' : 'status_code="200" && domain="example.com"'}
            value={q}
            onChange={searchHelp.handleChange}
            onFocus={searchHelp.handleFocus}
            onBlur={searchHelp.handleBlur}
            onKeyDown={searchHelp.handleKeyDown}
            {...searchHelp.inputAria}
          />
        </div>
        <Button type="primary" onClick={applyQuery}>查询</Button>
        <Button
          type="text"
          onClick={() => {
            setQ('')
            setAppliedQ('')
            setPage(1)
          }}
        >
          清空
        </Button>
        {!dim && (
          <span className="ml-auto flex items-center gap-2 text-sm text-muted-foreground">
            {list.isFetching && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-label="加载中" />}
            {cursorMode ? `已加载 ${items.length} 条` : `共 ${total.toLocaleString()} 条`}
          </span>
        )}
        {dim && list.isFetching && <Loader2 className="ml-auto h-3.5 w-3.5 animate-spin" aria-label="加载中" />}
      </div>

      {/* 三段式字段/操作符/值帮助：随输入片段实时过滤，↑↓ 选择、Enter / Tab 填入、Esc 关闭 */}
      {searchHelp.panel}

      {/* 输入预览：输入已解析但尚未应用（query-check）时展示，移除条件会同步输入框并重新应用 */}
      {q.trim() && q.trim() !== appliedQ.trim() && (
        <AssetQueryTags query={q} label="输入预览" tone="preview" onRemove={removeQueryCondition} />
      )}

      {/* 已应用条件：来自 appliedQ（与 URL 持久化一致），点击 × 移除后重建 q 并重新应用 */}
      {appliedQ.trim() && (
        <AssetQueryTags query={appliedQ} label="已应用条件" tone="applied" onRemove={removeQueryCondition} />
      )}

      {/* 高级筛选：范围、11 维、视图与字段级筛选默认收起，常用任务视图在首屏直接可选。 */}
      {advancedOpen && (
      <div className="space-y-3 rounded-xl border border-border bg-muted/20 p-3">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[13px] text-muted-foreground">视图</span>
          <Segmented value={view} options={viewOptions} onChange={changeView} />
        </div>
        {/* 全库档仅 admin/operator 可见（与后端 403 同口径） */}
        <div className="flex items-center gap-2">
          <span className="text-[13px] text-muted-foreground">范围</span>
          <Segmented
            value={scope}
            options={SCOPES.filter((s) => s.value !== 'all' || canAllScope)}
            onChange={(v) => changeScope(v)}
          />
        </div>
        {scope === 'group' && (
          groups.isError ? (
            <Button size="small" onClick={() => groups.refetch()} title={groups.error?.message}>
              集团列表加载失败，点击重试
            </Button>
          ) : (
            <Select
              className="w-[200px]"
              value={groupId || undefined}
              onChange={changeGroup}
              placeholder="选择集团"
              allowClear={false}
              showSearch
              optionFilterProp="label"
              loading={groups.isLoading}
              options={(groups.data ?? []).map((g) => ({
                value: String(g.id),
                label: `${g.name}（${g.project_count}）`,
              }))}
            />
          )
        )}
        {(scope === 'project' || scope === 'managed') && (
          <Select
            className="w-[180px]"
            value={projectId}
            onChange={changeProject}
            placeholder="全部资产组"
            options={[
              { value: '0', label: '全部资产组', disabled: isDimensionTab(currentTab) },
              ...(projects.data?.data ?? []).map((p) => ({
                value: String(p.id),
                label: `${p.name}（${p.asset_count}）`,
              })),
            ]}
          />
        )}
        <div className="flex items-center gap-2">
          <span className="text-[13px] text-muted-foreground">维度</span>
          <Segmented value={currentTab} options={DIM_TABS} onChange={(v) => changeTab(v)} />
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Button
          onClick={() => setMoreFiltersOpen((v) => !v)}
          aria-expanded={moreFiltersOpen}
          aria-controls="assets-more-filters"
        >
          <Filter className="mr-2 h-4 w-4" />
          更多字段筛选{activeMoreCount > 0 ? ` · ${activeMoreCount}` : ''}
        </Button>
      </div>
      {/* 更多筛选：次要筛选项默认收起，深链 q/kind/catalog/view 进来时自动展开 */}
      {moreFiltersOpen && (
        <div id="assets-more-filters" className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <Select
            className="w-[180px]"
            value={activeFp || undefined}
            onChange={(v) => changeFp(typeof v === 'string' ? v : '')}
            placeholder="按指纹筛选"
            allowClear
            showSearch
            optionFilterProp="value"
            loading={appOptions.isLoading}
            options={(appOptions.data?.data.items ?? []).map((o) => ({
              value: o.name,
              label: `${o.name}（${o.site_count}）`,
            }))}
          />
          <div className="flex items-center gap-2">
            <span className="text-[13px] text-muted-foreground">口径</span>
            <Segmented value={catalog} options={CATALOGS} onChange={(v) => { setCatalog(v); setPage(1) }} />
          </div>
          <span className="flex items-center gap-2 text-[13px] text-muted-foreground">
            <Checkbox checked={starredOnly} onChange={(e) => { setStarredOnly(e.target.checked); setPage(1) }}>
              只看星标
            </Checkbox>
          </span>
          <span className="flex items-center gap-2 text-[13px] text-muted-foreground">
            <StickyNote className="h-3.5 w-3.5" aria-hidden />
            <Segmented
              value={hasNote}
              options={[
                { value: '', label: '笔记不限' },
                { value: '1', label: '有笔记' },
                { value: '0', label: '无笔记' },
              ]}
              onChange={(v) => { setHasNote(v as '' | '0' | '1'); setPage(1) }}
            />
          </span>
          <div className="flex items-center gap-2">
            <span className={'text-[13px] ' + (sortApplicable ? 'text-muted-foreground' : 'text-muted-foreground/50')}>
              排序
            </span>
            <Segmented value={sort} options={SORTS} disabled={!sortApplicable} onChange={(v) => { setSort(v); setPage(1) }} />
          </div>
          <div className="flex items-center gap-2">
            <span className="text-[13px] text-muted-foreground">每页</span>
            <Select
              className="w-[76px]"
              value={String(clusterView ? 60 : pageSize)}
              disabled={clusterView}
              title={clusterView ? '图标/技术栈聚类视图固定每页 60' : undefined}
              onChange={(v) => { setPageSize(Number(v)); setPage(1) }}
              options={[20, 50, 100, 200, 500].map((n) => ({ value: String(n), label: String(n) }))}
            />
          </div>
        </div>
      )}
      </div>
      )}

      {/* 聚类面板只在「聚类与治理」段渲染：曾无条件渲染，而聚类查询 enabled
          只在 view=icons/technologies——资产检索段上永远显示「共 0 种技术 /
          还没有技术栈数据」，数据明明存在（2026-12-30 用户误报技术栈为空的根因）。 */}
      {clusterView && (
        <ClusterView
          view={view === 'icons' ? 'icons' : 'technologies'}
          iconItems={iconClusters.data?.data.items ?? []}
          iconTotal={iconClusters.data?.data.total ?? 0}
          iconLoading={iconClusters.isLoading}
          techItems={techClusters.data?.data.items ?? []}
          techTotal={techClusters.data?.data.total ?? 0}
          techLoading={techClusters.isLoading}
          drillDown={drillDown}
        />
      )}

      {/* 六个补充维度页签（ARL-Next 12 维视图）：自带筛选与三态，project_id 直传当前所选资产组 */}
      {dim && (
        <div>
          {dim === 'service' && (
            <ServiceDimension projectId={Number(projectId)} filters={dimFilters} onFiltersChange={applyDimFilters} />
          )}
          {dim === 'cert' && (
            <CertDimension projectId={Number(projectId)} filters={dimFilters} onFiltersChange={applyDimFilters} />
          )}
          {dim === 'fileleak' && (
            <FileLeakDimension projectId={Number(projectId)} filters={dimFilters} onFiltersChange={applyDimFilters} />
          )}
          {dim === 'cip' && (
            <CipDimension projectId={Number(projectId)} filters={dimFilters} onFiltersChange={applyDimFilters} />
          )}
          {dim === 'statfinger' && (
            <StatfingerDimension projectId={Number(projectId)} filters={dimFilters} onFiltersChange={applyDimFilters} />
          )}
          {dim === 'wih' && (
            <WihDimension projectId={Number(projectId)} filters={dimFilters} onFiltersChange={applyDimFilters} />
          )}
        </div>
      )}

      {!dim && !clusterView && data && data.view_supported === false && (
        <div className="rounded border border-dashed px-4 py-8 text-center text-sm text-muted-foreground">
          {data.note || '这个视图还没实现'}
        </div>
      )}

      {!dim && kind === 'site' && !expanded && selectedHosts.size > 0 && (
        <div className="mb-2 flex flex-wrap items-center gap-2 rounded-md border bg-muted/30 px-3 py-2 text-sm">
          <span className="text-muted-foreground">
            已选 <span className="text-foreground font-medium">{selectedHosts.size}</span> 个资产
          </span>
          <Button size="small" type="primary" onClick={() => setCreateOpen(true)}>
            <Rocket className="mr-1 h-4 w-4" />
            用选中资产创建任务
          </Button>
          <Button
            size="small"
            onClick={() => exportCurrent((items as Site[]).filter((s) => selectedHosts.has(s.host)))}
          >
            <Download className="mr-1 h-4 w-4" />
            导出所选
          </Button>
          <Button size="small" onClick={() => setSelectedHosts(new Set())}>
            <X className="mr-1 h-4 w-4" />
            清空选择
          </Button>
          <span className="text-xs text-muted-foreground">导出范围仅限本页已选站点；全部导出见右上角「导出」</span>
        </div>
      )}

      {!dim && !clusterView && (!data || data.view_supported !== false) && (
        <div
          className={
            'rounded-md border' +
            // 后台取新数据时整表弱化，代替「塌陷成加载态」的硬切换
            (list.isFetching && !list.isLoading ? ' opacity-60 transition-opacity' : ' transition-opacity')
          }
        >
          <Table<AssetRow>
            columns={columns}
            dataSource={items as AssetRow[]}
            rowKey={rowKey}
            loading={list.isFetching}
            pagination={false}
            size="small"
            // 固定布局：「资产」格的 nowrap 元信息行在 auto 布局下会把表格撑到
            // 内容宽（要横向滚动才能看全），fixed 让它吸收余宽、行内截断。
            tableLayout="fixed"
            virtual={virtualize}
            scroll={virtualize ? { y: '70vh' } : undefined}
            rowSelection={rowSelection as TableProps<AssetRow>['rowSelection']}
            expandable={expandable as TableProps<AssetRow>['expandable']}
            onRow={onRow}
            locale={{
              emptyText: !groupTierReady ? (
                <EmptyState
                  icon={Building2}
                  title="选择一个集团"
                  description="按集团查看资产前，先在上方的「范围 · 按集团」旁选择要聚合的集团。"
                  className="border-0"
                />
              ) : hasFilters ? (
                <EmptyState
                  icon={Search}
                  title="没有匹配的资产"
                  description="当前筛选条件下没有任何资产，资产本身可能已经存在。"
                  hints={[
                    appliedQ ? `关键词：${appliedQ}` : '关键词：无',
                    `资产类型：${KINDS.find((k) => k.value === kind)?.label ?? '全部'}`,
                    '清空筛选后能看到资产组内的全部资产',
                  ]}
                  actions={
                    <Button
                      size="small"
                      onClick={() => {
                        setQ('')
                        setAppliedQ('')
                        setPage(1)
                        setSearchParams({})
                      }}
                    >
                      清空筛选
                    </Button>
                  }
                  className="border-0"
                />
              ) : (
                <EmptyState
                  icon={Radar}
                  title="这个资产组还没有资产"
                  description="资产是任务跑出来的：子域、端口、URL 结果经入口探测与指纹识别后归并成站点。资产组刚建、还没跑任务时为空是正常的。"
                  hints={[
                    '第一步：建一个侦察任务，选子域枚举 + 端口指纹，目标填主域名',
                    '任务开始后，原始结果先落「本次任务资产」之外的明细页签',
                    '归并成站点后，这里会按 host 列出入口、标题、技术栈与风险',
                  ]}
                  actions={
                    <>
                      <Button size="small" type="primary" onClick={() => navigate('/tasks/new' + (projectId && projectId !== '0' ? `?project_id=${projectId}` : ''))}>
                        建第一个侦察任务
                      </Button>
                      <Button size="small" onClick={() => navigate('/tasks' + (projectId && projectId !== '0' ? `?project_id=${projectId}` : ''))}>
                        看任务列表
                      </Button>
                    </>
                  }
                  className="border-0"
                />
              ),
            }}
          />
        </div>
      )}

      {!dim && (cursorMode ? (
        // 游标分页：只有上一页/下一页（keyset 无法跳页），页码即游标栈深度
        <div className="flex items-center justify-between text-sm">
          <span className="text-muted-foreground">
            第 {cursorStack.length} 页 · 本页 {items.length} 条
          </span>
          <div className="flex gap-2">
            <Button
              size="small"
              disabled={cursorStack.length <= 1}
              onClick={() => setCursorStack((stack) => stack.slice(0, -1))}
            >
              上一页
            </Button>
            <Button
              size="small"
              disabled={!hasMore || !nextCursor}
              onClick={() => setCursorStack((stack) => [...stack, nextCursor])}
            >
              下一页
            </Button>
          </div>
        </div>
      ) : (
        // 偏移分页：风险排序 / 入口展开 / 聚类视图走 page 参数
        <div className="flex items-center justify-between text-sm">
          <span className="text-muted-foreground">共 {offsetTotal.toLocaleString()} 条</span>
          <Pagination
            current={page}
            pageSize={clusterView ? 60 : size}
            total={offsetTotal}
            showQuickJumper
            showSizeChanger={false}
            onChange={(p) => setPage(p)}
          />
        </div>
      ))}

      {detailSite && (
        <AssetDetailDrawer
          site={detailSite}
          tab={detailTab}
          onTabChange={setDetailTab}
          onClose={() => setDetailSite(null)}
          onOpenFullPage={(id) => navigate(`/assets/${id}`)}
        />
      )}

      {/* 资产画像抽屉（行级「画像」按钮；条目跳转由 handleProfileJump 写本页页签状态） */}
      {profileSite && (
        <ProfileDrawer
          site={profileSite}
          onClose={() => setProfileSite(null)}
          onJump={handleProfileJump}
        />
      )}


      <Modal
        open={saveViewOpen}
        onCancel={() => setSaveViewOpen(false)}
        title="保存当前视图"
        footer={
          <div className="flex justify-end gap-2">
            <Button onClick={() => setSaveViewOpen(false)}>取消</Button>
            <Button type="primary" onClick={saveCurrentView} disabled={!viewName.trim()}>保存</Button>
          </div>
        }
      >
        <p className="mb-3 text-sm text-muted-foreground">
          保存查询串、粒度、视图、资产组、排序与每页条数；不保存页码。
        </p>
        <Input
          autoFocus
          value={viewName}
          placeholder="例如：美团接口资产"
          onChange={(e) => setViewName(e.target.value)}
          onPressEnter={saveCurrentView}
        />
      </Modal>

      <CreateTaskFromAssetsDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        hosts={[...selectedHosts]}
        projectId={projectId !== '0' ? projectId : undefined}
      />
    </div>
  )
}

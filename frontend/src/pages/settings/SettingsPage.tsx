import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { Button, Card, Checkbox, Input, Select, Tabs, Tag } from 'antd'
import { Bell, CheckCircle, Crosshair, Globe, KeyRound, Plus, Pencil, RotateCcw, Search, Server, Trash2, Wrench, XCircle, type LucideIcon } from 'lucide-react'
import { useAuthStore } from '@/store/auth'
import { settingsApi, ThirdPartyConfig } from '@/api/settings'
import { retentionApi, type RetentionReport } from '@/api/retention'
import { monitoringApi, type MonitoringPreset } from '@/api/monitoring'
import { cn } from '@/lib/utils'
import { useConfirm } from '@/components/common/confirm-provider'
import { useToast } from '@/components/ui/use-toast'
import { useSettingsDirty } from '@/components/settings/useDirtyState'
import { ApiKeyManager } from '@/components/settings/ApiKeyManager'
import { ProxyPanel } from '@/components/settings/ProxyPanel'
import { ProxyPoolPanel } from '@/components/settings/ProxyPoolPanel'
import { DenyRedlinePanel, ScanArsenalPanel } from '@/components/settings/ScanSafetyPanel'
import { GitHubTokenPanel } from '@/components/settings/GitHubTokenPanel'
import { LLMSettingsPanel } from '@/components/settings/LLMSettingsPanel'
import { ChatAssistantPanel } from '@/components/settings/ChatAssistantPanel'
import DatasourceSessionsTab from '@/components/settings/DatasourceSessionsTab'
import AdminChannelsTab from '@/components/notify/AdminChannelsTab'
import AdminSourcesTab from '@/components/notify/AdminSourcesTab'
import AdminHistoryTab from '@/components/notify/AdminHistoryTab'
import { BackupRestorePanel } from '@/components/settings/BackupRestorePanel'
import { SystemUpdatePanel } from '@/components/settings/SystemUpdatePanel'

// 系统设置（管理员）：/settings 路由本身限 ADMIN。个人设置（外观/资料/密码）在 /account。
// P4 五域重组（docs/UI-DESIGN.md §6.19）：原 10 页签平铺改为五域入口卡（情报凭据 /
// 代理与红线 / 扫描与武器库 / 告警与回调 / 系统运维），域内子区用卡片页签；配套
// 分区脏状态（useSettingsDirty：区徽标 ＋ beforeunload）与「/」快捷检索。
// 「MCP 接入」「MCP 治理」两页签按 §6.19 收敛到 /mcp（MCP 中心），系统运维域只留
// 入口卡；API 密钥（ApiKeyManager）并入系统运维「API Key」页签。字典 / PoC 模板库
// 不并入设置页（仍在武器库工作区原址），武器库域只给深链。

type DomainKey = 'intel' | 'egress' | 'arsenal' | 'notify' | 'ops'

interface DomainDef {
  key: DomainKey
  label: string
  desc: string
  icon: LucideIcon
  /** 域内可脏区 key（域入口卡聚合徽标用；只读区不登记脏状态）。 */
  sections: string[]
}

// 五域定义（UI-DESIGN §6.19 分组表；ARL DOMAIN_TABS 同款）
const DOMAINS: DomainDef[] = [
  {
    key: 'intel',
    label: '情报凭据',
    desc: '第三方引擎 · GitHub 凭据（仓库访问令牌 · 检索 Token 池）· 数据源会话 · 模型接入 · 对话助手',
    icon: KeyRound,
    sections: ['thirdparty', 'llm', 'chatAssistant'],
  },
  {
    key: 'egress',
    label: '代理与红线',
    desc: '代理池与三域出口 · 存量模块代理 · 禁扫红线',
    icon: Globe,
    sections: ['proxyPool', 'legacyProxy'],
  },
  {
    key: 'arsenal',
    label: '扫描与武器库',
    desc: '误报黑名单 · 危险能力开关 · 工具箱入口',
    icon: Crosshair,
    sections: ['nuclei'],
  },
  {
    key: 'notify',
    label: '告警与回调',
    desc: '全局通知渠道 · 通知对象 · 发送历史',
    icon: Bell,
    sections: [],
  },
  {
    key: 'ops',
    label: '系统运维',
    desc: '备份恢复 · 在线更新 · API Key · 数据保留 · MCP 入口',
    icon: Server,
    sections: [],
  },
]

const DOMAIN_LABELS: Record<DomainKey, string> = Object.fromEntries(
  DOMAINS.map((d) => [d.key, d.label]),
) as Record<DomainKey, string>

// 重组前 ?tab= 深链的兼容映射（旧书签 / 旧文档里的链接不断；无 anchor 参数）
const LEGACY_TAB: Record<string, { domain: DomainKey; area?: string }> = {
  api: { domain: 'intel', area: 'thirdparty' },
  'github-tokens': { domain: 'intel', area: 'github' },
  'datasource-sessions': { domain: 'intel', area: 'sessions' },
  llm: { domain: 'intel', area: 'llm' },
  'network-proxy': { domain: 'egress', area: 'legacy' },
  'scan-safety': { domain: 'arsenal' },
  'global-notify': { domain: 'notify', area: 'channels' },
  retention: { domain: 'ops', area: 'retention' },
  'system-ops': { domain: 'ops', area: 'backup' },
  mcp: { domain: 'ops', area: 'keys' },
  'mcp-governance': { domain: 'ops' },
}

// —— 「/」快捷检索的静态索引（UI-DESIGN §6.19：域名 / 区名 / 设置项中文名 ＋ 关键词，
// 与 UI-DESIGN 文档同笔维护；anchor 对应页内 settings-area-* 容器）——
interface SettingsSearchEntry {
  domain: DomainKey
  /** 命中后先切到的域内页签。 */
  area?: string
  /** 滚动高亮目标（settings-area-<anchor>）。 */
  anchor: string
  /** 区名（下拉里的次级标签）。 */
  areaLabel: string
  title: string
  keywords: string
}

const SEARCH_INDEX: SettingsSearchEntry[] = [
  // 情报凭据
  { domain: 'intel', area: 'thirdparty', anchor: 'thirdparty', areaLabel: '第三方引擎', title: '第三方引擎密钥', keywords: 'api 配置 平台级 密钥 fofa hunter quake securitytrails 测绘' },
  { domain: 'intel', area: 'thirdparty', anchor: 'thirdparty', areaLabel: '第三方引擎', title: 'FOFA API Key', keywords: 'fofa 空间测绘' },
  { domain: 'intel', area: 'thirdparty', anchor: 'thirdparty', areaLabel: '第三方引擎', title: 'Hunter (鹰图) API Key', keywords: 'hunter 鹰图 空间测绘' },
  { domain: 'intel', area: 'thirdparty', anchor: 'thirdparty', areaLabel: '第三方引擎', title: 'Quake (360) API Key', keywords: 'quake 360 空间测绘' },
  { domain: 'intel', area: 'thirdparty', anchor: 'thirdparty', areaLabel: '第三方引擎', title: 'SecurityTrails API Key', keywords: 'securitytrails dns 历史' },
  { domain: 'intel', area: 'github', anchor: 'github', areaLabel: 'GitHub 凭据', title: 'GitHub 凭据', keywords: 'github token 仓库访问令牌 检索池 泄露监控 配额 轮询' },
  { domain: 'intel', area: 'sessions', anchor: 'sessions', areaLabel: '数据源会话', title: '测绘引擎会话托管', keywords: '数据源 会话 fofa hunter quake zoomeye shodan cookie' },
  { domain: 'intel', area: 'llm', anchor: 'llm', areaLabel: '模型接入', title: '模型接入（LLM）', keywords: 'llm 大模型 openai deepseek 百炼 vllm 判定 api key' },
  { domain: 'intel', area: 'chatAssistant', anchor: 'chatAssistant', areaLabel: '对话助手', title: '对话助手（写工具闸门与每日额度）', keywords: '对话 聊天 助手 chat assistant 写工具 总闸 确认卡 扫描发包 scans_run llm_invoke token 额度 quota' },
  // 代理与红线
  { domain: 'egress', area: 'pool', anchor: 'pool', areaLabel: '代理池', title: '代理池与三域出口策略', keywords: 'proxy 节点池 代理 三域 scan osint intel' },
  { domain: 'egress', area: 'pool', anchor: 'pool', areaLabel: '代理池', title: '代理节点（新建 / 探活 / 启停）', keywords: '节点 新建 探活 启用 停用 http socks5 轮转 凭据' },
  { domain: 'egress', area: 'pool', anchor: 'pool', areaLabel: '代理池', title: '三域出口策略（直连 / 指定节点 / 轮转）', keywords: '出口策略 直连 指定节点 轮转 scan osint intel' },
  { domain: 'egress', area: 'pool', anchor: 'pool', areaLabel: '代理池', title: '旁路直连（NO_PROXY）', keywords: 'no_proxy bypass 旁路 直连 cidr 域名后缀' },
  { domain: 'egress', area: 'legacy', anchor: 'legacy', areaLabel: '存量模块代理', title: '存量模块代理（全局出网代理 ＋ 模块覆盖）', keywords: '全局出网代理 模块级 跟随全局 强制直连 自定义' },
  { domain: 'egress', area: 'legacy', anchor: 'legacy', areaLabel: '存量模块代理', title: '通知推送代理（notify）', keywords: 'notify 通知 钉钉 飞书 企微 webhook 代理' },
  { domain: 'egress', area: 'legacy', anchor: 'legacy', areaLabel: '存量模块代理', title: '指纹 / 模板同步代理', keywords: 'fingerprint_sync nuclei tool_download 工具下载 模板同步' },
  { domain: 'egress', area: 'redline', anchor: 'redline', areaLabel: '禁扫红线', title: '全局禁扫黑名单', keywords: '禁扫 deny 黑名单 授权边界' },
  { domain: 'egress', area: 'redline', anchor: 'redline', areaLabel: '禁扫红线', title: '禁扫域名后缀与网段', keywords: 'deny_domain_suffixes deny_cidrs 后缀 网段 cidr' },
  // 扫描与武器库
  { domain: 'arsenal', anchor: 'arsenal', areaLabel: '扫描与武器库', title: 'Nuclei 误报黑名单', keywords: 'nuclei 误报 黑名单 template-id eid' },
  { domain: 'arsenal', anchor: 'arsenal', areaLabel: '扫描与武器库', title: '站点截图开关', keywords: '站点截图 screenshot 危险能力 开关 rod' },
  { domain: 'arsenal', anchor: 'tools', areaLabel: '扫描与武器库', title: '工具箱入口', keywords: 'tools 工具箱 字典 dictionaries poc 模板 武器库' },
  // 告警与回调
  { domain: 'notify', anchor: 'notify', areaLabel: '全局通知', title: '全局通知渠道', keywords: '通知渠道 钉钉 飞书 企微 telegram 邮件 webhook 级别 冷却' },
  { domain: 'notify', anchor: 'notify', areaLabel: '全局通知', title: '通知对象', keywords: '通知对象 sources' },
  { domain: 'notify', anchor: 'notify', areaLabel: '全局通知', title: '发送历史', keywords: '发送历史 记录' },
  // 系统运维
  { domain: 'ops', area: 'backup', anchor: 'backup', areaLabel: '系统运维', title: '备份恢复', keywords: '备份 恢复 zrebackup 上传 下载 pg_dump' },
  { domain: 'ops', area: 'update', anchor: 'update', areaLabel: '系统运维', title: '在线更新', keywords: '在线更新 升级 版本 github release' },
  { domain: 'ops', area: 'keys', anchor: 'keys', areaLabel: '系统运维', title: 'API Key', keywords: 'api key 密钥 mcp zr_ 签发' },
  { domain: 'ops', area: 'retention', anchor: 'retention', areaLabel: '系统运维', title: '数据保留策略', keywords: '数据保留 retention 清理 过期 试运行' },
  { domain: 'ops', area: 'retention', anchor: 'retention', areaLabel: '系统运维', title: '监控预设', keywords: '监控预设 preset 间隔 默认 批量调整' },
  { domain: 'ops', anchor: 'mcp', areaLabel: '系统运维', title: 'MCP 治理与接入入口', keywords: 'mcp 治理 接入 限流 权限 审计 密钥' },
]

/** 卡片标题：主标题 + 说明小字，与设置页其他面板一致。 */
function cardTitle(title: string, desc: string) {
  return (
    <div className="flex flex-col gap-1">
      <span>{title}</span>
      <span className="text-xs font-normal leading-relaxed text-muted-foreground">{desc}</span>
    </div>
  )
}

/** 子区容器：检索命中后的滚动锚点，跳转时短暂高亮（§6.19「滚动高亮目标卡」）。 */
function AnchorBox({ id, flash, className, children }: { id: string; flash: string | null; className?: string; children: ReactNode }) {
  return (
    <div id={`settings-area-${id}`} className={cn('scroll-mt-20 rounded-lg', flash === id && 'ring-2 ring-primary/50', className)}>
      {children}
    </div>
  )
}

// 第三方引擎可填字段（保存只提交非空字段，字段级计数脏改动）
const THIRD_PARTY_KEYS = ['fofa_key', 'hunter_key', 'quake_key', 'securitytrails_key'] as const

export default function SettingsPage() {
  const confirm = useConfirm()
  const { toast } = useToast()
  const navigate = useNavigate()
  const { user } = useAuthStore()
  const [searchParams, setSearchParams] = useSearchParams()
  const isAdmin = user?.role === 'admin'
  const dirty = useSettingsDirty()

  const [apiConfigForm, setApiConfigForm] = useState<Partial<ThirdPartyConfig>>({
    fofa_key: '',
    hunter_key: '',
    quake_key: '',
    securitytrails_key: '',
  })
  const [retentionReport, setRetentionReport] = useState<RetentionReport | null>(null)
  const [presetForm, setPresetForm] = useState({ name: '', interval_hours: 24, is_default: false })
  const queryClient = useQueryClient()

  // —— 域与子区状态（深链：?domain= 新口径；?tab= 旧页签兼容映射）——
  const init = useMemo(() => {
    const d = searchParams.get('domain')
    if (d && DOMAINS.some((x) => x.key === d)) return { domain: d as DomainKey, area: undefined as string | undefined }
    const legacy = LEGACY_TAB[searchParams.get('tab') ?? '']
    return { domain: legacy?.domain ?? ('intel' as DomainKey), area: legacy?.area }
  }, [searchParams])
  const [domainKey, setDomainKey] = useState<DomainKey>(init.domain)
  const [areas, setAreas] = useState<Record<DomainKey, string>>(() => ({
    intel: init.domain === 'intel' && init.area ? init.area : 'thirdparty',
    egress: init.domain === 'egress' && init.area ? init.area : 'pool',
    arsenal: 'main',
    notify: 'channels',
    ops: init.domain === 'ops' && init.area ? init.area : 'backup',
  }))

  const openDomain = (d: DomainKey, area?: string) => {
    setDomainKey(d)
    if (area) setAreas((prev) => (prev[d] === area ? prev : { ...prev, [d]: area }))
    const params = new URLSearchParams(searchParams)
    params.delete('tab')
    if (params.get('domain') !== d) params.set('domain', d)
    setSearchParams(params, { replace: true })
  }

  // —— 「/」快捷检索（§6.19；⌘K / Ctrl+K 仍归顶栏全局搜索，设置页不抢）——
  const searchRef = useRef<HTMLDivElement>(null)
  const searchInputRef = useRef<HTMLInputElement>(null)
  const [query, setQuery] = useState('')
  const [searchOpen, setSearchOpen] = useState(false)
  const [active, setActive] = useState(0)

  const trimmed = query.trim().toLowerCase()
  const results = useMemo(() => {
    if (!trimmed) return []
    return SEARCH_INDEX.filter((e) =>
      `${e.title} ${e.areaLabel} ${DOMAIN_LABELS[e.domain]} ${e.keywords}`.toLowerCase().includes(trimmed),
    ).slice(0, 20)
  }, [trimmed])
  const grouped = useMemo(
    () =>
      DOMAINS.map((d) => ({ domain: d, items: results.filter((r) => r.domain === d.key) })).filter(
        (g) => g.items.length > 0,
      ),
    [results],
  )
  const flat = useMemo(() => grouped.flatMap((g) => g.items), [grouped])
  useEffect(() => setActive(0), [results])

  const pickEntry = (e: SettingsSearchEntry) => {
    openDomain(e.domain, e.area)
    setPendingAnchor(e.anchor)
    setQuery('')
    setSearchOpen(false)
    searchInputRef.current?.blur()
  }

  // 光标不在输入框 / 文本域 / 下拉 / 可编辑元素时按「/」聚焦检索框（§6.19 inEditable 判定）
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== '/' || e.metaKey || e.ctrlKey || e.altKey) return
      const t = e.target as HTMLElement | null
      if (t) {
        const tag = t.tagName
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || t.isContentEditable) return
      }
      e.preventDefault()
      searchInputRef.current?.focus()
      setSearchOpen(true)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  // 点击下拉外关闭（§10 焦点语义）
  useEffect(() => {
    if (!searchOpen) return
    const onDown = (e: MouseEvent) => {
      if (searchRef.current && !searchRef.current.contains(e.target as Node)) setSearchOpen(false)
    }
    document.addEventListener('mousedown', onDown)
    return () => document.removeEventListener('mousedown', onDown)
  }, [searchOpen])

  // —— 检索跳转：等目标域 / 页签渲染后滚动高亮（懒挂载的面板最多等 1.2s）——
  const [pendingAnchor, setPendingAnchor] = useState<string | null>(null)
  const [flash, setFlash] = useState<string | null>(null)
  useEffect(() => {
    if (!pendingAnchor) return
    let tries = 0
    const iv = window.setInterval(() => {
      const el = document.getElementById(`settings-area-${pendingAnchor}`)
      if (el) {
        window.clearInterval(iv)
        el.scrollIntoView({ behavior: 'smooth', block: 'start' })
        setFlash(pendingAnchor)
        window.setTimeout(() => setFlash((f) => (f === pendingAnchor ? null : f)), 2000)
        setPendingAnchor(null)
      } else if (++tries >= 12) {
        window.clearInterval(iv)
        setPendingAnchor(null)
      }
    }, 100)
    return () => window.clearInterval(iv)
  }, [pendingAnchor])

  // —— 第三方引擎表单脏计数：填了未保存的 key 即一项（保存只提交非空字段）——
  const thirdpartyDirtyCount = THIRD_PARTY_KEYS.filter((k) => apiConfigForm[k]?.trim()).length
  const setSectionDirty = dirty.setSectionDirty
  useEffect(() => {
    setSectionDirty('thirdparty', thirdpartyDirtyCount)
  }, [setSectionDirty, thirdpartyDirtyCount])

  // 页签标题：带该区脏改动徽标（0 不显示，§6.19）
  const tabLabel = (text: string, section?: string) => (
    <span className="flex items-center gap-1.5">
      {text}
      {section && (dirty.counts[section] ?? 0) > 0 && (
        <Tag color="warning" className="px-1.5 py-0 text-[10px] leading-4" title={`${dirty.counts[section]} 项改动未保存`}>
          {dirty.counts[section]}
        </Tag>
      )}
    </span>
  )

  // ================= 以下为原页签业务逻辑，逐段平移未改 =================

  const retention = useQuery({
    queryKey: ['retention-policy'],
    queryFn: () => retentionApi.policy(),
    enabled: isAdmin,
  })
  const retentionRun = useMutation({
    mutationFn: (dryRun: boolean) => retentionApi.run(dryRun),
    onSuccess: (res) => {
      setRetentionReport(res.data)
      toast({
        title: res.data?.dry_run ? '试运行完成' : '清理完成',
        description: `扫描结果 ${res.data?.scan_results ?? 0} · 原始记录 ${
          res.data?.raw_records ?? 0
        } · 验证 ${res.data?.verifications ?? 0} · 事件 ${res.data?.events ?? 0}`,
      })
    },
    onError: (e: any) =>
      toast({ title: '清理失败', description: e?.message, variant: 'destructive' }),
  })

  const presets = useQuery({
    queryKey: ['monitoring-presets'],
    queryFn: () => monitoringApi.list(),
    enabled: isAdmin,
  })
  const createPreset = useMutation({
    mutationFn: () => monitoringApi.create(presetForm),
    onSuccess: () => {
      toast({ title: '监控预设已创建' })
      setPresetForm({ name: '', interval_hours: 24, is_default: false })
      queryClient.invalidateQueries({ queryKey: ['monitoring-presets'] })
    },
    onError: (e: any) =>
      toast({ title: '创建预设失败', description: e?.message, variant: 'destructive' }),
  })
  const removePreset = useMutation({
    mutationFn: (id: number) => monitoringApi.remove(id),
    onSuccess: () => {
      toast({ title: '预设已删除' })
      queryClient.invalidateQueries({ queryKey: ['monitoring-presets'] })
    },
    onError: (e: any) =>
      toast({ title: '删除预设失败', description: e?.message, variant: 'destructive' }),
  })
  // 编辑态：复用新增表单，提交走 PUT /monitoring-presets/:id
  const [editingPreset, setEditingPreset] = useState<MonitoringPreset | null>(null)
  const updatePreset = useMutation({
    mutationFn: () =>
      monitoringApi.update(editingPreset!.id, {
        name: presetForm.name,
        interval_hours: presetForm.interval_hours,
        is_default: presetForm.is_default,
      }),
    onSuccess: () => {
      toast({ title: '监控预设已更新' })
      setEditingPreset(null)
      setPresetForm({ name: '', interval_hours: 24, is_default: false })
      queryClient.invalidateQueries({ queryKey: ['monitoring-presets'] })
    },
    onError: (e: any) =>
      toast({ title: '更新预设失败', description: e?.message, variant: 'destructive' }),
  })
  // 默认预设 → 新建表单预填（只在名称为空时填，不覆盖正在输入的内容）
  const defaultsQuery = useQuery({
    queryKey: ['monitoring-defaults'],
    queryFn: () => monitoringApi.defaults(),
    enabled: isAdmin,
  })
  useEffect(() => {
    const p = defaultsQuery.data?.data?.preset
    if (p) {
      setPresetForm((f) =>
        f.name.trim()
          ? f
          : { name: `${p.name} 副本`, interval_hours: p.interval_hours, is_default: false },
      )
    }
  }, [defaultsQuery.data])
  // 计划批量调整（POST /monitoring-bulk：先 preview 看影响面，再 apply）
  const [bulkForm, setBulkForm] = useState<{
    project_id: string
    interval_hours: string
    enabled: '' | 'true' | 'false'
  }>({ project_id: '', interval_hours: '', enabled: '' })
  const [bulkPreviewTotal, setBulkPreviewTotal] = useState<number | null>(null)
  const bulkPayload = () => ({
    ...(bulkForm.project_id.trim() ? { project_id: Number(bulkForm.project_id) } : {}),
    ...(bulkForm.interval_hours.trim() ? { interval_hours: Number(bulkForm.interval_hours) } : {}),
    ...(bulkForm.enabled !== '' ? { enabled: bulkForm.enabled === 'true' } : {}),
  })
  const bulkHasChange = bulkForm.enabled !== '' || bulkForm.interval_hours.trim() !== ''
  const bulkPreviewMutation = useMutation({
    mutationFn: () => monitoringApi.previewBulk(bulkPayload()),
    onSuccess: (res) => {
      setBulkPreviewTotal(res.data?.total ?? 0)
      toast({ title: `预览完成：将影响 ${res.data?.total ?? 0} 个监控计划` })
    },
    onError: (e: any) =>
      toast({ title: '预览失败', description: e?.message, variant: 'destructive' }),
  })
  const bulkApplyMutation = useMutation({
    mutationFn: () => monitoringApi.bulk(bulkPayload()),
    onSuccess: (res) => {
      setBulkPreviewTotal(null)
      toast({
        title: '批量更新完成',
        description: `请求 ${res.data?.requested ?? 0} · 更新 ${res.data?.updated ?? 0}`,
      })
    },
    onError: (e: any) =>
      toast({ title: '批量更新失败', description: e?.message, variant: 'destructive' }),
  })
  const presetList = presets.data?.data?.items ?? []

  // 获取当前 API 配置
  const { data: configData, refetch: refetchConfig } = useQuery({
    queryKey: ['thirdparty-config'],
    queryFn: settingsApi.getThirdPartyConfig,
  })

  // 获取已配置的数据源
  const { data: sourcesData, refetch: refetchSources } = useQuery({
    queryKey: ['thirdparty-sources'],
    queryFn: settingsApi.getConfiguredSources,
  })

  const configuredSources = sourcesData?.data?.sources || []

  // 更新 API 配置
  const updateConfigMutation = useMutation({
    mutationFn: settingsApi.updateThirdPartyConfig,
    onSuccess: () => {
      toast({ title: 'API 配置更新成功' })
      refetchConfig()
      refetchSources()
      // 清空输入的密钥（保留 email）
      setApiConfigForm(prev => ({
        ...prev,
        fofa_key: '',
        hunter_key: '',
        quake_key: '',
        securitytrails_key: '',
      }))
    },
    onError: () => {
      toast({ title: 'API 配置更新失败', variant: 'destructive' })
    },
  })

  const handleSaveApiConfig = () => {
    // 只提交非空字段
    const configToUpdate: Partial<ThirdPartyConfig> = {}
    if (apiConfigForm.fofa_key) configToUpdate.fofa_key = apiConfigForm.fofa_key
    if (apiConfigForm.hunter_key) configToUpdate.hunter_key = apiConfigForm.hunter_key
    if (apiConfigForm.quake_key) configToUpdate.quake_key = apiConfigForm.quake_key
    if (apiConfigForm.securitytrails_key) configToUpdate.securitytrails_key = apiConfigForm.securitytrails_key

    if (Object.keys(configToUpdate).length === 0) {
      toast({ title: '请填写至少一个配置项', variant: 'destructive' })
      return
    }

    updateConfigMutation.mutate(configToUpdate)
  }

  // 重置草稿（§6.19「保存 / 重置」）：丢弃未保存的密钥输入，脏计数随之归零。
  // 表单只承载待提交的输入（已保存值不回填），所以清空四个输入框即恢复原状。
  const resetApiConfigDraft = async () => {
    if (thirdpartyDirtyCount === 0) return
    const ok = await confirm({
      title: `放弃 ${thirdpartyDirtyCount} 项改动？`,
      description: '未保存的密钥输入将被丢弃。',
    })
    if (ok) {
      setApiConfigForm({ fofa_key: '', hunter_key: '', quake_key: '', securitytrails_key: '' })
    }
  }

  // 检查某个来源是否已配置
  const isSourceConfigured = (source: string) => configuredSources.includes(source)

  // 数据源卡片标题：名称 + 配置状态徽标
  const sourceCardTitle = (name: string, source: string, description: string) => (
    <div className="flex flex-col gap-1">
      <span className="flex items-center gap-2">
        {name}
        {isSourceConfigured(source) ? (
          <Tag className="inline-flex items-center border-transparent bg-green-500 text-white">
            <CheckCircle className="h-3 w-3 mr-1" />
            已配置
          </Tag>
        ) : (
          <Tag className="inline-flex items-center">
            <XCircle className="h-3 w-3 mr-1" />
            未配置
          </Tag>
        )}
      </span>
      <span className="text-xs font-normal leading-relaxed text-muted-foreground">{description}</span>
    </div>
  )

  // ================= 域内容渲染 =================

  const thirdPartyArea = (
    <div>
      <div className="grid gap-6 lg:grid-cols-2">
        {/* FOFA */}
        <Card title={sourceCardTitle('FOFA', 'fofa', '配置 FOFA 网络空间搜索引擎 API')}>
          <div className="space-y-4">
            <div className="space-y-2">
              <label className="text-sm font-medium">API Key</label>
              <Input
                type="password"
                value={apiConfigForm.fofa_key}
                onChange={(e) => setApiConfigForm({ ...apiConfigForm, fofa_key: e.target.value })}
                placeholder={configData?.data?.config?.fofa_key || '输入 FOFA API Key'}
              />
            </div>
          </div>
        </Card>

        {/* Hunter */}
        <Card title={sourceCardTitle('Hunter (鹰图)', 'hunter', '配置鹰图平台 API')}>
          <div className="space-y-4">
            <div className="space-y-2">
              <label className="text-sm font-medium">API Key</label>
              <Input
                type="password"
                value={apiConfigForm.hunter_key}
                onChange={(e) => setApiConfigForm({ ...apiConfigForm, hunter_key: e.target.value })}
                placeholder={configData?.data?.config?.hunter_key || '输入 Hunter API Key'}
              />
            </div>
          </div>
        </Card>

        {/* Quake */}
        <Card title={sourceCardTitle('Quake (360)', 'quake', '配置 360 Quake 网络空间搜索引擎 API')}>
          <div className="space-y-4">
            <div className="space-y-2">
              <label className="text-sm font-medium">API Key</label>
              <Input
                type="password"
                value={apiConfigForm.quake_key}
                onChange={(e) => setApiConfigForm({ ...apiConfigForm, quake_key: e.target.value })}
                placeholder={configData?.data?.config?.quake_key || '输入 Quake API Key'}
              />
            </div>
          </div>
        </Card>

        {/* SecurityTrails */}
        <Card title={sourceCardTitle('SecurityTrails', 'securitytrails', '配置 SecurityTrails DNS 数据 API')}>
          <div className="space-y-4">
            <div className="space-y-2">
              <label className="text-sm font-medium">API Key</label>
              <Input
                type="password"
                value={apiConfigForm.securitytrails_key}
                onChange={(e) => setApiConfigForm({ ...apiConfigForm, securitytrails_key: e.target.value })}
                placeholder={configData?.data?.config?.securitytrails_key || '输入 SecurityTrails API Key'}
              />
            </div>
          </div>
        </Card>
      </div>

      <div className="mt-6 flex justify-end gap-2">
        <Button
          icon={<RotateCcw className="h-3.5 w-3.5" />}
          disabled={thirdpartyDirtyCount === 0 || updateConfigMutation.isPending}
          onClick={resetApiConfigDraft}
        >
          重置
        </Button>
        <Button
          type="primary"
          onClick={handleSaveApiConfig}
          loading={updateConfigMutation.isPending}
        >
          保存{thirdpartyDirtyCount > 0 ? ` ${thirdpartyDirtyCount} 项改动` : ' API 配置'}
        </Button>
      </div>
    </div>
  )

  const retentionArea = (
    <div>
      <Card
        title={
          <div className="flex flex-col gap-1">
            <span>数据保留策略</span>
            <span className="text-xs font-normal leading-relaxed text-muted-foreground">
              定时任务按此策略清理历史流水；修改需调整服务端环境变量
              （ZRE_RETENTION_*）后重启
            </span>
          </div>
        }
      >
        <div className="space-y-5">
          <div className="grid gap-4 sm:grid-cols-3">
            {[
              ['扫描结果保留', retention.data?.data.scan_results_days, '天'],
              ['原始记录保留', retention.data?.data.raw_records_days, '天'],
              ['验证记录保留', retention.data?.data.verifications_days, '天'],
              ['事件条数上限', retention.data?.data.events_keep, '条'],
              ['事件保留', retention.data?.data.events_days, '天'],
              ['单批处理上限', retention.data?.data.batch_limit, '条'],
            ].map(([label, value, unit]) => (
              <div key={String(label)} className="rounded-md border p-3">
                <div className="text-xs text-muted-foreground">{label}</div>
                <div className="mt-1 text-lg font-semibold">
                  {value ?? '—'} <span className="text-xs font-normal">{unit}</span>
                </div>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              onClick={() => retentionRun.mutate(true)}
              loading={retentionRun.isPending}
            >
              试运行（只统计）
            </Button>
            <Button
              danger
              loading={retentionRun.isPending}
              onClick={async () => {
                if (await confirm('按当前策略执行清理？过期流水会被删除。')) {
                  retentionRun.mutate(false)
                }
              }}
            >
              执行清理
            </Button>
            {retentionReport && (
              <span className="text-sm text-muted-foreground">
                上次{retentionReport.dry_run ? '试运行' : '清理'}：扫描结果{' '}
                {retentionReport.scan_results} · 原始记录 {retentionReport.raw_records} ·
                验证 {retentionReport.verifications} · 事件 {retentionReport.events} ·{' '}
                {retentionReport.duration_ms}ms
              </span>
            )}
          </div>

          {retentionReport?.errors && retentionReport.errors.length > 0 && (
            <div className="rounded-md border border-destructive/40 p-3 text-xs text-destructive">
              {retentionReport.errors.join('；')}
            </div>
          )}
        </div>
      </Card>

      <Card
        className="mt-6"
        title={
          <div className="flex flex-col gap-1">
            <span>监控预设</span>
            <span className="text-xs font-normal leading-relaxed text-muted-foreground">
              命名模板：间隔 + 预算。设为默认后，新建计划可优先采用；批量应用走
              <code className="mx-1">/api/monitoring-bulk</code>
            </span>
          </div>
        }
      >
        <div className="space-y-4">
          <div className="flex flex-wrap items-end gap-2">
            <div className="space-y-1">
              <label className="text-sm font-medium">名称</label>
              <Input
                className="w-48"
                value={presetForm.name}
                onChange={(e) => setPresetForm({ ...presetForm, name: e.target.value })}
                placeholder="例如：每日回归"
              />
            </div>
            <div className="space-y-1">
              <label className="text-sm font-medium">间隔（小时）</label>
              <Input
                className="w-28"
                type="number"
                min={1}
                max={720}
                value={presetForm.interval_hours}
                onChange={(e) =>
                  setPresetForm({ ...presetForm, interval_hours: Number(e.target.value) || 1 })
                }
              />
            </div>
            <label className="flex h-9 items-center gap-2 text-sm">
              <Checkbox
                checked={presetForm.is_default}
                onChange={(e) =>
                  setPresetForm({ ...presetForm, is_default: e.target.checked })
                }
              />
              设为默认
            </label>
            {editingPreset && (
              <Button
                size="small"
                onClick={() => {
                  setEditingPreset(null)
                  setPresetForm({ name: '', interval_hours: 24, is_default: false })
                }}
              >
                取消编辑
              </Button>
            )}
            <Button
              type="primary"
              size="small"
              disabled={!presetForm.name.trim()}
              loading={createPreset.isPending || updatePreset.isPending}
              onClick={() => (editingPreset ? updatePreset.mutate() : createPreset.mutate())}
            >
              {editingPreset ? (
                '保存修改'
              ) : (
                <>
                  <Plus className="mr-2 h-4 w-4" /> 新增
                </>
              )}
            </Button>
          </div>

          <div className="rounded-md border">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b text-left text-xs text-muted-foreground">
                  <th className="p-2">名称</th>
                  <th className="p-2">间隔</th>
                  <th className="p-2">默认</th>
                  <th className="p-2 text-right">操作</th>
                </tr>
              </thead>
              <tbody>
                {presetList.map((p) => (
                  <tr key={p.id} className="border-b last:border-0">
                    <td className="p-2">{p.name}</td>
                    <td className="p-2">{p.interval_hours}h</td>
                    <td className="p-2">
                      {p.is_default ? <Tag>默认</Tag> : <span className="text-muted-foreground">—</span>}
                    </td>
                    <td className="p-2 text-right">
                      <Button
                        type="text"
                        size="small"
                        title="编辑预设"
                        onClick={() => {
                          setEditingPreset(p)
                          setPresetForm({
                            name: p.name,
                            interval_hours: p.interval_hours,
                            is_default: p.is_default,
                          })
                        }}
                      >
                        <Pencil className="h-4 w-4" />
                      </Button>
                      <Button
                        type="text"
                        size="small"
                        danger
                        disabled={removePreset.isPending}
                        onClick={async () => {
                          const ok = await confirm({ title: `删除监控预设「${p.name}」？`, destructive: true })
                          if (ok) removePreset.mutate(p.id)
                        }}
                      >
                        <Trash2 className="h-4 w-4" />
                      </Button>
                    </td>
                  </tr>
                ))}
                {presetList.length === 0 && (
                  <tr>
                    <td colSpan={4} className="p-6 text-center text-sm text-muted-foreground">
                      还没有预设
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {/* 计划批量调整：按项目范围批量改间隔/启停（先预览再应用） */}
          <div className="space-y-2 rounded-md border bg-muted/20 p-3">
            <div className="text-sm font-medium">计划批量调整</div>
            <p className="text-muted-foreground text-xs">
              按资产组范围批量修改监控计划的间隔与启停。先「预览」确认影响面，再「应用」。影响的是已建的监控计划，不动上面的预设。
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                className="w-40"
                placeholder="资产组 ID（留空=全部）"
                value={bulkForm.project_id}
                onChange={(e) => setBulkForm((f) => ({ ...f, project_id: e.target.value }))}
              />
              <Input
                className="w-36"
                type="number"
                min={1}
                max={720}
                placeholder="间隔小时（可选）"
                value={bulkForm.interval_hours}
                onChange={(e) => setBulkForm((f) => ({ ...f, interval_hours: e.target.value }))}
              />
              <Select
                className="w-32"
                placeholder="启停（可选）"
                allowClear
                value={bulkForm.enabled || undefined}
                onChange={(v) =>
                  setBulkForm((f) => ({ ...f, enabled: (v ?? '') as '' | 'true' | 'false' }))
                }
                options={[
                  { value: 'true', label: '全部启用' },
                  { value: 'false', label: '全部停用' },
                ]}
              />
              <Button
                size="small"
                disabled={!bulkHasChange}
                loading={bulkPreviewMutation.isPending}
                onClick={() => bulkPreviewMutation.mutate()}
              >
                预览
              </Button>
              <Button
                size="small"
                type="primary"
                danger={bulkForm.enabled === 'false'}
                disabled={!bulkHasChange || bulkPreviewTotal === null}
                loading={bulkApplyMutation.isPending}
                onClick={async () => {
                  const ok = await confirm({
                    title: `批量更新 ${bulkPreviewTotal ?? 0} 个监控计划？`,
                    description:
                      bulkForm.enabled === 'false'
                        ? '全部停用后这些计划将不再到期执行。'
                        : undefined,
                    destructive: bulkForm.enabled === 'false',
                  })
                  if (ok) bulkApplyMutation.mutate()
                }}
              >
                应用
              </Button>
              {bulkPreviewTotal !== null && (
                <span className="text-muted-foreground text-xs">
                  预览：影响 {bulkPreviewTotal} 个计划（改条件后请重新预览）
                </span>
              )}
            </div>
          </div>
        </div>
      </Card>
    </div>
  )

  // 域内子区（卡片页签，§6.19「域内子区用卡片页签」；arsenal / notify 特殊布局见下）
  const renderDomain = () => {
    switch (domainKey) {
      case 'intel':
        return (
          <Tabs
            activeKey={areas.intel}
            onChange={(k) => setAreas((prev) => ({ ...prev, intel: k }))}
            className="w-full"
            items={[
              ...(isAdmin
                ? [
                    {
                      key: 'thirdparty',
                      label: tabLabel('第三方引擎', 'thirdparty'),
                      children: <AnchorBox id="thirdparty" flash={flash}>{thirdPartyArea}</AnchorBox>,
                    },
                  ]
                : []),
              {
                key: 'github',
                label: tabLabel('GitHub 凭据'),
                children: (
                  <AnchorBox id="github" flash={flash}>
                    <GitHubTokenPanel />
                  </AnchorBox>
                ),
              },
              {
                key: 'sessions',
                label: tabLabel('数据源会话'),
                children: (
                  <AnchorBox id="sessions" flash={flash}>
                    <DatasourceSessionsTab />
                  </AnchorBox>
                ),
              },
              {
                key: 'llm',
                label: tabLabel('模型接入', 'llm'),
                children: (
                  <AnchorBox id="llm" flash={flash}>
                    <LLMSettingsPanel onDirty={(n) => dirty.setSectionDirty('llm', n)} />
                  </AnchorBox>
                ),
              },
              {
                key: 'chatAssistant',
                label: tabLabel('对话助手', 'chatAssistant'),
                children: (
                  <AnchorBox id="chatAssistant" flash={flash}>
                    <ChatAssistantPanel onDirty={(n) => dirty.setSectionDirty('chatAssistant', n)} />
                  </AnchorBox>
                ),
              },
            ]}
          />
        )
      case 'egress':
        return (
          <Tabs
            activeKey={areas.egress}
            onChange={(k) => setAreas((prev) => ({ ...prev, egress: k }))}
            className="w-full"
            items={[
              {
                key: 'pool',
                label: tabLabel('代理池', 'proxyPool'),
                children: (
                  <AnchorBox id="pool" flash={flash}>
                    <ProxyPoolPanel onDirty={(n) => dirty.setSectionDirty('proxyPool', n)} />
                  </AnchorBox>
                ),
              },
              {
                key: 'legacy',
                label: tabLabel('存量模块代理', 'legacyProxy'),
                children: (
                  <AnchorBox id="legacy" flash={flash}>
                    <div className="space-y-3">
                      <p className="text-xs leading-relaxed text-muted-foreground">
                        代理池的三域出口策略一旦显式配置（直连 / 指定节点 / 轮转），优先于本区生效；
                        通知推送（notify）不参与域策略，始终按本区配置出网。
                      </p>
                      <ProxyPanel onDirty={(n) => dirty.setSectionDirty('legacyProxy', n)} />
                    </div>
                  </AnchorBox>
                ),
              },
              {
                key: 'redline',
                label: tabLabel('禁扫红线'),
                children: (
                  <AnchorBox id="redline" flash={flash}>
                    <DenyRedlinePanel />
                  </AnchorBox>
                ),
              },
            ]}
          />
        )
      case 'arsenal':
        return (
          <div className="space-y-4">
            <AnchorBox id="arsenal" flash={flash}>
              <ScanArsenalPanel onDirty={(n) => dirty.setSectionDirty('nuclei', n)} />
            </AnchorBox>
            <AnchorBox id="tools" flash={flash}>
              <Card
                title={cardTitle(
                  '工具箱与武器库',
                  '字典 / PoC 模板 / 工具运行时保留在武器库工作区原址，本页只放入口深链。',
                )}
              >
                <div className="flex flex-wrap gap-2">
                  <Button icon={<Wrench className="h-4 w-4" />} onClick={() => navigate('/tools')}>
                    打开工具箱
                  </Button>
                  <Button onClick={() => navigate('/dictionaries')}>字典库</Button>
                  <Button onClick={() => navigate('/pocs')}>PoC 模板库</Button>
                </div>
              </Card>
            </AnchorBox>
          </div>
        )
      case 'notify':
        return (
          <AnchorBox id="notify" flash={flash}>
            {/* 全局通知（原 /notify 页面的渠道/通知对象/发送历史，系统级广播配置） */}
            <Tabs
              defaultActiveKey="channels"
              className="w-full"
              items={[
                { key: 'channels', label: '通知渠道', children: <AdminChannelsTab /> },
                { key: 'sources', label: '通知对象', children: <AdminSourcesTab /> },
                { key: 'history', label: '发送历史', children: <AdminHistoryTab /> },
              ]}
            />
          </AnchorBox>
        )
      case 'ops':
        return (
          <div className="space-y-4">
            <Tabs
              activeKey={areas.ops}
              onChange={(k) => setAreas((prev) => ({ ...prev, ops: k }))}
              className="w-full"
              items={[
                {
                  key: 'backup',
                  label: tabLabel('备份恢复'),
                  children: (
                    <AnchorBox id="backup" flash={flash}>
                      <BackupRestorePanel />
                    </AnchorBox>
                  ),
                },
                {
                  key: 'update',
                  label: tabLabel('在线更新'),
                  children: (
                    <AnchorBox id="update" flash={flash}>
                      <SystemUpdatePanel />
                    </AnchorBox>
                  ),
                },
                {
                  key: 'keys',
                  label: tabLabel('API Key'),
                  children: (
                    <AnchorBox id="keys" flash={flash}>
                      <ApiKeyManager />
                    </AnchorBox>
                  ),
                },
                {
                  key: 'retention',
                  label: tabLabel('数据保留'),
                  children: (
                    <AnchorBox id="retention" flash={flash}>
                      {retentionArea}
                    </AnchorBox>
                  ),
                },
              ]}
            />
            <AnchorBox id="mcp" flash={flash}>
              <Card
                title={cardTitle(
                  'MCP 治理与接入',
                  'MCP 相关配置收敛到 /mcp MCP 中心（UI-DESIGN §6.8）：接入片段、调用审计与限流 / 权限策略；API 密钥在本域「API Key」页签。',
                )}
                extra={
                  <Button size="small" type="primary" onClick={() => navigate('/mcp?tab=policy')}>
                    前往 MCP 中心
                  </Button>
                }
              />
            </AnchorBox>
          </div>
        )
    }
  }

  return (
    <div className="space-y-5">
      <h1 className="text-2xl font-bold">系统设置</h1>

      <div className="flex flex-col gap-3 2xl:flex-row">
        {/* 「/」快捷检索（§6.19：域横排左端，占位、分组、Enter / Esc / 点击外关闭） */}
        <div ref={searchRef} className="relative w-full shrink-0 self-start 2xl:w-64">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-4" />
          <input
            ref={searchInputRef}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
              setSearchOpen(true)
            }}
            onFocus={() => setSearchOpen(true)}
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') {
                e.preventDefault()
                if (flat.length > 0) setActive((i) => (i + 1) % flat.length)
              } else if (e.key === 'ArrowUp') {
                e.preventDefault()
                if (flat.length > 0) setActive((i) => (i - 1 + flat.length) % flat.length)
              } else if (e.key === 'Enter') {
                const item = flat[active]
                if (item) pickEntry(item)
              } else if (e.key === 'Escape') {
                setQuery('')
                setSearchOpen(false)
                searchInputRef.current?.blur()
              }
            }}
            className="h-9 w-full rounded-ctl border border-line bg-page pl-8 pr-2.5 text-xs text-ink-2 placeholder:text-ink-6 focus:outline-none focus:ring-1 focus:ring-ink-4"
            placeholder="检索设置项…（按 / 聚焦）"
            aria-label="检索设置项"
          />
          {searchOpen && trimmed !== '' && (
            <div className="absolute left-0 right-0 top-full z-50 mt-1.5 max-h-80 overflow-y-auto rounded-card border border-line bg-s1 shadow-lg">
              {grouped.length === 0 ? (
                <div className="px-3 py-3 text-xs text-ink-5">没有匹配的设置项</div>
              ) : (
                grouped.map((g) => (
                  <div key={g.domain.key}>
                    <div className="sticky top-0 border-b border-line-soft bg-s2 px-3 py-1.5 text-[11px] font-medium leading-4 text-ink-5">
                      {g.domain.label}
                    </div>
                    {g.items.map((item) => {
                      const idx = flat.indexOf(item)
                      return (
                        <button
                          key={`${item.anchor}-${item.title}`}
                          type="button"
                          onMouseDown={(e) => {
                            e.preventDefault()
                            pickEntry(item)
                          }}
                          onMouseEnter={() => setActive(idx)}
                          className={cn(
                            'flex w-full items-center gap-2 px-3 py-1.5 text-left',
                            idx === active ? 'bg-s4' : 'hover:bg-s2',
                          )}
                        >
                          <span className="min-w-0 flex-1 truncate text-xs text-ink-1">{item.title}</span>
                          <span className="shrink-0 text-[11px] text-ink-5">{item.areaLabel}</span>
                        </button>
                      )
                    })}
                  </div>
                ))
              )}
            </div>
          )}
        </div>

        {/* 五域入口卡（图标 ＋ 名称 ＋ 域内一句话 ＋ 聚合改动徽标，§6.19） */}
        <div className="grid flex-1 gap-2 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-5">
          {DOMAINS.map((d) => {
            const Icon = d.icon
            const selected = domainKey === d.key
            const n = dirty.sumOf(d.sections)
            return (
              <button
                key={d.key}
                type="button"
                onClick={() => openDomain(d.key)}
                className={cn(
                  'rounded-lg border p-3 text-left transition-colors',
                  selected ? 'border-primary ring-1 ring-primary/20' : 'border-line hover:border-ink-4/60',
                )}
              >
                <div className="flex items-center gap-2">
                  <Icon className="h-4 w-4 text-ink-4" />
                  <span className="text-sm font-medium text-ink-1">{d.label}</span>
                  {n > 0 && (
                    <Tag color="warning" className="ml-auto px-1.5 py-0 text-[10px] leading-4" title={`${n} 项改动未保存`}>
                      {n}
                    </Tag>
                  )}
                </div>
                <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{d.desc}</p>
              </button>
            )
          })}
        </div>
      </div>

      {/* 当前域内容 */}
      {renderDomain()}
    </div>
  )
}

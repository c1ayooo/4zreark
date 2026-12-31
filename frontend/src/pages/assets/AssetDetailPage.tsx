import { useEffect, useState, type ReactNode } from 'react'
import { Link, useParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  ArrowLeft,
  Camera,
  ExternalLink,
  FileSearch,
  Fingerprint,
  GitBranch,
  Globe,
  Link2,
  Radar,
  RefreshCw,
  ScanSearch,
  Server,
  ShieldAlert,
  StickyNote,
} from 'lucide-react'
import { Badge, Button, Card, Descriptions, Image, Modal, Skeleton, Switch, Table, Tag, Tooltip } from 'antd'
import type { TableProps } from 'antd'
import { safeExternalURL } from '@/lib/safeUrl'

import {
  assetApi,
  type AssetEvent,
  type AssetFingerprintHit,
  type AssetRawRecord,
  type AssetRelation,
  type AssetVerification,
  type AssetVulnSummary,
  type Site,
} from '@/api/assets'
import { discoveryApi } from '@/api/discovery'
import { siteNotesApi, siteScreenshotApi, screenshotSettingsApi } from '@/api/siteNotes'
import { useAuthStore } from '@/store/auth'
import ProfileDrawer from '@/components/assets/ProfileDrawer'
import SiteSnapshotPanel from '@/components/assets/SiteSnapshotPanel'
import SiteNoteDrawer from '@/components/site/SiteNoteDrawer'
import { useToast } from '@/components/ui/use-toast'
import { cn, formatDate } from '@/lib/utils'
import { statusTagClass } from '@/components/ui/StatusTag'
import { CertExpiryTag, GovernanceCard } from './components/GovernanceCard'

type BadgeVariant = 'default' | 'secondary' | 'destructive' | 'outline' | 'success' | 'warning' | 'info'

// shadcn Badge variant → antd Tag 的主题配色（沿用原 CSS 变量，保持视觉不变）
const badgeCls = statusTagClass
const stateLabel: Record<string, string> = {
  reachable: '可访问',
  lost: '失联',
  archived: '已归档',
  pending: '待验证',
}

const stateVariant = (state: string): BadgeVariant => {
  if (state === 'reachable') return 'default'
  if (state === 'lost') return 'destructive'
  if (state === 'archived') return 'outline'
  return 'secondary'
}

const priorityVariant = (p: string): BadgeVariant => {
  if (p === 'p0' || p === 'p1') return 'destructive'
  if (p === 'p2') return 'default'
  if (p === 'p3') return 'secondary'
  return 'outline'
}

const verificationLabel: Record<string, string> = {
  verified: '已验证',
  reachable: '可达',
  unreachable: '不可达',
  inconclusive: '判不出',
  pending: '待验证',
  failed: '验证失败',
}

const verificationVariant = (status: string): BadgeVariant => {
  if (status === 'verified' || status === 'reachable') return 'success'
  if (status === 'unreachable' || status === 'failed') return 'destructive'
  if (status === 'inconclusive') return 'warning'
  return 'outline'
}

const eventLabel: Record<string, string> = {
  first_seen: '首次发现',
  attribute_change: '属性变化',
  reappear: '重新出现',
  lost: '失联',
  archived: '归档',
  restored: '恢复',
}

const relationLabel: Record<string, string> = {
  same_ip: '同 IP',
  same_icon: '同图标',
  same_fp: '同技术栈',
  domain_parent: '父子域',
  same_cert: '同证书',
  api_ref: 'API 引用',
  same_cert_org: '同证书组织',
  env_sibling: '环境兄弟域',
  same_body: '同响应体',
  same_cookie: '同 Cookie 集',
  same_js: '同 JS 框架',
  cname: 'CNAME',
  same_c_segment: '同 C 段',
  redirect: '跳转关系',
  same_icp_owner: '同 ICP 主体',
  same_person: '同 ICP 负责人',
}

const aliveLevelLabel: Record<string, string> = {
  business: '业务存活',
  auth_blocked: '鉴权拦截',
  app_error: '应用报错',
  not_found: '未找到页',
  app_not_ready: '端口通·HTTP 未就绪',
  unreachable: '不可达',
  unknown: '未知',
}

const aliveLevelColor: Record<string, string> = {
  business: 'green',
  auth_blocked: 'gold',
  app_error: 'volcano',
  not_found: 'cyan',
  app_not_ready: 'orange',
  unreachable: 'red',
  unknown: 'default',
}

const verdictClassLabel: Record<string, string> = {
  normal: '正常可扫',
  unknown: '未知',
  native_404: '原生 404',
  soft_200: '软 200（全 200 同形）',
  soft_redirect: '软跳转',
  uniform_error: '统一错误页',
  uniform_auth: '统一鉴权页',
  uniform_403: '统一 403 硬阻断',
}

const verdictClassColor: Record<string, string> = {
  normal: 'green',
  native_404: 'cyan',
  soft_200: 'orange',
  soft_redirect: 'orange',
  uniform_error: 'volcano',
  uniform_auth: 'gold',
  uniform_403: 'red',
  unknown: 'default',
}

const verdictOwnerLabel: Record<string, string> = {
  cdn_waf: 'CDN / WAF',
  gateway: '网关',
  app_framework: '应用框架',
  web_server: 'Web 服务器',
  access_control: '访问控制',
  unknown: '未知',
}

const verdictLayerLabel: Record<string, string> = {
  soft_404: '应用软 404',
  soft_redirect: '软跳转',
  app_404: '应用原生 404',
  waf: 'WAF 拦截',
  reverse_proxy: '反向代理 / 网关',
  access_control: '访问控制 / Web 服务器',
  app_auth: '应用鉴权',
  gateway_error: '网关错误页',
  uniform_error: '统一错误页',
  none: '无',
}

const fmtDate = (v?: string | null) => (v ? formatDate(v) : '—')

const hasKeys = (v?: Record<string, unknown> | null) => !!v && Object.keys(v).length > 0

function fmtValue(v: unknown): string {
  if (v === null || v === undefined) return '—'
  if (typeof v === 'string') return v || '—'
  if (typeof v === 'number' || typeof v === 'boolean') return String(v)
  try {
    return JSON.stringify(v)
  } catch {
    return String(v)
  }
}

function diffKeys(before: Record<string, unknown>, after: Record<string, unknown>): string[] {
  return [...new Set([...Object.keys(before ?? {}), ...Object.keys(after ?? {})])].filter(
    (k) => JSON.stringify(before?.[k]) !== JSON.stringify(after?.[k]),
  )
}

function Stat({
  icon: Icon,
  label,
  value,
  tone,
}: {
  icon: typeof Globe
  label: string
  value: ReactNode
  tone?: 'danger' | 'success'
}) {
  return (
    <Card styles={{ body: { padding: '10px 12px' } }}>
      <div className="flex items-center gap-2.5">
        <span
          className={cn(
            'flex size-8 shrink-0 items-center justify-center rounded-lg',
            tone === 'danger'
              ? 'bg-destructive/10 text-destructive'
              : tone === 'success'
                ? 'bg-emerald-500/10 text-emerald-600'
                : 'bg-primary/10 text-primary',
          )}
        >
          <Icon className="size-3.5" />
        </span>
        <div className="min-w-0">
          <div className="text-muted-foreground text-xs">{label}</div>
          <div className="truncate text-base font-semibold tabular-nums">{value}</div>
        </div>
      </div>
    </Card>
  )
}

function SectionCard({
  title,
  description,
  action,
  children,
}: {
  title: string
  description?: string
  action?: ReactNode
  children: ReactNode
}) {
  return (
    <Card
      title={
        <div>
          <div className="text-base font-medium">{title}</div>
          {description && (
            <p className="text-muted-foreground mt-1 text-xs font-normal">{description}</p>
          )}
        </div>
      }
      extra={action}
    >
      {children}
    </Card>
  )
}

// AssetVulns 是命中该站点的漏洞摘要：只读列表，深入治理去 /vulnerabilities。
function AssetVulns({ items }: { items: AssetVulnSummary[] }) {
  const severityLabel: Record<string, string> = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息' }
  const severityVariant: Record<string, BadgeVariant> = {
    critical: 'destructive', high: 'destructive', medium: 'warning',
  }
  if (items.length === 0) {
    return <p className="text-sm text-muted-foreground">该站点暂无命中漏洞。</p>
  }
  return (
    <div className="space-y-2">
      {items.map((v) => (
        <div key={v.id} className="rounded-md border px-3 py-2 text-sm">
          <div className="flex items-center justify-between gap-2">
            <span className="min-w-0 break-all font-medium">{v.name}</span>
            <Tag className={`${statusTagClass(severityVariant[v.severity] ?? 'secondary')} shrink-0`}>
              {severityLabel[v.severity] ?? v.severity}
            </Tag>
          </div>
          <div className="mt-1 break-all font-mono text-[11px] text-muted-foreground">{v.target}</div>
          <div className="mt-1 flex items-center gap-2 text-[11px] text-muted-foreground">
            {v.cve_ids.length > 0 && <span>{v.cve_ids.join(' / ')}</span>}
            <span>{formatDate(v.created_at)}</span>
          </div>
        </div>
      ))}
    </div>
  )
}

function Verifications({ items }: { items: AssetVerification[] }) {
  if (items.length === 0) {
    return <p className="text-muted-foreground py-4 text-sm">还没有验证记录</p>
  }
  return (
    <div className="space-y-2">
      {items.map((v) => (
        <div key={v.id} className="rounded-md border p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Tag className={badgeCls(verificationVariant(v.status))}>
                {verificationLabel[v.status] ?? v.status}
              </Tag>
              {v.http_status > 0 && <span className="font-mono text-xs">HTTP {v.http_status}</span>}
              <span className="text-muted-foreground text-xs">第 {v.attempts} 次</span>
            </div>
            <span className="text-muted-foreground text-xs">{fmtDate(v.observed_at)}</span>
          </div>
          {v.reason_code && <p className="mt-1 font-mono text-xs">{v.reason_code}</p>}
          {hasKeys(v.detail) && (
            <details className="mt-2">
              <summary className="text-muted-foreground cursor-pointer text-xs">验证详情</summary>
              <pre className="bg-muted mt-1 max-h-48 overflow-auto rounded p-2 text-[11px]">
                {JSON.stringify(v.detail, null, 2)}
              </pre>
            </details>
          )}
        </div>
      ))}
    </div>
  )
}

function Fingerprints({ items }: { items: AssetFingerprintHit[] }) {
  if (items.length === 0) {
    return <p className="text-muted-foreground py-4 text-sm">还没有指纹命中</p>
  }
  return (
    <div className="space-y-2">
      {items.map((f) => (
        <div key={f.rule_id} className="rounded-md border p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              <Fingerprint className="text-muted-foreground size-3.5 shrink-0" />
              <span className="truncate text-sm font-medium">{f.rule_name}</span>
              {f.category && <Tag>{f.category}</Tag>}
            </div>
            <span className="text-muted-foreground text-xs">{fmtDate(f.observed_at)}</span>
          </div>
          {f.record_id && (
            <p className="text-muted-foreground mt-1 font-mono text-[11px]">
              证据记录 #{f.record_id}
            </p>
          )}
          {hasKeys(f.evidence) && (
            <details className="mt-2">
              <summary className="text-muted-foreground cursor-pointer text-xs">命中证据</summary>
              <pre className="bg-muted mt-1 max-h-48 overflow-auto rounded p-2 text-[11px]">
                {JSON.stringify(f.evidence, null, 2)}
              </pre>
            </details>
          )}
        </div>
      ))}
    </div>
  )
}

function Events({ items }: { items: AssetEvent[] }) {
  if (items.length === 0) {
    return <p className="text-muted-foreground py-4 text-sm">还没有变更事件</p>
  }
  return (
    <div className="space-y-2">
      {items.map((e) => {
        const keys = diffKeys(e.before, e.after)
        return (
          <div key={e.id} className="rounded-md border p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Tag>{eventLabel[e.event_type] ?? e.event_type}</Tag>
                <span className="text-sm font-medium">{e.title}</span>
              </div>
              <span className="text-muted-foreground text-xs">{fmtDate(e.created_at)}</span>
            </div>
            {keys.length > 0 ? (
              <div className="mt-2 space-y-1 text-xs">
                {keys.map((k) => (
                  <div key={k} className="flex flex-wrap items-baseline gap-1">
                    <span className="text-muted-foreground font-mono">{k}</span>
                    <span className="text-muted-foreground line-through">{fmtValue(e.before?.[k])}</span>
                    <span className="text-muted-foreground">→</span>
                    <span className="font-medium">{fmtValue(e.after?.[k])}</span>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-muted-foreground mt-1 text-xs">无字段变化</p>
            )}
          </div>
        )
      })}
    </div>
  )
}


function Records({ items }: { items: AssetRawRecord[] }) {
  const [evidenceRow, setEvidenceRow] = useState<AssetRawRecord | null>(null)
  const recordColumns: TableProps<AssetRawRecord>['columns'] = [
    {
      title: '来源',
      dataIndex: 'source',
      key: 'source',
      render: (v: string, r) => <span className="text-xs">{r.collector || v}</span>,
    },
    {
      title: '观测地址',
      dataIndex: 'value',
      key: 'value',
      ellipsis: true,
      render: (v: string, r) => (
        <span className="flex items-center gap-1">
          <span className="max-w-[260px] truncate font-mono text-xs">{v}</span>
          {r.is_interface && (
            <Tag className={`${badgeCls('outline')} shrink-0 text-[10px]`}>接口</Tag>
          )}
          {r.is_crawler && (
            <Tag className={`${badgeCls('outline')} shrink-0 text-[10px]`}>爬虫</Tag>
          )}
        </span>
      ),
    },
    {
      title: '状态码',
      dataIndex: 'status_code',
      key: 'status_code',
      render: (v: number) => (
        <Tag className={badgeCls(v >= 200 && v < 400 ? 'default' : 'secondary')}>{v || '—'}</Tag>
      ),
    },
    {
      title: '标题',
      dataIndex: 'title',
      key: 'title',
      ellipsis: true,
      render: (v: string) => <span className="max-w-[220px] truncate text-sm">{v || '—'}</span>,
    },
    {
      title: '观测时间',
      dataIndex: 'observed_at',
      key: 'observed_at',
      render: (v: string) => (
        <span className="text-muted-foreground whitespace-nowrap text-xs">{fmtDate(v)}</span>
      ),
    },
    {
      title: '操作',
      key: 'evidence',
      width: 88,
      render: (_, r) =>
        hasKeys(r.evidence) ? (
          <Button
            type="text"
            size="small"
            icon={<FileSearch className="h-3.5 w-3.5" />}
            onClick={() => setEvidenceRow(r)}
          >
            证据
          </Button>
        ) : null,
    },
  ]
  if (items.length === 0) {
    return <p className="text-muted-foreground py-4 text-sm">还没有原始记录</p>
  }
  return (
    <>
    <Table
      columns={recordColumns}
      dataSource={items}
      rowKey="id"
      pagination={false}
    />
    <Modal
      open={!!evidenceRow}
      onCancel={() => setEvidenceRow(null)}
      title={evidenceRow ? `采集证据 · ${evidenceRow.value}` : '采集证据'}
      width={560}
      centered
      footer={null}
    >
      <pre className="bg-muted/50 max-h-[60vh] overflow-auto rounded-md border p-3 font-mono text-xs whitespace-pre-wrap break-all">
        {evidenceRow ? JSON.stringify(evidenceRow.evidence, null, 2) : ''}
      </pre>
    </Modal>
    </>
  )
}

function Relations({ items }: { items: AssetRelation[] }) {
  if (items.length === 0) {
    return (
      <p className="text-muted-foreground py-4 text-sm">
        暂无关系边。关系只从有原始记录证据的站点生成。
      </p>
    )
  }
  return (
    <div className="space-y-2">
      {items.map((r) => (
        <div key={r.id} className="rounded-md border p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              <Tag className={badgeCls('info')}>{relationLabel[r.type] ?? r.type}</Tag>
              <Link
                to={`/assets/${r.peer.id}`}
                className="text-primary min-w-0 truncate font-mono text-sm hover:underline"
              >
                {r.peer.host || r.peer.value}
              </Link>
              <span className="text-muted-foreground text-xs">
                置信度 {(r.confidence * 100).toFixed(0)}%
              </span>
            </div>
            <Link to={`/assets/${r.peer.id}`} className="text-muted-foreground text-xs">
              打开关联资产
            </Link>
          </div>
          {r.peer.title && <p className="text-muted-foreground mt-1 text-xs">{r.peer.title}</p>}
          {r.evidence.length > 0 ? (
            <ul className="mt-2 space-y-1">
              {r.evidence.map((ev) => (
                <li key={`${r.id}-${ev.record_id}`} className="text-xs">
                  <span className="text-muted-foreground">记录 #{ev.record_id}</span>
                  <span className="mx-1">·</span>
                  <span className="font-mono">{ev.source || '—'}</span>
                  <span className="mx-1">·</span>
                  <span className="break-all">{ev.value || ev.note || '—'}</span>
                  <span className="text-muted-foreground ml-1">({fmtDate(ev.observed_at)})</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-muted-foreground mt-1 text-xs">这条边没有可展示的证据记录</p>
          )}
        </div>
      ))}
    </div>
  )
}

/**
 * 站点截图取流（UI-DESIGN §9.10）：PNG 带不了 Authorization 头，走授权请求取 blob
 * 再 objectURL 展示，不拼可直开的图片 URL；内容按 sha256 寻址不可变，取一次即可。
 */
function SiteScreenshotImage({ sha }: { sha: string }) {
  const query = useQuery({
    queryKey: ['site-screenshot-image', sha],
    queryFn: () => siteScreenshotApi.image(sha),
    staleTime: Infinity,
  })
  const blob = query.data
  const [url, setUrl] = useState('')
  useEffect(() => {
    if (!blob) {
      setUrl('')
      return
    }
    const u = URL.createObjectURL(blob)
    setUrl(u)
    return () => URL.revokeObjectURL(u)
  }, [blob])

  if (query.isError) {
    return <p className="text-muted-foreground py-2 text-sm">截图取回失败，可能已被清理。</p>
  }
  if (!url) {
    return <Skeleton active title={false} paragraph={{ rows: 4 }} />
  }
  return <Image src={url} alt="站点截图" className="w-full rounded-md border" />
}

export default function AssetDetailPage() {
  const { id } = useParams<{ id: string }>()
  const idNum = Number(id)
  const validId = Number.isFinite(idNum) && idNum > 0
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const [refreshing, setRefreshing] = useState(false)

  const detailQuery = useQuery({
    queryKey: ['asset-detail', idNum],
    queryFn: () => assetApi.detail(idNum),
    enabled: validId,
  })

  // 资产即站点，路由 ID 直接对应 /sites/:id 的巡检接口
  const watchStatusQuery = useQuery({
    queryKey: ['site-watch-status', idNum],
    queryFn: () => discoveryApi.watchStatus(idNum),
    enabled: validId,
  })
  const watch = watchStatusQuery.data?.data

  const watchExcludeMutation = useMutation({
    mutationFn: (excluded: boolean) => discoveryApi.setWatchExcluded(idNum, excluded),
    onSuccess: () => {
      toast({ title: '巡检设置已保存' })
      queryClient.invalidateQueries({ queryKey: ['site-watch-status', idNum] })
    },
    onError: (e: any) => {
      toast({
        title: '保存巡检设置失败',
        description: e?.message || '请稍后重试',
        variant: 'destructive',
      })
    },
  })

  const probe = useMutation({
    mutationFn: () => assetApi.probe(idNum),
    onSuccess: (res) => {
      toast({ title: res.message || '探测完成' })
      queryClient.invalidateQueries({ queryKey: ['asset-detail', idNum] })
      queryClient.invalidateQueries({ queryKey: ['assets'] })
    },
    onError: (e: any) => {
      toast({
        title: '探测失败',
        description: e?.message || '请稍后重试',
        variant: 'destructive',
      })
    },
  })

  // —— 协作与画像（UI-DESIGN §6.13/§6.14/§6.11）：笔记入口带条数徽标、资产画像抽屉、截图预览/手动截图 ——
  const canCapture = useAuthStore((s) => s.user?.role === 'admin' || s.user?.role === 'operator')
  const [notesOpen, setNotesOpen] = useState(false)
  const [profileSite, setProfileSite] = useState<{ id: number; host: string } | null>(null)
  // 手动截图后的最新 sha（优先于站点行，等详情重取后两者一致）
  const [capturedSHA, setCapturedSHA] = useState('')

  // 笔记计数与抽屉共用 ['site-notes', id]，抽屉里发表/删除后徽标自动跟着变
  const notesQuery = useQuery({
    queryKey: ['site-notes', idNum],
    queryFn: () => siteNotesApi.list(idNum),
    enabled: validId,
  })
  const noteCount = notesQuery.data?.data.total ?? notesQuery.data?.data.items.length ?? 0

  // 截图模块开关（assets.screenshot.enabled，默认关）：只挡新拍摄，已存截图照常可看
  const shotSettingsQuery = useQuery({
    queryKey: ['site-screenshot-settings'],
    queryFn: screenshotSettingsApi.get,
    enabled: validId && canCapture,
    staleTime: 30_000,
  })
  const shotEnabled = shotSettingsQuery.data?.data.enabled ?? false
  const shotHint = '站点截图未开启，到设置 → 扫描安全开启'

  const captureMutation = useMutation({
    mutationFn: () => siteScreenshotApi.capture(idNum),
    onSuccess: (res) => {
      if (res.data?.sha256) setCapturedSHA(res.data.sha256)
      toast({ title: '截图完成' })
      queryClient.invalidateQueries({ queryKey: ['asset-detail', idNum] })
    },
    onError: (e: any) => {
      toast({
        title: '截图失败',
        description: e?.message || '浏览器缺失或目标拒报时无法截图',
        variant: 'destructive',
      })
    },
  })

  const refresh = async () => {
    setRefreshing(true)
    try {
      await detailQuery.refetch()
    } finally {
      setRefreshing(false)
    }
  }

  if (!validId) {
    return (
      <Card>
        <div className="text-muted-foreground flex flex-col items-center gap-3 py-10">
          资产 ID 不合法
          <Link to="/assets">
            <Button size="small">返回资产列表</Button>
          </Link>
        </div>
      </Card>
    )
  }

  if (detailQuery.isLoading) {
    return (
      <div className="space-y-4">
        <Card styles={{ body: { padding: 16 } }}>
          <Skeleton active title={false} paragraph={{ rows: 2 }} />
        </Card>
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
          {Array.from({ length: 5 }).map((_, i) => (
            <Card key={i} styles={{ body: { padding: 16 } }}>
              <Skeleton active title={false} paragraph={{ rows: 1 }} />
            </Card>
          ))}
        </div>
        <Card styles={{ body: { padding: 16 } }}>
          <Skeleton active title={false} paragraph={{ rows: 8 }} />
        </Card>
      </div>
    )
  }

  const detail = detailQuery.data?.data
  if (!detail) {
    return (
      <Card>
        <div className="text-muted-foreground flex flex-col items-center gap-3 py-10">
          <AlertTriangle className="text-destructive h-8 w-8" />
          {detailQuery.isError ? '资产详情加载失败' : '资产不存在'}
          <div className="flex gap-2">
            {detailQuery.isError && (
              <Button size="small" type="primary" onClick={() => detailQuery.refetch()}>
                重试
              </Button>
            )}
            <Link to="/assets">
              <Button size="small">返回资产列表</Button>
            </Link>
          </div>
        </div>
      </Card>
    )
  }

  const site: Site = detail.site
  const iconURL = site.icon_sha256 ? assetApi.iconURL(site.icon_sha256) : ''
  const endpoints = site.endpoints ?? []
  const shotSHA = capturedSHA || site.screenshot_sha256 || ''
  const verdict = site.soft404_verdict || null

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 items-start gap-3">
          <Link to={`/assets?project_id=${site.project_id}`} aria-label="返回资产列表">
            <Button type="text" aria-label="返回资产列表" icon={<ArrowLeft className="h-5 w-5" />} />
          </Link>
          {iconURL ? (
            <img
              src={iconURL}
              alt=""
              className="size-11 shrink-0 rounded-xl border bg-white object-contain p-1"
              onError={(e) => {
                (e.currentTarget as HTMLImageElement).style.visibility = 'hidden'
              }}
            />
          ) : (
            <span className="bg-muted flex size-11 shrink-0 items-center justify-center rounded-xl">
              <Globe className="size-5" />
            </span>
          )}
          <div className="min-w-0">
            <h1 className="truncate font-mono text-xl font-bold" title={site.host}>
              {site.host}
            </h1>
            <div className="text-muted-foreground mt-1 flex flex-wrap items-center gap-2 text-sm">
              <Link to={`/projects/${site.project_id}`} className="hover:text-foreground hover:underline">
                {site.project_name}
              </Link>
              <span>·</span>
              {(site.url || site.value) && (
                <span className="max-w-[360px] truncate font-mono text-xs" title={site.url || site.value}>
                  主入口 {site.url || site.value}
                </span>
              )}
              {site.title && (
                <>
                  <span>·</span>
                  <span className="max-w-[360px] truncate">{site.title}</span>
                </>
              )}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="small"
            icon={<ScanSearch className="mr-1 h-4 w-4" />}
            onClick={() => setProfileSite({ id: site.id, host: site.host })}
          >
            资产画像
          </Button>
          <Badge count={noteCount > 0 ? noteCount : undefined} size="small">
            <Button size="small" icon={<StickyNote className="mr-1 h-4 w-4" />} onClick={() => setNotesOpen(true)}>
              笔记
            </Button>
          </Badge>
          {!shotSHA && canCapture && (
            <Tooltip title={shotEnabled ? undefined : shotHint}>
              <span className="inline-flex">
                <Button
                  size="small"
                  icon={<Camera className="mr-1 h-4 w-4" />}
                  disabled={!shotEnabled}
                  loading={captureMutation.isPending}
                  onClick={() => captureMutation.mutate()}
                >
                  截图
                </Button>
              </span>
            </Tooltip>
          )}
          <Button size="small" onClick={refresh} disabled={refreshing}>
            <RefreshCw className={cn('mr-2 h-4 w-4', refreshing && 'animate-spin')} />
            刷新
          </Button>
          <Button size="small" onClick={() => probe.mutate()} disabled={probe.isPending}>
            <Radar className="mr-2 h-4 w-4" />
            真实探测
          </Button>
          {safeExternalURL(site.url || site.value) && (
            <Button size="small" href={safeExternalURL(site.url || site.value)} target="_blank" rel="noreferrer">
              <ExternalLink className="mr-2 h-4 w-4" />
              打开主入口
            </Button>
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Tag className={badgeCls(stateVariant(site.state))}>
          {stateLabel[site.state] ?? site.state}
        </Tag>
        {site.alive_level && (
          <Tag
            color={aliveLevelColor[site.alive_level] || 'default'}
            title="存活分级：由真实探测按 HTTP 结果写回（业务存活 > 鉴权拦截 > 应用报错 > 未找到页；端口通但 HTTP 失败记为未就绪）"
          >
            存活 · {aliveLevelLabel[site.alive_level] || site.alive_level}
          </Tag>
        )}
        <Tag className={badgeCls(priorityVariant(site.priority))} title={`风险评分 ${site.risk_score}`}>
          {site.priority ? site.priority.toUpperCase() : '—'} · {site.risk_score}
        </Tag>
        <Tag className={badgeCls(verificationVariant(site.verification_status))}>
          {verificationLabel[site.verification_status] ?? site.verification_status}
        </Tag>
        {endpoints.map((e) => (
          <Tag key={`${e.scheme}-${e.port}`} className="font-mono">
            {e.scheme}:{e.port}
            {e.status_code > 0 && ` · ${e.status_code}`}
          </Tag>
        ))}
      </div>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        <Stat icon={ShieldAlert} label="风险评分" value={`${site.risk_score} / 100`} />
        <Stat icon={Server} label="HTTP 状态" value={site.http_status || '—'} />
        <Stat icon={Link2} label="入口 / 原始记录" value={`${endpoints.length} / ${detail.records.length}`} />
        <Stat icon={Fingerprint} label="指纹命中" value={detail.fingerprints.length} />
        <Stat icon={GitBranch} label="关系边" value={detail.relations.length} />
      </div>

      {site.icp && (
        <div className="rounded-md border bg-muted/40 px-3 py-2 text-sm">
          <span className="text-muted-foreground">ICP 备案：</span>
          <span className="font-mono">{site.icp}</span>
          {site.icp_seen_at && (
            <span className="ml-2 text-xs text-muted-foreground">
              提取于 {site.icp_seen_at.slice(0, 10)}
            </span>
          )}
        </div>
      )}

      {site.cert_not_after && (
        <div className="flex items-center gap-2">
          <CertExpiryTag notAfter={site.cert_not_after} />
        </div>
      )}

      <SectionCard title="治理" description="星标 / 标签 / 备注：人工运营字段，扫描流程不会改动。">
        <GovernanceCard key={site.id} site={site} />
      </SectionCard>

      <SectionCard
        title="抗扫形态"
        description="目录扫描接入的随机路径探针判定：统一错误页 / 统一 403 / 软 200 会被标为不可扫并跳过路径扫描；归属与层级说明拦截发生在哪一层。"
      >
        {!verdict || !verdict.class ? (
          <p className="text-muted-foreground py-2 text-sm">
            尚未判定：该站点还没跑过接入抗扫判定的目录扫描，或任务使用的仍是旧版本节点。
          </p>
        ) : (
          <div className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Tag color={verdictClassColor[verdict.class] || 'default'}>
                {verdictClassLabel[verdict.class] || verdict.class}
              </Tag>
              {verdict.owner && (
                <Tag>归属 · {verdictOwnerLabel[verdict.owner] || verdict.owner}</Tag>
              )}
              {verdict.layer && (
                <Tag>层级 · {verdictLayerLabel[verdict.layer] || verdict.layer}</Tag>
              )}
              {verdict.status !== undefined && (
                <Tag className="font-mono">状态码 {verdict.status || '—'}</Tag>
              )}
              {verdict.scannable !== undefined && (
                <Tag color={verdict.scannable ? 'green' : 'red'}>
                  {verdict.scannable ? '可扫' : '跳过路径扫描'}
                </Tag>
              )}
              {verdict.probes !== undefined && verdict.probes > 0 && (
                <span className="text-xs text-muted-foreground">随机路径探针 {verdict.probes} 次</span>
              )}
            </div>
            {verdict.reason && <div className="text-sm">{verdict.reason}</div>}
            <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
              {verdict.server && <span>Server：{verdict.server}</span>}
              {verdict.title && <span>同形页标题：{verdict.title}</span>}
              {verdict.body_len !== undefined && verdict.body_len > 0 && (
                <span>正文长度：{verdict.body_len} 字节</span>
              )}
            </div>
          </div>
        )}
      </SectionCard>

      <div className="grid gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          <SectionCard
            title="入口"
            description="站点按 host 归并，http / https / 非标端口都保留在这里。"
          >
            {endpoints.length === 0 ? (
              <p className="text-muted-foreground py-4 text-sm">还没有入口记录</p>
            ) : (
              <Table
                columns={[
                  {
                    title: '协议',
                    dataIndex: 'scheme',
                    key: 'scheme',
                    render: (v: string) => <span className="font-mono text-sm">{v}</span>,
                  },
                  {
                    title: '端口',
                    dataIndex: 'port',
                    key: 'port',
                    render: (v: number) => <span className="font-mono text-sm">{v}</span>,
                  },
                  {
                    title: '最近状态码',
                    dataIndex: 'status_code',
                    key: 'status_code',
                    render: (v: number) => (
                      <Tag className={badgeCls(v > 0 ? 'default' : 'secondary')}>{v || '—'}</Tag>
                    ),
                  },
                ]}
                dataSource={endpoints}
                rowKey={(e) => `${e.scheme}-${e.port}`}
                pagination={false}
              />
            )}
          </SectionCard>

          <SectionCard
            title="关系与证据"
            description="只有两侧站点都有原始记录时才建边；证据来自 relation_evidence。"
          >
            <Relations items={detail.relations} />
          </SectionCard>

          <SectionCard
            title={`原始记录（${detail.records.length}）`}
            description="每次采集的观测证据，按时间倒序，最多展示 100 条。"
          >
            <Records items={detail.records} />
          </SectionCard>
        </div>

        <div className="space-y-4">
          <SectionCard
            title="采集状态"
            description="连通性退避与人工删除保护期。"
          >
            <Descriptions
              column={1}
              size="small"
              className="text-sm"
              items={[
                { key: 'first_seen', label: '首次发现', children: fmtDate(site.first_seen) },
                { key: 'last_seen', label: '最后发现', children: fmtDate(site.last_seen) },
                {
                  key: 'failures',
                  label: '连续失败',
                  children: (
                    <span className={site.consecutive_failures > 0 ? 'text-destructive' : ''}>
                      {site.consecutive_failures} / {site.max_attempts}
                    </span>
                  ),
                },
                { key: 'retry_step', label: '重试阶梯', children: `第 ${site.retry_step} 级` },
                { key: 'verified_at', label: '最近验证', children: fmtDate(site.verified_at) },
                {
                  key: 'next_verification_at',
                  label: '下次验证',
                  children: fmtDate(site.next_verification_at),
                },
              ]}
            />
            {site.cleanup_eligible && (
              <div className="text-destructive flex items-center gap-1 pt-1 text-xs">
                <AlertTriangle className="size-3.5" />
                已进入清理候选
              </div>
            )}
            {site.verification_reason && (
              <p className="text-muted-foreground border-t pt-2 text-xs">
                {site.verification_reason}
              </p>
            )}
          </SectionCard>

          <SectionCard
            title="内容巡检"
            description="巡航时抓取页面并比对内容指纹，用于发现挂马、黑页与改版。"
          >
            {watchStatusQuery.isLoading ? (
              <Skeleton active title={false} paragraph={{ rows: 2 }} />
            ) : !watch ? (
              <p className="text-muted-foreground py-2 text-sm">暂时拿不到巡检状态</p>
            ) : (
              <>
                <Descriptions
                  column={1}
                  size="small"
                  className="text-sm"
                  items={[
                    { key: 'checked', label: '上次检查', children: fmtDate(watch.content_checked_at) },
                    { key: 'changed', label: '最近变更', children: fmtDate(watch.content_changed_at) },
                  ]}
                />
                <div className="flex items-start justify-between gap-3 border-t pt-3">
                  <div>
                    <div className="text-sm font-medium">免巡检</div>
                    <p className="text-muted-foreground mt-1 text-xs">
                      打开后巡航跳过此站点的内容比对，适合登录页、无意义页面。
                    </p>
                  </div>
                  <Switch
                    checked={watch.watch_excluded}
                    loading={watchExcludeMutation.isPending}
                    onChange={(checked) => watchExcludeMutation.mutate(checked)}
                  />
                </div>
              </>
            )}
          </SectionCard>

          <SectionCard
            title="页面快照"
            description="内容巡检每次抓取后保存的快照时间线；可回看正文/原始 HTML，并对比相邻版本的正文差异。"
          >
            <SiteSnapshotPanel siteId={site.id} />
          </SectionCard>

          {shotSHA && (
            <SectionCard
              title="站点截图"
              description="最新一张快照，点击放大；内容按 sha256 寻址，重拍生成新图。"
              action={
                canCapture ? (
                  <Tooltip title={shotEnabled ? undefined : shotHint}>
                    <span className="inline-flex">
                      <Button
                        size="small"
                        icon={<Camera className="mr-1 h-3.5 w-3.5" />}
                        disabled={!shotEnabled}
                        loading={captureMutation.isPending}
                        onClick={() => captureMutation.mutate()}
                      >
                        重新截图
                      </Button>
                    </span>
                  </Tooltip>
                ) : undefined
              }
            >
              <SiteScreenshotImage sha={shotSHA} />
            </SectionCard>
          )}

          <SectionCard title="技术栈">
            {site.technology_stack.length === 0 ? (
              <p className="text-muted-foreground py-2 text-sm">还没有识别到技术栈</p>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {site.technology_stack.map((t) => (
                  <Tag key={t}>{t}</Tag>
                ))}
              </div>
            )}
          </SectionCard>

          <SectionCard title={`命中漏洞（${detail.vulns.length}）`}>
            <AssetVulns items={detail.vulns} />
          </SectionCard>

          <SectionCard title={`验证历史（${detail.verifications.length}）`}>
            <Verifications items={detail.verifications} />
          </SectionCard>

          <SectionCard title={`指纹命中（${detail.fingerprints.length}）`}>
            <Fingerprints items={detail.fingerprints} />
          </SectionCard>

          <SectionCard title={`变更事件（${detail.events.length}）`}>
            <Events items={detail.events} />
          </SectionCard>
        </div>
      </div>

      {/* 资产画像抽屉（§6.11）：条目跳转未接管时由 Drawer 兜底整页跳 /assets 对应页签 */}
      <ProfileDrawer site={profileSite} onClose={() => setProfileSite(null)} />

      {/* 站点笔记时间线（§6.14）：发表/删除后与头部计数徽标共用一条 query 缓存 */}
      <SiteNoteDrawer open={notesOpen} siteId={validId ? idNum : null} onClose={() => setNotesOpen(false)} />
    </div>
  )
}

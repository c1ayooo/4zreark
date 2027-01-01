import { useEffect, useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { Button, Checkbox, Drawer, Tag, Tooltip } from 'antd'
import {
  Copy,
  Download,
  FileLock,
  FileWarning,
  Fingerprint,
  Globe,
  Link,
  MapPin,
  Network,
  ScanSearch,
  Server,
  Share2,
  ShieldAlert,
  Waypoints,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { assetApi } from '@/api/assets'
import type {
  AssetDimension,
  AssetKind,
  AssetProfile,
  AssetProfileSection,
  ProfileCipItem,
  ProfileCertItem,
  ProfileDomainItem,
  ProfileFileLeakItem,
  ProfileIPItem,
  ProfileServiceItem,
  ProfileSiteItem,
  ProfileStatfingerItem,
  ProfileURLItem,
  ProfileVulnItem,
  ProfileWihItem,
} from '@/api/assets'
import { cn, formatDate } from '@/lib/utils'
import EmptyState from '@/components/common/EmptyState'
import { useToast } from '@/components/ui/use-toast'
import { severityLabel } from '@/pages/assets/components/AssetDetailDrawer'
import { siteLiveness } from '@/lib/siteLiveness'

/** 画像 11 段的展示元数据（键与后端 dimensions/counts 一致，UI-DESIGN §6.11 段集合） */
const SECTIONS: { key: string; label: string; icon: LucideIcon }[] = [
  { key: 'site', label: '站点', icon: Globe },
  { key: 'domain', label: '子域', icon: Share2 },
  { key: 'ip', label: 'IP', icon: MapPin },
  { key: 'cert', label: '证书', icon: FileLock },
  { key: 'service', label: '服务', icon: Server },
  { key: 'fileleak', label: '泄露', icon: FileWarning },
  { key: 'url', label: 'URL', icon: Link },
  { key: 'cip', label: 'C段', icon: Network },
  { key: 'stat_finger', label: '指纹统计', icon: Fingerprint },
  { key: 'wih', label: 'WIH', icon: Waypoints },
  { key: 'vuln', label: '风险', icon: ShieldAlert },
]

/** 条目跳转目标：站点/其它路由整页跳；页签跳转（kind/dim + q）优先交给宿主接管（同页写状态） */
export interface ProfileJumpTarget {
  siteId?: number
  /** 整页跳转的完整路径（如漏洞库） */
  path?: string
  /** 资产搜索的粒度（kind）/维度页签（dim）；q 为该页签的筛选词 */
  kind?: AssetKind
  dim?: AssetDimension
  q?: string
}

async function copyText(text: string) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text)
    return
  }
  // 非 HTTPS 环境退回临时 textarea（同 RecordDetailDrawer）
  const el = document.createElement('textarea')
  el.value = text
  document.body.appendChild(el)
  el.select()
  document.execCommand('copy')
  document.body.removeChild(el)
}

/** 单段条目渲染：紧凑列表，条目点击跳资产搜索对应页签（带目标筛选） */
function SectionItems({ section, items, host, jump }: {
  section: string
  items: unknown[]
  host: string
  jump: (t: ProfileJumpTarget) => void
}) {
  if (!items.length) {
    return <div className="px-3 py-2 text-[13px] text-muted-foreground">本段还没有数据。</div>
  }
  switch (section) {
    case 'site':
      return (
        <>
          {(items as ProfileSiteItem[]).map((s) => (
            <button
              key={String(s.id)}
              type="button"
              className="block w-full rounded px-3 py-1.5 text-left transition-colors hover:bg-muted"
              onClick={() => jump({ siteId: s.id })}
            >
              <div className="truncate font-mono text-[13px]">{s.url || `${s.protocol}://${host}:${s.port}`}</div>
              <div className="mt-0.5 flex items-center gap-2 text-xs text-muted-foreground">
                <span className="truncate">{s.title || '无标题'}</span>
                <span title={siteLiveness(s).title}>· {siteLiveness(s).label}</span>
                {s.ip && <span>· {s.ip}</span>}
                <span className="ml-auto shrink-0 tabular-nums">:{s.port} · {s.http_status || '—'}</span>
              </div>
            </button>
          ))}
        </>
      )
    case 'domain':
      return (
        <>
          {(items as ProfileDomainItem[]).map((d) => (
            <button
              key={d.host}
              type="button"
              className="flex w-full items-center gap-2 rounded px-3 py-1.5 text-left transition-colors hover:bg-muted"
              onClick={() => jump({ kind: 'domain', q: d.host })}
            >
              <span className="min-w-0 flex-1 truncate font-mono text-[13px]">{d.host}</span>
              <span className="shrink-0 text-xs tabular-nums text-muted-foreground">
                {d.site_count} 站点 · {formatDate(d.last_seen)}
              </span>
            </button>
          ))}
        </>
      )
    case 'ip':
      return (
        <>
          {(items as ProfileIPItem[]).map((it) => (
            <button
              key={it.ip}
              type="button"
              className="flex w-full items-center gap-2 rounded px-3 py-1.5 text-left transition-colors hover:bg-muted"
              onClick={() => jump({ kind: 'ip', q: it.ip })}
            >
              <span className="min-w-0 flex-1 truncate font-mono text-[13px]">{it.ip}</span>
              <span className="shrink-0 text-xs tabular-nums text-muted-foreground">
                {it.site_count} 站点 · {it.host_count} 域名
              </span>
            </button>
          ))}
        </>
      )
    case 'cert':
      return (
        <>
          {(items as ProfileCertItem[]).map((c, i) => (
            <button
              key={`${c.cert_sha256 || i}`}
              type="button"
              className="flex w-full items-center gap-2 rounded px-3 py-1.5 text-left transition-colors hover:bg-muted"
              onClick={() => jump({ dim: 'cert', q: host })}
            >
              <span className="min-w-0 flex-1 truncate text-[13px]">{c.cert_org || '未知颁发机构'}</span>
              <span className="shrink-0 text-xs tabular-nums text-muted-foreground">
                {c.not_after ? `到期 ${c.not_after.slice(0, 10)}` : '未采集到期'} · {c.site_count} 站点
              </span>
            </button>
          ))}
        </>
      )
    case 'service':
      return (
        <>
          {(items as ProfileServiceItem[]).map((s) => (
            <button
              key={`${s.scheme}-${s.port}`}
              type="button"
              className="flex w-full items-center gap-2 rounded px-3 py-1.5 text-left transition-colors hover:bg-muted"
              onClick={() => jump({ dim: 'service', q: host })}
            >
              <span className="font-mono text-[13px]">{s.scheme}:{s.port}</span>
              <span className="ml-auto shrink-0 text-xs tabular-nums text-muted-foreground">
                {s.site_count} 站点 · {s.status_code || '—'}
              </span>
            </button>
          ))}
        </>
      )
    case 'fileleak':
      return (
        <>
          {(items as ProfileFileLeakItem[]).map((f) => (
            <button
              key={f.id}
              type="button"
              className="block w-full rounded px-3 py-1.5 text-left transition-colors hover:bg-muted"
              onClick={() => jump({ dim: 'fileleak', q: host })}
            >
              <div className="truncate text-[13px]">{f.name || f.url || f.host}</div>
              <div className="mt-0.5 flex items-center gap-2 text-xs text-muted-foreground">
                {f.kind && <span>{f.kind}</span>}
                <span className="tabular-nums">{f.status_code || '—'}</span>
                <span className="ml-auto shrink-0 tabular-nums">{formatDate(f.created_at)}</span>
              </div>
            </button>
          ))}
        </>
      )
    case 'url':
      return (
        <>
          {(items as ProfileURLItem[]).map((u, i) => (
            <button
              key={`${u.url}-${i}`}
              type="button"
              className="flex w-full items-center gap-2 rounded px-3 py-1.5 text-left transition-colors hover:bg-muted"
              onClick={() => jump({ kind: 'record', q: host })}
            >
              <span className="min-w-0 flex-1 truncate font-mono text-[13px]" title={u.url}>{u.url}</span>
              <span className="shrink-0 text-xs tabular-nums text-muted-foreground">
                {u.method || 'GET'} · {u.status_code || '—'} · {formatDate(u.observed_at)}
              </span>
            </button>
          ))}
        </>
      )
    case 'cip':
      return (
        <>
          {(items as ProfileCipItem[]).map((c) => (
            <button
              key={c.ip}
              type="button"
              className="flex w-full items-center gap-2 rounded px-3 py-1.5 text-left transition-colors hover:bg-muted"
              onClick={() => jump({ dim: 'cip', q: c.ip })}
            >
              <span className="min-w-0 flex-1 truncate font-mono text-[13px]">{c.ip}</span>
              <span className="shrink-0 text-xs tabular-nums text-muted-foreground">
                {c.site_count} 站点 · {c.host_count} 域名
              </span>
            </button>
          ))}
        </>
      )
    case 'stat_finger':
      return (
        <>
          {(items as ProfileStatfingerItem[]).map((f) => (
            <button
              key={f.name}
              type="button"
              className="flex w-full items-center gap-2 rounded px-3 py-1.5 text-left transition-colors hover:bg-muted"
              onClick={() => jump({ q: `app="${f.name}"` })}
            >
              <span className="min-w-0 flex-1 truncate text-[13px]">{f.name}</span>
              <span className="shrink-0 text-xs tabular-nums text-muted-foreground">
                {f.site_count} 站点 · {formatDate(f.last_seen)}
              </span>
            </button>
          ))}
        </>
      )
    case 'wih':
      return (
        <>
          {(items as ProfileWihItem[]).map((w, i) => (
            <button
              key={`${w.url}-${i}`}
              type="button"
              className="flex w-full items-center gap-2 rounded px-3 py-1.5 text-left transition-colors hover:bg-muted"
              onClick={() => jump({ dim: 'wih', q: host })}
            >
              <span className="min-w-0 flex-1 truncate font-mono text-[13px]" title={w.url}>{w.url}</span>
              <span className="shrink-0 text-xs tabular-nums text-muted-foreground">
                {w.method || 'GET'} · {w.status_code || '—'}
              </span>
            </button>
          ))}
        </>
      )
    case 'vuln':
      return (
        <>
          {(items as ProfileVulnItem[]).map((v) => (
            <button
              key={v.id}
              type="button"
              className="block w-full rounded px-3 py-1.5 text-left transition-colors hover:bg-muted"
              onClick={() => jump({ path: `/vulnerabilities?q=${encodeURIComponent(v.name)}` })}
            >
              <div className="flex w-full items-center gap-2">
                <span className="min-w-0 flex-1 truncate text-[13px]">{v.name}</span>
                <Tag className={cn('shrink-0 text-[11px]', v.severity === 'critical' || v.severity === 'high' ? 'text-destructive' : '')}>
                  {severityLabel(v.severity)}
                </Tag>
              </div>
              <div className="mt-0.5 flex items-center gap-2 text-xs text-muted-foreground">
                <span className="truncate">{v.target || host}</span>
                <span className="ml-auto shrink-0 tabular-nums">{v.status} · {formatDate(v.created_at)}</span>
              </div>
            </button>
          ))}
        </>
      )
    default:
      return null
  }
}

/**
 * 资产画像抽屉（ARL-Next ChainDrawer，UI-DESIGN §6.11）：以站点为中心聚合 11 维计数与每维前 N 条。
 * - 计数芯片导航条：点击滚动到对应段，滚动跟随高亮；计数失败（null）显示「—」而非 0；0 置灰。
 * - 右端「隐藏空段」开关；单段查询失败在段内给重试（重取整份画像，其它段不受影响）。
 * - 头部：目标芯片（host）＋ 复制 ＋ 导出画像 JSON。
 * - 跳转：onJump 提供时（资产搜索宿主）同页写状态切页签；未提供则整页跳 /assets?…（详情页宿主复用）。
 */
export default function ProfileDrawer({
  site,
  onClose,
  onJump,
}: {
  site: { id: number; host: string } | null
  onClose: () => void
  /** 同页页签跳转接管：传入后 kind/dim/q 不经路由，由宿主直接写自己的筛选状态 */
  onJump?: (t: ProfileJumpTarget) => void
}) {
  const { toast } = useToast()
  const navigate = useNavigate()
  const [activeSection, setActiveSection] = useState('site')
  const [hideEmpty, setHideEmpty] = useState(false)
  const sectionRefs = useRef<Record<string, HTMLDivElement | null>>({})

  const query = useQuery({
    queryKey: ['asset-profile', site?.id],
    enabled: !!site,
    staleTime: 30_000,
    queryFn: () => assetApi.profile(site!.id),
  })
  const profile: AssetProfile | undefined = query.data?.data

  // 滚动跟随高亮：进视口的段写回 activeSection（chip 点击也会覆盖）
  useEffect(() => {
    if (!site || !profile) return
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) setActiveSection(e.target.id.replace('profile-section-', ''))
        }
      },
      { threshold: 0.15 },
    )
    for (const el of Object.values(sectionRefs.current)) el && io.observe(el)
    return () => io.disconnect()
  }, [site, profile])

  const jump = (t: ProfileJumpTarget) => {
    if (t.siteId) {
      onClose()
      navigate(`/assets/${t.siteId}`)
      return
    }
    if (t.path) {
      onClose()
      navigate(t.path)
      return
    }
    if (onJump) {
      onJump(t)
      onClose()
      return
    }
    // 兜底：宿主未接管时整页跳 /assets（其它页面复用画像时走这里，页面重挂载后按 URL 初始化）
    const p = new URLSearchParams()
    if (t.kind) p.set('kind', t.kind)
    if (t.dim) p.set('dim', t.dim)
    if (t.q) p.set('q', t.q)
    onClose()
    navigate(`/assets?${p.toString()}`)
  }

  const target = site?.host || profile?.host || ''
  const copyTarget = async () => {
    try {
      await copyText(target)
      toast({ title: '已复制到剪贴板' })
    } catch {
      toast({ title: '复制失败，请手动选择文本', variant: 'destructive' })
    }
  }

  const exportJSON = () => {
    if (!profile) return
    const blob = new Blob([JSON.stringify(profile, null, 2)], { type: 'application/json;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `asset-profile-${profile.site_id}-${new Date().toISOString().slice(0, 10)}.json`
    a.click()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  const visibleSections = useMemo(
    () =>
      SECTIONS.filter(({ key }) => {
        if (!hideEmpty) return true
        const count = profile?.counts?.[key]
        return count != null && count > 0
      }),
    [hideEmpty, profile],
  )

  return (
    <Drawer
      open={!!site}
      onClose={onClose}
      width={560}
      title={
        <div className="flex min-w-0 items-center gap-2">
          <ScanSearch className="h-4 w-4 shrink-0 text-muted-foreground" />
          <span className="shrink-0 text-sm font-semibold">资产画像</span>
          <span className="min-w-0 truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs" title={target}>
            {target}
          </span>
          <Tooltip title="复制目标">
            <button
              type="button"
              aria-label="复制目标"
              className="rounded p-1 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
              onClick={copyTarget}
            >
              <Copy className="h-3.5 w-3.5" />
            </button>
          </Tooltip>
          <span className="ml-auto shrink-0">
            <Button size="small" type="text" disabled={!profile} onClick={exportJSON}>
              <Download className="mr-1 h-3.5 w-3.5" /> 导出画像 JSON
            </Button>
          </span>
        </div>
      }
    >
      {query.isError ? (
        <EmptyState
          icon={ScanSearch}
          title="画像加载失败"
          description={query.error instanceof Error ? query.error.message : '服务端返回了错误，请重试。'}
          actions={<Button size="small" onClick={() => query.refetch()}>重试</Button>}
          className="border-0"
        />
      ) : query.isLoading || !profile ? (
        <div className="space-y-3" aria-label="画像加载中">
          {SECTIONS.map(({ key, label }) => (
            <div key={key} className="rounded-card border border-line bg-s1 p-3">
              <div className="mb-2 h-4 w-24 animate-pulse rounded bg-s4" aria-label={`${label}骨架`} />
              <div className="space-y-1.5">
                <div className="h-3.5 w-full animate-pulse rounded bg-s4" />
                <div className="h-3.5 w-2/3 animate-pulse rounded bg-s4" />
              </div>
            </div>
          ))}
        </div>
      ) : (
        <div className="space-y-3">
          {/* 计数芯片导航条（§5.4 芯片形态）：图标＋段名＋计数，右端隐藏空段开关 */}
          <div className="sticky top-0 z-10 -mx-1 flex flex-wrap items-center gap-1.5 bg-background px-1 pb-2 pt-1">
            {SECTIONS.map(({ key, label, icon: Icon }) => {
              const count = profile.counts?.[key]
              const dimmed = count === 0
              return (
                <button
                  key={key}
                  type="button"
                  onClick={() => {
                    setActiveSection(key)
                    sectionRefs.current[key]?.scrollIntoView({ behavior: 'smooth', block: 'start' })
                  }}
                  className={cn(
                    'inline-flex items-center gap-1 rounded-md border border-line px-2 py-1 text-xs transition-colors',
                    activeSection === key
                      ? 'bg-foreground text-background'
                      : 'bg-background text-ink-3 hover:bg-muted',
                    dimmed && 'opacity-50',
                  )}
                  title={count == null ? `${label}：查询失败` : `${label} ${count} 条`}
                >
                  <Icon className="h-3 w-3" />
                  {label}
                  <span className="tabular-nums">{count == null ? '—' : count > 999 ? '999+' : count}</span>
                </button>
              )
            })}
            <Checkbox
              className="ml-auto shrink-0 text-xs text-muted-foreground"
              checked={hideEmpty}
              onChange={(e) => setHideEmpty(e.target.checked)}
            >
              隐藏空段
            </Checkbox>
          </div>

          {visibleSections.map(({ key, label, icon: Icon }) => {
            const sec: AssetProfileSection = profile.dimensions?.[key] ?? { count: null, items: [] }
            const failed = sec.count == null
            return (
              <div
                key={key}
                id={`profile-section-${key}`}
                ref={(el) => {
                  sectionRefs.current[key] = el
                }}
                className="scroll-mt-14 rounded-card border border-line bg-s1"
              >
                <div className="flex items-center gap-2 border-b border-line-soft px-3 py-2">
                  <Icon className="h-3.5 w-3.5 text-muted-foreground" />
                  <span className="text-sm font-medium">{label}</span>
                  <span className="rounded bg-muted px-1.5 text-xs tabular-nums text-muted-foreground">
                    {failed ? '—' : (sec.count ?? 0).toLocaleString()}
                  </span>
                  {!failed && (sec.count ?? 0) > sec.items.length && (
                    <span className="text-xs text-muted-foreground">前 {sec.items.length} 条</span>
                  )}
                </div>
                {failed || sec.error ? (
                  <div className="flex items-center justify-between gap-2 px-3 py-2">
                    <span className="text-[13px] text-muted-foreground">{sec.error || '该段查询失败'}</span>
                    <Button size="small" type="text" onClick={() => query.refetch()}>
                      重试
                    </Button>
                  </div>
                ) : (
                  <div className="py-1">
                    <SectionItems section={key} items={sec.items} host={profile.host} jump={jump} />
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}
    </Drawer>
  )
}

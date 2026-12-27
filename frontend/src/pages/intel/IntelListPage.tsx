import { useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import {
  Archive,
  Crosshair,
  Download,
  Eye,
  Flame,
  RefreshCw,
  Search,
  Settings,
  Shield,
  AlertTriangle,
  Clock,
} from 'lucide-react'
import { Pagination, Select, Tooltip } from 'antd'
import { intelV2Api, type IntelItem, type IntelSeverity, type IntelSort, type IntelTier } from '@/api/intelV2'
import StatCard from '@/components/intel/StatCard'
import SeverityPill from '@/components/intel/SeverityPill'
import MaturityPill from '@/components/intel/MaturityPill'
import IdChip from '@/components/intel/IdChip'
import MetricChip from '@/components/intel/MetricChip'
import Tag from '@/components/intel/Tag'
import EmptyState from '@/components/common/EmptyState'
import { useToast } from '@/components/ui/use-toast'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { getErrorMessage } from '@/lib/errors'
import { cn } from '@/lib/utils'
import SegmentedControl from './components/SegmentedControl'
import FilterChip from './components/FilterChip'
import IntelSettingsModal from './components/IntelSettingsModal'
import MineEmptyHint from './components/MineEmptyHint'
import IntelPage from './IntelPage'
import { useAuthStore } from '@/store/auth'
import { fmtCvss, fmtDate, fmtEpss, fmtRelative } from './components/time'

// 漏洞情报列表（docs/UI-DESIGN.md §6.2，原型 P02）：
// 标题行（＋分层 FilterChip 组 ＋ 导出 CSV）→ 6 张 KPI 卡 → 筛选条 → 分层表格。
// 行结构按 §6.2 四行堆叠：标题 / AI 速览 / 编号芯片 / EPSS＋归档。点行进详情；
// 全部筛选条件写入 URL query（§4：?q= 承接全局搜索）。数据一律 TanStack Query，
// 列表 keepPreviousData；统计失败显示「—」并给重试，绝不显示成 0（§5.5）。
// 管理员另有页内切换「情报列表｜原始记录」（?tab=raw）：原始记录复用旧 /vuln-intel
// 页（IntelPage 内部保持原样，含设置弹窗与手动触发），非管理员隐藏切换并忽略 raw。

const SEVERITY_OPTIONS = [
  { value: '', label: '全部' },
  { value: 'critical', label: '严重' },
  { value: 'high', label: '高危' },
  { value: 'medium', label: '中危' },
  { value: 'low', label: '低危' },
] as const

const TIER_CHIPS: { value: IntelTier; label: string }[] = [
  { value: 'all', label: '全部漏洞' },
  { value: 't4', label: '实战验真 (T4)' },
  { value: 't2t4', label: '已归档有效 (T2-T4)' },
  { value: 'hunting', label: '高危待捕追踪' },
  { value: 't0', label: '仅公告 (T0)' },
]

const SORT_OPTIONS = [
  { value: 'cve', label: 'CVE 编号·最新（默认）' },
  { value: 'urgency', label: '按成熟度/紧迫度' },
  { value: 'first_seen', label: '按最新公开' },
  { value: 'created', label: '按最早入库' },
]

/** 表格列宽（§6.2：88px / 46% / 12% / 12% / 14% / 12% / 44px） */
const GRID_COLS =
  'grid grid-cols-[88px_minmax(0,46fr)_minmax(0,12fr)_minmax(0,12fr)_minmax(0,14fr)_minmax(0,12fr)_44px]'

/** 下拉年份：first_seen_at 的年份（§B.1 Year）；无年份枚举端点，按近五年提供 */
const YEAR_OPTIONS = (() => {
  const y = new Date().getFullYear()
  return [y, y - 1, y - 2, y - 3, y - 4].map(String)
})()

/** CSV 单元格公式注入防护：以 = + - @ 或制表符开头的单元格前置单引号（§9.4） */
function csvSafe(value: string): string {
  if (/^[=+\-@\t\r]/.test(value)) return `'${value}`
  return value
}

function csvEscape(value: string): string {
  const v = csvSafe(value ?? '')
  if (/[",\n]/.test(v)) return `"${v.replace(/"/g, '""')}"`
  return v
}

export default function IntelListPage() {
  const navigate = useNavigate()
  const { toast } = useToast()
  const [searchParams, setSearchParams] = useSearchParams()

  // —— 筛选状态全部以 URL 为唯一事实源（§4：刷新与分享后保持） ——
  const tier = (searchParams.get('tier') as IntelTier) || 'all'
  const severity = (searchParams.get('severity') || '') as IntelSeverity | ''
  const withoutCve = searchParams.get('without_cve') === '1'
  // mine 参数历史上写过 '1'（页内芯片）与 'true'（关注清单深链 /intel?mine=true）两种值，两者都认
  const mineParam = searchParams.get('mine')
  const mineHit = mineParam === '1' || mineParam === 'true'
  const year = searchParams.get('year') || ''
  const sort = (searchParams.get('sort') as IntelSort) || 'cve'
  const urlQ = searchParams.get('q') || ''
  const page = Math.max(1, Number(searchParams.get('page')) || 1)

  // 情报模块设置与「原始记录」切换仅管理员可见（写接口本身也是管理员限定）。
  // ?tab=raw 渲染旧 /vuln-intel 原始情报页；非 admin 忽略 raw，一律落在情报列表。
  const isAdmin = useAuthStore((s) => s.user?.role === 'admin')
  const showRaw = isAdmin && searchParams.get('tab') === 'raw'

  const [rawQ, setRawQ] = useState(urlQ)
  const debouncedQ = useDebouncedValue(rawQ, 300)
  // 全局搜索从外部写入 ?q= 时回填输入框
  useEffect(() => {
    setRawQ(urlQ)
  }, [urlQ])
  // 输入防抖收敛后写回 URL（300ms，§6.2）
  useEffect(() => {
    if (debouncedQ === urlQ) return
    patchParams({ q: debouncedQ || null, page: null })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [debouncedQ])

  /** 更新 URL query；任何筛选变化都把 page 重置回第一页 */
  function patchParams(patch: Record<string, string | null>) {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev)
        for (const [k, v] of Object.entries(patch)) {
          if (v == null || v === '') next.delete(k)
          else next.set(k, v)
        }
        return next
      },
      { replace: true }
    )
  }

  // —— 列表查询（keepPreviousData：翻页/筛选项切换时不闪空；原始记录页签下不发请求） ——
  const listQuery = useQuery({
    queryKey: ['intelV2', 'list', { tier, severity, withoutCve, mineHit, year, sort, q: urlQ, page }],
    queryFn: () =>
      intelV2Api.list({
        tier,
        severity: severity || undefined,
        without_cve: withoutCve,
        mine_hit: mineHit,
        year: year || undefined,
        sort,
        q: urlQ || undefined,
        page,
        pageSize: 20,
      }),
    placeholderData: keepPreviousData,
    enabled: !showRaw,
  })

  // —— KPI（一个端点出 6 张卡；失败显示 — ＋ 重试，不显示 0） ——
  const kpiQuery = useQuery({
    queryKey: ['intelV2', 'overview-kpis'],
    queryFn: () => intelV2Api.overviewKpis(),
    enabled: !showRaw,
  })
  const kpis = kpiQuery.data
  const sevCount = (s: IntelSeverity) => kpis?.by_severity?.find((x) => x.severity === s)?.count

  // —— 导出 CSV（服务端导出端点未在契约 §D 中定义，前端按当前筛选逐页拉取并本地生成，
  //     上限 1000 行；公式注入防护见 csvSafe） ——
  const [exporting, setExporting] = useState(false)
  async function onExportCsv() {
    setExporting(true)
    try {
      const base = {
        tier,
        severity: severity || undefined,
        without_cve: withoutCve,
        mine_hit: mineHit,
        year: year || undefined,
        sort,
        q: urlQ || undefined,
      }
      const rows: IntelItem[] = []
      for (let p = 1; p <= 10; p++) {
        const r = await intelV2Api.list({ ...base, page: p, pageSize: 100 })
        rows.push(...r.items)
        if (r.items.length === 0 || rows.length >= r.total) break
      }
      const header = [
        'VP编号',
        '标题',
        '严重度',
        '成熟度',
        '紧迫度',
        'CVSS',
        'EPSS(%)',
        'KEV',
        '命中我方资产',
        'CVE',
        '外部编号',
        '影响组件',
        'AI评分',
        '投毒风险(%)',
        '本地归档份数',
        '公开时间',
        '更新时间',
        '来源',
        '原文URL',
      ]
      const lines = [header.join(',')]
      for (const it of rows) {
        lines.push(
          [
            it.vp_id ?? '',
            it.title,
            it.severity,
            it.maturity ?? '',
            it.urgency != null ? String(it.urgency) : '',
            fmtCvss(it.cvss_score) ?? '',
            fmtEpss(it.epss) ?? '',
            it.kev ? '是' : '否',
            it.mine_hit ? '是' : '否',
            it.cve ?? '',
            (it.alias_ids ?? []).map((a) => a.id_value).join(';'),
            (it.affected ?? []).join(';'),
            it.ai_quality_score != null ? String(it.ai_quality_score) : '',
            it.poison_risk != null ? String(it.poison_risk) : '',
            String(it.artifact_counts?.archived ?? 0),
            fmtDate(it.disclosure),
            fmtDate(it.updated_at),
            it.source_name ?? '',
            it.source_url ?? '',
          ]
            .map(csvEscape)
            .join(',')
        )
      }
      const blob = new Blob([`\ufeff${lines.join('\n')}`], { type: 'text/csv;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `intel-${new Date().toISOString().slice(0, 10)}.csv`
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
      toast({ title: `已导出 ${rows.length} 条情报` })
    } catch (e) {
      toast({ title: getErrorMessage(e, '导出失败'), variant: 'destructive' })
    } finally {
      setExporting(false)
    }
  }

  const items = listQuery.data?.items ?? []
  const total = listQuery.data?.total ?? 0

  const [showSettings, setShowSettings] = useState(false)

  return (
    <div className="space-y-3.5">

      {/* 管理员页内切换：情报列表｜原始记录（?tab=raw）；非 admin 不渲染 */}
      {isAdmin && (
        <div>
          <SegmentedControl
            ariaLabel="情报视图切换"
            value={showRaw ? 'raw' : 'list'}
            onChange={(v) => patchParams({ tab: v === 'raw' ? 'raw' : null })}
            options={[
              { value: 'list', label: '情报列表' },
              { value: 'raw', label: '原始记录' },
            ]}
          />
        </div>
      )}

      {showRaw ? (
        // 原始记录：旧 /vuln-intel 页原样嵌入（自带设置弹窗与手动触发，内部不动）
        <IntelPage />
      ) : (
        <>
        {/* 标题行：标题 ＋ 副标题；右侧分层 FilterChip 组 ＋ 导出 CSV */}
        <header className="flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
        <div className="min-w-0">
          <h1 className="text-xl font-semibold leading-7 text-ink-1">漏洞情报</h1>
          <p className="mt-1 text-xs text-ink-5">
            已归并漏洞情报库（支持 CVE / GHSA / CNVD / 无编号国产组件），按验证成熟度与紧迫度分层
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex flex-wrap items-center gap-2">
            {TIER_CHIPS.map((chip) => (
              <FilterChip
                key={chip.value}
                active={tier === chip.value}
                onClick={() => patchParams({ tier: chip.value === 'all' ? null : chip.value, page: null })}
              >
                {chip.label}
              </FilterChip>
            ))}
          </div>
          <button
            type="button"
            onClick={onExportCsv}
            disabled={exporting}
            className="inline-flex h-7 items-center gap-1.5 rounded-ctl border border-line bg-s1 px-2.5 text-xs text-ink-3 transition-colors hover:bg-s4 disabled:opacity-60"
          >
            <Download className="h-3.5 w-3.5" aria-hidden />
            {exporting ? '导出中…' : '导出 CSV'}
          </button>
          {isAdmin && (
            <button
              type="button"
              onClick={() => setShowSettings(true)}
              title="情报模块设置"
              aria-label="情报模块设置"
              className="inline-flex h-7 w-7 items-center justify-center rounded-ctl border border-line bg-s1 text-ink-3 transition-colors hover:bg-s4"
            >
              <Settings className="h-3.5 w-3.5" aria-hidden />
            </button>
          )}
        </div>
      </header>

      <IntelSettingsModal open={showSettings} onClose={() => setShowSettings(false)} />

      {/* 6 张 KPI 卡（无副行）：数值来自 /intel/stats/overview；图标与数字同行（P02） */}
      <div className="grid grid-cols-2 gap-3.5 md:grid-cols-3 min-[1440px]:grid-cols-6">
        <StatCard
          loading={kpiQuery.isPending}
          error={kpiQuery.isError}
          onRetry={() => kpiQuery.refetch()}
          label="漏洞总数"
          value={
            <span className="flex items-center gap-2">
              <Shield className="h-5 w-5 text-ink-4" aria-hidden />
              {kpis?.total}
            </span>
          }
        />
        <StatCard
          loading={kpiQuery.isPending}
          error={kpiQuery.isError}
          onRetry={() => kpiQuery.refetch()}
          label="已归档有效 (T2-T4)"
          valueClassName="text-ok-deep"
          value={
            <span className="flex items-center gap-2">
              <Archive className="h-5 w-5 text-ok" aria-hidden />
              {kpis?.archived_valid}
            </span>
          }
        />
        <StatCard
          loading={kpiQuery.isPending}
          error={kpiQuery.isError}
          onRetry={() => kpiQuery.refetch()}
          label="严重"
          valueClassName="text-sev-critical"
          value={
            <span className="flex items-center gap-2">
              <Flame className="h-5 w-5 text-sev-critical" aria-hidden />
              {sevCount('critical')}
            </span>
          }
        />
        <StatCard
          loading={kpiQuery.isPending}
          error={kpiQuery.isError}
          onRetry={() => kpiQuery.refetch()}
          label="高危"
          valueClassName="text-sev-high"
          value={
            <span className="flex items-center gap-2">
              <AlertTriangle className="h-5 w-5 text-sev-high" aria-hidden />
              {sevCount('high')}
            </span>
          }
        />
        <StatCard
          loading={kpiQuery.isPending}
          error={kpiQuery.isError}
          onRetry={() => kpiQuery.refetch()}
          label="高危待捕队列"
          valueClassName="text-warn-icon"
          value={
            <span className="flex items-center gap-2">
              <Clock className="h-5 w-5 text-warn-icon" aria-hidden />
              {kpis?.hunting}
            </span>
          }
        />
        <StatCard
          loading={kpiQuery.isPending}
          error={kpiQuery.isError}
          onRetry={() => kpiQuery.refetch()}
          label="CISA KEV 在野"
          valueClassName="text-primary"
          value={kpis?.kev}
        />
      </div>

      {/* 预设视图（可直链，§6.2）：三枚芯片只操作既有 URL 参数——
          高危待捕 = ?tier=hunting（服务端 ListHunting 口径＝严重/高危且成熟度 < T2）；
          命中我方 = ?mine=1（词库或真实资产命中任一；「命中我方」是唯一入口，悬停说明口径，
          空结果时下方给 MineEmptyHint 讲两个来源的规模与出口）；
          投毒预警：GET /api/intel 无投毒过滤参数（repo.IntelFilter 无该字段），置灰占位。 */}
      <div className="flex flex-wrap items-center gap-2">
        <span className="shrink-0 text-xs text-ink-5">预设视图</span>
        <FilterChip
          icon={Clock}
          active={tier === 'hunting'}
          pressed={tier === 'hunting'}
          onClick={() => patchParams({ tier: tier === 'hunting' ? null : 'hunting', page: null })}
        >
          高危待捕
        </FilterChip>
        <Tooltip
          title={
            '命中我方 ＝ ① 关注词库命中：我方产品词 × 情报标题/描述/受影响组件；' +
            '② 站点指纹命中：情报受影响组件 × 资产组内站点的指纹（只关联 KEV 在野或已有 PoC 的情报）。' +
            '我方产品在「关注清单」里维护。'
          }
        >
          {/* FilterChip 不转发 ref，包一层 DOM 节点让 Tooltip 定位（antd Tooltip 需要 ref 挂到元素上） */}
          <span className="inline-flex">
            <FilterChip
              icon={Crosshair}
              active={mineHit}
              pressed={mineHit}
              onClick={() => patchParams({ mine: mineHit ? null : '1', page: null })}
            >
              命中我方
            </FilterChip>
          </span>
        </Tooltip>
        <FilterChip icon={AlertTriangle} disabled title="列表接口暂不支持按投毒风险筛选，可先看详情页的疑似投毒标记">
          投毒预警
        </FilterChip>
      </div>

      {/* 筛选条：搜索（防抖 300ms）/ 严重度分段 / 仅无 CVE / 年份 / 排序 / 总数 */}
      <div className="flex flex-wrap items-center gap-2.5">
        <div className="relative w-[260px] max-w-full">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-6" aria-hidden />
          <input
            value={rawQ}
            onChange={(e) => setRawQ(e.target.value)}
            placeholder="检索 CVE、组件、标题..."
            aria-label="检索 CVE、组件、标题"
            className="h-7 w-full rounded-ctl border border-line bg-page pl-8 pr-2.5 text-xs text-ink-2 placeholder:text-ink-6 focus:outline-none focus:ring-1 focus:ring-ink-4"
          />
        </div>
        <SegmentedControl
          ariaLabel="严重度筛选"
          options={SEVERITY_OPTIONS.map((o) => ({ value: o.value, label: o.label }))}
          value={severity}
          onChange={(v) => patchParams({ severity: v || null, page: null })}
        />
        <FilterChip
          active={withoutCve}
          onClick={() => patchParams({ without_cve: withoutCve ? null : '1', page: null })}
        >
          仅无 CVE 洞
        </FilterChip>
        <Select
          size="small"
          value={year || null}
          onChange={(v) => patchParams({ year: v || null, page: null })}
          placeholder="全部年份"
          className="min-w-[104px]"
          options={[{ value: '', label: '全部年份' }, ...YEAR_OPTIONS.map((y) => ({ value: y, label: `${y} 年` }))]}
        />
        <Select
          size="small"
          value={sort}
          onChange={(v) => patchParams({ sort: v === 'cve' ? null : v, page: null })}
          className="min-w-[140px]"
          options={SORT_OPTIONS}
        />
        <span className="ml-auto shrink-0 text-xs text-ink-5">
          共 {listQuery.isError ? '—' : total} 条记录
        </span>
      </div>

      {/* 表格（§5.7）：表头 surface.2 36px；行 surface.1、行间 1px line.soft、悬停 surface.2、整行可点 */}
      <div className="overflow-hidden rounded-card border border-line bg-s1">
        <div className={cn(GRID_COLS, 'border-b border-line-soft bg-s2')}>
          {['严重度', '漏洞名称与编号', '影响组件', '验证成熟度', 'AI 研判', '公开 / 更新时间', '操作'].map((h, i) => (
            <div
              key={h}
              className={cn(
                'flex h-9 items-center px-3 text-xs font-medium text-ink-4',
                i === 0 && 'pl-4',
                i === 6 && 'justify-center pr-4'
              )}
            >
              {h}
            </div>
          ))}
        </div>

        {listQuery.isError ? (
          <div className="flex items-center justify-between gap-3 px-4 py-6">
            <span className="text-sm text-poison-text">情报列表加载失败：{getErrorMessage(listQuery.error, '未知错误')}</span>
            <button
              type="button"
              onClick={() => listQuery.refetch()}
              className="inline-flex h-7 items-center gap-1.5 rounded-ctl border border-line bg-s1 px-2.5 text-xs text-ink-3 hover:bg-s4"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              重试
            </button>
          </div>
        ) : listQuery.isPending ? (
          <div className="space-y-3 px-4 py-5">
            {Array.from({ length: 6 }).map((_, i) => (
              <div key={i} className="space-y-2" aria-hidden>
                <div className="h-4 w-2/3 animate-pulse rounded bg-s4 motion-reduce:animate-none" />
                <div className="h-3 w-1/2 animate-pulse rounded bg-s4 motion-reduce:animate-none" />
                <div className="h-3 w-1/3 animate-pulse rounded bg-s4 motion-reduce:animate-none" />
              </div>
            ))}
          </div>
        ) : items.length === 0 ? (
          <div className="py-10">
            {mineHit ? (
              // 「命中我方」空态：讲清两个命中来源的当前规模与维护出口（§6.2）
              <MineEmptyHint />
            ) : (
              <EmptyState
                icon={Shield}
                title="没有匹配的漏洞情报"
                description="调整分层芯片、严重度或关键词后再试；数据来自统一情报实体的多源归并与同步任务。"
              />
            )}
          </div>
        ) : (
          <div>
            {items.map((it) => (
              <IntelRow key={it.vp_id ?? it.unique_key} item={it} onOpen={() => navigate(`/intel/${encodeURIComponent(it.vp_id ?? it.unique_key)}`)} />
            ))}
          </div>
        )}

        {/* 分页放表尾右侧（§5.7） */}
        {!listQuery.isError && !listQuery.isPending && total > 0 && (
          <div className="flex items-center justify-end border-t border-line-soft px-3 py-2">
            <Pagination
              size="small"
              current={page}
              pageSize={20}
              total={total}
              showSizeChanger={false}
              onChange={(p) => patchParams({ page: p > 1 ? String(p) : null })}
            />
          </div>
        )}
      </div>
        </>
      )}
    </div>
  )
}

/** 表格行：按 §6.2「漏洞名称与编号」列四行堆叠 */
function IntelRow({ item, onOpen }: { item: IntelItem; onOpen: () => void }) {
  const epssText = fmtEpss(item.epss)
  const cvssText = fmtCvss(item.cvss_score)
  const archived = item.artifact_counts?.archived ?? 0
  const poisoned = (item.poison_risk ?? 0) >= 40
  return (
    <div
      role="button"
      tabIndex={0}
      onClick={onOpen}
      onKeyDown={(e) => {
        if (e.key === 'Enter') onOpen()
      }}
      className={cn(GRID_COLS, 'cursor-pointer border-b border-line-soft transition-colors last:border-b-0 hover:bg-s2')}
    >
      {/* 严重度 */}
      <div className="flex items-start px-3 py-3 pl-4">
        <SeverityPill severity={item.severity} variant="solid" />
      </div>

      {/* 漏洞名称与编号：标题 / AI 速览 / 编号芯片 / EPSS＋归档 */}
      <div className="flex min-w-0 flex-col gap-1.5 px-3 py-2.5">
        <div className="truncate text-[13px] font-semibold leading-5 text-ink-1" title={item.title}>
          {item.title}
        </div>
        {(item.summary_zh ?? '').trim() !== '' && (
          <div className="flex min-w-0 items-center gap-1.5">
            <Tag tone="ai" className="shrink-0">
              AI 速览
            </Tag>
            <span className="min-w-0 flex-1 truncate text-xs leading-4 text-ink-4" title={item.summary_zh}>
              {item.summary_zh}
            </span>
          </div>
        )}
        <div className="flex flex-wrap items-center gap-1.5">
          {item.vp_id && <IdChip value={item.vp_id} muted />}
          {(item.alias_ids ?? []).map((a) => (
            <IdChip key={`${a.id_type}-${a.id_value}`} value={a.id_value} />
          ))}
          {!item.vp_id && item.cve && <IdChip value={item.cve} />}
          {item.kev && <MetricChip kind="kev">KEV 在野</MetricChip>}
          {cvssText && <MetricChip kind="cvss">CVSS {cvssText}</MetricChip>}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {epssText && <MetricChip kind="epss">EPSS {epssText}</MetricChip>}
          {archived > 0 && <MetricChip kind="archive">本地归档 {archived} 份</MetricChip>}
        </div>
      </div>

      {/* 影响组件：单枚芯片 */}
      <div className="flex min-w-0 items-center px-3 py-3">
        {(item.affected ?? []).length > 0 ? (
          <span
            title={item.affected?.[0]}
            className="inline-flex h-6 max-w-full items-center rounded-chip border border-line bg-s4 px-2 text-xs leading-none text-ink-3"
          >
            <span className="truncate">{item.affected?.[0]}</span>
          </span>
        ) : (
          <span className="text-xs text-ink-6">—</span>
        )}
      </div>

      {/* 验证成熟度：MaturityPill ＋ 紧迫度 */}
      <div className="flex min-w-0 flex-col items-start gap-1.5 px-3 py-3">
        {item.maturity ? (
          <MaturityPill tier={item.maturity} />
        ) : (
          <span className="text-xs text-ink-6">—</span>
        )}
        {item.urgency != null && (
          <span className="font-mono text-xs leading-4 text-ink-4">紧迫度 {item.urgency}/100</span>
        )}
      </div>

      {/* AI 研判：评分 ＋ 疑似投毒 */}
      <div className="flex min-w-0 flex-col items-start gap-1.5 px-3 py-3">
        {item.ai_quality_score != null ? (
          <span className="text-[13px] font-semibold leading-5 text-ok">AI 评分 {item.ai_quality_score}</span>
        ) : (
          <span className="text-xs leading-5 text-ink-6">未研判</span>
        )}
        {poisoned && (
          <span className="inline-flex h-5 items-center gap-1 rounded-full border border-poison bg-poison-bg px-2 text-[11px] leading-none text-poison-text">
            <AlertTriangle className="h-3 w-3" aria-hidden />
            疑似投毒 {item.poison_risk}%
          </span>
        )}
      </div>

      {/* 公开 / 更新时间 */}
      <div className="flex min-w-0 flex-col gap-1 px-3 py-3 text-xs leading-4">
        <span className="flex items-baseline gap-1.5">
          <span className="shrink-0 text-ink-5">公开</span>
          <span className="truncate font-mono text-ink-1">{fmtDate(item.disclosure)}</span>
        </span>
        <span className="flex items-baseline gap-1.5 text-ink-5">
          <span className="shrink-0">更新</span>
          <span className="truncate">{fmtRelative(item.updated_at)}</span>
        </span>
      </div>

      {/* 操作：眼睛（打开详情） */}
      <div className="flex items-center justify-center py-3 pr-4">
        <button
          type="button"
          aria-label="查看详情"
          title="查看详情"
          onClick={(e) => {
            e.stopPropagation()
            onOpen()
          }}
          className="inline-flex h-7 w-7 items-center justify-center rounded-ctl text-ink-4 transition-colors hover:bg-s4 hover:text-ink-1"
        >
          <Eye className="h-4 w-4" aria-hidden />
        </button>
      </div>
    </div>
  )
}

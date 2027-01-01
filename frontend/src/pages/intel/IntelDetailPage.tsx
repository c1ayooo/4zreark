import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'
import { useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Archive,
  ArrowLeft,
  ArrowUpRight,
  Check,
  CheckCircle2,
  ChevronDown,
  Copy,
  Crosshair,
  Download,
  File as FileIcon,

  FileText,
  Globe,
  RefreshCw,
  Rows,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Columns,
  AlertTriangle,
  UploadCloud,
  type LucideIcon,
} from 'lucide-react'
import { Select } from 'antd'
import {
  KvPanel,
  SectionCard,
  TabsBar,
  CodeViewer,
  CommandBar,
  FileChipBar,
  SeverityPill,
  MaturityPill,
  IdChip,
  Tag,
  GradeBadge,
  copyText,
  type KvItem,
} from '@/components/intel'
import { MarkdownLite } from '@/components/chat/MarkdownLite'
import EmptyState from '@/components/common/EmptyState'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { safeExternalURL } from '@/lib/safeUrl'
import { cn } from '@/lib/utils'
import {
  intelV2Api,
  type IntelAnalysis,
  type IntelAnalyzeResult,
  type IntelArtifact,
  type IntelArtifactDetail,
  type IntelArtifactSnapshot,
  type IntelAudit,
  type IntelHttpPair,
  type IntelItem,
} from '@/api/intelV2'
import { useAuthStore } from '@/store/auth'
import { useConfirm } from '@/components/common/confirm-provider'
import SegmentedControl from './components/SegmentedControl'
import { fmtBytes, fmtCvss, fmtDate, fmtDateTime, fmtEpss, fmtRelative, idTypeLabel, VERIFY_FORM_LABELS } from './components/time'

// 漏洞详情（docs/UI-DESIGN.md §6.3，原型 P03–P06）：
// 公共头部（返回＋标题＋VP 芯片＋严重度＋成熟度＋导出离线案件）＋ TabsBar（计数，?tab= 写 URL）：
//   overview  概览与 AI 研判：摘要卡 / 资产暴露面指纹卡 / AI 报告卡 ＋ 右栏 KvPanel（450px 粘性）
//   http      HTTP 请求/响应：工具条 ＋ 左右两卡（变量代入只在复制时替换 Host，平台不发包）
//   detect    漏洞检测：左精选载体列表（336px）＋ 右 CodeViewer ＋ CommandBar（占位目标）
//   source    本地归档源码：FileChipBar ＋ 版本下拉 ＋ FileTree ＋ CodeViewer ＋ 右栏 KvPanel
// 安全规则（§9）：PoC / 报告按文本渲染；外链过 safeExternalURL；命令条只给占位目标；
// AI 产出带 AI 标识。所有列表/卡片加载、错误、空三态显式。

const TAB_KEYS = ['overview', 'http', 'detect', 'source'] as const
type DetailTab = (typeof TAB_KEYS)[number]

/** 随机 marker（重新生成报文变量；纯本地展示与复制，不发包） */
function randomMarker(): string {
  const chars = 'abcdefghijkmnopqrstuvwxyz23456789'
  let out = ''
  for (let i = 0; i < 12; i++) out += chars[Math.floor(Math.random() * chars.length)]
  return out
}

/** 外链跳转（§9.3：过 safeExternalURL，新窗口 ＋ noopener noreferrer） */
function openExternal(raw: string | undefined, toast: (o: { title: string; variant?: 'destructive' }) => void) {
  const url = safeExternalURL(raw)
  if (!url) {
    toast({ title: '原文链接不可用', variant: 'destructive' })
    return
  }
  window.open(url, '_blank', 'noopener,noreferrer')
}

export default function IntelDetailPage() {
  const { vpId = '' } = useParams<{ vpId: string }>()
  const navigate = useNavigate()
  const { toast } = useToast()
  const [searchParams, setSearchParams] = useSearchParams()

  const rawTab = searchParams.get('tab')
  const tab: DetailTab = TAB_KEYS.includes(rawTab as DetailTab) ? (rawTab as DetailTab) : 'overview'
  function switchTab(next: string) {
    setSearchParams(next === 'overview' ? {} : { tab: next }, { replace: true })
  }

  // —— 实体 ——
  const entityQuery = useQuery({
    queryKey: ['intelV2', 'entity', vpId],
    queryFn: () => intelV2Api.entity(vpId),
    enabled: vpId !== '',
  })
  const entity = entityQuery.data?.entity
  // 详情响应的真实载体计数在顶层（entity.artifact_counts 是零值占位，见 GetEntity）
  const counts = entityQuery.data?.artifact_counts ?? entity?.artifact_counts

  // —— Tab 计数 / 内容数据 ——
  const artifactsQuery = useQuery({
    queryKey: ['intelV2', 'artifacts', vpId],
    queryFn: () => intelV2Api.artifacts(vpId, { pageSize: 100 }),
    enabled: vpId !== '',
  })
  const httpPairsQuery = useQuery({
    queryKey: ['intelV2', 'http-pairs', vpId],
    queryFn: () => intelV2Api.httpPairs(vpId),
    enabled: vpId !== '',
  })
  const analysisQuery = useQuery({
    queryKey: ['intelV2', 'analysis', vpId],
    queryFn: () => intelV2Api.analysis(vpId),
    enabled: vpId !== '' && tab === 'overview',
  })
  const exposureQuery = useQuery({
    queryKey: ['intelV2', 'exposure', vpId],
    queryFn: () => intelV2Api.exposureQueries(vpId),
    enabled: vpId !== '' && tab === 'overview',
  })
  const auditsQuery = useQuery({
    queryKey: ['intelV2', 'audits', vpId],
    queryFn: () => intelV2Api.audits(vpId),
    enabled: vpId !== '' && (tab === 'detect' || tab === 'source'),
  })

  const artifacts = artifactsQuery.data?.items ?? []
  const httpPairs = httpPairsQuery.data ?? []

  // Tab 计数（P03 TabsBar 文案带计数）：HTTP＝报文数；检测＝载体数；源码＝已归档份数
  const detectCount =
    artifactsQuery.data?.total ??
    (counts ? counts.nuclei_yaml + counts.script : undefined)
  const sourceCount = counts?.archived

  // —— 导出离线案件（服务端生成 zip，Content-Disposition 附件） ——
  const [exporting, setExporting] = useState(false)
  async function onExportCase() {
    setExporting(true)
    try {
      await intelV2Api.exportCase(vpId)
      toast({ title: '离线案件已导出' })
    } catch (e) {
      toast({ title: getErrorMessage(e, '导出离线案件失败'), variant: 'destructive' })
    } finally {
      setExporting(false)
    }
  }

  // —— 管理员动作（硬规则 4：真实出网 / AI 用量 / 对外推送默认关，管理员显式触发）。
  // 入口仅 admin 可见；动作前 useConfirm 二次确认；成功 toast 并失效相关 query；失败中文报错。
  const isAdmin = useAuthStore((s) => s.user?.role === 'admin')
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [busyAction, setBusyAction] = useState('')

  async function runAdminAction(
    key: string,
    opts: {
      title: string
      description?: string
      confirmText?: string
      destructive?: boolean
      action: () => Promise<unknown>
      success: (res: unknown) => string
      invalidate: string[][]
    }
  ) {
    const ok = await confirm({
      title: opts.title,
      description: opts.description,
      confirmText: opts.confirmText,
      destructive: opts.destructive,
    })
    if (!ok) return
    setBusyAction(key)
    try {
      const res = await opts.action()
      toast({ title: opts.success(res) })
      for (const k of opts.invalidate) queryClient.invalidateQueries({ queryKey: k })
    } catch (e) {
      toast({ title: getErrorMessage(e, '操作失败'), variant: 'destructive' })
    } finally {
      setBusyAction('')
    }
  }

  const adminActions = {
    /** AI 深度研判（overview 报告卡工具行） */
      analyze: () =>
        runAdminAction('analyze', {
          title: '运行 AI 深度研判？',
          description: '将调用大模型生成研判报告并逐字校验证据引用，计入 AI 用量与成本。',
          confirmText: '开始研判',
          action: () => intelV2Api.analyze(vpId),
          success: (res) => {
            const a = res as IntelAnalyzeResult | null
            return a?.quality_score != null ? `研判完成，质量分 ${a.quality_score}/100` : '研判完成'
          },
          invalidate: [
            ['intelV2', 'analysis', vpId],
            ['intelV2', 'entity', vpId],
          ],
        }),
      /** 生成 FOFA / 鹰图排查指纹（overview 排查指纹卡工具行） */
      generateExposure: () =>
        runAdminAction('exposure', {
          title: '生成资产暴露面排查指纹？',
          description: 'AI 生成 FOFA / 鹰图排查语句并通过本地语法校验（不走发包检测），计入 AI 用量。',
          confirmText: '生成',
          action: () => intelV2Api.generateExposure(vpId),
          success: (res) => `已生成 ${(res as unknown[]).length} 条排查语句`,
          invalidate: [['intelV2', 'exposure', vpId]],
        }),
      /** 静态推演 HTTP 报文（http Tab 工具行；不发包） */
      deriveHttpPairs: () =>
        runAdminAction('derive', {
          title: '静态推演 HTTP 请求/响应报文？',
          description: '从已归档载体静态推演报文与匹配特征，平台不发送任何网络请求。',
          confirmText: '开始推演',
          action: () => intelV2Api.deriveHttpPairs(vpId),
          success: (res) => `已推演 ${(res as { derived: number }).derived} 条报文`,
          invalidate: [['intelV2', 'http-pairs', vpId]],
        }),
      /** 批量归档实体公开载体（detect Tab 工具行；真实出网） */
      archiveEntity: () =>
        runAdminAction('archive-entity', {
          title: '归档该实体的公开载体？',
          description: '将真实出网抓取 GitHub 仓库快照并本地归档（仅处理尚无快照的仓库载体）。',
          confirmText: '开始归档',
          action: () => intelV2Api.archiveEntity(vpId),
          success: (res) => `已归档 ${(res as { archived: number }).archived} 份载体`,
          invalidate: [
            ['intelV2', 'artifacts', vpId],
            ['intelV2', 'entity', vpId],
            ['intelV2', 'audits', vpId],
          ],
        }),
      /** 归档单个载体（detect Tab 选中载体动作；真实出网） */
      archiveArtifact: (id: number) =>
        runAdminAction(`archive-artifact-${id}`, {
          title: '归档此载体？',
          description: '将真实出网抓取该仓库快照，过结构/语法校验与 L1 静态审计后本地归档。',
          confirmText: '开始归档',
          action: () => intelV2Api.archiveArtifact(id),
          success: () => '载体已归档',
          invalidate: [
            ['intelV2', 'artifacts', vpId],
            ['intelV2', 'artifact-detail'],
            ['intelV2', 'snapshots'],
            ['intelV2', 'entity', vpId],
          ],
        }),
      /** 防投毒审计（detect Tab 工具行；L1 恒跑，L2 按模块开关计 AI 用量） */
      runAudit: () =>
        runAdminAction('audit', {
          title: '运行防投毒审计？',
          description: '对该实体全部载体跑静态审计；L2 AI 审计按模块开关执行并计入用量。',
          confirmText: '开始审计',
          action: () => intelV2Api.runAudit(vpId),
          success: (res) => `已审计 ${(res as { results: unknown[] }).results.length} 份载体`,
          invalidate: [
            ['intelV2', 'audits', vpId],
            ['intelV2', 'artifacts', vpId],
            ['intelV2', 'entity', vpId],
          ],
        }),
      /** 发布已归档且审计通过的 nuclei 模板到模板仓（source Tab；对外推送） */
      publish: (pocId: number) =>
        runAdminAction(`publish-${pocId}`, {
          title: '发布该载体到模板仓？',
          description: '将把这份已归档、审计通过的 Neutron 模板推送到模板仓（对外推送动作）。',
          confirmText: '发布',
          destructive: true,
          action: () => intelV2Api.publishArtifact(pocId),
          success: (res) => {
            const r = res as { skipped?: string; path?: string }
            if (r?.skipped) return `已跳过：${r.skipped}`
            return r?.path ? `已发布到模板仓：${r.path}` : '已提交发布'
          },
          invalidate: [
            ['intelV2', 'artifacts', vpId],
            ['intelV2', 'entity', vpId],
          ],
        }),
  }

  if (entityQuery.isPending) {
    return (
      <div className="space-y-3.5">
        <div className="h-9 w-2/3 animate-pulse rounded bg-s4 motion-reduce:animate-none" aria-hidden />
        <div className="h-9 w-96 animate-pulse rounded bg-s4 motion-reduce:animate-none" aria-hidden />
        <div className="grid gap-3.5 xl:grid-cols-[minmax(0,1fr)_450px]">
          <div className="space-y-3.5">
            <div className="h-64 animate-pulse rounded-card bg-s4 motion-reduce:animate-none" aria-hidden />
            <div className="h-72 animate-pulse rounded-card bg-s4 motion-reduce:animate-none" aria-hidden />
          </div>
          <div className="h-80 animate-pulse rounded-card bg-s4 motion-reduce:animate-none" aria-hidden />
        </div>
      </div>
    )
  }

  if (entityQuery.isError || !entity) {
    return (
      <div className="pt-10">
        <EmptyState
          icon={Shield}
          title="漏洞详情加载失败"
          description={getErrorMessage(entityQuery.error, '该漏洞实体不存在或尚未归并出 VP 编号')}
          actions={
            <>
              <button
                type="button"
                onClick={() => entityQuery.refetch()}
                className="inline-flex h-8 items-center rounded-ctl bg-inverse px-3 text-xs font-medium text-inverse-fg"
              >
                重试
              </button>
              <button
                type="button"
                onClick={() => navigate('/intel')}
                className="inline-flex h-8 items-center rounded-ctl border border-line bg-s1 px-3 text-xs text-ink-3 hover:bg-s4"
              >
                返回列表
              </button>
            </>
          }
        />
      </div>
    )
  }

  const tabs = [
    { key: 'overview', label: '概览与 AI 研判' },
    { key: 'http', label: 'HTTP 请求/响应', count: httpPairs.length || undefined },
    { key: 'detect', label: '漏洞检测', count: detectCount || undefined },
    { key: 'source', label: '本地归档源码', count: sourceCount || undefined },
  ]

  return (
    <div className="space-y-3.5">
      {/* 公共头部（§6.3）：返回 → 盾 → 标题 → VP 芯片 → 严重度 → 成熟度；右侧导出离线案件 */}
      <header className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <button
          type="button"
          aria-label="返回"
          title="返回"
          onClick={() => navigate(-1)}
          className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-ctl text-ink-4 transition-colors hover:bg-s4 hover:text-ink-1"
        >
          <ArrowLeft className="h-4 w-4" aria-hidden />
        </button>
        <Shield className="h-5 w-5 shrink-0 text-ink-4" aria-hidden />
        <h1 className="min-w-0 flex-1 truncate text-lg font-semibold leading-7 text-ink-1" title={entity.title}>
          {entity.title}
        </h1>
        {(entity.vp_id || vpId) && <IdChip value={entity.vp_id ?? vpId} muted />}
        <SeverityPill severity={entity.severity} variant="outline" />
        {entity.maturity && <MaturityPill tier={entity.maturity} />}
        {/* 命中我方资产（词库或真实资产命中任一；点击回列表看全部命中，?mine=1 可直链） */}
        {entity.mine_hit && (
          <button
            type="button"
            onClick={() => navigate('/intel?mine=1')}
            title="命中我方资产：关注词库或资产组内真实资产命中，点击查看全部命中情报"
            className="inline-flex h-7 shrink-0 items-center gap-1 rounded-ctl border border-warn bg-transparent px-2 text-xs leading-none text-warn-text transition-colors hover:bg-s2"
          >
            <Crosshair className="h-3.5 w-3.5" aria-hidden />
            命中我方资产
          </button>
        )}
        <button
          type="button"
          onClick={onExportCase}
          disabled={exporting}
          className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-ctl bg-inverse px-3 text-xs font-medium text-inverse-fg transition-opacity hover:opacity-90 disabled:opacity-60"
        >
          <Download className="h-3.5 w-3.5" aria-hidden />
          {exporting ? '导出中…' : '导出离线案件 (.zip)'}
        </button>
      </header>

      <TabsBar tabs={tabs} active={tab} onChange={switchTab} />

      {tab === 'overview' && (
        <OverviewTab
          entity={entity}
          archivedCount={counts?.archived ?? 0}
          analysisQuery={analysisQuery}
          exposureQuery={exposureQuery}
          onOpenSource={(url) => openExternal(url, toast)}
          onToast={toast}
          admin={isAdmin}
          busy={busyAction}
          onAnalyze={adminActions.analyze}
          onGenerateExposure={adminActions.generateExposure}
        />
      )}
      {tab === 'http' && (
        <HttpTab
          pairs={httpPairs}
          loading={httpPairsQuery.isPending}
          onToast={toast}
          admin={isAdmin}
          busy={busyAction}
          onDerive={adminActions.deriveHttpPairs}
        />
      )}
      {tab === 'detect' && (
        <DetectTab
          artifacts={artifacts}
          loading={artifactsQuery.isPending}
          audits={auditsQuery.data ?? []}
          onToast={toast}
          onGoSource={() => switchTab('source')}
          admin={isAdmin}
          busy={busyAction}
          onArchiveEntity={adminActions.archiveEntity}
          onRunAudit={adminActions.runAudit}
          onArchiveArtifact={adminActions.archiveArtifact}
        />
      )}
      {tab === 'source' && (
        <SourceTab
          entity={entity}
          archivedCount={counts?.archived ?? 0}
          artifacts={artifacts}
          loading={artifactsQuery.isPending}
          audits={auditsQuery.data ?? []}
          admin={isAdmin}
          busy={busyAction}
          onPublish={adminActions.publish}
        />
      )}
    </div>
  )
}

// —— 右栏 KvPanel（§5.8 固定字段序） ——

function buildKvItems(entity: IntelItem, archivedCount: number): KvItem[] {
  const archived = archivedCount > 0
  const cweText =
    entity.cwes && entity.cwes.length > 0 ? entity.cwes.map((c) => `CWE-${c}`).join('、') : undefined
  const components = entity.affected?.join(' / ')
  return [
    {
      label: '漏洞 ID',
      value: entity.vp_id ? <IdChip value={entity.vp_id} muted /> : <span className="text-ink-5">—</span>,
    },
    { label: '严重等级', value: <SeverityPill severity={entity.severity} variant="outline" /> },
    {
      label: '验证成熟度',
      value: entity.maturity ? <MaturityPill tier={entity.maturity} /> : <span className="text-ink-5">—</span>,
    },
    {
      label: '验证形态',
      value: VERIFY_FORM_LABELS[entity.verify_form ?? 'unknown'] ?? '待评',
      valueClassName: entity.verify_form === 'remote_http' || entity.verify_form === 'remote_net' ? 'text-ok' : undefined,
    },
    { label: '紧迫度指数', value: entity.urgency != null ? `${entity.urgency} / 100` : '—' },
    {
      label: 'CVSS / EPSS',
      value: `${fmtCvss(entity.cvss_score) ?? '—'} / ${fmtEpss(entity.epss) ?? '—'}`,
    },
    {
      label: '漏洞类型',
      value: cweText ?? '—',
      valueClassName: 'whitespace-normal break-all',
    },
    {
      label: '涉及组件',
      value: components ?? '—',
      valueClassName: 'whitespace-normal break-all',
    },
    {
      label: '受影响版本',
      value: entity.affected?.join('、') ?? '—',
      valueClassName: 'whitespace-normal break-all',
    },
    {
      label: '本地归档',
      value: archived ? (
        <span className="inline-flex items-center gap-1 text-ok">
          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden />
          已归档
        </span>
      ) : (
        <span className="text-ink-5">未归档</span>
      ),
    },
    { label: '公开时间', value: fmtDate(entity.disclosure) },
    {
      label: '首次入库 / 更新',
      value: `${fmtDateTime(entity.first_seen_at ?? entity.created_at)} · ${fmtRelative(entity.updated_at)}`,
    },
  ]
}

function KvAside({ entity, archivedCount }: { entity: IntelItem; archivedCount: number }) {
  return (
    <aside className="w-full shrink-0 xl:sticky xl:top-6 xl:w-[450px]">
      <KvPanel title="状态与属性" items={buildKvItems(entity, archivedCount)} />
    </aside>
  )
}

// —— 概览与 AI 研判（P03） ——

interface ToastFn {
  (o: { title: string; variant?: 'destructive' }): void
}

function OverviewTab({
  entity,
  archivedCount,
  analysisQuery,
  exposureQuery,
  onOpenSource,
  onToast,
  admin,
  busy,
  onAnalyze,
  onGenerateExposure,
}: {
  entity: IntelItem
  archivedCount: number
  analysisQuery: { data: IntelAnalysis | null | undefined; isPending: boolean; isError: boolean; error: unknown; refetch: () => void }
  exposureQuery: { data: { engine: 'fofa' | 'hunter'; query: string }[] | undefined; isPending: boolean; isError: boolean; error: unknown; refetch: () => void }
  onOpenSource: (url?: string) => void
  onToast: ToastFn
  /** 管理员动作入口（仅 admin 可见，硬规则 4） */
  admin: boolean
  busy: string
  onAnalyze: () => void
  onGenerateExposure: () => void
}) {
  const aliases = entity.alias_ids ?? (entity.cve ? [{ id_type: 'cve', id_value: entity.cve }] : [])
  const analysis = analysisQuery.data
  const exposures = exposureQuery.data ?? []

  return (
    <div className="flex flex-col gap-3.5 xl:flex-row xl:items-start">
      <div className="min-w-0 flex-1 space-y-3.5">
        {/* 摘要卡：AI 中文提炼 ＋ AI 速览/查看原文 联动按钮组 ＋ 多编号芯片 */}
        <SectionCard
          title={
            <span className="flex items-center gap-2">
              摘要
              <Tag tone="core">AI 中文提炼</Tag>
            </span>
          }
          extra={
            <div className="inline-flex items-center gap-0.5 rounded-lg bg-s3 p-0.5">
              <span className="inline-flex h-6 items-center gap-1 rounded-md border border-line bg-s4 px-2 text-xs text-ink-1">
                <Sparkles className="h-3.5 w-3.5" aria-hidden />
                AI 速览
              </span>
              <button
                type="button"
                onClick={() => onOpenSource(entity.source_url)}
                title={entity.source_url ? `原文：${safeExternalURL(entity.source_url) ?? ''}` : undefined}
                className="inline-flex h-6 items-center gap-1 rounded-md border border-transparent px-2 text-xs text-ink-5 transition-colors hover:text-ink-3"
              >
                <FileText className="h-3.5 w-3.5" aria-hidden />
                查看原文
              </button>
            </div>
          }
        >
          <p className="text-[15px] leading-[1.8] text-ink-3">
            {(entity.summary_zh ?? '').trim() !== '' ? (
              entity.summary_zh
            ) : (
              <span className="text-ink-5">暂无 AI 中文速览（研判流水线生成后展示）</span>
            )}
          </p>
          {aliases.length > 0 && (
            <div className="mt-3.5 flex flex-wrap gap-1.5 border-t border-line-soft pt-3.5">
              {aliases.map((a) => (
                <span
                  key={`${a.id_type}-${a.id_value}`}
                  className="inline-flex h-6 items-center gap-1.5 rounded-chip bg-s3 px-2 text-xs leading-none"
                >
                  <span className="text-ink-5">{idTypeLabel(a.id_type)}:</span>
                  <span className="font-mono text-ink-1">{a.id_value}</span>
                </span>
              ))}
            </div>
          )}
        </SectionCard>

        {/* 资产暴露面排查指纹卡（防御自查参考；管理员可手动触发生成） */}
        <SectionCard
          title="资产暴露面排查指纹（防御自查参考）"
          extra={
            <div className="flex items-center gap-2">
              <span className="text-xs text-ink-4">已通过 FOFA / 鹰图严格安全语法校验</span>
              {admin && (
                <AdminToolButton
                  icon={Crosshair}
                  label="生成排查指纹"
                  loading={busy === 'exposure'}
                  disabled={busy !== ''}
                  onClick={onGenerateExposure}
                  title="AI 生成 FOFA / 鹰图排查语句并通过本地语法校验（计入 AI 用量）"
                />
              )}
            </div>
          }
        >
          {exposureQuery.isError ? (
            <InlineError message="排查指纹加载失败" onRetry={() => exposureQuery.refetch()} />
          ) : exposureQuery.isPending ? (
            <SkeletonLines rows={2} />
          ) : exposures.length === 0 ? (
            <p className="py-2 text-xs text-ink-5">暂无排查指纹（AI 生成并通过语法校验后展示）</p>
          ) : (
            <div className="space-y-2.5">
              {exposures.map((q, i) => (
                <ExposureRow key={`${q.engine}-${i}`} engine={q.engine} query={q.query} onToast={onToast} />
              ))}
            </div>
          )}
        </SectionCard>

        {/* AI 深度研判与防投毒审计报告卡 */}
        <ReportCard
          analysis={analysis}
          loading={analysisQuery.isPending}
          error={analysisQuery.isError}
          onRetry={() => analysisQuery.refetch()}
          onToast={onToast}
          admin={admin}
          busy={busy}
          onAnalyze={onAnalyze}
        />
      </div>
      <KvAside entity={entity} archivedCount={archivedCount} />
    </div>
  )
}

/** 暴露面排查一行：引擎名 ＋ 语句块 ＋ 复制 / 跳FOFA（跳图） */
function ExposureRow({
  engine,
  query,
  onToast,
}: {
  engine: 'fofa' | 'hunter'
  query: string
  onToast: ToastFn
}) {
  const jumpURL = useMemo(() => {
    if (engine === 'fofa') {
      const b64 = btoa(unescape(encodeURIComponent(query)))
      return safeExternalURL(`https://fofa.info/result?qbase64=${b64}`)
    }
    return safeExternalURL(`https://hunter.qianxin.com/page/searchResult?search=${encodeURIComponent(query)}`)
  }, [engine, query])

  return (
    <div className="flex items-center gap-2">
      <div
        className="flex h-9 min-w-0 flex-1 items-center overflow-hidden rounded-ctl bg-s3 px-3 font-mono text-[13px] text-ink-3"
        title={`${engine === 'fofa' ? 'FOFA' : 'Hunter'}: ${query}`}
      >
        <span className="shrink-0 font-semibold text-ink-1">{engine === 'fofa' ? 'FOFA' : 'Hunter'}:</span>
        <span className="ml-2 truncate">{query}</span>
      </div>
      <button
        type="button"
        onClick={async () => {
          if (await copyText(query)) onToast({ title: '排查语句已复制' })
          else onToast({ title: '复制失败', variant: 'destructive' })
        }}
        className="inline-flex h-8 shrink-0 items-center gap-1 rounded-ctl border border-line bg-s1 px-2.5 text-xs text-ink-3 hover:bg-s4"
      >
        <Copy className="h-3.5 w-3.5" aria-hidden />
        复制
      </button>
      {jumpURL && (
        <button
          type="button"
          onClick={() => window.open(jumpURL, '_blank', 'noopener,noreferrer')}
          title={`在新窗口打开 ${engine === 'fofa' ? 'FOFA' : '鹰图'} 检索`}
          className="inline-flex h-8 shrink-0 items-center gap-1 rounded-ctl border border-line bg-s1 px-2.5 text-xs text-ink-3 hover:bg-s4"
        >
          <ArrowUpRight className="h-3.5 w-3.5" aria-hidden />
          {engine === 'fofa' ? '跳FOFA' : '跳图'}
        </button>
      )}
    </div>
  )
}

/** 代码等级 0–100 → S/A/B/C（AGENTS §4.6：S≥90、A 80–89、B 70–79、C<70） */
function scoreGrade(score: number): string {
  if (score >= 90) return 'S'
  if (score >= 80) return 'A'
  if (score >= 70) return 'B'
  return 'C'
}

/** AI 深度研判与防投毒审计报告卡（MarkdownLite 渲染，禁原始 HTML，§9.2；管理员可手动触发研判） */
function ReportCard({
  analysis,
  loading,
  error,
  onRetry,
  onToast,
  admin,
  busy,
  onAnalyze,
}: {
  analysis?: IntelAnalysis | null
  loading: boolean
  error: boolean
  onRetry: () => void
  onToast: ToastFn
  admin: boolean
  busy: string
  onAnalyze: () => void
}) {
  const score = analysis?.quality_score ?? null
  const poison = analysis?.poison_risk ?? 0
  return (
    <SectionCard
      title={
        <span className="flex items-center gap-2">
          AI 深度研判与防投毒审计报告
          <Tag tone="ai">AI</Tag>
        </span>
      }
      extra={
        <div className="flex items-center gap-2">
          {score != null && (
            <span className="inline-flex h-5 items-center rounded-chip border border-ok-tag-border bg-ok-tag-bg px-1.5 text-[11px] leading-none text-ok-tag">
              质量 {score}/100 ({scoreGrade(score)})
            </span>
          )}
          {poison >= 40 ? (
            <span className="inline-flex h-5 items-center gap-1 rounded-chip border border-poison bg-poison-bg px-1.5 text-[11px] leading-none text-poison-text">
              <AlertTriangle className="h-3 w-3" aria-hidden />
              疑似投毒 {poison}%
            </span>
          ) : (
            <span className="inline-flex h-5 items-center rounded-chip border border-cvss-border bg-cvss-bg px-1.5 font-mono text-[11px] leading-none text-ink-4">
              投毒风险 {poison}%
            </span>
          )}
          {admin && (
            <AdminToolButton
              icon={Sparkles}
              label="运行研判"
              loading={busy === 'analyze'}
              disabled={busy !== ''}
              onClick={onAnalyze}
              title="调用大模型生成研判报告（计入 AI 用量与成本）"
            />
          )}
        </div>
      }
    >
      <div className="mb-2">
        <button
          type="button"
          disabled={!analysis?.report_md}
          onClick={async () => {
            if (!analysis?.report_md) return
            if (await copyText(analysis.report_md)) onToast({ title: '报告已复制' })
            else onToast({ title: '复制失败', variant: 'destructive' })
          }}
          className="inline-flex h-7 items-center gap-1.5 rounded-ctl border border-line bg-s1 px-2.5 text-xs text-ink-3 hover:bg-s4 disabled:opacity-50"
        >
          <Copy className="h-3.5 w-3.5" aria-hidden />
          复制报告
        </button>
      </div>
      {error ? (
        <InlineError message="研判报告加载失败" onRetry={onRetry} />
      ) : loading ? (
        <SkeletonLines rows={5} />
      ) : (analysis?.report_md ?? '').trim() !== '' ? (
        <MarkdownLite text={analysis?.report_md ?? ''} />
      ) : (
        <p className="py-2 text-xs text-ink-5">暂无 AI 研判报告（研判流水线运行后展示，产出带 AI 标识与证据引用）</p>
      )}
    </SectionCard>
  )
}

// —— HTTP 请求/响应（P04） ——

function HttpTab({
  pairs,
  loading,
  onToast,
  admin,
  busy,
  onDerive,
}: {
  pairs: IntelHttpPair[]
  loading: boolean
  onToast: ToastFn
  /** 管理员动作入口（仅 admin 可见；推演本身不发包，后端登录即可，入口按约定收窄到管理员） */
  admin: boolean
  busy: string
  onDerive: () => void
}) {
  const [pairIndex, setPairIndex] = useState(0)
  const [mode, setMode] = useState<'ready' | 'template'>('ready')
  const [targetHost, setTargetHost] = useState('')
  const [layout, setLayout] = useState<'split' | 'stacked'>('split')
  const [curlOpen, setCurlOpen] = useState(false)
  // marker 重新生成只影响本地展示与复制内容
  const [markerOverride, setMarkerOverride] = useState<string | null>(null)

  useEffect(() => {
    if (pairIndex >= pairs.length) setPairIndex(0)
  }, [pairs.length, pairIndex])

  if (loading) {
    return (
      <div className="space-y-3.5">
        <div className="h-[60px] animate-pulse rounded-card bg-s4 motion-reduce:animate-none" aria-hidden />
        <div className="h-[420px] animate-pulse rounded-card bg-s4 motion-reduce:animate-none" aria-hidden />
      </div>
    )
  }
  if (pairs.length === 0) {
    return (
      <EmptyState
        icon={ArrowUpRight}
        title="暂无 HTTP 报文"
        description="载体静态推演（不发包）生成请求/预期响应后，这里展示实战报文与命中判定特征。"
        hints={['平台不发送任何复现请求；复制内容仅做变量代入（§9）']}
        actions={
          admin ? (
            <AdminToolButton
              icon={RefreshCw}
              label="推演 HTTP 报文"
              loading={busy === 'derive'}
              disabled={busy !== ''}
              onClick={onDerive}
              title="从已归档载体静态推演请求/预期响应（不发包）"
            />
          ) : undefined
        }
      />
    )
  }

  const pair = pairs[Math.min(pairIndex, pairs.length - 1)]
  // variables 是扁平的「变量名 → 值」表（模板 variables ＋ 请求里出现的 {{标记}}）
  const vars: Record<string, string> = pair.variables ?? {}
  const marker = markerOverride ?? ''
  const varEntries = Object.entries(vars)

  /** 变量代入（{{key}} 形态；marker 同理）。Host 只在复制时替换，不在页面里替换（§6.3.2 规则） */
  function substitute(text: string, opts?: { withHost?: boolean }): string {
    let out = text.replace(/\{\{\s*([A-Za-z_][\w]*)\s*\}\}/g, (m, key: string) => {
      if (key === 'Hostname') return m // Host 交给复制时替换
      if (key === 'marker') return marker || m
      const v = vars[key]
      return v != null ? v : m
    })
    if (opts?.withHost && targetHost.trim() !== '') {
      out = out.replace(/\{\{\s*Hostname\s*\}\}/g, targetHost.trim())
    }
    return out
  }

  const requestText = mode === 'ready' ? substitute(pair.raw_request) : pair.raw_request
  const curlText = substitute(pair.curl || pair.raw_request, { withHost: true })

  // 元信息：头部行数 ＋ 字节数（原始报文口径）
  const headerCount = pair.raw_request.split('\n').filter((l) => /^[A-Za-z][\w-]*:\s/.test(l)).length
  const byteSize = new TextEncoder().encode(pair.raw_request).length

  function withSubstitutedCopy(text: string, label: string) {
    return async () => {
      if (await copyText(substitute(text, { withHost: true }))) onToast({ title: `${label}已复制（变量已代入）` })
      else onToast({ title: '复制失败', variant: 'destructive' })
    }
  }

  return (
    <div className="space-y-3.5">
      {/* 工具条（通栏 60px）：说明标签 ＋ 目标 Host 输入 ＋ 布局切换 ＋ 复制动作 */}
      <div className="flex min-h-[60px] flex-wrap items-center gap-2.5 rounded-card border border-line bg-s1 px-3 py-2.5">
        <SegmentedControl
          ariaLabel="报文视图"
          options={[
            { value: 'ready', label: '实战就绪' },
            { value: 'template', label: '模板变量' },
          ]}
          value={mode}
          onChange={(v) => setMode(v as 'ready' | 'template')}
        />
        <div className="relative w-[220px] max-w-full">
          <Globe className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-6" aria-hidden />
          <input
            value={targetHost}
            onChange={(e) => setTargetHost(e.target.value)}
            placeholder="替换目标 Host (可选)"
            aria-label="替换目标 Host（可选，仅用于复制内容替换，平台不发包）"
            className="h-9 w-full rounded-ctl border border-line bg-page pl-8 pr-2.5 text-xs text-ink-2 placeholder:text-ink-6 focus:outline-none focus:ring-1 focus:ring-ink-4"
          />
        </div>
        <div className="inline-flex items-center gap-0.5 rounded-ctl bg-s4 p-0.5" role="radiogroup" aria-label="布局切换">
          <button
            type="button"
            role="radio"
            aria-checked={layout === 'split'}
            onClick={() => setLayout('split')}
            className={cn(
              'inline-flex h-7 w-8 items-center justify-center rounded-md transition-colors',
              layout === 'split' ? 'bg-s5 text-ink-1' : 'text-ink-5 hover:text-ink-3'
            )}
            title="并排"
          >
            <Columns className="h-4 w-4" aria-hidden />
          </button>
          <button
            type="button"
            role="radio"
            aria-checked={layout === 'stacked'}
            onClick={() => setLayout('stacked')}
            className={cn(
              'inline-flex h-7 w-8 items-center justify-center rounded-md transition-colors',
              layout === 'stacked' ? 'bg-s5 text-ink-1' : 'text-ink-5 hover:text-ink-3'
            )}
            title="上下"
          >
            <Rows className="h-4 w-4" aria-hidden />
          </button>
        </div>
        <button
          type="button"
          onClick={withSubstitutedCopy(pair.raw_request, 'Raw HTTP ')}
          className="inline-flex h-9 items-center gap-1.5 rounded-ctl bg-inverse px-3 text-xs font-medium text-inverse-fg hover:opacity-90"
        >
          <Copy className="h-3.5 w-3.5" aria-hidden />
          复制 Raw HTTP
        </button>
        <button
          type="button"
          onClick={withSubstitutedCopy(pair.curl || pair.raw_request, 'cURL ')}
          className="inline-flex h-9 items-center gap-1.5 rounded-ctl border border-line bg-s1 px-3 text-xs text-ink-3 hover:bg-s4"
        >
          <ArrowUpRight className="h-3.5 w-3.5 rotate-45" aria-hidden />
          复制 cURL
        </button>
        {admin && (
          <AdminToolButton
            icon={RefreshCw}
            label="重新推演报文"
            loading={busy === 'derive'}
            disabled={busy !== ''}
            onClick={onDerive}
            title="从已归档载体静态推演请求/预期响应（不发包）"
          />
        )}
        {pairs.length > 1 && (
          <div className="ml-auto flex items-center gap-2">
            <span className="text-xs text-ink-5">报文</span>
            <Select
              size="small"
              value={pairIndex}
              onChange={(v) => setPairIndex(Number(v) || 0)}
              className="min-w-[160px]"
              options={pairs.map((p, i) => ({ value: i, label: p.title || `报文 ${i + 1}` }))}
            />
          </div>
        )}
      </div>

      <div className={cn('grid gap-3.5', layout === 'split' ? 'xl:grid-cols-2' : 'grid-cols-1')}>
        {/* HTTP Request 卡 */}
        <CodeViewer
          filename="HTTP Request"
          language="http"
          badges={<span className="text-xs text-ink-5">实战就绪报文</span>}
          actions={
            <span className="font-mono text-xs text-ink-5">
              {headerCount} Headers · {fmtBytes(byteSize)}
            </span>
          }
          meta={
            <div className="flex flex-wrap items-center gap-2">
              <SlidersHorizontal className="h-3.5 w-3.5 shrink-0 text-ink-5" aria-hidden />
              <span className="text-xs text-ink-4">报文变量：</span>
              {varEntries.length === 0 && marker === '' && <span className="text-xs text-ink-6">无</span>}
              {varEntries.map(([k, v]) => (
                <span
                  key={k}
                  className="inline-flex h-7 max-w-full items-center gap-1.5 rounded-ctl border border-line bg-page px-2 font-mono text-xs"
                >
                  <span className="shrink-0 text-ink-5">{k}=</span>
                  <span className="truncate text-ink-1" title={v}>
                    {v}
                  </span>
                </span>
              ))}
              {marker !== '' && (
                <span className="inline-flex h-7 items-center gap-1.5 rounded-ctl border border-line bg-page px-2 font-mono text-xs">
                  <span className="shrink-0 text-ink-5">marker=</span>
                  <span className="text-ok">{marker}</span>
                  <button
                    type="button"
                    aria-label="重新生成 marker"
                    title="重新生成 marker（仅本地变量，不发包）"
                    onClick={() => setMarkerOverride(randomMarker())}
                    className="text-ink-4 transition-colors hover:text-ink-2"
                  >
                    <RefreshCw className="h-3.5 w-3.5" aria-hidden />
                  </button>
                </span>
              )}
            </div>
          }
          code={requestText}
          marks={mode === 'ready' && marker !== '' ? [marker] : undefined}
          maxHeight={420}
          footer={
            <div>
              <button
                type="button"
                onClick={() => setCurlOpen((o) => !o)}
                aria-expanded={curlOpen}
                className="flex w-full items-center gap-2 border-t border-line-soft bg-s2 px-3 py-2 text-xs text-ink-4 transition-colors hover:text-ink-2"
              >
                <ArrowUpRight className="h-3.5 w-3.5 rotate-45" aria-hidden />
                等效 cURL 命令预览
                <ChevronDown className={cn('ml-auto h-3.5 w-3.5 transition-transform', curlOpen && 'rotate-180')} aria-hidden />
              </button>
              {curlOpen && (
                <pre className="overflow-auto bg-page px-3 py-2.5 font-mono text-xs leading-5 text-ink-3">
                  {curlText}
                </pre>
              )}
            </div>
          }
        />

        {/* HTTP Response 卡（规则推演预期响应，非真实流量） */}
        <CodeViewer
          filename="HTTP Response"
          language="http"
          badges={
            <span className="inline-flex h-5 items-center rounded-chip border border-info-border bg-info-bg px-1.5 text-[11px] leading-none text-info">
              规则推演预期响应
            </span>
          }
          code={pair.expected_response}
          maxHeight={420}
          footer={
            <div className="border-t border-line-soft bg-s2 px-3 py-2.5">
              <div className="flex items-center gap-1.5">
                <ShieldCheck className="h-4 w-4 shrink-0 text-ok" aria-hidden />
                <span className="text-[13px] font-semibold text-ink-1">漏洞命中判定特征（Matchers）</span>
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-1.5">
                <span className="inline-flex h-6 items-center gap-1 rounded-chip border border-ok-tag-border bg-ok-tag-bg px-2 text-xs leading-none text-ok-tag">
                  <Check className="h-3.5 w-3.5" aria-hidden />
                  全文/表达式 · 表达式满足
                </span>
                {(pair.match_rules ?? []).map((r, i) => (
                  <span
                    key={i}
                    className="inline-flex h-6 max-w-full items-center rounded-chip border border-line bg-s4 px-2 font-mono text-xs leading-none text-ink-3"
                    title={r}
                  >
                    <span className="truncate">{r}</span>
                  </span>
                ))}
              </div>
            </div>
          }
        />
      </div>
    </div>
  )
}

// —— 漏洞检测（P05） ——

const AUDIT_BADGE: Record<string, { text: string; tone: 'green' | 'amber' | 'red' | 'neutral' }> = {
  pass: { text: '严格 v3 校验通过 · 软 404 防误报通过', tone: 'green' },
  suspicious: { text: '审计可疑 · 命中风险规则', tone: 'amber' },
  dangerous: { text: '危险载体 · 已拦截运行', tone: 'red' },
  pending: { text: '待审计', tone: 'neutral' },
}

function AuditStateBadge({ state }: { state?: string }) {
  const badge = AUDIT_BADGE[state ?? 'pending'] ?? AUDIT_BADGE.pending
  const cls =
    badge.tone === 'green'
      ? 'border-ok-tag-border bg-ok-tag-bg text-ok-tag'
      : badge.tone === 'amber'
        ? 'border-warn bg-transparent text-warn-text'
        : badge.tone === 'red'
          ? 'border-poison bg-poison-bg text-poison-text'
          : 'border-line bg-transparent text-ink-4'
  return (
    <span className={cn('inline-flex h-5 items-center rounded-chip border px-1.5 text-[11px] leading-none', cls)}>
      {badge.text}
    </span>
  )
}

function DetectTab({
  artifacts,
  loading,
  audits,
  onToast,
  onGoSource,
  admin,
  busy,
  onArchiveEntity,
  onRunAudit,
  onArchiveArtifact,
}: {
  artifacts: IntelArtifact[]
  loading: boolean
  audits: IntelAudit[]
  onToast: ToastFn
  onGoSource: () => void
  /** 管理员动作入口（仅 admin 可见，硬规则 4：归档真实出网、审计计 AI 用量） */
  admin: boolean
  busy: string
  onArchiveEntity: () => void
  onRunAudit: () => void
  onArchiveArtifact: (id: number) => void
}) {
  const [kindFilter, setKindFilter] = useState<'' | 'nuclei_yaml' | 'script'>('')
  const [selectedId, setSelectedId] = useState<number | null>(null)
  // 载体行的质量分 / 评级在审计结果上（载体行本身不带），按 poc_id 取最新一条
  const auditOf = useCallback((id: number) => audits.find((a) => a.poc_id === id), [audits])

  const filtered = useMemo(
    () => artifacts.filter((a) => kindFilter === '' || a.kind === kindFilter),
    [artifacts, kindFilter]
  )
  const templates = filtered.filter((a) => a.kind === 'nuclei_yaml')
  const scripts = filtered.filter((a) => a.kind === 'script')

  // 默认选中：最优 → 通过校验 → 第一条
  useEffect(() => {
    if (selectedId != null && filtered.some((a) => a.id === selectedId)) return
    const best = filtered.find((a) => a.best) ?? filtered.find((a) => a.audit_state === 'pass') ?? filtered[0]
    setSelectedId(best ? best.id : null)
  }, [filtered, selectedId])

  const selected = artifacts.find((a) => a.id === selectedId) ?? null
  const contentQuery = useQuery({
    queryKey: ['intelV2', 'artifact-content', selectedId, selected?.repo_path ?? ''],
    queryFn: () => intelV2Api.artifactContent(selectedId as number, selected?.repo_path || undefined),
    enabled: selectedId != null,
  })
  const auditForSelected = audits.find((a) => a.poc_id === selectedId)

  function commandFor(a: IntelArtifact): string | null {
    if (a.audit_state !== 'pass') return null
    const name = (a.repo_path || a.title || '').split('/').pop() || a.title
    if (a.kind === 'nuclei_yaml') return `neutron-runner -u https://target.example -t ${name}`
    if (a.kind === 'script' && a.lang.toLowerCase().startsWith('python')) return `python ${name} -u https://target.example`
    if (a.kind === 'script' && a.lang.toLowerCase().startsWith('ruby')) return `ruby ${name} -u https://target.example`
    return null
  }

  async function onDownload() {
    if (!selected) return
    try {
      const blob = new Blob([contentQuery.data?.content ?? ''], { type: 'text/plain;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = selected.repo_path || selected.title
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
    } catch (e) {
      onToast({ title: getErrorMessage(e, '下载失败'), variant: 'destructive' })
    }
  }

  if (loading) {
    return (
      <div className="flex gap-3.5">
        <div className="h-[560px] w-[336px] shrink-0 animate-pulse rounded-card bg-s4 motion-reduce:animate-none" aria-hidden />
        <div className="h-[560px] min-w-0 flex-1 animate-pulse rounded-card bg-s4 motion-reduce:animate-none" aria-hidden />
      </div>
    )
  }
  if (artifacts.length === 0) {
    return (
      <EmptyState
        icon={ShieldCheck}
        title="暂无精选检测载体"
        description="GitHub 雷达与哨兵产物归档后，这里按质量分与审计结论列出检测模板与验证脚本。"
        actions={
          admin ? (
            <>
              <AdminToolButton
                icon={Archive}
                label="归档公开载体"
                loading={busy === 'archive-entity'}
                disabled={busy !== ''}
                onClick={onArchiveEntity}
                title="真实出网抓取尚无快照的 GitHub 仓库载体并本地归档"
              />
              <AdminToolButton
                icon={ShieldCheck}
                label="运行防投毒审计"
                loading={busy === 'audit'}
                disabled={busy !== ''}
                onClick={onRunAudit}
                title="对实体全部载体跑 L1 静态审计；L2 按模块开关执行"
              />
            </>
          ) : undefined
        }
      />
    )
  }

  return (
    <div className="flex flex-col gap-3.5">
      {/* 管理员工具行（硬规则 4：真实出网 / AI 用量动作显式触发；仅 admin 可见） */}
      {admin && (
        <div className="flex flex-wrap items-center gap-2 rounded-card border border-line bg-s1 px-3 py-2">
          <span className="text-xs text-ink-5">管理员动作</span>
          <AdminToolButton
            icon={Archive}
            label="归档公开载体"
            loading={busy === 'archive-entity'}
            disabled={busy !== ''}
            onClick={onArchiveEntity}
            title="真实出网抓取尚无快照的 GitHub 仓库载体并本地归档"
          />
          <AdminToolButton
            icon={ShieldCheck}
            label="运行防投毒审计"
            loading={busy === 'audit'}
            disabled={busy !== ''}
            onClick={onRunAudit}
            title="对实体全部载体跑 L1 静态审计；L2 按模块开关执行"
          />
        </div>
      )}
      <div className="flex flex-col gap-3.5 lg:flex-row lg:items-start">
      {/* 左：精选检测载体列表（336px，可滚动） */}
      <aside className="w-full shrink-0 rounded-card border border-line bg-s1 lg:sticky lg:top-6 lg:w-[336px]">
        <div className="flex items-center justify-between gap-2 border-b border-line-soft px-3 py-2.5">
          <div className="flex min-w-0 items-center gap-1.5">
            <ShieldCheck className="h-4 w-4 shrink-0 text-ink-4" aria-hidden />
            <span className="truncate text-[13px] font-semibold text-ink-1">精选检测载体（{artifacts.length}）</span>
          </div>
          <SegmentedControl
            ariaLabel="载体类型"
            options={[
              { value: '', label: '全部' },
              { value: 'nuclei_yaml', label: '模板' },
              { value: 'script', label: '脚本' },
            ]}
            value={kindFilter}
            onChange={(v) => setKindFilter(v as '' | 'nuclei_yaml' | 'script')}
          />
        </div>
        <div className="max-h-[560px] overflow-auto p-2.5">
          {filtered.length === 0 && <p className="py-6 text-center text-xs text-ink-5">该类型暂无载体</p>}
          {templates.length > 0 && (
            <ArtifactGroup label="检测模板 (YAML)" count={templates.length}>
              {templates.map((a) => (
                <ArtifactItem
                  key={a.id}
                  artifact={a}
                  quality={{ score: auditOf(a.id)?.quality_score ?? null, grade: auditOf(a.id)?.quality_grade }}
                  selected={a.id === selectedId}
                  onSelect={() => setSelectedId(a.id)}
                />
              ))}
            </ArtifactGroup>
          )}
          {scripts.length > 0 && (
            <ArtifactGroup label="验证脚本（主入口精选）" count={scripts.length}>
              {scripts.map((a) => (
                <ArtifactItem
                  key={a.id}
                  artifact={a}
                  quality={{ score: auditOf(a.id)?.quality_score ?? null, grade: auditOf(a.id)?.quality_grade }}
                  selected={a.id === selectedId}
                  onSelect={() => setSelectedId(a.id)}
                />
              ))}
            </ArtifactGroup>
          )}
        </div>
      </aside>

      {/* 右：代码查看器 */}
      <div className="min-w-0 flex-1">
        {selected == null ? (
          <EmptyState icon={FileIcon} title="未选择载体" description="在左侧选择一份检测载体查看源码与命令条。" />
        ) : (
          <CodeViewer
            filename={selected.repo_path || selected.title}
            language={selected.kind === 'nuclei_yaml' ? 'yaml' : 'python'}
            badges={
              <>
                {selected.kind === 'nuclei_yaml' ? <Tag tone="green">Neutron 模板</Tag> : <LangTag lang={selected.lang} />}
                <AuditStateBadge state={selected.audit_state} />
              </>
            }
            actions={
              <>
                <button
                  type="button"
                  onClick={onDownload}
                  className="inline-flex h-7 items-center gap-1.5 rounded-ctl bg-inverse px-2.5 text-xs font-medium text-inverse-fg hover:opacity-90"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden />
                  下载
                </button>
                <button
                  type="button"
                  onClick={onGoSource}
                  className="inline-flex h-7 items-center gap-1.5 rounded-ctl border border-line bg-s1 px-2.5 text-xs text-ink-3 hover:bg-s4"
                >
                  <FileIcon className="h-3.5 w-3.5" aria-hidden />
                  完整源码
                </button>
                {admin && (
                  <AdminToolButton
                    icon={Archive}
                    label="归档此载体"
                    loading={busy.startsWith('archive-artifact-')}
                    disabled={busy !== ''}
                    onClick={() => onArchiveArtifact(selected.id)}
                    title="真实出网抓取该仓库快照并本地归档（过 L1 静态审计）"
                  />
                )}
              </>
            }
            meta={
              <div className="flex flex-wrap items-center gap-2">
                {auditForSelected?.quality_score != null && (
                  <span className="inline-flex h-5 items-center rounded-chip border border-cvss-border bg-cvss-bg px-1.5 text-[11px] leading-none text-ink-4">
                    AI 资料评分 {auditForSelected.quality_score} ({auditForSelected.quality_grade ?? scoreGrade(auditForSelected.quality_score)})
                  </span>
                )}
              </div>
            }
            code={contentQuery.data?.content ?? ''}
            maxHeight={620}
            footer={
              commandFor(selected) ? (
                <CommandBar command={commandFor(selected) as string} />
              ) : (
                <div className="border-t border-line-soft bg-s2 px-3 py-2 text-xs text-ink-5">
                  该载体未通过校验或平台不提供运行命令（平台不执行 PoC，§9）
                </div>
              )
            }
          />
        )}
        {auditForSelected && auditForSelected.hits.length > 0 && (
          <div className="mt-3.5 rounded-card border border-poison bg-poison-bg px-4 py-3">
            <div className="flex items-center gap-1.5 text-[13px] font-semibold text-poison-text">
              <AlertTriangle className="h-4 w-4" aria-hidden />
              防投毒审计命中 {auditForSelected.hits.length} 处（点击载体行号查看）
            </div>
            <ul className="mt-2 space-y-1">
              {auditForSelected.hits.slice(0, 5).map((h, i) => (
                <li key={i} className="font-mono text-xs text-ink-3">
                  {h.file}:{h.line} · {h.rule}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
      </div>
    </div>
  )
}

function ArtifactGroup({ label, count, children }: { label: string; count: number; children: ReactNode }) {
  return (
    <div className="mb-2">
      <div className="flex items-center justify-between px-1 py-1.5">
        <span className="text-xs text-ink-5">{label}</span>
        <span className="font-mono text-xs text-ink-5">{count}</span>
      </div>
      <div className="space-y-2">{children}</div>
    </div>
  )
}

function LangTag({ lang }: { lang: string }) {
  const l = (lang || '').toLowerCase()
  const tone = l.startsWith('python') ? 'blue' : l.startsWith('ruby') || l.startsWith('powershell') ? 'red' : 'neutral'
  const label = lang || '脚本'
  return <Tag tone={tone}>{label}</Tag>
}

/** 载体条目：文件名 ＋ 最优/评分 ＋ 类型/语言/用途标签（§6.3.3）。评分来自该载体的最新审计。 */
function ArtifactItem({
  artifact,
  quality,
  selected,
  onSelect,
}: {
  artifact: IntelArtifact
  quality?: { score?: number | null; grade?: string }
  selected: boolean
  onSelect: () => void
}) {
  const purposeLabel = artifact.purpose === 'attack' ? '攻击' : '验真'
  const score = quality?.score ?? null
  const grade = quality?.grade
  return (
    <button
      type="button"
      onClick={onSelect}
      className={cn(
        'relative flex w-full flex-col gap-1.5 rounded-ctl border px-3 py-2.5 text-left transition-colors',
        selected ? 'border-line bg-s4' : 'border-transparent hover:bg-s2'
      )}
    >
      {selected && <span className="absolute inset-y-1.5 left-0 w-0.5 rounded-full bg-ok" aria-hidden />}
      <span className="flex items-center gap-2">
        <span className="min-w-0 flex-1 truncate font-mono text-[13px] font-semibold text-ink-1" title={artifact.title}>
          {artifact.title}
        </span>
        {artifact.best ? (
          <GradeBadge best />
        ) : (
          score != null && (
            <span className="shrink-0 font-mono text-[11px] text-ink-4">
              {score}/{grade ?? scoreGrade(score)}
            </span>
          )
        )}
      </span>
      <span className="flex flex-wrap items-center gap-1.5">
        {artifact.kind === 'nuclei_yaml' ? <Tag tone="green">Neutron 模板</Tag> : <LangTag lang={artifact.lang} />}
        <Tag tone={artifact.purpose === 'attack' ? 'red' : 'green'}>{purposeLabel}</Tag>
        <span className="ml-auto font-mono text-[11px] text-ink-5">
          {score != null ? `${score}/${grade ?? scoreGrade(score)}` : ''}
        </span>
      </span>
    </button>
  )
}

// —— 本地归档源码（P06） ——

function SourceTab({
  entity,
  archivedCount,
  artifacts,
  loading,
  audits,
  admin,
  busy,
  onPublish,
}: {
  entity: IntelItem
  archivedCount: number
  artifacts: IntelArtifact[]
  loading: boolean
  audits: IntelAudit[]
  /** 管理员动作入口（仅 admin 可见；发布是对外推送，硬规则 4） */
  admin: boolean
  busy: string
  onPublish: (pocId: number) => void
}) {
  // 载体行本身不带「是否已归档」标记（该信息在详情响应顶层 archived），直接给全部载体
  const pool = artifacts
  const [selectedId, setSelectedId] = useState<number | null>(null)
  useEffect(() => {
    if (selectedId != null && pool.some((a) => a.id === selectedId)) return
    const best = pool.find((a) => a.best) ?? pool[0]
    setSelectedId(best ? best.id : null)
  }, [pool, selectedId])

  const detailQuery = useQuery({
    queryKey: ['intelV2', 'artifact-detail', selectedId],
    queryFn: () => intelV2Api.artifact(selectedId as number),
    enabled: selectedId != null,
  })
  const snapshotsQuery = useQuery({
    queryKey: ['intelV2', 'snapshots', selectedId],
    queryFn: () => intelV2Api.snapshots(selectedId as number),
    enabled: selectedId != null,
  })
  // 文件清单来自 content?list=1（P06 文件芯片 / 文件树数据源）
  const filesQuery = useQuery({
    queryKey: ['intelV2', 'artifact-files', selectedId],
    queryFn: () => intelV2Api.artifactFiles(selectedId as number),
    enabled: selectedId != null,
  })
  const detail: IntelArtifactDetail | null = detailQuery.data ?? null
  const snapshots: IntelArtifactSnapshot[] = useMemo(() => {
    const list = [...(snapshotsQuery.data ?? [])]
    list.sort((a, b) => (a.created_at < b.created_at ? 1 : -1))
    return list
  }, [snapshotsQuery.data])
  const [versionId, setVersionId] = useState<number | null>(null)
  useEffect(() => {
    if (versionId != null && snapshots.some((s) => s.id === versionId)) return
    setVersionId(snapshots[0]?.id ?? null)
  }, [snapshots, versionId])

  const files = filesQuery.data ?? []
  const [filePath, setFilePath] = useState<string>('')
  useEffect(() => {
    if (files.length === 0) {
      setFilePath('')
      return
    }
    if (files.some((f) => f.path === filePath)) return
    const preferred = detail?.repo_path ? files.find((f) => f.path === detail.repo_path) : undefined
    setFilePath((preferred ?? files[0]).path)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [files])

  const contentQuery = useQuery({
    queryKey: ['intelV2', 'artifact-content', selectedId, filePath, versionId],
    queryFn: () => intelV2Api.artifactContent(selectedId as number, filePath || undefined, versionId ?? undefined),
    enabled: selectedId != null && filePath !== '',
  })

  const auditForSelected = audits.find((a) => a.poc_id === selectedId)
  const fileHits = (auditForSelected?.hits ?? []).filter(
    (h) => !filePath || h.file === filePath || filePath.endsWith(h.file) || h.file.endsWith(filePath)
  )
  const currentSnapshot = snapshots.find((s) => s.id === versionId)
  // 发布资格与后端同口径：仅 nuclei 模板且审计通过（service/template_publisher.go T2 证据闸门）
  const selectedArtifact = pool.find((a) => a.id === selectedId) ?? null
  const publishable = admin && selectedArtifact?.kind === 'nuclei_yaml' && selectedArtifact?.audit_state === 'pass'

  if (loading) {
    return (
      <div className="space-y-3.5">
        <div className="h-10 animate-pulse rounded bg-s4 motion-reduce:animate-none" aria-hidden />
        <div className="h-[520px] animate-pulse rounded-card bg-s4 motion-reduce:animate-none" aria-hidden />
      </div>
    )
  }
  if (artifacts.length === 0 || selectedId == null) {
    return (
      <EmptyState
        icon={Archive}
        title="暂无本地归档源码"
        description="载体通过结构/语法校验与 L1 静态审计后落地本地快照，这里按版本浏览归档文件。"
      />
    )
  }

  return (
    <div className="flex flex-col gap-3.5 xl:flex-row xl:items-start">
      <div className="min-w-0 flex-1 space-y-3">
        {/* 文件芯片条（§5.11）：选中反色；文件索引来自 content?list=1 */}
        {filesQuery.isError ? (
          <InlineError message="归档文件索引加载失败" onRetry={() => filesQuery.refetch()} />
        ) : files.length > 0 ? (
          <FileChipBar
            files={files.map((f) => ({
              path: f.path,
              score: auditForSelected?.quality_score,
              grade: auditForSelected?.quality_grade,
            }))}
            selected={filePath}
            onSelect={setFilePath}
          />
        ) : null}

        {/* 查看器：左 FileTree ＋ 右代码区（外层卡片统一描边） */}
        <div className="flex min-h-0 overflow-hidden rounded-card border border-line bg-s1">
          {files.length > 0 && (
            <nav className="w-[230px] shrink-0 border-r border-line-soft" aria-label="归档文件树">
              <div className="px-3 pb-1 pt-3 text-xs text-ink-5">归档文件树 ({files.length})</div>
              <ul className="max-h-[560px] overflow-auto p-2">
                {files.map((f) => {
                  const active = f.path === filePath
                  return (
                    <li key={f.path}>
                      <button
                        type="button"
                        onClick={() => setFilePath(f.path)}
                        title={f.path}
                        className={cn(
                          'flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left transition-colors',
                          active ? 'bg-s5 text-ink-1' : 'text-ink-3 hover:bg-s4'
                        )}
                      >
                        <FileIcon className="h-3.5 w-3.5 shrink-0 text-ink-5" aria-hidden />
                        <span className="min-w-0 flex-1 truncate font-mono text-xs">{f.path.split('/').pop()}</span>
                        <span className="shrink-0 font-mono text-[11px] text-ink-5">{fmtBytes(f.size_bytes)}</span>
                      </button>
                    </li>
                  )
                })}
              </ul>
            </nav>
          )}
          <div className={cn('min-w-0 flex-1', files.length === 0 && 'w-full')}>
            <CodeViewer
              className="rounded-none border-0"
              filename={filePath || detail?.repo_path || detail?.title}
              language={guessLang(filePath || detail?.repo_path || '')}
              badges={
                <>
                  {snapshots.length > 0 && (
                    <Select
                      size="small"
                      value={versionId ?? undefined}
                      onChange={(v) => setVersionId(v != null ? Number(v) : null)}
                      className="min-w-[150px]"
                      options={snapshots.map((s) => ({ value: s.id, label: `${s.version} (${fmtDateTime(s.created_at)})` }))}
                    />
                  )}
                  {currentSnapshot && (
                    <span className="inline-flex h-5 items-center gap-1 rounded-chip border border-ok-archive-border bg-ok-archive-bg px-1.5 font-mono text-[11px] leading-none text-ok-archive">
                      <ShieldCheck className="h-3 w-3" aria-hidden />
                      本地归档快照 ({fmtBytes(currentSnapshot.size_bytes)})
                    </span>
                  )}
                </>
              }
              actions={
                <>
                  {auditForSelected == null ? null : fileHits.length === 0 ? (
                    <span className="inline-flex items-center gap-1 text-xs text-ok">
                      <CheckCircle2 className="h-3.5 w-3.5" aria-hidden />
                      未发现可疑后门行
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-xs text-poison-text" title={fileHits.map((h) => `${h.file}:${h.line} ${h.rule}`).join('\n')}>
                      <AlertTriangle className="h-3.5 w-3.5" aria-hidden />
                      可疑命中 {fileHits.length} 处
                    </span>
                  )}
                  {publishable && selectedId != null && (
                    <AdminToolButton
                      icon={UploadCloud}
                      label="发布到模板仓"
                      loading={busy === `publish-${selectedId}`}
                      disabled={busy !== ''}
                      onClick={() => onPublish(selectedId)}
                      title="把该 Neutron 模板推送到模板仓 pocs/ 目录（对外推送动作）"
                    />
                  )}
                </>
              }
              code={contentQuery.data?.content ?? ''}
              maxHeight={640}
            />
          </div>
        </div>
      </div>
      <KvAside entity={entity} archivedCount={archivedCount} />
    </div>
  )
}

function guessLang(path: string): 'yaml' | 'python' | 'json' | 'shell' | 'text' | 'http' {
  const lower = path.toLowerCase()
  if (lower.endsWith('.yaml') || lower.endsWith('.yml')) return 'yaml'
  if (lower.endsWith('.py')) return 'python'
  if (lower.endsWith('.json')) return 'json'
  if (lower.endsWith('.sh')) return 'shell'
  return 'text'
}

// —— 复用小组件 ——

/** 管理员工具行按钮：描边小按钮；busy 期间互斥禁用（同一时间只允许一个管理动作在跑） */
function AdminToolButton({
  icon: Icon,
  label,
  loading,
  disabled,
  onClick,
  title,
  className,
}: {
  icon: LucideIcon
  label: string
  loading?: boolean
  disabled?: boolean
  onClick: () => void
  title?: string
  className?: string
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled || loading}
      title={title ?? label}
      aria-label={title ?? label}
      className={cn(
        'inline-flex h-7 shrink-0 items-center gap-1.5 rounded-ctl border border-line bg-s1 px-2.5 text-xs leading-none text-ink-3 transition-colors hover:bg-s4 disabled:cursor-not-allowed disabled:opacity-50',
        className
      )}
    >
      {loading ? <RefreshCw className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none" aria-hidden /> : <Icon className="h-3.5 w-3.5" aria-hidden />}
      {loading ? '进行中…' : label}
    </button>
  )
}

function SkeletonLines({ rows }: { rows: number }) {
  return (
    <div className="space-y-2 py-1" aria-hidden>
      {Array.from({ length: rows }).map((_, i) => (
        <div
          key={i}
          className="h-3.5 animate-pulse rounded bg-s4 motion-reduce:animate-none"
          style={{ width: `${92 - (i % 3) * 18}%` }}
        />
      ))}
    </div>
  )
}

function InlineError({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div className="flex items-center justify-between gap-3 rounded-ctl border border-poison bg-poison-bg px-3 py-2.5">
      <span className="text-xs text-poison-text">{message}</span>
      <button
        type="button"
        onClick={onRetry}
        className="inline-flex h-7 shrink-0 items-center gap-1 rounded-ctl border border-line bg-s1 px-2.5 text-xs text-ink-3 hover:bg-s4"
      >
        <RefreshCw className="h-3.5 w-3.5" />
        重试
      </button>
    </div>
  )
}

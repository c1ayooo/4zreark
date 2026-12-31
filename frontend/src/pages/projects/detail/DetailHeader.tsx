import type { RefObject } from 'react'
import { Link } from 'react-router-dom'
import { Dropdown } from 'antd'
import {
  ArrowLeft,
  Building2,
  ChevronDown,
  ExternalLink,
  FileText,
  ImageOff,
  ImagePlus,
  Pencil,
  Pause,
  Play,
  Plus,
  Radio,
  RefreshCw,
  ShieldCheck,
  ShieldAlert,
  Trash2,
  Zap,
} from 'lucide-react'
import type { Project } from '@/api/projects'
import type { CollectionCruiseSummary } from '@/api/collectionOverview'
import Tag from '@/components/intel/Tag'
import { cn, formatDate, formatNumber } from '@/lib/utils'
import { safeExternalURL } from '@/lib/safeUrl'
import { regionLabel, secondaryBtn, type DetailTab } from './shared'

// 资产组详情页头部（UI-DESIGN §6.12「详情页」）：
// 第一行 返回 → 图标 → 名称 → 采集状态 → 集团徽标，下方等宽 `code · 地区`；
// 第二行 一行五个关键数字（点数字切页签）；右侧操作区 立即采集（主）｜巡航｜更多。
// 页面不放说明性文字：资产组说明是用户自己填的数据，有则单行省略，没有不留位。

/** 「更多」菜单与图标上传的全部出口；跳转类动作由页面壳用 navigate 实现，头部不做整页跳转 */
export interface DetailHeaderActions {
  onReport: () => void
  onTopology: () => void
  onNewTask: () => void
  onAssessment: () => void
  onEdit: () => void
  onTogglePause: () => void
  pausePending: boolean
  /** 隐藏文件输入选中文件后的上传入口 */
  onIconFile: (file: File) => void
  onUploadIcon: () => void
  iconPending: boolean
  onRemoveIcon: () => void
  onDelete: () => void
}

interface DetailHeaderProps {
  project: Project
  groupName?: string
  groupAssetsPath: string
  /** 头部五个数字；null＝加载中或失败（组件内按 countsState 区分），不显示成 0 */
  counts: { sites: number; domains: number; endpoints: number; vulns: number; pending: number } | null
  countsState: 'loading' | 'error' | 'ready'
  countsError: unknown
  onRetryCounts: () => void
  cruiseLabel: string
  cruiseLoading: boolean
  /** collection-overview 的进行中标记（任一阶段 running），决定「采集中」徽标 */
  running: boolean
  onCollect: () => void
  collecting: boolean
  onCruise: () => void
  onGoto: (tab: DetailTab, sub?: string) => void
  actions: DetailHeaderActions
  iconInputRef: RefObject<HTMLInputElement>
}

/** 头部「巡航」按钮文案（CruiseDialog 与这里同一口径）：
 *  没有巡航 → 未开启；全部停用 → 已停用；有启用的 → 取最近更新的那一条的节奏，多于一条追加 +N。 */
export function cruiseHeadLabel(cruises: CollectionCruiseSummary[] | undefined): string {
  if (!cruises || cruises.length === 0) return '未开启'
  // 后端已按 updated_at 倒序：第一条就是最近更新的
  const enabled = cruises.filter((c) => c.status === 'enabled' || c.status === 'running')
  if (enabled.length === 0) return '已停用'
  const first = enabled[0]
  const label = first.schedule_label || first.cron_expr || '已开启'
  return enabled.length > 1 ? `${label} +${enabled.length - 1}` : label
}

const STAT_CELL =
  'group flex min-w-0 items-baseline gap-2 rounded-ctl px-2 py-1 text-left transition-colors hover:bg-s2 focus:outline-none focus-visible:ring-1 focus-visible:ring-line-strong'

function StatNumber({
  label,
  value,
  onClick,
  tone,
}: {
  label: string
  value: number | null
  onClick?: () => void
  tone?: 'danger'
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={!onClick}
      aria-label={`${label}：${value === null ? '加载中或读取失败' : formatNumber(value)}`}
      className={cn(STAT_CELL, !onClick && 'cursor-default hover:bg-transparent')}
    >
      <span className="shrink-0 text-xs text-ink-4">{label}</span>
      {value === null ? (
        <span className="h-6 w-12 animate-pulse rounded bg-s4 motion-reduce:animate-none" aria-hidden />
      ) : (
        <span
          className={cn(
            'truncate text-[22px] font-semibold leading-6 tabular-nums text-ink-1',
            tone === 'danger' && value > 0 && 'text-poison-text',
          )}
        >
          {formatNumber(value)}
        </span>
      )}
    </button>
  )
}

export default function DetailHeader({
  project,
  groupName,
  groupAssetsPath,
  counts,
  countsState,
  countsError,
  onRetryCounts,
  cruiseLabel,
  cruiseLoading,
  running,
  onCollect,
  collecting,
  onCruise,
  onGoto,
  actions,
  iconInputRef,
}: DetailHeaderProps) {
  const menuItems = [
    { key: 'report', icon: <FileText className="h-4 w-4" />, label: '信息收集报告', onClick: actions.onReport },
    { key: 'topology', icon: <Radio className="h-4 w-4" />, label: '资产星图', onClick: actions.onTopology },
    { key: 'vulns', icon: <ShieldAlert className="h-4 w-4" />, label: '查看漏洞', onClick: () => onGoto('vulns') },
    { key: 'new-task', icon: <Plus className="h-4 w-4" />, label: '新建任务', onClick: actions.onNewTask },
    { key: 'assessment', icon: <Zap className="h-4 w-4" />, label: '资产面评估', onClick: actions.onAssessment },
    { type: 'divider' as const },
    { key: 'edit', icon: <Pencil className="h-4 w-4" />, label: '编辑资料', onClick: actions.onEdit },
    {
      key: 'pause',
      icon: project.collection_paused ? <Play className="h-4 w-4" /> : <Pause className="h-4 w-4" />,
      label: project.collection_paused ? '恢复采集' : '暂停采集',
      disabled: actions.pausePending,
      onClick: actions.onTogglePause,
    },
    { key: 'icon', icon: <ImagePlus className="h-4 w-4" />, label: '上传图标', disabled: actions.iconPending, onClick: actions.onUploadIcon },
    ...(project.icon_sha256
      ? [{ key: 'icon-remove', icon: <ImageOff className="h-4 w-4" />, label: '移除图标', disabled: actions.iconPending, onClick: actions.onRemoveIcon }]
      : []),
    ...(project.homepage_url
      ? [{
          key: 'homepage',
          icon: <ExternalLink className="h-4 w-4" />,
          label: '主页',
          onClick: () => {
            const url = safeExternalURL(project.homepage_url)
            if (url) window.open(url, '_blank', 'noopener,noreferrer')
          },
        }]
      : []),
    { type: 'divider' as const },
    { key: 'delete', icon: <Trash2 className="h-4 w-4" />, label: '删除资产组', danger: true, onClick: actions.onDelete },
  ]

  const stats: { key: 'sites' | 'domains' | 'endpoints' | 'vulns' | 'pending'; label: string; tab: DetailTab; sub?: string; tone?: 'danger' }[] = [
    { key: 'sites', label: '资产', tab: 'assets' },
    { key: 'domains', label: '子域名', tab: 'domains' },
    { key: 'endpoints', label: '端点', tab: 'endpoints' },
    { key: 'vulns', label: '漏洞', tab: 'vulns', tone: 'danger' },
    { key: 'pending', label: '待确认', tab: 'targets', sub: 'candidates', tone: 'danger' },
  ]

  return (
    <header className="space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
        <div className="flex min-w-0 items-start gap-3">
          <Link
            to="/projects"
            aria-label="返回资产组列表"
            className="mt-1 inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-ctl text-ink-4 transition-colors hover:bg-s4 hover:text-ink-1"
          >
            <ArrowLeft className="h-4 w-4" aria-hidden />
          </Link>
          <span
            className="flex size-11 shrink-0 items-center justify-center overflow-hidden rounded-xl text-white"
            style={{ backgroundColor: project.color || '#64748b' }}
          >
            {project.icon_sha256 ? (
              <img
                src={`/api/asset-icons/${project.icon_sha256}`}
                alt=""
                className="size-full object-cover"
              />
            ) : (
              <ShieldCheck className="size-5" aria-hidden />
            )}
          </span>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="truncate text-lg font-semibold leading-7 text-ink-1" title={project.name}>
                {project.name}
              </h1>
              <Tag tone={project.collection_paused ? 'core' : running ? 'green' : 'neutral'}>
                {project.collection_paused ? '已暂停' : running ? '采集中' : '空闲 · 可立即采集'}
              </Tag>
              {/* 暂停原因是用户填的数据，暂停时紧跟状态显示；采集中不留位 */}
              {project.collection_paused && project.collection_pause_reason && (
                <span
                  className="min-w-0 truncate text-xs text-ink-4"
                  title={project.collection_pause_reason}
                >
                  {project.collection_pause_reason}
                </span>
              )}
              {groupName && (
                <Link to={groupAssetsPath} aria-label={`查看集团「${groupName}」的资产`} className="shrink-0">
                  <Tag tone="blue">
                    <Building2 className="h-3 w-3" aria-hidden />
                    集团 · {groupName}
                  </Tag>
                </Link>
              )}
            </div>
            <div className="mt-0.5 flex min-w-0 flex-wrap items-center gap-x-2 font-mono text-xs text-ink-5">
              <span>{project.code}</span>
              <span aria-hidden>·</span>
              <span>{regionLabel(project.region)}</span>
              <span aria-hidden>·</span>
              <span className="tabular-nums">采集周期 {project.cycle_interval_days} 天</span>
              <span className="text-ink-4">（周期巡航{project.collection_paused ? '已暂停' : cruiseLabel === '未开启' ? '未开启' : '已开启'}）</span>
              <span aria-hidden>·</span>
              <span className="tabular-nums">更新 {formatDate(project.updated_at)}</span>
              {project.description && (
                <>
                  <span aria-hidden>·</span>
                  <span className="truncate font-sans text-ink-4" title={project.description}>
                    {project.description}
                  </span>
                </>
              )}
            </div>
          </div>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <input
            ref={iconInputRef}
            type="file"
            accept="image/png,image/jpeg,image/webp"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0]
              if (file) actions.onIconFile(file)
              e.currentTarget.value = ''
            }}
          />
          <button
            type="button"
            className="inline-flex h-8 items-center gap-1.5 rounded-ctl bg-inverse px-3 text-xs font-medium text-inverse-fg transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-60"
            disabled={collecting}
            onClick={onCollect}
          >
            <Zap className="h-3.5 w-3.5" aria-hidden />
            立即采集
          </button>
          <button
            type="button"
            className={cn(secondaryBtn, 'h-8 px-3')}
            disabled={cruiseLoading}
            onClick={onCruise}
            title="周期巡航：新建、改周期、启停、查看最近运行（与上方「立即采集」的一次性执行相互独立）"
          >
            周期巡航
            <span className={cn('font-mono', cruiseLoading ? 'text-ink-6' : 'text-ink-1')}>
              {cruiseLoading ? '…' : cruiseLabel}
            </span>
          </button>
          <Dropdown trigger={['click']} menu={{ items: menuItems }}>
            <button type="button" className={cn(secondaryBtn, 'h-8 px-3')}>
              更多
              <ChevronDown className="h-3.5 w-3.5" aria-hidden />
            </button>
          </Dropdown>
        </div>
      </div>

      {/* 关键数字一行：加载骨架 / 失败「—」＋重试 / 就绪数字；点数字切到对应页签 */}
      <div className="flex flex-wrap items-center gap-1">
        {countsState === 'error' ? (
          <div className="flex flex-wrap items-center gap-3 px-2 py-1">
            {stats.map((s) => (
              <span key={s.key} className="flex items-baseline gap-2">
                <span className="text-xs text-ink-4">{s.label}</span>
                <span className="text-[22px] font-semibold leading-6 text-ink-6">—</span>
              </span>
            ))}
            <button
              type="button"
              onClick={onRetryCounts}
              title={countsError instanceof Error ? countsError.message : undefined}
              className={secondaryBtn}
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden />
              重试
            </button>
          </div>
        ) : (
          stats.map((s) => (
            <StatNumber
              key={s.key}
              label={s.label}
              value={counts ? counts[s.key] : null}
              tone={s.tone}
              onClick={() => onGoto(s.tab, s.sub)}
            />
          ))
        )}
      </div>
    </header>
  )
}

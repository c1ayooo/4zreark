import { Link } from 'react-router-dom'
import { ArrowRight, RefreshCw } from 'lucide-react'
import type { CollectionStage, CollectionTaskRow } from '@/api/collectionOverview'
import ErrorPanel from '@/components/common/ErrorPanel'
import { PulseDot } from '@/components/common/PulseDot'
import { getModuleLabel } from '@/pages/tasks/taskMeta'
import { cn, formatNumber } from '@/lib/utils'

// 采集进度条（UI-DESIGN §6.12「采集进度条」）：通栏一条、高 52px，四个阶段固定顺序横排：
//   企业征信（enterprise_jobs / enterprise_entities）→ 备案（icp_queries / icp_filings）
//   → 测绘引擎（discovery_runs ＋ seed_collection_jobs / asset_candidates）→ 子域（tasks / 站点去重 host）。
// 箭头只是展示顺序，不表示串行依赖——四个数据源彼此并行、各自判状态。
// 每个阶段＝状态点 ＋ 阶段名 ＋ 计数；进行中时计数后缀「已发现 N 条，仍在增长」。
// 数据来自 GET /projects/:id/collection-overview；失败给错误横幅＋重试，不显示成 0。

interface CollectionProgressBarProps {
  /** null＝加载中；undefined 且 error 非空＝读取失败 */
  stages: CollectionStage[] | null
  tasks: CollectionTaskRow[]
  /** 进行中的任务（子域阶段右侧列出） */
  loading: boolean
  error: unknown
  onRetry: () => void
  projectId: number
}

function StageDot({ status, detail }: { status: CollectionStage['status']; detail: string }) {
  // running＝ok 呼吸点｜done＝ok 静态点｜error＝poison 点（悬停给最近一次失败原因）｜idle＝ink.6 空心点
  if (status === 'running') return <PulseDot className="text-ok" />
  if (status === 'done') return <span className="inline-flex h-2 w-2 shrink-0 rounded-full bg-ok" aria-hidden />
  if (status === 'error') {
    return (
      <span
        className="inline-flex h-2 w-2 shrink-0 rounded-full bg-poison-text"
        title={detail || '最近一次失败'}
        aria-label={detail || '最近一次失败'}
      />
    )
  }
  return <span className="inline-flex h-2 w-2 shrink-0 rounded-full border border-ink-6" aria-hidden />
}

function StageCell({ stage }: { stage: CollectionStage }) {
  const running = stage.status === 'running'
  return (
    <div
      className={cn(
        'flex min-w-0 items-center gap-2 px-3',
        stage.status === 'error' && 'text-poison-text',
      )}
      title={stage.status === 'error' ? stage.detail || undefined : undefined}
    >
      <StageDot status={stage.status} detail={stage.detail} />
      <span className={cn('shrink-0 text-xs', stage.status === 'idle' ? 'text-ink-5' : 'text-ink-3')}>
        {stage.label}
      </span>
      <span className="shrink-0 text-sm font-semibold tabular-nums text-ink-1">
        {stage.status === 'idle' ? '—' : formatNumber(stage.found)}
      </span>
      {running && (
        <span className="shrink-0 text-xs text-ink-4">
          {stage.running_jobs > 0 ? `${stage.running_jobs} 个作业 · ` : ''}已发现 {formatNumber(stage.found)} 条，仍在增长
        </span>
      )}
      {stage.status === 'error' && stage.detail && (
        <span className="min-w-0 truncate text-xs text-ink-4" title={stage.detail}>
          {stage.detail}
        </span>
      )}
    </div>
  )
}

export default function CollectionProgressBar({
  stages,
  tasks,
  loading,
  error,
  onRetry,
  projectId,
}: CollectionProgressBarProps) {
  if (error) {
    return (
      <div className="rounded-card border border-line bg-s1 p-2">
        <ErrorPanel error={error} onRetry={onRetry} title="采集进度读取失败" />
      </div>
    )
  }
  const runningTasks = tasks.filter((t) => t.status === 'running' || t.status === 'pending')

  return (
    <section
      aria-label="采集进度"
      className="flex h-[52px] items-center overflow-hidden rounded-card border border-line bg-s1"
    >
      <div className="flex min-w-0 items-center">
        {loading || !stages
          ? Array.from({ length: 4 }).map((_, i) => (
              <div key={i} className="flex items-center gap-2 px-3" aria-hidden>
                <div className="h-2 w-2 animate-pulse rounded-full bg-s4 motion-reduce:animate-none" />
                <div className="h-3.5 w-14 animate-pulse rounded bg-s4 motion-reduce:animate-none" />
                <div className="h-3.5 w-8 animate-pulse rounded bg-s4 motion-reduce:animate-none" />
              </div>
            ))
          : stages.map((stage, i) => (
              <div key={stage.key} className="flex items-center">
                {i > 0 && <ArrowRight className="h-3 w-3 shrink-0 text-ink-6" aria-hidden />}
                <StageCell stage={stage} />
              </div>
            ))}
      </div>

      {/* 进行中任务：任务名 · 当前模块 · 进度%，点进任务详情；全部终态时这一段不出现 */}
      <div className="ml-auto flex min-w-0 shrink-0 items-center gap-2 pl-3 pr-3">
        {runningTasks.length > 0 && (
          <div className="flex min-w-0 items-center gap-3 overflow-hidden">
            {runningTasks.slice(0, 2).map((t) => (
              <Link
                key={t.id}
                to={`/tasks/${t.id}`}
                className="flex min-w-0 items-center gap-1.5 text-xs text-ink-3 transition-colors hover:text-ink-1"
              >
                <PulseDot className="text-info" />
                <span className="truncate">{t.name}</span>
                {t.current_module && (
                  <span className="shrink-0 text-ink-5">· {getModuleLabel(t.current_module)}</span>
                )}
                <span className="shrink-0 tabular-nums text-ink-4">{t.progress}%</span>
              </Link>
            ))}
            {runningTasks.length > 2 && (
              <span className="shrink-0 text-xs text-ink-5">+{runningTasks.length - 2}</span>
            )}
          </div>
        )}
        <Link
          to={`/tasks?project_id=${projectId}`}
          className="inline-flex shrink-0 items-center gap-1 text-xs text-ink-4 transition-colors hover:text-ink-1"
        >
          全部任务
          <ArrowRight className="h-3 w-3" aria-hidden />
        </Link>
        <button
          type="button"
          onClick={onRetry}
          aria-label="刷新采集进度"
          title="刷新采集进度"
          className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-ctl text-ink-4 transition-colors hover:bg-s4 hover:text-ink-1"
        >
          <RefreshCw className={cn('h-3.5 w-3.5', loading && 'animate-spin motion-reduce:animate-none')} aria-hidden />
        </button>
      </div>
    </section>
  )
}

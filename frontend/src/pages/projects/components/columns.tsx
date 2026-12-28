import { Button, Switch, Tag } from 'antd'
import type { TableProps } from 'antd'
import { Loader2, Play, RotateCcw, Trash2, Zap } from 'lucide-react'
import {
  seedKindLabel,
  planTriggerModeLabel,
  type Plan,
  type Run,
  type Seed,
  type SeedKind,
} from '@/api/projects'
import type { SeedCollectionJob, SeedCollectionJobStatus } from '@/api/seedCollection'
import { statusTagClass } from '@/components/ui/StatusTag'
import { useConfirm } from '@/components/common/confirm-provider'
import { formatDate } from '@/lib/utils'

// 资产组详情「采集目标」页签的列定义（种子 / 收集队列 / 监控计划 / 执行批次）。
const badgeCls = statusTagClass
const fmtDate = (v?: string | null) => (v ? formatDate(v) : '—')

type BadgeVariant = 'default' | 'secondary' | 'destructive' | 'outline' | 'success' | 'warning' | 'info'

const runStatusMeta: Record<Run['status'], { label: string; variant: BadgeVariant }> = {
  queued: { label: '排队中', variant: 'secondary' },
  running: { label: '执行中', variant: 'info' },
  partial: { label: '部分完成', variant: 'warning' },
  done: { label: '已完成', variant: 'success' },
  failed: { label: '失败', variant: 'destructive' },
}

const collectJobStatusMeta: Record<
  SeedCollectionJobStatus,
  { label: string; variant: BadgeVariant }
> = {
  queued: { label: '待处理', variant: 'secondary' },
  running: { label: '处理中', variant: 'info' },
  done: { label: '完成', variant: 'success' },
  error: { label: '失败', variant: 'destructive' },
}

// 确认框句柄由页面传入，列工厂内部不再挂 hook
type ConfirmFn = ReturnType<typeof useConfirm>

export const buildSeedColumns = ({ domainCountMap, planBySeedId, confirm, deleteSeedMutation, onRestart }: {
  domainCountMap: Map<number, number>
  planBySeedId: Map<number, Plan>
  confirm: ConfirmFn
  deleteSeedMutation: { mutate: (seedId: number) => void }
  onRestart?: (seed: Seed) => void
}): TableProps<Seed>['columns'] => [
  {
    title: '类型',
    dataIndex: 'kind',
    key: 'kind',
    width: 96,
    render: (_, seed) => (
      <Tag className={badgeCls('outline')}>{seedKindLabel[seed.kind] || seed.kind}</Tag>
    ),
  },
  {
    title: '种子值',
    dataIndex: 'value',
    key: 'value',
    render: (_, seed) => (
      <div className="max-w-[420px] truncate font-mono text-xs">{seed.value}</div>
    ),
  },
  {
    title: '覆盖站点',
    dataIndex: 'site_count',
    key: 'site_count',
    width: 90,
    render: (_, seed) => (
      <span className="text-sm tabular-nums">{domainCountMap.get(seed.id) ?? 0}</span>
    ),
  },
  {
    title: '状态',
    dataIndex: 'enabled',
    key: 'enabled',
    width: 80,
    render: (_, seed) => (
      <Tag className={badgeCls(seed.enabled ? 'success' : 'secondary')}>
        {seed.enabled ? '启用' : '停用'}
      </Tag>
    ),
  },
  {
    title: '监控计划',
    dataIndex: 'plan',
    key: 'plan',
    width: 170,
    render: (_, seed) => {
      const plan = planBySeedId.get(seed.id)
      if (!plan) return <span className="text-muted-foreground text-xs">—</span>
      return (
        <span className="flex items-center gap-2 whitespace-nowrap text-xs">
          <Tag className={badgeCls(plan.enabled ? 'success' : 'warning')}>
            {plan.enabled ? '启用' : '停用'}
          </Tag>
          <span className="text-muted-foreground">
            每 {plan.interval_hours} 小时
            {plan.trigger_mode !== 'interval'
              ? ` · ${planTriggerModeLabel[plan.trigger_mode] ?? plan.trigger_mode}`
              : ''}
          </span>
        </span>
      )
    },
  },
  {
    title: '创建时间',
    dataIndex: 'created_at',
    key: 'created_at',
    width: 150,
    render: (_, seed) => (
      <span className="text-muted-foreground text-xs">{fmtDate(seed.created_at)}</span>
    ),
  },
  {
    title: '',
    key: 'actions',
    width: 96,
    render: (_, seed) => (
      <span className="flex items-center gap-1">
        {onRestart && (
          <Button
            type="text"
            size="small"
            title="重建计划：删除该种子关联的计划与批次后按新参数重建"
            icon={<RotateCcw className="text-muted-foreground size-4" />}
            onClick={(e) => {
              e.stopPropagation()
              onRestart(seed)
            }}
          />
        )}
        <Button
          type="text"
          size="small"
          title="删除种子"
          icon={<Trash2 className="text-destructive size-4" />}
          onClick={async () => {
            if (
              await confirm({
                title: '删除这个种子？',
                description: '种子和它关联的监控计划都会删除，已经产生的批次记录保留。',
                confirmText: '删除',
                destructive: true,
              })
            )
              deleteSeedMutation.mutate(seed.id)
          }}
        />
      </span>
    ),
  },
]

export const jobColumns: TableProps<SeedCollectionJob>['columns'] = [
  {
    title: '种子值',
    dataIndex: 'value',
    key: 'value',
    render: (_, job) => (
      <span className="block max-w-[240px] truncate font-mono text-xs">{job.value}</span>
    ),
  },
  {
    title: '类型',
    dataIndex: 'kind',
    key: 'kind',
    width: 110,
    render: (_, job) => (
      <span className="text-muted-foreground whitespace-nowrap text-xs">
        {seedKindLabel[job.kind as SeedKind] ?? job.kind}
      </span>
    ),
  },
  {
    title: '状态',
    dataIndex: 'status',
    key: 'status',
    render: (_, job) => {
      const meta = collectJobStatusMeta[job.status] ?? {
        label: job.status,
        variant: 'outline' as const,
      }
      return (
        <span className="flex items-center gap-1.5">
          <Tag className={badgeCls(meta.variant)}>
            {job.status === 'running' && <Loader2 className="mr-1 inline size-3 animate-spin" />}
            {meta.label}
          </Tag>
          {job.status === 'done' && (
            <span className="text-muted-foreground text-xs">+{job.found} 候选</span>
          )}
          {job.status === 'error' && (
            <span className="text-muted-foreground max-w-[200px] truncate text-xs" title={job.error}>
              {job.error}
            </span>
          )}
        </span>
      )
    },
  },
]

export const buildPlanColumns = ({ confirm, updatePlanMutation, triggerPlanMutation, deletePlanMutation }: {
  confirm: ConfirmFn
  updatePlanMutation: { isPending: boolean; mutate: (v: { planId: number; enabled: boolean }) => void }
  triggerPlanMutation: { isPending: boolean; mutate: (planId: number) => void }
  deletePlanMutation: { isPending: boolean; mutate: (planId: number) => void }
}): TableProps<Plan>['columns'] => [
  {
    title: '种子',
    dataIndex: 'seed_value',
    key: 'seed_value',
    render: (_, plan) => <div className="max-w-[220px] truncate font-mono text-xs">{plan.seed_value}</div>,
  },
  {
    title: '间隔',
    dataIndex: 'interval_hours',
    key: 'interval_hours',
    render: (_, plan) => (
      <span className="whitespace-nowrap text-sm">
        {plan.interval_hours} 小时 ·{' '}
        {planTriggerModeLabel[plan.trigger_mode] ?? plan.trigger_mode ?? '固定周期'}
      </span>
    ),
  },
  {
    title: '启用',
    dataIndex: 'enabled',
    key: 'enabled',
    render: (_, plan) => (
      <Switch
        checked={plan.enabled}
        disabled={updatePlanMutation.isPending}
        onChange={(enabled) => updatePlanMutation.mutate({ planId: plan.id, enabled })}
      />
    ),
  },
  {
    title: '下次执行',
    dataIndex: 'next_run_at',
    key: 'next_run_at',
    render: (_, plan) => <span className="text-muted-foreground text-xs">{fmtDate(plan.next_run_at)}</span>,
  },
  {
    title: '上次执行',
    dataIndex: 'last_run_at',
    key: 'last_run_at',
    render: (_, plan) => <span className="text-muted-foreground text-xs">{fmtDate(plan.last_run_at)}</span>,
  },
  {
    title: '操作',
    key: 'actions',
    align: 'right',
    render: (_, plan) => (
      <div className="flex items-center justify-end gap-1">
        <Button
          type="text"
          size="small"
          title="立即触发"
          disabled={triggerPlanMutation.isPending}
          onClick={() => triggerPlanMutation.mutate(plan.id)}
          icon={<Zap className="size-4" />}
        />
        <Button
          type="text"
          size="small"
          title="删除计划"
          icon={<Trash2 className="text-destructive size-4" />}
          onClick={async () => {
            if (
              await confirm({
                title: '删除这个监控计划？',
                description: '不会删除种子，只停止按此计划生成批次。',
                confirmText: '删除',
                destructive: true,
              })
            )
              deletePlanMutation.mutate(plan.id)
          }}
        />
      </div>
    ),
  },
]

export const buildRunColumns = ({ executeRunMutation }: {
  executeRunMutation: { isPending: boolean; mutate: (runId: number) => void }
}): TableProps<Run>['columns'] => [
  {
    title: '批次',
    dataIndex: 'id',
    key: 'id',
    render: (_, run) => <span className="font-mono text-xs">#{run.id}</span>,
  },
  {
    title: '状态',
    dataIndex: 'status',
    key: 'status',
    render: (_, run) => {
      const meta = runStatusMeta[run.status] ?? {
        label: run.status,
        variant: 'outline' as const,
      }
      return <Tag className={badgeCls(meta.variant)}>{meta.label}</Tag>
    },
  },
  {
    title: '周期开始',
    dataIndex: 'cycle_start',
    key: 'cycle_start',
    render: (_, run) => <span className="text-muted-foreground text-xs">{fmtDate(run.cycle_start)}</span>,
  },
  {
    title: '统计',
    dataIndex: 'stats',
    key: 'stats',
    render: (_, run) => (
      <span className="text-muted-foreground max-w-[240px] truncate text-xs">
        {Object.keys(run.stats ?? {}).length > 0
          ? Object.entries(run.stats)
              .slice(0, 3)
              .map(([k, v]) => `${k}: ${String(v)}`)
              .join(' · ')
          : '—'}
      </span>
    ),
  },
  {
    title: '操作',
    key: 'actions',
    align: 'right',
    render: (_, run) => (
      <div className="flex justify-end">
        <Button
          size="small"
          disabled={
            executeRunMutation.isPending || run.status === 'done' || run.status === 'failed'
          }
          onClick={() => executeRunMutation.mutate(run.id)}
        >
          <Play className="mr-1 h-3.5 w-3.5" />
          执行
        </Button>
      </div>
    ),
  },
]

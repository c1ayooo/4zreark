import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Switch, Table } from 'antd'
import type { TableProps } from 'antd'
import { subApi, type SubRule, type SubRuleInput } from '@/api/sub'
import { watchApi, type WatchOverview } from '@/api/watch'
import EmptyState from '@/components/common/EmptyState'
import { Tag } from '@/components/intel'
import RuleForm from './RuleForm'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { useConfirm } from '@/components/common/confirm-provider'
import { Filter } from 'lucide-react'

// 组件订阅规则 Tab（docs/UI-DESIGN.md §6.4.2，原型 P08）：
// 顶部 RuleForm（新增 / 编辑复用）＋ 规则列表（有规则时为表格，空态走 EmptyState）。
// 规则、额度都是当前账号私有数据（AGENTS §2.7）。

const MATURITY_LABELS: Record<string, string> = {
  T2: 'T2 已归档有效 PoC',
  T3: 'T3 及以上权威校验',
  T4: '仅 T4 实战验真',
  any: '不限（含 T0 公告）',
}

const SEVERITY_LABELS: Record<string, string> = {
  critical: '严重及以上',
  high: '高危及以上',
  medium: '中危及以上',
  any: '不限',
}

/** 生效清单胶囊文案：按生效模式给出组数（P08 右上） */
export function effectiveListLabel(ov?: WatchOverview): string {
  if (!ov) return '读取中…'
  const enabledBuiltin = ov.stats.enabled_groups
  const customCount = ov.custom_groups.length
  switch (ov.mode) {
    case 'builtin':
      return `系统内置（已启用 ${enabledBuiltin} 组）`
    case 'custom':
      return `仅用我的（${customCount} 组）`
    case 'both':
      return `内置 + 我的（${enabledBuiltin + customCount} 组）`
    default:
      return ov.mode
  }
}

function fmtTime(v?: string): string {
  if (!v) return '—'
  const d = new Date(v)
  if (Number.isNaN(d.getTime())) return '—'
  return d.toLocaleString('zh-CN', { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' })
}

export default function RulesTab() {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [editing, setEditing] = useState<SubRule | null>(null)

  const rules = useQuery({ queryKey: ['sub', 'rules'], queryFn: subApi.listRules })
  const quota = useQuery({ queryKey: ['sub', 'quota'], queryFn: subApi.quota })
  const overview = useQuery({ queryKey: ['watch', 'overview'], queryFn: watchApi.overview })
  const channels = useQuery({ queryKey: ['watch', 'channels'], queryFn: () => watchApi.listChannels('both') })

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['sub'] })
  }

  const saveMutation = useMutation({
    mutationFn: async (input: SubRuleInput): Promise<void> => {
      if (editing) {
        await subApi.updateRule(editing.id, input)
      } else {
        await subApi.createRule(input)
      }
    },
    onSuccess: () => {
      toast({ title: editing ? '订阅规则已保存' : '订阅规则已添加' })
      setEditing(null)
      invalidate()
    },
    onError: (e) => toast({ title: '保存订阅规则失败', description: getErrorMessage(e, '请检查表单'), variant: 'destructive' }),
  })

  const deleteMutation = useMutation({
    mutationFn: (id: number) => subApi.deleteRule(id),
    onSuccess: () => {
      toast({ title: '订阅规则已删除' })
      invalidate()
    },
    onError: (e) => toast({ title: '删除失败', description: getErrorMessage(e, '请稍后重试'), variant: 'destructive' }),
  })

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: number; enabled: boolean }) => subApi.setEnabled(id, enabled),
    onSuccess: () => invalidate(),
    onError: (e) => toast({ title: '状态切换失败', description: getErrorMessage(e, '请稍后重试'), variant: 'destructive' }),
  })

  const rows = rules.data?.data.rules ?? []

  const columns: TableProps<SubRule>['columns'] = [
    {
      title: '名称',
      dataIndex: 'name',
      render: (v: string) => <span className="font-medium text-ink-1">{v}</span>,
    },
    {
      title: '匹配来源',
      dataIndex: 'match_source',
      width: 110,
      render: (v: string) => (
        <Tag tone={v === 'watch' ? 'core' : 'neutral'}>{v === 'watch' ? '关注产品' : '仅关键词'}</Tag>
      ),
    },
    {
      title: '成熟度门槛',
      dataIndex: 'min_maturity',
      width: 150,
      render: (v: string) => <span className="text-xs text-ink-3">{MATURITY_LABELS[v] ?? v}</span>,
    },
    {
      title: '严重度门槛',
      dataIndex: 'min_severity',
      width: 120,
      render: (v: string) => <span className="text-xs text-ink-3">{SEVERITY_LABELS[v] ?? v}</span>,
    },
    {
      title: '渠道',
      dataIndex: 'channels',
      render: (chans: string[]) => {
        const list = chans ?? []
        if (list.length === 0 || list.includes('all')) {
          return <span className="text-xs text-ink-4">全部启用渠道</span>
        }
        return (
          <span className="flex flex-wrap gap-1">
            {list.map((c) => (
              <Tag key={c} tone="neutral">
                {c}
              </Tag>
            ))}
          </span>
        )
      },
    },
    {
      title: '最近投递',
      dataIndex: 'last_delivered_at',
      width: 110,
      render: (v?: string) => <span className="text-xs tabular-nums text-ink-5">{fmtTime(v)}</span>,
    },
    {
      title: '启用',
      dataIndex: 'enabled',
      width: 70,
      render: (v: boolean, record) => (
        <Switch
          size="small"
          checked={v}
          disabled={toggleMutation.isPending}
          onChange={async (checked) => {
            const ok = await confirm({
              title: `${checked ? '启用' : '停用'}订阅规则「${record.name}」？`,
              description: checked
                ? '命中生效关注产品并满足门槛的告警将按此规则投递。'
                : '停用后该规则不再投递任何告警。',
            })
            if (ok) toggleMutation.mutate({ id: record.id, enabled: checked })
          }}
        />
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 90,
      render: (_, record) => (
        <div className="flex items-center gap-2 text-xs">
          <button
            type="button"
            className="text-ink-4 transition-colors hover:text-ink-1"
            onClick={() => setEditing(record)}
          >
            编辑
          </button>
          <button
            type="button"
            className="text-poison-text transition-colors hover:opacity-80"
            onClick={async () => {
              const ok = await confirm({
                title: `删除订阅规则「${record.name}」？`,
                description: '删除后不再按此规则投递；历史投递记录保留。',
                destructive: true,
              })
              if (ok) deleteMutation.mutate(record.id)
            }}
          >
            删除
          </button>
        </div>
      ),
    },
  ]

  return (
    <div className="space-y-3">
      <RuleForm
        effectiveLabel={effectiveListLabel(overview.data?.data)}
        quota={quota.data?.data}
        channels={channels.data?.data?.configs}
        submitting={saveMutation.isPending}
        editing={editing}
        onCancelEdit={() => setEditing(null)}
        onSubmit={(input) => saveMutation.mutate(input)}
      />

      {rules.isPending ? (
        <div className="rounded-card border border-line bg-s1 px-4 py-8 text-center text-xs text-ink-5">
          正在加载订阅规则…
        </div>
      ) : rules.isError ? (
        <div className="rounded-card border border-line bg-s1 px-4 py-8 text-center text-xs text-ink-4">
          订阅规则加载失败：{getErrorMessage(rules.error, '请稍后重试')}
          <button
            type="button"
            onClick={() => rules.refetch()}
            className="ml-2 text-ink-1 underline underline-offset-2"
          >
            重试
          </button>
        </div>
      ) : rows.length === 0 ? (
        <EmptyState
          icon={Filter}
          title="当前账号暂无订阅规则"
          description="命中生效关注产品的归档告警会投递至全部启用渠道。"
          hints={[
            '先在「推送渠道」保存并启用至少一个渠道',
            '再用上方表单设置成熟度 / 严重度门槛与关键词',
            '每账号投递额度 ' + (quota.data?.data.quota ?? 20) + ' 条，命中去重后投递',
          ]}
        />
      ) : (
        <div className="overflow-x-auto rounded-card border border-line bg-s1">
          <Table
            size="small"
            rowKey="id"
            columns={columns}
            dataSource={rows}
            pagination={false}
          />
        </div>
      )}
    </div>
  )
}

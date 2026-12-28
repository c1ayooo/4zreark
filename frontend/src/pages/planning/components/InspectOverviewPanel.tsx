import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Badge, Button, Table, Tag } from 'antd'
import type { TableProps } from 'antd'
import { Pause, Play, RefreshCw } from 'lucide-react'
import { projectApi } from '@/api/projects'
import { seedCollectionApi, type CruiseOverviewRow } from '@/api/seedCollection'
import { SectionCard } from '@/components/intel'
import EmptyState from '@/components/common/EmptyState'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { formatDate } from '@/lib/utils'

// 发现与巡检页签（UI-DESIGN §6.7 ?tab=inspect）：资产巡航 v2 总览——
// 被动发现 ＋ 站点内容巡检按项目汇总。自 /cruise 同名页签平移而来；
// 仅本页签挂载时拉取并 60s 轮询（§9.9，切走即停）。启停是项目级
// 暂停/恢复（projectApi.pause/resume），行状态取项目采集开关，
// 与「计划」页签里巡检计划的计划级启停是两个口径（§6.7 操作表已注明）。

export default function InspectOverviewPanel() {
  const { toast } = useToast()
  const queryClient = useQueryClient()

  const {
    data: overview,
    isLoading: overviewLoading,
    isError: overviewFailed,
    error: overviewError,
    refetch: refetchOverview,
  } = useQuery({
    queryKey: ['cruise-v2-overview'],
    queryFn: () => seedCollectionApi.overview(),
    refetchInterval: 60000,
  })
  const overviewRows = overview?.data ?? []

  const pauseMutation = useMutation({
    mutationFn: ({ id, paused }: { id: number; paused: boolean }) =>
      paused ? projectApi.resume(id) : projectApi.pause(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['cruise-v2-overview'] }),
    onError: (e) =>
      toast({ title: getErrorMessage(e, '操作失败'), variant: 'destructive' }),
  })

  const overviewColumns: TableProps<CruiseOverviewRow>['columns'] = [
    {
      title: '资产组',
      dataIndex: 'name',
      key: 'name',
      render: (_, row) => (
        <div className="flex items-baseline gap-2">
          <span className="font-medium">{row.name}</span>
          <span className="font-mono text-xs text-muted-foreground">{row.code}</span>
        </div>
      ),
    },
    {
      title: '最近发现轮',
      dataIndex: 'last_run_at',
      key: 'last_run_at',
      width: 170,
      render: (v: string | null) =>
        v ? (
          <span className="text-sm">{formatDate(v)}</span>
        ) : (
          <span className="text-sm text-muted-foreground">尚未运行</span>
        ),
    },
    {
      title: '状态',
      dataIndex: 'paused',
      key: 'paused',
      width: 80,
      render: (paused: boolean) =>
        paused ? <Tag className="border-transparent bg-amber-500/15 text-amber-600">已暂停</Tag> : <Tag className="border-transparent bg-emerald-500/15 text-emerald-600">采集中</Tag>,
    },
    { title: '发现累计', dataIndex: 'discover_new', key: 'discover_new', width: 90 },
    {
      title: '待确认候选',
      dataIndex: 'pending',
      key: 'pending',
      width: 100,
      render: (v: number, row) =>
        v > 0 ? (
          // 待确认候选的确认入口在采集目标页的合并表（UI-DESIGN §6.24），深链带上资产组与类型
          <Link
            to={`/collection?tab=targets&project_id=${row.project_id}&type=discovery&status=pending`}
            className="text-sm text-green-600"
          >
            {v}
          </Link>
        ) : (
          <span className="text-sm">{v}</span>
        ),
    },
    { title: '巡检可达', dataIndex: 'reachable', key: 'reachable', width: 90 },
    { title: '24h 已查', dataIndex: 'checked_24h', key: 'checked_24h', width: 90 },
    {
      title: '累计变更',
      dataIndex: 'changed_total',
      key: 'changed_total',
      width: 90,
      render: (v: number) => <span className={v > 0 ? 'text-red-600' : undefined}>{v}</span>,
    },
    {
      title: '收集队列',
      dataIndex: 'collecting',
      key: 'collecting',
      width: 100,
      render: (v: number) =>
        v > 0 ? (
          <Badge status="processing" text={<span className="text-sm text-blue-500">{v}</span>} />
        ) : (
          <span className="text-sm">{v}</span>
        ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 150,
      render: (_, row) => (
        <div className="flex items-center gap-2">
          <Button
            type="text"
            size="small"
            disabled={pauseMutation.isPending}
            onClick={() => pauseMutation.mutate({ id: row.project_id, paused: row.paused })}
            icon={row.paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
          >
            {row.paused ? '恢复' : '暂停'}
          </Button>
          <Link to={`/projects/${row.project_id}`} className="text-sm">
            前往资产组
          </Link>
        </div>
      ),
    },
  ]

  return (
    <SectionCard
      title="资产巡航 v2（发现 + 巡检）"
      subtitle="每 60 秒自动刷新"
    >
      {overviewFailed ? (
        <div className="flex items-center justify-between gap-3 px-4 py-6">
          <span className="text-sm text-poison-text">
            巡航总览加载失败：{getErrorMessage(overviewError, '未知错误')}
          </span>
          <Button
            size="small"
            icon={<RefreshCw className="h-3.5 w-3.5" />}
            onClick={() => refetchOverview()}
          >
            重试
          </Button>
        </div>
      ) : (
        <Table<CruiseOverviewRow>
          columns={overviewColumns}
          dataSource={overviewRows}
          rowKey="project_id"
          loading={overviewLoading}
          size="small"
          pagination={false}
          locale={{ emptyText: <EmptyState title="暂无资产组数据" className="border-0" /> }}
        />
      )}
    </SectionCard>
  )
}

import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FileSearch, RefreshCw } from 'lucide-react'
import { Button, Input, Select, Table, Tag } from 'antd'
import type { TableProps } from 'antd'

import { projectApi } from '@/api/projects'
import { icpApi, type ICPQuery } from '@/api/icp'
import { useToast } from '@/components/ui/use-toast'
import ErrorPanel from '@/components/common/ErrorPanel'
import { formatDate } from '@/lib/utils'
import { statusTagClass } from '@/components/ui/StatusTag'
import { IcpResultModal } from './modals'

// 备案查询页签（UI-DESIGN §6.16 → §6.24：原企业身份页内嵌的 ICP 查询区独立成页签，随企业测绘
// 整页并入采集目标页 /collection?tab=icp）：入队 / 结果 / 取消走既有 /icp/queries 端点，行为不变。
// 官方站风控严格（单 worker 串行、全局限速），入队后轮询查询状态。
const badgeCls = statusTagClass

export default function IcpPanel() {
  const { toast } = useToast()
  const queryClient = useQueryClient()

  const [projectId, setProjectId] = useState('0')
  const [input, setInput] = useState('')
  const [selected, setSelected] = useState<string | null>(null)

  const projects = useQuery({ queryKey: ['asset-projects'], queryFn: () => projectApi.list() })
  const queries = useQuery({
    queryKey: ['icp-queries', projectId],
    queryFn: () => icpApi.list(Number(projectId) || undefined, 30),
    refetchInterval: (query) =>
      (query.state.data?.data?.items ?? []).some(
        (q) => q.status === 'queued' || q.status === 'running'
      )
        ? 3000
        : false,
  })

  const canEdit = Number(projectId) > 0

  const enqueue = useMutation({
    mutationFn: () => {
      if (!canEdit) throw new Error('先选择归属资产组')
      return icpApi.enqueue({
        project_id: Number(projectId),
        query: input.trim(),
        service_type: 1,
        page_size: 40,
      })
    },
    onSuccess: () => {
      toast({ title: '备案查询已入队', description: '官方站限速，单次查询约 15–60 秒' })
      setInput('')
      queryClient.invalidateQueries({ queryKey: ['icp-queries'] })
    },
    onError: (e: any) =>
      toast({ title: '查询失败', description: e?.message, variant: 'destructive' }),
  })

  const cancel = useMutation({
    mutationFn: (id: string) => icpApi.cancel(id),
    onSuccess: () => {
      toast({ title: '已请求取消' })
      queryClient.invalidateQueries({ queryKey: ['icp-queries'] })
    },
    onError: (e: any) =>
      toast({ title: '取消失败', description: e?.message, variant: 'destructive' }),
  })

  const items = queries.data?.data?.items ?? []
  const statusLabel: Record<string, string> = {
    queued: '排队中',
    running: '查询中',
    done: '已完成',
    error: '失败',
    canceled: '已取消',
  }

  const columns: TableProps<ICPQuery>['columns'] = [
    {
      title: '关键词',
      dataIndex: 'query',
      key: 'query',
      render: (_, r) => <span className="text-sm">{r.query}</span>,
    },
    {
      title: '资产组',
      dataIndex: 'project_id',
      key: 'project_id',
      width: 130,
      render: (_, r) => (
        <span className="text-sm">
          {projects.data?.data?.find((p) => p.id === r.project_id)?.name ?? `#${r.project_id}`}
        </span>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 90,
      render: (_, r) => (
        <Tag
          className={badgeCls(
            r.status === 'error'
              ? 'destructive'
              : r.status === 'running' || r.status === 'queued'
                ? 'default'
                : 'outline'
          )}
          title={r.error || undefined}
        >
          {statusLabel[r.status] ?? r.status}
        </Tag>
      ),
    },
    {
      title: '总数',
      dataIndex: 'total',
      key: 'total',
      width: 80,
      render: (_, r) => <span className="text-sm">{r.total}</span>,
    },
    {
      title: '已抓取',
      dataIndex: 'fetched',
      key: 'fetched',
      width: 90,
      render: (_, r) => <span className="text-sm">{r.fetched}</span>,
    },
    {
      title: '创建时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 150,
      render: (_, r) => (
        <span className="text-xs text-muted-foreground">{formatDate(r.created_at)}</span>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 120,
      render: (_, r) => (
        <div className="flex items-center gap-1">
          <Button size="small" onClick={() => setSelected(r.id)} disabled={r.fetched === 0}>
            结果
          </Button>
          {(r.status === 'queued' || r.status === 'running') && (
            <Button type="text" size="small" onClick={() => cancel.mutate(r.id)}>
              取消
            </Button>
          )}
        </div>
      ),
    },
  ]

  return (
    <div className="space-y-4">
      <div className="rounded-md border">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2">
          <div>
            <div className="flex items-center gap-2 text-sm font-medium">
              <FileSearch className="h-4 w-4" /> 工信部官方备案查询
            </div>
            <p className="mt-0.5 text-xs text-muted-foreground">
              官方站风控严格：单 worker 串行、任意两次请求间隔 ≥5 秒、翻页间隔 6 秒；
              查询只入队，不阻塞其他任务
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Select
              className="w-44"
              value={projectId}
              onChange={(v) => setProjectId(v)}
              options={[
                { value: '0', label: '全部资产组' },
                ...(projects.data?.data ?? []).map((p) => ({ value: String(p.id), label: p.name })),
              ]}
            />
            <Input
              className="w-64"
              placeholder="企业名或备案号"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              disabled={!canEdit}
            />
            <Button
              type="primary"
              onClick={() => enqueue.mutate()}
              disabled={!canEdit || enqueue.isPending || !input.trim()}
            >
              {enqueue.isPending ? '入队中…' : '查询备案'}
            </Button>
            <Button type="text" size="small" onClick={() => queries.refetch()}>
              <RefreshCw className="mr-1 h-3.5 w-3.5" /> 刷新
            </Button>
          </div>
        </div>
        {/* 查询失败显式报错并给重试入口（§6.2：错误不能吞成空数据） */}
        {queries.isError && (
          <div className="px-4 pt-3">
            <ErrorPanel
              error={queries.error}
              onRetry={() => queries.refetch()}
              title="备案查询列表加载失败"
            />
          </div>
        )}
        <Table<ICPQuery>
          columns={columns}
          dataSource={items}
          rowKey="id"
          loading={queries.isLoading}
          locale={{
            emptyText: !canEdit ? '选择资产组后可发起官方备案查询' : '还没有备案查询',
          }}
        />
      </div>

      <IcpResultModal icpId={selected} onClose={() => setSelected(null)} />
    </div>
  )
}

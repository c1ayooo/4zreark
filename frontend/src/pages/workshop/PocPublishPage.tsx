import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { RefreshCw, Send } from 'lucide-react'
import { Alert, Button, Table, Tag } from 'antd'
import type { TableProps } from 'antd'
import { Link } from 'react-router-dom'

import { publishApi, type PocPublishLogEntry } from '@/api/publish'
import RecordDetailDrawer from '@/components/common/RecordDetailDrawer'
import { formatDate } from '@/lib/utils'
import { statusTagClass } from '@/components/ui/StatusTag'
import { StatsCardGrid } from '@/components/common/StatsCardGrid'
import { useAuthStore } from '@/store/auth'

// PoC 发布页（模板工坊，2026-12-30）：已验真载体发布到模板仓的落库结论（poc_publish_log）。
// 发布动作在上下文里——威胁情报实体行 / 哨兵发现的「发布」按钮；这里集中看结果。
// 发布走共享 poc_publish 队列，目标仓与令牌在「发布配置」页签管理。

const badge = statusTagClass

const publishStatus: Record<string, { label: string; cls: string }> = {
  published: { label: '已发布', cls: badge('default') },
  failed: { label: '失败', cls: badge('destructive') },
  skipped: { label: '跳过', cls: badge('secondary') },
  queued: { label: '排队中', cls: badge('outline') },
}

export default function PocPublishPage() {
  const queryClient = useQueryClient()
  const isAdmin = useAuthStore((s) => s.user?.role === 'admin')

  const logs = useQuery({ queryKey: ['poc-publish-log'], queryFn: () => publishApi.pocLog(100) })
  const invalidate = () => queryClient.invalidateQueries({ queryKey: ['poc-publish-log'] })

  const [detail, setDetail] = useState<PocPublishLogEntry | null>(null)
  const detailFields = detail
    ? [
        { label: '日志ID', value: String(detail.id) },
        { label: '标题', value: detail.title || '—' },
        { label: '模板', value: detail.template_id || '—' },
        { label: '状态', value: publishStatus[detail.status]?.label ?? detail.status },
        { label: 'Commit', value: detail.commit || '—' },
        { label: '路径', value: detail.path || '—' },
        ...(detail.error ? [{ label: '错误', value: detail.error }] : []),
        { label: '时间', value: formatDate(detail.created_at) },
      ]
    : []

  const items = logs.data?.data?.items ?? []
  const publishGateClosed = logs.data?.data?.enabled === false
  const published = items.filter((e) => e.status === 'published').length
  const failed = items.filter((e) => e.status === 'failed').length
  const pending = items.filter((e) => e.status === 'queued').length

  const columns: TableProps<PocPublishLogEntry>['columns'] = [
    {
      title: '时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 150,
      render: (v: string) => <span className="text-xs text-muted-foreground">{formatDate(v)}</span>,
      sorter: (a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime(),
    },
    {
      title: '标题',
      dataIndex: 'title',
      key: 'title',
      ellipsis: true,
      render: (v: string) => <span className="text-sm">{v || '—'}</span>,
    },
    {
      title: '模板',
      dataIndex: 'template_id',
      key: 'template_id',
      width: 160,
      ellipsis: true,
      render: (v: string) => <span className="font-mono text-xs">{v || '—'}</span>,
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 100,
      render: (v: string) => {
        const st = publishStatus[v]
        return st ? <Tag className={st.cls}>{st.label}</Tag> : <Tag>{v || '—'}</Tag>
      },
    },
    {
      title: 'Commit',
      dataIndex: 'commit',
      key: 'commit',
      width: 100,
      render: (v: string) => <span className="font-mono text-xs text-muted-foreground">{v ? v.slice(0, 10) : '—'}</span>,
    },
    {
      title: '路径',
      dataIndex: 'path',
      key: 'path',
      ellipsis: true,
      render: (v: string) => <span className="font-mono text-xs">{v || '—'}</span>,
    },
    {
      title: '错误',
      dataIndex: 'error',
      key: 'error',
      ellipsis: true,
      render: (v: string) => (v ? <span className="text-xs text-rose-500">{v}</span> : <span className="text-xs text-muted-foreground">—</span>),
    },
  ]

  return (
    <div className="space-y-5">
      <StatsCardGrid
        loading={logs.isLoading}
        items={[
          { label: '发布成功', value: published, tone: 'text-emerald-600' },
          { label: '失败', value: failed, tone: 'text-rose-600' },
          { label: '排队中', value: pending, tone: 'text-sky-600' },
        ]}
      />

      <div className="rounded-md border bg-muted/20 p-4">
        <div className="flex items-start gap-2">
          <Send className="mt-0.5 h-4 w-4 shrink-0 text-sky-500" />
          <div className="text-sm text-muted-foreground">
            发布入口在<b>威胁情报实体行</b>与<b>哨兵发现</b>的「发布」按钮：T3 / T4 实体的已验真载体提交到模板仓
            <code className="font-mono"> pocs/ </code>目录，随模板仓同步对所有部署生效。发布走共享 poc_publish
            队列串行执行，目标仓与令牌在「发布配置」页签管理；这里看每次尝试的结果。
          </div>
        </div>
      </div>

      {publishGateClosed && (
        <Alert
          type="info"
          showIcon
          message="发布总闸当前关闭（poc_publish.enabled=false）"
          description={
            <span>
              自动发布不会入队，也不会再产生重复的「功能关闭 / 跳过」日志；因此类关闭产生的历史
              跳过记录已默认隐藏。管理员可在
              {isAdmin ? (
                <Link to="/workshop/config" className="text-primary hover:underline">
                  「发布配置」
                </Link>
              ) : (
                '「模板工坊 → 发布配置」'
              )}
              开启后使用。
            </span>
          }
        />
      )}

      <div className="flex items-center justify-between">
        <h2 className="text-base font-semibold">发布日志</h2>
        <Button size="small" onClick={() => invalidate()}>
          <RefreshCw className="mr-2 h-4 w-4" />
          刷新
        </Button>
      </div>

      <div className="overflow-hidden rounded-lg border">
        <Table<PocPublishLogEntry>
          columns={columns}
          dataSource={items}
          rowKey="id"
          loading={logs.isLoading}
          onRow={(e) => ({ className: 'cursor-pointer', onClick: () => setDetail(e) })}
          pagination={{ pageSize: 20, hideOnSinglePage: true, showSizeChanger: false }}
          locale={{
            emptyText: (
              <div className="py-8 text-center text-sm text-muted-foreground">
                还没有发布记录——在威胁情报实体行或哨兵发现上点「发布」后，结论会落在这里
              </div>
            ),
          }}
        />
      </div>

      <RecordDetailDrawer
        open={detail !== null}
        onClose={() => setDetail(null)}
        title="发布记录详情"
        fields={detailFields}
        raw={detail ? { entry: detail } : undefined}
      />
    </div>
  )
}

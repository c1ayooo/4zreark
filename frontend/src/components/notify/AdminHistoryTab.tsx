import { useQuery } from '@tanstack/react-query'
import { notifyApi, type NotifyHistory } from '@/api/notify'
import { Table, Tag } from 'antd'
import type { TableProps } from 'antd'
import EmptyState from '@/components/common/EmptyState'
import { formatDate } from '@/lib/utils'
import { statusTagClass } from '@/components/ui/StatusTag'
import { CheckCircle, XCircle } from 'lucide-react'
import { channelTypeLabels } from './channelMeta'

// 全局发送历史 Tab（管理员）：自基座 NotifyPage「发送历史」页签原样迁移（该页面已删除，
// 由 /settings 的「全局通知」页签挂载）。/notify/history 调用保持不变。

// shadcn Badge variant → antd Tag 的主题配色（沿用原 CSS 变量，保持视觉不变）
const badgeCls = statusTagClass

export default function AdminHistoryTab() {
  // 获取通知历史
  const { data: historyData, isLoading: historyLoading } = useQuery({
    queryKey: ['notify-history'],
    queryFn: () => notifyApi.getHistory({ limit: 50 }),
  })

  const history = historyData?.data || []

  const getStatusBadge = (status: string) => {
    switch (status) {
      case 'success':
        return (
          <Tag className="border-transparent bg-green-500 text-white">
            <CheckCircle className="mr-1 inline h-3 w-3" />成功
          </Tag>
        )
      case 'failed':
        return (
          <Tag className={badgeCls('destructive')}>
            <XCircle className="mr-1 inline h-3 w-3" />失败
          </Tag>
        )
      default:
        return <Tag>{status}</Tag>
    }
  }

  const historyColumns: TableProps<NotifyHistory>['columns'] = [
    {
      title: '类型',
      dataIndex: 'type',
      key: 'type',
      render: (v: string) => <Tag>{channelTypeLabels[v] || v}</Tag>,
    },
    {
      title: '标题',
      key: 'title',
      ellipsis: true,
      render: (_, item) => <span className="max-w-xs truncate">{item.message?.title}</span>,
    },
    {
      title: '级别',
      key: 'level',
      render: (_, item) => {
        const level = item.message?.level
        // critical/high（含旧 warning）醒目，medium 次级，low/info 默认
        const cls =
          level === 'critical'
            ? 'destructive'
            : level === 'high' || level === 'warning'
              ? 'secondary'
              : 'outline'
        return <Tag className={badgeCls(cls)}>{level}</Tag>
      },
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      render: (v: string) => getStatusBadge(v),
    },
    {
      title: '时间',
      dataIndex: 'timestamp',
      key: 'timestamp',
      render: (v: string) => formatDate(v),
    },
  ]

  return (
    <div className="border rounded-lg">
      <Table
        columns={historyColumns}
        dataSource={history}
        rowKey="id"
        loading={historyLoading}
        locale={{
          emptyText: <EmptyState title="暂无发送记录" className="border-0" />,
        }}
        pagination={false}
      />
    </div>
  )
}

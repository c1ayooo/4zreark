import { useNavigate } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { notifyApi, type InAppNotification } from '@/api/notify'
import { Button, Table, Tag } from 'antd'
import type { TableProps } from 'antd'
import EmptyState from '@/components/common/EmptyState'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { formatDate } from '@/lib/utils'
import { notificationLink } from '@/lib/notifyLink'
import { statusTagClass } from '@/components/ui/StatusTag'
import { CheckCheck, ChevronRight } from 'lucide-react'

// 通知中心（站内通知）Tab：自基座 NotifyPage「站内通知」页签原样迁移（/notify 页面已删除，
// 由 /watch 的「通知中心」页签挂载）。/notify/notifications 列表、单条与全部已读、
// notificationLink 跳转，接口调用保持不变；数据按当前账号隔离（个人收件箱）。

// shadcn Badge variant → antd Tag 的主题配色（沿用原 CSS 变量，保持视觉不变）
const badgeCls = statusTagClass

export default function InboxTab() {
  const navigate = useNavigate()
  const { toast } = useToast()
  const queryClient = useQueryClient()

  // 站内通知
  const { data: inboxData, isLoading: inboxLoading, refetch: refetchInbox } = useQuery({
    queryKey: ['notify-inbox'],
    queryFn: () => notifyApi.listNotifications({ page: 1, page_size: 50 }),
    refetchInterval: 30_000,
  })

  const markAllMutation = useMutation({
    mutationFn: notifyApi.markAllRead,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['notify'] })
      refetchInbox()
    },
    onError: (e) => toast({ title: getErrorMessage(e, '标记失败'), variant: 'destructive' }),
  })

  const markOneMutation = useMutation({
    mutationFn: notifyApi.markRead,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['notify'] })
      refetchInbox()
    },
    onError: (e) => toast({ title: getErrorMessage(e, '标记失败'), variant: 'destructive' }),
  })

  const inbox: InAppNotification[] = inboxData?.data?.items || []
  const unread = inboxData?.data?.unread || 0

  const inboxColumns: TableProps<InAppNotification>['columns'] = [
    {
      title: '级别',
      dataIndex: 'level',
      key: 'level',
      width: 80,
      render: (v: string) => (
        <Tag
          className={badgeCls(
            v === 'critical' ? 'destructive' : v === 'warning' ? 'warning' : 'outline',
          )}
        >
          {v}
        </Tag>
      ),
    },
    {
      title: '标题 / 内容',
      key: 'title',
      render: (_, n) => (
        <>
          <div className={n.read ? 'text-sm' : 'text-sm font-medium'}>{n.title}</div>
          {n.content && (
            <div className="mt-0.5 line-clamp-2 whitespace-pre-wrap text-xs text-muted-foreground">
              {n.content}
            </div>
          )}
        </>
      ),
    },
    {
      title: '来源',
      dataIndex: 'source',
      key: 'source',
      width: 140,
      render: (v: string) => <span className="text-xs text-muted-foreground">{v || '—'}</span>,
    },
    {
      title: '状态',
      dataIndex: 'read',
      key: 'read',
      width: 90,
      render: (v: boolean) => <Tag className={badgeCls(v ? 'outline' : 'default')}>{v ? '已读' : '未读'}</Tag>,
    },
    {
      title: '时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 160,
      render: (v: string, n) => {
        const target = notificationLink(n)
        return (
          <div className="flex items-center justify-end gap-1 text-xs text-muted-foreground">
            {formatDate(v)}
            {target && <ChevronRight className="size-3.5" />}
          </div>
        )
      },
    },
  ]

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <p className="text-sm text-muted-foreground">
          所有任务完成、漏洞、资产变更等消息都会在这里留一条；飞书渠道同时外发。
        </p>
        <Button
          size="small"
          disabled={markAllMutation.isPending || unread === 0}
          onClick={() => markAllMutation.mutate()}
        >
          <CheckCheck className="mr-2 h-4 w-4" />
          全部已读
        </Button>
      </div>
      <div className="rounded-lg border">
        <Table
          columns={inboxColumns}
          dataSource={inbox}
          rowKey="id"
          loading={inboxLoading}
          locale={{
            emptyText: <EmptyState title="暂无站内通知" className="border-0" />,
          }}
          onRow={(record) => {
            const target = notificationLink(record)
            const open = () => {
              if (!record.read) markOneMutation.mutate(record.id)
              if (target) navigate(target)
            }
            return {
              className: target
                ? 'cursor-pointer'
                : record.read
                  ? undefined
                  : 'bg-muted/30',
              tabIndex: target ? 0 : undefined,
              onClick: open,
              onKeyDown: (e: React.KeyboardEvent) => {
                if (target && (e.key === 'Enter' || e.key === ' ')) {
                  e.preventDefault()
                  open()
                }
              },
            }
          }}
          pagination={false}
        />
      </div>
    </div>
  )
}

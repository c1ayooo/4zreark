import type { ReactNode } from 'react'
import { MessageSquare, Mail, Webhook } from 'lucide-react'

// 通知渠道的展示元数据，自基座 NotifyPage 原样迁移（该页面已拆成
// components/notify/ 下的可复用 Tab）：渠道类型图标 / 中文名 / 最低级别门槛选项。
// 供 AdminChannelsTab（渠道卡片与新增弹窗）与 AdminHistoryTab（类型列）共用。

export const channelTypeIcons: Record<string, ReactNode> = {
  dingtalk: <MessageSquare className="h-4 w-4 text-blue-500" />,
  feishu: <MessageSquare className="h-4 w-4 text-purple-500" />,
  wechat: <MessageSquare className="h-4 w-4 text-green-500" />,
  telegram: <MessageSquare className="h-4 w-4 text-sky-500" />,
  email: <Mail className="h-4 w-4 text-orange-500" />,
  webhook: <Webhook className="h-4 w-4 text-gray-500" />,
}

export const channelTypeLabels: Record<string, string> = {
  dingtalk: '钉钉',
  feishu: '飞书',
  wechat: '企业微信',
  telegram: 'Telegram',
  email: '邮件',
  webhook: 'WebHook',
}

// 渠道最低级别门槛选项：5 档与审计 severity 对齐；warning 是旧版值（同 high），
// 仅供存量配置回显，重新选择时自然迁移到新档位。
export const minLevelOptions = [
  { value: '', label: '全部消息' },
  { value: 'low', label: 'low 及以上' },
  { value: 'medium', label: 'medium 及以上' },
  { value: 'high', label: 'high 及以上' },
  { value: 'critical', label: '仅 critical' },
  { value: 'warning', label: 'warning 及以上（旧，同 high）' },
]

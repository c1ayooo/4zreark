import { Edit3, Mail, MessageSquare, Send, Trash2, Webhook } from 'lucide-react'
import { Switch } from 'antd'
import { Tag } from '@/components/intel'
import type { WatchChannelRow } from '@/api/watch'
import { cn } from '@/lib/utils'

// 推送渠道卡片（docs/UI-DESIGN.md §6.4.3 建议）：渠道图标 ＋ 名称 ＋ 类型 ＋
// 作用域 ＋ 启用开关 ＋ 最低接收级别 ＋ 测试发送 / 编辑 / 删除。
// 密钥与 Webhook 地址一律不回显（后端 /watch/channels 只返回元数据字段）。

const TYPE_META: Record<string, { label: string; icon: React.ReactNode }> = {
  dingtalk: { label: '钉钉', icon: <MessageSquare className="h-4 w-4 text-info" /> },
  feishu: { label: '飞书', icon: <MessageSquare className="h-4 w-4 text-ai" /> },
  wechat: { label: '企业微信', icon: <MessageSquare className="h-4 w-4 text-ok" /> },
  telegram: { label: 'Telegram', icon: <MessageSquare className="h-4 w-4 text-tier-t2" /> },
  email: { label: '邮件', icon: <Mail className="h-4 w-4 text-warn-icon" /> },
  webhook: { label: 'Webhook', icon: <Webhook className="h-4 w-4 text-ink-4" /> },
}

const MIN_LEVEL_LABELS: Record<string, string> = {
  '': '全部消息',
  low: 'low 及以上',
  medium: 'medium 及以上',
  high: 'high 及以上',
  critical: '仅 critical',
  warning: 'warning 及以上（旧）',
}

interface ChannelCardProps {
  channel: WatchChannelRow
  busy?: boolean
  onToggle: (enabled: boolean) => void
  onTest: () => void
  onEdit: () => void
  onDelete: () => void
}

export default function ChannelCard({ channel, busy, onToggle, onTest, onEdit, onDelete }: ChannelCardProps) {
  const meta = TYPE_META[channel.type] ?? {
    label: String(channel.type),
    icon: <Webhook className="h-4 w-4 text-ink-4" />,
  }
  // 系统级渠道：个人接口按 (name,type,user) 匹配，操作会静默无效 → 只读展示
  const readonly = channel.scope === 'system'

  return (
    <div
      className={cn(
        'flex flex-col rounded-card border border-line bg-s1 p-4 transition-opacity',
        busy && 'opacity-60'
      )}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-ctl bg-s3">
            {meta.icon}
          </span>
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <h4 className="truncate text-sm font-semibold text-ink-1" title={channel.name}>
                {channel.name}
              </h4>
              <Tag tone="neutral">{meta.label}</Tag>
              <Tag tone={readonly ? 'neutral' : 'blue'}>{readonly ? '系统级' : '个人'}</Tag>
            </div>
            <p className="mt-0.5 text-xs text-ink-5">
              最低接收级别：
              {MIN_LEVEL_LABELS[channel.min_level ?? ''] ?? (channel.min_level || '全部消息')}
            </p>
          </div>
        </div>
        {readonly ? (
          <span
            className={cn(
              'inline-flex h-6 items-center rounded-full px-2 text-xs',
              channel.enabled ? 'bg-ok-tag-bg text-ok-tag' : 'bg-s4 text-ink-5'
            )}
          >
            {channel.enabled ? '已启用' : '未启用'}
          </span>
        ) : (
          <Switch
            checked={channel.enabled}
            disabled={busy}
            onChange={(checked) => onToggle(checked)}
            aria-label={`启用渠道 ${channel.name}`}
          />
        )}
      </div>
      <div className="mt-3 flex items-center justify-end gap-1.5">
        <button
          type="button"
          onClick={onTest}
          disabled={busy || readonly}
          className="inline-flex h-7 items-center gap-1 rounded-ctl border border-line bg-s1 px-2 text-xs text-ink-3 transition-colors hover:bg-s2 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Send className="h-3.5 w-3.5" />
          测试发送
        </button>
        <button
          type="button"
          onClick={onEdit}
          disabled={busy || readonly}
          aria-label={`编辑渠道 ${channel.name}`}
          className="inline-flex h-7 items-center gap-1 rounded-ctl border border-line bg-s1 px-2 text-xs text-ink-3 transition-colors hover:bg-s2 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Edit3 className="h-3.5 w-3.5" />
        </button>
        <button
          type="button"
          onClick={onDelete}
          disabled={busy || readonly}
          aria-label={`删除渠道 ${channel.name}`}
          className="inline-flex h-7 items-center gap-1 rounded-ctl border border-poison bg-s1 px-2 text-xs text-poison-text transition-colors hover:bg-poison-bg disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Trash2 className="h-3.5 w-3.5" />
        </button>
      </div>
      {readonly && (
        <p className="mt-2 text-xs leading-4 text-ink-5">
          系统级渠道由管理员维护，个人接口无法变更；如需调整请联系管理员或改用个人渠道。
        </p>
      )}
    </div>
  )
}

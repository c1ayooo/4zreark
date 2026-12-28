import { Tooltip } from 'antd'
import { Gauge } from 'lucide-react'

/**
 * 当日对话额度徽标（方案 §2.1/§2.11）：数据来自 run.finished 事件的 quota 快照
 * （purpose='chat' 口径、按 user_id 计、东八区日界；管理员可在设置里调额度）。
 * 还没发过消息（无快照）时不渲染——避免用默认值 20 万假扮成真实用量。
 */
export default function QuotaBadge({
  quota,
  className,
}: {
  quota: { used: number; limit: number } | null
  className?: string
}) {
  if (!quota || quota.limit <= 0) return null
  const ratio = quota.used / quota.limit
  return (
    <Tooltip
      title={`今日对话 token 用量 ${quota.used} / ${quota.limit}；超限后当日无法继续对话，次日恢复`}
    >
      <span
        className={`inline-flex h-5 items-center gap-1 rounded-chip border border-line bg-page px-1.5 text-[10.5px] leading-none ${
          ratio >= 1 ? 'text-poison-text' : ratio >= 0.8 ? 'text-warn-text' : 'text-ink-4'
        } ${className ?? ''}`}
      >
        <Gauge size={11} className="shrink-0" />
        今日额度 {compact(quota.used)} / {compact(quota.limit)}
      </span>
    </Tooltip>
  )
}

/** 1.2万 风格的紧凑数字；万以内原样显示 */
function compact(n: number): string {
  if (n < 10000) return String(n)
  return `${(n / 10000).toFixed(1)}万`
}

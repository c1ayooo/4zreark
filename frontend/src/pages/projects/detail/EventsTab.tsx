import { useMemo, useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import type { TableProps } from 'antd'
import { History } from 'lucide-react'
import { assetEventApi, eventTypeLabel, eventTypeVariant, type AssetEvent } from '@/api/relations'
import RecordDetailDrawer from '@/components/common/RecordDetailDrawer'
import { StatusTag } from '@/components/ui/StatusTag'
import { formatDate, siteHostLabel } from '@/lib/utils'
import { ListStates, TabTable, TabToolbar } from './shared'

// 「变更」页签（UI-DESIGN §6.12）：本组的变更事件（GET /changes?project_id=）——类型 / 资产 / 时间，
// 行点开详情抽屉看 before / after 全文。服务端只有 limit、无分页，这里取最近 200 条客户端分页；
// 事件类型筛选、全库时间线在 /events。

const LIMIT = 200
const PAGE_SIZE = 20

const VARIANT: Record<string, 'default' | 'secondary' | 'destructive' | 'outline'> = {
  default: 'default',
  secondary: 'secondary',
  destructive: 'destructive',
  outline: 'outline',
}

// before/after 字段名 → 中文标签（与 /events 同一份；未登记的回落原键名）
const diffKeyLabel: Record<string, string> = {
  title: '标题',
  http_status: '状态码',
  ip: 'IP',
  technology: '技术栈',
  technologies: '技术栈',
  icon_sha256: '图标指纹',
  state: '状态',
  text_hash: '内容指纹',
  url: 'URL',
  domain: '域名',
  cname: 'CNAME',
  provider: '服务',
  reason: '原因',
}

function formatValue(v: unknown): string {
  if (v === null || v === undefined || v === '') return '空'
  if (Array.isArray(v)) return v.length === 0 ? '空' : v.join(', ')
  return String(v)
}

function diff(before: Record<string, unknown>, after: Record<string, unknown>) {
  const keys = new Set([...Object.keys(before ?? {}), ...Object.keys(after ?? {})])
  const rows: { key: string; from: string; to: string }[] = []
  keys.forEach((key) => {
    const b = before?.[key]
    const a = after?.[key]
    if (JSON.stringify(b) === JSON.stringify(a)) return
    rows.push({ key: diffKeyLabel[key] ?? key, from: formatValue(b), to: formatValue(a) })
  })
  return rows
}

export default function EventsTab({ projectId }: { projectId: number }) {
  const [page, setPage] = useState(1)
  const [detailEvent, setDetailEvent] = useState<AssetEvent | null>(null)

  const query = useQuery({
    queryKey: ['project-detail', 'events', projectId, LIMIT],
    queryFn: () => assetEventApi.changes({ project_id: projectId, limit: LIMIT }),
    placeholderData: keepPreviousData,
  })
  // 服务端无排序，时间列客户端倒序
  const items = useMemo(
    () => [...(query.data?.data?.items ?? [])].sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime()),
    [query.data],
  )

  const detailFields = detailEvent
    ? [
        { label: '时间', value: formatDate(detailEvent.created_at) },
        { label: '类型', value: eventTypeLabel[detailEvent.event_type] ?? detailEvent.event_type },
        { label: '资产', value: detailEvent.asset_value || '' },
        { label: '说明', value: detailEvent.title },
      ]
    : []

  const columns: TableProps<AssetEvent>['columns'] = [
    {
      title: '时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 150,
      render: (v: string) => <span className="text-xs tabular-nums text-ink-4">{formatDate(v)}</span>,
    },
    {
      title: '类型',
      dataIndex: 'event_type',
      key: 'event_type',
      width: 110,
      render: (v: string) => (
        <StatusTag variant={VARIANT[eventTypeVariant(v)]}>
          {eventTypeLabel[v] ?? v}
        </StatusTag>
      ),
    },
    {
      title: '资产',
      dataIndex: 'asset_value',
      key: 'asset_value',
      width: 240,
      ellipsis: true,
      render: (v: string) => <span className="font-mono text-[13px] text-ink-1">{siteHostLabel(undefined, v)}</span>,
    },
    {
      title: '说明',
      dataIndex: 'title',
      key: 'title',
      render: (v: string) => <span className="text-ink-2">{v}</span>,
    },
    {
      title: '变化',
      key: 'diff',
      render: (_, e) => {
        const rows = diff(e.before ?? {}, e.after ?? {})
        if (rows.length === 0) return <span className="text-xs text-ink-6">—</span>
        return (
          <div className="space-y-0.5 text-xs text-ink-4">
            {rows.slice(0, 3).map((r) => (
              <div key={r.key}>
                <span className="font-medium text-ink-3">{r.key}</span> {r.from} → {r.to}
              </div>
            ))}
            {rows.length > 3 && <div>…共 {rows.length} 项</div>}
          </div>
        )
      },
    },
  ]

  return (
    <div className="space-y-3">
      {/* /events 目前不读 project_id（全库时间线），链接不带资产组参数，免得让人以为已按本组过滤 */}
      <TabToolbar links={[{ to: '/events', label: '在变更时间线中打开' }]} />
      <ListStates
        query={query}
        isEmpty={items.length === 0}
        errorTitle="变更事件加载失败"
        empty={{
          icon: History,
          title: '还没有变更事件',
          description: '站点首次发现、属性 / 指纹 / 内容变化、失联重现、接管与归档都会在这里留一条。',
        }}
      >
        <TabTable<AssetEvent>
          columns={columns}
          rows={items.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE)}
          rowKey="id"
          loading={query.isFetching}
          page={page}
          pageSize={PAGE_SIZE}
          total={items.length}
          onPageChange={setPage}
          onRow={(e) => ({
            className: 'cursor-pointer',
            onClick: () => setDetailEvent(e),
          })}
        />
      </ListStates>
      <RecordDetailDrawer
        open={detailEvent !== null}
        onClose={() => setDetailEvent(null)}
        title="变更事件详情"
        fields={detailFields}
        raw={detailEvent ? { before: detailEvent.before, after: detailEvent.after } : undefined}
      />
    </div>
  )
}

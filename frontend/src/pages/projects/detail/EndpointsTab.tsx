import { useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import type { TableProps } from 'antd'
import { Link2 } from 'lucide-react'
import { assetApi, type EndpointRow } from '@/api/assets'
import { StatusTag } from '@/components/ui/StatusTag'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { formatDate, siteHostLabel } from '@/lib/utils'
import { stateLabel } from '@/pages/assets/components/AssetDetailDrawer'
import { ListStates, TabTable, TabToolbar } from './shared'

// 「端点」页签（UI-DESIGN §6.12）：本组站点展开到入口（site_group=0）的逐行表——
// 入口（scheme://host:port）/ 标题 / 状态码 / 连通 / 记录数。与资产搜索 kind=site&site_group=0 同一条接口。

const PAGE_SIZE = 20

export default function EndpointsTab({ projectId, polling }: { projectId: number; polling?: boolean }) {
  const [rawQ, setRawQ] = useState('')
  const [page, setPage] = useState(1)
  const q = useDebouncedValue(rawQ, 300)

  const query = useQuery({
    queryKey: ['project-detail', 'endpoints', projectId, q, page],
    queryFn: () =>
      assetApi.list({
        project_id: projectId,
        kind: 'site',
        site_group: 0,
        q: q || undefined,
        page,
        page_size: PAGE_SIZE,
      }),
    placeholderData: keepPreviousData,
    // 任务运行中每 5 秒跟随刷新（后端 10 秒定时落库），终态即停
    refetchInterval: polling ? 5000 : false,
  })
  const rows = (query.data?.data.items ?? []) as EndpointRow[]
  const total = query.data?.data.total ?? 0

  const columns: TableProps<EndpointRow>['columns'] = [
    {
      title: '入口',
      key: 'entry',
      render: (_, r) => {
        const host = siteHostLabel(r.host, r.value)
        const defaultPort = (r.protocol === 'https' && r.port === 443) || (r.protocol === 'http' && r.port === 80)
        return (
          <span className="font-mono text-[13px] text-ink-1">
            {r.protocol}://{host}
            {!defaultPort && r.port ? `:${r.port}` : ''}
          </span>
        )
      },
    },
    {
      title: '标题',
      dataIndex: 'title',
      key: 'title',
      ellipsis: true,
      render: (v: string) => <span className="text-ink-2">{v || '—'}</span>,
    },
    {
      title: '状态码',
      dataIndex: 'http_status',
      key: 'http_status',
      width: 90,
      align: 'right',
      render: (v: number) => <span className="tabular-nums">{v || '—'}</span>,
    },
    {
      title: '连通',
      key: 'state',
      width: 100,
      render: (_, r) => (
        <StatusTag variant={r.state === 'lost' ? 'destructive' : r.state === 'reachable' ? 'default' : 'secondary'}>
          {stateLabel[r.state] ?? r.state}
        </StatusTag>
      ),
    },
    {
      title: '记录数',
      dataIndex: 'record_count',
      key: 'record_count',
      width: 90,
      align: 'right',
      render: (v: number) => <span className="text-xs tabular-nums text-ink-4">{v}</span>,
    },
    {
      title: '最近发现',
      dataIndex: 'last_seen',
      key: 'last_seen',
      width: 150,
      render: (v: string) => <span className="text-xs tabular-nums text-ink-4">{formatDate(v)}</span>,
    },
  ]

  return (
    <div className="space-y-3">
      <TabToolbar
        search={rawQ}
        onSearch={(v) => {
          setRawQ(v)
          setPage(1)
        }}
        placeholder="搜索入口 / 域名"
        links={[{ to: `/assets?project_id=${projectId}&kind=site&site_group=0`, label: '在资产搜索中打开' }]}
      />
      <ListStates
        query={query}
        isEmpty={rows.length === 0}
        errorTitle="端点加载失败"
        empty={{
          icon: Link2,
          title: q ? '没有匹配的入口' : '还没有入口',
          description: q ? undefined : '站点探测出 http / https / tcp 入口后落在这里；非 HTTP 端口也在「端口」页签按端口聚合。',
        }}
      >
        <TabTable<EndpointRow>
          columns={columns}
          rows={rows}
          rowKey={(r) => `${r.site_id}-${r.protocol}-${r.port}-${r.host}`}
          loading={query.isFetching}
          page={page}
          pageSize={PAGE_SIZE}
          total={total}
          onPageChange={setPage}
        />
      </ListStates>
    </div>
  )
}

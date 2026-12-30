import { useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import type { TableProps } from 'antd'
import { Plug } from 'lucide-react'
import { collectionOverviewApi, type ProjectPortRow } from '@/api/collectionOverview'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { formatDate } from '@/lib/utils'
import { ListStates, TabTable, TabToolbar } from './shared'

// 「端口」页签（UI-DESIGN §6.12）：按 (port, scheme) 聚合本组入口——端口 / 协议 / 主机数 / 站点数 / 最近发现，
// 可按端口号前缀检索。数据源 GET /projects/:id/ports（契约 docs/contracts/project-detail.md §2）；
// 此前项目级没有端口视图（site_endpoints 只按入口逐行列出）。

const PAGE_SIZE = 20

const SCHEME_LABEL: Record<string, string> = { http: 'HTTP', https: 'HTTPS', tcp: 'TCP' }

export default function PortsTab({ projectId, polling }: { projectId: number; polling?: boolean }) {
  const [rawQ, setRawQ] = useState('')
  const [page, setPage] = useState(1)
  const q = useDebouncedValue(rawQ, 300)

  const query = useQuery({
    queryKey: ['project-detail', 'ports', projectId, q, page],
    queryFn: () => collectionOverviewApi.ports(projectId, { q: q || undefined, page, pageSize: PAGE_SIZE }),
    // 任务运行中每 5 秒跟随刷新（后端 10 秒定时落库），终态即停
    refetchInterval: polling ? 5000 : false,
    placeholderData: keepPreviousData,
  })
  const rows = query.data?.items ?? []
  const total = query.data?.total ?? 0

  const columns: TableProps<ProjectPortRow>['columns'] = [
    {
      title: '端口',
      dataIndex: 'port',
      key: 'port',
      width: 110,
      render: (v: number) => <span className="font-mono text-[13px] font-medium text-ink-1">{v}</span>,
    },
    {
      title: '协议',
      dataIndex: 'scheme',
      key: 'scheme',
      width: 100,
      render: (v: string) => (
        <span className="font-mono text-xs uppercase text-ink-3">{SCHEME_LABEL[v] ?? v}</span>
      ),
    },
    {
      title: '主机数',
      dataIndex: 'hosts',
      key: 'hosts',
      width: 110,
      align: 'right',
      render: (v: number) => <span className="tabular-nums">{v}</span>,
    },
    {
      title: '站点数',
      dataIndex: 'sites',
      key: 'sites',
      width: 110,
      align: 'right',
      render: (v: number) => <span className="tabular-nums text-ink-3">{v}</span>,
    },
    {
      title: '最近发现',
      dataIndex: 'last_seen',
      key: 'last_seen',
      width: 160,
      render: (v: string | null) => (
        <span className="text-xs tabular-nums text-ink-4">{v ? formatDate(v) : '—'}</span>
      ),
    },
  ]

  return (
    <div className="space-y-3">
      <TabToolbar
        search={rawQ}
        onSearch={(v) => {
          setRawQ(v.replace(/\D/g, '').slice(0, 5))
          setPage(1)
        }}
        placeholder="按端口号前缀检索，如 44"
      />
      <ListStates
        query={query}
        isEmpty={rows.length === 0}
        errorTitle="端口加载失败"
        empty={{
          icon: Plug,
          title: q ? '没有匹配的端口' : '还没有端口',
          description: q ? undefined : '站点探测或端口扫描产出入口（含非 HTTP 的 tcp 端口）后，这里按端口聚合展示。',
        }}
      >
        <TabTable<ProjectPortRow>
          columns={columns}
          rows={rows}
          rowKey={(r) => `${r.port}-${r.scheme}`}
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

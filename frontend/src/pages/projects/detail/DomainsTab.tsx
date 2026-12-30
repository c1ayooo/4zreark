import { useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import type { TableProps } from 'antd'
import { Network } from 'lucide-react'
import { assetApi, type DomainRow } from '@/api/assets'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { formatDate } from '@/lib/utils'
import { ListStates, TabTable, TabToolbar } from './shared'

// 「子域名」页签（UI-DESIGN §6.12）：本组站点按 host 去重的域名表，范围锁定本资产组。
// 数据源与资产搜索 kind=domain 同一条接口（GET /assets?kind=domain&project_id=），
// 列只留 域名 / 站点数 / 可达 / 最近发现；风险排序、导出等在资产搜索页。

const PAGE_SIZE = 20

export default function DomainsTab({ projectId, polling }: { projectId: number; polling?: boolean }) {
  const [rawQ, setRawQ] = useState('')
  const [page, setPage] = useState(1)
  const q = useDebouncedValue(rawQ, 300)

  const query = useQuery({
    queryKey: ['project-detail', 'domains', projectId, q, page],
    queryFn: () =>
      assetApi.list({ project_id: projectId, kind: 'domain', q: q || undefined, page, page_size: PAGE_SIZE }),
    placeholderData: keepPreviousData,
    // 任务运行中每 5 秒跟随刷新（后端 10 秒定时落库，见 task_executor lastFlushAt），终态即停
    refetchInterval: polling ? 5000 : false,
  })
  const rows = (query.data?.data.items ?? []) as DomainRow[]
  const total = query.data?.data.total ?? 0

  const columns: TableProps<DomainRow>['columns'] = [
    {
      title: '域名',
      dataIndex: 'host',
      key: 'host',
      render: (v: string) => <span className="font-mono text-[13px] text-ink-1">{v}</span>,
    },
    {
      title: '站点数',
      dataIndex: 'site_count',
      key: 'site_count',
      width: 100,
      align: 'right',
      render: (v: number) => <span className="tabular-nums">{v}</span>,
    },
    {
      title: '可达',
      key: 'reachable',
      width: 100,
      align: 'right',
      render: (_, r) => (
        <span className={r.reachable_count === 0 ? 'tabular-nums text-ink-5' : 'tabular-nums text-ok'}>
          {r.reachable_count}
        </span>
      ),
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
        placeholder="搜索域名"
        links={[{ to: `/assets?project_id=${projectId}&kind=domain`, label: '在资产搜索中打开' }]}
      />
      <ListStates
        query={query}
        isEmpty={rows.length === 0}
        errorTitle="子域名加载失败"
        empty={{
          icon: Network,
          title: q ? '没有匹配的域名' : '还没有子域名',
          description: q ? undefined : '子域名枚举或种子收集完成后，解析出的域名会落在这里。',
        }}
      >
        <TabTable<DomainRow>
          columns={columns}
          rows={rows}
          rowKey="host"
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

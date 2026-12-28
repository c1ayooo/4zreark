import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Input } from 'antd'
import type { TableProps } from 'antd'
import { Network } from 'lucide-react'
import { assetApi } from '@/api/assets'
import type { CipDimRow } from '@/api/assets'
import { formatDate } from '@/lib/utils'
import {
  DimensionFilterBar,
  DimensionShell,
  useDimensionFilters,
  useDimensionPage,
  type DimensionProps,
} from './shared'

export interface CipFilters {
  q: string
  /** C 段前缀匹配（如 10.77.1.），对应 ?cidr= */
  cidr: string
}

/**
 * C 段维度（ARL 12 维之一）：/24 聚合视图（asset_cip_stats），按 IP 数倒序。
 * 聚合行没有单一落点，行不可点。
 */
export default function CipDimension({ projectId, filters, onFiltersChange }: DimensionProps<CipFilters>) {
  const { value, patch, q } = useDimensionFilters<CipFilters>(filters, onFiltersChange, { q: '', cidr: '' })
  const pageState = useDimensionPage()

  const query = useQuery({
    queryKey: ['asset-dim-cip', projectId, q, value.cidr, pageState.page, pageState.pageSize],
    enabled: projectId > 0,
    staleTime: 30_000,
    placeholderData: keepPreviousData,
    queryFn: () =>
      assetApi.dimCip({
        project_id: projectId,
        q: q || undefined,
        cidr: value.cidr || undefined,
        page: pageState.page,
        page_size: pageState.pageSize,
      }),
  })

  const columns: TableProps<CipDimRow>['columns'] = [
    {
      title: 'C 段',
      render: (_, r: CipDimRow) => <span className="font-mono text-sm">{r.cidr}</span>,
    },
    {
      title: 'IP 数',
      width: 100,
      align: 'right' as const,
      render: (_, r: CipDimRow) => <span className="tabular-nums text-sm">{r.ip_count.toLocaleString()}</span>,
    },
    {
      title: '站点数',
      width: 100,
      align: 'right' as const,
      render: (_, r: CipDimRow) => (
        <span className="tabular-nums text-[13px] text-muted-foreground">{r.host_count.toLocaleString()}</span>
      ),
    },
    {
      title: '最近发现',
      width: 110,
      align: 'right' as const,
      render: (_, r: CipDimRow) => (
        <span className="text-[13px] tabular-nums text-muted-foreground">
          {r.last_seen ? formatDate(r.last_seen) : '—'}
        </span>
      ),
    },
  ]

  return (
    <div className="space-y-3">
      <DimensionFilterBar>
        <Input
          className="w-[220px]"
          placeholder="搜索 C 段 / IP"
          allowClear
          value={value.q}
          onChange={(e) => {
            patch({ q: e.target.value })
            pageState.reset()
          }}
        />
        <Input
          className="w-[180px] font-mono"
          placeholder="前缀匹配，如 10.77.1."
          allowClear
          value={value.cidr}
          onChange={(e) => {
            patch({ cidr: e.target.value })
            pageState.reset()
          }}
        />
      </DimensionFilterBar>
      <DimensionShell<CipDimRow>
        projectId={projectId}
        query={query}
        columns={columns}
        rowKey={(r) => r.cidr}
        rows={query.data?.data ?? []}
        page={pageState.page}
        pageSize={pageState.pageSize}
        onPageChange={pageState.setPage}
        empty={{
          icon: Network,
          title: '还没有 C 段聚合',
          // 用户语言描述「为什么空」（§5.17）；数据源（asset_cip_stats 视图）只留在注释。
          description: 'C 段按站点 IP 的 /24 前缀实时聚合。资产还没有落 IP 时这里一直是空的。',
        }}
      />
    </div>
  )
}

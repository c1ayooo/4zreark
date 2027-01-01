import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Input } from 'antd'
import type { TableProps } from 'antd'
import { useNavigate } from 'react-router-dom'
import { Server } from 'lucide-react'
import { assetApi } from '@/api/assets'
import type { ServiceDimRow } from '@/api/assets'
import { formatDate } from '@/lib/utils'
import {
  DimensionFilterBar,
  DimensionShell,
  useDimensionFilters,
  useDimensionPage,
  type DimensionProps,
} from './shared'

export interface ServiceFilters {
  q: string
  /** 服务名前缀（如 http），对应 ?service= */
  service: string
  product: string
  version: string
}

/**
 * 服务维度（ARL 12 维之一）：site_endpoints 已识别行（service<>''），按最近发现倒序。
 * 行点击进站点详情（服务挂在站点入口上）。
 */
export default function ServiceDimension({ projectId, filters, onFiltersChange }: DimensionProps<ServiceFilters>) {
  const navigate = useNavigate()
  const { value, patch, q } = useDimensionFilters<ServiceFilters>(filters, onFiltersChange, {
    q: '',
    service: '',
    product: '',
    version: '',
  })
  const pageState = useDimensionPage()

  const query = useQuery({
    queryKey: ['asset-dim-service', projectId, q, value.service, value.product, value.version, pageState.page, pageState.pageSize],
    enabled: projectId > 0,
    staleTime: 30_000,
    placeholderData: keepPreviousData,
    queryFn: () =>
      assetApi.dimService({
        project_id: projectId,
        q: q || undefined,
        service: value.service || undefined,
        product: value.product || undefined,
        version: value.version || undefined,
        page: pageState.page,
        page_size: pageState.pageSize,
      }),
  })

  const columns: TableProps<ServiceDimRow>['columns'] = [
    {
      title: '站点',
      render: (_, r: ServiceDimRow) => (
        <div className="min-w-0">
          <div className="truncate text-sm font-medium">{r.site_host || r.host}</div>
          <div className="truncate text-[13px] text-muted-foreground">{r.site_title || '—'}</div>
        </div>
      ),
    },
    {
      title: '服务',
      width: 120,
      render: (_, r: ServiceDimRow) => <span className="font-mono text-sm">{r.service || '—'}</span>,
    },
    {
      title: '产品 / 版本',
      width: 220,
      render: (_, r: ServiceDimRow) => (
        <span className="block truncate text-[13px]" title={r.product ? `${r.product} ${r.version}`.trim() : undefined}>
          {r.product || '—'}
          {r.version ? ` · ${r.version}` : ''}
        </span>
      ),
    },
    {
      title: '入口',
      width: 220,
      render: (_, r: ServiceDimRow) => (
        <span className="block truncate font-mono text-[13px] text-muted-foreground">
          {r.scheme}://{r.host}:{r.port}
        </span>
      ),
    },
    {
      title: '状态码',
      width: 80,
      align: 'right' as const,
      render: (_, r: ServiceDimRow) => (
        <span className="tabular-nums text-sm">{r.status_code || '—'}</span>
      ),
    },
    {
      title: '最近发现',
      width: 110,
      align: 'right' as const,
      render: (_, r: ServiceDimRow) => (
        <span className="text-[13px] tabular-nums text-muted-foreground">{formatDate(r.last_seen_at)}</span>
      ),
    },
  ]

  return (
    <div className="space-y-3">
      <DimensionFilterBar>
        <Input
          className="w-[220px]"
          placeholder="搜索站点 / 主机"
          allowClear
          value={value.q}
          onChange={(e) => {
            patch({ q: e.target.value })
            pageState.reset()
          }}
        />
        <Input
          className="w-[130px]"
          placeholder="服务名，如 http"
          allowClear
          value={value.service}
          onChange={(e) => {
            patch({ service: e.target.value })
            pageState.reset()
          }}
        />
        <Input
          className="w-[150px]"
          placeholder="产品，如 Nginx"
          allowClear
          value={value.product}
          onChange={(e) => {
            patch({ product: e.target.value })
            pageState.reset()
          }}
        />
        <Input
          className="w-[110px]"
          placeholder="版本"
          allowClear
          value={value.version}
          onChange={(e) => {
            patch({ version: e.target.value })
            pageState.reset()
          }}
        />
      </DimensionFilterBar>
      <DimensionShell<ServiceDimRow>
        projectId={projectId}
        query={query}
        columns={columns}
        rowKey={(r) => String(r.endpoint_id)}
        rows={query.data?.data ?? []}
        page={pageState.page}
        pageSize={pageState.pageSize}
        onPageChange={pageState.setPage}
        onRow={(r) => ({
          className: 'cursor-pointer',
          onClick: () => navigate(`/assets/${(r as ServiceDimRow).site_id}`),
        })}
        empty={{
          icon: Server,
          title: '还没有识别出服务',
          // 用户语言描述「为什么空」（§5.17）；数据源表/列名只留在注释：
          // 端点读模型 site_endpoints 的 service/product/version 三列。
          description:
            '服务来自入口探测、端口指纹与服务识别落库的结果（需要任务跑完端口指纹/服务识别阶段）。站点级指纹只在资产列表展示，不会自动生成服务记录。',
        }}
      />
    </div>
  )
}

import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Input, Select, Tag } from 'antd'
import type { TableProps } from 'antd'
import { Waypoints } from 'lucide-react'
import { assetApi } from '@/api/assets'
import type { WihDimRow } from '@/api/assets'
import { formatDate } from '@/lib/utils'
import { statusTagClass } from '@/components/ui/StatusTag'
import {
  DimensionFilterBar,
  DimensionShell,
  useDimensionFilters,
  useDimensionPage,
  type DimensionProps,
} from './shared'

export interface WihFilters {
  q: string
  /** 验证状态三态：'' 不过滤；'1' 只看已验证；'0' 只看未验证。对应 ?verified= */
  verified: '' | '0' | '1'
}

/**
 * WIH 维度（ARL 的 Web Info Hunter）：JS / 接口信息猎取结论
 * （scan_results type='url' source='wih'），按发现时间倒序。
 */
export default function WihDimension({ projectId, filters, onFiltersChange }: DimensionProps<WihFilters>) {
  const { value, patch, q } = useDimensionFilters<WihFilters>(filters, onFiltersChange, { q: '', verified: '' })
  const pageState = useDimensionPage()

  const query = useQuery({
    queryKey: ['asset-dim-wih', projectId, q, value.verified, pageState.page, pageState.pageSize],
    enabled: projectId > 0,
    staleTime: 30_000,
    placeholderData: keepPreviousData,
    queryFn: () =>
      assetApi.dimWih({
        project_id: projectId,
        q: q || undefined,
        verified: value.verified === '' ? undefined : (Number(value.verified) as 0 | 1),
        page: pageState.page,
        page_size: pageState.pageSize,
      }),
  })

  const columns: TableProps<WihDimRow>['columns'] = [
    {
      title: 'URL',
      render: (_, r: WihDimRow) => (
        <div className="min-w-0">
          <div className="truncate font-mono text-sm">{r.url}</div>
          <div className="truncate text-[13px] text-muted-foreground">
            {[r.server, r.allow && `Allow: ${r.allow}`, r.content_type].filter(Boolean).join(' · ') || '—'}
          </div>
        </div>
      ),
    },
    {
      title: '方法',
      width: 80,
      render: (_, r: WihDimRow) => (
        <Tag className={statusTagClass('outline')}>{r.method || 'GET'}</Tag>
      ),
    },
    {
      title: '状态码',
      width: 80,
      align: 'right' as const,
      render: (_, r: WihDimRow) => <span className="tabular-nums text-sm">{r.status_code || '—'}</span>,
    },
    {
      title: '验证',
      width: 90,
      render: (_, r: WihDimRow) =>
        r.verified ? (
          <span className="inline-flex rounded bg-accent px-2 py-0.5 text-xs font-medium text-accent-foreground">已验证</span>
        ) : (
          <span className="text-[13px] text-muted-foreground">候选</span>
        ),
    },
    {
      title: '长度',
      width: 90,
      align: 'right' as const,
      render: (_, r: WihDimRow) => (
        <span className="tabular-nums text-[13px] text-muted-foreground">{r.length > 0 ? r.length.toLocaleString() : '—'}</span>
      ),
    },
    {
      title: '发现时间',
      width: 110,
      align: 'right' as const,
      render: (_, r: WihDimRow) => (
        <span className="text-[13px] tabular-nums text-muted-foreground">{formatDate(r.created_at)}</span>
      ),
    },
  ]

  return (
    <div className="space-y-3">
      <DimensionFilterBar>
        <Input
          className="w-[240px]"
          placeholder="搜索主机 / URL / Server"
          allowClear
          value={value.q}
          onChange={(e) => {
            patch({ q: e.target.value })
            pageState.reset()
          }}
        />
        <Select
          className="w-[130px]"
          placeholder="验证状态"
          allowClear
          value={value.verified === '' ? undefined : value.verified}
          onChange={(v) => {
            patch({ verified: (v === '1' || v === '0' ? v : '') as WihFilters['verified'] })
            pageState.reset()
          }}
          options={[
            { value: '1', label: '已验证' },
            { value: '0', label: '候选（未验证）' },
          ]}
        />
      </DimensionFilterBar>
      <DimensionShell<WihDimRow>
        projectId={projectId}
        query={query}
        columns={columns}
        rowKey={(r) => String(r.id)}
        rows={query.data?.data ?? []}
        page={pageState.page}
        pageSize={pageState.pageSize}
        onPageChange={pageState.setPage}
        empty={{
          icon: Waypoints,
          title: '没有 WIH 记录',
          description: "WIH 是爬虫与 JS 分析阶段的接口信息猎取（扫描器 source='wih' 的结论）。任务未启用爬虫 / JS 分析时这里一直是空的。",
        }}
      />
    </div>
  )
}

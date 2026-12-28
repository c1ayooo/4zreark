import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Input, Select, Tag } from 'antd'
import type { TableProps } from 'antd'
import { useNavigate } from 'react-router-dom'
import { Fingerprint } from 'lucide-react'
import { assetApi } from '@/api/assets'
import type { StatfingerDimRow } from '@/api/assets'
import { formatDate } from '@/lib/utils'
import { statusTagClass } from '@/components/ui/StatusTag'
import {
  DimensionFilterBar,
  DimensionShell,
  useDimensionFilters,
  useDimensionPage,
  type DimensionProps,
} from './shared'

export interface StatfingerFilters {
  q: string
  /** 分类（如 cms / framework），对应 ?category= */
  category: string
  /** 规则启停三态：'' 不过滤。对应 ?enabled= */
  enabled: '' | '0' | '1'
}

/**
 * 指纹统计维度（ARL 12 维之一）：规则 × 命中站点数聚合（asset_fingerprint_stats），按站点数倒序。
 * 行点击回资产列表，用 app="规则名" 下钻看命中的站点（与「按指纹筛选」同一入口）。
 */
export default function StatfingerDimension({ projectId, filters, onFiltersChange }: DimensionProps<StatfingerFilters>) {
  const navigate = useNavigate()
  const { value, patch, q } = useDimensionFilters<StatfingerFilters>(filters, onFiltersChange, {
    q: '',
    category: '',
    enabled: '',
  })
  const pageState = useDimensionPage()

  const query = useQuery({
    queryKey: ['asset-dim-statfinger', projectId, q, value.category, value.enabled, pageState.page, pageState.pageSize],
    enabled: projectId > 0,
    staleTime: 30_000,
    placeholderData: keepPreviousData,
    queryFn: () =>
      assetApi.dimStatfinger({
        project_id: projectId,
        q: q || undefined,
        category: value.category || undefined,
        enabled: value.enabled === '' ? undefined : (Number(value.enabled) as 0 | 1),
        page: pageState.page,
        page_size: pageState.pageSize,
      }),
  })

  const columns: TableProps<StatfingerDimRow>['columns'] = [
    {
      title: '指纹规则',
      render: (_, r: StatfingerDimRow) => (
        <div className="min-w-0">
          <div className="truncate text-sm font-medium">{r.rule_name}</div>
          <div className="truncate font-mono text-[13px] text-muted-foreground">{r.rule_id}</div>
        </div>
      ),
    },
    {
      title: '分类',
      width: 130,
      render: (_, r: StatfingerDimRow) => (
        <span className="text-[13px] text-muted-foreground">{r.category || '—'}</span>
      ),
    },
    {
      title: '来源',
      width: 160,
      render: (_, r: StatfingerDimRow) => (
        <span className="truncate font-mono text-[13px] text-muted-foreground">{r.rule_source || '—'}</span>
      ),
    },
    {
      title: '状态',
      width: 80,
      render: (_, r: StatfingerDimRow) =>
        r.enabled ? (
          <Tag className={statusTagClass('outline')}>启用</Tag>
        ) : (
          <Tag className={statusTagClass('secondary')}>停用</Tag>
        ),
    },
    {
      title: '命中站点',
      width: 100,
      align: 'right' as const,
      render: (_, r: StatfingerDimRow) => <span className="tabular-nums text-sm">{r.site_count.toLocaleString()}</span>,
    },
    {
      title: '最近命中',
      width: 110,
      align: 'right' as const,
      render: (_, r: StatfingerDimRow) => (
        <span className="text-[13px] tabular-nums text-muted-foreground">
          {r.last_observed_at ? formatDate(r.last_observed_at) : '—'}
        </span>
      ),
    },
  ]

  return (
    <div className="space-y-3">
      <DimensionFilterBar>
        <Input
          className="w-[200px]"
          placeholder="搜索规则名 / ID"
          allowClear
          value={value.q}
          onChange={(e) => {
            patch({ q: e.target.value })
            pageState.reset()
          }}
        />
        <Input
          className="w-[140px]"
          placeholder="分类，如 cms"
          allowClear
          value={value.category}
          onChange={(e) => {
            patch({ category: e.target.value })
            pageState.reset()
          }}
        />
        <Select
          className="w-[120px]"
          placeholder="规则状态"
          allowClear
          value={value.enabled === '' ? undefined : value.enabled}
          onChange={(v) => {
            patch({ enabled: (v === '1' || v === '0' ? v : '') as StatfingerFilters['enabled'] })
            pageState.reset()
          }}
          options={[
            { value: '1', label: '启用' },
            { value: '0', label: '停用' },
          ]}
        />
      </DimensionFilterBar>
      <DimensionShell<StatfingerDimRow>
        projectId={projectId}
        query={query}
        columns={columns}
        rowKey={(r) => r.rule_id}
        rows={query.data?.data ?? []}
        page={pageState.page}
        pageSize={pageState.pageSize}
        onPageChange={pageState.setPage}
        onRow={(r) => ({
          className: 'cursor-pointer',
          onClick: () =>
            navigate(`/assets?q=${encodeURIComponent(`app="${(r as StatfingerDimRow).rule_name}"`)}`),
        })}
        empty={{
          icon: Fingerprint,
          title: '还没有指纹命中',
          // 用户语言描述「为什么空」（§5.17）；数据源表（fingerprint_hits）只留在注释。
          description: '指纹在端口 / Web 探测阶段识别，这里按规则聚合命中站点数。任务没跑过探测时是空的。',
        }}
      />
    </div>
  )
}

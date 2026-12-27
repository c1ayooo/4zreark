import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Input, Select } from 'antd'
import type { TableProps } from 'antd'
import { useNavigate } from 'react-router-dom'
import { FileLock } from 'lucide-react'
import { assetApi } from '@/api/assets'
import type { CertDimRow } from '@/api/assets'
import { formatDate } from '@/lib/utils'
import { statusTagClass, type BadgeVariant } from '@/components/ui/StatusTag'
import {
  DimensionFilterBar,
  DimensionShell,
  useDimensionFilters,
  useDimensionPage,
  type DimensionProps,
} from './shared'

export interface CertFilters {
  q: string
  /** 证书颁发机构 ILIKE，对应 ?org= */
  org: string
  /** N 天内到期（留空不过滤），对应 ?expiring_days= */
  expiring_days: string
}

/** days_left → 徽标档位：≤7 危、≤30 警、其余中性 */
function daysVariant(days: number): BadgeVariant {
  if (days <= 7) return 'destructive'
  if (days <= 30) return 'warning'
  return 'secondary'
}

/**
 * 证书维度（ARL 12 维之一）：站点证书富化列，按到期时间升序（未采集排最后）。
 * 行点击进站点详情。
 */
export default function CertDimension({ projectId, filters, onFiltersChange }: DimensionProps<CertFilters>) {
  const navigate = useNavigate()
  const { value, patch, q } = useDimensionFilters<CertFilters>(filters, onFiltersChange, {
    q: '',
    org: '',
    expiring_days: '',
  })
  const pageState = useDimensionPage()

  const query = useQuery({
    queryKey: ['asset-dim-cert', projectId, q, value.org, value.expiring_days, pageState.page, pageState.pageSize],
    enabled: projectId > 0,
    staleTime: 30_000,
    placeholderData: keepPreviousData,
    queryFn: () =>
      assetApi.dimCert({
        project_id: projectId,
        q: q || undefined,
        org: value.org || undefined,
        expiring_days: value.expiring_days ? Number(value.expiring_days) : undefined,
        page: pageState.page,
        page_size: pageState.pageSize,
      }),
  })

  const columns: TableProps<CertDimRow>['columns'] = [
    {
      title: '站点',
      render: (_, r: CertDimRow) => (
        <div className="min-w-0">
          <div className="truncate text-sm font-medium">{r.host}</div>
          <div className="truncate font-mono text-[13px] text-muted-foreground">{r.url}</div>
        </div>
      ),
    },
    {
      title: '颁发机构',
      width: 200,
      render: (_, r: CertDimRow) => (
        <span className="block truncate text-[13px]" title={r.cert_org}>
          {r.cert_org || '—'}
        </span>
      ),
    },
    {
      title: '到期',
      width: 170,
      render: (_, r: CertDimRow) => {
        if (!r.cert_not_after) return <span className="text-[13px] text-muted-foreground">未采集</span>
        return (
          <span
            className={
              'inline-flex items-center rounded px-2 py-0.5 text-xs font-medium ' +
              statusTagClass(daysVariant(r.days_left))
            }
            title={`到期时间 ${r.cert_not_after.slice(0, 10)} · 剩余 ${r.days_left} 天`}
          >
            {r.cert_not_after.slice(0, 10)} · 剩 {r.days_left} 天
          </span>
        )
      },
    },
    {
      title: '状态',
      width: 90,
      render: (_, r: CertDimRow) => <span className="text-[13px] text-muted-foreground">{r.state || '—'}</span>,
    },
    {
      title: '端口',
      width: 70,
      align: 'right' as const,
      render: (_, r: CertDimRow) => <span className="tabular-nums text-sm">{r.port}</span>,
    },
    {
      title: '最近发现',
      width: 110,
      align: 'right' as const,
      render: (_, r: CertDimRow) => (
        <span className="text-[13px] tabular-nums text-muted-foreground">{formatDate(r.last_seen)}</span>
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
          className="w-[180px]"
          placeholder="颁发机构"
          allowClear
          value={value.org}
          onChange={(e) => {
            patch({ org: e.target.value })
            pageState.reset()
          }}
        />
        <Select
          className="w-[150px]"
          placeholder="到期时间"
          allowClear
          value={value.expiring_days || undefined}
          onChange={(v) => {
            patch({ expiring_days: v ? String(v) : '' })
            pageState.reset()
          }}
          options={[
            { value: '7', label: '7 天内到期' },
            { value: '30', label: '30 天内到期' },
            { value: '90', label: '90 天内到期' },
          ]}
        />
      </DimensionFilterBar>
      <DimensionShell<CertDimRow>
        projectId={projectId}
        query={query}
        columns={columns}
        rowKey={(r) => `${r.site_id}-${r.port}-${r.protocol}`}
        rows={query.data?.data ?? []}
        page={pageState.page}
        pageSize={pageState.pageSize}
        onPageChange={pageState.setPage}
        onRow={(r) => ({
          className: 'cursor-pointer',
          onClick: () => navigate(`/assets/${(r as CertDimRow).site_id}`),
        })}
        empty={{
          icon: FileLock,
          title: '还没有证书数据',
          // 用户语言描述「为什么空」（§5.17）；来源列（sites.cert_org/cert_not_after）只留在注释。
          description: '证书在指纹扫描阶段顺带采集（证书组织与到期时间）。没数据通常是任务还没跑过 Web 探测。',
        }}
      />
    </div>
  )
}

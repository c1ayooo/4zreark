import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { Input, Select } from 'antd'
import type { TableProps } from 'antd'
import { FileWarning } from 'lucide-react'
import { assetApi } from '@/api/assets'
import type { FileLeakDimRow } from '@/api/assets'
import { formatDate } from '@/lib/utils'
import { statusTagClass, type BadgeVariant } from '@/components/ui/StatusTag'
import {
  DimensionFilterBar,
  DimensionShell,
  useDimensionFilters,
  useDimensionPage,
  type DimensionProps,
} from './shared'

export interface FileLeakFilters {
  q: string
  /** 严重度（high/medium/low），对应 ?severity= */
  severity: string
  /** 泄露类型（如 backup / git），对应 ?kind= */
  kind: string
}

function severityVariant(sev: string): BadgeVariant {
  if (sev === 'high') return 'destructive'
  if (sev === 'medium') return 'warning'
  return 'info'
}

const severityLabel: Record<string, string> = { high: '高危', medium: '中危', low: '低危' }

/**
 * 文件泄露维度（ARL 12 维之一）：目录扫描命中的敏感文件（scan_results type='fileleak'），按发现时间倒序。
 */
export default function FileLeakDimension({ projectId, filters, onFiltersChange }: DimensionProps<FileLeakFilters>) {
  const { value, patch, q } = useDimensionFilters<FileLeakFilters>(filters, onFiltersChange, {
    q: '',
    severity: '',
    kind: '',
  })
  const pageState = useDimensionPage()

  const query = useQuery({
    queryKey: ['asset-dim-fileleak', projectId, q, value.severity, value.kind, pageState.page, pageState.pageSize],
    enabled: projectId > 0,
    staleTime: 30_000,
    placeholderData: keepPreviousData,
    queryFn: () =>
      assetApi.dimFileleak({
        project_id: projectId,
        q: q || undefined,
        severity: value.severity || undefined,
        kind: value.kind || undefined,
        page: pageState.page,
        page_size: pageState.pageSize,
      }),
  })

  const columns: TableProps<FileLeakDimRow>['columns'] = [
    {
      title: '文件',
      render: (_, r: FileLeakDimRow) => (
        <div className="min-w-0">
          <div className="truncate text-sm font-medium">{r.name || r.url || r.host}</div>
          <div className="truncate font-mono text-[13px] text-muted-foreground">{r.url}</div>
        </div>
      ),
    },
    {
      title: '类型',
      width: 110,
      render: (_, r: FileLeakDimRow) => (
        <span className="text-[13px] text-muted-foreground">{r.kind || '—'}</span>
      ),
    },
    {
      title: '严重度',
      width: 90,
      render: (_, r: FileLeakDimRow) =>
        r.severity ? (
          <span className={'inline-flex rounded px-2 py-0.5 text-xs font-medium ' + statusTagClass(severityVariant(r.severity))}>
            {severityLabel[r.severity] ?? r.severity}
          </span>
        ) : (
          <span className="text-[13px] text-muted-foreground">—</span>
        ),
    },
    {
      title: '状态码',
      width: 80,
      align: 'right' as const,
      render: (_, r: FileLeakDimRow) => <span className="tabular-nums text-sm">{r.status_code || '—'}</span>,
    },
    {
      title: '大小',
      width: 90,
      align: 'right' as const,
      render: (_, r: FileLeakDimRow) => (
        <span className="tabular-nums text-[13px] text-muted-foreground">
          {r.length > 0 ? `${(r.length / 1024).toFixed(1)} KB` : '—'}
        </span>
      ),
    },
    {
      title: '来源',
      width: 110,
      render: (_, r: FileLeakDimRow) => (
        <span className="truncate text-[13px] text-muted-foreground">{r.source || '—'}</span>
      ),
    },
    {
      title: '发现时间',
      width: 110,
      align: 'right' as const,
      render: (_, r: FileLeakDimRow) => (
        <span className="text-[13px] tabular-nums text-muted-foreground">{formatDate(r.created_at)}</span>
      ),
    },
  ]

  return (
    <div className="space-y-3">
      <DimensionFilterBar>
        <Input
          className="w-[220px]"
          placeholder="搜索主机 / URL / 文件名"
          allowClear
          value={value.q}
          onChange={(e) => {
            patch({ q: e.target.value })
            pageState.reset()
          }}
        />
        <Select
          className="w-[120px]"
          placeholder="严重度"
          allowClear
          value={value.severity || undefined}
          onChange={(v) => {
            patch({ severity: v ? String(v) : '' })
            pageState.reset()
          }}
          options={[
            { value: 'high', label: '高危' },
            { value: 'medium', label: '中危' },
            { value: 'low', label: '低危' },
          ]}
        />
        <Input
          className="w-[150px]"
          placeholder="类型，如 backup"
          allowClear
          value={value.kind}
          onChange={(e) => {
            patch({ kind: e.target.value })
            pageState.reset()
          }}
        />
      </DimensionFilterBar>
      <DimensionShell<FileLeakDimRow>
        projectId={projectId}
        query={query}
        columns={columns}
        rowKey={(r) => String(r.id)}
        rows={query.data?.data ?? []}
        page={pageState.page}
        pageSize={pageState.pageSize}
        onPageChange={pageState.setPage}
        empty={{
          icon: FileWarning,
          title: '没有发现泄露文件',
          description: "文件泄露来自目录扫描（dirscan）对敏感路径的命中。任务未启用目录扫描时这里一直是空的。",
        }}
      />
    </div>
  )
}

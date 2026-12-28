import { useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import type { TableProps } from 'antd'
import { ShieldAlert } from 'lucide-react'
import { vulnApi, vulnStatusLabel, type Vulnerability } from '@/api/vulnerabilities'
import { SeverityPill } from '@/components/intel'
import { StatusTag } from '@/components/ui/StatusTag'
import { formatDate } from '@/lib/utils'
import { ListStates, TabTable, TabToolbar } from './shared'

// 「漏洞」页签（UI-DESIGN §6.12）：经任务关联本组的漏洞记录（GET /vulnerabilities?project_id=）。
// 列：严重度胶囊 / 名称 / 目标 / 状态 / 时间，行点进漏洞详情；筛选、复核、批量流转、验证在漏洞管理页。

const PAGE_SIZE = 20

const SEVERITY_LABEL: Record<string, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
  info: '信息',
  unknown: '待评',
}

export default function VulnsTab({ projectId }: { projectId: number }) {
  const navigate = useNavigate()
  const [page, setPage] = useState(1)

  const query = useQuery({
    queryKey: ['project-detail', 'vulns', projectId, page],
    queryFn: () => vulnApi.getVulnerabilities({ projectId, page, pageSize: PAGE_SIZE }),
    placeholderData: keepPreviousData,
  })
  const rows = query.data?.data.list ?? []
  const total = query.data?.data.total ?? 0

  const columns: TableProps<Vulnerability>['columns'] = [
    {
      title: '严重度',
      dataIndex: 'severity',
      key: 'severity',
      width: 90,
      render: (v: string) => <SeverityPill severity={v} variant="outline" label={SEVERITY_LABEL[v] ?? v} />,
    },
    {
      title: '名称',
      dataIndex: 'name',
      key: 'name',
      ellipsis: true,
      render: (v: string) => <span className="font-medium text-ink-1">{v}</span>,
    },
    {
      title: '目标',
      dataIndex: 'target',
      key: 'target',
      ellipsis: true,
      render: (v: string) => <span className="font-mono text-xs text-ink-3">{v}</span>,
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 90,
      render: (v: string) => (
        <StatusTag variant="secondary">
          {vulnStatusLabel[v as keyof typeof vulnStatusLabel] ?? v}
        </StatusTag>
      ),
    },
    {
      title: '发现时间',
      dataIndex: 'createdAt',
      key: 'createdAt',
      width: 150,
      render: (v: string) => <span className="text-xs tabular-nums text-ink-4">{formatDate(v)}</span>,
    },
  ]

  return (
    <div className="space-y-3">
      <TabToolbar links={[{ to: `/vulnerabilities?project_id=${projectId}`, label: '在漏洞管理中打开' }]} />
      <ListStates
        query={query}
        isEmpty={rows.length === 0}
        errorTitle="漏洞加载失败"
        empty={{
          icon: ShieldAlert,
          title: '还没有漏洞记录',
          description: '漏洞扫描任务在本组资产上发现漏洞后会落在这里。',
        }}
      >
        <TabTable<Vulnerability>
          columns={columns}
          rows={rows}
          rowKey="id"
          loading={query.isFetching}
          page={page}
          pageSize={PAGE_SIZE}
          total={total}
          onPageChange={setPage}
          onRow={(v) => ({
            className: 'cursor-pointer',
            onClick: (e) => {
              if ((e.target as HTMLElement).closest('a')) return
              navigate(`/vulnerabilities/${v.id}`)
            },
          })}
        />
      </ListStates>
    </div>
  )
}

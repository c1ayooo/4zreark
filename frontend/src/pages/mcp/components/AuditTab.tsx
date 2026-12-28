import { useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import { Alert, Button, DatePicker, Input, Select, Table } from 'antd'
import type { RangePickerProps } from 'antd/es/date-picker'
import type { TableProps } from 'antd/es/table'
import dayjs, { type Dayjs } from 'dayjs'
import { Download } from 'lucide-react'

import { mcpApi, type McpCallLog } from '@/api/mcp'
import { mcpGovernanceApi } from '@/api/mcpGovernance'
import { SectionCard, Tag } from '@/components/intel'
import { useToast } from '@/components/ui/use-toast'
import { downloadCsv } from '@/lib/csv'
import { getErrorMessage } from '@/lib/errors'
import { formatDate } from '@/lib/utils'

// 调用审计页签（docs/UI-DESIGN.md §6.8）：/api/audit 的 MCP 过滤视图
// （module=MCP ＋ action=mcp: 前缀，见 api/mcp.ts）。筛选全部写本页 URL；
// 导出为客户端 CSV（公式注入防护见 lib/csv.ts），上限 1000 行。

const PAGE_SIZE = 50
const EXPORT_PAGE_SIZE = 100
const EXPORT_MAX_PAGES = 10

/** 状态/筛选参数的合法值收敛；非法值一律按未筛选处理 */
function parseStatus(raw: string | null): '1' | '0' | '' {
  return raw === '1' || raw === '0' ? raw : ''
}

export default function AuditTab() {
  const { toast } = useToast()
  const [searchParams, setSearchParams] = useSearchParams()
  const [exporting, setExporting] = useState(false)

  // —— 筛选状态以 URL 为唯一事实源（§4：刷新与分享后保持） ——
  const tool = searchParams.get('tool') ?? ''
  const keyName = searchParams.get('key') ?? ''
  const status = parseStatus(searchParams.get('status'))
  const fromIso = searchParams.get('from') ?? ''
  const toIso = searchParams.get('to') ?? ''
  const page = Math.max(1, Number(searchParams.get('page')) || 1)

  const patch = (partial: Record<string, string | null>) => {
    const next = new URLSearchParams(searchParams)
    for (const [k, v] of Object.entries(partial)) {
      if (v === null || v === '') next.delete(k)
      else next.set(k, v)
    }
    // 筛选变化回到第 1 页（翻页除外）
    if (!('page' in partial)) next.delete('page')
    setSearchParams(next, { replace: true })
  }

  // 工具下拉用治理面同一份工具元数据（共用 ['mcp-governance'] 缓存）
  const overview = useQuery({ queryKey: ['mcp-governance'], queryFn: mcpGovernanceApi.overview })
  const tools = overview.data?.data?.tools ?? []

  const calls = useQuery({
    queryKey: ['mcp', 'calls', tool, keyName, status, fromIso, toIso, page],
    placeholderData: keepPreviousData,
    queryFn: () =>
      mcpApi.calls({
        tool: tool || undefined,
        key: keyName || undefined,
        status: status || undefined,
        start: fromIso || undefined,
        end: toIso || undefined,
        page,
        page_size: PAGE_SIZE,
      }),
  })

  const items = calls.data?.data ?? []
  const total = calls.data?.total ?? 0

  // RangePicker 以「日」为粒度；存本地时区整日界（RFC3339），刷新还原
  const range: [Dayjs, Dayjs] | null =
    fromIso && toIso ? [dayjs(fromIso), dayjs(toIso)] : null
  const onRangeChange: RangePickerProps['onChange'] = (dates) => {
    if (!dates || !dates[0] || !dates[1]) {
      patch({ from: null, to: null })
      return
    }
    patch({ from: dates[0].startOf('day').toISOString(), to: dates[1].endOf('day').toISOString() })
  }

  const toolLabel = (name: string) => tools.find((t) => t.name === name)?.title || name

  const columns: TableProps<McpCallLog>['columns'] = [
    {
      title: '时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 160,
      render: (v: string) => (
        <span className="text-muted-foreground font-mono text-xs">{formatDate(v)}</span>
      ),
    },
    {
      title: '调用方',
      dataIndex: 'username',
      key: 'username',
      width: 180,
      render: (v: string) => <code className="font-mono text-xs">{v || '—'}</code>,
    },
    {
      title: '工具',
      dataIndex: 'action',
      key: 'action',
      width: 200,
      render: (v: string) => {
        const name = v.startsWith('mcp:') ? v.slice(4) : v
        return (
          <span className="inline-flex flex-col gap-0.5">
            <span className="text-sm">{toolLabel(name)}</span>
            <code className="font-mono text-xs text-muted-foreground">{name}</code>
          </span>
        )
      },
    },
    {
      title: 'Key 前缀',
      dataIndex: 'target',
      key: 'target',
      width: 130,
      render: (v: string) => <code className="font-mono text-xs text-muted-foreground">{v || '—'}</code>,
    },
    {
      title: '结果',
      dataIndex: 'status',
      key: 'status',
      width: 80,
      render: (v: number) =>
        v === 1 ? <Tag tone="green">成功</Tag> : <Tag tone="red">失败</Tag>,
    },
    {
      title: '详情',
      dataIndex: 'detail',
      key: 'detail',
      ellipsis: true,
      render: (v: string) => (
        <span className="text-muted-foreground font-mono text-xs">{v || '—'}</span>
      ),
    },
  ]

  // —— 导出 CSV：按当前筛选逐页拉取（上限 1000 行），客户端拼装 ——
  const onExportCsv = async () => {
    setExporting(true)
    try {
      const base = {
        tool: tool || undefined,
        key: keyName || undefined,
        status: status || undefined,
        start: fromIso || undefined,
        end: toIso || undefined,
        page_size: EXPORT_PAGE_SIZE,
      }
      const rows: McpCallLog[] = []
      let totalRows = 0
      for (let p = 1; p <= EXPORT_MAX_PAGES; p++) {
        const r = await mcpApi.calls({ ...base, page: p })
        const batch = r.data ?? []
        totalRows = r.total ?? totalRows
        rows.push(...batch)
        if (batch.length === 0 || rows.length >= totalRows) break
      }
      const csvRows: string[][] = [
        ['时间', '调用方', '工具', 'Key 前缀', '结果', '详情'],
        ...rows.map((l) => [
          formatDate(l.created_at),
          l.username ?? '',
          (l.action ?? '').startsWith('mcp:') ? (l.action ?? '').slice(4) : (l.action ?? ''),
          l.target ?? '',
          l.status === 1 ? '成功' : '失败',
          l.detail ?? '',
        ]),
      ]
      downloadCsv(`mcp-calls-${dayjs().format('YYYY-MM-DD')}.csv`, csvRows)
      if (totalRows > rows.length) {
        toast({ title: `调用记录共 ${totalRows} 行，已导出前 ${rows.length} 行` })
      } else {
        toast({ title: `已导出 ${rows.length} 行` })
      }
    } catch (e) {
      toast({ title: e instanceof Error ? e.message : '导出失败', variant: 'destructive' })
    } finally {
      setExporting(false)
    }
  }

  return (
    <SectionCard
      title="调用审计"
      subtitle="写/扫描类工具调用逐次落审计（读工具不记）"
      extra={
        <Button
          size="small"
          loading={exporting}
          onClick={onExportCsv}
          icon={<Download className="h-3.5 w-3.5" />}
        >
          导出 CSV
        </Button>
      }
      flush
    >
      <div className="flex flex-col gap-3 px-4 pt-3">
        <div className="flex flex-wrap items-center gap-2">
          <Select
            className="min-w-40"
            placeholder="工具"
            allowClear
            showSearch
            optionFilterProp="label"
            value={tool || undefined}
            onChange={(v) => patch({ tool: v ?? null })}
            options={tools.map((t) => ({ value: t.name, label: t.title || t.name }))}
            loading={overview.isLoading}
          />
          <Input.Search
            className="w-52"
            placeholder="调用方 Key 名称"
            allowClear
            defaultValue={keyName}
            onSearch={(v) => patch({ key: v || null })}
          />
          <Select
            className="w-28"
            placeholder="结果"
            allowClear
            value={status || undefined}
            onChange={(v) => patch({ status: v ?? null })}
            options={[
              { value: '1', label: '成功' },
              { value: '0', label: '失败' },
            ]}
          />
          <DatePicker.RangePicker
            value={range}
            onChange={onRangeChange}
            placeholder={['开始日期', '结束日期']}
          />
        </div>
        {calls.isError ? (
          <Alert
            type="error"
            showIcon
            message="调用审计读取失败"
            description={getErrorMessage(calls.error, '读取失败')}
            action={
              <Button size="small" onClick={() => calls.refetch()}>
                重试
              </Button>
            }
          />
        ) : (
          <Table<McpCallLog>
            columns={columns}
            dataSource={items}
            rowKey="id"
            loading={calls.isLoading}
            size="small"
            pagination={{
              current: page,
              pageSize: PAGE_SIZE,
              total,
              showSizeChanger: false,
              showTotal: (t) => `共 ${t} 条`,
              onChange: (p) => patch({ page: String(p) }),
            }}
            locale={{ emptyText: '没有匹配的调用记录——放宽筛选，或先在客户端触发一次工具调用。' }}
          />
        )}
      </div>
    </SectionCard>
  )
}

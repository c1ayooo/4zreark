import { Tag } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { formatDate } from '@/lib/utils'
import { indexColumn, ResultTable, TAG_PRIMARY, TAG_SECONDARY } from './shared'
import type { ResultsTableCtx } from './shared'
import { safeExternalURL } from '@/lib/safeUrl'

// 状态码读取：camelCase（transformResult 已映射）与展平 snake_case 双键兜底。
// katana 纯文本行回退只写 URL，没有状态码的行显示「-」，是数据现状不是渲染丢失。
function statusCodeOf(item: Record<string, unknown>): number | undefined {
  const raw = item.statusCode ?? item.status_code
  if (raw === undefined || raw === null || raw === '') return undefined
  const n = Number(raw)
  return Number.isFinite(n) && n > 0 ? n : undefined
}

function contentTypeOf(item: Record<string, unknown>): string {
  return ((item.contentType || item.content_type) as string) || ''
}

export default function UrlResultsTable({ ctx }: { ctx: ResultsTableCtx }) {
  const columns: ColumnsType<Record<string, unknown>> = [
    indexColumn(ctx.page, ctx.pageSize),
    {
      title: 'URL',
      key: 'url',
      width: 400,
      ellipsis: true,
      render: (_, item) => (
        <a
          href={safeExternalURL(item.url as string) ?? undefined}
          target="_blank"
          rel="noopener noreferrer"
          className="text-primary hover:underline"
        >
          {item.url as string}
        </a>
      ),
    },
    {
      // 爬虫页签并入后带来的列：这条 URL 是从哪个目标爬到的（crawler 记录的归一化输入）
      title: '目标',
      key: 'target',
      width: 160,
      ellipsis: true,
      className: 'text-muted-foreground',
      render: (_, item) => (item.target as string) || '-',
    },
    { title: '方法', key: 'method', width: 90, render: (_, item) => <Tag>{(item.method as string) || 'GET'}</Tag> },
    {
      title: '状态码',
      key: 'statusCode',
      width: 90,
      render: (_, item) => {
        const code = statusCodeOf(item)
        return code !== undefined ? (
          <Tag className={code === 200 ? TAG_PRIMARY : TAG_SECONDARY}>{code}</Tag>
        ) : (
          '-'
        )
      },
    },
    {
      title: '类型',
      key: 'contentType',
      width: 160,
      className: 'text-muted-foreground',
      render: (_, item) => contentTypeOf(item) || '-',
    },
    { title: '长度', key: 'length', width: 90, className: 'text-muted-foreground', render: (_, item) => item.length as number || '-' },
    { title: '时间', key: 'createdAt', width: 160, className: 'text-muted-foreground', render: (_, item) => formatDate(item.createdAt as string) },
  ]
  return <ResultTable ctx={ctx} rowKey="id" columns={columns} scrollX={1100} />
}

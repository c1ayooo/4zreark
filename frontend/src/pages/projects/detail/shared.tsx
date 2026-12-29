import type { ReactNode } from 'react'
import { Input, Pagination, Table } from 'antd'
import type { TableProps } from 'antd'
import type { LucideIcon } from 'lucide-react'
import { ExternalLink } from 'lucide-react'
import { Link } from 'react-router-dom'
import { cn } from '@/lib/utils'
import EmptyState from '@/components/common/EmptyState'
import ErrorPanel from '@/components/common/ErrorPanel'

// 资产组详情页页签组件的公共件（UI-DESIGN §6.12「详情页」）。
// 六个列表页签（站点 / 子域名 / 端点 / 端口 / 漏洞 / 变更）共用同一套三态骨架与工具行：
// 骨架、ErrorPanel＋重试、EmptyState 齐全；工具行左搜索、右「在 … 中打开」跳全功能页（带 project_id）。

export const regionLabel = (region: string) => {
  if (!region) return '—'
  if (region === 'domestic') return '国内'
  if (region === 'intl' || region === 'overseas') return '国际'
  return region
}

/** 详情页页签键（写 ?tab=）与子分段键（写 ?sub=） */
export type DetailTab = 'assets' | 'domains' | 'endpoints' | 'ports' | 'vulns' | 'targets' | 'events'
export type AssetsSub = 'sites' | 'service' | 'cert' | 'fileleak' | 'cip' | 'statfinger' | 'wih'
export type TargetsSub = 'targets' | 'seeds' | 'candidates' | 'enterprise' | 'github'

export const DETAIL_TABS: { value: DetailTab; label: string }[] = [
  { value: 'assets', label: '资产' },
  { value: 'domains', label: '子域名' },
  { value: 'endpoints', label: '端点' },
  { value: 'ports', label: '端口' },
  { value: 'vulns', label: '漏洞' },
  { value: 'targets', label: '采集目标' },
  { value: 'events', label: '变更' },
]

export const ASSETS_SUBS: { value: AssetsSub; label: string }[] = [
  { value: 'sites', label: '站点' },
  { value: 'service', label: '服务' },
  { value: 'cert', label: '证书' },
  { value: 'fileleak', label: '文件泄露' },
  { value: 'cip', label: 'C段' },
  { value: 'statfinger', label: '指纹统计' },
  { value: 'wih', label: 'WIH' },
]

export const TARGETS_SUBS: { value: TargetsSub; label: string }[] = [
  { value: 'targets', label: '采集目标' },
  { value: 'seeds', label: '计划与批次' },
  { value: 'enterprise', label: '企业采集' },
  { value: 'github', label: 'GitHub 监控' },
]

export function parseDetailTab(raw: string | null): DetailTab {
  return DETAIL_TABS.some((t) => t.value === raw) ? (raw as DetailTab) : 'assets'
}
export function parseAssetsSub(raw: string | null): AssetsSub {
  return ASSETS_SUBS.some((t) => t.value === raw) ? (raw as AssetsSub) : 'sites'
}
export function parseTargetsSub(raw: string | null): TargetsSub {
  // 旧深链 ?sub=candidates 并入合并表；?sub=seeds 保留「计划与批次」
  if (raw === 'candidates') return 'targets'
  return TARGETS_SUBS.some((t) => t.value === raw) ? (raw as TargetsSub) : 'targets'
}

/** 次按钮（UI-DESIGN §5.1：底 surface.1、描边 line、字 ink.3、高 28） */
export const secondaryBtn =
  'inline-flex h-7 items-center gap-1.5 rounded-ctl border border-line bg-s1 px-2.5 text-xs text-ink-3 transition-colors hover:bg-s4 disabled:cursor-not-allowed disabled:opacity-50'

/** 幽灵图标按钮 */
export const ghostIconBtn =
  'inline-flex h-7 w-7 items-center justify-center rounded-ctl text-ink-4 transition-colors hover:bg-s4 hover:text-ink-1 disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:bg-transparent'

export interface ToolbarLink {
  to: string
  label: string
}

/** 工具行：左侧搜索框（可选），右侧若干「在 … 中打开 ↗」 */
export function TabToolbar({
  search,
  onSearch,
  placeholder = '搜索',
  links = [],
  children,
}: {
  search?: string
  onSearch?: (v: string) => void
  placeholder?: string
  links?: ToolbarLink[]
  children?: ReactNode
}) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      {onSearch && (
        <Input
          allowClear
          size="small"
          value={search}
          onChange={(e) => onSearch(e.target.value)}
          placeholder={placeholder}
          className="w-56"
          aria-label={placeholder}
        />
      )}
      {children}
      <div className="ml-auto flex items-center gap-3">
        {links.map((l) => (
          <Link
            key={l.to}
            to={l.to}
            className="inline-flex items-center gap-1 text-xs text-ink-4 transition-colors hover:text-ink-1"
          >
            {l.label}
            <ExternalLink className="h-3 w-3" aria-hidden />
          </Link>
        ))}
      </div>
    </div>
  )
}

export interface ListStatesProps {
  query: {
    isLoading: boolean
    isError: boolean
    error: unknown
    refetch: () => unknown
  }
  /** 当前是否一条都没有（用于空态判定；有数据时渲染表格） */
  isEmpty: boolean
  empty: { icon?: LucideIcon; title: string; description?: string; actions?: ReactNode }
  errorTitle: string
  skeletonRows?: number
  children: ReactNode
}

/**
 * 列表三态：错误横幅（表格仍在下方照常渲染，便于重试对照）→ 首次加载骨架 → 空态 → 内容。
 * 翻页 / 搜索时的二次加载交给 Table loading，不整页塌成骨架。
 */
export function ListStates({
  query,
  isEmpty,
  empty,
  errorTitle,
  skeletonRows = 5,
  children,
}: ListStatesProps) {
  if (query.isLoading) {
    return (
      <div className="space-y-2.5 px-1 py-2" aria-busy="true" aria-live="polite">
        {Array.from({ length: skeletonRows }).map((_, i) => (
          <div key={i} className="flex items-center gap-4" aria-hidden>
            <div className="h-3.5 w-1/3 animate-pulse rounded bg-s4 motion-reduce:animate-none" />
            <div className="h-3.5 w-1/5 animate-pulse rounded bg-s4 motion-reduce:animate-none" />
            <div className="h-3.5 w-16 animate-pulse rounded bg-s4 motion-reduce:animate-none" />
          </div>
        ))}
      </div>
    )
  }
  return (
    <>
      {query.isError && (
        <ErrorPanel error={query.error} onRetry={() => query.refetch()} title={errorTitle} />
      )}
      {!query.isError && isEmpty ? (
        <EmptyState icon={empty.icon} title={empty.title} description={empty.description} actions={empty.actions} />
      ) : (
        children
      )}
    </>
  )
}

/** 表格外框（§5.7 DataTable：表头 surface.2、行 surface.1、圆角 12、描边 line） */
export function TableFrame({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cn('overflow-hidden rounded-card border border-line bg-s1', className)}>
      {children}
    </div>
  )
}

/** 表尾分页（右对齐，§5.7）＋ 左侧总数 */
export function TablePager({
  page,
  pageSize,
  total,
  onPageChange,
  loading,
}: {
  page: number
  pageSize: number
  total: number
  onPageChange: (p: number) => void
  loading?: boolean
}) {
  return (
    <div className="flex items-center justify-between border-t border-line-soft px-3 py-2">
      <span className="text-xs text-ink-5 tabular-nums">
        {loading ? '…' : `共 ${total.toLocaleString()} 条`}
      </span>
      {total > pageSize && (
        <Pagination
          size="small"
          current={page}
          pageSize={pageSize}
          total={total}
          showSizeChanger={false}
          onChange={onPageChange}
        />
      )}
    </div>
  )
}

/** 让 antd Table 在本页令牌外框里贴边：去掉自带的描边圆角，表头走 surface.2 / ink.4 */
export const flushTableCls =
  '[&_.ant-table]:bg-transparent [&_.ant-table-container]:!rounded-none [&_.ant-table-container]:!border-none [&_.ant-table-thead>tr>th]:bg-s2 [&_.ant-table-thead>tr>th]:text-xs [&_.ant-table-thead>tr>th]:font-medium [&_.ant-table-thead>tr>th]:text-ink-4 [&_.ant-table-tbody>tr>td]:border-line-soft [&_.ant-table-tbody>tr:last-child>td]:border-b-0'

/** 列表页签通用表格：令牌外框 ＋ antd Table ＋ 表尾分页（§5.7 DataTable）。 */
export function TabTable<T>({
  columns,
  rows,
  rowKey,
  loading,
  page,
  pageSize,
  total,
  onPageChange,
  onRow,
}: {
  columns: TableProps<T>['columns']
  rows: T[]
  rowKey: string | ((row: T) => string)
  loading?: boolean
  page?: number
  pageSize?: number
  total?: number
  onPageChange?: (p: number) => void
  onRow?: TableProps<T>['onRow']
}) {
  return (
    <TableFrame>
      <div className={flushTableCls}>
        <Table<T>
          size="small"
          columns={columns}
          dataSource={rows}
          rowKey={rowKey}
          loading={loading}
          pagination={false}
          onRow={onRow}
        />
      </div>
      {page && onPageChange && total !== undefined && (
        <TablePager page={page} pageSize={pageSize ?? 20} total={total} onPageChange={onPageChange} loading={loading} />
      )}
    </TableFrame>
  )
}

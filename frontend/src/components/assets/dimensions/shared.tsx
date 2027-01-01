import { useState } from 'react'
import type { UseQueryResult } from '@tanstack/react-query'
import { Pagination, Table } from 'antd'
import type { TableProps } from 'antd'
import type { LucideIcon } from 'lucide-react'
import { Boxes } from 'lucide-react'
import type { DimensionPage } from '@/api/assets'
import EmptyState from '@/components/common/EmptyState'
import ErrorPanel from '@/components/common/ErrorPanel'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'

/**
 * 六个补充维度列表的公共骨架（UI-DESIGN §6.10 P2 新增档：服务/证书/文件泄露/C段/指纹统计/WIH）。
 * 通用约束：
 * - 维度口径不跨项目：projectId 非法时给「选资产组」引导空态，不发请求（后端 project_id 必带，缺了 400）。
 * - 三态齐全：加载骨架（Table loading）、错误行内横幅＋重试（ErrorPanel）、空态 EmptyState（§5.17）。
 * - 筛选与翻页由各维度组件自持：可受控（filters/onFiltersChange 传入时宿主接管，用于 AssetsPage 回写 URL），
 *   也可非受控（站点详情页等宿主直接用），六维组件因此可在两处复用。
 * - 各维度自己的 useQuery 带 keepPreviousData：切筛选/翻页保留上一份数据渲染，列表不塌陷成加载态。
 */

export interface DimensionFiltersBase {
  /** 各维度自己的关键词（ILIKE 口径，与资产列表的 DSL 不是一个语法） */
  q: string
}

/** 受控/非受控两用筛选状态：宿主传 filters + onFiltersChange 即受控（AssetsPage 回写 URL 用）。
 * 受控对象允许只带部分键（如画像跳转只带 q）：缺省键回落到组件初始值。 */
export function useDimensionFilters<F extends DimensionFiltersBase>(
  filters: Partial<F> | undefined,
  onFiltersChange: ((f: F) => void) | undefined,
  initial: F,
) {
  const [inner, setInner] = useState<F>(initial)
  const value: F = { ...inner, ...(filters ?? {}) }
  const patch = (p: Partial<F>) => {
    const next = { ...value, ...p }
    if (onFiltersChange) onFiltersChange(next)
    else setInner(next)
  }
  // 关键词走 300ms 防抖再进 queryKey，输入不抖列表；下拉/开关类立即生效。
  const q = useDebouncedValue(value.q, 300)
  return { value, patch, q }
}

/** 维度列表共用的小翻页状态（offset 分页，维度数据量都在千级） */
export function useDimensionPage(initialSize = 20) {
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(initialSize)
  const reset = () => setPage(1)
  return { page, pageSize, setPage, setPageSize, reset }
}

/**
 * 三态＋分页骨架。空态文案每个维度自带（讲清「为什么空、数据从哪来」）；
 * projectId 非法时不发请求，给「先选资产组」引导（对齐后端 project_id 必带 400 口径）。
 */
export function DimensionShell<T>({
  projectId,
  query,
  columns,
  rowKey,
  rows,
  empty,
  page,
  pageSize,
  onPageChange,
  onPageSizeChange,
  onRow,
}: {
  projectId: number
  query: UseQueryResult<DimensionPage<T>>
  columns: TableProps<T>['columns']
  rowKey: (row: T) => string
  rows: T[]
  empty: { icon?: LucideIcon; title: string; description?: string; hints?: string[] }
  page: number
  pageSize: number
  onPageChange: (p: number) => void
  onPageSizeChange?: (s: number) => void
  onRow?: TableProps<T>['onRow']
}) {
  if (!projectId || projectId <= 0) {
    return (
      <EmptyState
        icon={empty.icon ?? Boxes}
        title="先选择一个资产组"
        description="服务 / 证书 / 文件泄露 / C段 / 指纹统计 / WIH 六个维度按资产组统计，维度口径不跨资产组。"
        hints={['请在「高级筛选」的资产组下拉中选择具体资产组（不能是「全部资产组」），选好后本页会自动加载']}
        className="border-0"
      />
    )
  }
  const total = query.data?.total ?? 0
  return (
    <div className="space-y-3">
      {query.isError && <ErrorPanel error={query.error} onRetry={() => query.refetch()} title="维度数据加载失败" />}
      <div
        className={
          'rounded-md border transition-opacity ' +
          (query.isFetching && !query.isLoading ? 'opacity-60' : '')
        }
      >
        <Table<T>
          columns={columns}
          dataSource={rows}
          rowKey={rowKey}
          loading={query.isFetching}
          pagination={false}
          size="small"
          tableLayout="fixed"
          onRow={onRow}
          locale={{
            emptyText: (
              <EmptyState
                icon={empty.icon}
                title={empty.title}
                description={empty.description}
                hints={empty.hints}
                className="border-0"
              />
            ),
          }}
        />
      </div>
      <div className="flex items-center justify-between text-sm">
        <span className="text-muted-foreground">共 {total.toLocaleString()} 条</span>
        <Pagination
          current={page}
          pageSize={pageSize}
          total={total}
          showQuickJumper
          showSizeChanger={false}
          onChange={(p) => onPageChange(p)}
          {...(onPageSizeChange
            ? {
                pageSizeOptions: [20, 50, 100],
                onShowSizeChange: (_, s) => onPageSizeChange(s),
              }
            : {})}
        />
      </div>
    </div>
  )
}

/** 维度筛选行容器：统一高度与间距，控件由各维度自己挑 */
export function DimensionFilterBar({ children }: { children: React.ReactNode }) {
  return <div className="flex flex-wrap items-center gap-2">{children}</div>
}

/** 六维组件的公共 Props：projectId 必带；filters/onFiltersChange 可选（受控模式回写 URL，允许只带部分键） */
export interface DimensionProps<F> {
  projectId: number
  filters?: Partial<F>
  onFiltersChange?: (f: F) => void
}

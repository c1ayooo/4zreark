import { AlertTriangle, Building2, FolderPlus, RefreshCw } from 'lucide-react'
import { Button, Skeleton } from 'antd'

import type { ProjectGroup } from '@/api/projectGroups'
import { cn } from '@/lib/utils'

export type GroupFilter = { kind: 'all' } | { kind: 'none' } | { kind: 'group'; id: number }

interface GroupSidebarProps {
  /** 集团列表三态由父级 query 驱动：加载骨架 / 失败重试 / 空态引导建团 */
  groups: ProjectGroup[]
  loading: boolean
  error: boolean
  /** 全部项目总数与未归集数都由完整项目列表派生（列表接口不分页，口径精确） */
  totalProjects: number
  unassignedCount: number
  value: GroupFilter
  onChange: (f: GroupFilter) => void
  onManage: () => void
  onCreate: () => void
  onRetry: () => void
}

function Row({
  active,
  label,
  count,
  onClick,
}: {
  active: boolean
  label: string
  count?: number
  onClick: () => void
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        'flex w-full items-center justify-between gap-2 rounded-ctl px-2.5 py-1.5 text-left text-[13px] transition-colors',
        active ? 'bg-s5 font-medium text-ink-1' : 'text-ink-3 hover:bg-s3 hover:text-ink-1',
      )}
    >
      <span className="truncate">{label}</span>
      {count !== undefined && (
        <span
          className={cn(
            'shrink-0 text-xs tabular-nums',
            active ? 'text-ink-3' : 'text-ink-5',
          )}
        >
          {count}
        </span>
      )}
    </button>
  )
}

/**
 * 资产组页左侧集团面板（UI-DESIGN §6.10「按集团」的资产组页落地）：
 * 全部 / 未集团 / 各集团（带项目计数）。选中集团后项目卡片网格做客户端过滤
 * （/api/projects 行带 group_id，列表接口不分页，过滤是精确的）。
 */
export default function GroupSidebar({
  groups,
  loading,
  error,
  totalProjects,
  unassignedCount,
  value,
  onChange,
  onManage,
  onCreate,
  onRetry,
}: GroupSidebarProps) {
  const isActive = (f: GroupFilter) => {
    if (value.kind !== f.kind) return false
    if (f.kind !== 'group') return true
    return value.kind === 'group' && value.id === f.id
  }

  return (
    <aside className="border-line bg-s1 rounded-card w-full shrink-0 border lg:w-60">
      <div className="border-line-soft flex items-center justify-between border-b px-3 py-2.5">
        <span className="text-ink-1 inline-flex items-center gap-1.5 text-[13px] font-semibold">
          <Building2 className="text-ink-4 size-3.5" />
          集团
        </span>
        <Button type="text" size="small" className="h-6 px-1.5 text-xs" onClick={onManage}>
          管理
        </Button>
      </div>

      <div className="space-y-0.5 p-2">
        <Row
          active={isActive({ kind: 'all' })}
          label="全部资产组"
          count={totalProjects}
          onClick={() => onChange({ kind: 'all' })}
        />
        <Row
          active={isActive({ kind: 'none' })}
          label="未归集"
          count={unassignedCount}
          onClick={() => onChange({ kind: 'none' })}
        />

        <div className="bg-line-soft my-1.5 h-px" />

        {loading ? (
          <div className="space-y-1.5 px-1 py-1">
            {Array.from({ length: 3 }).map((_, i) => (
              <Skeleton key={i} active title={false} paragraph={{ rows: 1, width: '80%' }} />
            ))}
          </div>
        ) : error ? (
          <div className="text-ink-4 flex flex-col items-start gap-1.5 px-1 py-2 text-xs">
            <span className="text-destructive inline-flex items-center gap-1">
              <AlertTriangle className="size-3" />
              集团加载失败
            </span>
            <Button size="small" type="text" className="h-6 px-1.5 text-xs" onClick={onRetry}>
              <RefreshCw className="mr-1 size-3" />
              重试
            </Button>
          </div>
        ) : groups.length === 0 ? (
          <div className="text-ink-4 px-1 py-2 text-xs leading-relaxed">
            还没有集团。建一个集团把资产组按公司层级归集，资产搜索即可按集团筛选。
            <Button
              size="small"
              type="text"
              className="mt-1.5 h-6 px-1.5 text-xs"
              onClick={onCreate}
            >
              <FolderPlus className="mr-1 size-3" />
              新建集团
            </Button>
          </div>
        ) : (
          groups.map((g) => (
            <Row
              key={g.id}
              active={isActive({ kind: 'group', id: g.id })}
              label={g.name}
              count={g.project_count}
              onClick={() => onChange({ kind: 'group', id: g.id })}
            />
          ))
        )}
      </div>
    </aside>
  )
}

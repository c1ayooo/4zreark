import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  AlertTriangle,
  ArrowRight,
  Briefcase,
  Building2,
  Database,
  FolderInput,
  FolderPlus,
  Layers,
  RefreshCw,
  Sprout,
  Trash2,
} from 'lucide-react'
import { Button, Card, Skeleton, Table, Tag as AntTag } from 'antd'
import type { TableProps } from 'antd'

import { projectApi, type Project } from '@/api/projects'
import QuickStartDialog from '@/components/projects/QuickStartDialog'
import ProjectDeleteModal from '@/pages/projects/ProjectDeleteModal'
import GroupSidebar, { type GroupFilter } from '@/pages/projects/components/GroupSidebar'
import GroupManageModal from '@/pages/projects/components/GroupManageModal'
import MoveGroupModal from '@/pages/projects/components/MoveGroupModal'
import { SelectionTray } from '@/components/common/list'
import { SegmentedControl } from '@/components/intel'
import { useProjectGroups } from '@/pages/projects/useProjectGroups'
import { cn, formatDate } from '@/lib/utils'

// 资产组列表（UI-DESIGN §6.12，2026-12-30 表格化）：默认高密度表格（名称/编码/集团/
// 种子/资产/失联/采集状态/周期/更新/操作），搜索 ?q= 与状态 ?status= 进 URL，可切回
// 卡片视图（?view=）。批量「移动到集团」走既有 assign 批量接口；删除保持单行输码确认。

type ProjectView = 'table' | 'cards'
type StatusFilter = '' | 'running' | 'paused'

const regionLabel = (region: string) => {
  if (!region) return '—'
  if (region === 'domestic') return '国内'
  if (region === 'intl' || region === 'overseas') return '国际'
  return region
}

function ProjectCard({
  project,
  groupName,
  onOpen,
  onMove,
  onDelete,
}: {
  project: Project
  groupName?: string
  onOpen: () => void
  onMove: (project: Project) => void
  onDelete: (project: Project) => void
}) {
  return (
    <Card
      role="button"
      tabIndex={0}
      onClick={onOpen}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault()
          onOpen()
        }
      }}
      styles={{ body: { padding: '12px 14px' } }}
      className="hover:border-primary/40 hover:shadow-md group cursor-pointer transition-all"
    >
      {/* 标识行：图标缩小、名称代码同行挤、状态角标 */}
      <div className="flex items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <span
            className="flex size-7 shrink-0 items-center justify-center rounded-md text-white shadow-sm"
            style={{ backgroundColor: project.color || '#64748b' }}
          >
            <Briefcase className="size-3.5" />
          </span>
          <div className="flex min-w-0 items-baseline gap-2">
            <span className="truncate text-sm font-semibold leading-tight">{project.name}</span>
            <span className="text-muted-foreground truncate font-mono text-xs">{project.code}</span>
          </div>
        </div>
        <AntTag
          className={cn(
            'shrink-0 border-transparent text-xs',
            project.collection_paused ? 'bg-yellow-500 text-black' : 'bg-primary text-primary-foreground',
          )}
        >
          {project.collection_paused ? '已暂停' : '采集中'}
        </AntTag>
      </div>

      {/* 描述压成一行 */}
      <p className="text-muted-foreground truncate pt-1.5 text-xs">
        {project.description || '暂无资产组说明'}
      </p>

      {/* 元信息一行 + 统计一行；归属集团徽标（§6.12）：芯片形态、可点跳集团资产 */}
      <div className="text-muted-foreground flex items-center gap-3 pt-1.5 text-xs">
        {groupName && (
          <Link
            to={`/assets?scope_tier=group&group_id=${project.group_id}`}
            onClick={(e) => e.stopPropagation()}
            title={`查看集团「${groupName}」的资产`}
            className="hover:text-foreground inline-flex min-w-0 items-center gap-1"
          >
            <Building2 className="size-3 shrink-0" />
            <span className="group-hover:underline truncate">{groupName}</span>
          </Link>
        )}
        <span>{regionLabel(project.region)}</span>
        <span>周期 {project.cycle_interval_days} 天</span>
        <span>更新 {formatDate(project.updated_at)}</span>
      </div>
      <div className="text-muted-foreground grid grid-cols-4 gap-2 border-t pt-2 text-xs">
        <span className="inline-flex items-center gap-1" title="资产">
          <Database className="size-3" />
          <span className="text-foreground font-medium tabular-nums">{project.asset_count}</span>
        </span>
        <span className="inline-flex items-center gap-1" title="原始记录">
          <Layers className="size-3" />
          <span className="text-foreground font-medium tabular-nums">{project.record_count}</span>
        </span>
        <span
          className={cn('inline-flex items-center gap-1', project.lost_count > 0 && 'text-destructive')}
          title="失联"
        >
          <AlertTriangle className="size-3" />
          <span className="text-foreground font-medium tabular-nums">{project.lost_count}</span>
        </span>
        <span className="inline-flex items-center gap-1" title="种子">
          <Sprout className="size-3" />
          <span className="text-foreground font-medium tabular-nums">{project.seed_count}</span>
        </span>
      </div>

      {/* 底栏：详情 + 移动到集团 + 删除（种子数已在统计行，不再重复） */}
      <div className="flex items-center justify-between border-t pt-2">
        <span className="text-primary inline-flex items-center gap-1 text-xs font-medium">
          查看详情
          <ArrowRight className="size-3 transition-transform group-hover:translate-x-0.5" />
        </span>
        <div className="flex items-center">
          <Button
            type="text"
            size="small"
            className="text-muted-foreground hover:text-foreground h-6 px-1.5 text-xs"
            title="移动到集团"
            onClick={(e) => {
              e.stopPropagation()
              onMove(project)
            }}
          >
            <FolderInput className="mr-1 size-3" />
            移动到集团
          </Button>
          <Button
            type="text"
            size="small"
            danger
            className="h-6 px-1.5 text-xs"
            onClick={(e) => {
              e.stopPropagation()
              onDelete(project)
            }}
          >
            <Trash2 className="size-3" />
          </Button>
        </div>
      </div>
    </Card>
  )
}

export default function ProjectsPage() {
  const navigate = useNavigate()
  const [quickStartOpen, setQuickStartOpen] = useState(false)
  const [manageOpen, setManageOpen] = useState(false)
  // 本地删除确认：点卡片「删除」停在列表页弹输码框，不再跳详情页
  const [deletingProject, setDeletingProject] = useState<Project | null>(null)
  // 批量/单行共用一个改派弹窗（MoveGroupModal 接受数组）
  const [movingProjects, setMovingProjects] = useState<Project[] | null>(null)

  // 列表筛选条件进 query string（§4）：集团 ?group=、视图 ?view=、搜索 ?q=、状态 ?status=
  const [searchParams, setSearchParams] = useSearchParams()
  const groupParam = searchParams.get('group')
  const viewParam = searchParams.get('view')
  const view: ProjectView = viewParam === 'cards' ? 'cards' : 'table'
  const qParam = searchParams.get('q') || ''
  const statusParam = (searchParams.get('status') || '') as StatusFilter
  const groupFilter: GroupFilter = useMemo(() => {
    if (groupParam === 'none') return { kind: 'none' }
    const id = Number(groupParam)
    return Number.isInteger(id) && id > 0 ? { kind: 'group', id } : { kind: 'all' }
  }, [groupParam])

  const patchParams = (patch: Record<string, string | null>) =>
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev)
        for (const [k, v] of Object.entries(patch)) {
          if (v == null || v === '') next.delete(k)
          else next.set(k, v)
        }
        return next
      },
      { replace: true },
    )

  const setGroupFilter = (f: GroupFilter) => {
    patchParams({
      group: f.kind === 'all' ? null : f.kind === 'none' ? 'none' : String(f.id),
    })
  }

  const projects = useQuery({ queryKey: ['projects'], queryFn: () => projectApi.list() })
  const groups = useProjectGroups()

  // 选中集团被删除后回落到「全部」，避免停在指向不存在集团的筛选上。
  // 只在集团列表成功且确实不含该 id 时回落：加载中/请求失败不动 URL 筛选，
  // 一次网络抖动不该吃掉分享/刷新带来的筛选态。
  useEffect(() => {
    if (groupFilter.kind !== 'group') return
    if (!groups.isSuccess) return
    if (groups.data?.some((g) => g.id === groupFilter.id)) return
    setGroupFilter({ kind: 'all' })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [groupFilter, groups.isSuccess, groups.data])

  const list = useMemo(() => projects.data?.data ?? [], [projects.data])
  const groupList = useMemo(() => groups.data ?? [], [groups.data])
  const groupNameById = useMemo(() => {
    const m = new Map<number, string>()
    for (const g of groupList) m.set(g.id, g.name)
    return m
  }, [groupList])

  // /api/projects 不分页，客户端过滤是精确的
  const filtered = useMemo(() => {
    let rows = list
    if (groupFilter.kind === 'none') rows = rows.filter((p) => !p.group_id)
    else if (groupFilter.kind === 'group') rows = rows.filter((p) => p.group_id === groupFilter.id)
    if (statusParam === 'running') rows = rows.filter((p) => !p.collection_paused)
    else if (statusParam === 'paused') rows = rows.filter((p) => p.collection_paused)
    if (qParam) {
      const kw = qParam.toLowerCase()
      rows = rows.filter(
        (p) => p.name.toLowerCase().includes(kw) || p.code.toLowerCase().includes(kw),
      )
    }
    return rows
  }, [list, groupFilter, statusParam, qParam])

  const unassignedCount = useMemo(() => list.filter((p) => !p.group_id).length, [list])
  const filtering = groupFilter.kind !== 'all' || !!qParam || statusParam !== ''

  // —— 表格视图选择态：仅表格视图有；列表不分页（接口全量），筛选变化即清空 ——
  const [selectedIds, setSelectedIds] = useState<number[]>([])
  useEffect(() => {
    setSelectedIds([])
  }, [groupParam, qParam, statusParam])
  const selectedProjects = useMemo(
    () => list.filter((p) => selectedIds.includes(p.id)),
    [list, selectedIds],
  )

  const rowSelection: TableProps<Project>['rowSelection'] = {
    selectedRowKeys: selectedIds,
    onChange: (keys) => setSelectedIds(keys as number[]),
  }

  const columns: TableProps<Project>['columns'] = [
    {
      title: '资产组',
      dataIndex: 'name',
      key: 'name',
      render: (_, p) => (
        <button
          type="button"
          className="hover:text-primary inline-flex min-w-0 items-baseline gap-2 text-left"
          onClick={() => navigate(`/projects/${p.id}`)}
        >
          <span className="text-ink-1 truncate text-[13px] font-semibold">{p.name}</span>
          <span className="text-muted-foreground truncate font-mono text-xs">{p.code}</span>
        </button>
      ),
    },
    {
      title: '集团',
      dataIndex: 'group_id',
      key: 'group_id',
      width: 150,
      render: (gid: number) =>
        gid ? (
          <Link
            to={`/assets?scope_tier=group&group_id=${gid}`}
            className="text-muted-foreground hover:text-foreground inline-flex items-center gap-1 text-xs"
          >
            <Building2 className="size-3 shrink-0" />
            <span className="truncate">{groupNameById.get(gid) ?? `#${gid}`}</span>
          </Link>
        ) : (
          <span className="text-muted-foreground text-xs">—</span>
        ),
    },
    {
      title: '统计',
      key: 'stats',
      width: 210,
      render: (_, p) => (
        <div className="text-muted-foreground flex items-center gap-3 text-xs">
          <span className="inline-flex items-center gap-1" title="资产">
            <Database className="size-3" />
            <span className="text-foreground font-medium tabular-nums">{p.asset_count}</span>
          </span>
          <span className="inline-flex items-center gap-1" title="种子">
            <Sprout className="size-3" />
            <span className="text-foreground font-medium tabular-nums">{p.seed_count}</span>
          </span>
          <span
            className={cn('inline-flex items-center gap-1', p.lost_count > 0 && 'text-destructive')}
            title="失联"
          >
            <AlertTriangle className="size-3" />
            <span className="text-foreground font-medium tabular-nums">{p.lost_count}</span>
          </span>
        </div>
      ),
    },
    {
      title: '采集状态',
      dataIndex: 'collection_paused',
      key: 'status',
      width: 96,
      render: (paused: boolean) => (
        <AntTag
          className={cn(
            'border-transparent text-xs',
            paused ? 'bg-yellow-500 text-black' : 'bg-primary text-primary-foreground',
          )}
        >
          {paused ? '已暂停' : '采集中'}
        </AntTag>
      ),
    },
    {
      title: '周期',
      dataIndex: 'cycle_interval_days',
      key: 'cycle',
      width: 76,
      responsive: ['lg'],
      render: (d: number) => <span className="text-muted-foreground text-xs tabular-nums">{d} 天</span>,
    },
    {
      title: '更新',
      dataIndex: 'updated_at',
      key: 'updated_at',
      width: 110,
      responsive: ['md'],
      render: (v: string) => <span className="text-muted-foreground text-xs">{formatDate(v)}</span>,
    },
    {
      title: '操作',
      key: 'actions',
      width: 190,
      align: 'right',
      render: (_, p) => (
        <div className="flex items-center justify-end gap-1">
          <Button
            type="link"
            size="small"
            className="h-6 px-1.5 text-xs"
            onClick={() => navigate(`/projects/${p.id}`)}
          >
            详情
          </Button>
          <Button
            type="text"
            size="small"
            className="text-muted-foreground hover:text-foreground h-6 px-1.5 text-xs"
            title="移动到集团"
            onClick={() => setMovingProjects([p])}
          >
            <FolderInput className="size-3" />
          </Button>
          <Button
            type="text"
            size="small"
            danger
            className="h-6 px-1.5 text-xs"
            title="删除"
            onClick={() => setDeletingProject(p)}
          >
            <Trash2 className="size-3" />
          </Button>
        </div>
      ),
    },
  ]

  return (
    <div className="space-y-4">
      {/* 工作区页内页签：资产工作区（资产组 / 资产搜索 / 变更时间线 / 资产图谱 / 资产漏洞），详情页自动不渲染 */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        {/* 标题行不放副标题（UI-DESIGN §3 内容区，2026-12-28）：页面只留操作与数据 */}
        <h1 className="text-2xl font-bold">资产组</h1>
        <div className="flex items-center gap-2">
          <SegmentedControl<ProjectView>
            ariaLabel="视图切换"
            value={view}
            onChange={(v) => patchParams({ view: v === 'table' ? null : v })}
            options={[
              { value: 'table', label: '表格' },
              { value: 'cards', label: '卡片' },
            ]}
          />
          <Button size="small" onClick={() => projects.refetch()} disabled={projects.isFetching}>
            <RefreshCw className={cn('mr-2 h-4 w-4', projects.isFetching && 'animate-spin')} />
            刷新
          </Button>
          <Button type="primary" size="small" onClick={() => setQuickStartOpen(true)}>
            <FolderPlus className="mr-2 h-4 w-4" />
            新建资产组
          </Button>
        </div>
      </div>

      <div className="flex flex-col gap-4 lg:flex-row">
        <GroupSidebar
          groups={groupList}
          loading={groups.isLoading}
          error={groups.isError}
          totalProjects={list.length}
          unassignedCount={unassignedCount}
          value={groupFilter}
          onChange={setGroupFilter}
          onManage={() => setManageOpen(true)}
          onCreate={() => setManageOpen(true)}
          onRetry={() => groups.refetch()}
        />

        <div className="min-w-0 flex-1">
          {/* 表格视图工具行：搜索 ＋ 状态芯片；卡片视图不需要（数据量小、卡片自述） */}
          {view === 'table' && (
            <div className="mb-3 flex flex-wrap items-center gap-2">
              <input
                value={qParam}
                onChange={(e) => patchParams({ q: e.target.value || null })}
                placeholder="搜索名称 / 编码"
                className="bg-s1 placeholder:text-muted-foreground h-8 w-64 rounded-md border px-3 text-sm outline-none focus:ring-1 focus:ring-line-strong"
              />
              <div className="flex items-center gap-1">
                {(
                  [
                    { value: '', label: '全部' },
                    { value: 'running', label: '采集中' },
                    { value: 'paused', label: '已暂停' },
                  ] as { value: StatusFilter; label: string }[]
                ).map((s) => (
                  <button
                    key={s.value}
                    type="button"
                    aria-pressed={statusParam === s.value}
                    onClick={() => patchParams({ status: s.value || null })}
                    className={cn(
                      'focus:outline-none',
                      statusParam === s.value ? '' : 'text-muted-foreground',
                    )}
                  >
                    <AntTag
                      className={cn(
                        'cursor-pointer border-transparent text-xs',
                        statusParam === s.value
                          ? 'bg-primary text-primary-foreground'
                          : 'bg-s1 text-ink-3',
                      )}
                    >
                      {s.label}
                    </AntTag>
                  </button>
                ))}
              </div>
              <span className="text-muted-foreground ml-auto text-xs tabular-nums">
                共 {projects.isError ? '—' : filtered.length} 个
              </span>
            </div>
          )}

          {view === 'table' && selectedProjects.length > 0 && (
            <SelectionTray
              count={selectedProjects.length}
              labels={Object.fromEntries(selectedProjects.map((p) => [String(p.id), `${p.name}（${p.code}）`]))}
              onRemove={(id) => setSelectedIds((prev) => prev.filter((x) => x !== Number(id)))}
              onClear={() => setSelectedIds([])}
            >
              <Button size="small" onClick={() => setMovingProjects(selectedProjects)}>
                <FolderInput className="mr-1 h-4 w-4" />
                移动到集团
              </Button>
            </SelectionTray>
          )}

          {projects.isLoading ? (
            view === 'table' ? (
              <div className="space-y-2">
                {Array.from({ length: 6 }).map((_, i) => (
                  <Skeleton key={i} loading active title paragraph={{ rows: 1 }} className="rounded-lg" />
                ))}
              </div>
            ) : (
              <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
                {Array.from({ length: 6 }).map((_, i) => (
                  <Skeleton key={i} loading active paragraph={{ rows: 7 }} className="rounded-lg" />
                ))}
              </div>
            )
          ) : projects.isError ? (
            <Card>
              <div className="text-muted-foreground flex flex-col items-center gap-3 py-10 text-sm">
                <AlertTriangle className="text-destructive h-8 w-8" />
                资产组列表加载失败
                <Button size="small" onClick={() => projects.refetch()}>
                  重试
                </Button>
              </div>
            </Card>
          ) : filtered.length === 0 ? (
            <Card>
              <div className="text-muted-foreground flex flex-col items-center gap-3 py-10 text-center">
                {filtering ? <FolderInput className="h-10 w-10 opacity-40" /> : <Briefcase className="h-10 w-10 opacity-40" />}
                <div>
                  {filtering ? (
                    <>
                      <p className="text-foreground font-medium">没有匹配的资产组</p>
                      <p className="mt-1 text-sm">调整集团 / 搜索 / 状态筛选后再试。</p>
                    </>
                  ) : (
                    <>
                      <p className="text-foreground font-medium">还没有资产组</p>
                      <p className="mt-1 text-sm">手工建组或企业测绘建组，目标一次填完即开始采集。</p>
                    </>
                  )}
                </div>
                {filtering ? (
                  <Button
                    size="small"
                    onClick={() => patchParams({ group: null, q: null, status: null })}
                  >
                    查看全部资产组
                  </Button>
                ) : (
                  <Button type="primary" size="small" onClick={() => setQuickStartOpen(true)}>
                    <FolderPlus className="mr-2 h-4 w-4" />
                    新建资产组
                  </Button>
                )}
              </div>
            </Card>
          ) : view === 'table' ? (
            <div className="bg-background overflow-hidden rounded-md border">
              <Table<Project>
                columns={columns}
                dataSource={filtered}
                rowKey="id"
                loading={projects.isFetching && !projects.data}
                rowSelection={rowSelection}
                pagination={false}
                size="small"
              />
            </div>
          ) : (
            <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
              {filtered.map((p) => (
                <ProjectCard
                  key={p.id}
                  project={p}
                  groupName={p.group_id ? groupNameById.get(p.group_id) : undefined}
                  onOpen={() => navigate(`/projects/${p.id}`)}
                  onMove={(proj) => setMovingProjects([proj])}
                  onDelete={setDeletingProject}
                />
              ))}
            </div>
          )}
        </div>
      </div>

      {/* 一步式新建（手工 / 企业测绘两模式）；编辑仍走 ProjectFormDialog（详情页） */}
      <QuickStartDialog open={quickStartOpen} onClose={() => setQuickStartOpen(false)} />
      <ProjectDeleteModal
        project={deletingProject}
        open={!!deletingProject}
        onClose={() => setDeletingProject(null)}
      />
      <GroupManageModal
        open={manageOpen}
        onOpenChange={setManageOpen}
        groups={groupList}
        loading={groups.isLoading}
        error={groups.isError}
        onRetry={() => groups.refetch()}
      />
      <MoveGroupModal
        projects={movingProjects}
        open={!!movingProjects}
        onClose={() => {
          setMovingProjects(null)
          // 批量/单行改派成功后清空选择，托盘不再挂着已完成的操作
          setSelectedIds([])
        }}
      />
    </div>
  )
}

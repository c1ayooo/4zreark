import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  ArrowRight,
  Briefcase,
  Building2,
  Database,
  FolderInput,
  FolderPlus,
  Layers,
  Plus,
  RefreshCw,
  Rocket,
  Sprout,
  Trash2,
} from 'lucide-react'
import { Button, Card, Skeleton, Tag } from 'antd'

import { projectApi, type Project, type ProjectInput } from '@/api/projects'
import { ProjectFormDialog } from '@/components/projects/ProjectFormDialog'
import OnboardDialog from '@/components/projects/OnboardDialog'
import ProjectDeleteModal from '@/pages/projects/ProjectDeleteModal'
import GroupSidebar, { type GroupFilter } from '@/pages/projects/components/GroupSidebar'
import GroupManageModal from '@/pages/projects/components/GroupManageModal'
import MoveGroupModal from '@/pages/projects/components/MoveGroupModal'
import { useProjectGroups } from '@/pages/projects/useProjectGroups'
import { useToast } from '@/components/ui/use-toast'
import { cn, formatDate } from '@/lib/utils'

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
        <Tag
          className={cn(
            'shrink-0 border-transparent text-xs',
            project.collection_paused
              ? 'bg-yellow-500 text-black'
              : 'bg-primary text-primary-foreground',
          )}
        >
          {project.collection_paused ? '已暂停' : '采集中'}
        </Tag>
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
            className="inline-flex min-w-0 items-center gap-1 hover:text-foreground"
          >
            <Building2 className="size-3 shrink-0" />
            <span className="truncate underline-offset-2 group-hover:underline">{groupName}</span>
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
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const [createOpen, setCreateOpen] = useState(false)
  const [onboardOpen, setOnboardOpen] = useState(false)
  const [manageOpen, setManageOpen] = useState(false)
  // 本地删除确认：点卡片「删除」停在列表页弹输码框，不再跳详情页
  const [deletingProject, setDeletingProject] = useState<Project | null>(null)
  const [movingProject, setMovingProject] = useState<Project | null>(null)

  // 集团筛选写 URL（UI-DESIGN §4：列表筛选条件进 query string），刷新与分享后还原
  const [searchParams, setSearchParams] = useSearchParams()
  const groupParam = searchParams.get('group')
  const groupFilter: GroupFilter = useMemo(() => {
    if (groupParam === 'none') return { kind: 'none' }
    const id = Number(groupParam)
    return Number.isInteger(id) && id > 0 ? { kind: 'group', id } : { kind: 'all' }
  }, [groupParam])

  const setGroupFilter = (f: GroupFilter) => {
    const params = new URLSearchParams(searchParams)
    if (f.kind === 'all') params.delete('group')
    else if (f.kind === 'none') params.set('group', 'none')
    else params.set('group', String(f.id))
    setSearchParams(params)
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

  const createMutation = useMutation({
    mutationFn: (input: ProjectInput) => projectApi.create(input),
    onSuccess: (res) => {
      toast({ title: res.message || '资产组已创建' })
      queryClient.invalidateQueries({ queryKey: ['projects'] })
      queryClient.invalidateQueries({ queryKey: ['asset-projects'] })
    },
    onError: (e: any) => {
      toast({
        title: '创建资产组失败',
        description: e?.message || '请检查表单后重试',
        variant: 'destructive',
      })
    },
  })

  const list = useMemo(() => projects.data?.data ?? [], [projects.data])
  const groupList = useMemo(() => groups.data ?? [], [groups.data])
  const groupNameById = useMemo(() => {
    const m = new Map<number, string>()
    for (const g of groupList) m.set(g.id, g.name)
    return m
  }, [groupList])

  // /api/projects 不分页，客户端过滤是精确的
  const filtered = useMemo(() => {
    if (groupFilter.kind === 'all') return list
    if (groupFilter.kind === 'none') return list.filter((p) => !p.group_id)
    return list.filter((p) => p.group_id === groupFilter.id)
  }, [list, groupFilter])

  const unassignedCount = useMemo(() => list.filter((p) => !p.group_id).length, [list])
  const filtering = groupFilter.kind !== 'all'

  return (
    <div className="space-y-4">
      {/* 工作区页内页签：资产工作区（资产组 / 资产搜索 / 变更时间线 / 资产图谱 / 资产漏洞），详情页自动不渲染 */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold">资产组</h1>
          <p className="text-muted-foreground mt-1 text-sm">
            资产组是公司 / SRC 的资产边界，资产、种子与持续监控计划都挂在资产组下。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            size="small"
            onClick={() => projects.refetch()}
            disabled={projects.isFetching}
          >
            <RefreshCw className={cn('mr-2 h-4 w-4', projects.isFetching && 'animate-spin')} />
            刷新
          </Button>
          <Button size="small" onClick={() => setOnboardOpen(true)}>
            <Rocket className="mr-2 h-4 w-4" />
            一键侦察
          </Button>
          <Button type="primary" size="small" onClick={() => setCreateOpen(true)}>
            <Plus className="mr-2 h-4 w-4" />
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
          {projects.isLoading ? (
            <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
              {Array.from({ length: 6 }).map((_, i) => (
                <Skeleton key={i} loading active paragraph={{ rows: 7 }} className="rounded-lg" />
              ))}
            </div>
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
                      <p className="text-foreground font-medium">
                        {groupFilter.kind === 'none' ? '没有未归集的资产组' : '该集团还没有资产组'}
                      </p>
                      <p className="mt-1 text-sm">
                        在资产组卡片上点「移动到集团」，把资产组归集进来。
                      </p>
                    </>
                  ) : (
                    <>
                      <p className="text-foreground font-medium">还没有资产组</p>
                      <p className="mt-1 text-sm">先创建一个公司 / SRC 资产组，再往资产组里加种子和监控计划。</p>
                    </>
                  )}
                </div>
                {filtering ? (
                  <Button size="small" onClick={() => setGroupFilter({ kind: 'all' })}>
                    查看全部资产组
                  </Button>
                ) : (
                  <Button type="primary" size="small" onClick={() => setCreateOpen(true)}>
                    <FolderPlus className="mr-2 h-4 w-4" />
                    新建资产组
                  </Button>
                )}
              </div>
            </Card>
          ) : (
            <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
              {filtered.map((p) => (
                <ProjectCard
                  key={p.id}
                  project={p}
                  groupName={p.group_id ? groupNameById.get(p.group_id) : undefined}
                  onOpen={() => navigate(`/projects/${p.id}`)}
                  onMove={setMovingProject}
                  onDelete={setDeletingProject}
                />
              ))}
            </div>
          )}
        </div>
      </div>

      <ProjectFormDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        onSubmit={(input) => createMutation.mutateAsync(input)}
      />
      <OnboardDialog open={onboardOpen} onClose={() => setOnboardOpen(false)} />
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
        project={movingProject}
        open={!!movingProject}
        onClose={() => setMovingProject(null)}
      />
    </div>
  )
}

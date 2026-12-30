import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle } from 'lucide-react'
import { Button, Card, Skeleton } from 'antd'

import { projectApi, type ProjectInput } from '@/api/projects'
import { collectionOverviewApi, type CollectionOverview } from '@/api/collectionOverview'
import { ReportGenerateDialog } from '@/components/reports/ReportGenerateDialog'
import { reportApi, type ReportProfile } from '@/api/reports'
import ProjectDeleteModal from '@/pages/projects/ProjectDeleteModal'
import { ProjectFormDialog } from '@/components/projects/ProjectFormDialog'
import { SegmentedControl } from '@/components/intel'
import { useToast } from '@/components/ui/use-toast'
import { useProjectGroups } from './useProjectGroups'

import DetailHeader, { cruiseHeadLabel } from './detail/DetailHeader'
import CollectionProgressBar from './detail/CollectionProgressBar'
import CruiseDialog from './detail/CruiseDialog'
import AssessmentDialog from './detail/AssessmentDialog'
import AssetsTab from './detail/AssetsTab'
import DomainsTab from './detail/DomainsTab'
import EndpointsTab from './detail/EndpointsTab'
import PortsTab from './detail/PortsTab'
import VulnsTab from './detail/VulnsTab'
import TargetsTab from './detail/TargetsTab'
import EventsTab from './detail/EventsTab'
import { collectableSeeds, useCollectSeeds } from './detail/useCollectSeeds'
import {
  DETAIL_TABS,
  parseAssetsSub,
  parseDetailTab,
  parseTargetsSub,
  type AssetsSub,
  type DetailTab,
  type TargetsSub,
} from './detail/shared'

// 资产组详情页页面壳（UI-DESIGN §6.12「详情页」，✅ 2026-12-28 重排）：
// 一条主线自上而下——头部（名称 / 一行关键数字 / 操作区）→ 采集进度条 → 页内页签
// （资产 / 子域名 / 端点 / 端口 / 漏洞 / 采集目标 / 变更，写 ?tab=；子分段写 ?sub=）。
// 头部与进度条的数据一次取齐：GET /projects/:id/collection-overview，任一阶段进行中每 5 秒轮询、
// 全部终态即停；读取失败显示错误与重试，不显示成 0。页签组件在 ./detail/。
// 评估卡片、只读「巡航概览」卡、统计卡、「采集详情」「资产组资料」「种子构成」「关联任务」卡已拆除：
// 数字并进头部、种子与计划进「采集目标」、巡航进头部弹窗、评估进「更多 → 资产面评估」。

export default function ProjectDetailPage() {
  const navigate = useNavigate()
  const { id } = useParams<{ id: string }>()
  const [searchParams, setSearchParams] = useSearchParams()
  const idNum = Number(id)
  const validId = Number.isFinite(idNum) && idNum > 0
  const queryClient = useQueryClient()
  const { toast } = useToast()
  const iconInputRef = useRef<HTMLInputElement>(null)
  const [deleteOpen, setDeleteOpen] = useState(false)
  const [editOpen, setEditOpen] = useState(false)
  const [reportOpen, setReportOpen] = useState(false)
  const [cruiseOpen, setCruiseOpen] = useState(false)
  const [assessmentOpen, setAssessmentOpen] = useState(false)

  // —— 页签与子分段以 URL 为唯一事实源（§4：刷新与分享后还原）；切页签保留其余参数 ——
  const tab: DetailTab = parseDetailTab(searchParams.get('tab'))
  const assetsSub: AssetsSub = parseAssetsSub(searchParams.get('sub'))
  const targetsSub: TargetsSub = parseTargetsSub(searchParams.get('sub'))

  const patchParams = (patch: Record<string, string | null>) => {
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
  }
  const goto = (nextTab: DetailTab, sub?: string) =>
    // tab 总是写明（分享链接落在哪一页一眼可见）；sub 只在非默认时写
    patchParams({ tab: nextTab, sub: sub ?? null })

  const projectQuery = useQuery({
    queryKey: ['project', idNum],
    queryFn: () => projectApi.get(idNum),
    enabled: validId,
  })
  const overviewQuery = useQuery({
    queryKey: ['collection-overview', idNum],
    queryFn: () => collectionOverviewApi.overview(idNum),
    enabled: validId,
    // 任一阶段进行中每 5 秒重取，全部终态即停
    refetchInterval: (query) => (query.state.data?.data?.running ? 5000 : false),
  })
  // 种子清单：头部「立即采集」据此判断有没有可收集种子（域名 / 公司 / 证书组织）；
  // 与「采集目标」页签同一个 queryKey，TanStack 只发一次请求
  const seedsQuery = useQuery({
    queryKey: ['project-seeds', idNum],
    queryFn: () => projectApi.seeds(idNum),
    enabled: validId,
  })
  const reportTemplatesQuery = useQuery({
    queryKey: ['report-templates'],
    queryFn: () => reportApi.templates(),
    staleTime: 10 * 60 * 1000,
  })
  const reportTemplates: ReportProfile[] = reportTemplatesQuery.data ?? []

  // 集团归属（§6.12）：projects.group_id 只存 id，名称经集团全量列表解析（与列表页同一 hook）
  const groupsQuery = useProjectGroups()
  const groupNameById = useMemo(
    () => new Map((groupsQuery.data ?? []).map((g) => [g.id, g.name] as const)),
    [groupsQuery.data],
  )

  const project = projectQuery.data?.data
  const groupName = project?.group_id ? groupNameById.get(project.group_id) : undefined
  const groupAssetsPath = project?.group_id ? `/assets?scope_tier=group&group_id=${project.group_id}` : ''
  const overview: CollectionOverview | undefined = overviewQuery.data?.data
  const overviewReady = !!overview && !overviewQuery.isError
  // 有任务/采集阶段在跑：数据页签（资产/子域名/端点/端口）跟随 5 秒轮询，与进度条
  // 同一个信号源（overview.running 按 tasks 表 running/pending 计数，手动下发的
  // 信息收集任务也在内），任务终态即停。
  const collecting = overview?.running ?? false

  // 列表页「删除」深链：?delete=1 且项目已加载时自动弹确认框
  useEffect(() => {
    if (searchParams.get('delete') === '1' && project && !deleteOpen) {
      setDeleteOpen(true)
      patchParams({ delete: null })
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams, project, deleteOpen])

  const invalidateProject = () => {
    queryClient.invalidateQueries({ queryKey: ['projects'] })
    queryClient.invalidateQueries({ queryKey: ['asset-projects'] })
    queryClient.invalidateQueries({ queryKey: ['project', idNum] })
    queryClient.invalidateQueries({ queryKey: ['collection-overview', idNum] })
  }

  const fail = (title: string) => (e: { message?: string }) =>
    toast({ title, description: e?.message || '请稍后重试', variant: 'destructive' })

  const updateMutation = useMutation({
    mutationFn: (input: ProjectInput) => projectApi.update(idNum, input),
    onSuccess: (res) => {
      toast({ title: res.message || '资产组已更新' })
      invalidateProject()
    },
    onError: fail('更新资产组失败'),
  })

  const pauseMutation = useMutation({
    mutationFn: (paused: boolean) => (paused ? projectApi.pause(idNum) : projectApi.resume(idNum)),
    onSuccess: (res) => {
      toast({ title: res.message })
      invalidateProject()
      queryClient.invalidateQueries({ queryKey: ['project-plans', idNum] })
    },
    onError: fail('切换采集状态失败'),
  })

  const uploadIconMutation = useMutation({
    mutationFn: (file: File) => projectApi.uploadIcon(idNum, file),
    onSuccess: () => {
      toast({ title: '资产组图标已更新' })
      invalidateProject()
    },
    onError: fail('上传图标失败'),
  })

  const clearIconMutation = useMutation({
    mutationFn: () => projectApi.clearIcon(idNum),
    onSuccess: () => {
      toast({ title: '资产组图标已移除' })
      invalidateProject()
    },
    onError: fail('移除图标失败'),
  })

  const { mutation: collectMutation, collectAll } = useCollectSeeds(idNum)
  // 头部主按钮：没有可收集种子时指路「采集目标」，不发请求
  const onCollect = async () => {
    const seeds = seedsQuery.data?.data
    if (seeds && collectableSeeds(seeds).length === 0) {
      toast({
        title: '没有可收集的种子',
        description: '先在「采集目标」添加 域名 / 公司(ICP) / 证书组织 种子。',
      })
      goto('targets')
      return
    }
    await collectAll()
  }

  if (!validId) {
    return (
      <Card>
        <div className="text-muted-foreground flex flex-col items-center gap-3 py-10">
          资产组 ID 不合法
          <Link to="/projects">
            <Button size="small">返回资产组列表</Button>
          </Link>
        </div>
      </Card>
    )
  }

  if (projectQuery.isLoading) {
    return (
      <div className="space-y-4">
        <Skeleton loading active title={false} paragraph={{ rows: 1 }} />
        <div className="h-[52px] animate-pulse rounded-card bg-s4 motion-reduce:animate-none" aria-hidden />
        <Skeleton loading active title={false} paragraph={{ rows: 8 }} />
      </div>
    )
  }

  if (!project) {
    return (
      <Card>
        <div className="text-muted-foreground flex flex-col items-center gap-3 py-10">
          <AlertTriangle className="text-destructive h-8 w-8" />
          {projectQuery.isError ? '资产组加载失败' : '资产组不存在'}
          <div className="flex gap-2">
            {projectQuery.isError && (
              <Button size="small" onClick={() => projectQuery.refetch()}>
                重试
              </Button>
            )}
            <Link to="/projects">
              <Button size="small">返回资产组列表</Button>
            </Link>
          </div>
        </div>
      </Card>
    )
  }

  const topologyPath = `/topology?project_id=${project.id}`

  return (
    <div className="space-y-3">
      <DetailHeader
        project={project}
        groupName={groupName}
        groupAssetsPath={groupAssetsPath}
        counts={overviewReady ? overview.counts : null}
        countsState={overviewQuery.isLoading ? 'loading' : overviewQuery.isError ? 'error' : 'ready'}
        countsError={overviewQuery.error}
        onRetryCounts={() => overviewQuery.refetch()}
        cruiseLabel={cruiseHeadLabel(overview?.cruises)}
        cruiseLoading={overviewQuery.isLoading}
        onCollect={() => void onCollect()}
        collecting={collectMutation.isPending}
        running={overview?.running ?? false}
        onCruise={() => setCruiseOpen(true)}
        onGoto={goto}
        iconInputRef={iconInputRef}
        actions={{
          onReport: () => setReportOpen(true),
          onTopology: () => navigate(topologyPath),
          onNewTask: () => navigate(`/tasks/new?project_id=${project.id}`),
          onAssessment: () => setAssessmentOpen(true),
          onEdit: () => setEditOpen(true),
          onTogglePause: () => pauseMutation.mutate(!project.collection_paused),
          pausePending: pauseMutation.isPending,
          onIconFile: (file) => uploadIconMutation.mutate(file),
          onUploadIcon: () => iconInputRef.current?.click(),
          iconPending: uploadIconMutation.isPending || clearIconMutation.isPending,
          onRemoveIcon: () => clearIconMutation.mutate(),
          onDelete: () => setDeleteOpen(true),
        }}
      />

      <CollectionProgressBar
        stages={overviewQuery.isError ? null : (overview?.stages ?? null)}
        tasks={overview?.tasks ?? []}
        loading={overviewQuery.isLoading}
        error={overviewQuery.isError ? overviewQuery.error : null}
        onRetry={() => overviewQuery.refetch()}
        projectId={project.id}
      />

      <SegmentedControl<DetailTab>
        ariaLabel="资产组详情页签"
        value={tab}
        onChange={(t) => goto(t)}
        options={DETAIL_TABS}
      />

      {tab === 'assets' ? (
        <AssetsTab projectId={project.id} sub={assetsSub} onSubChange={(s) => goto('assets', s)} polling={collecting} />
      ) : tab === 'domains' ? (
        <DomainsTab projectId={project.id} polling={collecting} />
      ) : tab === 'endpoints' ? (
        <EndpointsTab projectId={project.id} polling={collecting} />
      ) : tab === 'ports' ? (
        <PortsTab projectId={project.id} polling={collecting} />
      ) : tab === 'vulns' ? (
        <VulnsTab projectId={project.id} />
      ) : tab === 'targets' ? (
        <TargetsTab
          projectId={project.id}
          cycleDays={project.cycle_interval_days}
          sub={targetsSub}
          onSubChange={(s) => goto('targets', s)}
          onChanged={() => queryClient.invalidateQueries({ queryKey: ['collection-overview', idNum] })}
        />
      ) : (
        <EventsTab projectId={project.id} />
      )}

      {/* 删除项目：输项目编码确认（与列表页共用 ProjectDeleteModal，后端同样校验，双保险） */}
      <ProjectDeleteModal
        project={{ id: project.id, name: project.name, code: project.code }}
        open={deleteOpen}
        onClose={() => setDeleteOpen(false)}
        onDeleted={() => navigate('/projects')}
      />

      <ProjectFormDialog
        open={editOpen}
        onOpenChange={setEditOpen}
        project={project}
        onSubmit={(input) => updateMutation.mutateAsync(input)}
      />

      <ReportGenerateDialog
        open={reportOpen}
        onOpenChange={setReportOpen}
        projectId={project.id}
        projectName={project.name}
        defaultKind="asset"
        templates={reportTemplates}
      />

      <CruiseDialog
        open={cruiseOpen}
        onClose={() => setCruiseOpen(false)}
        projectId={project.id}
        cruises={overview?.cruises ?? []}
        loading={overviewQuery.isLoading}
        error={overviewQuery.isError ? overviewQuery.error : null}
        onRetry={() => overviewQuery.refetch()}
        onChanged={() => queryClient.invalidateQueries({ queryKey: ['collection-overview', idNum] })}
      />

      <AssessmentDialog
        open={assessmentOpen}
        onClose={() => setAssessmentOpen(false)}
        projectId={project.id}
      />
    </div>
  )
}

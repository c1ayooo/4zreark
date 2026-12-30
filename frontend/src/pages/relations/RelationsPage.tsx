import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ListTree, RefreshCw, Table2 } from 'lucide-react'
import { Button, Card, Segmented, Select } from 'antd'

import { projectApi } from '@/api/projects'
import { relationApi, relationTypeLabel, type RelationIndexStatus } from '@/api/relations'
import AssetGraphTabs from '@/components/assets/AssetGraphTabs'
import { EdgeTable } from './components/EdgeTable'
import { RelationTreeCanvas } from './components/RelationTreeCanvas'
import { useToast } from '@/components/ui/use-toast'

const TYPES = [
  { value: '', label: '全部' },
  { value: 'same_ip', label: '同 IP' },
  { value: 'domain_parent', label: '父子域' },
  { value: 'same_icon', label: '同图标' },
  { value: 'same_fp', label: '同技术栈' },
  { value: 'same_cert', label: '同证书' },
  { value: 'same_c_segment', label: '同 C 段' },
  { value: 'redirect', label: '跳转关系' },
]

export default function RelationsPage() {
  const { toast } = useToast()
  const queryClient = useQueryClient()
  // 资产组过滤与星图同约定走 URL（?project_id=）：星图切过来不丢过滤、刷新后还原
  const [searchParams, setSearchParams] = useSearchParams()
  const projectId = searchParams.get('project_id') || '0'
  const setProjectId = (v: string) => {
    const next = new URLSearchParams(searchParams)
    if (v && v !== '0') next.set('project_id', v)
    else next.delete('project_id')
    setSearchParams(next, { replace: true })
  }
  const [type, setType] = useState('')
  // 树形为默认视图（根 → 类型 → 分组值 → 站点）；表格用于逐行精确浏览
  const [view, setView] = useState<'tree' | 'table'>('tree')

  const projects = useQuery({ queryKey: ['asset-projects'], queryFn: () => projectApi.list() })
  const status = useQuery({
    queryKey: ['relation-status', projectId],
    queryFn: () => relationApi.indexStatus(Number(projectId) || undefined),
  })
  // 树形要全量边（上限 5000），表格维持 500 条的轻量查询
  const graph = useQuery({
    queryKey: ['relations', projectId, type, view],
    queryFn: () =>
      relationApi.list({
        project_id: Number(projectId) || undefined,
        type: type || undefined,
        limit: view === 'tree' ? 5000 : 500,
      }),
  })

  const rebuild = useMutation({
    mutationFn: () => relationApi.rebuild(Number(projectId) || undefined),
    onSuccess: (res) => {
      toast({
        title: '关系图谱已重建',
        description: Object.entries(res.data?.by_type ?? {})
          .map(([k, v]) => `${relationTypeLabel[k] ?? k} ${v}`)
          .join(' · ') || '当前没有可建边的数据',
      })
      queryClient.invalidateQueries({ queryKey: ['relations'] })
      queryClient.invalidateQueries({ queryKey: ['relation-status'] })
    },
    onError: (e: any) => toast({ title: '重建失败', description: e?.message, variant: 'destructive' }),
  })

  const stats: RelationIndexStatus | undefined = status.data?.data
  const data = graph.data?.data
  const edges = data?.edges ?? []

  return (
    <div className="space-y-5 p-6">
      {/* 关系视图归「资产图谱」工作区（不占独立页签）；页签是否渲染由
          nav.ts 的注册与角色过滤决定，页面无需自行判断 */}
      {/* 资产图谱合并页的双视角入口：关系（本页）/ 星图（/topology），路由级切换 */}
      <AssetGraphTabs />
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">关系图谱</h1>
          <p className="text-sm text-muted-foreground">
            按同 IP / 父子域 / 同图标 / 同技术栈聚成分组树：类型 → 分组值 → 成员站点；每条关系都挂两侧站点的原始记录作为证据
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Segmented
            value={view}
            onChange={(v) => setView(v as 'tree' | 'table')}
            options={[
              { value: 'tree', label: '树形', icon: <ListTree className="h-3.5 w-3.5" /> },
              { value: 'table', label: '表格', icon: <Table2 className="h-3.5 w-3.5" /> },
            ]}
          />
          <Select
            className="w-[190px]"
            value={projectId}
            placeholder="全部资产组"
            onChange={(v) => setProjectId(v)}
            options={[
              { value: '0', label: '全部资产组' },
              ...(projects.data?.data ?? []).map((p) => ({ value: String(p.id), label: p.name })),
            ]}
          />
          <Button onClick={() => graph.refetch()}>
            <RefreshCw className="mr-2 h-4 w-4" /> 刷新
          </Button>
          <Button type="primary" onClick={() => rebuild.mutate()} disabled={rebuild.isPending}>
            <ListTree className="mr-2 h-4 w-4" />
            {rebuild.isPending ? '重建中…' : '重建图谱'}
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <StatCard label="关系边" value={stats?.edges ?? 0} />
        <StatCard label="证据行" value={stats?.evidence ?? 0} />
        <StatCard label="参与站点" value={stats?.sites ?? 0} />
        <StatCard
          label="类型"
          value={
            Object.keys(stats?.by_type ?? {}).length
              ? Object.entries(stats?.by_type ?? {})
                  .map(([k, v]) => `${relationTypeLabel[k] ?? k}:${v}`)
                  .join('  ')
              : '—'
          }
          small
        />
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {TYPES.map((t) => (
          <button
            key={t.value}
            className={
              'rounded-full border px-3 py-1 text-sm ' +
              (type === t.value
                ? 'border-primary bg-primary/10 text-primary'
                : 'text-muted-foreground hover:bg-muted')
            }
            onClick={() => setType(t.value)}
          >
            {t.label}
          </button>
        ))}
        <span className="ml-auto text-sm text-muted-foreground">
          {data?.total_edges ?? 0} 条{data?.truncated ? '（已截断）' : ''}
        </span>
      </div>

      {view === 'tree' ? (
        <RelationTreeCanvas
          data={data ?? null}
          loading={graph.isLoading}
          className="h-[68vh]"
          rootLabel={
            projectId === '0'
              ? '全部资产组'
              : projects.data?.data.find((p) => String(p.id) === projectId)?.name ?? '资产组'
          }
          typeFilter={type}
          resetKey={`${projectId}|${type}`}
        />
      ) : (
        <EdgeTable edges={edges} loading={graph.isLoading} />
      )}
    </div>
  )
}

function StatCard({ label, value, small }: { label: string; value: string | number; small?: boolean }) {
  return (
    <Card styles={{ body: { paddingTop: 12, paddingBottom: 12 } }}>
      <span className="text-xs font-medium text-muted-foreground">{label}</span>
      <div className={small ? 'text-sm font-medium' : 'text-2xl font-bold tabular-nums'}>{value}</div>
    </Card>
  )
}

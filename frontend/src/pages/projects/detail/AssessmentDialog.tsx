import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Modal, Table } from 'antd'
import type { TableProps } from 'antd'
import { RefreshCw, ShieldCheck, Trash2 } from 'lucide-react'
import {
  assessmentApi,
  type AssessmentSite,
  type AssessmentSiteFilter,
  type CollectionAssessment,
} from '@/api/assessment'
import { useConfirm } from '@/components/common/confirm-provider'
import EmptyState from '@/components/common/EmptyState'
import ErrorPanel from '@/components/common/ErrorPanel'
import { useToast } from '@/components/ui/use-toast'
import { cn, formatDate } from '@/lib/utils'
import { secondaryBtn } from './shared'

// 资产面评估弹窗（UI-DESIGN §6.12「资产面评估」）：评估卡片本体在详情页重排时删除，
// 它独有的三项操作收进「更多 → 资产面评估」——重新读取评估、三类风险下钻（明文 HTTP /
// 非常规端口 / 证书到期）、注销主体「立即清理」。评估快照在每轮采集结束时落一张，
// 这里的「刷新」只是重读最新快照，不重新计算。

interface AssessmentDialogProps {
  open: boolean
  onClose: () => void
  projectId: number
}

const FILTER_TITLE: Record<AssessmentSiteFilter, string> = {
  plain_http: '明文 HTTP 站点',
  odd_port: '非常规端口站点',
  cert_expiring: '证书 30 天内到期站点',
}

interface RiskAction {
  filter?: AssessmentSiteFilter
  purge?: boolean
  label: string
}

function riskAction(risk: string): RiskAction | null {
  if (risk.includes('明文 HTTP')) return { filter: 'plain_http', label: '下钻站点' }
  if (risk.includes('非常规端口')) return { filter: 'odd_port', label: '下钻站点' }
  if (risk.includes('证书')) return { filter: 'cert_expiring', label: '下钻站点' }
  if (risk.includes('注销/吊销')) return { purge: true, label: '立即清理' }
  return null
}

const siteColumns: TableProps<AssessmentSite>['columns'] = [
  {
    title: '站点',
    key: 'site',
    render: (_, s) => `${s.protocol}://${s.host}${s.port && ![80, 443].includes(s.port) ? ':' + s.port : ''}`,
  },
  { title: '端口', dataIndex: 'port', width: 80 },
  { title: '状态码', dataIndex: 'http_status', width: 90, render: (v: number) => v || '—' },
  { title: '标题', dataIndex: 'title', ellipsis: true, render: (v: string) => v || '—' },
]

/** 还没有评估快照时后端回 404（utils.NotFound，拦截器 reject 成 {code,message}）：这是空态不是故障，不走错误横幅 */
function isNotFound(e: unknown): boolean {
  const err = e as { code?: unknown; response?: { status?: unknown } } | null
  return err?.code === 404 || err?.response?.status === 404
}

export default function AssessmentDialog({ open, onClose, projectId }: AssessmentDialogProps) {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [drillFilter, setDrillFilter] = useState<AssessmentSiteFilter | null>(null)

  const assessment = useQuery({
    queryKey: ['project-assessment', projectId],
    queryFn: () => assessmentApi.get(projectId),
    enabled: open,
    retry: false,
  })
  const sitesQuery = useQuery({
    queryKey: ['assessment-sites', projectId, drillFilter],
    queryFn: () => assessmentApi.sites(projectId, drillFilter!),
    enabled: !!drillFilter,
  })

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['project-assessment', projectId] })
    queryClient.invalidateQueries({ queryKey: ['enterprise-entities'] })
    queryClient.invalidateQueries({ queryKey: ['collection-overview', projectId] })
  }

  const purge = useMutation({
    mutationFn: () => assessmentApi.purgeDead(projectId),
    onSuccess: (res) => {
      const d = res.data
      toast({
        title: '清理完成',
        description: `注销/吊销主体 ${d?.entities ?? 0} 家 · 数字候选 ${d?.digital_candidates ?? 0} · 域名候选 ${d?.domain_candidates ?? 0}`,
      })
      invalidate()
    },
    onError: (e: unknown) => toast({ title: '清理失败', description: (e as Error)?.message, variant: 'destructive' }),
  })

  const raw = assessment.data?.data
  const latest: CollectionAssessment | undefined = raw?.latest
  // 趋势行是 { taken_at, stats } 两层，表格列按平铺读；这里摊平一次
  const trend = (raw?.trend ?? [])
    .slice(-10)
    .map((p) => ({ taken_at: p.taken_at, ...(p.stats ?? {}) }))

  const stat = (label: string, value: number, opts?: { danger?: boolean; onClick?: () => void }) => (
    <button
      type="button"
      disabled={!opts?.onClick}
      onClick={opts?.onClick}
      className={cn(
        'flex items-baseline gap-1.5 rounded-ctl px-2 py-1 text-left transition-colors',
        opts?.onClick ? 'hover:bg-s2' : 'cursor-default',
      )}
    >
      <span className="text-xs text-ink-4">{label}</span>
      <span className={cn('text-sm font-semibold tabular-nums', opts?.danger && value > 0 ? 'text-poison-text' : 'text-ink-1')}>
        {value}
      </span>
    </button>
  )

  const trendColumns: TableProps<{ taken_at: string } & Record<string, any>>['columns'] = [
    { title: '时间', dataIndex: 'taken_at', width: 130, render: (v: string) => formatDate(v) },
    { title: '主体', dataIndex: 'entities', width: 70 },
    { title: '数字资产', dataIndex: 'digital_assets', width: 90 },
    { title: '域名候选', dataIndex: 'domain_candidates', width: 90 },
    { title: '种子', dataIndex: 'seeds', width: 70 },
    { title: '站点', dataIndex: 'sites', width: 70 },
    {
      title: '风险',
      key: 'risks',
      width: 70,
      render: (_, r) =>
        (r.risks?.length ?? 0) > 0 ? (
          <span className="text-poison-text">{r.risks.length}</span>
        ) : (
          <span className="text-ink-5">0</span>
        ),
    },
  ]

  return (
    <Modal open={open} onCancel={onClose} title="资产面评估" width={760} footer={null} destroyOnHidden>
      <div className="space-y-4">
        {assessment.isLoading ? (
          <div className="space-y-2 py-1" aria-busy="true">
            {Array.from({ length: 3 }).map((_, i) => (
              <div key={i} className="h-4 w-2/3 animate-pulse rounded bg-s4 motion-reduce:animate-none" aria-hidden />
            ))}
          </div>
        ) : assessment.isError && !isNotFound(assessment.error) ? (
          <ErrorPanel error={assessment.error} onRetry={() => assessment.refetch()} title="评估读取失败" />
        ) : !latest ? (
          <EmptyState
            icon={ShieldCheck}
            title="还没有评估快照"
            description="每轮采集结束会落一张评估快照。"
            className="border-0"
          />
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-1">
              {stat('主体', latest.entities)}
              {/* 数字资产页已并入采集目标页「数字资产」页签（/digital-assets 旧地址重定向），这里直接指新地址并带资产组 */}
              {stat('数字资产', latest.digital_assets, {
                onClick:
                  latest.digital_assets > 0
                    ? () => navigate(`/collection?tab=digital&project_id=${projectId}`)
                    : undefined,
              })}
              {stat('域名候选', latest.domain_candidates, {
                onClick: () => navigate(`/projects/${projectId}?tab=targets&sub=candidates`),
              })}
              {stat('种子', latest.seeds, { onClick: () => navigate(`/projects/${projectId}?tab=targets`) })}
              {stat('站点', latest.sites, { onClick: () => navigate(`/projects/${projectId}?tab=assets`) })}
              {stat('风险', latest.risks.length, { danger: true })}
              {trend.length > 0 && (
                <span className="ml-auto text-xs text-ink-5 tabular-nums">
                  {formatDate(trend[trend.length - 1].taken_at)}
                </span>
              )}
              <button
                type="button"
                className={secondaryBtn}
                onClick={() => assessment.refetch()}
                disabled={assessment.isFetching}
              >
                <RefreshCw className={cn('h-3.5 w-3.5', assessment.isFetching && 'animate-spin motion-reduce:animate-none')} aria-hidden />
                刷新
              </button>
            </div>

            {latest.risks.length === 0 ? (
              <div className="flex items-center gap-2 text-sm text-ok">
                <ShieldCheck className="h-4 w-4" aria-hidden />
                当前没有风险项
              </div>
            ) : (
              <div className="divide-y divide-line-soft rounded-card border border-line">
                {latest.risks.map((risk, i) => {
                  const act = riskAction(risk)
                  return (
                    <div key={i} className="flex items-center justify-between gap-3 px-3 py-2 text-sm">
                      <span className="text-poison-text">• {risk}</span>
                      {act && (
                        <button
                          type="button"
                          disabled={purge.isPending}
                          onClick={async () => {
                            if (act.purge) {
                              if (await confirm('清理所有注销/吊销主体及其关联候选？此操作不可撤销。')) {
                                purge.mutate()
                              }
                              return
                            }
                            setDrillFilter(act.filter ?? null)
                          }}
                          className={cn(secondaryBtn, act.purge && 'border-poison text-poison-text hover:bg-poison-bg')}
                        >
                          {act.purge && <Trash2 className="h-3.5 w-3.5" aria-hidden />}
                          {act.label}
                        </button>
                      )}
                    </div>
                  )
                })}
              </div>
            )}

            {trend.length > 1 && (
              <Table
                title={() => <span className="text-xs text-ink-5">近期趋势</span>}
                columns={trendColumns}
                dataSource={trend}
                rowKey="taken_at"
                size="small"
                pagination={false}
              />
            )}
          </>
        )}
      </div>

      {/* 风险下钻：站点表 */}
      <Modal
        open={!!drillFilter}
        onCancel={() => setDrillFilter(null)}
        width={720}
        title={drillFilter ? FILTER_TITLE[drillFilter] : ''}
        footer={<button type="button" className={secondaryBtn} onClick={() => setDrillFilter(null)}>关闭</button>}
      >
        <Table
          columns={siteColumns}
          dataSource={sitesQuery.data?.data?.items ?? []}
          rowKey="id"
          loading={sitesQuery.isLoading}
          size="small"
          pagination={false}
        />
      </Modal>
    </Modal>
  )
}

/**
 * 审计任务 · 详情工作台（代码审计第 5 工作区，UI-DESIGN §6.25）。
 *
 * 布局：头部（状态/进度/Token/操作）→ 待批准时计划编辑面板置顶 →
 * 左栏（单元进度 | 事件时间线）＋ 右栏（选中链路：结论条 + 画布 + 节点快照）
 * ＋ 底部链路表（筛选 verdict/复核，行点击选中画布，操作含重跑与第二意见）。
 */
import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { Button, Segmented, Table, Tag, Tooltip } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { ArrowLeft, ChevronRight, ExternalLink, Pause, Play, Repeat, RotateCcw, Square } from 'lucide-react'
import {
  sentinelApi,
  type SentinelAuditChain,
  type SentinelAuditNode,
  type SentinelAuditUnit,
} from '@/api/sentinel'
import { useWebSocket } from '@/hooks/useWebSocket'
import { useToast } from '@/components/ui/use-toast'
import { useConfirm } from '@/components/common/confirm-provider'
import { ErrorPanel, EmptyBlock, fmtRelative } from './shared'
import {
  AuditConfirmationTag,
  AuditSessionStatusTag,
  AuditUnitStatusTag,
  AuditVerdictTag,
  AUDIT_NODE_KIND,
  fmtTokens,
} from './auditShared'
import { ChainCanvas } from './ChainCanvas'
import { PlanEditorPanel } from './PlanEditorPanel'

export default function AuditSessionDetailPage() {
  const { id } = useParams<{ id: string }>()
  const sessionId = Number(id)
  const { toast } = useToast()
  const confirm = useConfirm()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const [leftTab, setLeftTab] = useState<'units' | 'events'>('units')
  const [selectedChainId, setSelectedChainId] = useState<number | null>(null)
  const [selectedNode, setSelectedNode] = useState<SentinelAuditNode | null>(null)
  const [unitFilter, setUnitFilter] = useState<number | null>(null)
  const [verdictFilter, setVerdictFilter] = useState('')

  const active = (s?: string) => s === 'running' || s === 'planning' || s === 'awaiting_approval' || s === 'paused'

  const sessionQ = useQuery({
    queryKey: ['sentinel', 'audit-session', sessionId],
    queryFn: () => sentinelApi.auditSession(sessionId),
    enabled: Number.isFinite(sessionId) && sessionId > 0,
    refetchInterval: (q) => (active(q.state.data?.session.status) ? 5000 : false),
  })
  const session = sessionQ.data?.session
  const counts = sessionQ.data?.counts

  const unitsQ = useQuery({
    queryKey: ['sentinel', 'audit-session-units', sessionId],
    queryFn: () => sentinelApi.auditSessionUnits(sessionId),
    enabled: !!session,
  })
  const units: SentinelAuditUnit[] = unitsQ.data?.list ?? []

  const chainsQ = useQuery({
    queryKey: ['sentinel', 'audit-session-chains', sessionId, { unitFilter, verdictFilter }],
    queryFn: () =>
      sentinelApi.auditSessionChains(sessionId, {
        unit_id: unitFilter ?? undefined,
        verdict: verdictFilter || undefined,
        page_size: 200,
      }),
    enabled: !!session,
    refetchInterval: () => (active(session?.status) ? 5000 : false),
  })
  const chains: SentinelAuditChain[] = chainsQ.data?.list ?? []
  const selectedChain = chains.find((c) => c.id === selectedChainId) ?? null

  const eventsQ = useQuery({
    queryKey: ['sentinel', 'audit-session-events', sessionId],
    queryFn: () => sentinelApi.auditSessionEvents(sessionId),
    enabled: !!session && leftTab === 'events',
    refetchInterval: () => (active(session?.status) && leftTab === 'events' ? 3000 : false),
  })
  const events = eventsQ.data?.items ?? []

  useWebSocket('/api/ws', {
    onMessage: (msg: { type?: string; payload?: { session_id?: number } }) => {
      if (msg?.type === 'sentinel_run_event') {
        qc.invalidateQueries({ queryKey: ['sentinel', 'audit-session', sessionId] })
        qc.invalidateQueries({ queryKey: ['sentinel', 'audit-session-units', sessionId] })
        qc.invalidateQueries({ queryKey: ['sentinel', 'audit-session-chains', sessionId] })
        qc.invalidateQueries({ queryKey: ['sentinel', 'audit-session-events', sessionId] })
      }
    },
  })

  const invalidateAll = () => {
    qc.invalidateQueries({ queryKey: ['sentinel', 'audit-session', sessionId] })
    qc.invalidateQueries({ queryKey: ['sentinel', 'audit-session-units', sessionId] })
    qc.invalidateQueries({ queryKey: ['sentinel', 'audit-session-chains', sessionId] })
    qc.invalidateQueries({ queryKey: ['sentinel', 'audit-session-events', sessionId] })
    qc.invalidateQueries({ queryKey: ['sentinel', 'audit-sessions'] })
  }

  const transition = useMutation({
    mutationFn: (action: 'pause' | 'resume' | 'cancel') => sentinelApi.auditSessionAction(sessionId, action),
    onSuccess: (_d, action) => {
      toast({ title: `会话已${action === 'pause' ? '暂停' : action === 'resume' ? '恢复' : '取消'}` })
      invalidateAll()
    },
    onError: (e: Error) => toast({ title: '操作失败', description: e.message, variant: 'destructive' }),
  })

  const requeue = useMutation({
    mutationFn: (chainId: number) => sentinelApi.requeueAuditChain(sessionId, chainId),
    onSuccess: (_d, chainId) => {
      toast({ title: `链路 #${chainId} 已重新入队` })
      invalidateAll()
    },
    onError: (e: Error) => toast({ title: '重跑失败', description: e.message, variant: 'destructive' }),
  })

  const recheck = useMutation({
    mutationFn: (chainId: number) => sentinelApi.recheckAuditChain(sessionId, chainId),
    onSuccess: (_d, chainId) => {
      toast({ title: `链路 #${chainId} 已请求第二意见` })
      invalidateAll()
    },
    onError: (e: Error) => toast({ title: '请求失败', description: e.message, variant: 'destructive' }),
  })

  const chainColumns: ColumnsType<SentinelAuditChain> = useMemo(
    () => [
      {
        title: '链路',
        width: 70,
        render: (_, c) => <span className="tabular-nums text-muted-foreground">#{c.id}</span>,
      },
      {
        title: 'Sink',
        width: 220,
        render: (_, c) => {
          const sink = c.nodes?.find((n) => n.kind === 'sink')
          if (!sink) return '—'
          return (
            <Tooltip title={`${sink.path}:${sink.line_start}-${sink.line_end}`}>
              <div className="min-w-0">
                <div className="truncate font-mono text-xs">{sink.path.split('/').pop()}:{sink.line_start}</div>
                <div className="truncate text-[11px] text-muted-foreground">{sink.symbol || sink.path}</div>
              </div>
            </Tooltip>
          )
        },
      },
      { title: '结论', width: 92, render: (_, c) => <AuditVerdictTag verdict={c.verdict} /> },
      { title: '复核', width: 118, render: (_, c) => <AuditConfirmationTag status={c.confirmation_status} /> },
      {
        title: '置信',
        width: 70,
        align: 'right' as const,
        render: (_, c) => <span className="tabular-nums">{c.confidence > 0 ? `${Math.round(c.confidence * 100)}%` : '—'}</span>,
      },
      {
        title: '发现',
        width: 80,
        render: (_, c) =>
          c.finding_id ? (
            <Link to="/sentinel/high-risk" className="text-xs text-primary hover:underline">
              #{c.finding_id}
            </Link>
          ) : (
            '—'
          ),
      },
      {
        title: '',
        width: 150,
        render: (_, c) => (
          <div className="flex items-center gap-1">
            {['failed', 'skipped', 'completed'].includes(c.status) && (
              <Button size="small" type="text" icon={<RotateCcw className="size-3.5" />} onClick={() => requeue.mutate(c.id)}>
                重跑
              </Button>
            )}
            {c.status === 'completed' && (c.verdict === 'vulnerable' || c.verdict === 'inconclusive') && (
              <Button size="small" type="text" icon={<Repeat className="size-3.5" />} onClick={() => recheck.mutate(c.id)}>
                第二意见
              </Button>
            )}
          </div>
        ),
      },
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [requeue.mutate, recheck.mutate],
  )

  if (sessionQ.isError) {
    return (
      <div className="space-y-4">
        <ErrorPanel error={sessionQ.error} onRetry={() => sessionQ.refetch()} />
      </div>
    )
  }
  if (!session) {
    return <div className="py-16 text-center text-sm text-muted-foreground">加载中…</div>
  }

  const st = session.stats ?? {}
  const chainUnits = units.filter((u) => !unitFilter || u.id === unitFilter)
  const chainsOfUnits = chains.filter((c) => chainUnits.some((u) => u.id === c.unit_id))

  return (
    <div className="space-y-4">
      {/* 头部 */}
      <div className="flex flex-wrap items-center gap-2">
        <Button type="text" icon={<ArrowLeft className="size-4" />} onClick={() => navigate('/sentinel/audit')} />
        <h1 className="text-lg font-semibold tracking-tight">
          #{session.id} {session.repo_full_name}
          <span className="ml-2 font-mono text-sm text-muted-foreground">@{session.sha.slice(0, 10)}</span>
        </h1>
        <AuditSessionStatusTag status={session.status} />
        {session.mode === 'incremental' && <Tag bordered={false} color="purple">增量</Tag>}
        <span className="text-xs text-muted-foreground">
          Token {fmtTokens(st.tokens_used)} · 更新于 {fmtRelative(session.updated_at)}
        </span>
        <div className="ml-auto flex items-center gap-1.5">
          {session.status === 'running' && (
            <Button size="small" icon={<Pause className="size-3.5" />} onClick={() => transition.mutate('pause')}>
              暂停
            </Button>
          )}
          {session.status === 'paused' && (
            <Button size="small" icon={<Play className="size-3.5" />} onClick={() => transition.mutate('resume')}>
              恢复
            </Button>
          )}
          {['planning', 'awaiting_approval', 'running', 'paused'].includes(session.status) && (
            <Button
              size="small"
              danger
              icon={<Square className="size-3.5" />}
              onClick={async () => {
                const ok = await confirm({
                  title: `取消审计会话 #${session.id}？`,
                  description: '审计将停止，已完成链路保留。',
                  destructive: true,
                })
                if (ok) transition.mutate('cancel')
              }}
            >
              取消
            </Button>
          )}
        </div>
      </div>
      {session.error && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-300">
          {session.error}
        </div>
      )}

      {/* 计划（待批准时可编辑置顶） */}
      {session.plan_status === 'approved' || session.plan_status === 'pending' ? (
        session.status === 'awaiting_approval' || Object.keys((session.plan ?? {}) as object).length > 0 ? (
          <PlanEditorPanel session={session} />
        ) : null
      ) : null}

      {/* 双栏：左 单元/事件，右 链路 */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[360px_1fr]">
        <div className="space-y-3">
          <Segmented
            block
            value={leftTab}
            onChange={(v) => setLeftTab(v as 'units' | 'events')}
            options={[
              { value: 'units', label: `单元 ${st.units_done ?? 0}/${st.units_total ?? 0}` },
              { value: 'events', label: '事件' },
            ]}
          />
          {leftTab === 'units' ? (
            <div className="space-y-2">
              {units.length === 0 ? (
                <EmptyBlock>
                  {session.status === 'planning' ? '计划生成中…' : '还没有审计单元'}
                </EmptyBlock>
              ) : (
                units.map((u) => (
                  <button
                    key={u.id}
                    type="button"
                    onClick={() => {
                      setUnitFilter(unitFilter === u.id ? null : u.id)
                      setSelectedChainId(null)
                    }}
                    className={`w-full rounded-lg border px-3 py-2 text-left transition-colors ${
                      unitFilter === u.id ? 'border-primary bg-primary/5' : 'border-border hover:border-primary/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-sm font-medium">
                        {u.language} / <span className="font-mono text-xs">{u.category}</span>
                      </span>
                      <AuditUnitStatusTag status={u.status} />
                    </div>
                    <div className="mt-1 flex items-center justify-between text-[11px] text-muted-foreground">
                      <span>sink {u.sink_count} · 链路 {u.chain_count}</span>
                      <span>优先级 {u.priority}</span>
                    </div>
                    {u.error ? <div className="mt-1 truncate text-[11px] text-rose-500">{u.error}</div> : null}
                  </button>
                ))
              )}
            </div>
          ) : (
            <div className="space-y-1.5">
              {events.length === 0 ? (
                <EmptyBlock>暂无事件</EmptyBlock>
              ) : (
                events.map((ev) => (
                  <div key={ev.id} className="flex items-start gap-2 rounded-lg border border-border px-2.5 py-1.5">
                    <Tag
                      bordered={false}
                      color={ev.level === 'error' ? 'red' : ev.level === 'warn' ? 'orange' : 'blue'}
                      className="mt-0.5 shrink-0 font-mono text-[10px]"
                    >
                      {ev.kind.replace('audit_', '')}
                    </Tag>
                    <div className="min-w-0 text-xs">
                      <div>{ev.message}</div>
                      <div className="mt-0.5 text-[10px] text-muted-foreground">{fmtRelative(ev.created_at)}</div>
                    </div>
                  </div>
                ))
              )}
            </div>
          )}
        </div>

        <div className="space-y-3">
          {/* 链路筛选 */}
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setVerdictFilter('')}
              className={`rounded-full border px-2.5 py-0.5 text-xs ${verdictFilter === '' ? 'border-primary bg-primary/10 text-primary' : 'border-border text-muted-foreground'}`}
            >
              全部链路 {counts?.total ?? 0}
            </button>
            <button
              type="button"
              onClick={() => setVerdictFilter('vulnerable')}
              className={`rounded-full border px-2.5 py-0.5 text-xs ${verdictFilter === 'vulnerable' ? 'border-primary bg-primary/10 text-primary' : 'border-border text-muted-foreground'}`}
            >
              存在漏洞 {counts?.vulnerable ?? 0}
            </button>
            <button
              type="button"
              onClick={() => setVerdictFilter('inconclusive')}
              className={`rounded-full border px-2.5 py-0.5 text-xs ${verdictFilter === 'inconclusive' ? 'border-primary bg-primary/10 text-primary' : 'border-border text-muted-foreground'}`}
            >
              存疑 {counts?.inconclusive ?? 0}
            </button>
            <button
              type="button"
              onClick={() => setVerdictFilter('not_vulnerable')}
              className={`rounded-full border px-2.5 py-0.5 text-xs ${verdictFilter === 'not_vulnerable' ? 'border-primary bg-primary/10 text-primary' : 'border-border text-muted-foreground'}`}
            >
              不可达 {counts?.not_vulnerable ?? 0}
            </button>
            {unitFilter && (
              <Button size="small" type="text" onClick={() => setUnitFilter(null)}>
                清除单元过滤
              </Button>
            )}
          </div>

          {/* 选中链路的可视化 */}
          {selectedChain ? (
            <div className="rounded-xl border border-border bg-card">
              <div className="flex flex-wrap items-center gap-2 border-b border-border px-3 py-2">
                <span className="text-sm font-semibold">链路 #{selectedChain.id}</span>
                <AuditVerdictTag verdict={selectedChain.verdict} />
                <AuditConfirmationTag status={selectedChain.confirmation_status} />
                {selectedChain.severity ? <Tag bordered={false} color="red">{selectedChain.severity}</Tag> : null}
                <span className="text-xs text-muted-foreground">
                  置信 {selectedChain.confidence > 0 ? `${Math.round(selectedChain.confidence * 100)}%` : '—'} · {fmtTokens(selectedChain.tokens)} tok
                </span>
                {selectedChain.finding_id && (
                  <Link to="/sentinel/high-risk" className="ml-auto inline-flex items-center gap-1 text-xs text-primary hover:underline">
                    发现 #{selectedChain.finding_id} <ExternalLink className="size-3" />
                  </Link>
                )}
                <Button size="small" type="text" icon={<ChevronRight className="size-3.5 rotate-90" />} onClick={() => setSelectedChainId(null)}>
                  收起
                </Button>
              </div>
              {selectedChain.vuln_title ? (
                <div className="border-b border-border px-3 py-2 text-sm">
                  {selectedChain.vuln_title}
                </div>
              ) : null}
              <div className="h-[300px]">
                <ChainCanvas nodes={selectedChain.nodes ?? []} onSelect={setSelectedNode} />
              </div>
              {selectedNode ? (
                <div className="border-t border-border px-3 py-2">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className={`rounded-full border px-1.5 py-0.5 text-[11px] font-medium ${(AUDIT_NODE_KIND[selectedNode.kind] ?? AUDIT_NODE_KIND.flow).cls}`}>
                      {(AUDIT_NODE_KIND[selectedNode.kind] ?? AUDIT_NODE_KIND.flow).label}
                    </span>
                    <span className="font-mono">
                      {selectedNode.path}:{selectedNode.line_start}
                      {selectedNode.line_end !== selectedNode.line_start ? `-${selectedNode.line_end}` : ''}
                    </span>
                    {selectedNode.symbol ? <span className="font-medium">{selectedNode.symbol}</span> : null}
                  </div>
                  {selectedNode.reason ? (
                    <div className="mt-1 text-xs text-muted-foreground">{selectedNode.reason}</div>
                  ) : null}
                  {selectedNode.snippet ? (
                    <pre className="mt-2 max-h-56 overflow-auto rounded-lg border border-border bg-[#0F1419] p-3 font-mono text-[11.5px] leading-5 text-slate-200">
                      {selectedNode.snippet}
                    </pre>
                  ) : null}
                </div>
              ) : null}
              {selectedChain.vuln_detail ? (
                <details className="border-t border-border px-3 py-2">
                  <summary className="cursor-pointer text-xs font-medium text-muted-foreground">分析详情</summary>
                  <pre className="mt-2 max-h-72 overflow-auto whitespace-pre-wrap text-xs leading-5">{selectedChain.vuln_detail}</pre>
                </details>
              ) : null}
              {selectedChain.review?.latest ? (
                <details className="border-t border-border px-3 py-2">
                  <summary className="cursor-pointer text-xs font-medium text-muted-foreground">质疑者复核</summary>
                  <pre className="mt-2 max-h-72 overflow-auto whitespace-pre-wrap text-xs leading-5">
                    {typeof selectedChain.review.latest.reason === 'string' ? selectedChain.review.latest.reason : JSON.stringify(selectedChain.review.latest, null, 2)}
                  </pre>
                </details>
              ) : null}
            </div>
          ) : null}

          {/* 链路表 */}
          <Table<SentinelAuditChain>
            rowKey="id"
            size="small"
            columns={chainColumns}
            dataSource={chainsOfUnits}
            loading={chainsQ.isLoading}
            pagination={false}
            rowClassName={(c) => (c.id === selectedChainId ? 'cursor-pointer bg-primary/5' : 'cursor-pointer')}
            onRow={(c) => ({
              onClick: () => {
                setSelectedChainId(c.id)
                setSelectedNode(null)
              },
            })}
            locale={{ emptyText: <EmptyBlock>没有链路——单元尚未展开或全部继承</EmptyBlock> }}
          />
        </div>
      </div>
    </div>
  )
}

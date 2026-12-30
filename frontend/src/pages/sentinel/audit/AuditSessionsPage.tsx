/**
 * 审计任务 · 会话列表（代码审计第 5 工作区，UI-DESIGN §6.25）。
 *
 * 数据来自 /api/sentinel/audit/sessions；有运行中的会话时 5s 轮询，
 * 静止时 30s 兜底（与 CommitsPage 同款条件停表）。
 */
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { Button, Table, Tag, Tooltip } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { Code2, Plus, RefreshCw } from 'lucide-react'
import { sentinelApi, type SentinelAuditSession } from '@/api/sentinel'
import { useWebSocket } from '@/hooks/useWebSocket'
import { useToast } from '@/components/ui/use-toast'
import { useConfirm } from '@/components/common/confirm-provider'
import { PageHeader, ErrorPanel, EmptyBlock, fmtRelative } from './shared'
import { AuditSessionStatusTag, fmtTokens } from './auditShared'
import { NewAuditModal } from './NewAuditModal'

const SESSION_STATUS_OPTIONS = [
  { value: '', label: '全部' },
  { value: 'running', label: '运行中' },
  { value: 'awaiting_approval', label: '待批准' },
  { value: 'completed', label: '已完成' },
  { value: 'paused', label: '已暂停' },
  { value: 'budget_exhausted', label: '预算耗尽' },
  { value: 'failed', label: '失败' },
  { value: 'cancelled', label: '已取消' },
]

export default function AuditSessionsPage() {
  const { toast } = useToast()
  const confirm = useConfirm()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const [status, setStatus] = useState('')
  const [searchParams, setSearchParams] = useSearchParams()
  const newRepoId = searchParams.get('new') ?? undefined
  const [modalOpen, setModalOpen] = useState(Boolean(newRepoId))

  const sessionsQ = useQuery({
    queryKey: ['sentinel', 'audit-sessions', { status }],
    queryFn: () => sentinelApi.auditSessions({ status: status || undefined, page: 1, page_size: 100 }),
    refetchInterval: (q) =>
      (q.state.data?.list ?? []).some((s) => s.status === 'running' || s.status === 'planning' || s.status === 'awaiting_approval')
        ? 5000
        : 30_000,
  })
  const sessions = sessionsQ.data?.list ?? []
  const hasActive = sessions.some((s) => s.status === 'running' || s.status === 'planning')

  // sentinel_run_event（audit 会话的事件也在这个 WS 通道）→ 失效刷新
  useWebSocket('/api/ws', {
    onMessage: (msg: { type?: string }) => {
      if (msg?.type === 'sentinel_run_event') {
        qc.invalidateQueries({ queryKey: ['sentinel', 'audit-sessions'] })
      }
    },
  })

  const transition = useMutation({
    mutationFn: ({ id, action }: { id: number; action: 'pause' | 'resume' | 'cancel' }) =>
      sentinelApi.auditSessionAction(id, action),
    onSuccess: (_data, vars) => {
      toast({ title: `会话 #${vars.id} 已${vars.action === 'pause' ? '暂停' : vars.action === 'resume' ? '恢复' : '取消'}` })
      qc.invalidateQueries({ queryKey: ['sentinel', 'audit-sessions'] })
    },
    onError: (e: Error) => toast({ title: '操作失败', description: e.message, variant: 'destructive' }),
  })

  const cancelSession = async (s: SentinelAuditSession) => {
    const ok = await confirm({
      title: `取消审计会话 #${s.id}？`,
      description: `${s.repo_full_name} @ ${s.sha.slice(0, 8)} 的审计将停止，已完成链路保留。`,
      destructive: true,
    })
    if (ok) transition.mutate({ id: s.id, action: 'cancel' })
  }

  const columns: ColumnsType<SentinelAuditSession> = [
    {
      title: '会话',
      width: 210,
      render: (_, s) => (
        <div className="min-w-0">
          <Link to={`/sentinel/audit/${s.id}`} className="font-medium hover:underline">
            #{s.id} {s.repo_full_name}
          </Link>
          <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">{s.sha.slice(0, 12)}</div>
        </div>
      ),
    },
    {
      title: '模式',
      width: 90,
      render: (_, s) =>
        s.mode === 'incremental' ? (
          <Tag bordered={false} color="purple">增量</Tag>
        ) : (
          <Tag bordered={false}>全量</Tag>
        ),
    },
    { title: '状态', width: 110, render: (_, s) => <AuditSessionStatusTag status={s.status} /> },
    {
      title: '进度',
      width: 170,
      render: (_, s) => {
        const st = s.stats ?? {}
        return (
          <div className="text-xs tabular-nums text-muted-foreground">
            单元 {st.units_done ?? 0}/{st.units_total ?? 0} · 链路 {st.chains_done ?? 0}/{st.chains_total ?? 0}
            {st.findings ? <span className="ml-1 font-medium text-rose-600 dark:text-rose-400">发现 {st.findings}</span> : null}
          </div>
        )
      },
    },
    {
      title: 'Token',
      width: 90,
      align: 'right' as const,
      render: (_, s) => <span className="tabular-nums">{fmtTokens(s.stats?.tokens_used)}</span>,
    },
    {
      title: '创建',
      width: 150,
      render: (_, s) => (
        <Tooltip title={s.error || undefined}>
          <div className="text-xs text-muted-foreground">
            {s.created_by || '—'} · {fmtRelative(s.created_at)}
            {s.error ? <div className="mt-0.5 truncate text-rose-500">{s.error}</div> : null}
          </div>
        </Tooltip>
      ),
    },
    {
      title: '操作',
      width: 190,
      render: (_, s) => (
        <div className="flex items-center gap-1.5">
          <Link to={`/sentinel/audit/${s.id}`} className="text-xs text-primary hover:underline">
            工作台
          </Link>
          {s.status === 'running' && (
            <Button size="small" type="text" onClick={() => transition.mutate({ id: s.id, action: 'pause' })}>
              暂停
            </Button>
          )}
          {s.status === 'paused' && (
            <Button size="small" type="text" onClick={() => transition.mutate({ id: s.id, action: 'resume' })}>
              恢复
            </Button>
          )}
          {['planning', 'awaiting_approval', 'running', 'paused'].includes(s.status) && (
            <Button size="small" type="text" danger onClick={() => void cancelSession(s)}>
              取消
            </Button>
          )}
        </div>
      ),
    },
  ]

  return (
    <div className="space-y-4">
      <PageHeader
        title="审计任务"
        desc="仓级 AI 审计：计划 → Sink → 链路 → 独立复核，证据链可下钻到代码行"
        actions={
          <>
            <Button icon={<RefreshCw className="size-4" />} onClick={() => sessionsQ.refetch()} loading={sessionsQ.isFetching}>
              刷新
            </Button>
            <Button type="primary" icon={<Plus className="size-4" />} onClick={() => setModalOpen(true)}>
              新建审计
            </Button>
          </>
        }
      />

      <div className="flex flex-wrap items-center gap-1.5">
        {SESSION_STATUS_OPTIONS.map((o) => (
          <button
            key={o.value}
            type="button"
            onClick={() => setStatus(o.value)}
            className={`rounded-full border px-2.5 py-0.5 text-xs transition-colors ${
              status === o.value
                ? 'border-primary bg-primary/10 text-primary'
                : 'border-border text-muted-foreground hover:text-foreground'
            }`}
          >
            {o.label}
          </button>
        ))}
        {hasActive && (
          <span className="ml-2 inline-flex items-center gap-1 text-xs text-blue-600 dark:text-blue-400">
            <Code2 className="size-3.5 animate-pulse" />
            有会话正在运行
          </span>
        )}
      </div>

      {sessionsQ.isError ? (
        <ErrorPanel error={sessionsQ.error} onRetry={() => sessionsQ.refetch()} />
      ) : sessions.length === 0 && !sessionsQ.isLoading ? (
        <EmptyBlock>还没有审计任务——点右上角「新建审计」选一个仓库开始。</EmptyBlock>
      ) : (
        <Table<SentinelAuditSession>
          rowKey="id"
          size="small"
          columns={columns}
          dataSource={sessions}
          loading={sessionsQ.isLoading}
          pagination={false}
        />
      )}

      <NewAuditModal
        open={modalOpen}
        onOpenChange={(v) => {
          setModalOpen(v)
          if (!v && newRepoId) setSearchParams({}, { replace: true })
        }}
        defaultRepoId={newRepoId}
        onCreated={(id) => navigate(`/sentinel/audit/${id}`)}
      />
    </div>
  )
}

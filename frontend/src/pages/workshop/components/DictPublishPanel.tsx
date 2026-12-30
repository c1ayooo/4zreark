import { useMemo, useState } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, RefreshCw, Send, Sparkles, XCircle } from 'lucide-react'
import { Alert, Button, Popconfirm, Segmented, Table, Tag, Tooltip } from 'antd'
import type { TableProps } from 'antd'

import {
  dictPublishApi,
  dictSubdomainCategoryLabels,
  type DictPathCandidate,
  type DictPathCandidateStatus,
  type DictPublishLogEntry,
  type DictWordKind,
} from '@/api/dictLearning'
import { Zap } from 'lucide-react'
import { useConfirm } from '@/components/common/confirm-provider'
import { useToast } from '@/components/ui/use-toast'
import EmptyState from '@/components/common/EmptyState'
import ErrorPanel from '@/components/common/ErrorPanel'
import { formatDate } from '@/lib/utils'

// 词表发布面板（模板工坊）：学得热词（dict_learning 晋升）→ 语义分类 + 置信度 →
// 人工审批 → 推送 4zrecon-template。两种词表同链路，kind 切换：
//   path      —— 目录扫描学得路径，推 dicts/dirscan/<分类>.txt，回灌 dirscan-learned-<分类>
//   subdomain —— 子域扫描首标签，推 dicts/subdomain/<分类>.txt，回灌 subdomain-learned-<分类>
// 发布与 PoC / learned 指纹回灌共用 poc_publish 开关（默认关，管理员在「发布配置」
// 开启）与凭据；子域候选的「站点数」列在子域语义下是独立根域数。

const pathCategoryLabels: Record<string, string> = {
  admin: '管理面',
  api: 'API',
  actuator: 'Actuator',
  config: '配置泄露',
  backup: '备份文件',
  upload: '上传',
  dev: '调试/文档',
  misc: '未分类',
}

const pathCategories = ['admin', 'api', 'actuator', 'config', 'backup', 'upload', 'dev', 'misc']
const subdomainCategories = ['env', 'api', 'admin', 'app', 'ops', 'data', 'misc']

const adviceMeta: Record<string, { label: string; color: string }> = {
  publish: { label: '发布', color: 'green' },
  review: { label: '待酌', color: 'orange' },
  discard: { label: '放弃', color: 'red' },
}

const statusMeta: Record<DictPathCandidateStatus, { label: string; tag: string }> = {
  pending: { label: '待审', tag: 'default' },
  approved: { label: '已批准', tag: 'green' },
  rejected: { label: '已驳回', tag: 'red' },
  published: { label: '已发布', tag: 'blue' },
}

const pageSize = 20

export default function DictPublishPanel() {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [kind, setKind] = useState<DictWordKind>('path')
  const [status, setStatus] = useState<'' | DictPathCandidateStatus>('pending')
  const [category, setCategory] = useState('')
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<React.Key[]>([])

  const categoryLabels = kind === 'subdomain' ? dictSubdomainCategoryLabels : pathCategoryLabels
  const allCategories = kind === 'subdomain' ? subdomainCategories : pathCategories
  const isSub = kind === 'subdomain'

  const candidates = useQuery({
    queryKey: ['dict-path-candidates', kind, status, category, page],
    placeholderData: keepPreviousData,
    queryFn: () =>
      dictPublishApi.listCandidates({ kind, status: status || undefined, category: category || undefined, page, page_size: pageSize }),
  })
  const counts = useQuery({
    queryKey: ['dict-path-candidate-counts', kind],
    queryFn: () => dictPublishApi.counts(kind),
  })
  const logs = useQuery({ queryKey: ['dict-publish-log'], queryFn: () => dictPublishApi.logs(30) })

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['dict-path-candidates'] })
    queryClient.invalidateQueries({ queryKey: ['dict-path-candidate-counts'] })
    queryClient.invalidateQueries({ queryKey: ['dict-publish-log'] })
  }

  const generate = useMutation({
    mutationFn: () => dictPublishApi.generate(kind),
    onSuccess: (res) => {
      toast({ title: `候选生成完成：晋升热词 ${res.data?.promoted ?? 0} 条，写入 ${res.data?.upserted ?? 0} 条` })
      invalidate()
    },
    onError: (e: Error) => toast({ title: '生成失败', description: e?.message, variant: 'destructive' }),
  })

  const decide = useMutation({
    mutationFn: ({ action, ids }: { action: 'approve' | 'reject'; ids: number[] }) =>
      action === 'approve' ? dictPublishApi.approve(ids) : dictPublishApi.reject(ids),
    onSuccess: (res, vars) => {
      toast({
        title: vars.action === 'approve'
          ? `已批准 ${res.data?.updated ?? vars.ids.length} 条，可入队发布`
          : `已驳回 ${res.data?.updated ?? vars.ids.length} 条（该词不再进扫描热词）`,
      })
      setSelected([])
      invalidate()
    },
    onError: (e: Error) => toast({ title: '操作失败', description: e?.message, variant: 'destructive' }),
  })

  const enqueue = useMutation({
    mutationFn: () => dictPublishApi.enqueue(kind),
    onSuccess: () => {
      toast({ title: '已入队，发布结果见下方发布日志' })
      invalidate()
    },
    onError: (e: Error) => toast({ title: '入队失败', description: e?.message, variant: 'destructive' }),
  })

  // 按建议一键处理（2026-12-30 用户拍板双批量）：批准全部「发布」档 pending、
  // 驳回全部「放弃」档 pending，人工只看「待酌」档。
  const applyAdvice = useMutation({
    mutationFn: () => dictPublishApi.applyAdvice(kind),
    onSuccess: (res) => {
      toast({ title: `已按建议处理：批准 ${res.data?.approved ?? 0} 条，驳回 ${res.data?.rejected ?? 0} 条` })
      invalidate()
    },
    onError: (e: Error) => toast({ title: '处理失败', description: e?.message, variant: 'destructive' }),
  })

  const doApplyAdvice = async () => {
    const ok = await confirm({
      title: '按建议批量处理待审候选？',
      description: '批准全部「发布」档待审候选（入发布范围）、驳回全部「放弃」档候选（同时拉黑扫描热词）；「待酌」档不受影响，仍需人工逐条处理。操作写审计日志。',
      confirmText: '按建议处理',
    })
    if (ok) applyAdvice.mutate()
  }

  const batchDecide = async (action: 'approve' | 'reject') => {
    const ids = selected.map(Number)
    if (ids.length === 0) return
    if (action === 'reject') {
      const ok = await confirm({
        title: `驳回 ${ids.length} 条${isSub ? '子域' : '路径'}候选？`,
        description: '驳回后这些词不再进入扫描热词（dict_learning 同步拉黑）；如需恢复可在「自动学习」页签操作。',
        confirmText: '驳回',
      })
      if (!ok) return
    }
    decide.mutate({ action, ids })
  }

  const publish = async () => {
    const ok = await confirm({
      title: isSub ? '把已批准的子域词表推送到模板仓？' : '把已批准的路径词表推送到模板仓？',
      description: isSub
        ? '发布是对外推送动作：将把已批准候选写入 4zrecon-template 的 dicts/subdomain/<分类>.txt（需发布功能已开启）。回灌后子域任务字典下拉可直接选用。'
        : '发布是对外推送动作：将把已批准候选写入 4zrecon-template 的 dicts/dirscan/<分类>.txt（需发布功能已开启）。回灌后全平台目录扫描可用。',
      confirmText: '发布',
    })
    if (!ok) return
    enqueue.mutate()
  }

  const columns: TableProps<DictPathCandidate>['columns'] = useMemo(() => [
    {
      title: isSub ? '标签' : '路径',
      dataIndex: 'value',
      key: 'value',
      render: (v: string) => <span className="break-all font-mono text-sm">{v}</span>,
    },
    {
      title: '分类',
      dataIndex: 'category',
      key: 'category',
      width: 100,
      render: (v: string) => <Tag>{categoryLabels[v] ?? v}</Tag>,
    },
    {
      title: '置信度',
      dataIndex: 'score',
      key: 'score',
      width: 90,
      align: 'right',
      sorter: (a: DictPathCandidate, b: DictPathCandidate) => a.score - b.score,
      render: (v: number) => (
        <span className={'tabular-nums text-sm ' + (v >= 70 ? 'font-semibold text-emerald-600' : v >= 40 ? 'text-amber-600' : 'text-muted-foreground')}>
          {v}
        </span>
      ),
    },
    { title: '任务数', dataIndex: 'hits', key: 'hits', width: 80, align: 'right', render: (v: number) => <span className="tabular-nums text-sm">{v}</span> },
    {
      title: isSub ? '根域数' : '站点数',
      dataIndex: 'host_count',
      key: 'host_count',
      width: 80,
      align: 'right',
      render: (v: number) => <span className="tabular-nums text-sm">{v}</span>,
    },
    {
      title: isSub ? '样例根域' : '样例站点',
      dataIndex: 'sample_hosts',
      key: 'sample_hosts',
      width: 200,
      render: (hosts: DictPathCandidate['sample_hosts']) => {
        const names = (hosts ?? []).map((h) => String(h.host ?? '')).filter(Boolean)
        if (names.length === 0) return <span className="text-xs text-muted-foreground">—</span>
        return (
          <Tooltip title={names.join('、')}>
            <span className="block truncate font-mono text-xs text-muted-foreground">{names.slice(0, 3).join('、')}{names.length > 3 ? ` 等 ${names.length} 个` : ''}</span>
          </Tooltip>
        )
      },
    },
    {
      title: '建议',
      dataIndex: 'advice',
      key: 'advice',
      width: 90,
      render: (v: string, r: DictPathCandidate) => {
        if (!v) return <span className="text-xs text-muted-foreground">—</span>
        const meta = adviceMeta[v]
        return (
          <Tooltip title={r.advice_reason || v}>
            <Tag color={meta?.color} className="cursor-help">{meta?.label ?? v}</Tag>
          </Tooltip>
        )
      },
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 90,
      render: (v: DictPathCandidateStatus) => <Tag color={statusMeta[v]?.tag ?? 'default'}>{statusMeta[v]?.label ?? v}</Tag>,
    },
    { title: '更新时间', dataIndex: 'updated_at', key: 'updated_at', width: 120, render: (v: string) => <span className="text-xs text-muted-foreground">{formatDate(v)}</span> },
  ], [categoryLabels, isSub])

  const data = candidates.data?.data ?? []
  const total = candidates.data?.total ?? 0
  const c = counts.data?.data?.counts ?? {}
  const statusPills: [ '' | DictPathCandidateStatus, string, number ][] = [
    ['pending', '待审', c.pending ?? 0],
    ['approved', '已批准', c.approved ?? 0],
    ['published', '已发布', c.published ?? 0],
    ['rejected', '已驳回', c.rejected ?? 0],
    ['', '全部', Object.values(c).reduce((a, b) => a + b, 0)],
  ]

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <Segmented
          value={kind}
          onChange={(v) => {
            setKind(v as DictWordKind)
            setCategory('')
            setStatus('pending')
            setPage(1)
            setSelected([])
          }}
          options={[
            { value: 'path', label: '路径词表' },
            { value: 'subdomain', label: '子域词表' },
          ]}
        />
        <span className="text-xs text-muted-foreground">
          {isSub ? '子域扫描首标签 · 价值看独立根域数' : '目录扫描反复命中路径 · 价值看独立站点数'}
        </span>
      </div>

      <div className="rounded-md border bg-muted/20 p-4">
        <div className="flex items-start gap-2">
          <Sparkles className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
          {isSub ? (
            <div className="text-sm text-muted-foreground">
              子域扫描发现的标签按<b>任务数 × 独立根域数 × 分类</b>计算置信度——<code className="font-mono">api</code> 出现在
              20 个根域下比 1 个根域下更值得进公共词表。批准后可推送到模板仓
              （4zrecon-template <code className="font-mono">dicts/subdomain/&lt;分类&gt;.txt</code>），模板同步回灌后以
              「subdomain-learned-<b>分类</b>」字典（类型 subdomain）出现在字典页，子域任务字典下拉可直接选用。
              发布需管理员先在「发布配置」开启并配置发布令牌。
            </div>
          ) : (
            <div className="text-sm text-muted-foreground">
              目录扫描反复命中的路径按<b>任务数 × 独立站点数 × 分类</b>计算置信度。批准后可推送到模板仓
              （4zrecon-template <code className="font-mono">dicts/dirscan/&lt;分类&gt;.txt</code>），模板同步回灌后以
              「dirscan-learned-<b>分类</b>」字典出现在「词表」页签，目录扫描可直接选用。发布需管理员先在
              「发布配置」开启并配置发布令牌。
            </div>
          )}
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button
            size="small"
            type="primary"
            icon={<RefreshCw className="h-3.5 w-3.5" />}
            loading={generate.isPending}
            onClick={() => generate.mutate()}
          >
            生成 / 刷新候选
          </Button>
          <Button
            size="small"
            icon={<CheckCircle2 className="h-3.5 w-3.5" />}
            disabled={selected.length === 0 || decide.isPending}
            loading={decide.isPending && decide.variables?.action === 'approve'}
            onClick={() => batchDecide('approve')}
          >
            批准{selected.length > 0 ? ` ${selected.length} 条` : ''}
          </Button>
          <Button
            size="small"
            danger
            icon={<XCircle className="h-3.5 w-3.5" />}
            disabled={selected.length === 0 || decide.isPending}
            loading={decide.isPending && decide.variables?.action === 'reject'}
            onClick={() => batchDecide('reject')}
          >
            驳回{selected.length > 0 ? ` ${selected.length} 条` : ''}
          </Button>
          <Tooltip title="批准全部「发布」档待审候选、驳回全部「放弃」档候选（同时拉黑扫描热词）；「待酌」档留人工">
            <Button
              size="small"
              icon={<Zap className="h-3.5 w-3.5" />}
              loading={applyAdvice.isPending}
              onClick={doApplyAdvice}
            >
              按建议处理
            </Button>
          </Tooltip>
          <Popconfirm
            title={isSub ? '发布全部已批准子域分类？' : '发布全部已批准路径分类？'}
            description={isSub ? '按分类逐个写入模板仓 dicts/subdomain/，每个分类一个 commit。' : '按分类逐个写入模板仓 dicts/dirscan/，每个分类一个 commit。'}
            onConfirm={publish}
          >
            <Button size="small" type="primary" ghost icon={<Send className="h-3.5 w-3.5" />} loading={enqueue.isPending}>
              发布到模板仓
            </Button>
          </Popconfirm>
        </div>
      </div>

      {candidates.isError && <ErrorPanel error={candidates.error} onRetry={() => candidates.refetch()} />}
      {counts.data && (c.pending ?? 0) > 0 && status !== 'pending' && (
        <Alert type="info" showIcon message={`有 ${c.pending} 条待审候选，可在上方筛选处理。`} />
      )}

      <div className="flex flex-wrap items-center gap-2">
        {statusPills.map(([v, label, n]) => (
          <button
            key={v || 'all'}
            className={
              'rounded-full border px-3 py-1 text-sm ' +
              (status === v ? 'border-primary bg-primary/10 text-primary' : 'text-muted-foreground hover:bg-muted')
            }
            onClick={() => { setStatus(v); setPage(1); setSelected([]) }}
          >
            {label}{n > 0 ? ` ${n}` : ''}
          </button>
        ))}
        <span className="mx-1 h-4 w-px bg-border" />
        <button
          className={
            'rounded-full border px-3 py-1 text-sm ' +
            (category === '' ? 'border-primary bg-primary/10 text-primary' : 'text-muted-foreground hover:bg-muted')
          }
          onClick={() => { setCategory(''); setPage(1) }}
        >
          全部分类
        </button>
        {allCategories.map((cat) => (
          <button
            key={cat}
            className={
              'rounded-full border px-3 py-1 text-sm ' +
              (category === cat ? 'border-primary bg-primary/10 text-primary' : 'text-muted-foreground hover:bg-muted')
            }
            onClick={() => { setCategory(cat); setPage(1) }}
          >
            {categoryLabels[cat] ?? cat}
          </button>
        ))}
        <span className="ml-auto text-sm text-muted-foreground">共 {total} 条</span>
      </div>

      <div className="rounded-md border">
        <Table<DictPathCandidate>
          columns={columns}
          dataSource={data}
          rowKey="id"
          loading={candidates.isLoading}
          size="small"
          rowSelection={{
            selectedRowKeys: selected,
            onChange: setSelected,
            getCheckboxProps: (r) => ({ disabled: r.status === 'published' }),
          }}
          locale={{
            emptyText: (
              <EmptyState
                title={isSub
                  ? '还没有子域候选。跑几轮子域采集后点「生成 / 刷新候选」，把晋升热词聚合成可审批的词表条目。'
                  : '还没有候选。点「生成 / 刷新候选」，把自动学习晋升的路径聚合成可审批的词表条目。'}
                className="border-0"
              />
            ),
          }}
          pagination={{
            current: page,
            pageSize,
            total,
            showSizeChanger: false,
            hideOnSinglePage: true,
            onChange: (p) => setPage(p),
          }}
        />
      </div>

      <div className="rounded-md border">
        <div className="border-b bg-muted/40 px-3 py-2 text-sm font-medium">发布日志（最近 30 条，含路径与子域）</div>
        <Table
          rowKey="id"
          size="small"
          loading={logs.isLoading}
          pagination={false}
          dataSource={logs.data?.data?.items ?? []}
          locale={{ emptyText: <span className="text-xs text-muted-foreground">还没有发布记录。</span> }}
          columns={[
            { title: '时间', width: 140, render: (_: unknown, r: DictPublishLogEntry) => <span className="text-xs">{formatDate(r.created_at)}</span> },
            {
              title: '词表',
              width: 90,
              render: (_: unknown, r: DictPublishLogEntry) => (
                <Tag>{String(r.path || '').startsWith('dicts/subdomain/') ? '子域' : '路径'}</Tag>
              ),
            },
            { title: '分类', dataIndex: 'category', width: 90, render: (v: string) => (v ? <Tag>{categoryLabels[v] ?? v}</Tag> : '—') },
            { title: '模板仓路径', dataIndex: 'path', render: (v: string) => <span className="break-all font-mono text-xs">{v || '—'}</span> },
            { title: '条数', dataIndex: 'entry_count', width: 70, align: 'right' as const, render: (v: number) => <span className="tabular-nums text-xs">{v}</span> },
            {
              title: '结果',
              dataIndex: 'status',
              width: 90,
              render: (v: string) => (
                <Tag color={v === 'published' ? 'success' : v === 'skipped' ? 'default' : 'error'}>
                  {v === 'published' ? '已发布' : v === 'skipped' ? '跳过' : '失败'}
                </Tag>
              ),
            },
            {
              title: '备注',
              render: (_: unknown, r: DictPublishLogEntry) => (
                <span className="break-all text-xs text-muted-foreground">
                  {r.error || (r.commit ? `commit ${String(r.commit).slice(0, 8)}…` : '')}
                </span>
              ),
            },
          ] as never}
        />
      </div>
    </div>
  )
}

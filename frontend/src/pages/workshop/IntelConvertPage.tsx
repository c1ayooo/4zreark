import { useMemo, useState } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Bot, CheckCircle2, Play, RefreshCw, Send, XCircle } from 'lucide-react'
import { Alert, Button, Popconfirm, Table, Tag, Tooltip } from 'antd'
import type { TableProps } from 'antd'

import {
  intelConvertApi,
  type IntelConvertConfig,
  type IntelConvertRow,
  type IntelConvertStatus,
} from '@/api/publish'
import { useConfirm } from '@/components/common/confirm-provider'
import { useToast } from '@/components/ui/use-toast'
import EmptyState from '@/components/common/EmptyState'
import ErrorPanel from '@/components/common/ErrorPanel'
import { StatsCardGrid } from '@/components/common/StatsCardGrid'
import { formatDate } from '@/lib/utils'

// 情报转换页（模板工坊第五成员，2026-12-30）：情报载体分级处置——高危好利用
// 转 neutron 模板（T3+ 自动入库 / T2 待审），其余归档 archive/（不进扫描链）。
// AI（LLM）负责脚本类语义转换；能否打由验证链说了算。

const statusMeta: Record<IntelConvertStatus, { label: string; tag: string }> = {
  candidate: { label: '候选', tag: 'default' },
  converted: { label: '已转换', tag: 'blue' },
  pending_review: { label: '待审', tag: 'gold' },
  imported: { label: '已入库', tag: 'green' },
  archived: { label: '已归档', tag: 'purple' },
  published: { label: '已发布', tag: 'geekblue' },
  skipped: { label: '已跳过', tag: 'default' },
  failed: { label: '失败', tag: 'red' },
}

const pageSize = 20

export default function IntelConvertPage() {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const [status, setStatus] = useState<'' | IntelConvertStatus>('')
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<React.Key[]>([])

  const list = useQuery({
    queryKey: ['intel-convert', status, page],
    placeholderData: keepPreviousData,
    queryFn: () =>
      intelConvertApi.list({ status: status || undefined, page, page_size: pageSize }),
  })
  const config = useQuery({ queryKey: ['intel-convert-config'], queryFn: () => intelConvertApi.config() })

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['intel-convert'] })
  }

  const runRound = useMutation({
    mutationFn: () => intelConvertApi.runRound(),
    onSuccess: (res) => {
      toast({ title: `转换轮完成：扫描 ${res.data?.scanned ?? 0}，处置 ${res.data?.acted ?? 0}` })
      invalidate()
    },
    onError: (e: Error) => toast({ title: '转换轮失败', description: e?.message, variant: 'destructive' }),
  })

  const importPending = useMutation({
    mutationFn: (ids: number[]) => intelConvertApi.import(ids),
    onSuccess: (res) => {
      toast({ title: `已确认入库 ${res.data?.updated ?? 0} 条（进入扫描链）` })
      setSelected([])
      invalidate()
    },
    onError: (e: Error) => toast({ title: '入库失败', description: e?.message, variant: 'destructive' }),
  })

  const skip = useMutation({
    mutationFn: (ids: number[]) => intelConvertApi.skip(ids, '工坊手动跳过'),
    onSuccess: (res) => {
      toast({ title: `已跳过 ${res.data?.updated ?? 0} 条` })
      setSelected([])
      invalidate()
    },
    onError: (e: Error) => toast({ title: '操作失败', description: e?.message, variant: 'destructive' }),
  })

  const publishArchive = useMutation({
    mutationFn: (ids: number[]) => intelConvertApi.publishArchive(ids),
    onSuccess: (res) => {
      toast({ title: `已入发布队列 ${res.data?.updated ?? 0} 条（poc_publish 总闸控制实际推送）` })
      setSelected([])
      invalidate()
    },
    onError: (e: Error) => toast({ title: '入队失败', description: e?.message, variant: 'destructive' }),
  })

  const data = list.data?.data
  const counts = data?.counts ?? {}
  const rows = useMemo(() => data?.items ?? [], [data])
  const total = list.data?.total ?? 0
  const cfg = config.data?.data
  const [cfgDraft, setCfgDraft] = useState<IntelConvertConfig | null>(null)
  const cfgDraftValue = cfgDraft ?? (cfg ? { ...cfg } : null)
  const cfgDirty = cfgDraftValue && cfg ? JSON.stringify(cfgDraftValue) !== JSON.stringify(cfg) : false

  const saveConfig = useMutation({
    mutationFn: (c: IntelConvertConfig) => intelConvertApi.saveConfig(c),
    onSuccess: () => {
      toast({ title: '转换配置已保存' })
      setCfgDraft(null)
      queryClient.invalidateQueries({ queryKey: ['intel-convert-config'] })
    },
    onError: (e: Error) => toast({ title: '保存失败', description: e?.message, variant: 'destructive' }),
  })

  const selectedIds = useMemo(() => selected.map(Number), [selected])
  const selectedRows = useMemo(() => rows.filter((r) => selected.includes(r.id)), [rows, selected])

  const doImport = async () => {
    const ok = await confirm({
      title: `确认入库 ${selectedIds.length} 条？`,
      description: '入库后模板进入扫描链（origin=intel）；AI 生成物带 ai-generated 标识且默认不自称 verified。',
      confirmText: '入库',
    })
    if (ok) importPending.mutate(selectedIds)
  }

  const columns: TableProps<IntelConvertRow>['columns'] = useMemo(
    () => [
      {
        title: '实体',
        dataIndex: 'vpid',
        key: 'vpid',
        render: (v: string, r: IntelConvertRow) => (
          <div className="min-w-0">
            <div className="truncate font-mono text-[13px]">{v || '—'}</div>
            {r.cve && <div className="truncate text-xs text-muted-foreground">{r.cve}</div>}
          </div>
        ),
      },
      {
        title: '处置',
        dataIndex: 'disposition',
        key: 'disposition',
        width: 90,
        render: (v: string) =>
          v === 'convert' ? <Tag color="blue">转模板</Tag> : <Tag color="purple">归档</Tag>,
      },
      { title: '载体', dataIndex: 'source_kind', key: 'source_kind', width: 100, render: (v: string) => <span className="font-mono text-xs">{v}</span> },
      { title: '危害', dataIndex: 'severity', key: 'severity', width: 80, render: (v: string) => <Tag>{v || '—'}</Tag> },
      { title: '成熟度', dataIndex: 'maturity_at_convert', key: 'maturity_at_convert', width: 80, render: (v: string) => <Tag>{v || '—'}</Tag> },
      {
        title: '状态',
        dataIndex: 'status',
        key: 'status',
        width: 100,
        render: (v: IntelConvertStatus, r: IntelConvertRow) => {
          const m = statusMeta[v] ?? { label: v, tag: 'default' }
          const ai = r.draft_content ? (
            <Tooltip title="AI（LLM）生成草稿，确认入库直接采用；能否打由验证链说了算">
              <Bot className="ml-1 inline h-3.5 w-3.5 align-[-2px] text-sky-500" />
            </Tooltip>
          ) : null
          return (
            <span>
              <Tag color={m.tag}>{m.label}</Tag>
              {v === 'pending_review' && ai}
            </span>
          )
        },
      },
      { title: '模板 ID', dataIndex: 'template_id', key: 'template_id', render: (v: string) => <span className="break-all font-mono text-xs">{v || '—'}</span> },
      { title: '错误', dataIndex: 'error', key: 'error', render: (v: string) => (v ? <span className="break-all text-xs text-rose-500">{v}</span> : '—'), width: 160 },
      { title: '更新时间', dataIndex: 'updated_at', key: 'updated_at', width: 120, render: (v: string) => <span className="text-xs text-muted-foreground">{formatDate(v)}</span> },
    ],
    []
  )

  const pills: ['' | IntelConvertStatus, string, number][] = [
    ['', '全部', total],
    ['candidate', '候选', counts.candidate ?? 0],
    ['pending_review', '待审', counts.pending_review ?? 0],
    ['imported', '已入库', counts.imported ?? 0],
    ['archived', '已归档', counts.archived ?? 0],
    ['published', '已发布', counts.published ?? 0],
    ['failed', '失败', counts.failed ?? 0],
  ]

  const canImport = selectedRows.some((r) => r.status === 'pending_review')
  const canPublish = selectedRows.some((r) => r.status === 'archived')

  return (
    <div className="space-y-5">
      <StatsCardGrid
        loading={list.isLoading}
        items={[
          { label: '候选', value: counts.candidate ?? 0, tone: 'text-sky-600' },
          { label: '待审', value: counts.pending_review ?? 0, tone: 'text-amber-600' },
          { label: '已入库', value: counts.imported ?? 0, tone: 'text-emerald-600' },
          { label: '已归档', value: counts.archived ?? 0, tone: 'text-indigo-600' },
          { label: '已发布', value: counts.published ?? 0, tone: 'text-emerald-600' },
        ]}
      />

      <div className="rounded-md border bg-muted/20 p-4">
        <div className="flex items-start gap-2">
          <Bot className="mt-0.5 h-4 w-4 shrink-0 text-sky-500" />
          <div className="text-sm text-muted-foreground">
            情报载体（T2+）分级处置：<b>高危好利用</b>（危害等级达标 ∧ 载体可直接驱动利用）转成
            neutron 模板——T3+/T4 自动入库进扫描链，T2 待审；<b>其余</b>原文归档到模板仓
            <code className="font-mono"> archive/</code> 目录（不进扫描链）。脚本类载体由
            <b> AI（LLM）读语义生成模板</b>，产物带 <code className="font-mono">ai-generated</code> 标识、
            不自称 verified——能不能打由验证链说了算。总开关默认关闭，发布另受
            <code className="font-mono"> poc_publish.enabled</code> 总闸控制。
            当前开关：<b>{cfg?.enabled ? '已开启' : '关闭'}</b>，AI 转换：
            <b>{cfg?.ai_enabled ? '开' : '关'}</b>。
          </div>
        </div>
        {cfgDraftValue && (
          <div className="mt-3 grid gap-2 border-t pt-3 text-sm md:grid-cols-2">
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                aria-label="自动转换总开关"
                checked={cfgDraftValue.enabled}
                onChange={(e) => setCfgDraft({ ...cfgDraftValue, enabled: e.target.checked })}
              />
              自动转换总开关（危险能力，默认关；开启写审计）
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                aria-label="AI 转换开关"
                checked={cfgDraftValue.ai_enabled}
                onChange={(e) => setCfgDraft({ ...cfgDraftValue, ai_enabled: e.target.checked })}
              />
              script 载体走 AI（LLM）转模板
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                aria-label="只转好利用载体"
                checked={cfgDraftValue.exploitable_only}
                onChange={(e) => setCfgDraft({ ...cfgDraftValue, exploitable_only: e.target.checked })}
              />
              只转好利用载体（关掉则中低危也转模板）
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                aria-label="T4 自动发布"
                checked={cfgDraftValue.auto_publish_t4}
                onChange={(e) => setCfgDraft({ ...cfgDraftValue, auto_publish_t4: e.target.checked })}
              />
              T4 实体产物自动入发布队列
            </label>
            <label className="flex items-center gap-2 md:col-span-2">
              危害等级（逗号分隔，仅这些等级转模板；其余归档）：
              <input
                className="w-64 rounded border px-2 py-1 font-mono text-xs"
                aria-label="转模板危害等级"
                value={cfgDraftValue.severities.join(',')}
                onChange={(e) =>
                  setCfgDraft({
                    ...cfgDraftValue,
                    severities: e.target.value.split(',').map((x) => x.trim()).filter(Boolean),
                  })
                }
              />
            </label>
            <div className="md:col-span-2">
              <Button
                size="small"
                type="primary"
                disabled={!cfgDirty || saveConfig.isPending}
                loading={saveConfig.isPending}
                onClick={async () => {
                  if (!cfgDraftValue) return
                  if (cfgDraftValue.enabled && !(await confirm({ title: '开启自动转换？', description: '开启后每轮归并/信号收尾都会按条件自动转换情报载体，T3+ 产物自动进扫描链（POC 库）。', confirmText: '开启' }))) return
                  saveConfig.mutate(cfgDraftValue)
                }}
              >
                保存转换配置
              </Button>
            </div>
          </div>
        )}
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button
            size="small"
            type="primary"
            icon={<Play className="h-3.5 w-3.5" />}
            loading={runRound.isPending}
            onClick={() => runRound.mutate()}
          >
            执行一轮转换
          </Button>
          <Button
            size="small"
            icon={<CheckCircle2 className="h-3.5 w-3.5" />}
            disabled={!canImport || importPending.isPending}
            loading={importPending.isPending}
            onClick={doImport}
          >
            确认入库{selected.length > 0 ? ` ${selected.length} 条` : ''}
          </Button>
          <Button
            size="small"
            icon={<Send className="h-3.5 w-3.5" />}
            disabled={!canPublish || publishArchive.isPending}
            loading={publishArchive.isPending}
            onClick={() => publishArchive.mutate(selectedIds)}
          >
            归档发布{selected.length > 0 ? ` ${selected.length} 条` : ''}
          </Button>
          <Button
            size="small"
            danger
            icon={<XCircle className="h-3.5 w-3.5" />}
            disabled={selected.length === 0 || skip.isPending}
            loading={skip.isPending}
            onClick={() => skip.mutate(selectedIds)}
          >
            跳过{selected.length > 0 ? ` ${selected.length} 条` : ''}
          </Button>
          <Popconfirm
            title="重跑一轮转换？"
            description="扫描 T2+ 载体并按当前配置分级处置；已处置行不受影响。"
            onConfirm={() => runRound.mutate()}
          >
            <Button size="small" icon={<RefreshCw className="h-3.5 w-3.5" />}>
              重扫
            </Button>
          </Popconfirm>
        </div>
      </div>

      {config.data && !cfg?.enabled && (
        <Alert
          type="info"
          showIcon
          message="自动转换开关未开启（发布配置页）：页面可看可手动处置，但不会自动跑。"
        />
      )}

      {list.isError && <ErrorPanel error={list.error} onRetry={() => list.refetch()} />}

      <div className="flex flex-wrap items-center gap-2">
        {pills.map(([v, label, n]) => (
          <button
            key={v || 'all'}
            className={
              'rounded-full border px-3 py-1 text-sm ' +
              (status === v ? 'border-primary bg-primary/10 text-primary' : 'text-muted-foreground hover:bg-muted')
            }
            onClick={() => {
              setStatus(v)
              setPage(1)
              setSelected([])
            }}
          >
            {label}
            {n > 0 ? ` ${n}` : ''}
          </button>
        ))}
        <span className="ml-auto text-sm text-muted-foreground">共 {total} 条</span>
      </div>

      <div className="rounded-md border">
        <Table<IntelConvertRow>
          columns={columns}
          dataSource={rows}
          rowKey="id"
          loading={list.isLoading}
          size="small"
          rowSelection={{
            selectedRowKeys: selected,
            onChange: setSelected,
            getCheckboxProps: (r) => ({ disabled: r.status === 'published' }),
          }}
          locale={{
            emptyText: (
              <EmptyState
                title="还没有候选。开启转换开关后执行一轮，T2+ 情报载体就会按配置分级处置。"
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
    </div>
  )
}

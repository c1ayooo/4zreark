import { useEffect, useMemo, useState } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Fingerprint, Lightbulb, Pencil, Plus, RefreshCw, Trash2, Upload } from 'lucide-react'
import { Button, Input, Modal, Segmented, Select, Switch, Table, Tag } from 'antd'
import type { TableProps } from 'antd'

import { fpApi, fpCandidateApi, type FpCandidate, type FpRule } from '@/api/fingerprints'
import { publishApi, type FpPublishLogEntry } from '@/api/publish'
import { useConfirm } from '@/components/common/confirm-provider'
import ErrorPanel from '@/components/common/ErrorPanel'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { useToast } from '@/components/ui/use-toast'
import { formatDate } from '@/lib/utils'
import { useAuthStore } from '@/store/auth'
import { StatsCardGrid } from '@/components/common/StatsCardGrid'

const PAGE_SIZE = 50

type FormState = {
  name: string
  category: string
  version: string
  enabled: boolean
  expression: string
  condition: string
}

const emptyForm: FormState = {
  name: '',
  category: 'other',
  version: '',
  enabled: true,
  expression: '',
  condition: '',
}

export default function FingerprintsPage() {
  const confirm = useConfirm()
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const isAdmin = useAuthStore((s) => s.user?.role === 'admin')

  const [q, setQ] = useState('')
  const debouncedQ = useDebouncedValue(q)
  useEffect(() => { setPage(1) }, [debouncedQ])
  const [category, setCategory] = useState('')
  const [source, setSource] = useState('')
  const [enabled, setEnabled] = useState('')
  const [page, setPage] = useState(1)

  const [open, setOpen] = useState(false)
  const [editing, setEditing] = useState<FpRule | null>(null)
  const [form, setForm] = useState<FormState>(emptyForm)

  // 候选待审视图（被动学习最小闭环）：pending 列表 + 确认（可改名）/ 驳回
  const [view, setView] = useState<'rules' | 'candidates'>('rules')
  const [candPage, setCandPage] = useState(1)
  const [confirming, setConfirming] = useState<FpCandidate | null>(null)
  const [confirmName, setConfirmName] = useState('')

  const list = useQuery({
    queryKey: ['fingerprints', debouncedQ, category, source, enabled, page],
    // 切筛选/翻页时保留上一份数据渲染，列表不塌陷（消除点击闪烁）
    placeholderData: keepPreviousData,
    queryFn: () =>
      fpApi.list({
        q: q || undefined,
        category: category || undefined,
        source: source || undefined,
        enabled: enabled || undefined,
        page,
        page_size: PAGE_SIZE,
      }),
  })
  const sources = useQuery({ queryKey: ['fingerprint-sources'], queryFn: () => fpApi.sources() })

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['fingerprints'] })
    queryClient.invalidateQueries({ queryKey: ['fingerprint-sources'] })
  }

  const save = useMutation({
    mutationFn: () => {
      let condition: Record<string, unknown> | null = null
      if (form.condition.trim()) {
        try {
          condition = JSON.parse(form.condition)
        } catch {
          throw new Error('条件树不是合法 JSON')
        }
      }
      if (!form.expression.trim() && !condition) {
        throw new Error('表达式与条件树至少填一个')
      }
      return fpApi.upsert({
        name: form.name.trim(),
        category: form.category.trim(),
        version: form.version.trim() || undefined,
        enabled: form.enabled,
        expression: form.expression.trim() || undefined,
        condition_tree: condition,
      })
    },
    onSuccess: () => {
      toast({ title: editing ? '规则已更新' : '规则已创建' })
      setOpen(false)
      invalidate()
    },
    onError: (e: any) =>
      toast({ title: '保存失败', description: e?.message, variant: 'destructive' }),
  })

  const toggle = useMutation({
    mutationFn: ({ rule, next }: { rule: FpRule; next: boolean }) =>
      fpApi.toggle(rule.name, next),
    onSuccess: () => invalidate(),
    onError: (e: any) =>
      toast({ title: '启停失败', description: e?.message, variant: 'destructive' }),
  })

  const remove = useMutation({
    mutationFn: (name: string) => fpApi.remove(name),
    onSuccess: () => {
      toast({ title: '规则已删除' })
      invalidate()
    },
    onError: (e: any) =>
      toast({ title: '删除失败', description: e?.message, variant: 'destructive' }),
  })

  const sync = useMutation({
    mutationFn: () => fpApi.sync(),
    onSuccess: () => {
      toast({ title: '内置规则已同步' })
      invalidate()
    },
    onError: (e: any) =>
      toast({ title: '同步失败', description: e?.message, variant: 'destructive' }),
  })

  const candidates = useQuery({
    queryKey: ['fingerprint-candidates', candPage],
    queryFn: () => fpCandidateApi.list({ status: 'pending', page: candPage, page_size: 20 }),
    enabled: view === 'candidates',
  })
  const invalidateCandidates = () =>
    queryClient.invalidateQueries({ queryKey: ['fingerprint-candidates'] })

  const runCandidates = useMutation({
    mutationFn: () => fpCandidateApi.run(),
    onSuccess: (res) => {
      toast({
        title: `候选分析完成：扫描簇 ${res.data?.scanned ?? 0}，新增候选 ${res.data?.created ?? 0}`,
      })
      invalidateCandidates()
    },
    onError: (e: any) =>
      toast({ title: '候选分析失败', description: e?.message, variant: 'destructive' }),
  })

  const confirmCand = useMutation({
    mutationFn: () => fpCandidateApi.confirm(confirming!.id, confirmName.trim() || undefined),
    onSuccess: () => {
      toast({ title: '已确认为 learned 规则，立即参与匹配' })
      setConfirming(null)
      setConfirmName('')
      invalidateCandidates()
    },
    onError: (e: any) =>
      toast({ title: '确认失败', description: e?.message, variant: 'destructive' }),
  })

  const rejectCand = useMutation({
    mutationFn: (id: number) => fpCandidateApi.reject(id),
    onSuccess: () => {
      toast({ title: '已驳回，该候选不再复现' })
      invalidateCandidates()
    },
    onError: (e: any) =>
      toast({ title: '驳回失败', description: e?.message, variant: 'destructive' }),
  })

  const openCreate = () => {
    setEditing(null)
    setForm(emptyForm)
    setOpen(true)
  }
  const openEdit = (r: FpRule) => {
    setEditing(r)
    setForm({
      name: r.name,
      category: r.category,
      version: r.version,
      enabled: r.enabled,
      expression: r.expression ?? '',
      condition: r.condition_tree ? JSON.stringify(r.condition_tree, null, 2) : '',
    })
    setOpen(true)
  }

  const items = list.data?.data ?? []
  const total = list.data?.total ?? 0
  const counts = sources.data?.data?.counts ?? {}

  // 指纹反哺发布（learned → 模板仓 fingers/）：手动触发 + 状态徽标。
  // 令牌未配置（发布配置 token_set=false）时按钮置灰，去情报模块设置里配。
  const pubConfig = useQuery({ queryKey: ['publish-config'], queryFn: () => publishApi.config() })
  const pubLogs = useQuery({ queryKey: ['fingerprint-publish-log'], queryFn: () => publishApi.log(100) })
  const pubStatus = useMemo(() => {
    const m = new Map<string, FpPublishLogEntry>()
    for (const e of pubLogs.data?.data?.items ?? []) if (!m.has(e.rule_name)) m.set(e.rule_name, e)
    return m
  }, [pubLogs.data])
  const invalidatePub = () => queryClient.invalidateQueries({ queryKey: ['fingerprint-publish-log'] })

  const doPublish = useMutation({
    mutationFn: (name: string) => publishApi.publishRule(name),
    onSuccess: () => {
      toast({ title: '已入队发布，完成后状态徽标会更新' })
      invalidatePub()
    },
    onError: (e: any) =>
      toast({ title: '发布入队失败', description: e?.message, variant: 'destructive' }),
  })

  const publishBadge = (name: string) => {
    const e = pubStatus.get(name)
    if (!e) return null
    if (e.status === 'published')
      return <Tag color="green">已发布 {(e.commit || '').slice(0, 7)}</Tag>
    if (e.status === 'failed')
      return <Tag color="red">失败</Tag>
    if (e.status === 'queued')
      return <Tag color="blue">排队中</Tag>
    return <Tag>已跳过</Tag>
  }

  const shape = (r: FpRule) => {
    if (r.expression) return '表达式'
    if (r.condition_tree) return '条件树'
    if (r.rules && r.rules.length > 0) return '扁平规则'
    return '—'
  }

  const columns: TableProps<FpRule>['columns'] = [
    {
      title: '规则名',
      dataIndex: 'name',
      key: 'name',
      ellipsis: true,
      render: (v: string) => <span className="font-mono text-xs">{v}</span>,
    },
    {
      title: '分类',
      dataIndex: 'category',
      key: 'category',
      width: 130,
      render: (v: string) => <span className="text-sm">{v || '—'}</span>,
    },
    {
      title: '来源',
      dataIndex: 'source',
      key: 'source',
      width: 120,
      render: (v: string, r) => (
        <span className="flex items-center gap-1">
          <Tag>{v || '—'}</Tag>
          {v === 'learned' && publishBadge(r.name)}
        </span>
      ),
    },
    {
      title: '形态',
      key: 'shape',
      width: 100,
      render: (_, r) => <span className="text-xs text-muted-foreground">{shape(r)}</span>,
    },
    {
      title: '启用',
      dataIndex: 'enabled',
      key: 'enabled',
      width: 80,
      render: (v: boolean, r) => (
        <Switch
          checked={v}
          disabled={!isAdmin || toggle.isPending}
          onChange={(next) => toggle.mutate({ rule: r, next })}
        />
      ),
    },
    {
      title: '更新时间',
      dataIndex: 'updated_at',
      key: 'updated_at',
      width: 150,
      render: (v: string) => (
        <span className="text-xs text-muted-foreground">{formatDate(v)}</span>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 100,
      render: (_, r) => (
        <div className="flex items-center gap-1">
          {r.source === 'learned' && isAdmin && (
            <span title={pubConfig.data?.data?.token_set ? '发布到模板仓 fingers/' : '先在情报模块设置里配置发布令牌'}>
              <Button
                type="text"
                size="small"
                title="发布到模板仓"
                disabled={!pubConfig.data?.data?.token_set}
                onClick={async () => {
                  const ok = await confirm({
                    title: `发布「${r.name}」到模板仓？`,
                    description:
                      '该规则将公开提交到 4zrecon-template 的 fingers/ 目录，随模板仓同步对所有部署生效。操作会写入审计日志。',
                    confirmText: '发布',
                  })
                  if (ok) doPublish.mutate(r.name)
                }}
              >
                <Upload className="h-4 w-4" />
              </Button>
            </span>
          )}
          <Button
            type="text"
            size="small"
            title="编辑"
            onClick={() => openEdit(r)}
            icon={<Pencil className="h-4 w-4" />}
          />
          {isAdmin && (
            <Button
              type="text"
              size="small"
              danger
              title="删除"
              icon={<Trash2 className="h-4 w-4" />}
              onClick={async () => {
                if (await confirm(`删除规则「${r.name}」？`)) remove.mutate(r.name)
              }}
            />
          )}
        </div>
      ),
    },
  ]

  // 候选待审列：只有 pending 行进入列表（confirmed / rejected 在规则库或已消失）
  const candItems = candidates.data?.data ?? []
  const candTotal = candidates.data?.total ?? 0

  const candColumns: TableProps<FpCandidate>['columns'] = [
    {
      title: '名称建议',
      dataIndex: 'suggested_name',
      key: 'suggested_name',
      ellipsis: true,
      render: (v: string) =>
        v ? (
          <span className="font-medium">{v}</span>
        ) : (
          <span className="text-muted-foreground">未识别（确认时需填写）</span>
        ),
    },
    {
      title: '表达式',
      dataIndex: 'dsl_expr',
      key: 'dsl_expr',
      ellipsis: true,
      render: (v: string) => <span className="font-mono text-xs">{v}</span>,
    },
    {
      title: '站点数',
      key: 'site_count',
      width: 150,
      render: (_, c) => (
        <span className="font-mono text-sm tabular-nums">
          {c.site_count}
          <span className="ml-1 text-xs text-muted-foreground">未命中 {c.site_count - c.hit_site_count}</span>
        </span>
      ),
    },
    {
      title: '样例站点',
      key: 'samples',
      ellipsis: true,
      render: (_, c) => (
        <span className="text-xs text-muted-foreground">
          {c.sample_sites.map((s) => s.host).join('、') || '—'}
        </span>
      ),
    },
    {
      title: '发现时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 160,
      render: (v: string) => <span className="text-xs text-muted-foreground">{formatDate(v)}</span>,
    },
    {
      title: '操作',
      key: 'actions',
      width: 160,
      render: (_, c) =>
        isAdmin ? (
          <div className="flex gap-1">
            <Button
              size="small"
              type="primary"
              onClick={() => {
                setConfirming(c)
                setConfirmName(c.suggested_name)
              }}
            >
              确认
            </Button>
            <Button size="small" danger onClick={() => rejectCand.mutate(c.id)}>
              驳回
            </Button>
          </div>
        ) : (
          <span className="text-xs text-muted-foreground">—</span>
        ),
    },
  ]

  return (
    <div className="space-y-5 p-6">
      <StatsCardGrid
        loading={list.isLoading}
        items={[
          { label: '规则总数', value: list.data?.data?.length ?? 0, tone: 'text-sky-600' },
          { label: '启用', value: list.data?.data?.filter((r: any) => r.enabled !== false).length ?? 0, tone: 'text-emerald-600' },
          { label: '来源数', value: new Set((list.data?.data ?? []).map((r: any) => r.source)).size, tone: 'text-indigo-600' },
        ]}
      />
      {/* 工作区页内页签：配置工作区（指纹库 / 字典 / 数据源） */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-semibold">
            <Fingerprint className="h-6 w-6" /> 指纹库
          </h1>
          <p className="text-sm text-muted-foreground">
            reconkit 表达式与条件树规则共用一张表；改规则会立即失效扫描缓存
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Segmented
            value={view}
            onChange={(v) => setView(v as 'rules' | 'candidates')}
            options={[
              { value: 'rules', label: '指纹规则' },
              { value: 'candidates', label: '候选待审' },
            ]}
          />
          {Object.entries(counts).map(([src, n]) => (
            <Tag key={src}>
              {src} {n}
            </Tag>
          ))}
          <Button onClick={() => list.refetch()}>
            <RefreshCw className="mr-2 h-4 w-4" /> 刷新
          </Button>
          {isAdmin && (
            <Button onClick={() => sync.mutate()} disabled={sync.isPending}>
              {sync.isPending ? '同步中…' : '同步内置规则'}
            </Button>
          )}
          {isAdmin && view === 'rules' && (
            <Button type="primary" onClick={openCreate}>
              <Plus className="mr-2 h-4 w-4" /> 新建规则
            </Button>
          )}
        </div>
      </div>

      {view === 'rules' && (
        <>
      <div className="flex flex-wrap items-center gap-2">
        <Input
          className="w-64"
          placeholder="搜索规则名"
          value={q}
          onChange={(e) => {
            setQ(e.target.value)
            setPage(1)
          }}
        />
        <Input
          className="w-40"
          placeholder="分类"
          value={category}
          onChange={(e) => {
            setCategory(e.target.value)
            setPage(1)
          }}
        />
        <Select
          className="w-40"
          value={source || 'all'}
          onChange={(v) => {
            setSource(v === 'all' ? '' : v)
            setPage(1)
          }}
          options={[
            { value: 'all', label: '全部来源' },
            { value: 'fingers', label: 'fingers' },
            { value: 'fingers-template', label: 'fingers-template' },
            { value: 'seed', label: 'seed' },
            { value: 'governance', label: 'governance' },
            { value: 'intel', label: 'intel' },
            { value: 'custom', label: 'custom' },
            { value: 'learned', label: 'learned' },
          ]}
        />
        <Select
          className="w-32"
          value={enabled || 'all'}
          onChange={(v) => {
            setEnabled(v === 'all' ? '' : v)
            setPage(1)
          }}
          options={[
            { value: 'all', label: '启用态' },
            { value: '1', label: '已启用' },
            { value: '0', label: '已停用' },
          ]}
        />
        <span className="ml-auto text-sm text-muted-foreground">{total} 条</span>
      </div>

      <div className="overflow-hidden rounded-md border">
        {list.isError && <ErrorPanel error={list.error} onRetry={() => list.refetch()} />}
        <Table<FpRule>
          columns={columns}
          dataSource={items}
          rowKey={(r) => r.id || r.name}
          loading={list.isLoading}
          locale={{
            emptyText: (
              <div className="py-8 text-center text-muted-foreground">没有匹配的规则</div>
            ),
          }}
          pagination={{
            current: page,
            pageSize: PAGE_SIZE,
            total,
            showQuickJumper: true,
            // page_size 固定 50、无独立 pageSize 状态，不展示切换器
            showSizeChanger: false,
            hideOnSinglePage: true,
            onChange: (p) => setPage(p),
          }}
        />
      </div>
        </>
      )}

      {view === 'candidates' && (
        <div className="space-y-3">
          <p className="text-sm text-muted-foreground">
            从已采集的站点图标（icon_mmh3）聚出的未识别应用簇——同图标基本是同一应用。
            确认后生成来源为 <code>learned</code> 的规则并立即参与匹配；驳回后不再复现。
            平台每 6 小时自动分析一轮，也可手动触发。
          </p>
          <div className="flex items-center gap-2">
            {isAdmin && (
              <Button onClick={() => runCandidates.mutate()} disabled={runCandidates.isPending}>
                <Lightbulb className="mr-2 h-4 w-4" />
                {runCandidates.isPending ? '分析中…' : '立即分析'}
              </Button>
            )}
            <span className="ml-auto text-sm text-muted-foreground">{candTotal} 条待审</span>
          </div>
          <div className="overflow-hidden rounded-md border">
            <Table<FpCandidate>
              columns={candColumns}
              dataSource={candItems}
              rowKey="id"
              loading={candidates.isLoading}
              locale={{
                emptyText: (
                  <div className="py-8 text-center text-muted-foreground">
                    暂无待审候选：跑几轮采集后再分析
                  </div>
                ),
              }}
              pagination={{
                current: candPage,
                pageSize: 20,
                total: candTotal,
                showSizeChanger: false,
                hideOnSinglePage: true,
                onChange: (p) => setCandPage(p),
              }}
            />
          </div>
        </div>
      )}

      <Modal
        open={!!confirming}
        onCancel={() => setConfirming(null)}
        width={640}
        title={`确认指纹候选 · ${confirming?.feature_key ?? ''}`}
        footer={
          <div className="flex justify-end gap-2">
            <Button onClick={() => setConfirming(null)}>取消</Button>
            <Button
              type="primary"
              onClick={() => confirmCand.mutate()}
              disabled={confirmCand.isPending || !confirmName.trim()}
            >
              {confirmCand.isPending ? '确认中…' : '确认为规则'}
            </Button>
          </div>
        }
      >
        <div className="space-y-3">
          <div className="space-y-1">
            <label className="text-sm font-medium">规则名（唯一，来源 learned）</label>
            <Input
              value={confirmName}
              placeholder="从样例标题提取，可修改"
              onChange={(e) => setConfirmName(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <label className="text-sm font-medium">表达式</label>
            <p className="rounded-md border bg-muted/40 px-3 py-2 font-mono text-xs">
              {confirming?.dsl_expr}
            </p>
          </div>
          <div className="space-y-1">
            <label className="text-sm font-medium">
              样例站点（{confirming?.site_count ?? 0} 个站点，其中 {confirming?.hit_site_count ?? 0} 个已有指纹命中）
            </label>
            <ul className="space-y-1 rounded-md border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
              {(confirming?.sample_sites ?? []).map((s) => (
                <li key={s.id} className="truncate">
                  {s.host}
                  {s.title ? ` · ${s.title}` : ''}
                </li>
              ))}
            </ul>
          </div>
        </div>
      </Modal>

      <Modal
        open={open}
        onCancel={() => setOpen(false)}
        width={768}
        title={editing ? `编辑规则 · ${editing.name}` : '新建指纹规则'}
        footer={
          <div className="flex justify-end gap-2">
            <Button onClick={() => setOpen(false)}>取消</Button>
            <Button
              type="primary"
              onClick={() => save.mutate()}
              disabled={save.isPending || !form.name.trim()}
            >
              {save.isPending ? '保存中…' : '保存'}
            </Button>
          </div>
        }
      >
        <div className="space-y-3">
          <p className="text-sm text-muted-foreground">
            表达式使用 reconkit 语法：<code>body="word"</code>、
            <code>header="server"="nginx"</code>、<code>status==200</code>，支持
            <code>&amp;&amp; || !</code> 与括号。条件树为 JSON，二选一。
          </p>

          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <label className="text-sm font-medium">规则名（唯一）</label>
              <Input
                value={form.name}
                disabled={!!editing}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
              />
            </div>
            <div className="space-y-1">
              <label className="text-sm font-medium">分类</label>
              <Input
                value={form.category}
                placeholder="cms / framework / server ..."
                onChange={(e) => setForm({ ...form, category: e.target.value })}
              />
            </div>
            <div className="space-y-1">
              <label className="text-sm font-medium">版本（可选）</label>
              <Input
                value={form.version}
                onChange={(e) => setForm({ ...form, version: e.target.value })}
              />
            </div>
            <label className="flex items-end gap-2 pb-2 text-sm">
              <Switch
                checked={form.enabled}
                onChange={(v) => setForm({ ...form, enabled: v })}
              />
              启用
            </label>
          </div>

          <div className="space-y-1">
            <label className="text-sm font-medium">表达式（reconkit）</label>
            <Input.TextArea
              className="font-mono text-sm"
              rows={4}
              placeholder={'header="server"="nginx" && body="word"'}
              value={form.expression}
              onChange={(e) => setForm({ ...form, expression: e.target.value })}
            />
          </div>

          <div className="space-y-1">
            <label className="text-sm font-medium">条件树 JSON（可选）</label>
            <Input.TextArea
              className="font-mono text-xs"
              rows={6}
              placeholder={'{\n  "and": [\n    {"type": "body", "op": "contains", "value": "word"}\n  ]\n}'}
              value={form.condition}
              onChange={(e) => setForm({ ...form, condition: e.target.value })}
            />
          </div>

          {editing && (editing.rules?.length ?? 0) > 0 && (
            <div className="rounded-md border bg-muted/30 p-3 text-xs text-muted-foreground">
              该规则原有 {editing.rules?.length} 条扁平匹配项；保存时会以当前表达式/条件树为准。
            </div>
          )}
        </div>
      </Modal>
    </div>
  )
}

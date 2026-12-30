import { useMemo, useState } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Lightbulb, Upload } from 'lucide-react'
import { Button, Input, Modal, Switch, Table, Tag } from 'antd'
import type { TableProps } from 'antd'

import { fpApi, fpCandidateApi, type FpCandidate, type FpRule } from '@/api/fingerprints'
import { publishApi, type FpPublishLogEntry } from '@/api/publish'
import { useConfirm } from '@/components/common/confirm-provider'
import ErrorPanel from '@/components/common/ErrorPanel'
import { useToast } from '@/components/ui/use-toast'
import { formatDate } from '@/lib/utils'
import { useAuthStore } from '@/store/auth'
import { StatsCardGrid } from '@/components/common/StatsCardGrid'

// 指纹反哺页（模板工坊，2026-12-30 自指纹库页平移）：被动学习闭环的审批与发布面——
// icon_mmh3 聚出的未识别簇 → 人工确认成 learned 规则（立即参与匹配）→ 手动发布回灌
// 模板仓 fingers/http/<分类>.yaml。规则库的浏览/编辑/新建/同步仍在指纹库页。

export default function FingerprintPublishPage() {
  const confirm = useConfirm()
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const isAdmin = useAuthStore((s) => s.user?.role === 'admin')

  const [page, setPage] = useState(1)
  const [candPage, setCandPage] = useState(1)
  const [confirming, setConfirming] = useState<FpCandidate | null>(null)
  const [confirmName, setConfirmName] = useState('')

  const learned = useQuery({
    queryKey: ['fingerprints', 'learned', page],
    placeholderData: keepPreviousData,
    queryFn: () => fpApi.list({ source: 'learned', page, page_size: 50 }),
  })

  const toggle = useMutation({
    mutationFn: ({ rule, next }: { rule: FpRule; next: boolean }) =>
      fpApi.toggle(rule.name, next),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['fingerprints'] }),
    onError: (e: any) =>
      toast({ title: '启停失败', description: e?.message, variant: 'destructive' }),
  })

  // 候选待审
  const candidates = useQuery({
    queryKey: ['fingerprint-candidates', candPage],
    queryFn: () => fpCandidateApi.list({ status: 'pending', page: candPage, page_size: 20 }),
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
      queryClient.invalidateQueries({ queryKey: ['fingerprints'] })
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

  // 反哺发布（learned → 模板仓 fingers/）：手动触发 + 状态徽标 + 发布日志。
  // 令牌未配置（token_set=false）时按钮置灰，去「发布配置」页签配。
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

  const items = learned.data?.data ?? []
  const total = learned.data?.total ?? 0

  const learnedColumns: TableProps<FpRule>['columns'] = [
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
      title: '发布状态',
      key: 'publish',
      width: 180,
      render: (_, r) => <span className="flex items-center gap-1">{publishBadge(r.name) ?? <Tag>未发布</Tag>}</span>,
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
      width: 90,
      render: (_, r) =>
        isAdmin ? (
          <span title={pubConfig.data?.data?.token_set ? '发布到模板仓 fingers/' : '先在「发布配置」页签配置发布令牌'}>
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
        ) : (
          <span className="text-xs text-muted-foreground">—</span>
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

  const pubItems = pubLogs.data?.data?.items ?? []
  const pubPublished = pubItems.filter((e) => e.status === 'published').length
  const pubFailed = pubItems.filter((e) => e.status === 'failed').length

  return (
    <div className="space-y-5">
      <StatsCardGrid
        loading={candidates.isLoading || learned.isLoading}
        items={[
          { label: '候选待审', value: candTotal, tone: 'text-amber-600' },
          { label: 'learned 规则', value: total, tone: 'text-sky-600' },
          { label: '已发布', value: pubPublished, tone: 'text-emerald-600' },
          { label: '发布失败', value: pubFailed, tone: 'text-rose-600' },
        ]}
      />

      {/* 候选待审（学习入口） */}
      <section className="space-y-3">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold">候选待审</h2>
            <p className="text-sm text-muted-foreground">
              从已采集的站点图标（icon_mmh3）聚出的未识别应用簇——同图标基本是同一应用。
              确认后生成来源为 <code>learned</code> 的规则并立即参与匹配；驳回后不再复现。
              平台每 6 小时自动分析一轮，也可手动触发。
            </p>
          </div>
          {isAdmin && (
            <Button onClick={() => runCandidates.mutate()} disabled={runCandidates.isPending}>
              <Lightbulb className="mr-2 h-4 w-4" />
              {runCandidates.isPending ? '分析中…' : '立即分析'}
            </Button>
          )}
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
      </section>

      {/* learned 规则与发布 */}
      <section className="space-y-3">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold">learned 规则</h2>
            <p className="text-sm text-muted-foreground">
              确认生成的规则，可一键发布回模板仓 fingers/http/&lt;分类&gt;.yaml；编辑与删除仍在指纹库页。
            </p>
          </div>
          <span className="text-sm text-muted-foreground">{total} 条</span>
        </div>
        <div className="overflow-hidden rounded-md border">
          {learned.isError && <ErrorPanel error={learned.error} onRetry={() => learned.refetch()} />}
          <Table<FpRule>
            columns={learnedColumns}
            dataSource={items}
            rowKey={(r) => r.id || r.name}
            loading={learned.isLoading}
            locale={{
              emptyText: (
                <div className="py-8 text-center text-muted-foreground">
                  还没有 learned 规则——确认上方候选后会出现在这里
                </div>
              ),
            }}
            pagination={{
              current: page,
              pageSize: 50,
              total,
              showSizeChanger: false,
              hideOnSinglePage: true,
              onChange: (p) => setPage(p),
            }}
          />
        </div>
      </section>

      {/* 指纹发布日志 */}
      <section className="space-y-3">
        <h2 className="text-base font-semibold">发布日志</h2>
        <div className="overflow-hidden rounded-md border">
          <Table<FpPublishLogEntry>
            rowKey="id"
            size="small"
            loading={pubLogs.isLoading}
            pagination={false}
            dataSource={pubItems.slice(0, 30)}
            locale={{ emptyText: <span className="text-xs text-muted-foreground">还没有发布记录。</span> }}
            columns={[
              { title: '时间', width: 150, render: (_: unknown, r: FpPublishLogEntry) => <span className="text-xs text-muted-foreground">{formatDate(r.created_at)}</span> },
              { title: '规则', dataIndex: 'rule_name', render: (v: string) => <span className="font-mono text-xs">{v}</span> },
              { title: '模板仓路径', dataIndex: 'path', render: (v: string) => <span className="break-all font-mono text-xs">{v || '—'}</span> },
              {
                title: '结果',
                dataIndex: 'status',
                width: 100,
                render: (v: string, r: FpPublishLogEntry) => {
                  const color = v === 'published' ? 'success' : v === 'queued' ? 'processing' : v === 'failed' ? 'error' : 'default'
                  const label = v === 'published' ? '已发布' : v === 'queued' ? '排队中' : v === 'failed' ? '失败' : '跳过'
                  return (
                    <span className="space-x-2">
                      <Tag color={color}>{label}</Tag>
                      {r.commit ? <span className="font-mono text-xs text-muted-foreground">{r.commit.slice(0, 8)}</span> : null}
                    </span>
                  )
                },
              },
              {
                title: '备注',
                render: (_: unknown, r: FpPublishLogEntry) => (
                  <span className="break-all text-xs text-muted-foreground">{r.error || '—'}</span>
                ),
              },
            ] as never}
          />
        </div>
      </section>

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
    </div>
  )
}

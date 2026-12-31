import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Button,
  Card,
  Descriptions,
  Form,
  Input,
  Modal,
  Select,
  Switch,
  Table,
  Tabs,
  Tag,
  Tooltip,
} from 'antd'
import type { ColumnsType } from 'antd/es/table'
import {
  CheckCircle2,
  Edit3,
  Eye,
  FlaskConical,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  Trash2,
  XCircle,
} from 'lucide-react'

import {
  sensitiveRulesApi,
  type SensitivePatternTestResult,
  type SensitiveResultBody,
  type SensitiveRule,
  type SensitiveRulePatch,
  type SensitiveRuleStats,
} from '@/api/sensitiveRules'
import { resultApi } from '@/api/results'
import { taskApi } from '@/api/tasks'
import { projectApi } from '@/api/projects'
import { useConfirm } from '@/components/common/confirm-provider'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { cn, formatDate } from '@/lib/utils'

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
const SEVERITY_COLOR: Record<string, string> = {
  critical: 'red',
  high: 'volcano',
  medium: 'orange',
  low: 'blue',
  info: 'default',
}
const SEVERITY_LABEL: Record<string, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
  info: '信息',
}

function severityTag(sev: string) {
  return (
    <Tag color={SEVERITY_COLOR[sev] || 'default'}>
      {SEVERITY_LABEL[sev] || sev || '—'}
    </Tag>
  )
}

export default function SensitiveRulesPage() {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()

  const [activeTab, setActiveTab] = useState<'rules' | 'stats'>('rules')

  // ---------- 规则管理 ----------
  const [search, setSearch] = useState('')
  const [enabledFilter, setEnabledFilter] = useState<string>('')
  const [editorOpen, setEditorOpen] = useState(false)
  const [editingRule, setEditingRule] = useState<SensitiveRule | null>(null)
  const [togglingId, setTogglingId] = useState<number | null>(null)

  const rules = useQuery({
    queryKey: ['sensitive-rules', search, enabledFilter],
    queryFn: () =>
      sensitiveRulesApi.list({
        search: search.trim() || undefined,
        enabled: enabledFilter === 'true' || enabledFilter === 'false' ? enabledFilter : undefined,
      }),
    enabled: activeTab === 'rules',
  })
  const ruleList = rules.data?.data?.items ?? []
  const builtinCount = ruleList.filter((r) => r.builtin).length
  const enabledCount = ruleList.filter((r) => r.enabled).length

  const refreshRules = useMutation({
    mutationFn: () => sensitiveRulesApi.refresh(),
    onSuccess: (res) => {
      toast({ title: '已刷新扫描器敏感规则', description: `当前生效规则 ${res.data?.active ?? 0} 条` })
      queryClient.invalidateQueries({ queryKey: ['sensitive-rules'] })
    },
    onError: (e) => toast({ title: getErrorMessage(e, '刷新规则失败'), variant: 'destructive' }),
  })

  const toggleMutation = useMutation({
    mutationFn: (payload: { id: number; enabled: boolean }) =>
      sensitiveRulesApi.toggle(payload.id, payload.enabled),
    onMutate: ({ id }) => setTogglingId(id),
    onSuccess: (_, vars) => {
      toast({ title: vars.enabled ? '规则已启用' : '规则已停用' })
      queryClient.invalidateQueries({ queryKey: ['sensitive-rules'] })
    },
    onError: (e) => toast({ title: getErrorMessage(e, '切换规则状态失败'), variant: 'destructive' }),
    onSettled: () => setTogglingId(null),
  })

  const deleteMutation = useMutation({
    mutationFn: (id: number) => sensitiveRulesApi.remove(id),
    onSuccess: () => {
      toast({ title: '规则已删除' })
      queryClient.invalidateQueries({ queryKey: ['sensitive-rules'] })
    },
    onError: (e) => toast({ title: getErrorMessage(e, '删除规则失败'), variant: 'destructive' }),
  })

  const handleDelete = async (rule: SensitiveRule) => {
    const ok = await confirm({
      title: '删除敏感规则？',
      description: `删除后立即从扫描器生效规则中移除：${rule.name}`,
      confirmText: '删除',
      cancelText: '取消',
      destructive: true,
    })
    if (ok) deleteMutation.mutate(rule.id)
  }

  const ruleColumns: ColumnsType<SensitiveRule> = [
    {
      title: '规则名称',
      key: 'name',
      width: 230,
      render: (_, rule) => (
        <div>
          <div className="flex flex-wrap items-center gap-1.5 font-medium">
            <span>{rule.name}</span>
            {rule.builtin && <Tag className="!m-0">内置</Tag>}
          </div>
          {rule.description && (
            <div className="mt-0.5 line-clamp-2 text-xs text-muted-foreground" title={rule.description}>
              {rule.description}
            </div>
          )}
        </div>
      ),
    },
    {
      title: '分类',
      dataIndex: 'category',
      width: 110,
      render: (v?: string) => <Tag>{v || 'custom'}</Tag>,
    },
    {
      title: '级别',
      dataIndex: 'severity',
      width: 90,
      render: (v: string) => severityTag(v),
    },
    {
      title: '正则表达式',
      dataIndex: 'pattern',
      width: 300,
      render: (v: string) => (
        <code
          className="block max-w-[300px] truncate rounded bg-muted px-1.5 py-0.5 text-[11px]"
          title={v}
        >
          {v}
        </code>
      ),
    },
    {
      title: '启用',
      key: 'enabled',
      width: 90,
      render: (_, rule) => (
        <Switch
          size="small"
          checked={rule.enabled}
          loading={togglingId === rule.id && toggleMutation.isPending}
          onChange={(checked) => toggleMutation.mutate({ id: rule.id, enabled: checked })}
        />
      ),
    },
    {
      title: '更新时间',
      dataIndex: 'updated_at',
      width: 160,
      render: (v?: string) => <span className="text-xs text-muted-foreground">{v ? formatDate(v) : '—'}</span>,
    },
    {
      title: '操作',
      key: 'actions',
      width: 160,
      render: (_, rule) => (
        <div className="flex items-center gap-1.5">
          <Button
            size="small"
            icon={<Edit3 className="size-3.5" />}
            onClick={() => {
              setEditingRule(rule)
              setEditorOpen(true)
            }}
          >
            编辑 / 测试
          </Button>
          {rule.builtin ? (
            <Tooltip title="内置规则只能停用，不能删除">
              <Button size="small" danger disabled icon={<Trash2 className="size-3.5" />} />
            </Tooltip>
          ) : (
            <Button
              size="small"
              danger
              icon={<Trash2 className="size-3.5" />}
              loading={deleteMutation.isPending && deleteMutation.variables === rule.id}
              onClick={() => handleDelete(rule)}
            />
          )}
        </div>
      ),
    },
  ]

  // ---------- 命中统计与原文回看 ----------
  const [projectId, setProjectId] = useState<number | undefined>(undefined)
  const [taskId, setTaskId] = useState<string>('')
  const [days, setDays] = useState<number>(30)
  const [resultSearch, setResultSearch] = useState('')
  const [resultPage, setResultPage] = useState(1)
  const [bodyResultId, setBodyResultId] = useState<string>('')

  const projects = useQuery({
    queryKey: ['sensitive-projects'],
    queryFn: () => projectApi.list(),
    enabled: activeTab === 'stats',
  })
  const tasks = useQuery({
    queryKey: ['sensitive-tasks'],
    queryFn: () => taskApi.getTasks({ page: 1, pageSize: 100 }),
    enabled: activeTab === 'stats',
  })
  const projectList = projects.data?.data ?? []
  const taskList = useMemo(() => {
    const raw = tasks.data?.data as unknown
    if (Array.isArray(raw)) return raw as { id: string; name: string; status?: string }[]
    return ((raw as { list?: { id: string; name: string; status?: string }[] })?.list ?? [])
  }, [tasks.data])

  const stats = useQuery({
    queryKey: ['sensitive-stats', projectId, taskId, days],
    queryFn: () =>
      sensitiveRulesApi.stats({
        project_id: projectId,
        task_id: taskId || undefined,
        days,
      }),
    enabled: activeTab === 'stats',
  })
  const stat: SensitiveRuleStats | undefined = stats.data?.data

  const hits = useQuery({
    queryKey: ['sensitive-hits', taskId, resultPage, resultSearch],
    queryFn: () =>
      resultApi.getTaskResults(taskId, {
        type: 'sensitive',
        page: resultPage,
        pageSize: 10,
        search: resultSearch.trim() || undefined,
      }),
    enabled: activeTab === 'stats' && !!taskId,
  })
  const hitData = hits.data?.data as
    | { list?: Record<string, unknown>[]; total?: number }
    | undefined
  const hitRows = hitData?.list ?? []
  const hitTotal = hitData?.total ?? 0

  const bodyQuery = useQuery({
    queryKey: ['sensitive-result-body', bodyResultId, taskId],
    queryFn: () => sensitiveRulesApi.resultBody(bodyResultId, taskId || undefined),
    enabled: !!bodyResultId,
  })
  const bodyData: SensitiveResultBody | undefined = bodyQuery.data?.data

  const patternColumns: ColumnsType<NonNullable<SensitiveRuleStats['by_pattern']>[number]> = [
    {
      title: '规则 / 模式',
      key: 'name',
      render: (_, row) => (
        <div>
          <div className="flex items-center gap-1.5">
            <span className="font-medium">{row.name || row.pattern}</span>
            {row.builtin && <Tag className="!m-0">内置</Tag>}
            {!row.configured && (
              <Tooltip title="扫描命中过该模式，但当前规则表中没有对应启用规则（可能为历史结果或已删除）">
                <Tag color="default" className="!m-0">未配置</Tag>
              </Tooltip>
            )}
          </div>
          <code className="mt-0.5 block max-w-[360px] truncate text-[11px] text-muted-foreground" title={row.pattern}>
            {row.pattern}
          </code>
        </div>
      ),
    },
    {
      title: '级别',
      dataIndex: 'severity',
      width: 80,
      render: (v: string) => severityTag(v),
    },
    { title: '命中结果数', dataIndex: 'hits', width: 100, sorter: (a, b) => a.hits - b.hits },
    { title: '匹配次数', dataIndex: 'matches', width: 100, sorter: (a, b) => a.matches - b.matches },
  ]

  const hitColumns: ColumnsType<Record<string, unknown>> = [
    {
      title: 'URL / 目标',
      key: 'url',
      ellipsis: true,
      render: (_, row) => (
        <span className="font-mono text-xs" title={String(row.url || row.target || '')}>
          {String(row.url || row.target || '—')}
        </span>
      ),
    },
    {
      title: '类型 / 模式',
      key: 'pattern',
      width: 180,
      render: (_, row) => (
        <div>
          <Tag>{String(row.type || '—')}</Tag>
          <span className="text-xs text-muted-foreground">{String(row.pattern || '')}</span>
        </div>
      ),
    },
    {
      title: '匹配内容',
      key: 'matches',
      width: 180,
      ellipsis: true,
      render: (_, row) => {
        const ms = Array.isArray(row.matches) ? (row.matches as string[]) : []
        return (
          <span className="font-mono text-xs" title={ms.join(', ')}>
            {ms.slice(0, 2).join(', ') || '—'}
            {ms.length > 2 && ` +${ms.length - 2}`}
          </span>
        )
      },
    },
    {
      title: '级别',
      dataIndex: 'severity',
      width: 80,
      render: (v: string) => severityTag(v),
    },
    {
      title: '时间',
      dataIndex: 'createdAt',
      width: 150,
      render: (v?: string) => <span className="text-xs text-muted-foreground">{v ? formatDate(v) : '—'}</span>,
    },
    {
      title: '原文',
      key: 'body',
      width: 100,
      render: (_, row) => (
        <Button
          size="small"
          icon={<Eye className="size-3.5" />}
          onClick={() => setBodyResultId(String(row.id || ''))}
        >
          查看原文
        </Button>
      ),
    },
  ]

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">敏感规则</h1>
          <p className="text-muted-foreground mt-1 text-sm">
            运营台可管理内置/自定义敏感信息规则（Go RE2 正则），查看命中统计，并在授权项目内回看命中原文与上下文。
          </p>
        </div>
        <Button
          icon={<RefreshCw className="size-4" />}
          loading={refreshRules.isPending}
          onClick={() => refreshRules.mutate()}
        >
          刷新扫描器规则
        </Button>
      </div>

      <Tabs
        activeKey={activeTab}
        onChange={(k) => setActiveTab(k as 'rules' | 'stats')}
        items={[
          { key: 'rules', label: '规则管理' },
          { key: 'stats', label: '命中统计与原文回看' },
        ]}
      />

      {activeTab === 'rules' && (
        <div className="space-y-3">
          <Card styles={{ body: { paddingTop: 12, paddingBottom: 12 } }}>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                allowClear
                prefix={<Search className="size-3.5 text-muted-foreground" />}
                placeholder="搜索规则名称 / 模式 / 描述"
                className="w-64"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              <Select
                className="w-32"
                value={enabledFilter}
                onChange={setEnabledFilter}
                options={[
                  { value: '', label: '全部状态' },
                  { value: 'true', label: '已启用' },
                  { value: 'false', label: '已停用' },
                ]}
              />
              <span className="text-xs text-muted-foreground">
                共 {ruleList.length} 条（启用 {enabledCount} · 内置 {builtinCount}）
              </span>
              <div className="ml-auto flex items-center gap-2">
                <Button
                  icon={<RefreshCw className="size-3.5" />}
                  loading={rules.isFetching}
                  onClick={() => rules.refetch()}
                >
                  刷新列表
                </Button>
                <Button
                  type="primary"
                  icon={<Plus className="size-4" />}
                  onClick={() => {
                    setEditingRule(null)
                    setEditorOpen(true)
                  }}
                >
                  新建规则
                </Button>
              </div>
            </div>
          </Card>

          <Card styles={{ body: { padding: 0 } }}>
            <Table<SensitiveRule>
              rowKey="id"
              size="small"
              loading={rules.isLoading}
              columns={ruleColumns}
              dataSource={ruleList}
              scroll={{ x: 1120 }}
              pagination={{ pageSize: 20, showSizeChanger: false, showTotal: (t) => `共 ${t} 条规则` }}
              locale={{ emptyText: '没有匹配的敏感规则，点击右上角“新建规则”添加自定义规则' }}
            />
          </Card>
        </div>
      )}

      {activeTab === 'stats' && (
        <div className="space-y-3">
          <Card styles={{ body: { paddingTop: 12, paddingBottom: 12 } }}>
            <div className="flex flex-wrap items-center gap-2">
              <Select
                allowClear
                showSearch
                className="w-56"
                placeholder="全部项目"
                loading={projects.isLoading}
                value={projectId}
                onChange={(v) => setProjectId(v)}
                optionFilterProp="label"
                options={projectList.map((p) => ({ value: p.id, label: `${p.name}（#${p.id}）` }))}
              />
              <Select
                allowClear
                showSearch
                className="w-72"
                placeholder="任务（可选；选择后可回看该任务命中原文）"
                loading={tasks.isLoading}
                value={taskId || undefined}
                onChange={(v) => {
                  setTaskId(v ?? '')
                  setResultPage(1)
                  setResultSearch('')
                }}
                optionFilterProp="label"
                options={taskList.map((t) => ({ value: t.id, label: `${t.name}（${t.id}）` }))}
              />
              <Select
                className="w-32"
                value={days}
                onChange={setDays}
                options={[
                  { value: 7, label: '最近 7 天' },
                  { value: 30, label: '最近 30 天' },
                  { value: 90, label: '最近 90 天' },
                  { value: 365, label: '最近 365 天' },
                ]}
              />
              <Button
                icon={<RefreshCw className="size-3.5" />}
                loading={stats.isFetching}
                onClick={() => stats.refetch()}
              >
                刷新统计
              </Button>
            </div>
          </Card>

          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard label="命中结果数" value={stat?.total_hits ?? 0} icon={<ShieldAlert className="size-4 text-orange-500" />} />
            <StatCard label="敏感匹配次数" value={stat?.total_matches ?? 0} icon={<FlaskConical className="size-4 text-blue-500" />} />
            <StatCard label="命中规则模式数" value={stat?.by_pattern?.length ?? 0} icon={<CheckCircle2 className="size-4 text-emerald-500" />} />
            <StatCard label="统计窗口" value={`${stat?.days ?? days} 天`} icon={<RefreshCw className="size-4 text-muted-foreground" />} />
          </div>

          {stats.isLoading ? (
            <div className="py-10 text-center text-sm text-muted-foreground">正在统计敏感命中…</div>
          ) : stats.isError ? (
            <Card>
              <div className="py-6 text-center text-sm text-destructive">
                统计加载失败：{getErrorMessage(stats.error, '请稍后重试')}
              </div>
            </Card>
          ) : (
            <div className="grid gap-3 xl:grid-cols-2">
              <Card title="按规则 / 模式统计" styles={{ body: { padding: 0 } }}>
                <Table
                  rowKey={(r) => r.pattern}
                  size="small"
                  loading={stats.isFetching}
                  columns={patternColumns}
                  dataSource={stat?.by_pattern ?? []}
                  pagination={{ pageSize: 8, hideOnSinglePage: true }}
                  locale={{ emptyText: '该时间窗口内暂无敏感命中' }}
                />
              </Card>
              <div className="space-y-3">
                <Card title="按严重级别统计" styles={{ body: { paddingTop: 12, paddingBottom: 12 } }}>
                  {(stat?.by_severity ?? []).length === 0 ? (
                    <div className="py-3 text-xs text-muted-foreground">暂无数据</div>
                  ) : (
                    <div className="flex flex-wrap gap-2">
                      {(stat?.by_severity ?? []).map((s) => (
                        <div key={s.severity} className="flex items-center gap-2 rounded-md border px-3 py-1.5">
                          {severityTag(s.severity)}
                          <span className="text-xs text-muted-foreground">命中</span>
                          <span className="text-sm font-medium tabular-nums">{s.hits}</span>
                          <span className="text-xs text-muted-foreground">/ 匹配</span>
                          <span className="text-sm font-medium tabular-nums">{s.matches}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </Card>
                <Card title="命中 Top URL" styles={{ body: { padding: 0 } }}>
                  <Table
                    rowKey="url"
                    size="small"
                    dataSource={stat?.top_urls ?? []}
                    pagination={false}
                    scroll={{ y: 220 }}
                    columns={[
                      {
                        title: 'URL',
                        dataIndex: 'url',
                        ellipsis: true,
                        render: (v: string) => (
                          <span className="font-mono text-xs" title={v}>
                            {v}
                          </span>
                        ),
                      },
                      { title: '命中', dataIndex: 'hits', width: 70 },
                      { title: '匹配', dataIndex: 'matches', width: 70 },
                    ]}
                    locale={{ emptyText: '暂无数据' }}
                  />
                </Card>
              </div>
            </div>
          )}

          <Card
            title="命中原文回看"
            extra={
              !taskId ? (
                <span className="text-xs text-muted-foreground">请先在上方选择任务</span>
              ) : (
                <div className="flex items-center gap-2">
                  <Input
                    allowClear
                    size="small"
                    prefix={<Search className="size-3.5 text-muted-foreground" />}
                    placeholder="搜索 URL / 模式"
                    className="w-48"
                    value={resultSearch}
                    onChange={(e) => {
                      setResultSearch(e.target.value)
                      setResultPage(1)
                    }}
                  />
                  <Button size="small" loading={hits.isFetching} onClick={() => hits.refetch()}>
                    刷新
                  </Button>
                </div>
              )
            }
            styles={{ body: { padding: 0 } }}
          >
            {!taskId ? (
              <div className="px-4 py-10 text-center text-sm text-muted-foreground">
                选择一个任务后，这里会列出该任务的敏感结果；点击“查看原文”可查看命中片段、上下文与受限响应体快照。
              </div>
            ) : (
              <Table<Record<string, unknown>>
                rowKey={(row) => String(row.id || '')}
                size="small"
                loading={hits.isLoading}
                columns={hitColumns}
                dataSource={hitRows}
                scroll={{ x: 1040 }}
                pagination={{
                  current: resultPage,
                  pageSize: 10,
                  total: hitTotal,
                  showSizeChanger: false,
                  onChange: setResultPage,
                  showTotal: (t) => `共 ${t} 条敏感结果`,
                }}
                locale={{ emptyText: '该任务暂无敏感命中（或任务未启用敏感信息扫描）' }}
              />
            )}
          </Card>
        </div>
      )}

      <RuleEditorModal
        open={editorOpen}
        rule={editingRule}
        onClose={() => setEditorOpen(false)}
        onSaved={() => {
          setEditorOpen(false)
          queryClient.invalidateQueries({ queryKey: ['sensitive-rules'] })
        }}
      />

      <Modal
        open={!!bodyResultId}
        onCancel={() => setBodyResultId('')}
        title="命中原文回看"
        width={860}
        footer={null}
        destroyOnClose
      >
        {bodyQuery.isLoading ? (
          <div className="py-14 text-center text-sm text-muted-foreground">正在读取命中原文…</div>
        ) : bodyQuery.isError ? (
          <div className="py-8 text-center text-sm text-destructive">
            原文加载失败：{getErrorMessage(bodyQuery.error, '请稍后重试')}
          </div>
        ) : bodyData ? (
          <div className="space-y-3">
            <div className="rounded-md border border-amber-300/60 bg-amber-50 px-3 py-2 text-xs text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300">
              以下内容来自授权项目扫描结果的敏感命中原文，仅用于核验与修复；请勿复制外传，原文不会写入日志。
            </div>
            <Descriptions
              size="small"
              column={2}
              bordered
              items={[
                { key: 'url', label: 'URL', children: <span className="break-all font-mono text-xs">{bodyData.url || bodyData.target || '—'}</span>, span: 2 },
                { key: 'type', label: '类型', children: bodyData.type || '—' },
                { key: 'pattern', label: '规则 / 模式', children: <span className="break-all font-mono text-xs">{bodyData.pattern || '—'}</span> },
                { key: 'severity', label: '级别', children: severityTag(bodyData.severity) },
                { key: 'location', label: '位置', children: `${bodyData.location || '—'}${bodyData.line ? ` · 第 ${bodyData.line} 行` : ''}` },
                { key: 'time', label: '时间', children: bodyData.created_at ? formatDate(bodyData.created_at) : '—' },
              ]}
            />
            <div>
              <div className="mb-1 text-sm font-medium">命中片段</div>
              {bodyData.matches?.length ? (
                <div className="flex flex-wrap gap-1.5">
                  {bodyData.matches.map((m, i) => (
                    <code key={i} className="break-all rounded border bg-muted px-2 py-0.5 text-xs">
                      {m}
                    </code>
                  ))}
                </div>
              ) : (
                <div className="text-xs text-muted-foreground">该历史结果没有保存命中片段，仅保留原始 matches 数组。</div>
              )}
            </div>
            <div>
              <div className="mb-1 text-sm font-medium">命中上下文</div>
              {bodyData.context ? (
                <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-md border bg-muted/30 p-3 font-mono text-xs">
                  {bodyData.context}
                </pre>
              ) : (
                <div className="text-xs text-muted-foreground">该历史结果没有保存上下文片段。</div>
              )}
            </div>
            <div>
              <div className="mb-1 flex flex-wrap items-center gap-2 text-sm font-medium">
                响应体快照
                {bodyData.body_captured ? (
                  <>
                    <Tag color={bodyData.body_truncated ? 'orange' : 'green'}>
                      {bodyData.body_truncated ? '已截断到上限' : '完整'}
                    </Tag>
                    <span className="text-xs font-normal text-muted-foreground">
                      原始大小 {bodyData.body_size} 字节 · 保存上限 {bodyData.capture_limit_bytes} 字节
                    </span>
                  </>
                ) : (
                  <Tag>未保存</Tag>
                )}
              </div>
              {bodyData.body_captured && bodyData.body_excerpt ? (
                <pre className="max-h-[40vh] overflow-auto whitespace-pre-wrap break-all rounded-md border bg-muted/30 p-3 font-mono text-xs">
                  {bodyData.body_excerpt}
                </pre>
              ) : (
                <div className="text-xs text-muted-foreground">
                  该结果没有受限响应体快照（历史数据或快照被清理）。可查看上方命中片段与上下文。
                </div>
              )}
            </div>
          </div>
        ) : null}
      </Modal>
    </div>
  )
}

function StatCard({ label, value, icon }: { label: string; value: string | number; icon?: React.ReactNode }) {
  return (
    <Card styles={{ body: { paddingTop: 12, paddingBottom: 12 } }}>
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-muted-foreground">{label}</span>
        {icon}
      </div>
      <div className="mt-1 text-2xl font-bold tabular-nums">{value}</div>
    </Card>
  )
}

interface RuleDraft {
  name: string
  pattern: string
  severity: string
  color: string
  category: string
  description: string
  enabled: boolean
}

function RuleEditorModal({
  open,
  rule,
  onClose,
  onSaved,
}: {
  open: boolean
  rule: SensitiveRule | null
  onClose: () => void
  onSaved: () => void
}) {
  const { toast } = useToast()
  const [form] = Form.useForm<RuleDraft>()
  const [testText, setTestText] = useState('')
  const [testResult, setTestResult] = useState<SensitivePatternTestResult | null>(null)

  useEffect(() => {
    if (!open) return
    setTestText('')
    setTestResult(null)
    form.setFieldsValue(
      rule
        ? {
            name: rule.name,
            pattern: rule.pattern,
            severity: rule.severity || 'medium',
            color: rule.color || '#2f54eb',
            category: rule.category || 'custom',
            description: rule.description || '',
            enabled: rule.enabled,
          }
        : {
            name: '',
            pattern: '',
            severity: 'medium',
            color: '#2f54eb',
            category: 'custom',
            description: '',
            enabled: true,
          }
    )
  }, [open, rule, form])

  const saveMutation = useMutation({
    mutationFn: (values: RuleDraft) => {
      const payload: SensitiveRulePatch = { ...values }
      return rule ? sensitiveRulesApi.update(rule.id, payload) : sensitiveRulesApi.create(payload)
    },
    onSuccess: () => {
      toast({ title: rule ? '规则已更新' : '规则已创建', description: '已同步到扫描器生效规则' })
      onSaved()
    },
    onError: (e) => toast({ title: getErrorMessage(e, '保存规则失败'), variant: 'destructive' }),
  })

  const testMutation = useMutation({
    mutationFn: (payload: { pattern: string; text: string }) => sensitiveRulesApi.test(payload),
    onSuccess: (res) => setTestResult(res.data),
    onError: (e) => {
      setTestResult(null)
      toast({ title: getErrorMessage(e, '正则试跑失败'), variant: 'destructive' })
    },
  })

  const handleSave = async () => {
    try {
      const values = await form.validateFields()
      saveMutation.mutate(values)
    } catch {
      // 表单校验错误由字段下方提示
    }
  }

  const handleTest = async () => {
    const pattern = (form.getFieldValue('pattern') || '').trim()
    if (!pattern) {
      toast({ title: '请先填写正则表达式', variant: 'destructive' })
      return
    }
    if (testText.length > 64 * 1024) {
      toast({ title: '测试文本过长（上限 64KB）', variant: 'destructive' })
      return
    }
    testMutation.mutate({ pattern, text: testText })
  }

  return (
    <Modal
      open={open}
      onCancel={onClose}
      title={rule ? `编辑 / 测试规则：${rule.name}` : '新建敏感规则'}
      width={760}
      destroyOnClose
      footer={
        <div className="flex items-center justify-end gap-2">
          <Button onClick={onClose}>取消</Button>
          <Button
            icon={<FlaskConical className="size-4" />}
            loading={testMutation.isPending}
            onClick={handleTest}
          >
            试跑正则
          </Button>
          <Button type="primary" loading={saveMutation.isPending} onClick={handleSave}>
            保存规则
          </Button>
        </div>
      }
    >
      <Form form={form} layout="vertical" requiredMark>
        <div className="grid gap-x-4 sm:grid-cols-2">
          <Form.Item
            label="规则名称"
            name="name"
            rules={[{ required: true, message: '请输入规则名称' }]}
            extra={rule?.builtin ? '内置规则不允许改名，但可调整表达式、级别、颜色、分类与描述' : undefined}
          >
            <Input placeholder="例如：内部 AK/SK 泄露" maxLength={80} />
          </Form.Item>
          <Form.Item label="分类" name="category" rules={[{ required: true, message: '请输入分类' }]}>
            <Input placeholder="例如：credential / custom" maxLength={40} />
          </Form.Item>
          <Form.Item label="严重级别" name="severity" rules={[{ required: true, message: '请选择严重级别' }]}>
            <Select
              options={SEVERITIES.map((s) => ({ value: s, label: `${SEVERITY_LABEL[s] || s}（${s}）` }))}
            />
          </Form.Item>
          <Form.Item
            label="标签颜色"
            name="color"
            rules={[{ pattern: /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/, message: '颜色需为 #RGB、#RRGGBB 或 #RRGGBBAA' }]}
            extra="用于结果标签配色，例如 #2f54eb"
          >
            <Input placeholder="#2f54eb" maxLength={9} />
          </Form.Item>
        </div>
        <Form.Item
          label="正则表达式（Go RE2）"
          name="pattern"
          rules={[
            { required: true, message: '请输入正则表达式' },
            {
              validator: async (_, value) => {
                if (typeof value === 'string' && value.length > 2000) {
                  throw new Error('表达式过长（上限 2000 字节）')
                }
              },
            },
          ]}
          extra="Go RE2 语法，不支持回溯引用/环视；不能匹配空字符串；过长表达式会被拒绝。"
        >
          <Input.TextArea placeholder="例如：(?i)access[_-]?key\\s*[:=]\\s*[A-Za-z0-9]{16,}" autoSize={{ minRows: 3, maxRows: 7 }} />
        </Form.Item>
        <Form.Item label="描述" name="description">
          <Input.TextArea placeholder="这条规则想发现什么？误报如何判断？" autoSize={{ minRows: 2, maxRows: 4 }} maxLength={300} showCount />
        </Form.Item>
        <Form.Item label="启用" name="enabled" valuePropName="checked" className="!mb-2">
          <Switch />
        </Form.Item>
      </Form>

      <div className="mt-1 rounded-md border p-3">
        <div className="mb-1 flex items-center gap-2 text-sm font-medium">
          <FlaskConical className="size-4" />
          正则试跑（不写库、不改扫描器规则）
        </div>
        <Input.TextArea
          value={testText}
          onChange={(e) => setTestText(e.target.value)}
          placeholder="粘贴一段待测文本（如响应片段/JS 内容），点击“试跑正则”查看命中（文本上限 64KB，最多显示 20 条）"
          autoSize={{ minRows: 4, maxRows: 8 }}
        />
        {testResult && (
          <div className="mt-3 space-y-2">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              {testResult.matched ? (
                <span className="inline-flex items-center gap-1 font-medium text-emerald-600">
                  <CheckCircle2 className="size-3.5" /> 命中 {testResult.count} 次
                  {testResult.truncated ? '（仅展示前 20 条）' : ''}
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 font-medium text-muted-foreground">
                  <XCircle className="size-3.5" /> 未命中
                </span>
              )}
              <span className="text-muted-foreground">耗时 {testResult.duration_ms} ms</span>
            </div>
            {testResult.matches?.length > 0 && (
              <div className="max-h-44 overflow-auto rounded border">
                <table className="w-full text-xs">
                  <thead className="bg-muted/50 text-left">
                    <tr>
                      <th className="px-2 py-1 font-medium">#</th>
                      <th className="px-2 py-1 font-medium">命中值</th>
                      <th className="px-2 py-1 font-medium">字节偏移</th>
                    </tr>
                  </thead>
                  <tbody>
                    {testResult.matches.map((m, i) => (
                      <tr key={i} className={cn('border-t', i % 2 === 1 && 'bg-muted/20')}>
                        <td className="px-2 py-1 align-top text-muted-foreground">{i + 1}</td>
                        <td className="break-all px-2 py-1 font-mono">{m.value}</td>
                        <td className="whitespace-nowrap px-2 py-1 align-top text-muted-foreground">
                          {m.start}–{m.end}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>
    </Modal>
  )
}

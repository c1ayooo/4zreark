import { useState } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Badge, Button, Card, Input, Skeleton, Switch, Table, Tag, Tooltip } from 'antd'
import type { TableProps } from 'antd'
import { Github, Plus } from 'lucide-react'
import { Link } from 'react-router-dom'
import { githubMonitorApi, type GitHubFinding } from '@/api/githubMonitor'
import { useAuthStore } from '@/store/auth'
import { useToast } from '@/components/ui/use-toast'
import { cn, formatDate } from '@/lib/utils'

import { safeExternalURL } from '@/lib/safeUrl'
// GitHub 泄露监控（4zreco 迁移）：关键词在 GitHub 公开仓库搜索凭据泄露。
// 规则按项目绑定；规则名带项目名前缀，findings 溯源到本项目。

const severityVariant = (severity: string) => {
  switch (severity) {
    case 'critical':
      return 'border-transparent bg-red-600 text-white'
    case 'high':
      return 'border-transparent bg-orange-500 text-white'
    case 'medium':
      return 'border-transparent bg-amber-500 text-white'
    default:
      return 'border-transparent bg-secondary text-secondary-foreground'
  }
}

const statusMeta: Record<string, { label: string; cls: string }> = {
  new: { label: '新命中', cls: 'text-primary' },
  confirmed: { label: '已确认', cls: 'text-destructive' },
  ignored: { label: '已忽略', cls: 'text-muted-foreground' },
  resolved: { label: '已处置', cls: 'text-muted-foreground' },
}

const STATUS_OPTIONS = [
  { value: '', label: '全部状态' },
  { value: 'new', label: '新命中' },
  { value: 'confirmed', label: '已确认' },
  { value: 'ignored', label: '已忽略' },
  { value: 'resolved', label: '已处置' },
]

export function GitHubMonitorPanel({ projectId }: { projectId: number }) {
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const isAdmin = useAuthStore((s) => s.user?.role === 'admin')
  const [ruleInput, setRuleInput] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [page, setPage] = useState(1)

  const overviewQuery = useQuery({
    queryKey: ['github-monitor', projectId],
    queryFn: () => githubMonitorApi.overview(projectId),
    refetchInterval: 60000,
  })
  const overview = overviewQuery.data?.data
  const rules = overview?.rules ?? []
  // 开关与文案一律用有效值：没保存过设置的资产组默认「监控中」，
  // 与后端 coalesce(s.enabled, true) 的实际参与口径一致。
  const effectiveEnabled = overview?.effective_enabled ?? false
  // “开关打开”不等于监控真的在跑：监控循环要求 Token 可用且至少有一条
  // 启用的关键词规则（后端不会自动创建）。把缺口显式展示，避免误报“监控中”。
  const tokenReady = Boolean(overview?.token_pool?.configured && (overview.token_pool.enabled ?? 0) > 0)
  const hasMonitorRules = rules.length > 0
  const monitorBooted = overview?.monitor_ready === true
  const isMonitoring = effectiveEnabled && tokenReady && hasMonitorRules && monitorBooted
  const monitorGap = !tokenReady
    ? '检索 Token 池没有可用 Token'
    : !hasMonitorRules
      ? '尚未配置监控关键词规则'
      : !monitorBooted
        ? '监控服务尚未就绪'
        : ''
  const monitorLabel = !effectiveEnabled ? '已暂停' : isMonitoring ? '监控中' : '已启用 · 未就绪'

  const findingsQuery = useQuery({
    queryKey: ['github-monitor-findings', projectId, statusFilter, page],
    // 切筛选/翻页时保留上一份数据渲染，列表不塌陷（消除点击闪烁）
    placeholderData: keepPreviousData,
    queryFn: () => githubMonitorApi.findings(projectId, { status: statusFilter || undefined, page, page_size: 10 }),
    enabled: overviewQuery.isSuccess,
    refetchInterval: 60000,
  })

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['github-monitor', projectId] })
    queryClient.invalidateQueries({ queryKey: ['github-monitor-findings', projectId] })
  }

  const settingsMutation = useMutation({
    mutationFn: (body: { enabled: boolean }) => githubMonitorApi.saveSettings(projectId, body),
    onSuccess: (res) => {
      toast({ title: res.message || '已保存，监控循环 2 分钟内生效' })
      invalidate()
    },
    onError: (e: Error) => toast({ title: '保存失败', description: e.message, variant: 'destructive' }),
  })

  const ruleMutation = useMutation({
    mutationFn: async (body: { keywords?: string[]; ruleId?: number }) => {
      if (body.ruleId != null) {
        await githubMonitorApi.deleteRule(projectId, body.ruleId)
        return { saved: true }
      }
      return githubMonitorApi.createRule(projectId, { keywords: body.keywords ?? [] })
    },
    onSuccess: (res: { message?: string } | { saved: boolean }) => {
      const msg = 'message' in res && res.message ? res.message : '已更新，监控循环 2 分钟内生效'
      toast({ title: msg })
      setRuleInput('')
      invalidate()
    },
    onError: (e: Error) => toast({ title: '操作失败', description: e.message, variant: 'destructive' }),
  })

  const statusMutation = useMutation({
    mutationFn: ({ fid, status }: { fid: string; status: string }) =>
      githubMonitorApi.updateFindingStatus(projectId, fid, status),
    onSuccess: () => {
      toast({ title: '已更新' })
      invalidate()
    },
    onError: (e: Error) => toast({ title: '更新失败', description: e.message, variant: 'destructive' }),
  })

  const addKeyword = () => {
    const kws = ruleInput
      .split(/[,，\s]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    if (kws.length === 0) return
    ruleMutation.mutate({ keywords: kws })
  }

  const columns: TableProps<GitHubFinding>['columns'] = [
    {
      title: '仓库',
      dataIndex: 'repository',
      key: 'repository',
      render: (_, f) => (
        <a href={safeExternalURL(f.html_url) ?? undefined} target="_blank" rel="noreferrer" className="font-mono text-xs hover:underline">
          {f.repository}
        </a>
      ),
    },
    {
      title: '路径',
      dataIndex: 'path',
      key: 'path',
      render: (_, f) => (
        <Tooltip title={`${f.path}${f.line ? ':' + f.line : ''}`}>
          <span className="block max-w-[220px] truncate text-xs text-muted-foreground">{f.path}</span>
        </Tooltip>
      ),
    },
    {
      title: '类型',
      dataIndex: 'secret_type',
      key: 'secret_type',
      width: 130,
      render: (_, f) => <span className="text-xs">{f.secret_type}</span>,
    },
    {
      title: '严重度',
      dataIndex: 'severity',
      key: 'severity',
      width: 90,
      render: (_, f) => <Tag className={severityVariant(f.severity)}>{f.severity}</Tag>,
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 90,
      render: (_, f) => {
        const meta = statusMeta[f.status] ?? { label: f.status, cls: 'text-muted-foreground' }
        return <span className={cn('text-xs', meta.cls)}>{meta.label}</span>
      },
    },
    {
      title: '发现时间',
      key: 'first_seen',
      width: 150,
      render: (_, f) => (
        <span className="text-muted-foreground whitespace-nowrap text-xs">
          {f.first_seen_at || f.first_seen ? formatDate(f.first_seen_at || f.first_seen || '') : '—'}
        </span>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 140,
      render: (_, f) => (
        <div className="flex gap-2">
          {f.status === 'new' && (
            <>
              <Button
                type="link"
                size="small"
                className="h-auto p-0 text-destructive"
                loading={statusMutation.isPending}
                onClick={() => statusMutation.mutate({ fid: f.id, status: 'confirmed' })}
              >
                确认
              </Button>
              <Button
                type="link"
                size="small"
                className="h-auto p-0"
                onClick={() => statusMutation.mutate({ fid: f.id, status: 'ignored' })}
              >
                忽略
              </Button>
            </>
          )}
          {f.status !== 'new' && (
            <Button
              type="link"
              size="small"
              className="h-auto p-0"
              onClick={() => statusMutation.mutate({ fid: f.id, status: 'resolved' })}
            >
              标记处置
            </Button>
          )}
        </div>
      ),
    },
  ]

  const stats = overview?.stats ?? {}
  const newCount = Number(stats.new ?? 0)

  return (
    <Card
      title={
        <span className="flex items-center gap-2">
          <Github className="size-4" />
          GitHub 监控
          {newCount > 0 && <Badge count={newCount} size="small" />}
        </span>
      }
    >
      {overviewQuery.isLoading ? (
        <Skeleton active title={false} paragraph={{ rows: 4 }} />
      ) : overviewQuery.isError && !overview ? (
        // 首载失败（无缓存数据）显式报错并提供重试：不能回退成「已暂停 / 池未配置」——
        // 那是把瞬时错误渲染成配置事实；已有缓存数据时仍渲染旧数据，等 60s 轮询自愈。
        <div className="space-y-2 py-2">
          <p className="text-destructive text-xs">
            监控总览加载失败：{overviewQuery.error instanceof Error ? overviewQuery.error.message : '未知错误'}
          </p>
          <Button size="small" onClick={() => overviewQuery.refetch()}>
            重试
          </Button>
        </div>
      ) : (
        <div className="space-y-4">
          {/* 设置行：开关（有效口径：未保存过设置的资产组默认监控中）+ 检索池状态 */}
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-3">
              <Switch
                checked={effectiveEnabled}
                loading={settingsMutation.isPending}
                onChange={(enabled) => settingsMutation.mutate({ enabled })}
              />
              <span className="text-sm">{monitorLabel}</span>
              {effectiveEnabled && !isMonitoring && monitorGap && (
                <span className="text-amber-600 dark:text-amber-400 text-xs">
                  尚未开始监控：{monitorGap}
                </span>
              )}
              {!overview?.monitor_ready && (
                <span className="text-destructive text-xs">{overview?.monitor_error}</span>
              )}
            </div>
            <p className="text-muted-foreground text-xs">
              {overview?.token_pool?.configured && tokenReady
                ? `检索 Token 池：${overview.token_pool.enabled} 个号可用`
                : overview?.token_pool?.configured
                  ? '检索 Token 池：0 个可用（无可用号或全部停用）'
                : isAdmin
                  ? '检索 Token 池未配置'
                  : '检索 Token 池未配置，请联系管理员'}
              {/* 管理员恒给设置页深链：池未配置时正是需要管理员去配置的时刻，不能只留「请联系管理员」；
                  operator 仅状态（UI-DESIGN：管理员带 /settings?tab=github-tokens 深链，operator 仅状态）。 */}
              {isAdmin && (
                <Link to="/settings?tab=github-tokens" className="text-primary hover:underline">
                  {' '}· {tokenReady ? '管理 Token 池 →' : '前往系统设置配置 →'}
                </Link>
              )}
            </p>
          </div>

          {/* 规则：关键词集合 */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-muted-foreground text-xs">监控关键词：</span>
              {rules.length === 0 && (
                <span className="text-amber-600 dark:text-amber-400 text-xs">
                  尚未配置（请先在下方输入关键词并点击「加关键词」；系统不会自动创建）
                </span>
              )}
              {rules.map((rule) => (
                <Tag
                  key={rule.id}
                  closable
                  onClose={(e) => {
                    e.preventDefault()
                    ruleMutation.mutate({ ruleId: rule.id })
                  }}
                >
                  {rule.name}: {rule.keywords.join(' / ')}
                </Tag>
              ))}
            </div>
            <div className="flex gap-2">
              <Input
                size="small"
                id="github-monitor-keyword-input"
                className="w-96"
                placeholder="新增关键词，逗号/空格分隔（如：example.com 某公司名 内部系统代号）"
                value={ruleInput}
                onChange={(e) => setRuleInput(e.target.value)}
                onPressEnter={addKeyword}
              />
              <Button size="small" icon={<Plus className="size-3.5" />} loading={ruleMutation.isPending} onClick={addKeyword}>
                加关键词
              </Button>
            </div>
          </div>

          {/* 全局运维 / Token 池 / 抑制管理已迁往独立「敏感信息监控」页（/github-leaks） */}

          {/* 命中列表 */}
          <Table<GitHubFinding>
            columns={columns}
            dataSource={findingsQuery.data?.data?.items ?? []}
            rowKey="id"
            loading={findingsQuery.isLoading}
            size="small"
            locale={{ emptyText: '还没有命中——关键词生效后每轮监控自动补充' }}
            pagination={{
              current: page,
              pageSize: 10,
              total: findingsQuery.data?.data?.total ?? 0,
              showSizeChanger: false,
              onChange: setPage,
              hideOnSinglePage: true,
            }}
            title={() => (
              <div className="flex items-center gap-2">
                {STATUS_OPTIONS.map((o) => (
                  <Button
                    key={o.value}
                    size="small"
                    type={statusFilter === o.value ? 'primary' : 'default'}
                    className="h-6 px-2 text-xs"
                    onClick={() => {
                      setStatusFilter(o.value)
                      setPage(1)
                    }}
                  >
                    {o.label}
                  </Button>
                ))}
                <span className="text-muted-foreground ml-1 text-xs">
                  共 {findingsQuery.data?.data?.total ?? 0} 条
                </span>
              </div>
            )}
          />
        </div>
      )}
    </Card>
  )
}

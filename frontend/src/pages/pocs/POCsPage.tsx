import { useEffect, useState, useRef } from 'react'
import {keepPreviousData, useQuery, useMutation, useQueryClient} from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { pocApi, POC } from '@/api/pocs'
import { Button, Dropdown, Input, Modal, Select, Switch, Table, Tag, Tooltip } from 'antd'
import type { TableProps } from 'antd'
import { useConfirm } from '@/components/common/confirm-provider'
import EmptyState from '@/components/common/EmptyState'
import ErrorPanel from '@/components/common/ErrorPanel'
import { useToast } from '@/components/ui/use-toast'
import { cn, formatDate, getSeverityColor } from '@/lib/utils'
import { Search, Plus, Eye, Upload, RefreshCw, Trash2, FileArchive, FileText, ChevronDown, Play, PenLine, MoreHorizontal, GitBranch, Settings2, AlertTriangle, CheckCircle2, Loader2 } from 'lucide-react'
import { useDebouncedValue } from '@/hooks/useDebouncedValue'
import { statusTagClass } from '@/components/ui/StatusTag'
import { ROLE_ADMIN, ROLE_OPS } from '@/components/layout/nav'
import { useAuthStore } from '@/store/auth'
import { templateSyncApi } from '@/api/templateSync'
import PocImportDialog from '@/components/pocs/PocImportDialog'
import TemplateEditorModal, { emptyTemplate, type TemplateEditorInitial } from './components/TemplateEditorModal'
import DebugPanelModal from './components/DebugPanelModal'
import { pocHasRestrictedProtocols } from './restricted'

// shadcn Badge variant → antd Tag 的主题配色（沿用原 CSS 变量，保持视觉不变）
const badgeCls = statusTagClass
export default function POCsPage() {
  const confirm = useConfirm()
  const { toast } = useToast()
  const queryClient = useQueryClient()
  const fileInputRef = useRef<HTMLInputElement>(null)
  // 在线调试是真实探测（§6.18），入口只对 operator+ 展示
  const role = useAuthStore((s) => s.user?.role ?? 'viewer')
  const canDebug = ROLE_OPS.includes(role)
  const isAdmin = ROLE_ADMIN.includes(role)
  const [search, setSearch] = useState('')
  const debouncedSearch = useDebouncedValue(search)
  useEffect(() => { setPage(1) }, [debouncedSearch])
  const [origin, setOrigin] = useState('')
  useEffect(() => { setPage(1) }, [origin])
  const [page, setPage] = useState(1)
  const [selectedPOC, setSelectedPOC] = useState<POC | null>(null)
  const [debugPOC, setDebugPOC] = useState<POC | null>(null)
  const [editorOpen, setEditorOpen] = useState(false)
  const [editingPOC, setEditingPOC] = useState<POC | null>(null)
  const [editorInitial, setEditorInitial] = useState<TemplateEditorInitial>(emptyTemplate)
  // 批量导入 ZIP 对话框（拖拽/选择、上传中、结果与逐条失败原因都在弹窗内展示）
  const [importOpen, setImportOpen] = useState(false)
  const [selectedIds, setSelectedIds] = useState<string[]>([])

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['pocs', page, debouncedSearch, origin],
    // 切筛选/翻页时保留上一份数据渲染，列表不塌陷（消除点击闪烁）
    placeholderData: keepPreviousData,
    queryFn: () =>
      pocApi.list({
        page,
        pageSize: 10,
        search: debouncedSearch,
        origin: origin || undefined,
      }),
  })

  // 全局统计走 /pocs/statistics：不能用当前页（10 条）冒充全库。
  const statsQuery = useQuery({
    queryKey: ['poc-stats'],
    queryFn: () => pocApi.getStatistics(),
  })
  const stats = statsQuery.data?.data

  // 模板仓同步状态：POC 的来源与新鲜度一眼可见，不再和“模板仓”页签各说各话。
  // 需要 settings:read；没有该权限的账号静默隐藏状态条，不影响 POC 列表。
  const syncQuery = useQuery({
    queryKey: ['template-sync-status', 'pocs'],
    queryFn: () => templateSyncApi.status(),
    retry: false,
    refetchInterval: 30000,
  })
  const syncData = syncQuery.data?.data
  const sync = syncData?.sync
  const syncAvailable = Boolean(syncData?.available && sync)

  const syncTriggerMutation = useMutation({
    mutationFn: () => templateSyncApi.trigger(),
    onSuccess: () => {
      toast({ title: '已触发模板仓同步', description: '同步在后台执行，完成状态会自动刷新。' })
      queryClient.invalidateQueries({ queryKey: ['template-sync-status'] })
    },
    onError: (e: unknown) => {
      const detail = (e as { response?: { data?: { message?: string } } })?.response?.data?.message
      toast({ title: '触发同步失败', description: detail || '请稍后重试，或到模板仓页面查看当前状态。', variant: 'destructive' })
    },
  })

  const toggleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      pocApi.toggleEnabled(id, enabled),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['pocs'] })
      queryClient.invalidateQueries({ queryKey: ['poc-stats'] })
    },
    onError: () => {
      toast({ title: '切换状态失败', variant: 'destructive' })
    },
  })

  const deleteMutation = useMutation({
    mutationFn: pocApi.delete,
    onSuccess: () => {
      toast({ title: '删除成功' })
      queryClient.invalidateQueries({ queryKey: ['pocs'] })
      queryClient.invalidateQueries({ queryKey: ['poc-stats'] })
    },
    onError: () => {
      toast({ title: '删除失败', variant: 'destructive' })
    },
  })

  const batchDeleteMutation = useMutation({
    mutationFn: pocApi.batchDelete,
    onSuccess: (response) => {
      const result = response.data || response
      toast({
        title: '批量删除完成',
        description: `成功删除 ${result.deleted} 个，失败 ${result.failed} 个`
      })
      setSelectedIds([])
      queryClient.invalidateQueries({ queryKey: ['pocs'] })
      queryClient.invalidateQueries({ queryKey: ['poc-stats'] })
    },
    onError: () => {
      toast({ title: '批量删除失败', variant: 'destructive' })
    },
  })

  const handleBatchDelete = async () => {
    if (selectedIds.length === 0) {
      toast({ title: '请先选择要删除的POC', variant: 'destructive' })
      return
    }
    if (await confirm(`确定要删除选中的 ${selectedIds.length} 个POC吗？`)) {
      batchDeleteMutation.mutate(selectedIds)
    }
  }

  const clearAllMutation = useMutation({
    mutationFn: pocApi.clearAll,
    onSuccess: (response) => {
      const result = response.data || response
      toast({
        title: '清除完成',
        description: `已删除 ${result.deleted} 个POC`
      })
      setSelectedIds([])
      queryClient.invalidateQueries({ queryKey: ['pocs'] })
      queryClient.invalidateQueries({ queryKey: ['poc-stats'] })
    },
    onError: () => {
      toast({ title: '清除失败', variant: 'destructive' })
    },
  })

  const handleClearAll = async () => {
    if (total === 0) {
      toast({ title: '没有POC可清除', variant: 'destructive' })
      return
    }
    if (await confirm(`确定要清除所有 ${total} 个POC吗？此操作不可恢复！`)) {
      clearAllMutation.mutate()
    }
  }

  /** 打开模板编辑器：编辑回填行数据；新建传默认值或导入解析结果（校验在弹层内做） */
  const openEditor = (poc: POC | null, initial?: TemplateEditorInitial) => {
    setEditingPOC(poc)
    setEditorInitial(
      initial ??
        (poc
          ? {
              name: poc.name,
              type: poc.type,
              severity: poc.severity,
              description: poc.description,
              content: poc.content,
              cveId: poc.cveId || '',
              tags: poc.tags || [],
              author: poc.author || '',
              enabled: poc.enabled,
            }
          : emptyTemplate),
    )
    setEditorOpen(true)
  }

  const handleCreate = () => {
    openEditor(null)
  }

  const handleImport = () => {
    fileInputRef.current?.click()
  }

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return

    const reader = new FileReader()
    reader.onload = (event) => {
      const content = event.target?.result as string

      // 尝试解析 Nuclei YAML 模板，回填进模板编辑器（保存前过校验与协议检查）
      const parsedPOC = parseNucleiTemplate(content, file.name)

      openEditor(null, parsedPOC)
    }
    reader.readAsText(file)
    e.target.value = ''
  }

  // 解析 Nuclei 模板 YAML
  const parseNucleiTemplate = (content: string, filename: string): TemplateEditorInitial => {
    const result: TemplateEditorInitial = {
      name: filename.replace(/\.(yaml|yml|json)$/, ''),
      type: 'nuclei',
      severity: 'medium',
      description: '',
      content: content,
      cveId: '',
      tags: [],
      author: '',
      enabled: true,
    }

    try {
      // 简单解析 YAML（不使用库，手动匹配关键字段）
      const lines = content.split('\n')

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i].trim()

        // 解析 id
        if (line.startsWith('id:')) {
          const id = line.replace('id:', '').trim().replace(/['"]/g, '')
          result.name = id
        }

        // 解析 name
        if (line.startsWith('name:')) {
          const name = line.replace('name:', '').trim().replace(/['"]/g, '')
          if (name) result.name = name
        }

        // 解析 author
        if (line.startsWith('author:')) {
          result.author = line.replace('author:', '').trim().replace(/['"]/g, '')
        }

        // 解析 severity
        if (line.startsWith('severity:')) {
          const severity = line.replace('severity:', '').trim().toLowerCase().replace(/['"]/g, '')
          if (['critical', 'high', 'medium', 'low', 'info'].includes(severity)) {
            result.severity = severity
          }
        }

        // 解析 description
        if (line.startsWith('description:')) {
          let desc = line.replace('description:', '').trim()
          // 处理多行描述
          if (desc === '|' || desc === '>') {
            desc = ''
            for (let j = i + 1; j < lines.length; j++) {
              const nextLine = lines[j]
              if (nextLine.match(/^\s{2,}/) || nextLine.trim() === '') {
                desc += nextLine.trim() + ' '
              } else {
                break
              }
            }
          }
          result.description = desc.replace(/['"]/g, '').trim()
        }

        // 解析 tags
        if (line.startsWith('tags:')) {
          const tagsStr = line.replace('tags:', '').trim().replace(/['"]/g, '')
          if (tagsStr) {
            result.tags = tagsStr.split(',').map(t => t.trim()).filter(Boolean)
          }
        }

        // 解析 cve-id
        if (line.includes('cve-id:') || line.includes('cveid:')) {
          // 可能是数组格式
          const nextLines: string[] = []
          for (let j = i + 1; j < Math.min(i + 5, lines.length); j++) {
            if (lines[j].trim().startsWith('-')) {
              nextLines.push(lines[j].trim().replace(/^-\s*/, '').replace(/['"]/g, ''))
            } else if (!lines[j].trim().startsWith('#')) {
              break
            }
          }
          if (nextLines.length > 0) {
            result.cveId = nextLines[0]
          } else {
            const cveMatch = line.match(/CVE-\d{4}-\d+/i)
            if (cveMatch) {
              result.cveId = cveMatch[0].toUpperCase()
            }
          }
        }
      }

      // 如果在 content 中找到 CVE 但没解析到，尝试全文搜索
      if (!result.cveId) {
        const cveMatch = content.match(/CVE-\d{4}-\d+/i)
        if (cveMatch) {
          result.cveId = cveMatch[0].toUpperCase()
        }
      }
    } catch (error) {
      console.error('Failed to parse YAML:', error)
    }

    return result
  }

  const pocs = data?.data?.list || []
  const total = data?.data?.total || 0
  const filtering = Boolean(debouncedSearch || origin)

  const getSeverityLabel = (severity: string) => {
    const labels: Record<string, string> = {
      critical: '严重',
      high: '高危',
      medium: '中危',
      low: '低危',
      info: '信息',
    }
    return labels[severity] || severity
  }
  const pocTypeLabel = (type: string) =>
    ({ nuclei: 'Neutron', neutron: 'Neutron', xray: 'Xray', custom: '自定义' })[type] || type

  const columns: TableProps<POC>['columns'] = [
    {
      title: '名称',
      dataIndex: 'name',
      key: 'name',
      ellipsis: true,
      render: (v: string, poc) => (
        <div className="flex items-center gap-1.5">
          <span className="font-medium max-w-xs truncate">{v}</span>
          {/* 已带受限协议的历史模板：可查看不可执行（§6.18） */}
          {pocHasRestrictedProtocols(poc) && (
            <span
              title="含 code/headless/file/workflows 协议块，本平台不可执行"
              className="shrink-0 rounded-chip border border-poison bg-poison-bg/40 px-1.5 py-px text-xs text-poison-text"
            >
              受限协议
            </span>
          )}
        </div>
      ),
    },
    {
      title: '类型',
      dataIndex: 'type',
      key: 'type',
      width: 100,
      render: (v: string) => <Tag>{pocTypeLabel(v)}</Tag>,
    },
    {
      title: '严重程度',
      dataIndex: 'severity',
      key: 'severity',
      width: 100,
      render: (v: string) => <Tag className={cn(getSeverityColor(v))}>{getSeverityLabel(v)}</Tag>,
    },
    {
      title: 'CVE',
      dataIndex: 'cveId',
      key: 'cveId',
      width: 130,
      render: (v: string) => v || '-',
    },
    {
      title: '标签',
      key: 'tags',
      width: 160,
      render: (_, poc) => (
        <div className="flex gap-1 flex-wrap max-w-32">
          {poc.tags?.slice(0, 2).map((tag) => (
            <Tag key={tag} className={cn('text-xs', badgeCls('secondary'))}>
              {tag}
            </Tag>
          ))}
          {poc.tags && poc.tags.length > 2 && (
            <Tag className={cn('text-xs', badgeCls('secondary'))}>+{poc.tags.length - 2}</Tag>
          )}
        </div>
      ),
    },
    {
      title: '启用',
      dataIndex: 'enabled',
      key: 'enabled',
      width: 80,
      render: (v: boolean, poc) => (
        <Switch
          checked={v}
          onChange={(checked) => toggleMutation.mutate({ id: poc.id, enabled: checked })}
        />
      ),
    },
    {
      title: '更新时间',
      dataIndex: 'updatedAt',
      key: 'updatedAt',
      width: 150,
      render: (v: string) => formatDate(v),
    },
    {
      title: '操作',
      key: 'actions',
      width: 220,
      render: (_, poc) => (
        <div className="flex items-center gap-0.5">
          <Button type="text" size="small" icon={<Eye className="h-3.5 w-3.5" />} onClick={() => setSelectedPOC(poc)}>
            查看
          </Button>
          {/* 在线调试（§6.18）：真实探测，operator+ 可见；nuclei 专属——
              xray/custom 模板缺 info.severity/YAML 形态，后端守卫必拒，
              不渲染必败入口 */}
          {canDebug && poc.type === 'nuclei' && (
            <Tooltip title="在单个目标上真实探测（需 operator 及以上）">
              <Button type="text" size="small" icon={<Play className="h-3.5 w-3.5" />} onClick={() => setDebugPOC(poc)}>
                调试
              </Button>
            </Tooltip>
          )}
          <Button type="text" size="small" icon={<PenLine className="h-3.5 w-3.5" />} onClick={() => openEditor(poc)}>
            编辑
          </Button>
          <Button
            type="text"
            size="small"
            danger
            icon={<Trash2 className="h-3.5 w-3.5" />}
            onClick={async () => {
              if (await confirm({ title: `确定删除「${poc.name}」吗？`, destructive: true })) {
                deleteMutation.mutate(poc.id)
              }
            }}
          >
            删除
          </Button>
        </div>
      ),
    },
  ]

  return (
    <div className="space-y-6">
      {syncAvailable && sync && (
        <div className="flex flex-wrap items-start gap-3 rounded-xl border border-border bg-card px-4 py-3 shadow-sm">
          <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-sky-500/10 text-sky-600">
            <GitBranch className="h-4 w-4" />
          </div>
          <div className="min-w-[240px] flex-1 space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <span className="font-medium">模板仓同步</span>
              {sync.running ? (
                <Tag color="processing" icon={<Loader2 className="inline h-3 w-3 animate-spin" />}>
                  同步中{sync.phase ? ` · ${sync.phase}` : ''}
                </Tag>
              ) : sync.state_error ? (
                <Tag color="warning" icon={<AlertTriangle className="inline h-3 w-3" />}>
                  上次同步失败
                </Tag>
              ) : sync.commit ? (
                <Tag color="success" icon={<CheckCircle2 className="inline h-3 w-3" />}>正常</Tag>
              ) : (
                <Tag>尚未成功同步</Tag>
              )}
              <span className="text-muted-foreground">
                当前生效版本：
                <code className="ml-1 rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
                  {sync.commit ? sync.commit.slice(0, 12) : '无'}
                </code>
              </span>
              <span className="text-muted-foreground">
                {sync.repo}
                {sync.ref ? `@${sync.ref}` : ''}
              </span>
            </div>
            <div className="text-muted-foreground flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
              <span>
                上次成功同步：
                {sync.synced_at && !sync.synced_at.startsWith('0001') ? formatDate(sync.synced_at) : '暂无'}
              </span>
              <span>每 {sync.interval_minutes || 30} 分钟检查一次</span>
              {syncData?.counts && (
                <span>
                  已落地：精选 POC {syncData.counts.pocs_curated ?? 0} · 镜像 POC {syncData.counts.pocs_mirror ?? 0}
                </span>
              )}
            </div>
            {sync.state_error && (
              <div className="rounded-md bg-amber-500/10 px-2.5 py-1.5 text-xs text-amber-700 dark:text-amber-300">
                上次同步失败：{sync.state_error}
                {sync.commit
                  ? `。当前仍使用上次成功的版本 ${sync.commit.slice(0, 8)}，已落地的模板不受影响。`
                  : '。尚无成功同步的版本，因此模板库还没有来自模板仓的内容。'}
                {sync.consecutive_failures > 0 ? ` 已连续失败 ${sync.consecutive_failures} 趟，系统会自动退避重试。` : ''}
              </div>
            )}
          </div>
          <div className="flex shrink-0 items-center gap-2">
            {isAdmin && (
              <Button
                size="small"
                icon={<RefreshCw className="h-3.5 w-3.5" />}
                loading={syncTriggerMutation.isPending}
                disabled={sync.running}
                onClick={() => syncTriggerMutation.mutate()}
              >
                立即同步
              </Button>
            )}
            {canDebug && (
              <Link to="/workshop/repo">
                <Button size="small" icon={<Settings2 className="h-3.5 w-3.5" />}>管理模板仓</Button>
              </Link>
            )}
          </div>
        </div>
      )}

      {/* 统计卡：全部取 /pocs/statistics 的全库聚合，不是当前页 10 条 */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {[
          { label: '模板总数', value: stats ? stats.total : '…', tone: 'text-sky-600' },
          { label: '有 CVE', value: stats ? (stats.with_cve ?? 0) : '…', tone: 'text-rose-600' },
          { label: '启用', value: stats ? stats.enabled : '…', tone: 'text-emerald-600' },
          { label: '已选', value: selectedIds.length, tone: 'text-amber-600' },
        ].map((c) => (
          <div key={c.label} className="rounded-xl border border-border bg-card px-3.5 py-3 shadow-sm">
            <div className="text-xs text-muted-foreground">{c.label}</div>
            <div className={cn('mt-1.5 font-mono text-2xl font-semibold tabular-nums', c.tone)}>
              {typeof c.value === 'number' ? c.value.toLocaleString() : c.value}
            </div>
          </div>
        ))}
      </div>

      {/* Hidden file input for single file import */}
      <input
        type="file"
        ref={fileInputRef}
        className="hidden"
        accept=".yaml,.yml,.json"
        onChange={handleFileChange}
      />
      <div className="flex flex-wrap justify-between items-center gap-2">
        <h1 className="text-2xl font-bold">POC 与模板</h1>
        <div className="flex flex-wrap gap-2">
          <Button size="small" onClick={() => refetch()}>
            <RefreshCw className="h-4 w-4 mr-2" />
            刷新
          </Button>
          <Button size="small" onClick={() => setImportOpen(true)}>
            <FileArchive className="h-4 w-4 mr-2" />
            批量导入 ZIP
          </Button>
          <Dropdown
            trigger={['click']}
            menu={{
              items: [
                {
                  key: 'file',
                  icon: <FileText className="h-4 w-4" style={{ fontSize: 0 }} />,
                  label: '导入单个文件 (YAML/JSON)',
                  onClick: () => handleImport(),
                },
                {
                  key: 'zip',
                  icon: <FileArchive className="h-4 w-4" style={{ fontSize: 0 }} />,
                  label: '批量导入 (ZIP包)',
                  onClick: () => setImportOpen(true),
                },
              ],
            }}
          >
            <Button size="small">
              <Upload className="h-4 w-4 mr-2" />
              导入
              <ChevronDown className="h-4 w-4 ml-2" />
            </Button>
          </Dropdown>
          <Button size="small" type="primary" onClick={handleCreate}>
            <Plus className="h-4 w-4 mr-2" />
            新建模板
          </Button>
          <Dropdown
            trigger={['click']}
            menu={{
              items: [
                {
                  key: 'clear',
                  danger: true,
                  icon: <Trash2 className="h-3.5 w-3.5" />,
                  label: clearAllMutation.isPending ? '清除中…' : '清除全部 POC（不可恢复）',
                  disabled: clearAllMutation.isPending || total === 0,
                  onClick: () => handleClearAll(),
                },
              ],
            }}
          >
            <Button size="small" icon={<MoreHorizontal className="h-4 w-4" />}>
              更多
            </Button>
          </Dropdown>
        </div>
      </div>

      {/* Search */}
      <div className="flex gap-4 items-center">
        <div className="relative flex-1 max-w-sm">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground z-10" />
          <Input
            placeholder="搜索POC..."
            className="pl-9"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <Select
          value={origin}
          onChange={(v) => setOrigin(v)}
          className="w-[170px]"
          options={[
            { value: '', label: '全部来源' },
            { value: 'manual', label: '手工录入' },
            { value: 'sentinel', label: 'Sentinel 发现' },
            { value: 'import', label: '导入' },
            { value: 'intel', label: '情报' },
          ]}
        />
        {selectedIds.length > 0 && (
          <Button
            type="primary"
            danger
            size="small"
            onClick={handleBatchDelete}
            disabled={batchDeleteMutation.isPending}
          >
            <Trash2 className="h-4 w-4 mr-2" />
            删除选中 ({selectedIds.length})
          </Button>
        )}
      </div>

      {/* Table */}
      <div className="border rounded-lg">
        {isError && <ErrorPanel error={error} onRetry={() => refetch()} />}
        <Table
          rowSelection={{
            selectedRowKeys: selectedIds,
            onChange: (keys) => setSelectedIds(keys as string[]),
          }}
          columns={columns}
          dataSource={pocs}
          rowKey="id"
          loading={isLoading}
          locale={{
            emptyText: filtering ? (
              <EmptyState
                title="没有符合条件的 POC"
                hints={['换个关键词，或把来源筛选切回「全部来源」']}
                className="border-0"
              />
            ) : (
              <EmptyState
                title="POC 库为空"
                hints={[
                  '模板仓同步成功后会按目录自动落地精选与镜像模板',
                  '也可以点右上角「新建模板」手工录入，或用「导入」上传已有 YAML/JSON',
                ]}
                className="border-0"
                actions={
                  canDebug ? (
                    <Link to="/workshop/repo">
                      <Button size="small" icon={<Settings2 className="h-3.5 w-3.5" />}>查看模板仓同步状态</Button>
                    </Link>
                  ) : undefined
                }
              />
            ),
          }}
          pagination={{
            current: page,
            pageSize: 10,
            total,
            showQuickJumper: true,
            // page_size 固定 10、无独立 pageSize 状态，不展示切换器
            showSizeChanger: false,
            hideOnSinglePage: true,
            onChange: (p) => setPage(p),
          }}
        />
      </div>

      {/* POC Detail Dialog */}
      <Modal
        open={!!selectedPOC}
        title={selectedPOC?.name}
        width={768}
        footer={null}
        onCancel={() => setSelectedPOC(null)}
      >
        <div className="space-y-4 py-2">
          <div className="grid grid-cols-3 gap-4">
            <div>
              <p className="text-sm text-muted-foreground">类型</p>
              <p className="font-medium">{selectedPOC?.type ? pocTypeLabel(selectedPOC.type) : '-'}</p>
            </div>
            <div>
              <p className="text-sm text-muted-foreground">CVE</p>
              <p className="font-medium">{selectedPOC?.cveId || '-'}</p>
            </div>
            <div>
              <p className="text-sm text-muted-foreground">作者</p>
              <p className="font-medium">{selectedPOC?.author || '-'}</p>
            </div>
          </div>
          {selectedPOC?.description && (
            <div>
              <p className="text-sm text-muted-foreground mb-1">描述</p>
              <p className="text-sm">{selectedPOC.description}</p>
            </div>
          )}
          {selectedPOC?.tags && selectedPOC.tags.length > 0 && (
            <div>
              <p className="text-sm text-muted-foreground mb-1">标签</p>
              <div className="flex gap-1 flex-wrap">
                {selectedPOC.tags.map((tag) => (
                  <Tag key={tag}>{tag}</Tag>
                ))}
              </div>
            </div>
          )}
          <div>
            <p className="text-sm text-muted-foreground mb-1">代码</p>
            <Input.TextArea
              value={selectedPOC?.content || ''}
              readOnly
              rows={10}
              className="font-mono text-sm"
            />
          </div>
        </div>
      </Modal>

      {/* 模板编辑器（新建 / 编辑源码 / 单文件导入回填共用） */}
      <TemplateEditorModal
        open={editorOpen}
        editing={editingPOC}
        initial={editorInitial}
        onCancel={() => setEditorOpen(false)}
        onSaved={() => setEditorOpen(false)}
      />

      {/* 在线调试面板（单模板 × 单目标，真实探测） */}
      <DebugPanelModal poc={debugPOC} onClose={() => setDebugPOC(null)} />

      {/* 批量导入 ZIP：拖拽/选择 .zip、上传中状态、结果与逐条错误、成功刷新 ['pocs'] */}
      <PocImportDialog
        open={importOpen}
        onClose={() => setImportOpen(false)}
        onImported={() => {
          setSelectedIds([])
          setPage(1)
        }}
      />
    </div>
  )
}

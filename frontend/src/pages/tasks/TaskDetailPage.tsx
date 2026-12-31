import { useState, useEffect } from 'react'
import { Link, useParams, useNavigate } from 'react-router-dom'
import {keepPreviousData, useQuery, useMutation, useQueryClient} from '@tanstack/react-query'
import {
  Button,
  Dropdown,
  Input,
  Progress,
  Select,
  Tabs,
  Tag,
} from 'antd'
import { taskApi, taskExportApi, type Task } from '@/api/tasks'
import { csvEscape } from '@/lib/csv'
import { collectionApi, type CollectionStage } from '@/api/collection'
import { resultApi, type ResultType } from '@/api/results'
import TaskTopologyView from '@/components/tasks/TaskTopologyView'
import TaskAssetsView from '@/components/tasks/TaskAssetsView'
import TaskProgressMatrix from '@/components/tasks/TaskProgressMatrix'
import { useToast } from '@/components/ui/use-toast'
import { useConfirm } from '@/components/common/confirm-provider'
import { getErrorMessage } from '@/lib/errors'
import TaskSettingsModal from './components/TaskSettingsModal'
import EditConfigModal from './components/EditConfigModal'
import { getStatusLabel } from './taskMeta'
import VulnDetailModal from './components/VulnDetailModal'
import {
  ClueResultsTable,
  DevFingerprintResultsTable,
  DirScanResultsTable,
  ExposureResultsTable,
  GenericResultsTable,
  JsClueResultsTable,
  PortResultsTable,
  SensitiveResultsTable,
  FileLeakResultsTable,
  SiteVerdictResultsTable,
  VhostResultsTable,
  ServiceResultsTable,
  SubdomainResultsTable,
  TakeoverResultsTable,
  UrlResultsTable,
  VulnResultsTable,
  type ResultsTableCtx,
} from './components/results'
import { cn, formatDate, getStatusColor } from '@/lib/utils'
import {
  ArrowLeft, Play, Pause, Square, Trash2, RotateCcw,
  Search, Download, Settings, ChevronDown, FileSpreadsheet,
  RefreshCw, Pencil, Loader2, Check, CircleDashed, XCircle
} from 'lucide-react'

// Tab 配置 - ID 对应后端 ResultType；assets 是任务级资产视图（非结果类型）。
// 爬虫页签已并入 URL（同一份 crawler 记录去重视图）、Web服务并入「端口与服务」（id 仍是 port），
// 旧 id 经 TAB_REMAP 映射，深链不会落到不存在的页签。
type VirtualTabId = 'wih' | 'js_clue' | 'dev_fp' | 'matrix'
type TaskTabId = ResultType | 'assets' | VirtualTabId
const DERIVED_TAB_SOURCES: Record<Exclude<VirtualTabId, 'matrix'>, { type: ResultType; source?: string; has?: string }> = {
  wih: { type: 'url', source: 'wih' },
  js_clue: { type: 'url', source: 'js_env_host,js_auth_hint' },
  dev_fp: { type: 'service', has: 'dev_findings' },
}
const tabConfig: { id: TaskTabId; label: string; countKeys?: string[] }[] = [
  { id: 'assets', label: '本次任务资产' },
  { id: 'matrix', label: '进度矩阵' },
  { id: 'subdomain', label: '子域名' },
  { id: 'takeover', label: '子域名接管' },
  { id: 'app', label: 'APP' },
  { id: 'miniapp', label: '小程序' },
  { id: 'url', label: 'URL' },
  { id: 'exposure', label: '暴露面' },
  { id: 'clue', label: '存量线索' },
  { id: 'wih', label: '接口探测', countKeys: ['source:wih'] },
  { id: 'js_clue', label: 'JS 线索', countKeys: ['source:js_env_host', 'source:js_auth_hint'] },
  { id: 'dev_fp', label: '二开特征', countKeys: ['has:dev_findings'] },
  { id: 'site_verdict', label: '站点判定' },
  { id: 'sensitive', label: '敏感信息' },
  { id: 'fileleak', label: '文件泄露' },
  { id: 'vhost', label: 'Vhost 绑定' },
  { id: 'dirscan', label: '目录扫描' },
  { id: 'vuln', label: '漏洞' },
  { id: 'port', label: '端口与服务' },
  { id: 'topology', label: '资产星图' },
]

// 旧页签 id → 现页签 id：stats 键与历史深链里仍会出现 crawler / service
const TAB_REMAP: Partial<Record<TaskTabId, TaskTabId>> = {
  crawler: 'url',
  service: 'port',
}

export default function TaskDetailPage() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  
  const [activeTab, setActiveTab] = useState<TaskTabId | null>(null)
  const [search, setSearch] = useState('')
  const [searchInput, setSearchInput] = useState('')
  const [selectedRows, setSelectedRows] = useState<string[]>([])
  // 「端口与服务」页签下段（Web 服务）独立分页与多选：与上段端口聚合表互不干扰
  const [servicePage, setServicePage] = useState(1)
  const [servicePageSize, setServicePageSize] = useState(20)
  const [serviceSelectedRows, setServiceSelectedRows] = useState<string[]>([])
  const [selectedVuln, setSelectedVuln] = useState<Record<string, unknown> | null>(null)
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [editOpen, setEditOpen] = useState(false)
  const [statusCodeFilter, setStatusCodeFilter] = useState<string>('all')
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  // 导出进行中（CSV / XLSX 共用）：按钮转圈并禁点，避免重复触发下载
  const [exporting, setExporting] = useState(false)

  // 所有 hooks 必须在条件返回之前调用
  const { data, isLoading } = useQuery({
    queryKey: ['task', id],
    queryFn: () => taskApi.getTask(id!),
    enabled: !!id,
    refetchInterval: (query) => {
      const task = query.state.data?.data
      return task?.status === 'running' ? 3000 : false
    },
  })

  // 任务运行中时结果页签跟随刷新（此前运行期间结果是「死」的，只能切页签重挂刷新）
  const taskRunning = data?.data?.status === 'running'

  // 信息收集阶段时间线：仅计划任务（父任务/阶段子任务）有 plan_id。
  // 查询失败不影响任务主体展示。
  const planId = data?.data?.planId
  const { data: collectionData } = useQuery({
    queryKey: ['collection-plan', planId],
    queryFn: () => collectionApi.getPlan(planId!),
    enabled: !!planId,
    refetchInterval: taskRunning ? 5000 : false,
  })

  // 获取结果统计
  const { data: statsData } = useQuery({
    queryKey: ['task-results-stats', id],
    queryFn: () => resultApi.getResultStats(id!),
    enabled: !!id,
    refetchInterval: taskRunning ? 5000 : false,
  })

  // 默认落在「本次任务资产」：任务详情的第一诉求是这个任务产出了什么，而不是某个结果类型的原始流水。
  // 其余页签按需点开，仍保留结果明细。
  const resultStats = statsData?.data || {}
  useEffect(() => {
    if (activeTab === null && statsData?.data) {
      setActiveTab('assets')
    }
  }, [statsData?.data, activeTab])

  // 确保 activeTab 有值后再查询结果
  // 回落值必须是 tabConfig 里存在的页签：'domain' 不在其中，初载时 Tabs 会短暂无选中项
  const currentTab = activeTab || 'assets'

  // 获取当前Tab的结果数据（dirscan时支持状态码筛选）
  const statusCodeNum = statusCodeFilter !== 'all' ? parseInt(statusCodeFilter) : undefined
  
  // 端口数据使用聚合 API
  const { data: portResultsData, isLoading: portResultsLoading } = useQuery({
    queryKey: ['task-port-results', id, page, pageSize, search],
    // 切筛选/翻页时保留上一份数据渲染，列表不塌陷（消除点击闪烁）
    placeholderData: keepPreviousData,
    queryFn: () => resultApi.getPortResults(id!, { page, pageSize, search }),
    enabled: !!id && currentTab === 'port',
    refetchInterval: taskRunning ? 5000 : false,
  })

  // 「端口与服务」下段：Web 服务指纹（type='service'），独立分页，搜索框与本页签共用
  const { data: serviceResultsData, isLoading: serviceResultsLoading } = useQuery({
    queryKey: ['task-results', id, 'service', servicePage, servicePageSize, search],
    placeholderData: keepPreviousData,
    queryFn: () => resultApi.getTaskResults(id!, { type: 'service', page: servicePage, pageSize: servicePageSize, search }),
    enabled: !!id && currentTab === 'port',
    refetchInterval: taskRunning ? 5000 : false,
  })

  // 其他类型使用通用 API
  const { data: resultsData, isLoading: resultsLoading } = useQuery({
    queryKey: ['task-results', id, currentTab, page, pageSize, search, statusCodeFilter],
    // 切筛选/翻页时保留上一份数据渲染，列表不塌陷（消除点击闪烁）
    placeholderData: keepPreviousData,
    queryFn: () => {
      const derived = (currentTab === 'wih' || currentTab === 'js_clue' || currentTab === 'dev_fp')
        ? DERIVED_TAB_SOURCES[currentTab]
        : null
      return resultApi.getTaskResults(id!, {
        type: derived ? derived.type : (currentTab as ResultType),
        page,
        pageSize,
        search,
        statusCode: currentTab === 'dirscan' ? statusCodeNum : undefined,
        source: derived?.source,
        has: derived?.has,
      })
    },
    enabled: !!id && !!activeTab && currentTab !== 'port' && currentTab !== 'assets' && currentTab !== 'topology' && currentTab !== 'matrix',
    refetchInterval: taskRunning ? 5000 : false,
  })

  // 任务操作 mutations
  const startMutation = useMutation({
    mutationFn: () => taskApi.startTask(id!),
    onSuccess: () => {
      toast({ title: '任务已开始' })
      queryClient.invalidateQueries({ queryKey: ['task', id] })
    },
    onError: () => toast({ title: '操作失败', variant: 'destructive' }),
  })

  const pauseMutation = useMutation({
    mutationFn: () => taskApi.pauseTask(id!),
    onSuccess: () => {
      toast({ title: '任务已暂停' })
      queryClient.invalidateQueries({ queryKey: ['task', id] })
    },
    onError: () => toast({ title: '操作失败', variant: 'destructive' }),
  })

  const resumeMutation = useMutation({
    mutationFn: () => taskApi.resumeTask(id!),
    onSuccess: () => {
      toast({ title: '任务已恢复' })
      queryClient.invalidateQueries({ queryKey: ['task', id] })
    },
    onError: () => toast({ title: '操作失败', variant: 'destructive' }),
  })

  const cancelMutation = useMutation({
    mutationFn: () => taskApi.cancelTask(id!),
    onSuccess: () => {
      toast({ title: '任务已停止' })
      queryClient.invalidateQueries({ queryKey: ['task', id] })
    },
    onError: () => toast({ title: '操作失败', variant: 'destructive' }),
  })

  const retryMutation = useMutation({
    mutationFn: () => taskApi.retryTask(id!),
    onSuccess: () => {
      toast({ title: '任务已重新启动' })
      queryClient.invalidateQueries({ queryKey: ['task', id] })
    },
    onError: () => toast({ title: '操作失败', variant: 'destructive' }),
  })

  const rescanMutation = useMutation({
    mutationFn: (fromScratch: boolean) => taskApi.rescanTask(id!, fromScratch),
    onSuccess: (_, fromScratch) => {
      toast({ title: fromScratch ? '任务已从头开始扫描' : '任务已继续扫描' })
      queryClient.invalidateQueries({ queryKey: ['task', id] })
    },
    onError: () => toast({ title: '操作失败', variant: 'destructive' }),
  })

  const deleteMutation = useMutation({
    mutationFn: () => taskApi.deleteTask(id!),
    onSuccess: () => {
      toast({ title: '任务已删除' })
      navigate('/tasks')
    },
    onError: () => toast({ title: '删除失败', variant: 'destructive' }),
  })

  // 计算派生状态
  const isOperating = startMutation.isPending || pauseMutation.isPending || 
    resumeMutation.isPending || cancelMutation.isPending || 
    retryMutation.isPending || deleteMutation.isPending || rescanMutation.isPending

  const task = data?.data
  const results: any[] = currentTab === 'port' 
    ? (portResultsData?.data?.list || [])
    : (resultsData?.data?.list || [])
  const total = currentTab === 'port'
    ? (portResultsData?.data?.total || 0)
    : (resultsData?.data?.total || 0)
  const isResultsLoading = currentTab === 'port' ? portResultsLoading : resultsLoading

  const updateConfigMutation = useMutation({
    mutationFn: (payload: { targets: string[]; config: Record<string, unknown> }) =>
      taskApi.updateTask(id!, { targets: payload.targets, config: { ...task!.config, ...payload.config } } as Partial<Task>),
    onSuccess: () => {
      toast({ title: '任务配置已更新' })
      setEditOpen(false)
      queryClient.invalidateQueries({ queryKey: ['task', id] })
    },
    onError: (e: unknown) =>
      toast({
        title: '保存失败',
        description: (e as { message?: string })?.message,
        variant: 'destructive',
      }),
  })

  const openEditConfig = () => {
    if (!task || task.status === 'running') return
    // 表单初值由 EditConfigModal 在 open 时自行从 task 初始化
    setEditOpen(true)
  }

  // 生成带统计数字的tabs
  // 页签只保留「这个任务会产生的结果类型」：
  // 全摆十几个页签时，爬虫任务的「子域名 / 子域名接管」永远是空的，看着像数据丢了。
  // 规则：本任务资产 / 资产星图常驻；其余命中实际结果数或任务 config.scan_types 才显示。
  // url 只读 crawler 记录（ListURLsByTask），源收敛为 ['crawler']；
  // port 页签含端口聚合（port_scan）与 Web 服务指纹（fingerprint）两段。
  const tabScanSources: Record<string, string[]> = {
    subdomain: ['subdomain'],
    takeover: ['takeover'],
    app: ['app'],
    miniapp: ['miniapp'],
    url: ['crawler'],
    sensitive: ['sensitive'],
    fileleak: ['file_leak'],
    vhost: ['vhost'],
    dirscan: ['dir_scan'],
    vuln: ['vuln_scan'],
    port: ['port_scan', 'fingerprint'],
    exposure: ['exposure_scan', 'service_identify'],
    clue: ['clue_hunt'],
    wih: ['api_probe'],
    js_clue: ['js_audit'],
    dev_fp: ['fingerprint'],
    site_verdict: ['dir_scan'],
  }
  const taskScanTypes: string[] = Array.isArray(task?.config?.scan_types) ? task.config.scan_types : []

  const tabCount = (tab: { id: TaskTabId; countKeys?: string[] }) =>
    (tab.countKeys || [String(tab.id)]).reduce((sum, k) => sum + (resultStats[k] || 0), 0)
  const tabs = tabConfig
    .filter((tab) => {
      if (tab.id === 'assets' || tab.id === 'topology' || tab.id === 'matrix') return true
      if (tabCount(tab) > 0) return true
      const sources = tabScanSources[String(tab.id)] || []
      return sources.some((src) => taskScanTypes.includes(src))
    })
    .map((tab) => ({
      ...tab,
      count: tabCount(tab),
    }))

  // 条件渲染 - 在所有 hooks 之后
  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-primary"></div>
      </div>
    )
  }

  if (!task) {
    return (
      <div className="flex flex-col items-center justify-center py-10">
        <div className="text-6xl mb-4">🔍</div>
        <h2 className="text-xl font-semibold text-foreground mb-2">任务不存在</h2>
        <p className="text-muted-foreground mb-6 text-center max-w-md">
          该任务可能已被删除，或任务ID无效。
          <br />
          <span className="text-xs text-muted-foreground/70">任务ID: {id}</span>
        </p>
        <Button type="primary" onClick={() => navigate('/tasks')}>返回任务列表</Button>
      </div>
    )
  }

  const handleSearch = () => {
    setSearch(searchInput)
    setPage(1)
  }

  // 导出 CSV（当前页签结果，现状保留）：转义与公式注入防护复用 lib/csv.ts（UI-DESIGN §9.4）
  const handleExport = async () => {
    if (currentTab === 'wih' || currentTab === 'js_clue' || currentTab === 'dev_fp') {
      toast({
        title: '该页签为派生视图，暂不支持按页签导出 CSV',
        description: '请使用「XLSX · 全维度工作簿」，或切换到对应的原始结果页签导出',
      })
      return
    }
    setExporting(true)
    try {
      const data = await resultApi.exportResults(id!, currentTab as ResultType)
      // 转换为CSV并下载
      const results = Array.isArray(data) ? data : (data as Record<string, unknown>)?.data || []
      const csvContent = convertToCSV(results as Record<string, unknown>[])
      const blob = new Blob(['\uFEFF' + csvContent], { type: 'text/csv;charset=utf-8;' })
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `${task?.name}-${currentTab}-${new Date().toISOString().slice(0, 10)}.csv`
      link.click()
      URL.revokeObjectURL(url)
      toast({ title: '导出成功' })
    } catch (e) {
      toast({ title: getErrorMessage(e, '导出失败'), variant: 'destructive' })
    } finally {
      setExporting(false)
    }
  }

  // 导出 XLSX（全维度工作簿）：走新端点 /api/exports/tasks/:id.xlsx，
  // 九张表（概览/站点/子域/IP/服务/证书/文件泄露/WIH/漏洞）由后端聚合生成。
  const handleExportXlsx = async () => {
    setExporting(true)
    try {
      await taskExportApi.exportXlsx(id!)
      toast({ title: '导出成功' })
    } catch (e) {
      toast({ title: getErrorMessage(e, '导出失败'), variant: 'destructive' })
    } finally {
      setExporting(false)
    }
  }

  // 转换为CSV格式：csvEscape 含引号/逗号/换行转义与公式注入防护（= + - @ 开头前置单引号）
  const convertToCSV = (data: Record<string, unknown>[]) => {
    if (data.length === 0) return ''
    const headers = Object.keys(data[0])
    const rows = data.map(item =>
      headers.map(h => csvEscape(String(item[h] ?? ''))).join(',')
    )
    return [headers.map(csvEscape).join(','), ...rows].join('\n')
  }

  // 删除任务：危险操作，先确认（替代原 AlertDialog）
  const handleDeleteTask = async () => {
    const ok = await confirm({
      title: '确认删除任务？',
      description: '此操作不可撤销。删除后，该任务及其所有相关数据将被永久删除。',
      confirmText: '删除',
      cancelText: '取消',
      destructive: true,
    })
    if (ok) deleteMutation.mutate()
  }

  // 10 个结果表共享的状态打包：表格只读字段，翻页/勾选/查看漏洞详情回调写回页面状态
  const resultsCtx: ResultsTableCtx = {
    results,
    total,
    page,
    pageSize,
    loading: isResultsLoading,
    selectedRows,
    onSelectedRowsChange: setSelectedRows,
    onPageChange: (p, s) => {
      setPage(p)
      setPageSize(s)
    },
    onViewVuln: setSelectedVuln,
  }

  // 「端口与服务」下段（Web 服务）专用 ctx：独立分页与选中行
  const serviceResultsCtx: ResultsTableCtx = {
    results: serviceResultsData?.data?.list || [],
    total: serviceResultsData?.data?.total || 0,
    page: servicePage,
    pageSize: servicePageSize,
    loading: serviceResultsLoading,
    selectedRows: serviceSelectedRows,
    onSelectedRowsChange: setServiceSelectedRows,
    onPageChange: (p, s) => {
      setServicePage(p)
      setServicePageSize(s)
    },
    onViewVuln: setSelectedVuln,
  }

  // 工具栏「批量删除」作用的选择行：端口与服务页签取下段（Web 服务）的选中行，
  // 其余页签取共享选中行（端口段的行键是 IP 不是结果 ID，不参与多选）
  const activeSelectedRows = currentTab === 'port' ? serviceSelectedRows : selectedRows

  // 渲染不同类型的表格
  const renderTable = () => {
    switch (currentTab) {
      case 'subdomain':
        return <SubdomainResultsTable ctx={resultsCtx} />
      case 'takeover':
        return <TakeoverResultsTable ctx={resultsCtx} />
      case 'url':
        return <UrlResultsTable ctx={resultsCtx} />
      case 'sensitive':
        return <SensitiveResultsTable ctx={resultsCtx} />
      case 'port':
        // 端口与服务：上段按 IP 聚合的端口表（带「Web 服务」标记列），
        // 下段 Web 服务指纹表整体平移，两段各自分页，功能与拆分前一致
        return (
          <div className="flex flex-col">
            <div className="flex items-center gap-2 px-6 pt-4 pb-1">
              <span className="text-sm font-medium">端口</span>
              {(resultStats['port'] || 0) > 0 && (
                <span className="text-xs bg-muted px-1.5 py-0.5 rounded tabular-nums">{resultStats['port']}</span>
              )}
            </div>
            <PortResultsTable ctx={resultsCtx} />
            <div className="flex items-center gap-2 border-t px-6 pt-4 pb-1">
              <span className="text-sm font-medium">Web 服务</span>
              {(resultStats['service'] || 0) > 0 && (
                <span className="text-xs bg-muted px-1.5 py-0.5 rounded tabular-nums">{resultStats['service']}</span>
              )}
            </div>
            <ServiceResultsTable ctx={serviceResultsCtx} />
          </div>
        )
      case 'fileleak':
        return <FileLeakResultsTable ctx={resultsCtx} />
      case 'vhost':
        return <VhostResultsTable ctx={resultsCtx} />
      case 'dirscan':
        return <DirScanResultsTable ctx={resultsCtx} />
      case 'vuln':
        return <VulnResultsTable ctx={resultsCtx} />
      case 'exposure':
        return <ExposureResultsTable ctx={resultsCtx} />
      case 'clue':
        return <ClueResultsTable ctx={resultsCtx} />
      case 'site_verdict':
        return <SiteVerdictResultsTable ctx={resultsCtx} />
      case 'wih':
        return <UrlResultsTable ctx={resultsCtx} />
      case 'js_clue':
        return <JsClueResultsTable ctx={resultsCtx} />
      case 'dev_fp':
        return <DevFingerprintResultsTable ctx={resultsCtx} />
      default:
        return <GenericResultsTable ctx={resultsCtx} />
    }
  }

  return (
    // 常规流式布局：此前用 -m-6 抵消 MainLayout 内边距做「满出血」页头，
    // md 以下布局 padding 是 16px 时会多抵 8px 导致内容贴边破版
    <div className="flex flex-col">
      {/* Header */}
      <div className="border-b bg-background px-1 py-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-4">
            <Button
              type="text"
              aria-label="返回任务列表"
              icon={<ArrowLeft className="h-5 w-5" />}
              onClick={() => navigate('/tasks')}
            />
            <div>
              <h1 className="text-xl font-semibold">{task.name}</h1>
              <div className="text-muted-foreground mt-1 max-w-[720px] truncate text-sm">
                目标：
                <span className="text-foreground font-mono">
                  {task.targets.length > 0 ? task.targets.join(', ') : '—'}
                </span>
              </div>
              <div className="flex items-center gap-2 mt-1">
                <Tag className={cn(getStatusColor(task.status), 'text-xs')}>
                  {getStatusLabel(task.status)}
                </Tag>
                {task.status === 'running' && (
                  <span className="text-sm text-blue-500 font-medium">
                    {task.progress}%
                    {task.progressDetails?.current_module && (
                      <span className="text-muted-foreground ml-1">
                        ({moduleLabels[task.progressDetails.current_module] || task.progressDetails.current_module})
                      </span>
                    )}
                  </span>
                )}
                <span className="text-muted-foreground text-sm">{task.type}</span>
                <span className="text-muted-foreground text-sm">•</span>
                <span className="text-muted-foreground text-sm">{formatDate(task.createdAt)}</span>
                {task.nodeId && (
                  <>
                    <span className="text-muted-foreground text-sm">•</span>
                    <span className="text-muted-foreground text-sm">执行节点: {task.nodeId}</span>
                  </>
                )}
                {task.status === 'running' && task.progressDetails?.elapsed_time && (
                  <>
                    <span className="text-muted-foreground text-sm">•</span>
                    <span className="text-muted-foreground text-sm">
                      已用: {task.progressDetails.elapsed_time}
                    </span>
                  </>
                )}
                {task.status === 'running' && task.progressDetails?.estimated_time_left && task.progressDetails.estimated_time_left !== '计算中...' && (
                  <>
                    <span className="text-muted-foreground text-sm">•</span>
                    <span className="text-muted-foreground text-sm">
                      剩余: {task.progressDetails.estimated_time_left}
                    </span>
                  </>
                )}
                {task.status === 'running' && task.progressDetails?.last_activity_at &&
                  Date.now() - new Date(task.progressDetails.last_activity_at).getTime() > 5 * 60 * 1000 && (
                    <>
                      <span className="text-muted-foreground text-sm">•</span>
                      <span className="text-amber-600 text-sm">已超过 5 分钟无模块活动，可能卡住</span>
                    </>
                  )}
              </div>
              {/* 进度区：running 实时刷新，completed/failed 定格最后状态——
                  失败时也能看到死在哪个模块 */}
              {(task.status === 'running' || task.progressDetails?.modules) && (
                <div className="mt-3 max-w-3xl">
                  <div className="flex items-center gap-3">
                    <Progress
                      percent={task.status === 'completed' ? 100 : task.progress}
                      showInfo={false}
                      strokeWidth={8}
                      className="flex-1"
                      trailColor="hsl(var(--muted))"
                    />
                    <span className="w-12 text-right text-sm font-medium tabular-nums">
                      {task.status === 'completed' ? 100 : task.progress}%
                    </span>
                  </div>
                  {task.progressDetails?.modules && (
                    <ModuleProgressBars details={task.progressDetails} />
                  )}
                </div>
              )}
            </div>
          </div>

          {collectionData?.data?.stages && (
            <CollectionStages stages={collectionData.data.stages} />
          )}
          
          {/* 操作按钮 */}
          <div className="flex items-center gap-2">
            <Button onClick={() => setSettingsOpen(true)}>
              <Settings className="h-4 w-4 mr-2" />
              任务设置
            </Button>
            <Button
              onClick={openEditConfig}
              disabled={isOperating || task.status === 'running'}
              title={task.status === 'running' ? '运行中不能改配置，请先点「停止」' : '修改任务目标与扫描配置'}
            >
              <Pencil className="h-4 w-4 mr-2" />
              编辑配置
            </Button>
            {task.status === 'pending' && (
              <Button type="primary" onClick={() => startMutation.mutate()} disabled={isOperating}>
                <Play className="h-4 w-4 mr-2" />
                开始
              </Button>
            )}
            {task.status === 'running' && (
              <>
                <Button onClick={() => pauseMutation.mutate()} disabled={isOperating}>
                  <Pause className="h-4 w-4 mr-2" />
                  暂停
                </Button>
                <Button danger onClick={() => cancelMutation.mutate()} disabled={isOperating}>
                  <Square className="h-4 w-4 mr-2" />
                  停止
                </Button>
              </>
            )}
            {task.status === 'paused' && (
              <>
                <Button type="primary" onClick={() => resumeMutation.mutate()} disabled={isOperating}>
                  <Play className="h-4 w-4 mr-2" />
                  继续
                </Button>
                <Button danger onClick={() => cancelMutation.mutate()} disabled={isOperating}>
                  <Square className="h-4 w-4 mr-2" />
                  停止
                </Button>
              </>
            )}
            {(task.status === 'failed' || task.status === 'cancelled') && (
              <Button type="primary" onClick={() => retryMutation.mutate()} disabled={isOperating}>
                <RotateCcw className="h-4 w-4 mr-2" />
                重试
              </Button>
            )}
            {(task.status === 'completed' || task.status === 'failed' || task.status === 'cancelled') && (
              <Dropdown
                trigger={['click']}
                menu={{
                  items: [
                    { key: 'continue', label: '继续未完成部分', onClick: () => rescanMutation.mutate(false) },
                    { key: 'scratch', label: '从头开始扫描（清空进度）', onClick: () => rescanMutation.mutate(true) },
                  ],
                }}
              >
                <Button disabled={isOperating}>
                  <RefreshCw className="h-4 w-4 mr-2" />
                  重新扫描
                </Button>
              </Dropdown>
            )}
            <Button
              danger
              aria-label="删除任务"
              icon={<Trash2 className="h-4 w-4" />}
              disabled={isOperating || task.status === 'running'}
              onClick={handleDeleteTask}
            />
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="bg-background px-6">
        <Tabs
          activeKey={currentTab}
          onChange={(key) => {
            setActiveTab(key as TaskTabId)
            setPage(1)
            setSelectedRows([])
            setServiceSelectedRows([])
          }}
          items={tabs.map((tab) => ({
            key: tab.id,
            label: (
              <span className="inline-flex items-center">
                {tab.label}
                {tab.count > 0 && (
                  <span className="ml-2 text-xs bg-muted px-1.5 py-0.5 rounded">
                    {tab.count}
                  </span>
                )}
              </span>
            ),
          }))}
        />
      </div>

      {/* Toolbar - 资产星图与本任务资产自带工具条 */}
      {currentTab !== 'topology' && currentTab !== 'assets' && currentTab !== 'matrix' && (
      <div className="border-b bg-background px-6 py-3">
        <div className="flex items-center gap-3">
          <div className="relative flex-1 max-w-md">
            <Search className="absolute left-3 top-1/2 z-10 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
            <Input
              placeholder="搜索"
              className="pl-9"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
            />
          </div>
          <Button size="small" onClick={handleSearch}>
            <Search className="h-4 w-4 mr-2" />
            搜索
          </Button>
          <Dropdown
            trigger={['click']}
            menu={{
              items: [
                { key: 'csv', label: 'CSV · 当前页签', icon: <Download className="h-4 w-4" />, onClick: handleExport },
                { key: 'xlsx', label: 'XLSX · 全维度工作簿', icon: <FileSpreadsheet className="h-4 w-4" />, onClick: handleExportXlsx },
              ],
            }}
          >
            <Button type="primary" size="small" loading={exporting}>
              <Download className="h-4 w-4 mr-2" />
              导出
              <ChevronDown className="h-4 w-4 ml-2" />
            </Button>
          </Dropdown>
          <Button
            size="small"
            icon={<RefreshCw className="h-4 w-4" />}
            onClick={() => {
              queryClient.invalidateQueries({ queryKey: ['task-results-stats', id] })
              queryClient.invalidateQueries({ queryKey: ['task-results', id] })
              queryClient.invalidateQueries({ queryKey: ['task-port-results', id] })
            }}
            title="刷新结果"
          >
            刷新结果
          </Button>
          {(() => {
            // 常驻渲染按需禁用：切 Tab 时工具栏几何形状不变
            const statusApplicable = currentTab === 'dirscan'
            return (
            <div className="flex items-center gap-1" title={statusApplicable ? undefined : '仅目录扫描结果支持按状态码筛选'}>
              <Select
                value={statusCodeFilter}
                onChange={(v) => { setStatusCodeFilter(v); setPage(1) }}
                className="w-28"
                placeholder="状态码"
                disabled={!statusApplicable}
                options={[
                  { value: 'all', label: '全部' },
                  { value: '200', label: '200' },
                  { value: '301', label: '301' },
                  { value: '302', label: '302' },
                  { value: '400', label: '400' },
                  { value: '401', label: '401' },
                  { value: '403', label: '403' },
                  { value: '404', label: '404' },
                  { value: '500', label: '500' },
                  { value: '502', label: '502' },
                  { value: '503', label: '503' },
                ]}
              />
              <Input
                type="number"
                placeholder="自定义"
                className="w-20 h-9"
                onChange={(e) => {
                  const val = e.target.value
                  setPage(1)
                  if (val === '' || val === '0') {
                    setStatusCodeFilter('all')
                  } else {
                    setStatusCodeFilter(val)
                  }
                }}
              />
            </div>
            )
          })()}
          <Dropdown
            trigger={['click']}
            menu={{
              items: [
                {
                  key: 'batch-delete',
                  label: '批量删除',
                  danger: true,
                  onClick: async () => {
                    const ok = await confirm({
                      title: `删除选中的 ${activeSelectedRows.length} 条结果？`,
                      description: '删除后不可恢复。',
                      destructive: true,
                    })
                    if (!ok) return
                    try {
                      await resultApi.batchDelete(activeSelectedRows)
                      toast({ title: '删除成功' })
                      if (currentTab === 'port') setServiceSelectedRows([])
                      else setSelectedRows([])
                      queryClient.invalidateQueries({ queryKey: ['task-results', id] })
                    } catch (e) {
                      toast({ title: getErrorMessage(e, '删除失败'), variant: 'destructive' })
                    }
                  },
                },
              ],
            }}
          >
            <Button size="small" disabled={activeSelectedRows.length === 0}>
              操作{activeSelectedRows.length > 0 ? ` (${activeSelectedRows.length})` : ''}
              <ChevronDown className="h-4 w-4 ml-2" />
            </Button>
          </Dropdown>
          <Button
            type="text"
            icon={<Settings className="h-4 w-4" />}
            onClick={() => setSettingsOpen(true)}
            title="任务设置"
          />
        </div>
      </div>
      )}

      <VulnDetailModal vuln={selectedVuln} onClose={() => setSelectedVuln(null)} />


      <EditConfigModal
        open={editOpen}
        task={task!}
        onClose={() => setEditOpen(false)}
        saving={updateConfigMutation.isPending}
        onSave={async (payload) => {
          await updateConfigMutation.mutateAsync(payload)
        }}
      />

      {/* Table Content or Topology View */}
            <TaskSettingsModal task={task} open={settingsOpen} onClose={() => setSettingsOpen(false)} />


      <div className={currentTab === 'topology' ? 'flex-1 overflow-hidden' : 'flex-1 overflow-auto'}>
        {currentTab === 'matrix' ? (
          <TaskProgressMatrix taskId={id!} taskStatus={task?.status} />
        ) : currentTab === 'topology' ? (
          <TaskTopologyView taskId={id!} taskName={task?.name || ''} />
        ) : currentTab === 'assets' ? (
          <TaskAssetsView
            taskId={id!}
            taskStatus={task?.status}
            stats={resultStats as Record<string, number>}
            onOpenTab={(tab) => setActiveTab(TAB_REMAP[tab as TaskTabId] ?? (tab as TaskTabId))}
            projectId={(task as any)?.project_id}
          />
        ) : (
          renderTable()
        )}
      </div>
    </div>
  )
}

const moduleLabels: Record<string, string> = {
  SubdomainScan: '子域名枚举',
  DomainVerify: '域名验证',
  PortPreparation: '端口预处理',
  PortScan: '端口扫描',
  Fingerprint: '指纹识别',
  VulnScan: '漏洞扫描',
  Crawler: 'Web 爬虫',
  DirScan: '目录扫描',
  Sensitive: '敏感信息',
  WihProbe: '信息探测',
}

// 模块在流水线里的先后顺序，用于进度条组排序；未登记的模块追加在尾部
const moduleOrder = [
  'SubdomainScan',
  'DomainVerify',
  'PortPreparation',
  'PortScan',
  'Fingerprint',
  'WihProbe',
  'VulnScan',
  'Crawler',
  'DirScan',
  'Sensitive',
]

// 模块明细进度条组：每个模块一行（名称 + 进度条 + 处理量/产出量）。
// 失败的任务也显示——能看到死在哪个模块、跑到多少。
const stageLabel: Record<string, string> = {
  plan: '计划',
  s1_domains: 'S1 域名收集',
  s2_probe: 'S2 探活',
  s3a_crawl: 'S3a 爬虫',
  s3b_ports: 'S3b 端口',
  s4_enrich: 'S4 尾部刻画',
}

function CollectionStages({ stages }: { stages: CollectionStage[] }) {
  if (!stages.length) return null
  const statusColor: Record<string, string> = {
    completed: 'text-emerald-600',
    running: 'text-blue-500',
    failed: 'text-red-500',
    skipped: 'text-amber-600',
    pending: 'text-muted-foreground',
  }
  return (
    <div className="mt-3 max-w-3xl">
      <div className="mb-2 text-sm font-medium">信息收集阶段</div>
      <div className="flex flex-wrap gap-2">
        {stages.map((s) => (
          <div key={s.stage} className="min-w-[190px] rounded border bg-background px-3 py-2 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium">{stageLabel[s.stage] || s.stage}</span>
              <span className={cn('font-medium', statusColor[s.status] || 'text-muted-foreground')}>
                {s.status}
              </span>
            </div>
            {s.task_name && <div className="text-muted-foreground mt-1 truncate">{s.task_name}</div>}
            {s.skip_reason && <div className="mt-1 text-amber-600">跳过：{s.skip_reason}</div>}
            <div className="text-muted-foreground mt-1">进度 {s.task_progress ?? 0}%</div>
            {s.task_id && (
              <Link className="mt-1 inline-block text-primary hover:underline" to={`/tasks/${s.task_id}`}>
                查看子任务
              </Link>
            )}
          </div>
        ))}
      </div>
    </div>
  )
}

function ModuleProgressBars({
  details,
}: {
  details: NonNullable<Task['progressDetails']>
}) {
  const modules = details.modules ?? {}
  const names = [
    ...moduleOrder.filter((m) => modules[m]),
    ...Object.keys(modules).filter((m) => !moduleOrder.includes(m)),
  ]
  if (names.length === 0) return null

  return (
    <div className="mt-3 grid gap-x-8 gap-y-1.5 sm:grid-cols-2">
      {names.map((name) => {
        const mp = modules[name]
        const running = mp.status === 'running'
        const completed = mp.status === 'completed'
        // 阶段异常态（UI-DESIGN §6.9）：failed 模块红色叉标 ＋ 失败原因悬浮，
        // 不再与未开始共享置灰态（§6.9 2026-12-30）
        const failed = mp.status === 'failed'
        const percent = completed ? 100 : Math.min(100, Math.max(0, mp.progress || 0))
        const countText =
          mp.total > 0
            ? `${mp.processed}/${mp.total}`
            : `${mp.processed}`
        const icon = running ? (
          <Loader2 className="text-primary size-3 animate-spin" />
        ) : failed ? (
          <XCircle className="text-destructive size-3" />
        ) : completed ? (
          <Check className="text-muted-foreground size-3" />
        ) : (
          <CircleDashed className="text-muted-foreground size-3" />
        )
        return (
          <div
            key={name}
            title={failed ? mp.error || '阶段失败' : undefined}
            className={cn('flex items-center gap-2.5 text-xs', failed && 'text-destructive', !completed && !running && !failed && 'opacity-60')}
          >
            <span className="flex w-24 shrink-0 items-center gap-1.5">
              {icon}
              <span className={cn('truncate', running ? 'text-foreground font-medium' : failed ? 'text-destructive' : 'text-muted-foreground')}>
                {moduleLabels[name] || name}
              </span>
            </span>
            <Progress
              percent={percent}
              showInfo={false}
              size={['100%', 4]}
              className="flex-1"
              trailColor="hsl(var(--muted))"
              strokeColor={failed ? 'hsl(var(--destructive))' : undefined}
            />
            <span className={cn('w-28 shrink-0 text-right tabular-nums', failed ? 'text-destructive' : 'text-muted-foreground')}>
              {failed ? '失败' : `${percent >= 1 ? `${Math.round(percent)}% · ` : ''}${countText}${mp.output > 0 ? ` · 产出 ${mp.output}` : ''}`}
            </span>
          </div>
        )
      })}
    </div>
  )
}

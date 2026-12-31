import { useState, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Button, Collapse, Input, Select, Tag } from 'antd'
import { taskApi, templateApi, TaskConfig, TaskTemplate } from '@/api/tasks'
import TaskTemplatesDialog from '@/components/tasks/TaskTemplatesDialog'
import { assetApi } from '@/api/assets'
import { dictionaryApi } from '@/api/sources'
import { nodeApi } from '@/api/nodes'
import { proxyPoolApi } from '@/api/proxyPool'
import { useToast } from '@/components/ui/use-toast'
import {
  Compass,
  FolderSearch,
  Globe,
  Network,
  Play,
  ShieldAlert,
  SlidersHorizontal,
  type LucideIcon,
} from 'lucide-react'
import { cn } from '@/lib/utils'
import { splitScanTypes, STANDALONE_LABELS } from '@/lib/scanTypes'
import ScanModulePicker from '@/components/tasks/ScanModulePicker'

// 有独立参数面板的模块（其余模块只沿用扫描节奏与高级选项里的通用参数）
const MODULES_WITH_PARAMS = new Set(['port_scan', 'vuln_scan', 'subdomain', 'crawler', 'dir_scan'])

/** 逗号 / 空格 / 中文逗号分隔的列表输入 → 去重后的字符串数组（空输入返回 undefined 以省略字段） */
function splitListInput(raw: string): string[] | undefined {
  const list = Array.from(
    new Set(
      raw
        .split(/[\s,，]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  )
  return list.length > 0 ? list : undefined
}

/** 模块专属参数小节外壳：图标 + 标题 + 依赖/说明提示 + 参数字段 */
function ModuleParamSection({
  icon: Icon,
  iconClass,
  title,
  description,
  children,
}: {
  icon: LucideIcon
  iconClass: string
  title: string
  description: ReactNode
  children: ReactNode
}) {
  return (
    <div className="rounded-lg border border-border bg-background/60 p-3">
      <div className="mb-2.5 flex items-start gap-2">
        <span
          className={cn(
            'mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-md border',
            iconClass,
          )}
        >
          <Icon className="h-3.5 w-3.5" />
        </span>
        <div className="min-w-0">
          <h4 className="text-sm font-medium text-foreground">{title}</h4>
          <p className="text-xs leading-relaxed text-muted-foreground">{description}</p>
        </div>
      </div>
      <div className="space-y-3">{children}</div>
    </div>
  )
}

// 页面入口默认配置：信息收集预设。
// scanTypes 留空表示「由后端 CollectionModuleSet 决定（除漏洞验证外全跑）」，
// collection_mode=auto 让后端按工具可用性/目标规模决定单链还是分阶段。
// 对话框入口保持旧的端口扫描默认，避免影响既有批量建任务流程。
const PAGE_DEFAULT_CONFIG: TaskConfig = {
  scanTypes: [],
  collection_mode: 'auto',
  port_scan_mode: 'quick',
  timeout: 30,
  concurrent: 0,
  rate_per_sec: 10,
  target_delay_ms: 300,
}

// 对话框入口（原 TaskCreateDialog）默认配置：单模块 + 端口范围 + 扫描节奏
const DIALOG_DEFAULT_CONFIG: TaskConfig = {
  scanTypes: ['port_scan'],
  port_scan_mode: 'quick',
  portRange: '1-65535',
  timeout: 30,
  concurrent: 0,
  rate_per_sec: 10,
  target_delay_ms: 300,
}

// 检测目标类型
function detectTargetType(target: string): string {
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(target)) return 'ip'
  if (/^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(target)) return 'cidr'
  if (/^https?:\/\//.test(target)) return 'url'
  if (/^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$/.test(target)) return 'domain'
  return 'unknown'
}

export interface TaskCreateFormProps {
  /** 入口差异（保持两种入口的提交行为不变）：
   *  - dialog：config 额外补 snake_case 的 scan_types；提交时自动把输入框内未添加的目标并入
   *  - page：config 原样提交；提交时只认已添加到列表的目标 */
  variant?: 'dialog' | 'page'
  /** 预选归属项目：从项目详情 / URL project_id 进入时传入 */
  initialProjectId?: number
  /** 创建成功回调：外壳负责关闭对话框 / 跳转任务列表 */
  onCreated?: () => void
  /** 取消回调：外壳负责关闭对话框 / 返回任务列表 */
  onCancel?: () => void
  /** 暂停模板/字典等查询（对话框关闭时传 false） */
  queriesEnabled?: boolean
}

/**
 * 创建扫描任务的共享表单体：TaskCreateDialog（弹窗）与 TaskCreatePage（页面）共用，
 * 拥有全部 formData 状态、校验、提交与字段 UI（antd）。
 */
export default function TaskCreateForm({
  variant = 'dialog',
  initialProjectId,
  onCreated,
  onCancel,
  queriesEnabled = true,
}: TaskCreateFormProps) {
  const { toast } = useToast()
  const queryClient = useQueryClient()

  const [formData, setFormData] = useState(() => ({
    name: '',
    description: '',
    config: variant === 'page' ? PAGE_DEFAULT_CONFIG : DIALOG_DEFAULT_CONFIG,
  }))

  // 直接输入的目标
  const [directTargets, setDirectTargets] = useState<string[]>([])
  const [targetInput, setTargetInput] = useState('')
  // 归属项目：扫描结果自动并入该项目的资产
  const [projectId, setProjectId] = useState(initialProjectId ?? 0)
  // 任务模板：套用模块组合与节奏
  const [templateId, setTemplateId] = useState('')
  const [templatesOpen, setTemplatesOpen] = useState(false)
  // 扫描节点：空 = 跟随默认节点（后端解析），填 node_id = 指定节点
  const [nodeId, setNodeId] = useState('')
  // 任务出口（UI-DESIGN §6.24）：空 = 跟随三域策略；选了代理池里的 socks5 节点时端口扫描 /
  // 目录扫描 / 爬虫经它出网。只是个引用，出口 URL 不进表单与任务配置
  const [egressId, setEgressId] = useState(0)
  // 漏洞扫描的 POC 模板 ID 草稿（逗号分隔原样保留，提交时拆成 pocIds: string[]）
  const [pocIdsDraft, setPocIdsDraft] = useState('')

  const templatesRes = useQuery({
    queryKey: ['task-templates'],
    queryFn: () => templateApi.list(),
    enabled: queriesEnabled,
  })
  const templates: TaskTemplate[] = templatesRes.data?.data ?? []
  const selectedScanTypes = formData.config.scanTypes || []
  const activeTemplate = templateId ? templates.find((item) => item.id === templateId) : undefined
  const templateScanCount = (activeTemplate?.config?.scan_types || activeTemplate?.config?.scanTypes || []).length
  const isCollectionMode = variant !== 'dialog' && Boolean(formData.config.collection_mode)
  const modulesWithParams = selectedScanTypes.filter((id) => MODULES_WITH_PARAMS.has(id))
  // 模块参数面板里「爬虫 / 子域」依赖的参数开关
  const crawlerEnabled = selectedScanTypes.includes('crawler')
  const subdomainEnabled = selectedScanTypes.includes('subdomain')

  const updateConfig = (patch: Partial<TaskConfig>) => {
    setFormData((prev) => ({ ...prev, config: { ...prev.config, ...patch } }))
  }

  const handleScanTypesChange = (next: string[]) => {
    updateConfig({ scanTypes: next })
  }

  const clearScanTypes = () => {
    updateConfig({ scanTypes: [] })
  }

  const { data: projectsRes } = useQuery({
    queryKey: ['projects'],
    queryFn: () => assetApi.projects(),
  })
  const projects = projectsRes?.data ?? []

  const subDicts = useQuery({
    queryKey: ['task-dicts', 'subdomain'],
    queryFn: () => dictionaryApi.list({ type: 'subdomain', page: 1, page_size: 100 }),
    enabled: queriesEnabled,
  })
  const dirDicts = useQuery({
    queryKey: ['task-dicts', 'directory'],
    queryFn: () => dictionaryApi.list({ type: 'directory', page: 1, page_size: 100 }),
    enabled: queriesEnabled,
  })
  const subDictList = subDicts.data?.data ?? []
  const dirDictList = dirDicts.data?.data ?? []
  // 扫描节点选项 + 系统默认节点（不选 = 使用系统默认节点）
  const nodes = useQuery({
    queryKey: ['scan-nodes-options'],
    queryFn: () => nodeApi.getNodes({ page: 1, pageSize: 100 }),
    enabled: queriesEnabled,
  })
  const defaultNode = useQuery({
    queryKey: ['default-scan-node'],
    queryFn: () => nodeApi.getDefaultNode(),
    enabled: queriesEnabled,
  })
  // 代理型出口节点（type=proxy）不领任务，不出现在执行节点候选里
  const nodeOptions = (nodes.data?.data.list ?? []).filter((n) => n.type !== 'proxy')
  // 出口候选：代理池里的 socks5 节点（代理池是管理员接口，非管理员读不到时下拉给出提示）
  const egressOptions = useQuery({
    queryKey: ['proxy-pool-nodes', 'egress-options'],
    queryFn: () => proxyPoolApi.listNodes({ page: 1, page_size: 100 }),
    enabled: queriesEnabled,
  })
  const egressList = (egressOptions.data?.data ?? []).filter((n) => n.type === 'socks5')
  const defaultNodeLabel = defaultNode.data?.data?.node
    ? `默认节点（${defaultNode.data.data.node.name}）`
    : defaultNode.data?.data?.node_id
      ? `默认节点（${defaultNode.data.data.node_id}）`
      : '默认节点（未设置，任意在线节点）'

  // 创建任务（拆单提交：成功/失败提示统一在 handleSubmit 里收口）
  const createMutation = useMutation({
    mutationFn: taskApi.createTask,
  })

  const resetForm = () => {
    setFormData({
      name: '',
      description: '',
      config: variant === 'page' ? PAGE_DEFAULT_CONFIG : DIALOG_DEFAULT_CONFIG,
    })
    setDirectTargets([])
    setTemplateId('')
    setTargetInput('')
    setProjectId(initialProjectId ?? 0)
    setNodeId('')
    setEgressId(0)
    setPocIdsDraft('')
  }

  // 添加直接输入的目标
  const addDirectTargets = () => {
    if (!targetInput.trim()) return
    const newTargets = targetInput
      .split(/[\n,\s]+/)
      .map(t => t.trim())
      .filter(t => t.length > 0)
    const uniqueTargets = [...new Set([...directTargets, ...newTargets])]
    setDirectTargets(uniqueTargets)
    setTargetInput('')
  }

  const removeDirectTarget = (target: string) => {
    setDirectTargets(directTargets.filter(t => t !== target))
  }

  // 根据选择的扫描类型自动确定任务类型
  const getTaskType = (scanTypes: string[]): string => {
    if (scanTypes.length === 0) return 'port_scan'
    if (scanTypes.length === 1) {
      // 单一扫描类型直接返回对应类型
      return scanTypes[0]
    }
    // 多种扫描类型使用 custom 模式，后端根据 scanTypes 执行对应模块
    return 'custom'
  }

  const handleSubmit = async () => {
    if (!formData.name.trim()) {
      toast({ title: '请输入任务名称', variant: 'destructive' })
      return
    }
    if (!projectId) {
      toast({
        title: '请选择归属资产组',
        description: '扫描结果会并入该资产组的资产',
        variant: 'destructive',
      })
      return
    }

    // 验证目标 - 只支持直接输入模式
    let targets: string[] = directTargets
    // 对话框旧行为：提交时把输入框内未添加的目标自动并入
    if (variant === 'dialog' && targetInput.trim()) {
      const newTargets = targetInput
        .split(/[\n,\s]+/)
        .map(t => t.trim())
        .filter(t => t.length > 0)
      targets = [...new Set([...targets, ...newTargets])]
    }

    if (targets.length === 0) {
      toast({ title: '请输入至少一个扫描目标', variant: 'destructive' })
      return
    }

    const isCollection = Boolean(formData.config.collection_mode)
    if (!isCollection && (formData.config.scanTypes?.length ?? 0) === 0) {
      toast({ title: '请选择至少一种扫描类型', variant: 'destructive' })
      return
    }
    // 端口扫描（含信息收集预设，预设也可能用到自定义端口）选了 custom 模式时必须给端口范围
    const portScanInEffect = isCollection || (formData.config.scanTypes || []).includes('port_scan')
    if (
      portScanInEffect &&
      formData.config.port_scan_mode === 'custom' &&
      !(formData.config.portRange || '').trim()
    ) {
      toast({
        title: '请填写自定义端口范围',
        description: '端口模式为「自定义端口范围」时必填，例如 80,443,8080-8090',
        variant: 'destructive',
      })
      return
    }

    const types = [...new Set(targets.map(detectTargetType))]
    const targetType = types.length === 1 ? types[0] : 'mixed'

    // 转换配置字段为后端格式：对话框旧行为会额外补 snake_case 的 scan_types，页面旧行为原样提交
    const configForBackend = (cfg: TaskConfig) =>
      variant === 'dialog' ? { ...cfg, scan_types: cfg.scanTypes } : cfg

    // 独立执行器类型（服务识别/暴露面探测/存量线索）与流水线阶段不同执行器，
    // 勾选组合时自动拆成多个任务一次提交：流水线阶段合一个 custom 任务，
    // 每个独立类型单独一个任务——不再限制「只能勾一项」。拆分规则见 lib/scanTypes.ts。
    const { pipelineTypes, standaloneTypes } = splitScanTypes(formData.config.scanTypes || [])

    const jobs: Array<{ label: string; type: string; config: TaskConfig }> = []
    if (isCollection) {
      // 信息收集预设：scan_types 留空，后端按 CollectionModuleSet 展开；
      // 若用户显式勾了流水线模块，则作为高级覆盖继续传。
      jobs.push({
        label: '',
        type: 'collection',
        config: { ...formData.config, scanTypes: pipelineTypes },
      })
    } else if (pipelineTypes.length > 0) {
      jobs.push({
        label: '',
        type: getTaskType(pipelineTypes),
        config: { ...formData.config, scanTypes: pipelineTypes },
      })
    }
    for (const t of standaloneTypes) {
      jobs.push({
        label: ` · ${STANDALONE_LABELS[t]}`,
        type: t,
        config: { ...formData.config, scanTypes: [t] },
      })
    }

    try {
      let failed = 0
      for (const j of jobs) {
        try {
          await createMutation.mutateAsync({
            name: formData.name + j.label,
            projectId,
            type: j.type,
            targets: targets,
            targetType: targetType,
            description: formData.description,
            config: configForBackend(j.config),
            // 未选节点时不带 node_id（跟随系统默认节点）
            ...(nodeId ? { nodeId } : {}),
            // 未选出口时不带 egress_id（跟随三域策略）
            ...(egressId ? { egressId } : {}),
          })
        } catch (e) {
          failed++
          toast({
            title: `${j.label ? formData.name + j.label : '任务'}创建失败`,
            description: (e as Error)?.message,
            variant: 'destructive',
          })
        }
      }
      if (jobs.length > failed) {
        toast({
          title: failed > 0 ? `已创建 ${jobs.length - failed}/${jobs.length} 个任务` : `已创建 ${jobs.length} 个任务`,
          description: jobs.length > 1 ? '独立执行器类型已自动拆单' : undefined,
        })
        queryClient.invalidateQueries({ queryKey: ['tasks'] })
        onCreated?.()
        if (variant === 'dialog') resetForm()
      }
    } catch {
      // 不应到这里：内部已逐个兜底
    }
  }

  // 套用模板：只覆盖「扫什么 + 扫多快」，名称/目标/项目保持用户已填的内容
  const applyTemplate = (t: TaskTemplate) => {
    const cfg = t.config || {}
    setTemplateId(t.id)
    setFormData((prev) => ({
      ...prev,
      config: {
        ...prev.config,
        scanTypes: cfg.scan_types || cfg.scanTypes || prev.config.scanTypes,
        rate_per_sec: cfg.rate_per_sec ?? prev.config.rate_per_sec,
        target_delay_ms: cfg.target_delay_ms ?? prev.config.target_delay_ms,
        port_scan_mode: cfg.port_scan_mode ?? prev.config.port_scan_mode,
      } as TaskConfig,
    }))
  }

  return (
    <div className="space-y-4">
      {/* 策略：一键套用模块组合与节奏（UI-DESIGN §8 术语：任务模板改称策略） */}
      <div className="flex items-end gap-2">
        <div className="flex-1 space-y-1.5">
          <label className="text-sm font-medium">从策略创建</label>
          <Select
            className="w-full"
            value={templateId || 'none'}
            onChange={(v) => {
              if (v === 'none') {
                setTemplateId('')
                return
              }
              const t = templates.find((item) => item.id === v)
              if (t) applyTemplate(t)
            }}
            placeholder="不使用策略"
            options={[
              { value: 'none', label: '不使用策略' },
              ...templates.map((t) => ({ value: t.id, label: t.name })),
            ]}
          />
        </div>
        <Button size="small" className="h-9" onClick={() => setTemplatesOpen(true)}>
          管理策略
        </Button>
      </div>

      {/* 策略套用提示：当前策略名称 / 描述 / 策略内模块数 / 已选模块数，可一键清空模块 */}
      {activeTemplate && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-lg border border-primary/25 bg-primary/5 px-3 py-2 text-xs">
          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-1">
            <span className="rounded bg-primary/10 px-1.5 py-px font-medium text-primary">
              已套用策略
            </span>
            <span className="font-medium text-foreground">{activeTemplate.name}</span>
            {activeTemplate.description && (
              <span className="min-w-0 text-muted-foreground">{activeTemplate.description}</span>
            )}
            <span className="text-muted-foreground">
              策略含 {templateScanCount} 个模块 · 当前已选 {selectedScanTypes.length} 个
            </span>
          </div>
          <Button
            size="small"
            type="text"
            className="h-6 shrink-0 px-2 text-xs text-muted-foreground hover:text-foreground"
            onClick={clearScanTypes}
          >
            清空模块
          </Button>
        </div>
      )}

      {/* 任务名称 + 任务描述 */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div className="space-y-1.5">
          <label className="text-sm font-medium">
            任务名称 <span className="text-destructive">*</span>
          </label>
          <Input
            placeholder="输入任务名称"
            value={formData.name}
            onChange={(e) => setFormData({ ...formData, name: e.target.value })}
          />
        </div>
        <div className="space-y-1.5">
          <label className="text-sm font-medium">任务描述</label>
          <Input
            placeholder="可选"
            value={formData.description}
            onChange={(e) => setFormData({ ...formData, description: e.target.value })}
          />
        </div>
      </div>

      {/* 归属项目：扫描结果自动并入该项目资产 */}
      <div className="space-y-1.5">
        <label className="text-sm font-medium">
          归属资产组 <span className="text-destructive">*</span>
        </label>
        <Select
          className="w-full"
          value={projectId ? String(projectId) : undefined}
          onChange={(v) => setProjectId(Number(v))}
          placeholder="选择资产组"
          options={projects.map((p) => ({ value: String(p.id), label: `${p.name}（${p.code}）` }))}
        />
        <p className="text-xs text-muted-foreground">
          扫描发现的子域、服务会自动归并到该资产组的资产里
        </p>
      </div>

      {/* 扫描目标（基本信息段：策略 / 名称 / 资产组 / 目标） */}
      <div className="space-y-1.5">
        <div className="flex items-center justify-between">
          <label className="text-sm font-medium">
            扫描目标 <span className="text-destructive">*</span>
          </label>
          <span className="text-xs text-muted-foreground">{directTargets.length} 个目标</span>
        </div>
        <Input.TextArea
          placeholder="输入目标，每行一个或用逗号/空格分隔&#10;支持：IP / 域名 / URL / CIDR"
          value={targetInput}
          onChange={(e) => setTargetInput(e.target.value)}
          onBlur={addDirectTargets}
          className="min-h-[80px] font-mono text-sm"
          style={{ resize: 'none' }}
        />
        {directTargets.length > 0 && (
          <div className="flex max-h-[60px] flex-wrap gap-1.5 overflow-auto rounded-md bg-muted/50 p-2">
            {directTargets.map((target, i) => (
              <Tag
                key={i}
                className="font-mono text-xs"
                closable
                onClose={() => removeDirectTarget(target)}
              >
                {target}
              </Tag>
            ))}
          </div>
        )}
      </div>

      {/* 信息收集执行模式：仅页面入口展示；对话框变体保持旧行为 */}
      {variant !== 'dialog' && (
        <div className="space-y-1.5">
          <label className="text-sm font-medium">执行模式</label>
          <Select
            className="w-full"
            value={formData.config.collection_mode || 'off'}
            onChange={(v) =>
              setFormData((prev) => ({
                ...prev,
                config: { ...prev.config, collection_mode: v === 'off' ? '' : v },
              }))
            }
            options={[
              { value: 'auto', label: '自动（推荐）：环境好走单链，工具缺失/目标过大时切分阶段' },
              { value: 'full', label: '单链：一次流水线跑完（默认全量，除漏洞验证）' },
              { value: 'staged', label: '分阶段：域名 → 探活 → 爬虫/端口 → 尾部刻画' },
              { value: 'off', label: '关闭信息收集预设：按下方勾选模块执行' },
            ]}
          />
          <p className="text-xs text-muted-foreground">
            信息收集默认开启子域、接管、探活、端口、指纹、爬虫、JS/接口、目录、敏感；漏洞验证默认关闭。
          </p>
        </div>
      )}

      {/* 扫描模块：分组卡片选择器（分组 / 图标 / 配色 / 说明 / 常用·可选·主动探测提示） */}
      <ScanModulePicker
        value={selectedScanTypes}
        onChange={handleScanTypesChange}
        collectionPresetActive={isCollectionMode}
      />

      {/* 模块专属参数：只展示已选模块（或信息收集预设）真正用到的既有 config 字段 */}
      <div className="space-y-2.5 rounded-lg border border-border bg-card p-3">
        <div className="flex items-start gap-2">
          <SlidersHorizontal className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />
          <div className="min-w-0">
            <div className="text-sm font-medium text-foreground">模块参数</div>
            <p className="text-xs leading-relaxed text-muted-foreground">
              按已选模块展示专属参数；未列出的模块沿用「扫描节奏」与「高级选项」里的通用参数。
            </p>
          </div>
        </div>

        {modulesWithParams.length === 0 && !isCollectionMode && (
          <p className="rounded-md border border-dashed border-border bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
            已选模块暂无专属参数，可直接使用默认值；需要调整超时 / 并发 / 节点等请展开「高级选项」。
          </p>
        )}

        <div className="space-y-2.5">
          {/* 端口扫描：端口模式 + 自定义端口范围（custom 模式必填） */}
          {(selectedScanTypes.includes('port_scan') || isCollectionMode) && (
            <ModuleParamSection
              icon={Network}
              iconClass="border-indigo-500/30 bg-indigo-500/10 text-indigo-600 dark:text-indigo-400"
              title="端口扫描"
              description={
                isCollectionMode && !selectedScanTypes.includes('port_scan')
                  ? '信息收集预设已开启：端口扫描由预设自动启用，这里的端口模式 / 范围会传给预设使用。'
                  : '选择端口扫描模式；「自定义端口范围」需填写范围后才能提交。'
              }
            >
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-muted-foreground">端口扫描模式</label>
                  <Select
                    className="w-full"
                    value={formData.config.port_scan_mode || 'quick'}
                    onChange={(value) => updateConfig({ port_scan_mode: value })}
                    options={[
                      { value: 'quick', label: '快速扫描（Top 100 常用端口）' },
                      { value: 'top1000', label: 'Top 1000 端口' },
                      { value: 'top2000', label: 'Top 2000 端口（较慢）' },
                      { value: 'top5000', label: 'Top 5000 端口（慢）' },
                      { value: 'full', label: '全端口 1-65535（很慢）' },
                      { value: 'custom', label: '自定义端口范围' },
                    ]}
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-muted-foreground">
                    自定义端口范围
                    {formData.config.port_scan_mode === 'custom' && (
                      <span className="text-destructive"> *</span>
                    )}
                  </label>
                  <Input
                    value={formData.config.portRange || ''}
                    disabled={formData.config.port_scan_mode !== 'custom'}
                    placeholder="如 80,443,8080-8090"
                    onChange={(e) => updateConfig({ portRange: e.target.value })}
                  />
                  <p className="text-[11px] leading-relaxed text-muted-foreground">
                    {formData.config.port_scan_mode === 'custom'
                      ? '仅自定义模式需要填写，支持逗号分隔的端口与 x-y 区间。'
                      : '选择「自定义端口范围」后可编辑；其他模式使用内置端口集。'}
                  </p>
                </div>
              </div>
            </ModuleParamSection>
          )}

          {/* 漏洞扫描：POC 模板 ID（poc_ids）；标签 / 严重级别过滤当前创建接口未透传，仅说明 */}
          {selectedScanTypes.includes('vuln_scan') && (
            <ModuleParamSection
              icon={ShieldAlert}
              iconClass="border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400"
              title="漏洞扫描"
              description="可限定参与本次扫描的 POC 模板；留空则由后端使用全部已启用模板。"
            >
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-muted-foreground">
                  指定 POC 模板 ID（可选）
                </label>
                <Input
                  value={pocIdsDraft}
                  placeholder="留空使用全部已启用 POC；多个 ID 用逗号或空格分隔"
                  onChange={(e) => {
                    const raw = e.target.value
                    setPocIdsDraft(raw)
                    updateConfig({ pocIds: splitListInput(raw) })
                  }}
                />
                <p className="text-[11px] leading-relaxed text-muted-foreground">
                  提交为 <code className="font-mono">poc_ids</code>
                  {formData.config.pocIds && formData.config.pocIds.length > 0
                    ? `（当前 ${formData.config.pocIds.length} 个模板）`
                    : ''}
                  。漏洞扫描默认关闭，需在系统设置中显式开启才会真正执行；按标签 / 严重级别筛选模板的字段（poc_tags / severity_filter）当前创建任务接口未透传。
                </p>
              </div>
            </ModuleParamSection>
          )}

          {/* 子域名枚举：字典 + 第三方测绘引擎 + 任务级 key 覆盖 */}
          {subdomainEnabled && (
            <ModuleParamSection
              icon={Globe}
              iconClass="border-sky-500/30 bg-sky-500/10 text-sky-600 dark:text-sky-400"
              title="子域名枚举"
              description="选择子域字典与测绘引擎；不勾选引擎时默认使用所有已配置 key 的引擎。"
            >
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-muted-foreground">子域字典</label>
                <Select
                  className="w-full"
                  value={formData.config.subdomain_dict_id || 'builtin'}
                  onChange={(v) => updateConfig({ subdomain_dict_id: v === 'builtin' ? '' : v })}
                  options={[
                    { value: 'builtin', label: '内置词表' },
                    ...subDictList.map((d) => ({
                      value: d.id,
                      label: `${d.name}（${d.line_count} 条）`,
                    })),
                  ]}
                />
              </div>
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-muted-foreground">
                  测绘引擎（子域名收集）
                </label>
                <div className="flex flex-wrap gap-x-3 gap-y-2">
                  {['fofa', 'hunter', 'quake', 'zoomeye', 'shodan'].map((engine) => {
                    const selected = formData.config.thirdparty_sources ?? []
                    const checked = selected.includes(engine)
                    return (
                      <label
                        key={engine}
                        className="flex cursor-pointer items-center gap-1.5 text-sm text-foreground"
                      >
                        <input
                          type="checkbox"
                          className="h-3.5 w-3.5 accent-primary"
                          checked={checked}
                          onChange={(e) => {
                            const next = e.target.checked
                              ? [...selected, engine]
                              : selected.filter((x) => x !== engine)
                            updateConfig({ thirdparty_sources: next })
                          }}
                        />
                        {engine.toUpperCase()}
                      </label>
                    )
                  })}
                </div>
                <p className="text-[11px] leading-relaxed text-muted-foreground">
                  不勾选 = 默认使用所有已配置 key 的引擎；引擎 key 在「数据源管理」配置，任务级 key 可在下方覆盖。
                </p>
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="space-y-1.5">
                  <label className="text-xs text-muted-foreground">FOFA Key（可选）</label>
                  <Input
                    value={formData.config.fofa_key || ''}
                    onChange={(e) => updateConfig({ fofa_key: e.target.value })}
                    placeholder="留空用数据源管理里的配置"
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs text-muted-foreground">Hunter Key（可选）</label>
                  <Input
                    value={formData.config.hunter_key || ''}
                    onChange={(e) => updateConfig({ hunter_key: e.target.value })}
                    placeholder="留空用数据源管理里的配置"
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs text-muted-foreground">Quake Key（可选）</label>
                  <Input
                    value={formData.config.quake_key || ''}
                    onChange={(e) => updateConfig({ quake_key: e.target.value })}
                    placeholder="留空用数据源管理里的配置"
                  />
                </div>
              </div>
            </ModuleParamSection>
          )}

          {/* 爬虫：每站页数 / 深度上限 */}
          {crawlerEnabled && (
            <ModuleParamSection
              icon={Compass}
              iconClass="border-cyan-500/30 bg-cyan-500/10 text-cyan-600 dark:text-cyan-400"
              title="Web 爬虫"
              description="爬虫保护上限在引擎层生效：到达上限后停止发请求，不只是截断结果；留空用默认（100 页 / 3 层）。"
            >
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label className="text-xs text-muted-foreground">每站最多爬取页数</label>
                  <Input
                    type="number"
                    min={0}
                    max={5000}
                    placeholder="100"
                    value={formData.config.max_pages ?? ''}
                    onChange={(e) =>
                      updateConfig({
                        max_pages: e.target.value === '' ? undefined : Number(e.target.value),
                      })
                    }
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs text-muted-foreground">爬取深度（层）</label>
                  <Input
                    type="number"
                    min={0}
                    max={10}
                    placeholder="3"
                    value={formData.config.max_depth ?? ''}
                    onChange={(e) =>
                      updateConfig({
                        max_depth: e.target.value === '' ? undefined : Number(e.target.value),
                      })
                    }
                  />
                </div>
              </div>
            </ModuleParamSection>
          )}

          {/* 目录扫描：任务级字典（空 = spray 默认字典） */}
          {selectedScanTypes.includes('dir_scan') && (
            <ModuleParamSection
              icon={FolderSearch}
              iconClass="border-teal-500/30 bg-teal-500/10 text-teal-600 dark:text-teal-400"
              title="目录扫描"
              description="选择目录字典；不选则使用 spray 默认字典。"
            >
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-muted-foreground">目录字典</label>
                <Select
                  className="w-full"
                  value={formData.config.dir_dict_id || 'builtin'}
                  onChange={(v) => updateConfig({ dir_dict_id: v === 'builtin' ? '' : v })}
                  options={[
                    { value: 'builtin', label: 'spray 默认字典' },
                    ...dirDictList.map((d) => ({
                      value: d.id,
                      label: `${d.name}（${d.line_count} 条）`,
                    })),
                  ]}
                />
              </div>
            </ModuleParamSection>
          )}
        </div>
      </div>

      {/* 扫描节奏：除漏洞扫描外全模块生效，默认值刻意保守 */}
      <div className="space-y-2">
        <div className="flex items-center justify-between">
          <label className="text-sm font-medium">扫描节奏</label>
          <div className="flex gap-1">
            {[
              { label: '保守', rate: 3, delay: 1500 },
              { label: '标准', rate: 10, delay: 300 },
              { label: '快速', rate: 30, delay: 100 },
            ].map((preset) => (
              <Button
                key={preset.label}
                size="small"
                type={
                  (formData.config.rate_per_sec ?? 10) === preset.rate ? 'primary' : 'default'
                }
                className="h-7 px-2.5 text-xs"
                onClick={() =>
                  setFormData({
                    ...formData,
                    config: {
                      ...formData.config,
                      rate_per_sec: preset.rate,
                      target_delay_ms: preset.delay,
                    },
                  })
                }
              >
                {preset.label}
              </Button>
            ))}
          </div>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label className="text-xs text-muted-foreground">每秒请求上限</label>
            <Input
              type="number"
              min={1}
              max={200}
              value={formData.config.rate_per_sec ?? 10}
              onChange={(e) =>
                setFormData({
                  ...formData,
                  config: {
                    ...formData.config,
                    rate_per_sec: Number(e.target.value) || 20,
                  },
                })
              }
            />
          </div>
          <div className="space-y-1.5">
            <label className="text-xs text-muted-foreground">单目标间隔（毫秒）</label>
            <Input
              type="number"
              min={0}
              max={5000}
              step={50}
              value={formData.config.target_delay_ms ?? 300}
              onChange={(e) =>
                setFormData({
                  ...formData,
                  config: {
                    ...formData.config,
                    target_delay_ms: Number(e.target.value),
                  },
                })
              }
            />
          </div>
        </div>
        <p className="text-xs text-muted-foreground">
          漏洞扫描不受限制；数值越小越快，越容易被目标封 IP。多目标并发时爬虫对单站额外按全局速率的一半限速。
        </p>
      </div>

      {/* 高级选项（默认收起，UI-DESIGN §6.12 渐进披露）：节点 / 出口 / 通用扫描参数 /
          资产入库说明——常规创建不需要它们；模块专属参数（端口 / 漏洞 / 子域 / 爬虫 / 目录）
          已在「模块参数」里按勾选动态展开，这里保留两个变体（dialog / page）共用的高级项。 */}
      <Collapse
        size="small"
        items={[
          {
            key: 'advanced',
            label: '高级选项（执行节点 / 出口 / 超时与并发 / 资产入库）',
            children: (
              <div className="space-y-4">
                {/* 扫描节点：不选 = 使用系统默认节点 */}
                <div className="space-y-1.5">
                  <label className="text-sm font-medium">扫描节点</label>
                  <Select
                    className="w-full"
                    value={nodeId || 'default'}
                    onChange={(v) => setNodeId(v === 'default' ? '' : v)}
                    placeholder="默认节点"
                    options={[
                      { value: 'default', label: defaultNodeLabel },
                      ...nodeOptions.map((n) => ({
                        value: n.nodeId,
                        label: `${n.name}（${n.nodeId}，${n.status}）`,
                        disabled: n.status === 'disabled' || n.status === 'offline',
                      })),
                    ]}
                  />
                  <p className="text-xs text-muted-foreground">
                    默认节点在「节点管理」设置；也可在创建任务时临时指定节点。
                  </p>
                </div>

                {/* 任务出口：不选 = 跟随三域策略（系统设置的代理池） */}
                <div className="space-y-1.5">
                  <label className="text-sm font-medium">出口节点</label>
                  <Select
                    className="w-full"
                    value={egressId || 'policy'}
                    onChange={(v) => setEgressId(v === 'policy' ? 0 : Number(v))}
                    placeholder="跟随三域策略"
                    options={[
                      { value: 'policy', label: '跟随三域策略（系统设置 · 代理池）' },
                      ...egressList.map((n) => ({
                        value: String(n.id),
                        label: `${n.name}（socks5 · ${n.host}:${n.port}${n.source === 'tunnel' ? ' · 隧道' : ''}${n.enabled ? '' : ' · 已停用'}）`,
                        disabled: !n.enabled,
                      })),
                      ...(egressOptions.isError
                        ? [{ value: 'unavailable', label: '出口列表不可用（代理池仅管理员可读）', disabled: true }]
                        : []),
                    ]}
                  />
                  <p className="text-xs text-muted-foreground">
                    选了出口，端口扫描、目录扫描与爬虫的流量就从该 SOCKS5 出口发出（端口扫描只能 connect 探测）；
                    Go 原生探测仍走 scan 域策略。出口不可用时任务不会从本机发出流量，而是带着原因失败。
                  </p>
                </div>

                {/* 通用扫描参数：端口模式 / 端口范围已移到「模块参数 · 端口扫描」，这里只留全模块通用的超时与并发 */}
      <div className="space-y-2">
        <label className="text-sm font-medium">通用扫描参数</label>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label className="text-xs text-muted-foreground">超时 (秒)</label>
            <Input
              type="number"
              value={formData.config.timeout || 30}
              onChange={(e) =>
                setFormData({
                  ...formData,
                  config: { ...formData.config, timeout: Number(e.target.value) },
                })
              }
            />
          </div>
          <div className="space-y-1.5">
            <label className="text-xs text-muted-foreground" title="各扫描模块（指纹/爬虫/目录/敏感信息/JS审计/端口/漏洞）的同时工作协程数；子域按域名、端口按主机的外层并行度有独立防护上限。留空按扫描节奏自动推导。">模块并发</label>
            <Input
              type="number"
              placeholder="按扫描节奏推导"
              value={formData.config.concurrent || ''}
              onChange={(e) =>
                setFormData({
                  ...formData,
                  config: { ...formData.config, concurrent: e.target.value === '' ? 0 : Number(e.target.value) },
                })
              }
            />
          </div>
        </div>
      </div>

      <p className="text-muted-foreground text-xs">
        资产入库跟随勾选：端口扫描→端口入口；爬虫/目录→URL；指纹/服务识别→技术栈与图标。
      </p>

              </div>
            ),
          },
        ]}
      />

      {/* 底部操作：取消 + 创建（取消行为由外壳决定）。对话框里弹窗主体内部滚动，操作区吸底 */}
      <div
        className={cn(
          'flex justify-end gap-2 border-t pt-4',
          variant === 'dialog' && 'sticky bottom-0 bg-s1 pb-1',
        )}
      >
        {onCancel && (
          <Button onClick={onCancel}>取消</Button>
        )}
        <Button
          type="primary"
          icon={<Play className="h-3.5 w-3.5" />}
          loading={createMutation.isPending}
          onClick={handleSubmit}
        >
          创建任务
        </Button>
      </div>

      <TaskTemplatesDialog open={templatesOpen} onOpenChange={setTemplatesOpen} />
    </div>
  )
}

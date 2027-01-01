// 策略页（docs/UI-DESIGN.md §6.6，P1）：把「任务模板」（task_templates）提升为独立策略页，
// 页面语法对齐 ARL Policy.vue：三档预设 ＋ 四面板 ＋ 立即下发。挂信息收集「任务」工作区，
// 角色档 OPS 由 App.tsx 的 RoleRoute 把守。字段对齐 models/task.go 的 TaskConfig；
// 漏洞相关开关默认全关（AGENTS 硬规则 4），开启「漏洞扫描」走 useConfirm 二次确认。
// 「跳过 CDN」走 TaskConfig.skip_cdn（执行器在 prepareStreamConfig 统一消费）；
// 「SSL 证书」模块键仍未落（管线无证书采集模块），§6.6 已登记为 P2 偏离。
import { useMemo, useState, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import { Button, Input, Modal, Select, Switch, Table } from 'antd'
import type { TableProps } from 'antd'
import {
  Compass,
  Globe,
  Network,
  Plus,
  Send,
  ShieldAlert,
  SlidersHorizontal,
} from 'lucide-react'
import dayjs from 'dayjs'

import { policiesApi, policyTaskType, type Policy, type PolicyConfig, type PolicyInput } from '@/api/policies'
import { taskApi } from '@/api/tasks'
import { isStandaloneType, splitScanTypes, STANDALONE_LABELS, type StandaloneType } from '@/lib/scanTypes'
import { PRESETS, PRESET_MODULES, presetConfig, type PresetId } from '@/lib/policyPresets'
import { buildScopeIndex, detectTargetType, filterOutOfScope, parseTargets } from '@/lib/targets'
import { dictionaryApi, type Dictionary } from '@/api/sources'
import { assetApi, type AssetProject } from '@/api/assets'
import { projectApi } from '@/api/projects'
import EmptyState from '@/components/common/EmptyState'
import { useConfirm } from '@/components/common/confirm-provider'
import { SectionCard, SegmentedControl, Tag } from '@/components/intel'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { cn } from '@/lib/utils'

// —— 模块文案（配置摘要芯片用短词，§6.6 列表列） ——
const MODULE_LABELS: Record<string, string> = {
  subdomain: '子域',
  takeover: '接管',
  port_scan: '端口',
  fingerprint: '指纹',
  service_detect: '服务识别',
  crawler: '爬虫',
  dir_scan: '目录',
  file_leak: '文件泄露',
  exposure_scan: '暴露面',
  clue_hunt: '存量线索',
  vhost: '虚拟主机',
  vuln_scan: '漏洞扫描',
}

// 漏洞与风险面板的模块：列表里追加「含漏洞模块」琥珀提示（§6.6）
const VULN_MODULES = new Set(['vuln_scan', 'exposure_scan'])

// 第三方测绘引擎（与 TaskCreateForm 的引擎清单一致；key 在「数据源管理」配置）
const THIRD_PARTY_SOURCES = ['fofa', 'hunter', 'quake', 'zoomeye', 'shodan'] as const

const SEVERITY_OPTIONS: Array<{ value: string; label: string }> = [
  { value: 'critical', label: '严重' },
  { value: 'high', label: '高危' },
  { value: 'medium', label: '中危' },
  { value: 'low', label: '低危' },
]

// —— 三档预设 ＋ 目标解析迁至 lib（@/lib/policyPresets、@/lib/targets），一步式建组共用 ——

// 按模块集 ＋ 跳过 CDN 反查策略属于哪档预设（配置摘要芯片展示用）；
// 自定义组合不挂预设芯片
function presetOf(config: PolicyConfig): PresetId | '' {
  const mods = [...(config.scan_types ?? config.scanTypes ?? [])].sort().join(',')
  for (const id of ['fast', 'normal', 'deep'] as PresetId[]) {
    if ([...PRESET_MODULES[id]].sort().join(',') !== mods) continue
    if (id === 'deep' ? config.skip_cdn === false : config.skip_cdn !== false) return id
  }
  return ''
}

// 编辑回填时把历史模板的 camelCase 兼容键归一成 snake_case（api/policies.ts 的口径）
function normalizeConfig(raw: unknown): PolicyConfig {
  const cfg = { ...((raw ?? {}) as Record<string, unknown>) }
  if (!cfg.scan_types && Array.isArray(cfg.scanTypes)) cfg.scan_types = cfg.scanTypes
  delete cfg.scanTypes
  delete cfg.portRange
  delete cfg.pocIds
  return cfg as PolicyConfig
}

// 「立即下发」守卫：非 custom 且 scan_types 是多模块组合的模板，下发只跑固定类型
// 的硬编码分支（见 openDispatch 注释）。custom 走 applyScanTypes 装配、多模块没问题；
// 单模块的独立执行器策略（服务识别等）就是该类型本身，同样不受影响。
function dispatchMismatched(p: Policy): boolean {
  if (p.type === 'custom' || isStandaloneType(p.type)) return false
  const modules = [...new Set((p.config?.scan_types ?? p.config?.scanTypes ?? []) as string[])]
  return modules.length > 1
}

// 下发怎么拆单：流水线部分经 /tasks/from-template 建 1 个任务（策略里没有流水线
// 模块时不建——空模块的 custom 任务起不来），每个独立执行器类型再各建 1 个。
// 单模块策略就是独立类型本身，from-template 已按该类型建任务，不重复。
// 弹窗的任务数提示与实际下发共用这一份判断。
function dispatchPlan(p: Policy): {
  pipelineTypes: string[]
  withPipeline: boolean
  extras: StandaloneType[]
} {
  const { pipelineTypes, standaloneTypes } = splitScanTypes(
    p.config?.scan_types ?? p.config?.scanTypes ?? [],
  )
  const extras = isStandaloneType(p.type) ? [] : standaloneTypes
  return { pipelineTypes, withPipeline: pipelineTypes.length > 0 || extras.length === 0, extras }
}

/** 下发弹窗里的拆单提示：会建多个任务时才出现，提前说明会看到几条任务。 */
function DispatchSplitNote({ policy }: { policy: Policy }) {
  const plan = dispatchPlan(policy)
  const total = Number(plan.withPipeline) + plan.extras.length
  if (total <= 1) return null
  return (
    <p className="text-xs text-ink-5">
      将拆成 {total} 个任务，{plan.extras.map((t) => STANDALONE_LABELS[t]).join('、')}
      是独立执行器，各跑一个任务
    </p>
  )
}

function splitIdList(text: string): string[] {
  return [...new Set(text.split(/[\n,，\s]+/).map((t) => t.trim()).filter(Boolean))]
}

function fmtTime(v?: string): string {
  const d = v ? dayjs(v) : null
  return d && d.isValid() ? d.format('MM-DD HH:mm') : '—'
}

interface PolicyForm {
  name: string
  description: string
  config: PolicyConfig
}

interface DispatchForm {
  projectId: number
  name: string
  targetsText: string
  /** 目标来源（§6.6 2026-12-30）：手动输入 ｜ 从资产组带入（种子 ＋ 已有站点） */
  targetSource: 'manual' | 'scope'
  /** 用户手改过目标框：带入芯片改为追加而非整体替换（对齐 ARL targetOverwriteDeferred） */
  targetTouched: boolean
}

// 面板开关行（§6.6 弹窗：左侧中文名＋说明，右侧 Switch，同 IntelSettingsModal 的行语法）
function SwitchRow({
  label,
  description,
  checked,
  disabled,
  onChange,
}: {
  label: string
  description?: string
  checked: boolean
  disabled?: boolean
  onChange: (v: boolean) => void
}) {
  return (
    <div className={cn('flex items-center justify-between gap-3 py-2', disabled && 'opacity-50')}>
      <div className="min-w-0">
        <div className="text-[13px] text-ink-1">{label}</div>
        {description && <p className="mt-0.5 text-xs leading-4 text-ink-5">{description}</p>}
      </div>
      <Switch size="small" checked={checked} disabled={disabled} onChange={onChange} aria-label={label} />
    </div>
  )
}

// 面板里的数字输入（小标签在上，§5.16 表单行）
function NumberField({
  label,
  value,
  placeholder,
  onChange,
}: {
  label: string
  value: number | undefined
  placeholder?: string
  onChange: (v: number | undefined) => void
}) {
  return (
    <div className="space-y-1">
      <label className="text-xs text-ink-5">{label}</label>
      <Input
        type="number"
        min={0}
        placeholder={placeholder}
        value={value ?? ''}
        onChange={(e) => {
          const n = Number(e.target.value)
          onChange(e.target.value === '' || !Number.isFinite(n) || n <= 0 ? undefined : n)
        }}
      />
    </div>
  )
}

// 多选芯片（预设单选 / 引擎与严重度多选共用一套语法；选中反色 §2.2 inverse）
function Chip({
  selected,
  onClick,
  children,
}: {
  selected: boolean
  onClick: () => void
  children: ReactNode
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        'h-7 rounded-full border px-3 text-xs transition-colors',
        selected
          ? 'border-inverse bg-inverse font-medium text-inverse-fg'
          : 'border-line text-ink-3 hover:bg-s3 hover:text-ink-1'
      )}
    >
      {children}
    </button>
  )
}

// 配置摘要芯片组：预设档一枚（反色）＋ 模块芯片 ＋ 漏洞提示（§6.6 列表列）
function ConfigSummary({ config }: { config: PolicyConfig }) {
  const modules = config.scan_types ?? config.scanTypes ?? []
  const preset = presetOf(config)
  const hasVuln = modules.some((m) => VULN_MODULES.has(m))
  return (
    <div className="flex flex-wrap items-center gap-1">
      {preset && <Tag tone="inverse">{PRESETS.find((p) => p.id === preset)?.label}</Tag>}
      {modules.map((m) => (
        <Tag key={m} tone="neutral">
          {MODULE_LABELS[m] ?? m}
        </Tag>
      ))}
      {hasVuln && <Tag tone="core">含漏洞模块</Tag>}
      {modules.length === 0 && <span className="text-xs text-ink-5">未配置模块</span>}
    </div>
  )
}

export default function PolicyPage() {
  const { toast } = useToast()
  const confirm = useConfirm()
  const navigate = useNavigate()
  const queryClient = useQueryClient()

  // —— 编辑器（新建 / 编辑共用） ——
  const [editorOpen, setEditorOpen] = useState(false)
  const [editing, setEditing] = useState<Policy | null>(null)
  const [form, setForm] = useState<PolicyForm>({ name: '', description: '', config: presetConfig('normal') })
  const [presetId, setPresetId] = useState<PresetId | ''>('normal')

  // —— 立即下发 ——
  const [dispatching, setDispatching] = useState<Policy | null>(null)
  const [dispatchForm, setDispatchForm] = useState<DispatchForm>({
    projectId: 0,
    name: '',
    targetsText: '',
    targetSource: 'manual',
    targetTouched: false,
  })

  // —— 下发目标来源与越界软预检（§6.6 2026-12-30；arl-baseline v1.6.2 对齐）：
  //    种子与已有站点做「允许集」，越界行只提示不阻断（种子是起点不是穷尽边界，
  //    后端无范围硬校验，禁扫黑名单守卫不变）。 ——
  const dispatchSeeds = useQuery({
    queryKey: ['policy-dispatch-seeds', dispatchForm.projectId],
    queryFn: () => projectApi.seeds(dispatchForm.projectId),
    enabled: !!dispatching && dispatchForm.projectId > 0,
  })
  const dispatchSites = useQuery({
    queryKey: ['policy-dispatch-sites', dispatchForm.projectId],
    queryFn: () =>
      assetApi.list({ project_id: dispatchForm.projectId, kind: 'site', page_size: 100 }),
    enabled: !!dispatching && dispatchForm.projectId > 0,
  })
  const scopeIndex = useMemo(
    () =>
      buildScopeIndex(
        dispatchSeeds.data?.data ?? [],
        (dispatchSites.data?.data?.items ?? []).map((s) => ({ host: 'host' in s ? s.host : '' })),
      ),
    [dispatchSeeds.data, dispatchSites.data],
  )
  const scopeChipCounts = useMemo(() => {
    const seeds = dispatchSeeds.data?.data ?? []
    return {
      domains: seeds.filter((s) => s.kind === 'domain').length,
      cidrs: seeds.filter((s) => s.kind === 'cidr').length,
      sites: (dispatchSites.data?.data?.items ?? []).length,
    }
  }, [dispatchSeeds.data, dispatchSites.data])

  /** 带入芯片：未手改过目标框整体替换，手改过则只追加缺失项 */
  const fillTargetsFromScope = (part: 'all' | 'domains' | 'cidrs' | 'sites') => {
    const seeds = dispatchSeeds.data?.data ?? []
    const sites = dispatchSites.data?.data?.items ?? []
    const domains = seeds.filter((s) => s.kind === 'domain').map((s) => s.value)
    const cidrs = seeds.filter((s) => s.kind === 'cidr').map((s) => s.value)
    const siteHosts = [...new Set(sites.map((s) => ('host' in s ? s.host : '')).filter(Boolean))]
    const list =
      part === 'domains'
        ? domains
        : part === 'cidrs'
          ? cidrs
          : part === 'sites'
            ? siteHosts
            : [...domains, ...cidrs, ...siteHosts]
    if (!dispatchForm.targetTouched) {
      setDispatchForm((prev) => ({ ...prev, targetsText: list.join('\n') }))
      return
    }
    const existing = new Set(parseTargets(dispatchForm.targetsText))
    const missing = list.filter((t) => !existing.has(t))
    if (missing.length === 0) {
      toast({ title: '目标已在清单里，未追加' })
      return
    }
    setDispatchForm((prev) => ({
      ...prev,
      targetsText: `${prev.targetsText.replace(/\s+$/, '')}\n${missing.join('\n')}`,
    }))
  }

  const effectiveOutOfScope = useMemo(
    () =>
      dispatchForm.projectId > 0
        ? filterOutOfScope(parseTargets(dispatchForm.targetsText), scopeIndex)
        : [],
    [dispatchForm.projectId, dispatchForm.targetsText, scopeIndex],
  )

  // 策略与任务创建页的模板下拉是同一份服务端资源，共用 queryKey 一起失效
  const policiesQuery = useQuery({ queryKey: ['task-templates'], queryFn: policiesApi.list })
  const policies: Policy[] = policiesQuery.data?.data ?? []

  const subDicts = useQuery({
    queryKey: ['task-dicts', 'subdomain'],
    queryFn: () => dictionaryApi.list({ type: 'subdomain', page: 1, page_size: 100 }),
    enabled: editorOpen,
  })
  const dirDicts = useQuery({
    queryKey: ['task-dicts', 'directory'],
    queryFn: () => dictionaryApi.list({ type: 'directory', page: 1, page_size: 100 }),
    enabled: editorOpen,
  })
  const subDictList: Dictionary[] = subDicts.data?.data ?? []
  const dirDictList: Dictionary[] = dirDicts.data?.data ?? []

  const projectsQuery = useQuery({
    queryKey: ['projects'],
    queryFn: () => assetApi.projects(),
    enabled: !!dispatching,
  })
  const projects: AssetProject[] = projectsQuery.data?.data ?? []

  const invalidate = () => queryClient.invalidateQueries({ queryKey: ['task-templates'] })

  const saveMutation = useMutation({
    mutationFn: async (input: PolicyInput) => {
      if (editing) await policiesApi.update(editing.id, input)
      else await policiesApi.create(input)
    },
    onSuccess: () => {
      toast({ title: editing ? '策略已保存' : '策略已创建' })
      setEditorOpen(false)
      setEditing(null)
      invalidate()
    },
    onError: (e) =>
      toast({ title: '保存策略失败', description: getErrorMessage(e, '请稍后重试'), variant: 'destructive' }),
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => policiesApi.remove(id),
    onSuccess: () => {
      toast({ title: '策略已删除' })
      invalidate()
    },
    onError: (e) =>
      toast({ title: '删除策略失败', description: getErrorMessage(e, '请稍后重试'), variant: 'destructive' }),
  })

  // 策略里同时勾了流水线模块与独立执行器类型（服务识别 / 暴露面探测 / 存量线索）时，
  // 按任务创建表单的同一规则拆单：流水线部分走 /tasks/from-template，独立类型各建
  // 一个任务。两者不是同一个执行器，合在一个任务里独立类型会被静默丢弃——三档预设
  // 里的服务识别 / 暴露面探测 / 存量线索此前就是这样不跑的。
  const dispatchMutation = useMutation({
    mutationFn: async (input: {
      policy: Policy
      projectId: number
      name: string
      targets: string[]
      targetType: string
    }) => {
      const { pipelineTypes, withPipeline, extras } = dispatchPlan(input.policy)
      let created = 0
      let failed = 0
      if (withPipeline) {
        try {
          await policiesApi.dispatch({
            template_id: input.policy.id,
            project_id: input.projectId,
            name: input.name,
            targets: input.targets,
            target_type: input.targetType,
            // 拆单时流水线任务只带流水线模块，与任务创建表单一致——不传的话 from-template
            // 原样拷贝策略配置，独立类型会留在这个任务的配置里，可它并不在这里执行
            ...(extras.length > 0 ? { scan_types: pipelineTypes } : {}),
          })
          created++
        } catch (e) {
          failed++
          toast({ title: '流水线任务下发失败', description: getErrorMessage(e, '请稍后重试'), variant: 'destructive' })
        }
      }
      for (const t of extras) {
        try {
          await taskApi.createTask({
            name: `${input.name} · ${STANDALONE_LABELS[t]}`,
            projectId: input.projectId,
            type: t,
            targets: input.targets,
            targetType: input.targetType,
            description: input.policy.description,
            config: { ...input.policy.config, scan_types: [t] },
          })
          created++
        } catch (e) {
          failed++
          toast({
            title: `${STANDALONE_LABELS[t]}任务下发失败`,
            description: getErrorMessage(e, '请稍后重试'),
            variant: 'destructive',
          })
        }
      }
      return { created, failed, split: extras.map((t) => STANDALONE_LABELS[t]) }
    },
    onSuccess: ({ created, failed, split }) => {
      if (created === 0) return
      toast({
        title: failed > 0 ? `已下发 ${created}/${created + failed} 个任务` : `已下发 ${created} 个任务`,
        // 只点名本次真正拆出去的独立执行器
        description:
          split.length > 0
            ? `${split.join(' / ')}是独立执行器，已${split.length > 1 ? '各自' : ''}拆成一个任务`
            : '可在任务列表查看进度',
      })
      queryClient.invalidateQueries({ queryKey: ['tasks'] })
      setDispatching(null)
      navigate('/tasks')
    },
  })

  const setCfg = (patch: Partial<PolicyConfig>) =>
    setForm((prev) => ({ ...prev, config: { ...prev.config, ...patch } }))

  const has = (m: string) => (form.config.scan_types ?? []).includes(m)

  const toggleModule = (m: string) =>
    setForm((prev) => {
      const cur = prev.config.scan_types ?? []
      const next = cur.includes(m) ? cur.filter((x) => x !== m) : [...cur, m]
      return { ...prev, config: { ...prev.config, scan_types: next } }
    })

  const toggleIn = (field: 'thirdparty_sources' | 'severity_filter', value: string) =>
    setForm((prev) => {
      const cur = prev.config[field] ?? []
      const next = cur.includes(value) ? cur.filter((v) => v !== value) : [...cur, value]
      return { ...prev, config: { ...prev.config, [field]: next } }
    })

  // 深度全量会关闭「跳过 CDN」（§6.6 预设表），按 CDN 放大口径先确认。
  const confirmPreset = async (id: PresetId): Promise<boolean> => {
    if (id === 'deep') {
      const ok = await confirm({
        title: '套用「深度全量」预设？',
        description:
          '深度全量会关闭「跳过 CDN」：探测请求直达 CDN 边缘节点，请求量与误报显著放大；目录扫描、暴露面探测、存量线索、子域名接管、虚拟主机也都会主动请求目标。',
        confirmText: '套用',
      })
      return ok
    }
    return true
  }

  // 套用预设：整体预填表单（用户随后可逐项改）。
  const applyPreset = async (id: PresetId) => {
    if (!(await confirmPreset(id))) return
    setForm((prev) => ({ ...prev, config: presetConfig(id) }))
    setPresetId(id)
  }

  // 漏洞扫描默认关（硬规则 4）：以 scan_types 成员表达（与 TaskCreateForm 同口径），
  // 开启需二次确认；关闭直接生效
  const onVulnSwitch = async (on: boolean) => {
    if (!on) {
      toggleModule('vuln_scan')
      return
    }
    const ok = await confirm({
      title: '开启漏洞扫描？',
      description:
        '漏洞扫描默认关闭：开启后按下方 POC 范围对目标执行检测，属于主动攻击性动作，请在授权范围内使用。',
      confirmText: '仍要开启',
    })
    if (ok) toggleModule('vuln_scan')
  }

  const openCreate = () => {
    setEditing(null)
    setForm({ name: '', description: '', config: presetConfig('normal') })
    setPresetId('normal')
    setEditorOpen(true)
  }

  // 空态直接点某个预设：确认后打开编辑弹窗并预填该档配置。
  const openCreateWithPreset = async (id: PresetId) => {
    if (!(await confirmPreset(id))) return
    setEditing(null)
    setForm({ name: '', description: '', config: presetConfig(id) })
    setPresetId(id)
    setEditorOpen(true)
  }

  const openEdit = (p: Policy) => {
    setEditing(p)
    setForm({ name: p.name, description: p.description ?? '', config: normalizeConfig(p.config) })
    setPresetId(presetOf(normalizeConfig(p.config)))
    setEditorOpen(true)
  }

  const openDispatch = (p: Policy) => {
    // 下发守卫：/tasks/from-template 按模板原 type 建任务（api/task_handler.go:491），
    // 固定类型分支按硬编码配置执行、忽略 scan_types（service/task_executor.go:942-949，
    // 仅 custom 分支走 applyScanTypes 装配模块）。旧「任务模板」弹窗（TaskTemplatesDialog）
    // 产出的模板常是固定 type ＋ 多模块组合——直接下发只跑该固定分支、模块组合不生效，
    // 引导先编辑保存一次（保存时经 policyTaskType 归一为 custom）。
    if (dispatchMismatched(p)) {
      toast({
        title: '这份策略还是旧版固定类型模板，先编辑保存再下发',
        description: `type=${p.type} 且勾选了多个模块：立即下发只会按固定类型分支执行，模块组合不生效。点「编辑」→「保存」转为模块组合策略后再下发。`,
        variant: 'destructive',
      })
      return
    }
    setDispatching(p)
    setDispatchForm({
      projectId: 0,
      name: `${p.name} · ${dayjs().format('MM-DD')}`,
      targetsText: '',
      targetSource: 'manual',
      targetTouched: false,
    })
  }

  const submitPolicy = () => {
    const name = form.name.trim()
    if (!name) {
      toast({ title: '请输入策略名称', variant: 'destructive' })
      return
    }
    const modules = form.config.scan_types ?? []
    if (modules.length === 0) {
      toast({ title: '请至少启用一个模块', variant: 'destructive' })
      return
    }
    saveMutation.mutate({
      name,
      description: form.description.trim(),
      type: policyTaskType(form.config),
      is_public: true,
      config: form.config,
    })
  }

  const submitDispatch = async () => {
    if (!dispatching) return
    if (!dispatchForm.projectId) {
      toast({ title: '请选择归属资产组', description: '扫描结果会并入该资产组的资产', variant: 'destructive' })
      return
    }
    const name = dispatchForm.name.trim()
    if (!name) {
      toast({ title: '请输入任务名称', variant: 'destructive' })
      return
    }
    const targets = parseTargets(dispatchForm.targetsText)
    if (targets.length === 0) {
      toast({ title: '请输入至少一个扫描目标', variant: 'destructive' })
      return
    }
    // 漏洞模块下发确认（硬规则 4）：编辑器侧的开关确认只拦「创建策略」，
    // 下发是另一条入口，这里按同一口径再拦一次（文案复用漏洞开关的确认）
    const modules = (dispatching.config?.scan_types ??
      dispatching.config?.scanTypes ??
      []) as string[]
    if (modules.includes('vuln_scan')) {
      const ok = await confirm({
        title: '下发含漏洞扫描的策略？',
        description:
          '漏洞扫描默认关闭：下发后将按策略里的 POC 范围对目标执行检测，属于主动攻击性动作，请在授权范围内使用。',
        confirmText: '仍要下发',
      })
      if (!ok) return
    }
    const types = [...new Set(targets.map(detectTargetType))]
    dispatchMutation.mutate({
      policy: dispatching,
      projectId: dispatchForm.projectId,
      name,
      targets,
      targetType: types.length === 1 ? types[0] : 'mixed',
    })
  }

  const onDelete = async (p: Policy) => {
    const ok = await confirm({
      title: `删除策略「${p.name}」？`,
      description: '删除后不可再用它下发任务；已下发的任务不受影响。',
      destructive: true,
    })
    if (ok) deleteMutation.mutate(p.id)
  }

  const cfg = form.config

  const columns: TableProps<Policy>['columns'] = [
    {
      title: '名称',
      dataIndex: 'name',
      render: (v: string, record) => (
        <div className="min-w-0">
          <div className="truncate text-[13px] font-semibold text-ink-1">{v}</div>
          {record.description && (
            <div className="mt-0.5 truncate text-xs text-ink-5" title={record.description}>
              {record.description}
            </div>
          )}
        </div>
      ),
    },
    {
      title: '配置摘要',
      dataIndex: 'config',
      render: (v) => <ConfigSummary config={normalizeConfig(v)} />,
    },
    {
      title: '更新时间',
      dataIndex: 'updated_at',
      width: 130,
      render: (v?: string) => (
        <span className="font-mono text-xs tabular-nums text-ink-4">{fmtTime(v)}</span>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 180,
      render: (_, record) => (
        <div className="flex items-center gap-3 text-xs">
          <button
            type="button"
            className="font-medium text-ink-1 transition-opacity hover:opacity-80"
            title={
              dispatchMismatched(record)
                ? '旧版固定类型模板 ＋ 多模块组合：直接下发只跑固定类型分支，请先编辑保存'
                : undefined
            }
            onClick={() => openDispatch(record)}
          >
            立即下发
          </button>
          <button
            type="button"
            className="text-ink-4 transition-colors hover:text-ink-1"
            onClick={() => openEdit(record)}
          >
            编辑
          </button>
          <button
            type="button"
            className="text-poison-text transition-opacity hover:opacity-80"
            onClick={() => onDelete(record)}
          >
            删除
          </button>
        </div>
      ),
    },
  ]

  return (
    <div className="space-y-4">
      {/* 标题行（§6.6） */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-2xl font-semibold">策略</h1>
          <p className="mt-1 text-sm text-muted-foreground">可复用的下发配置：扫什么、扫多深、跳过什么</p>
        </div>
        <Button type="primary" icon={<Plus className="h-4 w-4" />} onClick={openCreate}>
          新建策略
        </Button>
      </div>

      {/* 列表三态（§5.7）：加载 / 错误＋重试 / 空态 */}
      {policiesQuery.isPending ? (
        <div className="rounded-card border border-line bg-s1 px-4 py-8 text-center text-xs text-ink-5">
          正在加载策略…
        </div>
      ) : policiesQuery.isError ? (
        <div className="rounded-card border border-line bg-s1 px-4 py-8 text-center text-xs text-ink-4">
          策略加载失败：{getErrorMessage(policiesQuery.error, '请稍后重试')}
          <button
            type="button"
            onClick={() => policiesQuery.refetch()}
            className="ml-2 text-ink-1 underline underline-offset-2"
          >
            重试
          </button>
        </div>
      ) : policies.length === 0 ? (
        <EmptyState
          icon={SlidersHorizontal}
          title="还没有策略"
          description="新建一个，或从三档预设快速开始。"
          hints={[
            '快速侦查：子域 ＋ 端口 ＋ 指纹 ＋ 爬虫，只做发现',
            '常规探测：再加服务识别与文件泄露',
            '深度全量：全部模块，主动探测最重',
          ]}
          actions={
            <div className="flex flex-wrap items-center justify-center gap-2">
              <Button type="primary" icon={<Plus className="h-4 w-4" />} onClick={openCreate}>
                新建策略
              </Button>
              <Button size="small" onClick={() => openCreateWithPreset('fast')}>
                快速侦查
              </Button>
              <Button size="small" onClick={() => openCreateWithPreset('normal')}>
                常规探测
              </Button>
              <Button size="small" onClick={() => openCreateWithPreset('deep')}>
                深度全量
              </Button>
            </div>
          }
        />
      ) : (
        <div className="overflow-x-auto rounded-card border border-line bg-s1">
          <Table<Policy> size="small" rowKey="id" columns={columns} dataSource={policies} pagination={false} />
        </div>
      )}

      {/* 新建 / 编辑弹窗（§6.6：基础信息 ＋ 三档预设 ＋ 四面板） */}
      <Modal
        open={editorOpen}
        onCancel={() => setEditorOpen(false)}
        title={editing ? '编辑策略' : '新建策略'}
        width={880}
        footer={null}
      >
        <div className="space-y-4 pt-1">
          {/* 1. 基础信息 */}
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <label className="text-xs text-ink-5">
                名称 <span className="text-poison-text">*</span>
              </label>
              <Input
                value={form.name}
                placeholder="例如：外网资产例行发现"
                onChange={(e) => setForm((prev) => ({ ...prev, name: e.target.value }))}
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs text-ink-5">说明</label>
              <Input
                value={form.description}
                placeholder="可选"
                onChange={(e) => setForm((prev) => ({ ...prev, description: e.target.value }))}
              />
            </div>
          </div>

          {/* 2. 三档预设：点击即整体预填（深度全量先确认），随后可逐项改 */}
          <div className="space-y-1.5">
            <label className="text-xs text-ink-5">预设（点击预填下方全部配置）</label>
            <div className="flex flex-wrap gap-1.5">
              {PRESETS.map((p) => (
                <Chip key={p.id} selected={presetId === p.id} onClick={() => applyPreset(p.id)}>
                  {p.label}
                </Chip>
              ))}
            </div>
            {presetId && (
              <p className="text-xs text-ink-5">{PRESETS.find((p) => p.id === presetId)?.desc}</p>
            )}
          </div>

          {/* 3. 四面板 */}
          <div className="grid gap-3 lg:grid-cols-2">
            {/* 面板一：域名与资产发现 */}
            <SectionCard icon={Globe} title="域名与资产发现">
              <div className="divide-y divide-line/60">
                <SwitchRow
                  label="子域枚举"
                  checked={has('subdomain')}
                  onChange={() => toggleModule('subdomain')}
                />
                {has('subdomain') && (
                  <>
                    <div className="py-2">
                      <label className="mb-1 block text-xs text-ink-5">子域字典</label>
                      <Select
                        className="w-full"
                        value={cfg.subdomain_dict_id || 'builtin'}
                        onChange={(v) => setCfg({ subdomain_dict_id: v === 'builtin' ? '' : v })}
                        options={[
                          { value: 'builtin', label: '内置词表' },
                          ...subDictList.map((d) => ({ value: d.id, label: `${d.name}（${d.line_count} 条）` })),
                        ]}
                      />
                    </div>
                    <SwitchRow
                      label="被动收集"
                      description="启用被动来源补充子域"
                      checked={!!cfg.use_passive}
                      onChange={(v) => setCfg({ use_passive: v })}
                    />
                    <SwitchRow
                      label="子域置换"
                      description="子域增强开关，默认开启"
                      checked={cfg.subdomain_permute !== false}
                      onChange={(v) => setCfg({ subdomain_permute: v })}
                    />
                    <SwitchRow
                      label="子域产物"
                      description="子域增强开关，默认开启"
                      checked={cfg.subdomain_artifacts !== false}
                      onChange={(v) => setCfg({ subdomain_artifacts: v })}
                    />
                    <SwitchRow
                      label="第三方 API"
                      description="用测绘引擎补充子域；key 在「数据源管理」配置"
                      checked={!!cfg.use_thirdparty}
                      onChange={(v) => setCfg({ use_thirdparty: v })}
                    />
                    {cfg.use_thirdparty && (
                      <div className="space-y-2 py-2">
                        <div className="flex flex-wrap gap-1.5">
                          {THIRD_PARTY_SOURCES.map((s) => (
                            <Chip
                              key={s}
                              selected={(cfg.thirdparty_sources ?? []).includes(s)}
                              onClick={() => toggleIn('thirdparty_sources', s)}
                            >
                              {s.toUpperCase()}
                            </Chip>
                          ))}
                        </div>
                        <p className="text-xs text-ink-5">不勾选引擎时默认使用所有已配置 key 的引擎</p>
                        <NumberField
                          label="每引擎查询上限"
                          value={cfg.engine_query_max_per_engine}
                          placeholder="流水线默认"
                          onChange={(v) => setCfg({ engine_query_max_per_engine: v })}
                        />
                      </div>
                    )}
                  </>
                )}
              </div>
            </SectionCard>

            {/* 面板二：端口与服务 */}
            <SectionCard icon={Network} title="端口与服务">
              <div className="divide-y divide-line/60">
                <SwitchRow
                  label="端口扫描"
                  checked={has('port_scan')}
                  onChange={() => toggleModule('port_scan')}
                />
                {has('port_scan') && (
                  <div className="space-y-2 py-2">
                    <div className="space-y-1">
                      <label className="text-xs text-ink-5">端口模式</label>
                      <Select
                        className="w-full"
                        value={cfg.port_scan_mode || 'quick'}
                        onChange={(v) => setCfg({ port_scan_mode: v })}
                        options={[
                          { value: 'quick', label: '快速扫描（常用端口）' },
                          { value: 'top1000', label: 'Top 1000（nmap 频率序）' },
                          { value: 'full', label: '全端口 1-65535（很慢）' },
                          { value: 'custom', label: '自定义范围' },
                        ]}
                      />
                    </div>
                    {cfg.port_scan_mode === 'custom' && (
                      <div className="space-y-1">
                        <label className="text-xs text-ink-5">端口范围</label>
                        <Input
                          value={cfg.port_range ?? ''}
                          placeholder="例如：1-1000,8080,8443"
                          onChange={(e) => setCfg({ port_range: e.target.value.trim() || undefined })}
                        />
                      </div>
                    )}
                  </div>
                )}
                <SwitchRow
                  label="服务识别"
                  description="真实协议握手识别服务类型和版本"
                  checked={has('service_detect')}
                  onChange={() => toggleModule('service_detect')}
                />
                <SwitchRow
                  label="跳过 CDN"
                  description="开启后不探测 CDN 边缘节点（执行器默认行为）；关闭会让请求直达 CDN，请求量与误报显著放大，仅深度全量档在确认后关闭"
                  checked={cfg.skip_cdn !== false}
                  onChange={(v) => setCfg({ skip_cdn: v })}
                />
              </div>
            </SectionCard>

            {/* 面板三：Web 深度探测 */}
            <SectionCard icon={Compass} title="Web 深度探测">
              <div className="divide-y divide-line/60">
                <SwitchRow label="Web 爬虫" checked={has('crawler')} onChange={() => toggleModule('crawler')} />
                {has('crawler') && (
                  <>
                    <div className="grid grid-cols-2 gap-3 py-2">
                      <NumberField
                        label="每站最多爬取页数"
                        value={cfg.max_pages}
                        placeholder="默认 100"
                        onChange={(v) => setCfg({ max_pages: v })}
                      />
                      <NumberField
                        label="爬取深度（层）"
                        value={cfg.max_depth}
                        placeholder="默认 3"
                        onChange={(v) => setCfg({ max_depth: v })}
                      />
                    </div>
                    <SwitchRow
                      label="跟随重定向"
                      checked={!!cfg.follow_redirect}
                      onChange={(v) => setCfg({ follow_redirect: v })}
                    />
                  </>
                )}
                <SwitchRow
                  label="目录扫描"
                  checked={has('dir_scan')}
                  onChange={() => toggleModule('dir_scan')}
                />
                {has('dir_scan') && (
                  <div className="space-y-2 py-2">
                    <div className="space-y-1">
                      <label className="text-xs text-ink-5">目录字典</label>
                      <Select
                        className="w-full"
                        value={cfg.dir_dict_id || 'builtin'}
                        onChange={(v) => setCfg({ dir_dict_id: v === 'builtin' ? '' : v })}
                        options={[
                          { value: 'builtin', label: 'spray 默认字典' },
                          ...dirDictList.map((d) => ({ value: d.id, label: `${d.name}（${d.line_count} 条）` })),
                        ]}
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="text-xs text-ink-5">扫描扩展名</label>
                      <Input
                        value={cfg.extensions ?? ''}
                        placeholder="例如：php,asp,jsp,html"
                        onChange={(e) => setCfg({ extensions: e.target.value.trim() || undefined })}
                      />
                    </div>
                  </div>
                )}
                <SwitchRow
                  label="文件泄露"
                  description=".git/.env/备份等文件泄露探测（主动请求）"
                  checked={has('file_leak')}
                  onChange={() => toggleModule('file_leak')}
                />
                <div className="grid grid-cols-2 gap-3 py-2">
                  <NumberField
                    label="每秒请求上限"
                    value={cfg.rate_per_sec}
                    placeholder="默认 10"
                    onChange={(v) => setCfg({ rate_per_sec: v })}
                  />
                  <NumberField
                    label="单目标间隔（毫秒）"
                    value={cfg.target_delay_ms}
                    placeholder="默认 300"
                    onChange={(v) => setCfg({ target_delay_ms: v })}
                  />
                </div>
                <p className="pb-2 text-xs text-ink-5">节奏对漏洞扫描以外的模块生效；数值越小对目标越温和</p>
              </div>
            </SectionCard>

            {/* 面板四：漏洞与风险（默认全关，硬规则 4） */}
            <SectionCard icon={ShieldAlert} title="漏洞与风险">
              <div className="divide-y divide-line/60">
                <SwitchRow
                  label="漏洞扫描"
                  description="默认关闭：按 POC 范围对目标执行检测"
                  checked={has('vuln_scan')}
                  onChange={onVulnSwitch}
                />
                {has('vuln_scan') && (
                  <div className="space-y-2 py-2">
                    <div className="space-y-1">
                      <label className="text-xs text-ink-5">POC 编号</label>
                      <Input
                        value={(cfg.poc_ids ?? []).join(', ')}
                        placeholder="留空 = 不限；逗号或空格分隔"
                        onChange={(e) => {
                          const list = splitIdList(e.target.value)
                          setCfg({ poc_ids: list.length > 0 ? list : undefined })
                        }}
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="text-xs text-ink-5">POC 标签</label>
                      <Input
                        value={(cfg.poc_tags ?? []).join(', ')}
                        placeholder="例如：ovc,br"
                        onChange={(e) => {
                          const list = splitIdList(e.target.value)
                          setCfg({ poc_tags: list.length > 0 ? list : undefined })
                        }}
                      />
                    </div>
                    <div className="space-y-1">
                      <label className="text-xs text-ink-5">严重度过滤</label>
                      <div className="flex flex-wrap gap-1.5">
                        {SEVERITY_OPTIONS.map((s) => (
                          <Chip
                            key={s.value}
                            selected={(cfg.severity_filter ?? []).includes(s.value)}
                            onClick={() => toggleIn('severity_filter', s.value)}
                          >
                            {s.label}
                          </Chip>
                        ))}
                      </div>
                      <p className="text-xs text-ink-5">不勾选时不过滤严重度</p>
                    </div>
                  </div>
                )}
                <SwitchRow
                  label="暴露面探测"
                  description="无凭据探测 Redis/ES/FTP 等匿名暴露"
                  checked={has('exposure_scan')}
                  onChange={() => toggleModule('exposure_scan')}
                />
              </div>
            </SectionCard>
          </div>

          {/* 4. 底部：编辑态提示 ＋ 保存 */}
          <div className="space-y-2 border-t border-line pt-3">
            {editing && (
              <p className="text-xs text-ink-5">策略变更仅影响之后下发的任务；已下发的任务不受影响。</p>
            )}
            <div className="flex justify-end gap-2">
              <Button onClick={() => setEditorOpen(false)}>取消</Button>
              <Button type="primary" loading={saveMutation.isPending} onClick={submitPolicy}>
                保存
              </Button>
            </div>
          </div>
        </div>
      </Modal>

      {/* 立即下发弹窗（§6.6）：资产组 ＋ 任务名（默认 策略名 · MM-DD） ＋ 目标混填 */}
      <Modal
        open={!!dispatching}
        onCancel={() => setDispatching(null)}
        title={dispatching ? `立即下发 · ${dispatching.name}` : '立即下发'}
        width={560}
        footer={null}
      >
        <div className="space-y-3 pt-1">
          <p className="text-xs text-ink-5">
            按策略配置对目标执行一轮采集；下发不回写策略。
          </p>
          {dispatching && <DispatchSplitNote policy={dispatching} />}
          <div className="space-y-1.5">
            <label className="text-xs text-ink-5">
              归属资产组 <span className="text-poison-text">*</span>
            </label>
            <Select
              className="w-full"
              showSearch
              optionFilterProp="label"
              value={dispatchForm.projectId ? String(dispatchForm.projectId) : undefined}
              placeholder="选择资产组"
              onChange={(v) =>
                setDispatchForm((prev) => ({
                  ...prev,
                  projectId: Number(v),
                  // 换资产组后旧目标语义不再成立：清空目标并回到手动态
                  targetsText: '',
                  targetTouched: false,
                }))
              }
              options={projects.map((p) => ({ value: String(p.id), label: `${p.name}（${p.code}）` }))}
            />
          </div>
          {dispatchForm.projectId > 0 && (
            <div className="space-y-1.5">
              <label className="text-xs text-ink-5">目标来源</label>
              <SegmentedControl<'manual' | 'scope'>
                ariaLabel="目标来源"
                size="sm"
                value={dispatchForm.targetSource}
                onChange={(v) =>
                  setDispatchForm((prev) => ({ ...prev, targetSource: v, targetTouched: v === 'manual' ? prev.targetTouched : prev.targetTouched }))
                }
                options={[
                  { value: 'manual', label: '手动输入' },
                  { value: 'scope', label: '从资产组带入' },
                ]}
              />
              {dispatchForm.targetSource === 'scope' && (
                <div className="flex flex-wrap items-center gap-1.5 pt-1">
                  {(
                    [
                      { key: 'all', label: `全部目标`, count: scopeChipCounts.domains + scopeChipCounts.cidrs + scopeChipCounts.sites },
                      { key: 'domains', label: '仅域名', count: scopeChipCounts.domains },
                      { key: 'cidrs', label: '仅 IP·CIDR', count: scopeChipCounts.cidrs },
                      { key: 'sites', label: '已有站点', count: scopeChipCounts.sites },
                    ] as { key: 'all' | 'domains' | 'cidrs' | 'sites'; label: string; count: number }[]
                  ).map((chip) => (
                    <Button
                      key={chip.key}
                      size="small"
                      disabled={chip.count === 0 || dispatchSeeds.isLoading || dispatchSites.isLoading}
                      onClick={() => fillTargetsFromScope(chip.key)}
                    >
                      {chip.label}（{chip.count}）
                    </Button>
                  ))}
                  {dispatchForm.targetTouched && (
                    <span className="text-xs text-ink-5">已保留你的手改；芯片只追加缺失项</span>
                  )}
                </div>
              )}
            </div>
          )}
          <div className="space-y-1.5">
            <label className="text-xs text-ink-5">
              任务名称 <span className="text-poison-text">*</span>
            </label>
            <Input
              value={dispatchForm.name}
              onChange={(e) => setDispatchForm((prev) => ({ ...prev, name: e.target.value }))}
            />
          </div>
          <div className="space-y-1.5">
            <label className="text-xs text-ink-5">
              扫描目标 <span className="text-poison-text">*</span>
            </label>
            <Input.TextArea
              rows={5}
              className="min-h-[100px] font-mono text-sm"
              placeholder={'域名 / IP / CIDR 混填，每行一个，或用逗号、空格分隔\n例如：example.com 1.2.3.4 10.0.0.0/24'}
              value={dispatchForm.targetsText}
              onChange={(e) =>
                setDispatchForm((prev) => ({ ...prev, targetsText: e.target.value, targetTouched: true }))
              }
            />
            {effectiveOutOfScope.length > 0 && (
              <div className="rounded-md border border-line bg-s1 px-3 py-2 text-xs">
                <div className="text-poison-text font-medium">
                  {effectiveOutOfScope.length} 个目标不在「{projects.find((p) => p.id === dispatchForm.projectId)?.name ?? '所选资产组'}」范围内
                </div>
                <div className="text-ink-5 mt-0.5 font-mono break-all">
                  {effectiveOutOfScope.slice(0, 8).join('、')}
                  {effectiveOutOfScope.length > 8 ? ` 等 ${effectiveOutOfScope.length} 项` : ''}
                </div>
                <div className="mt-1 flex items-center gap-3">
                  <button
                    type="button"
                    className="text-ink-3 hover:text-ink-1 underline-offset-2 hover:underline"
                    onClick={() =>
                      setDispatchForm((prev) => ({
                        ...prev,
                        targetsText: parseTargets(prev.targetsText)
                          .filter((t) => !effectiveOutOfScope.includes(t))
                          .join('\n'),
                      }))
                    }
                  >
                    一键移除
                  </button>
                  <span className="text-ink-6">种子是起点不是穷尽边界——确认在授权范围内仍可下发</span>
                </div>
              </div>
            )}
          </div>
          <div className="flex justify-end gap-2 border-t border-line pt-3">
            <Button onClick={() => setDispatching(null)}>取消</Button>
            <Button
              type="primary"
              icon={<Send className="h-4 w-4" />}
              loading={dispatchMutation.isPending}
              onClick={submitDispatch}
            >
              立即下发
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  )
}

import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { Checkbox, Input, Modal, Select, InputNumber } from 'antd'
import { FolderPlus, Rocket } from 'lucide-react'

import { projectApi, type ProjectInput } from '@/api/projects'
import { seedsApi } from '@/api/seeds'
import { enterpriseApi } from '@/api/enterprise'
import { projectGroupApi, type ProjectGroup } from '@/api/projectGroups'
import { taskApi, templateApi } from '@/api/tasks'
import { PRESETS, presetConfig, type PresetId } from '@/lib/policyPresets'
import { bucketQuickStartTargets, detectTargetType } from '@/lib/targets'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { useConfirm } from '@/components/common/confirm-provider'

// 一步式新建资产组（UI-DESIGN §6.12，2026-12-30）：原「新建资产组（仅元数据）」与
// 「一键侦察（先选已有资产组）」两个断开的入口合成一个弹窗——
//   手工建组：元数据 ＋ 目标混填（域名/IP/CIDR/URL，种子只收 domain/cidr 两类，
//             IP 记 /32、URL 取主机）＋ 可选策略（默认快速侦查，提交即下发一轮）；
//   企业测绘建组：元数据 ＋ 原 OnboardDialog 全部字段（提交走既有 onboard）。
// 提交链 建组 → 种子批量（逐项结果播报）→ 任务下发（失败不阻断跳详情）→ 跳资产组详情。
// 只组合既有 API，不新增后端（Agent/MCP 经 create + seeds/batch + from-template 同样可达）。

type Mode = 'manual' | 'enterprise'

type PolicyChoice = `preset:${PresetId}` | 'none' | `tpl:${string}`

const REGION_OPTIONS = [
  { value: 'domestic', label: '国内' },
  { value: 'intl', label: '国际' },
]

function codeFromName(name: string): string {
  const slug = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
  return slug || ''
}

export default function QuickStartDialog({
  open,
  onClose,
}: {
  open: boolean
  onClose: () => void
}) {
  const { toast } = useToast()
  const confirm = useConfirm()
  const navigate = useNavigate()

  const [mode, setMode] = useState<Mode>('manual')
  const [submitting, setSubmitting] = useState(false)
  const [form, setForm] = useState({
    name: '',
    code: '',
    groupId: undefined as number | undefined,
    region: 'domestic',
    cycleDays: 30,
    // —— 手工 ——
    targetsText: '',
    policy: 'preset:fast' as PolicyChoice,
    // —— 企业 ——
    keyword: '',
    providers: ['tyc', 'aqc'] as string[],
    depth: 2,
    maxNodes: 50,
    expandCompany: false,
  })
  const [newGroupName, setNewGroupName] = useState('')

  useEffect(() => {
    if (!open) return
    setMode('manual')
    setForm({
      name: '',
      code: '',
      groupId: undefined,
      region: 'domestic',
      cycleDays: 30,
      targetsText: '',
      policy: 'preset:fast',
      keyword: '',
      providers: ['tyc', 'aqc'],
      depth: 2,
      maxNodes: 50,
      expandCompany: false,
    })
    setNewGroupName('')
  }, [open])

  const set = (patch: Partial<typeof form>) => setForm((prev) => ({ ...prev, ...patch }))

  const groups = useQuery({
    queryKey: ['project-groups'],
    queryFn: () => projectGroupApi.list({ page_size: 100 }),
    enabled: open,
  })
  const templates = useQuery({
    queryKey: ['task-templates'],
    queryFn: () => templateApi.list(),
    enabled: open,
  })
  const providers = useQuery({
    queryKey: ['enterprise-providers'],
    queryFn: () => enterpriseApi.providers(),
    enabled: open && mode === 'enterprise',
  })

  const groupList: ProjectGroup[] = groups.data?.data ?? []
  const buckets = useMemo(() => bucketQuickStartTargets(form.targetsText), [form.targetsText])
  const targetTotal = buckets.domains.length + buckets.cidrs.length
  const domainInput = form.keyword.trim().includes('.')
  const expansionEnabled = !domainInput || form.expandCompany

  const policyOptions = useMemo(() => {
    const tpl = templates.data?.data ?? []
    return [
      { value: 'preset:fast', label: `快速侦查（内置预设）` },
      { value: 'preset:normal', label: `常规探测（内置预设）` },
      { value: 'preset:deep', label: `深度全量（内置预设）` },
      ...(tpl.length > 0
        ? tpl.map((t) => ({ value: `tpl:${t.id}`, label: `${t.name}（既有策略）` }))
        : []),
      { value: 'none', label: '不下发任务' },
    ]
  }, [templates.data])

  const ensureGroup = async (): Promise<number | undefined> => {
    if (newGroupName.trim()) {
      const res = await projectGroupApi.create({ name: newGroupName.trim() })
      if (res.code !== 0 && res.code !== 200) throw new Error(res.message || '创建集团失败')
      return res.data?.id
    }
    return form.groupId
  }

  const createProject = async (): Promise<number> => {
    const input: ProjectInput = {
      code: form.code.trim(),
      name: form.name.trim(),
      region: form.region,
      description: '',
      homepage_url: '',
      color: '#64748b',
      cycle_interval_days: Number(form.cycleDays) || 30,
    }
    const res = await projectApi.create(input)
    if (!res.data?.id) throw new Error(res.message || '创建资产组失败')
    return res.data.id
  }

  const submitManual = async () => {
    const name = form.name.trim()
    const code = form.code.trim() || codeFromName(name)
    if (!name) return toast({ title: '请输入资产组名称', variant: 'destructive' })
    if (!code) return toast({ title: '请输入资产组编码', variant: 'destructive' })
    if (form.policy !== 'none' && targetTotal === 0) {
      return toast({ title: '下发任务需要至少一个目标', variant: 'destructive' })
    }
    if (buckets.invalid.length > 0) {
      const ok = await confirm({
        title: `有 ${buckets.invalid.length} 个无法识别的目标`,
        description: `${buckets.invalid.slice(0, 5).join('、')}${buckets.invalid.length > 5 ? ' 等' : ''}——建组后跳过这些目标，继续吗？`,
      })
      if (!ok) return
    }

    setSubmitting(true)
    try {
      // 1. 建组
      const groupId = await ensureGroup()
      const projectId = await createProject()
      if (groupId) {
        try {
          await projectGroupApi.assign(groupId, [projectId])
        } catch {
          // 改派失败不算建组失败：详情页里还能移动
        }
      }

      // 2. 种子批量（逐项结果如实播报；invalid 在确认时已提示跳过）
      const items = [
        ...buckets.domains.map((value) => ({ kind: 'domain' as const, value })),
        ...buckets.cidrs.map((value) => ({ kind: 'cidr' as const, value })),
      ]
      let seedLine: string | undefined
      if (items.length > 0) {
        const res = await seedsApi.createBatch({ project_id: projectId, items })
        const r = res.data
        if (r) {
          const parts = [`新建 ${r.created} 个`]
          if (r.duplicate) parts.push(`重复 ${r.duplicate}`)
          if (r.invalid) parts.push(`非法 ${r.invalid}`)
          if (r.failed) parts.push(`失败 ${r.failed}`)
          seedLine = `种子：${parts.join(' · ')}`
        }
      }

      // 3. 策略下发（失败不阻断：组与种子已落库，详情页可重试）
      let taskLine: string | undefined
      let taskError: string | undefined
      if (form.policy !== 'none') {
        const targets = [...buckets.domains, ...buckets.cidrs]
        const kinds = [...new Set(targets.map((t) => detectTargetType(t)))]
        const targetType = kinds.length === 1 && kinds[0] !== 'unknown' ? kinds[0] : 'mixed'
        const tpl = templates.data?.data ?? []
        const tplId = form.policy.startsWith('tpl:') ? form.policy.slice(4) : ''
        const chosen = tplId ? tpl.find((t) => t.id === tplId) : undefined
        // 漏洞模块确认（硬规则 4，口径同策略页下发）
        const cfgModules = (chosen?.config?.scan_types ?? chosen?.config?.scanTypes ?? []) as string[]
        if (cfgModules.includes('vuln_scan')) {
          const ok = await confirm({
            title: '下发含漏洞扫描的策略？',
            description:
              '漏洞扫描默认关闭：下发后将按策略里的 POC 范围对目标执行检测，属于主动攻击性动作，请在授权范围内使用。',
            confirmText: '仍要下发',
          })
          if (!ok) {
            toast({ title: '已跳过任务下发', description: '资产组与种子已创建' })
            onClose()
            navigate(`/projects/${projectId}`)
            return
          }
        }
        const taskName = form.policy.startsWith('preset:')
          ? `${PRESETS.find((p) => p.id === form.policy.slice(7))?.label ?? '侦查'} · ${name}`
          : `${chosen?.name ?? '策略'} · ${name}`
        try {
          if (chosen) {
            await templateApi.createTask({
              template_id: chosen.id,
              project_id: projectId,
              name: taskName,
              targets,
              target_type: targetType,
            })
          } else {
            const presetId = form.policy.slice('preset:'.length) as PresetId
            await taskApi.createTask({
              name: taskName,
              projectId,
              type: 'custom',
              targets,
              targetType,
              config: presetConfig(presetId),
            })
          }
          taskLine = `已下发「${taskName}」`
        } catch (e) {
          taskError = getErrorMessage(e, '任务下发失败')
        }
      }

      toast({
        title: '资产组已创建',
        description: [seedLine, taskLine ?? taskError].filter(Boolean).join('；'),
        variant: taskError ? 'destructive' : 'default',
      })
      onClose()
      navigate(`/projects/${projectId}`)
    } catch (e) {
      toast({ title: '创建失败', description: getErrorMessage(e, '请检查表单后重试'), variant: 'destructive' })
    } finally {
      setSubmitting(false)
    }
  }

  const submitEnterprise = async () => {
    const name = form.name.trim()
    const code = form.code.trim() || codeFromName(name)
    const keyword = form.keyword.trim()
    if (!name) return toast({ title: '请输入资产组名称', variant: 'destructive' })
    if (!code) return toast({ title: '请输入资产组编码', variant: 'destructive' })
    if (!keyword) return toast({ title: '填写公司名称或域名', variant: 'destructive' })
    if (expansionEnabled && form.providers.length === 0) {
      return toast({ title: '至少选择一个数据源', variant: 'destructive' })
    }

    setSubmitting(true)
    try {
      const groupId = await ensureGroup()
      const projectId = await createProject()
      if (groupId) {
        try {
          await projectGroupApi.assign(groupId, [projectId])
        } catch {
          /* 改派失败不算建组失败 */
        }
      }
      const res = await projectApi.onboard(projectId, {
        keyword,
        providers: form.providers,
        depth: form.depth,
        max_nodes: form.maxNodes,
        expand_company: form.expandCompany,
      })
      const modeLabel = res.data?.mode === 'domain' ? '域名模式已启动' : '多平台采集已启动'
      toast({
        title: '资产组已创建',
        description: `${modeLabel}：${(res.data?.jobs?.length ?? 0)} 个数据源采集中，完成后自动创建扫描任务`,
      })
      onClose()
      navigate(`/projects/${projectId}`)
    } catch (e) {
      toast({ title: '创建失败', description: getErrorMessage(e, '请检查表单后重试'), variant: 'destructive' })
    } finally {
      setSubmitting(false)
    }
  }

  const submit = () => (mode === 'manual' ? submitManual() : submitEnterprise())

  return (
    <Modal
      open={open}
      onCancel={onClose}
      width={640}
      title="新建资产组"
      footer={
        <div className="flex justify-end gap-2">
          <button
            type="button"
            className="text-muted-foreground hover:text-foreground inline-flex h-8 items-center rounded-md border px-3 text-sm"
            onClick={onClose}
          >
            取消
          </button>
          <button
            type="button"
            disabled={submitting}
            className="bg-primary text-primary-foreground inline-flex h-8 items-center gap-1.5 rounded-md px-3 text-sm font-medium disabled:opacity-50"
            onClick={submit}
          >
            {mode === 'manual' ? (
              <>
                <FolderPlus className="h-4 w-4" />
                创建资产组
              </>
            ) : (
              <>
                <Rocket className="h-4 w-4" />
                创建并开始采集
              </>
            )}
          </button>
        </div>
      }
    >
      <div className="space-y-4">
        <div className="bg-s1 grid grid-cols-2 gap-2 rounded-md border p-1">
          {(
            [
              { value: 'manual', label: '手工建组' },
              { value: 'enterprise', label: '企业测绘建组' },
            ] as { value: Mode; label: string }[]
          ).map((m) => (
            <button
              key={m.value}
              type="button"
              aria-pressed={mode === m.value}
              onClick={() => setMode(m.value)}
              className={
                mode === m.value
                  ? 'bg-primary text-primary-foreground rounded px-3 py-1.5 text-sm font-medium'
                  : 'text-ink-3 hover:bg-s2 rounded px-3 py-1.5 text-sm'
              }
            >
              {m.label}
            </button>
          ))}
        </div>

        {/* 基本信息（两模式共用） */}
        <div className="grid grid-cols-2 gap-3">
          <div className="space-y-1">
            <label className="text-sm font-medium">
              资产组名称 <span className="text-destructive">*</span>
            </label>
            <Input
              value={form.name}
              placeholder="示例公司 SRC"
              onChange={(e) => {
                const name = e.target.value
                setForm((prev) => ({
                  ...prev,
                  name,
                  // 编码留空时随名称生成 slug；手改后不再跟随
                  code: prev.code === codeFromName(prev.name) ? codeFromName(name) : prev.code,
                }))
              }}
            />
          </div>
          <div className="space-y-1">
            <label className="text-sm font-medium">
              资产组编码 <span className="text-destructive">*</span>
            </label>
            <Input value={form.code} placeholder="acme-src" onChange={(e) => set({ code: e.target.value })} />
          </div>
          <div className="space-y-1">
            <label className="text-sm font-medium">归属集团（可选）</label>
            <Select
              className="w-full"
              allowClear
              placeholder="不归集"
              value={form.groupId}
              onChange={(v) => set({ groupId: v ?? undefined })}
              options={groupList.map((g) => ({ value: g.id, label: g.name }))}
            />
          </div>
          <div className="space-y-1">
            <label className="text-sm font-medium">新建集团（可选）</label>
            <Input
              value={newGroupName}
              placeholder="填写即创建并归集"
              onChange={(e) => setNewGroupName(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <label className="text-sm font-medium">地区</label>
            <Select className="w-full" value={form.region} onChange={(v) => set({ region: v })} options={REGION_OPTIONS} />
          </div>
          <div className="space-y-1">
            <label className="text-sm font-medium">采集周期（天）</label>
            <InputNumber
              className="w-full"
              min={1}
              max={3650}
              value={form.cycleDays}
              onChange={(v) => set({ cycleDays: Number(v) || 30 })}
            />
          </div>
        </div>

        {mode === 'manual' ? (
          <>
            <div className="space-y-1">
              <label className="text-sm font-medium">
                扫描目标 <span className="text-muted-foreground text-xs">（域名 / IP / CIDR / URL 混填，一行一个）</span>
              </label>
              <Input.TextArea
                rows={4}
                value={form.targetsText}
                placeholder={'example.com\n192.0.2.10\n192.0.2.1-15\nhttps://www.example.com/login'}
                onChange={(e) => set({ targetsText: e.target.value })}
              />
              <div className="text-muted-foreground flex flex-wrap gap-3 text-xs">
                <span>域名 {buckets.domains.length}</span>
                <span>IP / 网段 {buckets.cidrs.length}</span>
                {buckets.invalid.length > 0 && (
                  <span className="text-destructive">无法识别 {buckets.invalid.length}</span>
                )}
                <span>IP 将记为 /32 网段种子；URL 取主机名；区间按同 C 简写展开</span>
              </div>
            </div>
            <div className="space-y-1">
              <label className="text-sm font-medium">建组后立即下发</label>
              <Select className="w-full" value={form.policy} onChange={(v) => set({ policy: v as PolicyChoice })} options={policyOptions} loading={templates.isLoading} />
              <p className="text-muted-foreground text-xs">
                下发即对上方目标执行一轮采集；任务失败不影响已创建的资产组与种子。
              </p>
            </div>
          </>
        ) : (
          <>
            <div className="space-y-1">
              <label className="text-sm font-medium">
                公司名称或域名 <span className="text-destructive">*</span>
              </label>
              <Input
                value={form.keyword}
                placeholder="如：浙江省能源集团有限公司 或 zjenergy.com.cn"
                onChange={(e) => set({ keyword: e.target.value })}
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="text-sm font-medium">企业数据源（多选并行）</label>
                <Select
                  className="w-full"
                  mode="multiple"
                  disabled={!expansionEnabled}
                  value={form.providers}
                  onChange={(v) => set({ providers: v })}
                  options={(providers.data?.data?.items ?? []).map((p) => ({
                    value: p.Name,
                    label: p.Label,
                    disabled: !p.Available,
                  }))}
                  maxTagCount={3}
                />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div className="space-y-1">
                  <label className="text-sm font-medium">投资层级</label>
                  <InputNumber className="w-full" min={1} max={10} value={form.depth} disabled={!expansionEnabled} onChange={(v) => set({ depth: Number(v) || 2 })} />
                </div>
                <div className="space-y-1">
                  <label className="text-sm font-medium">节点上限</label>
                  <InputNumber className="w-full" min={1} max={500} value={form.maxNodes} disabled={!expansionEnabled} onChange={(v) => set({ maxNodes: Number(v) || 50 })} />
                </div>
              </div>
            </div>
            {domainInput && (
              <Checkbox
                checked={form.expandCompany}
                onChange={(e) => set({ expandCompany: e.target.checked })}
              >
                反查企业并扩展（默认仅输入域名）
              </Checkbox>
            )}
          </>
        )}
      </div>
    </Modal>
  )
}

import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, Button, Card, Input, InputNumber, Select, Switch, Tag } from 'antd'
import { CheckCircle2, CircleDashed, Loader2, PlugZap, RotateCcw, Save, Wrench, XCircle } from 'lucide-react'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { useConfirm } from '@/components/common/confirm-provider'
import { useDirtyReporter } from '@/components/settings/useDirtyState'
import { llmApi, type LLMSettingsInput, type LLMSettingsView } from '@/api/llm'

/**
 * 设置 → 模型接入。
 *
 * 全局配置判定（提交哨兵）、研判、对话共用；某条链路需要独立模型/密钥时在
 * 「按用途覆盖」里整段覆盖（chat / intel_report / pipeline，service/llm_settings_service.go
 * 的 llmPurposeKeys）：保存 → app_settings(llm.config, 密钥 secretbox 加密) → 下一次调用
 * 立即生效，不用重启。环境变量（ZRE_LLM_*）仍然有效，作为「界面没配」时的兜底。
 *
 * 「测试连通」除了 ping 还会探测网关能否驱动工具调用（supports_tools，§2.9）：
 * 不支持的网关驱动不了工具循环，对话据此自动退回纯文本。模型用量卡按用途
 * （llm_usage.purpose 原值）分列 tokens / 费用 / 调用数，研判、判定、对话分账可见。
 */

const PRESETS: { label: string; base_url: string; model: string; extra_headers?: Record<string, string> }[] = [
  { label: 'OpenCode Go', base_url: 'https://opencode.ai/inference/go/openai/v1', model: 'deepseek-v4.1-flash', extra_headers: { 'x-opencode-session': '4zreark' } },
  { label: 'DeepSeek', base_url: 'https://api.deepseek.com/v1', model: 'deepseek-chat' },
  { label: '智谱 GLM', base_url: 'https://open.bigmodel.cn/api/paas/v4', model: 'glm-4.5-flash' },
  { label: 'Moonshot Kimi', base_url: 'https://api.moonshot.cn/v1', model: 'moonshot-v1-8k' },
  { label: '阿里云百炼', base_url: 'https://dashscope.aliyuncs.com/compatible-mode/v1', model: 'qwen-flash' },
  { label: '火山方舟', base_url: 'https://ark.cn-beijing.volces.com/api/v3', model: 'doubao-seed-1-6-flash-250615' },
  { label: 'OpenAI', base_url: 'https://api.openai.com/v1', model: 'gpt-4o-mini' },
  { label: '本地 vLLM / Ollama', base_url: 'http://127.0.0.1:11434/v1', model: 'qwen2.5:14b' },
]

const headersTextOf = (headers?: Record<string, string>) => JSON.stringify(headers ?? {}, null, 2)

const parseHeadersText = (raw: string): Record<string, string> => {
  if (!raw.trim()) return {}
  const parsed = JSON.parse(raw) as unknown
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('额外请求头必须是 JSON 对象')
  }
  for (const [key, value] of Object.entries(parsed)) {
    if (typeof value !== 'string') throw new Error(`请求头 ${key} 的值必须是字符串`)
  }
  return parsed as Record<string, string>
}

const sourceMeta = (source: LLMSettingsView['source']) => {
  switch (source) {
    case 'db':
      return { label: '界面配置', tag: <Tag className="border-transparent bg-emerald-600 text-white">界面配置</Tag> }
    case 'env':
      return { label: '环境变量', tag: <Tag className="border-transparent bg-sky-600 text-white">环境变量</Tag> }
    default:
      return { label: '未配置', tag: <Tag className="border-transparent bg-zinc-500 text-white">未配置</Tag> }
  }
}

// —— 工具调用能力三态（支持 / 不支持 / 未探测）——
// 未探测指库记录里没有结论（还没点过「测试连通」）；不支持不是错误，
// 只是该网关驱动不了工具循环，对话退回纯文本，故用琥珀色而非红色。
type ToolSupport = 'yes' | 'no' | 'unknown'

const toolSupportOf = (v: boolean | null | undefined): ToolSupport =>
  v === true ? 'yes' : v === false ? 'no' : 'unknown'

const toolSupportMeta = (state: ToolSupport) => {
  switch (state) {
    case 'yes':
      return {
        label: '支持工具调用',
        tag: (
          <Tag className="inline-flex items-center gap-1 border-transparent bg-emerald-600 text-white">
            <Wrench className="h-3 w-3" /> 支持工具调用
          </Tag>
        ),
      }
    case 'no':
      return {
        label: '不支持工具调用（对话走纯文本）',
        tag: (
          <Tag className="inline-flex items-center gap-1 border-transparent bg-amber-600 text-white">
            <Wrench className="h-3 w-3" /> 不支持工具调用
          </Tag>
        ),
      }
    default:
      return {
        label: '工具调用能力未探测',
        tag: (
          <Tag className="inline-flex items-center gap-1 border-transparent bg-zinc-500 text-white">
            <CircleDashed className="h-3 w-3" /> 工具调用未探测
          </Tag>
        ),
      }
  }
}

// —— 模型用量卡 ——
// 窗口选项（后端 /api/llm/usage 收 1–365 天）。
const USAGE_WINDOW_OPTIONS = [
  { value: 7, label: '近 7 天' },
  { value: 30, label: '近 30 天' },
  { value: 90, label: '近 90 天' },
  { value: 365, label: '近 365 天' },
]

// 用途 → 界面文案。键必须与后端 purpose 原值逐字对齐（service/llm_usage_record.go
// 的枚举注释：存量三键 sentinel_judge / intel_report / poc_audit_l2——历史上不存在
// poc_audit 这个值，写错就漏行）。未知键原样展示：后端刻意不做白名单过滤，
// 前端过滤会把历史账目在用量卡上凭空消失。
const USAGE_PURPOSE_LABELS: Record<string, string> = {
  chat: '对话',
  sentinel_judge: '哨兵一级判定',
  sentinel_deep: '高危发现二轮深审',
  sentinel_finding: 'Neutron 模板草拟',
  sentinel_poc: 'PoC / 利用指南产物',
  sentinel_pocverify: '靶场环境方案',
  sentinel_eval: '哨兵离线评测',
  collection_gate: '采集 Gate 判定',
  intel_report: '情报研判',
  poc_audit_l2: 'PoC L2 审计',
}

const purposeLabel = (p: string) => USAGE_PURPOSE_LABELS[p] ?? p

const formatTokens = (n: number) => n.toLocaleString()

// 费用是 tokens/1000 × 配置单价的估算值，量级常小于 1 美元：小于 1 分时多留两位
// 小数，避免 $0.0012 被显示成 $0.00（看起来像没花钱）。
const formatCost = (n: number) => {
  if (!Number.isFinite(n) || n === 0) return '$0'
  if (Math.abs(n) < 0.01) return `$${n.toFixed(4)}`
  return `$${n.toFixed(2)}`
}

// 测试结果用可辨识联合：连通失败时没有能力结论（探针根本没跑到），
// 徽标维持上一次的已保存状态。
type TestOutcome = { ok: true; text: string; supportsTools: boolean } | { ok: false; text: string }

// —— 按用途覆盖（chat / intel_report / pipeline）——
// 键名与后端 service/llm_settings_service.go 的 llmPurposeKeys 逐字对齐；
// 消费链路：chat=对话工作台（EffectiveLLMConfigFor(LLMPurposeChat)），
// intel_report=AI 研判（effectiveIntelReportLLMConfig），
// pipeline=哨兵判定/深审/产物/靶场/采集 Gate/PoC L2 审计（effectivePipelineLLMConfig）。
const PURPOSE_DEFS: { key: string; label: string; desc: string }[] = [
  { key: 'chat', label: '对话', desc: 'AI 助手与旧纯文本路径' },
  { key: 'intel_report', label: '情报研判', desc: 'AI 研判报告（手动触发与 intel_report 队列）' },
  { key: 'pipeline', label: '流水线判定', desc: '哨兵判定 / 深审 / 产物 / 靶场 / 采集 Gate / PoC L2 审计' },
]

// 用途覆盖的草稿形态（编辑态；api_key 只写不回显）。
interface PurposeDraft {
  follow_global: boolean
  base_url: string
  model: string
  api_key: string
  temperature: number
  max_tokens: number
  timeout_seconds: number
}

// 从已存视图装配三个用途的草稿：视图只回存过覆盖的用途，缺失的按
// 「跟随全局 ＋ 全空」补全——未动过的用途原样回传（后端按整体替换处理），
// 已存密钥因 api_key 留空而沿用（密钥三态）。
const purposeDraftOf = (view?: LLMSettingsView): Record<string, PurposeDraft> => {
  const draft: Record<string, PurposeDraft> = {}
  for (const p of PURPOSE_DEFS) {
    const saved = view?.purposes.find((v) => v.purpose === p.key)
    draft[p.key] = saved
      ? {
          follow_global: saved.follow_global,
          base_url: saved.base_url,
          model: saved.model,
          api_key: '',
          temperature: saved.temperature,
          max_tokens: saved.max_tokens,
          timeout_seconds: saved.timeout_seconds,
        }
      : { follow_global: true, base_url: '', model: '', api_key: '', temperature: 0, max_tokens: 0, timeout_seconds: 0 }
  }
  return draft
}

export function LLMSettingsPanel({ onDirty }: { onDirty?: (count: number) => void }) {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()

  const query = useQuery({ queryKey: ['llm-settings'], queryFn: llmApi.get })

  const [form, setForm] = useState<LLMSettingsInput>({
    base_url: '',
    model: '',
    api_key: '',
    temperature: 0,
    max_tokens: 2048,
    timeout_seconds: 90,
  })
  const [purposes, setPurposes] = useState<Record<string, PurposeDraft>>(() => purposeDraftOf())
  const [headersText, setHeadersText] = useState('{}')
  const [tested, setTested] = useState<TestOutcome | null>(null)

  // 用量卡窗口：默认 30 天，切换即按 ['llm-usage', days] 重新查询。
  const [usageDays, setUsageDays] = useState(30)
  const usage = useQuery({
    queryKey: ['llm-usage', usageDays],
    queryFn: () => llmApi.usage(usageDays),
  })

  useEffect(() => {
    const v = query.data
    if (!v) return
    setForm({
      base_url: v.base_url,
      model: v.model,
      api_key: '',
      temperature: v.temperature,
      max_tokens: v.max_tokens,
      timeout_seconds: v.timeout_seconds,
      extra_headers: v.extra_headers ?? {},
    })
    setHeadersText(headersTextOf(v.extra_headers))
    setPurposes(purposeDraftOf(v))
  }, [query.data])

  // 整组保存载荷：全局 ＋ 三个用途。用途必须整组提交（后端整体替换语义），
  // 草稿从已存视图初始化，未动过的覆盖原样回传。
  const buildPayload = (): LLMSettingsInput => ({
    ...form,
    extra_headers: parseHeadersText(headersText),
    purposes: Object.fromEntries(
      PURPOSE_DEFS.map(({ key }) => {
        const d = purposes[key]
        return [
          key,
          {
            follow_global: d.follow_global,
            base_url: d.base_url,
            model: d.model,
            api_key: d.api_key,
            temperature: d.temperature,
            max_tokens: d.max_tokens,
            timeout_seconds: d.timeout_seconds,
          },
        ]
      }),
    ),
  })

  const save = useMutation({
    mutationFn: () => llmApi.save(buildPayload()),
    onSuccess: (v) => {
      toast({ title: '已保存', description: '判定与对话立即使用新配置' })
      setForm((f) => ({ ...f, api_key: '' }))
      queryClient.setQueryData(['llm-settings'], v)
      setTested(null)
    },
    onError: (e: Error) => toast({ title: '保存失败', description: e.message, variant: 'destructive' }),
  })

  const test = useMutation({
    mutationFn: () => llmApi.test(buildPayload()),
    onSuccess: (r) => {
      setTested({ ok: true, text: r.reply || r.message, supportsTools: r.supports_tools })
      toast({
        title: '连通成功',
        description: `模型回复：${r.reply}；工具调用${r.supports_tools ? '支持' : '不支持（对话走纯文本）'}`,
      })
    },
    onError: (e: Error) => {
      setTested({ ok: false, text: e.message })
      toast({ title: '连通失败', description: e.message, variant: 'destructive' })
    },
  })

  const view = query.data
  const meta = sourceMeta(view?.source ?? 'none')
  const busy = save.isPending || test.isPending

  // 清空单个用途的已存密钥：整组载荷里对该用途带 clear_key（其余用途原样回传），
  // 全局密钥不受影响；成功后直接写入返回视图，草稿随之重建。
  const clearPurposeKey = async (key: string) => {
    if (busy) return // 保存/测试进行中不交错提交（后端按整组替换保存，后写覆盖先写）
    const payload = buildPayload()
    const target = payload.purposes?.[key]
    if (!target) return
    // 保存是整组替换：这一下会把当前全部草稿（含未保存的全局改动与其他用途）一并落库，
    // 所以必须先确认——不能替用户悄悄保存他以为还在草稿态的改动。
    const label = PURPOSE_DEFS.find((p) => p.key === key)?.label ?? key
    const ok = await confirm({
      title: `清空「${label}」的已存密钥？`,
      description:
        dirtyCount > 0
          ? `模型接入是整组保存：确认后会同时保存当前 ${dirtyCount} 项未保存改动。`
          : '只清除该用途的已存密钥，使其回退为沿用全局密钥。',
    })
    if (!ok) return
    try {
      const v = await llmApi.save({
        ...payload,
        purposes: { ...payload.purposes, [key]: { ...target, api_key: '', clear_key: true } },
      })
      toast({ title: '已清空该用途密钥' })
      queryClient.setQueryData(['llm-settings'], v)
    } catch (err: unknown) {
      toast({ title: `清空密钥失败：${getErrorMessage(err)}`, variant: 'destructive' })
    }
  }

  // 能力徽标的当前结论：本次测试结果优先（探测写库是异步旁路，view 要等下一次
  // GET 才会带上），没测过就看库里的已保存结论——刷新/重进后即恢复持久化值。
  const toolState = toolSupportOf(tested?.ok ? tested.supportsTools : view?.supports_tools)

  // —— 脏状态（§6.19）：草稿与已保存值逐字段比较；密钥只写不回显，填了即算一项 ——
  // 用途覆盖部分：跟随全局时只有开关本身参与生效，字段改动不计；关闭跟随才逐字段计。
  const purposeDirty = useMemo(() => {
    if (!view) return 0
    const base = purposeDraftOf(view)
    let n = 0
    for (const p of PURPOSE_DEFS) {
      const d = purposes[p.key]
      const b = base[p.key]
      if (!d || !b) continue
      if (d.follow_global !== b.follow_global) n++
      if (d.follow_global) continue
      if (d.base_url !== b.base_url) n++
      if (d.model !== b.model) n++
      if (d.temperature !== b.temperature) n++
      if (d.max_tokens !== b.max_tokens) n++
      if (d.timeout_seconds !== b.timeout_seconds) n++
      if (d.api_key) n++
    }
    return n
  }, [purposes, view])
  const dirtyCount = useMemo(() => {
    if (!view) return 0
    let n = 0
    if (form.base_url !== view.base_url) n++
    if (form.model !== view.model) n++
    if (form.temperature !== view.temperature) n++
    if (form.max_tokens !== view.max_tokens) n++
    if (form.timeout_seconds !== view.timeout_seconds) n++
    if (form.api_key) n++
    return n + purposeDirty
  }, [form, view, purposeDirty])
  useDirtyReporter(dirtyCount, onDirty)

  const resetDraft = async () => {
    if (dirtyCount === 0) return
    const ok = await confirm({
      title: `放弃 ${dirtyCount} 项改动？`,
      description: '未保存的修改将被丢弃，恢复为已保存值。',
    })
    if (!ok || !view) return
    setForm({
      base_url: view.base_url,
      model: view.model,
      api_key: '',
      temperature: view.temperature,
      max_tokens: view.max_tokens,
      timeout_seconds: view.timeout_seconds,
    })
    setPurposes(purposeDraftOf(view))
  }

  return (
    <div className="space-y-4">
      <Card
        title={
          <div className="flex flex-col gap-1">
            <span className="flex flex-wrap items-center gap-2">
              模型接入（LLM）
              {meta.tag}
              {view?.api_key_configured ? (
                <Tag className="inline-flex items-center gap-1 border-transparent bg-emerald-600 text-white">
                  <CheckCircle2 className="h-3 w-3" /> 密钥已配置
                </Tag>
              ) : (
                <Tag className="inline-flex items-center gap-1 border-transparent bg-rose-600 text-white">
                  <XCircle className="h-3 w-3" /> 未配置密钥
                </Tag>
              )}
              {toolSupportMeta(toolState).tag}
            </span>
            <span className="text-xs font-normal leading-relaxed text-muted-foreground">
              判定（提交哨兵）与对话工作台共用这一份配置：OpenAI 兼容端点即可，Base URL 可指向
              DeepSeek / 百炼 / vLLM。密钥加密存库，保存后立即生效，不需要重启；环境变量
              <span className="mx-1 font-mono">ZRE_LLM_API_KEY</span>
              仍作为未配置时的兜底。「测试连通」会顺带探测网关能否驱动工具调用：不支持的网关里
              对话自动退回纯文本模式。
            </span>
          </div>
        }
      >
        {query.isLoading ? (
          <p className="flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 className="h-3.5 w-3.5 animate-spin" /> 读取配置…
          </p>
        ) : (
          <div className="grid gap-3">
            {view && !view.api_key_configured && (
              <Alert
                type="warning"
                showIcon
                message={view.source === 'db' ? '配置已保存，但缺少 API Key' : '当前没有任何模型配置'}
                description="判定会用桩模型（结论标记 partial、一律判为「不是安全修复」），对话工作台会直接报「尚未配置模型接入」。填完 Base URL / 模型 / API Key 并保存即可。"
              />
            )}
            {view && view.source === 'env' && (
              <Alert
                type="info"
                showIcon
                message="当前生效的是环境变量配置"
                description={`密钥来自环境变量（${view.api_key_masked || '已设置'}）。在这里保存会覆盖环境变量，改回环境变量需要清空界面配置。`}
              />
            )}

            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-xs text-muted-foreground">快捷填充：</span>
              {PRESETS.map((p) => (
                <Button
                  key={p.label}
                  size="small"
                  onClick={() => {
                    setForm((f) => ({ ...f, base_url: p.base_url, model: p.model, extra_headers: p.extra_headers ?? {} }))
                    setHeadersText(headersTextOf(p.extra_headers))
                  }}
                >
                  {p.label}
                </Button>
              ))}
            </div>

            <label className="grid gap-1">
              <span className="text-xs text-muted-foreground">Base URL（OpenAI 兼容，需带 /v1）</span>
              <Input
                value={form.base_url}
                placeholder="https://api.openai.com/v1"
                onChange={(e) => setForm((f) => ({ ...f, base_url: e.target.value }))}
              />
            </label>

            <label className="grid gap-1">
              <span className="text-xs text-muted-foreground">模型</span>
              <Input
                value={form.model}
                placeholder="gpt-4o-mini"
                onChange={(e) => setForm((f) => ({ ...f, model: e.target.value }))}
              />
            </label>

            <label className="grid gap-1">
              <span className="text-xs text-muted-foreground">额外请求头（JSON，可选）</span>
              <Input.TextArea
                rows={2}
                className="font-mono text-xs"
                value={headersText}
                placeholder={'{"x-opencode-session":"4zreark"}'}
                onChange={(e) => setHeadersText(e.target.value)}
              />
            </label>

            <label className="grid gap-1">
              <span className="text-xs text-muted-foreground">
                API Key
                {view?.api_key_configured && (
                  <span className="ml-2 font-mono text-[10.5px]">当前：{view.api_key_masked}</span>
                )}
              </span>
              <Input.Password
                value={form.api_key}
                placeholder={view?.api_key_configured ? '留空表示沿用已保存的密钥' : 'sk-...'}
                onChange={(e) => setForm((f) => ({ ...f, api_key: e.target.value }))}
              />
            </label>

            <div className="flex flex-wrap items-end gap-3">
              <label className="grid gap-1">
                <span className="text-xs text-muted-foreground">温度</span>
                <InputNumber
                  className="w-28"
                  min={0}
                  max={2}
                  step={0.1}
                  value={form.temperature}
                  onChange={(v) => setForm((f) => ({ ...f, temperature: Number(v ?? 0) }))}
                />
              </label>
              <label className="grid gap-1">
                <span className="text-xs text-muted-foreground">max tokens</span>
                <InputNumber
                  className="w-32"
                  min={64}
                  max={32768}
                  value={form.max_tokens}
                  onChange={(v) => setForm((f) => ({ ...f, max_tokens: Number(v ?? 2048) }))}
                />
              </label>
              <label className="grid gap-1">
                <span className="text-xs text-muted-foreground">超时（秒）</span>
                <InputNumber
                  className="w-28"
                  min={5}
                  max={600}
                  value={form.timeout_seconds}
                  onChange={(v) => setForm((f) => ({ ...f, timeout_seconds: Number(v ?? 90) }))}
                />
              </label>
            </div>

            {/* —— 按用途覆盖（chat / intel_report / pipeline）—— */}
            <div className="space-y-2 border-t pt-3">
              <div>
                <span className="text-xs font-medium">按用途覆盖</span>
                <p className="m-0 mt-0.5 text-[10.5px] leading-relaxed text-muted-foreground">
                  三条链路默认共用上方全局配置；某条链路需要独立模型或密钥时关闭「跟随全局」并填写，
                  留空的字段逐项沿用全局（深审 ≥8192 / 模板生成 ≥16384 的输出下限在覆盖之后仍会兜底）。
                </p>
              </div>
              {PURPOSE_DEFS.map((p) => {
                const d = purposes[p.key]
                const saved = view?.purposes.find((v) => v.purpose === p.key)
                return (
                  <div key={p.key} className="rounded-md border p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="flex flex-wrap items-baseline gap-2">
                        <span className="text-xs font-medium">{p.label}</span>
                        <span className="text-[10.5px] text-muted-foreground">{p.desc}</span>
                        {saved?.api_key_configured && (
                          <span className="font-mono text-[10.5px] text-muted-foreground">
                            密钥：{saved.api_key_masked}
                          </span>
                        )}
                      </span>
                      <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
                        <Switch
                          size="small"
                          checked={d.follow_global}
                          aria-label={`${p.label}跟随全局`}
                          onChange={(v) => setPurposes((m) => ({ ...m, [p.key]: { ...d, follow_global: v } }))}
                        />
                        跟随全局
                      </label>
                    </div>
                    {d.follow_global ? (
                      <p className="m-0 mt-1.5 text-[10.5px] text-muted-foreground">使用上方全局配置。</p>
                    ) : (
                      <div className="mt-2 grid gap-2">
                        <div className="grid gap-2 sm:grid-cols-2">
                          <label className="grid gap-1">
                            <span className="text-xs text-muted-foreground">Base URL（留空沿用全局）</span>
                            <Input
                              value={d.base_url}
                              placeholder="https://api.openai.com/v1"
                              onChange={(e) =>
                                setPurposes((m) => ({ ...m, [p.key]: { ...d, base_url: e.target.value } }))
                              }
                            />
                          </label>
                          <label className="grid gap-1">
                            <span className="text-xs text-muted-foreground">模型（留空沿用全局）</span>
                            <Input
                              value={d.model}
                              placeholder="gpt-4o-mini"
                              onChange={(e) =>
                                setPurposes((m) => ({ ...m, [p.key]: { ...d, model: e.target.value } }))
                              }
                            />
                          </label>
                        </div>
                        <label className="grid gap-1">
                          <span className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                            API Key（留空沿用全局）
                            {saved?.api_key_configured && (
                              <Button
                                type="link"
                                size="small"
                                danger
                                className="!h-auto !p-0 !text-[10.5px]"
                                onClick={() => clearPurposeKey(p.key)}
                              >
                                清空该用途密钥
                              </Button>
                            )}
                          </span>
                          <Input.Password
                            value={d.api_key}
                            placeholder={saved?.api_key_configured ? '留空表示沿用已保存的密钥' : 'sk-...'}
                            onChange={(e) =>
                              setPurposes((m) => ({ ...m, [p.key]: { ...d, api_key: e.target.value } }))
                            }
                          />
                        </label>
                        <div className="flex flex-wrap items-end gap-3">
                          <label className="grid gap-1">
                            <span className="text-xs text-muted-foreground">温度（0 沿用全局）</span>
                            <InputNumber
                              className="w-28"
                              min={0}
                              max={2}
                              step={0.1}
                              value={d.temperature}
                              onChange={(v) =>
                                setPurposes((m) => ({ ...m, [p.key]: { ...d, temperature: Number(v ?? 0) } }))
                              }
                            />
                          </label>
                          <label className="grid gap-1">
                            <span className="text-xs text-muted-foreground">max tokens（0 沿用全局）</span>
                            <InputNumber
                              className="w-32"
                              min={0}
                              max={32768}
                              value={d.max_tokens}
                              onChange={(v) =>
                                setPurposes((m) => ({ ...m, [p.key]: { ...d, max_tokens: Number(v ?? 0) } }))
                              }
                            />
                          </label>
                          <label className="grid gap-1">
                            <span className="text-xs text-muted-foreground">超时（秒，0 沿用全局）</span>
                            <InputNumber
                              className="w-28"
                              min={0}
                              max={600}
                              value={d.timeout_seconds}
                              onChange={(v) =>
                                setPurposes((m) => ({ ...m, [p.key]: { ...d, timeout_seconds: Number(v ?? 0) } }))
                              }
                            />
                          </label>
                        </div>
                      </div>
                    )}
                  </div>
                )
              })}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Button type="primary" icon={<Save className="h-3.5 w-3.5" />} loading={save.isPending} disabled={busy && !save.isPending} onClick={() => save.mutate()}>
                保存{dirtyCount > 0 ? ` ${dirtyCount} 项改动` : ''}
              </Button>
              <Button icon={<RotateCcw className="h-3.5 w-3.5" />} disabled={dirtyCount === 0 || busy} onClick={resetDraft}>
                重置
              </Button>
              <Button icon={<PlugZap className="h-3.5 w-3.5" />} loading={test.isPending} disabled={busy && !test.isPending} onClick={() => test.mutate()}>
                测试连通
              </Button>
              {view?.api_key_configured && (
                <Button
                  danger
                  size="small"
                  onClick={() => llmApi.save({ ...form, clear_key: true }).then(() => {
                    toast({ title: '已清空密钥' })
                    queryClient.invalidateQueries({ queryKey: ['llm-settings'] })
                  }).catch((err: unknown) => {
                    toast({ title: `清空密钥失败：${getErrorMessage(err)}`, variant: 'destructive' })
                  })}
                >
                  清空密钥
                </Button>
              )}
              {view?.updated_at && (
                <span className="ml-auto text-[10.5px] text-muted-foreground">
                  最后修改 {new Date(view.updated_at).toLocaleString()}
                  {view.updated_by ? ` · ${view.updated_by}` : ''}
                </span>
              )}
            </div>

            {tested && (
              <Alert
                type={tested.ok ? 'success' : 'error'}
                showIcon
                message={tested.ok ? '连通成功' : '连通失败'}
                description={
                  tested.ok ? (
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-xs text-muted-foreground">工具调用能力：</span>
                        {toolSupportMeta(tested.supportsTools ? 'yes' : 'no').tag}
                        {!tested.supportsTools && (
                          <span className="text-xs text-muted-foreground">
                            该端点驱动不了工具循环，对话将退回纯文本模式（无工具调用与平台操作）
                          </span>
                        )}
                      </div>
                      <span className="block break-all font-mono text-[11px]">{tested.text}</span>
                    </div>
                  ) : (
                    <span className="break-all font-mono text-[11px]">{tested.text}</span>
                  )
                }
              />
            )}
          </div>
        )}
      </Card>

      <Card
        size="small"
        title={
          <div className="flex flex-wrap items-center gap-2">
            <span>模型用量</span>
            <Select
              size="small"
              className="w-28"
              value={usageDays}
              onChange={setUsageDays}
              options={USAGE_WINDOW_OPTIONS}
            />
            <Button
              size="small"
              type="text"
              aria-label="刷新用量"
              icon={<RotateCcw className="h-3.5 w-3.5" />}
              onClick={() => usage.refetch()}
            />
            <span className="ml-auto text-[10.5px] font-normal text-muted-foreground">
              费用按配置单价估算，仅供参考
            </span>
          </div>
        }
      >
        {usage.isLoading ? (
          <p className="flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 className="h-3.5 w-3.5 animate-spin" /> 读取用量…
          </p>
        ) : usage.isError ? (
          // 章程 §6.2：统计数据失败不能显示成 0——这里显式报错并给重试入口，绝不落一张全 0 表。
          <Alert
            type="error"
            showIcon
            message="用量读取失败"
            description={getErrorMessage(usage.error, '读取模型用量失败')}
            action={
              <Button size="small" icon={<RotateCcw className="h-3.5 w-3.5" />} onClick={() => usage.refetch()}>
                重试
              </Button>
            }
          />
        ) : usage.data && usage.data.items.length > 0 ? (
          <div className="space-y-2">
            <div className="overflow-x-auto rounded-md border">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-left text-xs text-muted-foreground">
                    <th className="p-2">用途</th>
                    <th className="p-2 text-right">调用次数</th>
                    <th className="p-2 text-right">输入 tokens</th>
                    <th className="p-2 text-right">输出 tokens</th>
                    <th className="p-2 text-right">合计 tokens</th>
                    <th className="p-2 text-right">费用（USD）</th>
                  </tr>
                </thead>
                <tbody>
                  {usage.data.items.map((row) => (
                    <tr key={row.purpose} className="border-b">
                      <td className="p-2 font-medium" title={row.purpose}>
                        {purposeLabel(row.purpose)}
                      </td>
                      <td className="p-2 text-right font-mono text-xs">{row.calls.toLocaleString()}</td>
                      <td className="p-2 text-right font-mono text-xs">{formatTokens(row.prompt_tokens)}</td>
                      <td className="p-2 text-right font-mono text-xs">{formatTokens(row.completion_tokens)}</td>
                      <td className="p-2 text-right font-mono text-xs">{formatTokens(row.total_tokens)}</td>
                      <td className="p-2 text-right font-mono text-xs">{formatCost(row.cost_usd)}</td>
                    </tr>
                  ))}
                </tbody>
                <tfoot>
                  <tr className="border-t-2 font-medium">
                    <td className="p-2">合计（全部用途）</td>
                    <td className="p-2 text-right font-mono text-xs">{usage.data.total.calls.toLocaleString()}</td>
                    <td className="p-2 text-right font-mono text-xs">{formatTokens(usage.data.total.prompt_tokens)}</td>
                    <td className="p-2 text-right font-mono text-xs">{formatTokens(usage.data.total.completion_tokens)}</td>
                    <td className="p-2 text-right font-mono text-xs">{formatTokens(usage.data.total.total_tokens)}</td>
                    <td className="p-2 text-right font-mono text-xs">{formatCost(usage.data.total.cost_usd)}</td>
                  </tr>
                </tfoot>
              </table>
            </div>
            <p className="m-0 text-[10.5px] text-muted-foreground">
              用途列即库内 purpose 原值（含 PoC L2 审计等存量键），判定、研判、对话分账可见。
            </p>
          </div>
        ) : (
          <p className="m-0 text-sm text-muted-foreground">
            近 {usageDays} 天内没有模型调用记录。判定、情报研判、哨兵产物与对话的用量都会按用途记在这里。
          </p>
        )}
      </Card>

      <Card size="small" title="判定链路怎么用它">
        <ul className="m-0 list-disc space-y-1 pl-5 text-xs leading-relaxed text-muted-foreground">
          <li>保存后下一次判定自动换模型（判定服务按配置指纹热更，不重启）；</li>
          <li>「按用途覆盖」里的生效链路（对话 / 情报研判 / 流水线判定）各自压在全局配置之上，跟随全局的链路始终用全局配置；</li>
          <li>未配置密钥时判定降级为桩模型，结论标 <span className="font-mono">partial=true</span>，不会污染真实数据；</li>
          <li>对话工作台没有密钥时直接返回明确提示，不再回放假事件流；</li>
          <li>网关不支持工具调用时对话自动退回纯文本模式（见上方「测试连通」的能力徽标）；</li>
          <li>模型名会写进每条 judgment，方便对比不同模型对同一提交的结论。</li>
        </ul>
      </Card>
    </div>
  )
}

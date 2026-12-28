import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, Button, Card, InputNumber, Switch } from 'antd'
import { Loader2, RotateCcw, Save } from 'lucide-react'
import { useToast } from '@/components/ui/use-toast'
import { getErrorMessage } from '@/lib/errors'
import { useConfirm } from '@/components/common/confirm-provider'
import { useDirtyReporter } from '@/components/settings/useDirtyState'
import {
  chatApi,
  type ChatAssistantSettingsInput,
} from '@/api/chat'

/**
 * 设置 → 情报凭据 → 对话助手（管理员，对话模块方案 §2.6/§2.11）。
 *
 * 四个键全部是「危险能力默认关」的闸门（AGENTS 硬规则 4）：写工具总闸、发包
 * （scans:run）独立闸、平台模型（llm:invoke）独立闸、每用户每日 token 额度。
 * 保存 → app_settings(chat.assistant.*) → 工具面立即生效（循环附加与 confirm
 * 复核共用同一读取口），每次改动由服务端写操作日志（Module=对话，可追溯）。
 * 开关开着也只是「允许出现」，写工具真正执行仍要过确认卡与会话内逐次确认。
 */

interface ChatAssistantForm {
  write_tools_enabled: boolean
  scans_run_enabled: boolean
  llm_invoke_enabled: boolean
  daily_token_quota: number
}

const QUOTA_UPPER_BOUND = 1_000_000_000

const SWITCH_ITEMS: {
  key: keyof Omit<ChatAssistantForm, 'daily_token_quota'>
  label: string
  desc: string
}[] = [
  {
    key: 'write_tools_enabled',
    label: '写工具总闸',
    desc: '关（默认）＝对话的工具循环里完全不出现写工具与 AI 研判；开＝operator/admin 角色可拿到所属域的写工具，每次执行前出确认卡，由用户在对话里逐次确认。',
  },
  {
    key: 'scans_run_enabled',
    label: '发包扫描（scans:run）',
    desc: '发包类工具（端口 / 漏洞扫描、DNS 探测等）的独立放行开关，默认关：总闸开了它也没开就不会出现；目标范围仍受资产组种子授权边界约束，不因对话来源放宽。',
  },
  {
    key: 'llm_invoke_enabled',
    label: '平台模型调用（llm:invoke）',
    desc: 'request_intel_analysis（AI 漏洞研判）的独立放行开关，默认关；研判另受「情报研判开关」（intel.analysis.enabled）第二道闸约束，费用按「情报研判」用途另账记录，不占对话额度。',
  },
]

export function ChatAssistantPanel({ onDirty }: { onDirty?: (count: number) => void }) {
  const { toast } = useToast()
  const confirm = useConfirm()
  const queryClient = useQueryClient()

  const query = useQuery({
    queryKey: ['chat', 'assistant-settings'],
    queryFn: chatApi.getAssistantSettings,
  })

  const [form, setForm] = useState<ChatAssistantForm>({
    write_tools_enabled: false,
    scans_run_enabled: false,
    llm_invoke_enabled: false,
    daily_token_quota: 200000,
  })

  useEffect(() => {
    const v = query.data
    if (!v) return
    setForm({
      write_tools_enabled: v.write_tools_enabled,
      scans_run_enabled: v.scans_run_enabled,
      llm_invoke_enabled: v.llm_invoke_enabled,
      daily_token_quota: v.daily_token_quota,
    })
  }, [query.data])

  const save = useMutation({
    mutationFn: (body: ChatAssistantSettingsInput) => chatApi.saveAssistantSettings(body),
    onSuccess: (v) => {
      toast({ title: '已保存', description: '对话助手的工具面与额度立即生效' })
      queryClient.setQueryData(['chat', 'assistant-settings'], v)
    },
    onError: (e: unknown) =>
      toast({ title: '保存失败', description: getErrorMessage(e), variant: 'destructive' }),
  })

  // —— 脏状态（§6.19）：草稿与已保存值逐字段比较 ——
  const dirtyCount = useMemo(() => {
    const v = query.data
    if (!v) return 0
    let n = 0
    if (form.write_tools_enabled !== v.write_tools_enabled) n++
    if (form.scans_run_enabled !== v.scans_run_enabled) n++
    if (form.llm_invoke_enabled !== v.llm_invoke_enabled) n++
    if (form.daily_token_quota !== v.daily_token_quota) n++
    return n
  }, [form, query.data])
  useDirtyReporter(dirtyCount, onDirty)

  const resetDraft = async () => {
    if (dirtyCount === 0) return
    const ok = await confirm({
      title: `放弃 ${dirtyCount} 项改动？`,
      description: '未保存的修改将被丢弃，恢复为已保存值。',
    })
    if (!ok || !query.data) return
    setForm({
      write_tools_enabled: query.data.write_tools_enabled,
      scans_run_enabled: query.data.scans_run_enabled,
      llm_invoke_enabled: query.data.llm_invoke_enabled,
      daily_token_quota: query.data.daily_token_quota,
    })
  }

  // 保存走确认框：四个键全是危险能力 / 成本闸门（硬规则 4），开启类改动必须二次确认；
  // 关闭类（降风险）不拦。审计由服务端操作日志承担。
  const submit = async () => {
    const v = query.data
    if (!v) return
    const turningOn =
      (form.write_tools_enabled && !v.write_tools_enabled) ||
      (form.scans_run_enabled && !v.scans_run_enabled) ||
      (form.llm_invoke_enabled && !v.llm_invoke_enabled)
    const quotaChanged = form.daily_token_quota !== v.daily_token_quota
    if (turningOn) {
      const ok = await confirm({
        title: '开启对话助手的危险能力开关？',
        description:
          '开启后对话里的 AI 将能触达对应能力（写操作仍需逐次确认）：请确认这是有意的治理决定，所有改动都会写入操作日志。',
        confirmText: '开启',
        destructive: true,
      })
      if (!ok) return
    }
    if (quotaChanged && form.daily_token_quota === 0) {
      const ok = await confirm({
        title: '把每日额度设为 0？',
        description: '额度 0 表示今日起所有用户的对话发送都会被拒绝（合法配置，用于临时禁用对话）。',
        confirmText: '禁用对话',
        destructive: true,
      })
      if (!ok) return
    }
    save.mutate({
      write_tools_enabled: form.write_tools_enabled,
      scans_run_enabled: form.scans_run_enabled,
      llm_invoke_enabled: form.llm_invoke_enabled,
      daily_token_quota: form.daily_token_quota,
    })
  }

  return (
    <Card
      title={
        <div className="flex flex-col gap-1">
          <span>对话助手</span>
          <span className="text-xs font-normal leading-relaxed text-muted-foreground">
            侧栏「对话」模块的 AI 助手治理面（方案 §2.11）：写工具与平台模型调用默认全关
            （硬规则 4「危险能力默认关」），管理员显式开启并留操作日志；额度按用户、按日
            （东八区）计 purpose='chat' 的 token 合计。开关开着也只代表「可出现」——写工具
            每次执行仍需用户在对话中点确认卡，服务端执行前会再复核开关、权限与项目边界。
          </span>
        </div>
      }
    >
      {query.isLoading ? (
        <p className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2 className="h-3.5 w-3.5 animate-spin" /> 读取设置…
        </p>
      ) : query.isError ? (
        // 章程 §6.2：错误要显式处理并给重试入口，不能把读取失败渲染成「全关」假象。
        <Alert
          type="error"
          showIcon
          message="对话助手设置读取失败"
          description={getErrorMessage(query.error, '读取对话助手设置失败')}
          action={
            <Button size="small" icon={<RotateCcw className="h-3.5 w-3.5" />} onClick={() => query.refetch()}>
              重试
            </Button>
          }
        />
      ) : (
        <div className="grid gap-4">
          {SWITCH_ITEMS.map((item) => (
            <div key={item.key} className="flex items-start justify-between gap-4">
              <div className="min-w-0">
                <p className="m-0 text-sm font-medium">{item.label}</p>
                <p className="mt-0.5 text-xs leading-relaxed text-muted-foreground">{item.desc}</p>
              </div>
              <Switch
                aria-label={item.label}
                checked={form[item.key]}
                onChange={(checked) => setForm((f) => ({ ...f, [item.key]: checked }))}
              />
            </div>
          ))}

          <div className="flex flex-wrap items-end gap-3 border-t border-border pt-3">
            <label className="grid gap-1">
              <span className="text-xs text-muted-foreground">每用户每日 token 额度</span>
              <InputNumber
                className="w-44"
                min={0}
                max={QUOTA_UPPER_BOUND}
                step={10000}
                value={form.daily_token_quota}
                onChange={(v) => setForm((f) => ({ ...f, daily_token_quota: Number(v ?? 0) }))}
              />
            </label>
            <span className="pb-1.5 text-[11px] leading-relaxed text-muted-foreground">
              输入 ＋ 输出合计，超出即拒绝发送；0＝当日禁用对话（合法配置）。默认 200,000。
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="primary"
              icon={<Save className="h-3.5 w-3.5" />}
              loading={save.isPending}
              disabled={dirtyCount === 0}
              onClick={() => void submit()}
            >
              保存{dirtyCount > 0 ? ` ${dirtyCount} 项改动` : ''}
            </Button>
            <Button
              icon={<RotateCcw className="h-3.5 w-3.5" />}
              disabled={dirtyCount === 0 || save.isPending}
              onClick={() => void resetDraft()}
            >
              重置
            </Button>
            <span className="ml-auto text-[10.5px] text-muted-foreground">
              改动写操作日志（Module=对话）；保存后立即生效，不需要重启
            </span>
          </div>
        </div>
      )}
    </Card>
  )
}

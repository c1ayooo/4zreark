import { useEffect, useRef, type ReactNode } from 'react'
import { Alert, Button, Tag, Tooltip } from 'antd'
import { AlertCircle, Loader2, Paperclip, Sparkles, Zap } from 'lucide-react'
import { toolCallItemsFromEvents, type ChatMsg } from '@/api/chat'
import { parseAutoPick } from '@/components/settings/skillSignals'
import { MarkdownLite } from '@/components/chat/MarkdownLite'
import type { ChatConvRuntime } from '@/store/chat'
import ToolCallGroups from './ToolCallCard'
import SkillSourceChip from './SkillSourceChip'

/**
 * 对话消息区（对话模块方案 §2.12）：服务端消息（TanStack Query）＋ 当前会话本轮
 * 乐观态（store/chat 的 pendingUser / draft / tools / autoPick）。历史消息里的
 * tool.* / skill.loaded 事件从 message.events 回放，与实时流共用同一套渲染组件。
 *
 * 降级与错误提示三态分开（方案 R-M11 / §2.9）：
 *   - 未配置模型密钥 → 错误气泡（管理员另见设置入口）；
 *   - 模型不支持工具调用 → 纯文本模式横幅（管理员可见，工具卡片相关能力缺失）；
 *   - 其余错误 → 错误气泡 ＋「重试」（重发整条消息，方案 R-M3：后端不静默重试）。
 */

export interface ChatMessagesProps {
  messages: ChatMsg[]
  loading: boolean
  runtime: ChatConvRuntime
  /** 当前选中的技能（用于把命中信号分列到词信号 / 路径信号） */
  skill?: { signals?: string[]; path_signals?: string[] } | null
  /** 顶部横幅区（降级提示等） */
  banners?: ReactNode
  /** 未配置模型密钥时停用示例问题，避免引导无效输入 */
  sampleDisabled?: boolean
  onRetry: () => void
  onPickSample: (text: string) => void
}

export default function ChatMessages({
  messages,
  loading,
  runtime,
  skill,
  banners,
  sampleDisabled,
  onRetry,
  onPickSample,
}: ChatMessagesProps) {
  const scrollRef = useRef<HTMLDivElement | null>(null)

  // 新消息 / 流式增量 / 工具事件都往下滚
  useEffect(() => {
    const el = scrollRef.current
    if (el) el.scrollTop = el.scrollHeight
  }, [messages, runtime.draft, runtime.tools.length, runtime.error])

  // 乐观用户消息：服务端落库确认后（消息列表里已出现同内容行）不再重复渲染
  const pendingVisible =
    runtime.pendingUser != null &&
    !messages.some((m) => m.role === 'user' && m.content === runtime.pendingUser)

  const empty =
    !loading && messages.length === 0 && !pendingVisible && runtime.draft === ''

  return (
    <div ref={scrollRef} className="min-h-0 flex-1 space-y-3 overflow-auto px-4 py-4">
      {banners}

      {empty && <EmptyState onPick={onPickSample} disabled={sampleDisabled} />}
      {!empty && loading && messages.length === 0 && (
        <p className="flex items-center gap-1.5 text-[12px] text-muted-foreground">
          <Loader2 size={12} className="animate-spin" /> 加载消息…
        </p>
      )}

      {messages.map((m, i) =>
        m.role === 'user' ? (
          <UserMessage key={m.id} m={m} />
        ) : (
          <AssistantMessage
            key={m.id}
            m={m}
            streamingTail={false}
            skill={skill}
            waiting={i === messages.length - 1 && !m.content && (m.events?.length ?? 0) === 0}
          />
        ),
      )}

      {pendingVisible && (
        <div className="flex flex-col items-end gap-1.5">
          {runtime.pendingAttachments.length > 0 && (
            <div className="flex flex-wrap justify-end gap-1.5">
              {runtime.pendingAttachments.map((a) => (
                <Tag key={a.name} className="m-0 inline-flex items-center gap-1 border-border bg-muted text-[10.5px]">
                  <Paperclip size={10} />
                  {a.name}
                  <span className="text-muted-foreground">{humanSize(a.size)}</span>
                </Tag>
              ))}
            </div>
          )}
          <div className="max-w-[78%] whitespace-pre-wrap rounded-2xl rounded-br-sm bg-primary px-4 py-2.5 text-[13.5px] leading-relaxed text-primary-foreground">
            {runtime.pendingUser}
          </div>
        </div>
      )}

      {/* 本轮草稿：服务端确认落库（reconciliation）之前一直显示，切走再回来还在。
          没有草稿体的失败轮（如额度拒绝）不出占位转圈，只出下面的错误气泡 */}
      {runtime.pendingUser != null &&
        (runtime.streaming || runtime.draft !== '' || runtime.tools.length > 0 || runtime.autoPick != null) && (
          <AssistantDraft runtime={runtime} skill={skill} />
        )}

      {runtime.error && !runtime.streaming && (
        <ErrorBubble error={runtime.error} canRetry={runtime.lastSent != null} onRetry={onRetry} />
      )}
    </div>
  )
}

/* ---------------- 单条消息 ---------------- */

function UserMessage({ m }: { m: ChatMsg }) {
  return (
    <div className="flex flex-col items-end gap-1.5">
      {!!m.attachments?.length && (
        <div className="flex flex-wrap justify-end gap-1.5">
          {m.attachments.map((a) => (
            <Tooltip key={a.name} title={a.summary?.slice(0, 400)}>
              <Tag className="m-0 inline-flex items-center gap-1 border-border bg-muted text-[10.5px]">
                <Paperclip size={10} />
                {a.name}
                <span className="text-muted-foreground">{humanSize(a.size)}</span>
              </Tag>
            </Tooltip>
          ))}
        </div>
      )}
      <div className="max-w-[78%] whitespace-pre-wrap rounded-2xl rounded-br-sm bg-primary px-4 py-2.5 text-[13.5px] leading-relaxed text-primary-foreground">
        {m.content}
      </div>
    </div>
  )
}

function AssistantMessage({
  m,
  streamingTail,
  skill,
  waiting,
}: {
  m: ChatMsg
  streamingTail: boolean
  skill?: { signals?: string[]; path_signals?: string[] } | null
  waiting?: boolean
}) {
  const events = m.events ?? []
  const skillEvent = [...events].reverse().find((e) => e.type === 'skill.loaded')
  const pick = skillEvent ? parseAutoPick(skillEvent.payload) : null
  const tools = toolCallItemsFromEvents(events)

  return (
    <div className="max-w-[88%]">
      <div className="mb-1 flex flex-wrap items-center gap-1.5 text-[10px] text-muted-foreground">
        <AiBadge />
        <span className="font-mono">{m.model || 'assistant'}</span>
        {m.usage && (m.usage.in > 0 || m.usage.out > 0) && (
          <span className="font-mono">
            in {m.usage.in} / out {m.usage.out}
          </span>
        )}
      </div>
      <div className="rounded-2xl rounded-tl-sm border border-border bg-background px-4 py-3">
        {pick && <SkillSourceChip pick={pick} skill={skill} className="mb-2" />}
        {tools.length > 0 && <ToolCallGroups items={tools} className="mb-2" />}
        {m.content ? (
          <MarkdownLite text={m.content} streaming={streamingTail} />
        ) : tools.length === 0 && !pick && waiting ? (
          <span className="flex items-center gap-2 text-[12.5px] text-muted-foreground">
            <Loader2 size={12} className="animate-spin" /> 等待首个 token…
          </span>
        ) : null}
      </div>
    </div>
  )
}

/** 本轮正在生成的 assistant 草稿：实时芯片 / 工具卡片 / 增量文本 */
function AssistantDraft({
  runtime,
  skill,
}: {
  runtime: ChatConvRuntime
  skill?: { signals?: string[]; path_signals?: string[] } | null
}) {
  const hasBody = runtime.draft !== '' || runtime.tools.length > 0 || runtime.autoPick != null
  return (
    <div className="max-w-[88%]">
      <div className="mb-1 flex flex-wrap items-center gap-1.5 text-[10px] text-muted-foreground">
        <AiBadge />
        {runtime.streaming && (
          <span className="flex items-center gap-1 text-muted-foreground">
            <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-primary" /> 生成中
          </span>
        )}
        {runtime.usage && (runtime.usage.in > 0 || runtime.usage.out > 0) && (
          <span className="font-mono">
            in {runtime.usage.in} / out {runtime.usage.out}
          </span>
        )}
      </div>
      <div className="rounded-2xl rounded-tl-sm border border-border bg-background px-4 py-3">
        {runtime.autoPick && <SkillSourceChip pick={runtime.autoPick} skill={skill} className="mb-2" />}
        {runtime.tools.length > 0 && <ToolCallGroups items={runtime.tools} className="mb-2" />}
        {runtime.draft ? (
          <MarkdownLite text={runtime.draft} streaming={runtime.streaming} />
        ) : !hasBody ? (
          <span className="flex items-center gap-2 text-[12.5px] text-muted-foreground">
            <Loader2 size={12} className="animate-spin" /> 等待首个 token…
          </span>
        ) : null}
      </div>
    </div>
  )
}

/** AI 产出标识（硬规则 5：AI 产出必带 AI 标识） */
function AiBadge() {
  return (
    <span className="inline-flex items-center gap-0.5 rounded-chip border border-ai-border bg-ai-bg px-1.5 py-px text-[9.5px] font-medium leading-none text-ai">
      <Sparkles size={9} className="shrink-0" />
      AI 生成
    </span>
  )
}

/* ---------------- 错误气泡（两种降级提示分开） ---------------- */

function ErrorBubble({
  error,
  canRetry,
  onRetry,
}: {
  error: string
  canRetry: boolean
  onRetry: () => void
}) {
  const keyMissing = /模型接入未配置|未配置模型密钥/.test(error)
  // 额度拒绝是唯一的「消息未保存」错误：后端额度闸在落库之前入口即拒，不产生用户
  // 消息行（service/chat_settings.go checkChatDailyQuota；判别锚点「额度已用尽」
  // 两处同笔）。其余错误用户消息均已落库（落库后才调模型），「已保存」才成立。
  const quotaHit = /额度已用尽/.test(error)
  return (
    <Alert
      type="error"
      showIcon
      message={keyMissing ? '未配置模型密钥' : quotaHit ? '今日对话额度已用尽' : '本轮生成失败'}
      description={
        <div className="space-y-1.5 text-[11.5px]">
          <span className="break-all">{error}</span>
          <span className="block text-muted-foreground">
            {keyMissing
              ? '对话需要模型密钥：请管理员在「设置 → 模型接入」配置；本轮消息已保存。'
              : quotaHit
                ? '本轮消息未保存：超额请求在入口即被拒绝，不会写入会话。明天额度恢复后再试，或请管理员在「设置 → 情报凭据 → 对话助手」调整每日额度。'
                : '模型配置在「设置 → 模型接入」；本轮消息已保存，可直接重试。'}
          </span>
          {canRetry && (
            <Button size="small" type="primary" ghost icon={<Zap size={12} />} onClick={onRetry}>
              重试
            </Button>
          )}
        </div>
      }
    />
  )
}

/* ---------------- 空状态 ---------------- */

function EmptyState({ onPick, disabled }: { onPick: (text: string) => void; disabled?: boolean }) {
  const samples = [
    '威胁情报：最近 7 天有哪些严重或高危漏洞命中我方资产？',
    '信息收集：帮我看一下 example.com 的攻击面摘要，列出对外 Web 服务。',
    '代码审计：上传一个 zip，帮我找最可能的反序列化入口。',
  ]
  return (
    <div className="mx-auto mt-10 max-w-lg">
      <div className="mb-3 flex items-center gap-2">
        <Sparkles size={16} className="text-primary" />
        <span className="text-[14px] font-semibold">对话</span>
      </div>
      <p className="mb-4 text-[12.5px] leading-relaxed text-muted-foreground">
        对话是三大模块接入 AI 的唯一入口：AI 理解你的意图后自行选择信息收集 / 代码审计 /
        威胁情报的工具，可跨模块组合。回答开头会先复述理解到的意图与范围；
        所有 AI 产出都带标识，工具调用全程可见。
      </p>
      {disabled ? (
        <p className="rounded-lg border border-dashed border-border px-3 py-2 text-[12px] text-muted-foreground">
          当前尚未配置模型密钥，输入与示例已停用；完成「模型接入」后即可开始对话。
        </p>
      ) : (
        <div className="space-y-1.5">
          {samples.map((s) => (
            <button
              key={s}
              className="flex w-full items-start gap-2 rounded-lg border border-border bg-background px-3 py-2 text-left text-[12px] leading-relaxed text-muted-foreground transition-colors hover:border-primary/40 hover:text-foreground"
              onClick={() => onPick(s)}
            >
              <AlertCircle size={12} className="mt-0.5 shrink-0" />
              {s}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

/** 附件尺寸（与旧工作台同款口径） */
function humanSize(n: number): string {
  if (!n) return '0 B'
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / 1024 / 1024).toFixed(1)} MB`
}

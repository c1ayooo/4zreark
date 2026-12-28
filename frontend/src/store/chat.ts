import { create } from 'zustand'
import type {
  ChatAttachmentMeta,
  ToolCallItem,
  ToolConfirmAction,
  UploadResult,
} from '@/api/chat'
import type { SkillAutoPick } from '@/components/settings/skillSignals'

/**
 * 对话的会话级实时状态（客户端态，zustand，不 persist——刷新后以服务端消息与
 * 落库 events 为准，运行中的流本来就续不上）。
 *
 * 为什么按会话号存（对话模块方案 §2.12）：旧工作台只有一份 streaming/abort，
 * 生成中切会话会被拦下（「正在生成，先停止或等待完成」）。对话独立模块要求
 * 多会话并行——A 会话生成中可以切到 B 继续聊，A 的流式增量照常进它自己的
 * draft / tools；回到 A 时草稿还在。因此流状态、输入草稿、附件、技能下拉、
 * 错误气泡与额度快照全部按 convId 一份，互不串扰。
 *
 * 消息列表本身是服务端状态（TanStack Query，按会话 id 缓存）；这里只存
 * 「服务端还没有的那一轮」：乐观追加的用户消息 + 正在生成的 assistant 草稿。
 */

/** 一次发送的可重放参数（错误气泡的「重试」按它原样重发整条消息） */
export interface ChatLastSent {
  content: string
  uploadIds: string[]
  skillId: string
}

export interface ChatConvRuntime {
  /** 输入框草稿：按会话保留，切走再回来不丢字 */
  input: string
  /** 待发送的附件（发送成功后清空） */
  uploads: UploadResult[]
  /** 审计技能下拉当前值（会话绑定技能的本地镜像，切会话时同步一次） */
  skillId: string
  /** 是否已从会话详情同步过绑定技能（防止下拉框闪回旧值） */
  skillSynced: boolean
  /** 本轮是否在流式生成中 */
  streaming: boolean
  /** 本轮结束（正常 / 出错 / 断开）的时间戳：页面用它判定「详情重取已晚于流结束」，
   * 从而安全清掉乐观态，避免把还没落库的一轮提前清掉导致消息闪烁 */
  endedAt: number
  /** 本轮已生成的回答文本（assistant 草稿） */
  draft: string
  /** 本轮乐观追加的用户消息文本（服务端落库确认后清掉） */
  pendingUser: string | null
  pendingAttachments: ChatAttachmentMeta[]
  /** 本轮 token 用量（message.done 下发） */
  usage: { in: number; out: number } | null
  /** 本轮错误（错误气泡；下一次发送时清掉） */
  error: string | null
  /** 最近一次成功发出的消息（重试用） */
  lastSent: ChatLastSent | null
  /** 最近一次 skill.loaded 的「选中原因」芯片（显式指定为 null 不出芯片） */
  autoPick: SkillAutoPick | null
  /** 本轮工具调用（tool.pending/call/result 三段事件实时汇总） */
  tools: ToolCallItem[]
  /** 确认流进行中的调用：call_id → 动作。确认卡按钮的 loading 与防重复提交
   * （确认 / 拒绝请求在途时按钮禁用，方案 §2.11；按 call_id 一份，一轮里多张
   * 待确认卡互不阻塞） */
  confirmBusy: Record<string, ToolConfirmAction>
  /** 当日对话 token 额度快照（run.finished 下发；额度口径 purpose='chat'） */
  quota: { used: number; limit: number } | null
  /** 本轮的 fetch AbortController（停止按钮） */
  abort: AbortController | null
}

const blankRuntime = (): ChatConvRuntime => ({
  input: '',
  uploads: [],
  skillId: '',
  skillSynced: false,
  streaming: false,
  endedAt: 0,
  draft: '',
  pendingUser: null,
  pendingAttachments: [],
  usage: null,
  error: null,
  lastSent: null,
  autoPick: null,
  tools: [],
  confirmBusy: {},
  quota: null,
  abort: null,
})

interface ChatStore {
  convs: Record<string, ChatConvRuntime>
  /** 局部更新某个会话的实时状态；不存在时先落一份空白再合并 */
  patch: (convId: string, partial: Partial<ChatConvRuntime>) => void
  /** 流式回答追加一段增量 */
  appendDraft: (convId: string, delta: string) => void
  /** 新增或更新一轮里的一个工具调用（按 call_id 定位） */
  upsertTool: (convId: string, item: ToolCallItem) => void
  patchTool: (convId: string, callId: string, partial: Partial<ToolCallItem>) => void
  /** 标记某次调用的确认 / 拒绝请求进行中；action 为 null 清除（请求已落定） */
  setToolBusy: (convId: string, callId: string, action: ToolConfirmAction | null) => void
  /** 开始新一轮：清掉上一轮的草稿 / 工具 / 错误 / 芯片，进入 streaming */
  beginRound: (convId: string, abort: AbortController) => void
  /** 结束本轮：退出 streaming；draft 等待服务端消息落地后由页面清（clearRound） */
  endRound: (convId: string) => void
  /** 服务端已确认落库，清掉本轮乐观态。保留：input / uploads / skillId / quota、
   * error（错误气泡要保持到下一次发送）、lastSent（错误轮的重试入口靠它） */
  clearRound: (convId: string) => void
  /** 停止生成（abort fetch；后续清理由请求的 finally 统一做） */
  abortStream: (convId: string) => void
  /** 会话删除后清掉它的全部实时状态 */
  removeConv: (convId: string) => void
}

export const useChatStore = create<ChatStore>()((set, get) => ({
  convs: {},

  patch: (convId, partial) =>
    set((state) => {
      const prev = state.convs[convId] ?? blankRuntime()
      return { convs: { ...state.convs, [convId]: { ...prev, ...partial } } }
    }),

  appendDraft: (convId, delta) =>
    set((state) => {
      const prev = state.convs[convId] ?? blankRuntime()
      return { convs: { ...state.convs, [convId]: { ...prev, draft: prev.draft + delta } } }
    }),

  upsertTool: (convId, item) =>
    set((state) => {
      const prev = state.convs[convId] ?? blankRuntime()
      const idx = prev.tools.findIndex((t) => t.callId === item.callId)
      const tools =
        idx >= 0
          ? prev.tools.map((t, i) => (i === idx ? { ...t, ...item } : t))
          : [...prev.tools, item]
      return { convs: { ...state.convs, [convId]: { ...prev, tools } } }
    }),

  patchTool: (convId, callId, partial) =>
    set((state) => {
      const prev = state.convs[convId]
      if (!prev) return state
      return {
        convs: {
          ...state.convs,
          [convId]: {
            ...prev,
            tools: prev.tools.map((t) => (t.callId === callId ? { ...t, ...partial } : t)),
          },
        },
      }
    }),

  setToolBusy: (convId, callId, action) =>
    set((state) => {
      const prev = state.convs[convId] ?? blankRuntime()
      const next = { ...prev.confirmBusy }
      if (action) next[callId] = action
      else delete next[callId]
      return { convs: { ...state.convs, [convId]: { ...prev, confirmBusy: next } } }
    }),

  beginRound: (convId, abort) =>
    set((state) => {
      const prev = state.convs[convId] ?? blankRuntime()
      return {
        convs: {
          ...state.convs,
          [convId]: {
            ...prev,
            streaming: true,
            endedAt: 0,
            draft: '',
            pendingUser: null,
            pendingAttachments: [],
            usage: null,
            error: null,
            autoPick: null,
            tools: [],
            confirmBusy: {},
            abort,
          },
        },
      }
    }),

  endRound: (convId) => {
    const prev = get().convs[convId]
    if (!prev) return
    set((state) => ({
      convs: {
        ...state.convs,
        [convId]: { ...prev, streaming: false, abort: null, endedAt: Date.now() },
      },
    }))
  },

  clearRound: (convId) => {
    const prev = get().convs[convId]
    if (!prev) return
    set((state) => ({
      convs: {
        ...state.convs,
        [convId]: {
          ...prev,
          streaming: false,
          abort: null,
          draft: '',
          pendingUser: null,
          pendingAttachments: [],
          usage: null,
          autoPick: null,
          tools: [],
          confirmBusy: {},
        },
      },
    }))
  },

  abortStream: (convId) => {
    const rt = get().convs[convId]
    rt?.abort?.abort()
  },

  removeConv: (convId) =>
    set((state) => {
      if (!(convId in state.convs)) return state
      const next = { ...state.convs }
      delete next[convId]
      return { convs: next }
    }),
}))

/** 读取一个会话的实时状态（不存在返回空白副本，不写进 store） */
export function chatRuntimeOf(convs: Record<string, ChatConvRuntime>, convId: string | null | undefined): ChatConvRuntime {
  return (convId && convs[convId]) || blankRuntime()
}

import api, { ApiResponse } from '@/lib/api'

/**
 * 对话独立模块接口（侧栏第 2 项「对话」，紧跟总览；/chat 页面的数据源）。
 *
 * 与 api/sentinel.ts 的分工：
 *   - sentinel.ts：提交哨兵域（仓库/提交/判定/产物）；
 *   - 本文件：对话会话、消息流、附件、技能库。
 *
 * 路径口径（对话模块方案 §2.6）：会话 / 消息 / 附件走新前缀 /api/chat/*（登录即可、
 * 按 user_id 隔离）；技能库管理端点留旧前缀 /api/sentinel/skills*。旧 /api/sentinel/
 * conversations* 与 /api/chat/* 挂同一批 handler 方法、同一个服务实现，只留给既有脚本。
 *
 * 流式回答走原生 fetch（axios 在浏览器里读不到增量 body），
 * 其余 CRUD 复用 axios 实例以便统一处理 401 与业务错误码。
 */

export interface Conversation {
  id: string
  user_id: string
  title: string
  commit_id?: number | null
  skill_id: string
  model: string
  message_count: number
  /** 非空表示置顶（列表置顶优先排序的数据来源） */
  pinned_at?: string | null
  created_at: string
  updated_at: string
}

/** 会话列表分页响应：total/page/size 在响应根级（后端 PagedResponse），items 在 data 里 */
export interface ConversationPageResponse extends ApiResponse<{ items: Conversation[] }> {
  total: number
  page: number
  size: number
}

export interface ConversationListParams {
  /** 标题模糊检索（ILIKE） */
  q?: string
  page?: number
  /** 上限 100；不传后端默认 100（与旧脚本「最多 100 条」对齐） */
  page_size?: number
}

export interface ChatAttachmentMeta {
  id?: string
  name: string
  size: number
  kind?: string
  summary?: string
  files?: { path: string; size: number; note?: string }[]
}

export interface ChatMsg {
  id: number
  role: 'user' | 'assistant'
  content: string
  attachments?: ChatAttachmentMeta[]
  events?: StreamEvent[]
  usage?: { in: number; out: number }
  model?: string
  created_at: string
}

export interface StreamEvent {
  seq: number
  type: string
  payload: Record<string, unknown>
}

export interface UploadResult {
  id: string
  name: string
  size: number
  kind: string
  summary: string
}

/* ---------------- SSE 事件载荷（方案 §2.7 契约；落库回放与实时流同一形状） ---------------- */

/** 工具调用台账状态：running=流式执行中；ok/error=终态；pending_confirm/denied=写操作确认流（批次 5）；
 * executing=确认已认领、服务端执行中的瞬态（confirm 与 deny 竞争的互斥产物，刷新后按运行中样式渲染） */
export type ChatToolStatus = 'running' | 'ok' | 'error' | 'pending_confirm' | 'executing' | 'denied'

/** call_id ＝ chat_tool_calls 台账行 id 的字符串形式（方案 §2.7 定案） */
export interface ToolPendingPayload {
  call_id: string
  tool: string
}

export interface ToolCallPayload extends ToolPendingPayload {
  /** 参数对象（后端已按 12KB 截断；坏 JSON 会包成 {"_raw": "..."}） */
  args: unknown
}

export interface ToolResultPayload extends ToolPendingPayload {
  status: ChatToolStatus
  duration_ms: number
  /** 结果文本（12KB 截断，与回喂模型的文本一致） */
  result: string
  error: string
}

/* ---------------- 写操作确认流（批次 5，对话模块方案 §2.11） ---------------- */

/** 确认卡的两个动作：confirm＝按台账 args 原样执行；deny＝记 denied 不执行 */
export type ToolConfirmAction = 'confirm' | 'deny'

/**
 * 工具调用台账行（chat_tool_calls）的对外投影：confirm / deny 端点的返回体。
 * id 即对外 call_id（方案 §2.7）；status 为确认后的终态 ok / error / denied。
 */
export interface ChatToolCallRecord {
  id: number
  conversation_id: string
  tool_name: string
  module: string
  args: unknown
  status: ChatToolStatus
  result_text: string
  error: string
  duration_ms: number
  confirmed_at?: string | null
  created_at: string
}

export interface SkillLoadedPayload {
  skill: string
  name: string
  version: string
  checks: number
  /** 兼容字段：source != explicit 即视为自动 */
  auto: boolean
  /** 自动选中时命中的信号（显式指定为空数组） */
  matched: string[]
  /** 选择原因三来源之一：explicit（手动/会话绑定）/ signal（词信号）/ intent（AI 经 load_skill 按意图加载） */
  source?: string
}

/* ---------------- 对话助手设置（管理员，方案 §2.6/§2.11） ---------------- */

/** 对话助手当前生效设置（GET /api/chat/settings；读出的值含默认兜底：三闸全关、额度 20 万） */
export interface ChatAssistantSettings {
  /** 助手写工具总闸（关＝工具循环内完全不出现写工具） */
  write_tools_enabled: boolean
  /** scans:run 独立开关（发包能力，默认关） */
  scans_run_enabled: boolean
  /** llm:invoke 独立开关（含 request_intel_analysis，默认关） */
  llm_invoke_enabled: boolean
  /** 每用户每日 token 额度（purpose='chat' 口径；0＝当日禁用对话，合法配置） */
  daily_token_quota: number
}

/** 保存入参（PUT 整体替换语义）：daily_token_quota 不传回默认 20 万，显式 0 表示当日禁用 */
export interface ChatAssistantSettingsInput {
  write_tools_enabled: boolean
  scans_run_enabled: boolean
  llm_invoke_enabled: boolean
  daily_token_quota?: number
}

export interface RunFinishedPayload {
  status: string
  tokens: { in: number; out: number }
  model: string
  /** 当日对话 token 额度快照（used 为本轮结束后的累计） */
  quota: { used: number; limit: number }
}

/** 一轮对话里一次工具调用的渲染态（实时事件与落库 events 回放共用） */
export interface ToolCallItem {
  callId: string
  tool: string
  /** 所属模块分组：信息收集 / 代码审计 / 威胁情报 / 助手 */
  module: string
  status: ChatToolStatus
  argsText: string
  resultText: string
  error: string
  durationMs: number
  /** 事件是否已收到 tool.result（false＝执行中） */
  done: boolean
}

/**
 * 工具 → 模块分组（方案 §2.3 入口目录的分组口径，前端镜像）：
 *   - sentinel_* 前缀 ＝ 代码审计；情报六工具 ＝ 威胁情报；load_skill ＝ 助手；
 *   - 其余（资产/项目/任务等入口目录成员）＝ 信息收集。
 * 后端 tool.* 事件不带 module 字段，前端按工具名归组即可与目录渲染一致。
 */
const INTEL_TOOLS = new Set([
  'search_intel',
  'get_intel',
  'list_intel_pocs',
  'list_intel_asset_matches',
  'get_intel_stats',
  'request_intel_analysis',
])

export function chatToolModule(tool: string): string {
  if (tool === 'load_skill') return '助手'
  if (tool.startsWith('sentinel_')) return '代码审计'
  if (INTEL_TOOLS.has(tool)) return '威胁情报'
  return '信息收集'
}

/**
 * 把一条消息 events 里的 tool.pending / tool.call / tool.result 三段事件
 * 按 call_id 配对成 ToolCallItem（保持事件出现顺序）；skill.loaded 等其他事件忽略。
 * 实时流的那一份存在 store（chat.ts）里，回放走本函数，两处渲染同一组件。
 */
export function toolCallItemsFromEvents(events: StreamEvent[] | undefined | null): ToolCallItem[] {
  const byCall = new Map<string, ToolCallItem>()
  const order: string[] = []
  for (const ev of events ?? []) {
    const p = ev.payload ?? {}
    if (ev.type !== 'tool.pending' && ev.type !== 'tool.call' && ev.type !== 'tool.result') continue
    const callId = typeof p.call_id === 'string' ? p.call_id : ''
    const tool = typeof p.tool === 'string' ? p.tool : ''
    if (!callId || !tool) continue
    let item = byCall.get(callId)
    if (!item) {
      item = {
        callId,
        tool,
        module: chatToolModule(tool),
        status: 'running',
        argsText: '',
        resultText: '',
        error: '',
        durationMs: 0,
        done: false,
      }
      byCall.set(callId, item)
      order.push(callId)
    }
    if (ev.type === 'tool.call') {
      item.argsText = prettyJSON(p.args)
    } else if (ev.type === 'tool.result') {
      item.status = (p.status as ChatToolStatus) || 'ok'
      item.resultText = typeof p.result === 'string' ? p.result : prettyJSON(p.result)
      item.error = typeof p.error === 'string' ? p.error : ''
      item.durationMs = typeof p.duration_ms === 'number' ? p.duration_ms : 0
      item.done = true
    }
  }
  return order.map((id) => byCall.get(id) as ToolCallItem)
}

/**
 * 在会话消息里找某次工具调用的确认回执（方案 §2.11：确认 / 拒绝后服务端把结果
 * 追加为一条 assistant 工具回执消息，其 events 带一个终态 tool.result）。
 *
 * 为什么需要它：原始消息自己的 tool.result 恒为 pending_confirm（非终态）——刷新后
 * 那张卡会重新渲染成「待确认」并带可点的按钮，而服务端对重复确认会返回 400。
 * 这里按 call_id 找到终态回执后，历史遗留的待确认卡就地渲染成已确认 / 已拒绝的
 * 只读态。找不到（尚未裁决）返回 null。
 */
export function findToolCallReceipt(
  messages: ChatMsg[] | undefined | null,
  callId: string,
): ToolResultPayload | null {
  for (const m of messages ?? []) {
    for (const ev of m.events ?? []) {
      if (ev.type !== 'tool.result') continue
      const p = ev.payload ?? {}
      if (p.call_id !== callId) continue
      if (p.status === 'ok' || p.status === 'error' || p.status === 'denied') {
        return {
          call_id: callId,
          tool: typeof p.tool === 'string' ? p.tool : '',
          status: p.status,
          duration_ms: typeof p.duration_ms === 'number' ? p.duration_ms : 0,
          result: typeof p.result === 'string' ? p.result : '',
          error: typeof p.error === 'string' ? p.error : '',
        }
      }
    }
  }
  return null
}

/** 事件载荷里的参数对象转展示文本：合法 JSON 缩进两格；坏 JSON 原样（可能带 _raw 包裹） */
export function prettyJSON(v: unknown): string {
  if (v == null) return ''
  if (typeof v === 'string') {
    const s = v.trim()
    if (s.startsWith('{') || s.startsWith('[')) {
      try {
        return JSON.stringify(JSON.parse(s), null, 2)
      } catch {
        return v
      }
    }
    return v
  }
  try {
    return JSON.stringify(v, null, 2)
  } catch {
    return String(v)
  }
}

export interface SkillItem {
  id: string
  name: string
  version: string
  desc: string
  checks: number
  vuln_classes: string[]
  prompt?: string
  builtin: boolean
  enabled: boolean
  sort: number
  /** 词信号：在提交内容 / 代码文本里命中（大小写不敏感）。后端恒下发数组 */
  signals: string[]
  /** 路径信号：命中变更文件路径，如 *.java、pom.xml、/firmware/ */
  path_signals: string[]
}

export interface SkillInput {
  id?: string
  name: string
  version?: string
  desc?: string
  prompt: string
  checks?: number
  vuln_classes?: string[]
  enabled?: boolean
  sort?: number
  /** 信号两组：后端入库前统一 去空白 / 转小写 / 去重；单项 ≤64 字符、每组 ≤64 项，超限返回中文错误 */
  signals?: string[]
  path_signals?: string[]
}

/** 一次技能调用的记录（后端 skill_usage 表）。 */
export interface SkillUsageItem {
  id: string
  skill_id: string
  skill_name: string
  skill_version: string
  conversation_id: string
  user_id: string
  /** 调用来源：chat＝对话、judge＝提交判定、judge_deep＝高危深审。选中原因（手动指定 /
   *  按内容信号 / AI 按意图加载）是另一个维度，随 skill.loaded 事件下发，不落本列 */
  source: string
  model: string
  status: 'running' | 'finished' | 'error'
  tokens_in: number
  tokens_out: number
  duration_ms: number
  error: string
  created_at: string
}

export interface SkillUsageSummary {
  total: number
  finished: number
  failed: number
  avg_duration_ms: number
  tokens_in: number
  tokens_out: number
  by_skill: { skill_id: string; skill_name: string; calls: number; failed: number }[]
}

export interface SkillUsageResult {
  items: SkillUsageItem[]
  total: number
  page: number
  page_size: number
  summary: SkillUsageSummary
}

export interface ImportSkillResult {
  items: SkillItem[]
  failed: string[]
}

export const chatApi = {
  /**
   * 会话列表（旧形状，仅 /sentinel/chat 时代的组件兼容用）：无参、只回第一页 items。
   * /chat 页面请用 listConversationPage（带 q / page / page_size 与 total）。
   */
  listConversations: () =>
    api
      .get<unknown, ConversationPageResponse>('/chat/conversations')
      .then((r) => r.data?.items ?? []),

  /**
   * 会话列表（分页版，/chat 页面用）：q 标题检索、置顶优先、组内 updated_at 倒序。
   * 默认 page=1、page_size=100（与旧脚本「最多 100 条」对齐），上限 100。
   */
  listConversationPage: (params: ConversationListParams = {}) => {
    const query: Record<string, string> = {}
    if (params.q) query.q = params.q
    if (params.page && params.page > 1) query.page = String(params.page)
    if (params.page_size && params.page_size !== 100) query.page_size = String(params.page_size)
    return api
      .get<unknown, ConversationPageResponse>('/chat/conversations', {
        params: Object.keys(query).length ? query : undefined,
      })
      .then((r) => ({
        items: r.data?.items ?? [],
        total: r.total ?? 0,
        page: r.page ?? 1,
        size: r.size ?? 100,
      }))
  },

  createConversation: (body: { title?: string; skill_id?: string } = {}) =>
    api.post<unknown, ApiResponse<Conversation>>('/chat/conversations', body).then((r) => r.data),

  getConversation: (id: string) =>
    api
      .get<unknown, ApiResponse<{ conversation: Conversation; messages: ChatMsg[] }>>(
        `/chat/conversations/${id}`,
      )
      .then((r) => r.data),

  /** 改名 / 换绑定技能 / 置顶，三选一可组合（PATCH 局部更新） */
  patchConversation: (id: string, body: { title?: string; skill_id?: string; pinned?: boolean }) =>
    api
      .patch<unknown, ApiResponse<Conversation>>(`/chat/conversations/${id}`, body)
      .then((r) => r.data),

  rename: (id: string, title: string) =>
    api
      .patch<unknown, ApiResponse<Conversation>>(`/chat/conversations/${id}`, { title })
      .then((r) => r.data),

  setSkill: (id: string, skillId: string) =>
    api
      .patch<unknown, ApiResponse<Conversation>>(`/chat/conversations/${id}`, { skill_id: skillId })
      .then((r) => r.data),

  setPinned: (id: string, pinned: boolean) =>
    api
      .patch<unknown, ApiResponse<Conversation>>(`/chat/conversations/${id}`, { pinned })
      .then((r) => r.data),

  remove: (id: string) => api.delete(`/chat/conversations/${id}`),

  /**
   * 确认执行一个待确认的写工具调用（方案 §2.6/§2.11）。callId ＝ tool.result 事件里
   * 的 call_id（chat_tool_calls 台账行 id 的字符串形式，§2.7）。服务端重新复核
   * scope / 写工具总闸 / 独立开关 / 项目边界后按台账 args 原样执行，不接受任何
   * 新参数（防止 confirm 请求注入参数改写目标）；执行完成后更新台账行并把结果
   * 作为一条 assistant 工具回执消息落库（重取消息流即可看到，刷新回放一致）。
   * 错误语义：404＝行不存在或跨用户；403＝复核被拒（行已记 denied、回执已落库）；
   * 400＝不在待确认状态（重复确认 / 已执行 / 已拒绝）。
   */
  confirmToolCall: (convId: string, callId: string) =>
    api
      .post<unknown, ApiResponse<ChatToolCallRecord>>(
        `/chat/conversations/${convId}/tools/${encodeURIComponent(callId)}/confirm`,
      )
      .then((r) => r.data),

  /**
   * 拒绝一个待确认的写工具调用（方案 §2.11「拒绝同理记 denied」）：台账行记
   * denied、拒绝原因随工具回执消息落库。端点与 confirm 同构（callId 定位、无请求体），
   * 拒绝不复核闸门与边界——拦下不想执行的操作永远安全。
   * 错误语义：404＝行不存在或跨用户；400＝不在待确认状态（重复拒绝 / 已执行 / 已拒绝）。
   */
  denyToolCall: (convId: string, callId: string) =>
    api
      .post<unknown, ApiResponse<ChatToolCallRecord>>(
        `/chat/conversations/${convId}/tools/${encodeURIComponent(callId)}/deny`,
      )
      .then((r) => r.data),

  /**
   * 对话助手设置（管理员，settings:write 门禁；设置 → 情报凭据 → 对话助手）。
   * 读返回当前生效值（含默认兜底：三闸全关、额度 20 万），读不落审计。
   */
  getAssistantSettings: () =>
    api
      .get<unknown, ApiResponse<ChatAssistantSettings>>('/chat/settings')
      .then((r) => r.data),

  /**
   * 整体保存对话助手设置（管理员）：写工具总闸 / scans:run / llm:invoke 三个独立
   * 开关 ＋ 每用户每日 token 额度。整体替换语义（没传的键按 false / 默认落库）；
   * 校验与操作日志审计在服务端（Module=对话），保存后工具面立即生效。
   */
  saveAssistantSettings: (body: ChatAssistantSettingsInput) =>
    api
      .put<unknown, ApiResponse<ChatAssistantSettings>>('/chat/settings', body)
      .then((r) => r.data),

  upload: (file: File) => {
    const fd = new FormData()
    fd.append('file', file)
    return api
      .post<unknown, ApiResponse<UploadResult>>('/chat/uploads', fd, {
        headers: { 'Content-Type': 'multipart/form-data' },
        timeout: 120000,
      })
      .then((r) => r.data)
  },

  listSkillsManage: () =>
    api
      .get<unknown, ApiResponse<{ items: SkillItem[] }>>('/sentinel/skills/manage')
      .then((r) => r.data.items),

  saveSkill: (body: SkillInput) =>
    api.post<unknown, ApiResponse<SkillItem>>('/sentinel/skills', body).then((r) => r.data),

  deleteSkill: (id: string) => api.delete(`/sentinel/skills/${encodeURIComponent(id)}`),

  /**
   * 技能调用记录（分页 + 汇总）。summary.by_skill 是按技能聚合的调用次数 / 失败数，
   * 只含调用最多的前 10 个技能；普通成员只统计自己的调用。
   */
  skillUsage: (
    params: { page?: number; page_size?: number; skill_id?: string; status?: string } = {},
  ) =>
    api
      .get<unknown, ApiResponse<SkillUsageResult>>('/sentinel/skills/usage', { params })
      .then((r) => r.data),

  importSkill: (file: File) => {
    const fd = new FormData()
    fd.append('file', file)
    return api
      .post<unknown, ApiResponse<ImportSkillResult>>('/sentinel/skills/import', fd, {
        headers: { 'Content-Type': 'multipart/form-data' },
        timeout: 60000,
      })
      .then((r) => r.data)
  },
}

/**
 * 流式发送一条消息（POST /api/chat/conversations/:id/messages，SSE）。
 *
 * 返回的 Promise 在流结束（正常或出错）后 resolve；错误通过 onEvent 的 error 事件
 * 或 reject 抛出，调用方只需关心「什么时候结束」。切换会话不会打断本函数——
 * 生成状态按会话号存进 store/chat.ts，离开页面级组件也能继续收事件。
 */
export async function streamMessage(
  sessionId: string,
  body: { content: string; skill_id?: string; upload_ids?: string[] },
  onEvent: (ev: StreamEvent) => void,
  signal?: AbortSignal,
): Promise<void> {
  const token = localStorage.getItem('token')
  const base = import.meta.env.VITE_API_BASE_URL || '/api'

  const res = await fetch(`${base}/chat/conversations/${sessionId}/messages`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(body),
    signal,
  })

  if (!res.ok) {
    let msg = `请求失败（HTTP ${res.status}）`
    try {
      const j = await res.json()
      msg = j.message || msg
    } catch {
      /* 非 JSON 响应，用状态码兜底 */
    }
    throw new Error(msg)
  }
  if (!res.body) {
    throw new Error('当前浏览器不支持流式响应')
  }

  const reader = res.body.getReader()
  const decoder = new TextDecoder()
  let buf = ''

  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    buf += decoder.decode(value, { stream: true })

    // SSE 帧以空行分隔；一帧可能被拆到多次 read，必须缓冲到完整帧再解析。
    let idx = buf.indexOf('\n\n')
    while (idx >= 0) {
      const frame = buf.slice(0, idx)
      buf = buf.slice(idx + 2)
      idx = buf.indexOf('\n\n')

      for (const line of frame.split('\n')) {
        // ": heartbeat" 注释帧（15s 一拍，防代理断连）不是事件，跳过
        if (!line.startsWith('data:')) continue
        const raw = line.slice(5).trim()
        if (!raw) continue
        try {
          onEvent(JSON.parse(raw) as StreamEvent)
        } catch {
          /* 半帧或非 JSON，忽略 */
        }
      }
    }
  }
}

import api, { ApiResponse } from '@/lib/api'

/**
 * 模型接入（LLM）：判定与对话共用。
 * 密钥只在服务端加密存储，GET 只回 api_key_configured + 掩码。
 */

export interface LLMSettingsView {
  base_url: string
  model: string
  api_key_configured: boolean
  api_key_masked: string
  temperature: number
  max_tokens: number
  timeout_seconds: number
  /** 额外请求头；OpenCode Go 用于 x-opencode-session，其它厂家按需覆盖 */
  extra_headers?: Record<string, string>
  /**
   * 工具调用能力探测结论（三态）：
   *   true=支持（对话可走工具循环）；false=不支持（对话退回纯文本）；null=尚未探测。
   * 设置页「测试连通」会补测并回写此值。
   */
  supports_tools: boolean | null
  /** 按用途覆盖的展示形态（密钥只回掩码）；未配置过用途覆盖时为空数组 */
  purposes: LLMPurposeView[]
  /** db：界面配置；env：环境变量；none：都没配（判定走桩模型） */
  source: 'db' | 'env' | 'none'
  updated_at?: string
  updated_by?: string
}

/** 单个用途（对话 / 情报研判 / 流水线判定）的覆盖配置视图 */
export interface LLMPurposeView {
  purpose: string
  follow_global: boolean
  base_url: string
  model: string
  api_key_configured: boolean
  api_key_masked: string
  temperature: number
  max_tokens: number
  timeout_seconds: number
}

/** 单个用途覆盖的保存入参；密钥三态与全局一致（留空＝沿用已存密钥，clear_key＝清空） */
export interface LLMPurposeInput {
  follow_global: boolean
  base_url?: string
  model?: string
  api_key?: string
  clear_key?: boolean
  temperature?: number
  max_tokens?: number
  timeout_seconds?: number
}

export interface LLMSettingsInput {
  base_url: string
  model: string
  /** 留空表示沿用已保存的密钥 */
  api_key?: string
  clear_key?: boolean
  temperature?: number
  max_tokens?: number
  timeout_seconds?: number
  /** 可选额外请求头；省略保留已存值，传 {} 清空 */
  extra_headers?: Record<string, string>
  /**
   * 按用途覆盖（chat / intel_report / pipeline）。
   * 后端语义：省略＝保留既有覆盖不动；传入＝按三键整体替换——
   * 设置面板因此始终整组提交（草稿从已存视图初始化，未动过的覆盖原样回传）。
   */
  purposes?: Record<string, LLMPurposeInput>
}

export interface LLMTestResult {
  ok: boolean
  message: string
  reply: string
  /** 工具调用能力探测：true=支持；false=不支持（对话走纯文本）。测试失败时后端直接报错，无此字段 */
  supports_tools: boolean
}

/** 单个用途在时间窗内的用量聚合（/api/llm/usage 的行） */
export interface LLMPurposeUsage {
  /** 库内 purpose 原值（含存量 poc_audit_l2 等历史键，前端按原样展示不白名单过滤） */
  purpose: string
  calls: number
  prompt_tokens: number
  completion_tokens: number
  total_tokens: number
  cost_usd: number
}

/** 时间窗内按用途聚合的模型用量（GET /api/llm/usage） */
export interface LLMUsageReport {
  since: string
  items: LLMPurposeUsage[]
  total: LLMPurposeUsage
}

export const llmApi = {
  get: () =>
    api.get<unknown, ApiResponse<LLMSettingsView>>('/llm/settings').then((r) => r.data),

  save: (body: LLMSettingsInput) =>
    api.put<unknown, ApiResponse<LLMSettingsView>>('/llm/settings', body).then((r) => r.data),

  test: (body: LLMSettingsInput) =>
    api.post<unknown, ApiResponse<LLMTestResult>>('/llm/settings/test', body).then((r) => r.data),

  /** 模型用量卡：窗口天数 1–365（默认 30），按用途聚合调用数 / tokens / 费用 */
  usage: (days = 30) =>
    api
      .get<unknown, ApiResponse<LLMUsageReport>>('/llm/usage', { params: { days } })
      .then((r) => r.data),
}

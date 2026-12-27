import { auditApi, type OperationLog } from './audit'

// MCP 中心页数据层（docs/UI-DESIGN.md §6.8）。端点与治理走既有 mcpGovernanceApi，
// 密钥走 apiKeyApi；本模块补两块——
//   1. 「调用审计」：GET /api/audit 的过滤视图，不另设后端端点
//     （auditToolCall 落 operation_logs：service/mcp_service.go）；
//   2. 「只读试跑台」与「下载 SKILL」：直接打 MCP 端点 /api/mcp（API Key 鉴权）。
// 这两块刻意用 fetch，不走 lib/api.ts 的全局 axios 实例：实例的请求拦截器会把
// Authorization 覆盖成登录 JWT，响应拦截器遇 401 会清登录态并跳登录页——
// /api/mcp 只认 API Key，Key 填错回 401，不能因此把管理员踢下线。

/** MCP 工具调用审计行（operation_logs；Module="MCP"、Action="mcp:<工具名>"） */
export type McpCallLog = OperationLog

export interface McpCallListParams {
  /** 工具名；省略时返回全部工具调用 */
  tool?: string
  /** 调用方 key 名称子串（username = "apikey:<key名>"） */
  key?: string
  /** 1 = 成功，0 = 失败 */
  status?: '1' | '0'
  /** 起止时间（RFC3339 或 YYYY-MM-DD，含首尾） */
  start?: string
  end?: string
  page?: number
  page_size?: number
}

/** 与 axios 实例同一个基址（lib/api.ts）：开发态走 Vite 代理，独立部署走 VITE_API_BASE_URL */
const MCP_BASE = `${import.meta.env.VITE_API_BASE_URL || '/api'}/mcp`

/** JSON-RPC 单次请求的墙钟超时，与 axios 实例的 timeout 对齐 */
const RPC_TIMEOUT_MS = 30_000

/** JSON-RPC 2.0 响应（service.RPCResponse 的子集） */
export interface McpRpcResponse {
  jsonrpc?: string
  id?: number | string | null
  result?: unknown
  error?: { code?: number; message?: string; data?: unknown } | null
}

export interface McpRpcHttpResponse {
  status: number
  /** Retry-After 响应头（秒）；后端只在 429 限流时带，精确到分钟桶结束 */
  retryAfter: number | null
  /**
   * 响应体是 JSON 对象时的解析结果（不分状态码：2xx 是 JSON-RPC 响应，
   * 401 / 429 是 {message} / {error}）；不是 JSON 对象则为 null，原文看 text
   */
  json: McpRpcResponse | null
  text: string
}

/** MCP 端点回了非 2xx（下载 SKILL 时抛出；试跑台不抛，按状态码逐项提示） */
export class McpHttpError extends Error {
  status: number
  retryAfter: number | null

  constructor(status: number, message: string, retryAfter: number | null = null) {
    super(message)
    this.name = 'McpHttpError'
    this.status = status
    this.retryAfter = retryAfter
  }
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function retryAfterOf(res: Response): number | null {
  const raw = Number(res.headers.get('Retry-After'))
  // 头缺失时 Number(null) === 0，一并按「没有」处理
  return Number.isFinite(raw) && raw > 0 ? Math.ceil(raw) : null
}

/** 从非 2xx 响应体里取服务端给的说明：{message}（utils.Unauthorized）或 {error}（429 / 405） */
async function errorTextOf(res: Response): Promise<string> {
  try {
    const body: unknown = await res.json()
    if (!isRecord(body)) return ''
    for (const field of ['message', 'error']) {
      const v = body[field]
      if (typeof v === 'string' && v.trim()) return v.trim()
    }
  } catch {
    // 不是 JSON（网关 HTML 错误页等）：没有可用的服务端说明
  }
  return ''
}

/** POST /api/mcp 一条 JSON-RPC 消息。不抛 HTTP 错误，状态码与响应体原样交给调用方分类 */
async function postRpc(apiKey: string, body: unknown): Promise<McpRpcHttpResponse> {
  const ctrl = new AbortController()
  const timer = window.setTimeout(() => ctrl.abort(), RPC_TIMEOUT_MS)
  try {
    const res = await fetch(MCP_BASE, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey}` },
      body: JSON.stringify(body),
      signal: ctrl.signal,
    })
    const text = await res.text()
    let json: McpRpcResponse | null = null
    try {
      const parsed: unknown = JSON.parse(text)
      json = isRecord(parsed) ? (parsed as McpRpcResponse) : null
    } catch {
      json = null
    }
    return { status: res.status, retryAfter: retryAfterOf(res), json, text }
  } finally {
    window.clearTimeout(timer)
  }
}

export const mcpApi = {
  // 固定 module=MCP；action 基线 "mcp:" 不可省——OperationLogMiddleware 同时会把
  // /api/mcp、/api/api-keys 的 HTTP 写操作记成 Module="MCP 接入"
  // （middleware/logger.go getModuleFromPath），module ilike '%MCP%' 会混入密钥管理与
  // 协议探测噪音；工具调用行的 action 一律以 "mcp:" 开头，以此精确圈定。
  calls: (params: McpCallListParams = {}) =>
    auditApi.list({
      module: 'MCP',
      action: params.tool ? `mcp:${params.tool}` : 'mcp:',
      username: params.key || undefined,
      status: params.status,
      start: params.start,
      end: params.end,
      page: params.page,
      page_size: params.page_size,
    }),

  /** 只读试跑台：发一条 JSON-RPC（tools/list 取 schema、tools/call 执行） */
  rpc: (apiKey: string, body: unknown): Promise<McpRpcHttpResponse> =>
    postRpc(apiKey.trim(), body),

  /**
   * 下载 SKILL.md（给外部 agent 的使用手册）：GET /api/mcp/skill.md，与 MCP 端点
   * 同一套 API Key 鉴权。显式点击触发，blob 落盘为 SKILL.md；非 2xx 抛 McpHttpError。
   * 与 postRpc 同一道 30 秒墙钟：请求挂起时按钮不能一直转圈，超时按 AbortError 抛出，
   * 调用方用 describeNetworkError 归到「请求超时（30 秒）」。
   */
  downloadSkill: async (apiKey: string): Promise<void> => {
    const ctrl = new AbortController()
    const timer = window.setTimeout(() => ctrl.abort(), RPC_TIMEOUT_MS)
    try {
      const res = await fetch(`${MCP_BASE}/skill.md`, {
        headers: { Authorization: `Bearer ${apiKey.trim()}` },
        signal: ctrl.signal,
      })
      if (!res.ok) {
        throw new McpHttpError(res.status, await errorTextOf(res), retryAfterOf(res))
      }
      const blob = await res.blob()
      const url = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = 'SKILL.md'
      document.body.appendChild(a)
      a.click()
      a.remove()
      window.URL.revokeObjectURL(url)
    } finally {
      window.clearTimeout(timer)
    }
  },
}

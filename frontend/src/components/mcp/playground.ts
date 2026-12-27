// 只读试跑台的判定逻辑（docs/UI-DESIGN.md §6.8）：白名单、tools/list 结果整理、
// schema → 表单字段、表单值 → arguments、错误归类。不碰 React 与 DOM，单独成模块，
// 可以直接用脚本跑——frontend 目前没有测试运行器，纯逻辑靠这种方式验证。
// 渲染与发请求在 PlaygroundPanel.tsx 与 api/mcp.ts。
import type { McpRpcHttpResponse } from '@/api/mcp'

/**
 * 试跑台允许调用的工具，前端硬编码，只收只读工具。
 * 写 / 扫描类工具一律不进这份名单：即便 Key 有权限，试跑台也调不到。
 * 顺序即下拉顺序——先 P5 聚合（鸟瞰 → 画像 → 检索 → 资产组 → 策略），再任务、资产、种子。
 * 这 11 个在注册表里都标了 readOnlyHint（service/mcp_tools_aggregate.go / _assets.go /
 * _tasks.go / _governance.go）；新增成员前先确认那一项是只读的。
 */
export const PLAYGROUND_TOOLS = [
  'get_attack_surface_summary',
  'get_enterprise_profile',
  'search_assets',
  'list_asset_groups',
  'list_policies',
  'list_tasks',
  'get_task',
  'list_assets',
  'get_asset',
  'get_project',
  'list_seeds',
] as const

export type PlaygroundTool = (typeof PLAYGROUND_TOOLS)[number]

export function isPlaygroundTool(name: string): name is PlaygroundTool {
  return (PLAYGROUND_TOOLS as readonly string[]).includes(name)
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

// ------------------------------------------------------------------ tools/list

/** inputSchema 里的一格（注册表只用到这几个 JSON Schema 关键字） */
export interface SchemaProperty {
  type?: string | string[]
  description?: string
  enum?: unknown[]
  default?: unknown
  minimum?: number
  maximum?: number
}

export interface ToolInputSchema {
  type?: string
  properties?: Record<string, SchemaProperty>
  required?: string[]
}

/** tools/list 返回的一项（service.mcpTool 的子集） */
export interface McpToolInfo {
  name: string
  title?: string
  description?: string
  inputSchema?: ToolInputSchema
  annotations?: { readOnlyHint?: boolean; [k: string]: unknown } | null
}

/** 取 tools/list 结果里的工具数组；形状不对按「一个都没有」处理 */
export function parseToolList(result: unknown): McpToolInfo[] {
  const tools = isRecord(result) ? result.tools : null
  if (!Array.isArray(tools)) return []
  return tools.filter((t): t is McpToolInfo => isRecord(t) && typeof t.name === 'string')
}

/**
 * 工具是否只读。白名单已经保证了这一点，这里是对 tools/list 结果的二次核对：
 * 注册表把某个白名单工具改标 readOnlyHint: false 时，试跑台拒绝执行而不是照调。
 * 没带 annotations 的按只读放行——判断以白名单为准。
 */
export function isToolReadOnly(tool: McpToolInfo | undefined): boolean {
  return tool?.annotations?.readOnlyHint !== false
}

// ------------------------------------------------------------------ schema → 表单

export type FieldKind = 'enum' | 'string' | 'integer' | 'number' | 'boolean' | 'json'

export interface SchemaField {
  name: string
  kind: FieldKind
  required: boolean
  description: string
  /** enum 的候选值；空串是合法档位（「留空为全部」） */
  options?: (string | number)[]
  default?: unknown
  minimum?: number
  maximum?: number
}

/** 表单值：文本类与 JSON 框存字符串，数字框存数字，布尔下拉存布尔 */
export type FieldValues = Record<string, string | number | boolean>

function propertyType(p: SchemaProperty): string {
  const t = p?.type
  if (Array.isArray(t)) return t.find((x) => x !== 'null') ?? ''
  return typeof t === 'string' ? t : ''
}

function numOf(v: unknown): number | undefined {
  return typeof v === 'number' && Number.isFinite(v) ? v : undefined
}

/**
 * inputSchema → 表单字段。标识类（*_id）与必填参数排在前，其余保持 schema 顺序
 * （Go 序列化 map 按键名排序，所以是字母序）。Array#sort 是稳定排序，组内顺序不变。
 */
export function schemaFields(schema?: ToolInputSchema | null): SchemaField[] {
  const props = isRecord(schema?.properties) ? schema.properties : {}
  const required = Array.isArray(schema?.required) ? schema.required.filter((r) => typeof r === 'string') : []
  const names = Object.keys(props)
  const tier = (name: string) => (required.includes(name) || /(^|_)id$/.test(name) ? 0 : 1)
  names.sort((a, b) => tier(a) - tier(b))

  return names.map((name) => {
    const p: SchemaProperty = isRecord(props[name]) ? props[name] : {}
    const options = Array.isArray(p.enum)
      ? p.enum.filter((v): v is string | number => typeof v === 'string' || typeof v === 'number')
      : undefined
    const t = propertyType(p)
    const kind: FieldKind = options
      ? 'enum'
      : t === 'integer'
        ? 'integer'
        : t === 'number'
          ? 'number'
          : t === 'boolean'
            ? 'boolean'
            : t === 'string'
              ? 'string'
              : 'json'
    return {
      name,
      kind,
      required: required.includes(name),
      description: typeof p.description === 'string' ? p.description : '',
      options,
      default: p.default,
      minimum: numOf(p.minimum),
      maximum: numOf(p.maximum),
    }
  })
}

/** 按字段类型收一个默认值；收不了（类型对不上）就不预填 */
function coerceDefault(field: SchemaField, value: unknown): FieldValues[string] | undefined {
  switch (field.kind) {
    case 'json':
      return value === undefined ? undefined : JSON.stringify(value, null, 2)
    case 'integer':
    case 'number': {
      const n = typeof value === 'number' ? value : Number(value)
      return Number.isFinite(n) ? n : undefined
    }
    case 'boolean':
      return typeof value === 'boolean' ? value : undefined
    case 'enum':
    case 'string':
      return typeof value === 'string' ? value : String(value)
  }
}

/** schema 里声明了 default 的参数预填；没声明的留空，不下发 */
export function defaultValues(fields: SchemaField[]): FieldValues {
  const out: FieldValues = {}
  for (const f of fields) {
    if (f.default === undefined || f.default === null) continue
    const v = coerceDefault(f, f.default)
    if (v !== undefined) out[f.name] = v
  }
  return out
}

/** 「没填」：缺省、null 或纯空白字符串。布尔 false 是有意义的值，不算没填 */
export function isBlank(v: unknown): boolean {
  return v === undefined || v === null || (typeof v === 'string' && v.trim() === '')
}

export function missingRequired(fields: SchemaField[], values: FieldValues): string[] {
  return fields.filter((f) => f.required && isBlank(values[f.name])).map((f) => f.name)
}

export type BuildResult =
  | { ok: true; args: Record<string, unknown> }
  | { ok: false; error: string }

/** 表单值 → tools/call 的 arguments：留空的不下发，数字按上下限校验 */
export function buildArguments(fields: SchemaField[], values: FieldValues): BuildResult {
  const args: Record<string, unknown> = {}
  for (const f of fields) {
    const raw = values[f.name]
    if (isBlank(raw)) continue

    switch (f.kind) {
      case 'enum':
        // 数字枚举保持数字，其余按字符串
        args[f.name] = typeof raw === 'number' ? raw : String(raw).trim()
        break
      case 'string':
        args[f.name] = String(raw).trim()
        break
      case 'integer':
      case 'number': {
        const n = typeof raw === 'number' ? raw : Number(String(raw).trim())
        if (!Number.isFinite(n) || (f.kind === 'integer' && !Number.isInteger(n))) {
          return { ok: false, error: `「${f.name}」需要${f.kind === 'integer' ? '整数' : '数字'}` }
        }
        if (f.minimum !== undefined && n < f.minimum) {
          return { ok: false, error: `「${f.name}」不能小于 ${f.minimum}` }
        }
        if (f.maximum !== undefined && n > f.maximum) {
          return { ok: false, error: `「${f.name}」不能大于 ${f.maximum}` }
        }
        args[f.name] = n
        break
      }
      case 'boolean':
        args[f.name] = raw === true || raw === 'true'
        break
      case 'json':
        try {
          args[f.name] = JSON.parse(String(raw))
        } catch {
          return { ok: false, error: `「${f.name}」不是合法 JSON` }
        }
        break
    }
  }
  return { ok: true, args }
}

// ------------------------------------------------------------------ 错误归类

export interface ErrorHint {
  title: string
  detail: string
}

/**
 * 传输层错误（HTTP 状态码）→ 一句说明 ＋ 下一步。serverMessage 是响应体里服务端给的文字。
 * 429 的 Retry-After 由后端给出，精确到分钟桶结束。
 */
export function describeHttpError(
  status: number,
  serverMessage: string,
  retryAfter: number | null = null,
): ErrorHint {
  const said = serverMessage.trim()
  switch (status) {
    case 401:
      return {
        title: 'API Key 无效、已禁用或已过期（401）',
        detail: `${said ? `${said}——` : ''}到「密钥」页签核对这把 Key 的状态，或换一把后重新连接`,
      }
    case 403:
      return {
        title: '请求被拒绝（403）',
        detail: `这把 Key 无权访问 MCP 端点，或请求被前置网关拦截${said ? `（${said}）` : ''}`,
      }
    case 429: {
      // 服务端文案自带「请 N 秒后重试」时就不再重复等待时间
      const seconds = retrySecondsOf(retryAfter, said)
      const wait = /秒/.test(said) ? '' : seconds > 0 ? `——${seconds} 秒后可重试` : '——稍后可重试'
      return {
        title: '触发限流（429）',
        detail: `${said || '这把 Key 本分钟的调用次数超出配额'}${wait}；配额按 Key 每分钟计，可在「安全策略」页签调整`,
      }
    }
    case 413:
      return { title: '请求体过大（413）', detail: 'MCP 端点单次请求上限 4 MiB，缩小参数后重试' }
    case 405:
      return { title: '方法不允许（405）', detail: said || 'MCP 端点只接受 POST' }
    default:
      if (status >= 500) {
        return { title: `服务端错误（${status}）`, detail: said ? `${said}——稍后重试一次` : '稍后重试一次' }
      }
      return { title: `请求失败（HTTP ${status}）`, detail: said }
  }
}

/** JSON-RPC 顶层 error（HTTP 200，没有 result） */
export function describeRpcError(code: number | undefined, message: string): ErrorHint {
  const msg = message.trim()
  switch (code) {
    case -32603:
      return { title: '服务端内部错误', detail: `${msg ? `${msg}——` : ''}稍后重试一次，持续出现请看服务端日志` }
    case -32700:
    case -32600:
      return { title: '请求格式错误', detail: msg || '请求体不是合法的 JSON-RPC 2.0 消息' }
    case -32601:
      return { title: '未知方法', detail: msg || '本服务只实现 initialize / ping / tools/list / tools/call' }
    default:
      return { title: `JSON-RPC 错误（${code ?? '无错误码'}）`, detail: msg }
  }
}

/** 网络层异常：超时与连不上分开说 */
export function describeNetworkError(err: unknown): ErrorHint {
  const isAbort = err instanceof DOMException && err.name === 'AbortError'
  if (isAbort) {
    return { title: '请求超时（30 秒）', detail: 'MCP 端点没有在 30 秒内返回；大范围查询请收窄参数后重试' }
  }
  // fetch 在断网 / DNS 失败 / 跨源被拦时抛的是浏览器自己的英文 TypeError（Chrome
  // 「Failed to fetch」、Firefox「NetworkError when attempting to fetch resource.」、Safari
  // 「Load failed」），不直接当文案给人看：给中文说明与排查方向，原文截断附在括号里留作线索。
  const raw = err instanceof Error ? err.message : String(err ?? '')
  if (err instanceof TypeError || /failed to fetch|networkerror when attempting to fetch|load failed|network request failed/i.test(raw)) {
    const origin = raw.trim() ? `（浏览器原文：${raw.trim().slice(0, 80)}）` : ''
    return {
      title: '连不上 MCP 端点',
      detail: `网络异常或跨源被拦：请确认后端在线、VITE_API_BASE_URL 指向 /api（跨源部署需放行 CORS）${origin}`,
    }
  }
  return { title: '连不上 MCP 端点', detail: raw || '网络异常，请检查后端是否在线' }
}

export type ToolErrorKind = 'no_scope' | 'out_of_scope' | 'not_found' | 'other'

/** 权限点 / 工具开关层面的拒绝：追加权限点或打开工具开关就能解 */
const NO_SCOPE_RE = /缺少 .*权限|缺少以下任一权限|已被管理员停用/
/**
 * 项目边界层面的拒绝：Key 绑定单个资产组、或工具只对「全部项目」的 Key 开放。
 * 追加权限点、打开工具开关都解不了，得改参数或换 Key——所以要和 no_scope 分开提示。
 */
const OUT_OF_SCOPE_RE = /只能访问资产组|只对「全部资产组」|不在该资产组的.*范围内/

/**
 * 工具层报错（HTTP 200 ＋ isError，content[0].text 是中文说明）的归类。
 * 识别片段取自服务端真实文案（service/mcp_service.go 的权限门与各工具的 toolError）。
 * 「不存在或不在该 API key 的授权范围内」是平台刻意不区分的两种情况，按未找到单列。
 */
export function classifyToolError(text: string): ToolErrorKind {
  if (NO_SCOPE_RE.test(text)) return 'no_scope'
  if (OUT_OF_SCOPE_RE.test(text)) return 'out_of_scope'
  if (/不存在或不在该 API key 的授权范围内/.test(text)) return 'not_found'
  return 'other'
}

export function describeToolError(text: string): ErrorHint {
  switch (classifyToolError(text)) {
    case 'no_scope':
      return {
        title: '工具拒绝：这把 Key 无权调用，或工具已停用',
        detail: `${text}——权限点在「密钥」页签追加，工具开关在「安全策略」页签`,
      }
    case 'out_of_scope':
      return {
        title: '超出这把 Key 的资产组边界',
        detail: `${text}——这是 Key 的资产组边界，追加权限点或打开工具开关都解不了：把 scope_tier 改回 project 只查它绑定的资产组，或换一把「全部资产组」的 Key`,
      }
    case 'not_found':
      return {
        title: '未找到：资源不存在，或不在该 Key 的授权范围内',
        detail: `${text}——平台刻意不区分这两种情况，请用列表工具核对 ID 与所属资产组`,
      }
    default:
      return { title: '工具返回错误', detail: text }
  }
}

/** 两类拒绝都是「换个姿势再调」而不是故障，用告警语气而不是错误语气 */
function isDenial(kind: ToolErrorKind): boolean {
  return kind === 'no_scope' || kind === 'out_of_scope'
}

// ------------------------------------------------------------------ 结果整理

function asResult(result: unknown): { structuredContent?: unknown; content?: unknown; isError?: unknown } | null {
  return isRecord(result) ? result : null
}

/**
 * 结果区展示什么：有 structuredContent 就展示它（content[0].text 是同一份数据的
 * 字符串形式，不必重复）；没有（工具报错等）展示整个 result。
 */
export function resultPayload(result: unknown): unknown {
  const r = asResult(result)
  if (r && r.structuredContent !== undefined && r.structuredContent !== null) return r.structuredContent
  return result
}

/** 取 content[0].text（工具报错的中文说明在这里） */
export function resultText(result: unknown): string {
  const r = asResult(result)
  const first = Array.isArray(r?.content) ? r.content[0] : null
  return isRecord(first) && typeof first.text === 'string' ? first.text : ''
}

export function isErrorResult(result: unknown): boolean {
  return asResult(result)?.isError === true
}

// ------------------------------------------------------------------ 一次 tools/call 的结果归类

export interface CallHint extends ErrorHint {
  tone: 'error' | 'warning'
}

export interface CallOutcome {
  /** 结果区「响应」页展示的内容 */
  response: unknown
  hint: CallHint | null
  /** HTTP 429 时按 Retry-After 需要冷却的秒数，其余为 0 */
  cooldown: number
}

/**
 * 从响应体里取服务端的说明文字：JSON-RPC 的 error.message、{error: "…"}、{message: "…"}。
 * 都不是就给原文截断；但网关的 HTML 错误页不是给人看的说明，不当作服务端文案。
 */
export function serverMessageOf(res: McpRpcHttpResponse): string {
  const j: unknown = res.json
  if (isRecord(j)) {
    if (isRecord(j.error) && typeof j.error.message === 'string') return j.error.message.trim()
    for (const field of ['error', 'message']) {
      const v = j[field]
      if (typeof v === 'string' && v.trim()) return v.trim()
    }
    return ''
  }
  const text = res.text.trim()
  return /^</.test(text) ? '' : text.slice(0, 200)
}

function parseOrText(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    return text
  }
}

/**
 * 429 的冷却秒数：优先取 Retry-After；取不到就从服务端文案里读「请 N 秒后重试」
 * （service/mcp_service.go 的 ErrMCPRateLimited）。后者不是冗余——前端与 API 跨源时
 * （开发态 localhost:5173 → 8080，或独立部署的 SPA）Retry-After 默认不暴露给页面
 * （middleware/cors.go 没写 Access-Control-Expose-Headers），同源部署才读得到响应头。
 * 两处都没有返回 0，界面退化为「稍后可重试」、不做冷却。
 */
export function retrySecondsOf(retryAfter: number | null, serverMessage: string): number {
  if (retryAfter) return retryAfter
  const m = /(\d+)\s*秒/.exec(serverMessage)
  return m ? Number(m[1]) : 0
}

/** 响应体不是 JSON-RPC（HTTP 错误、网关错误页、空体 202 等）：按状态码给说明 */
export function transportHint(res: McpRpcHttpResponse): CallHint {
  const isHttpError = res.status < 200 || res.status >= 300
  const message = serverMessageOf(res)
  const cooldown = res.status === 429 ? retrySecondsOf(res.retryAfter, message) : 0
  return isHttpError
    ? { ...describeHttpError(res.status, message, cooldown || null), tone: res.status === 429 ? 'warning' : 'error' }
    : {
        title: `服务端返回了非 JSON-RPC 响应（HTTP ${res.status}）`,
        detail: res.text.trim().slice(0, 200) || '响应体为空',
        tone: 'error',
      }
}

/** 同上，外加结果区展示的响应体与 429 的冷却秒数 */
export function interpretTransport(res: McpRpcHttpResponse): CallOutcome {
  const message = serverMessageOf(res)
  return {
    response: parseOrText(res.text),
    hint: transportHint(res),
    cooldown: res.status === 429 ? retrySecondsOf(res.retryAfter, message) : 0,
  }
}

/**
 * 响应体是不是一条 JSON-RPC 响应：2xx，且带 result 或「对象形态的」error。
 * 两个限定都为 429 而设——限流响应体是 {error: "调用过于频繁…"}，键名与 JSON-RPC 的
 * error 撞车，但它是 HTTP 429、值是字符串；不设限定就会把限流误读成 JSON-RPC 错误，
 * 丢掉告警语气与冷却。
 */
export function isRpcResponse(res: McpRpcHttpResponse): boolean {
  if (res.status < 200 || res.status >= 300) return false
  return isRecord(res.json) && ('result' in res.json || isRecord(res.json.error))
}

/**
 * tools/call 的 HTTP 响应 → 结果区该展示什么、该提示什么。错误分三层，各给明确说明：
 * 传输层（429 / 403 / 401 等状态码）→ JSON-RPC 层（顶层 error）→ 工具层（isError）。
 */
export function interpretCallResponse(res: McpRpcHttpResponse): CallOutcome {
  if (!isRpcResponse(res)) return interpretTransport(res)

  // isRpcResponse 已经确认是带 result / error 的对象
  const rpc = res.json as { result?: unknown; error?: { code?: number; message?: string } | null }
  if (rpc.error) {
    return {
      response: res.json,
      hint: { ...describeRpcError(rpc.error.code, rpc.error.message ?? ''), tone: 'error' },
      cooldown: 0,
    }
  }

  const result = rpc.result
  if (isErrorResult(result)) {
    const text = resultText(result)
    const kind = classifyToolError(text)
    return {
      response: result,
      hint: { ...describeToolError(text), tone: isDenial(kind) ? 'warning' : 'error' },
      cooldown: 0,
    }
  }
  return { response: resultPayload(result), hint: null, cooldown: 0 }
}

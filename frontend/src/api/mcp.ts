import { auditApi, type OperationLog } from './audit'

// MCP 中心页数据层（docs/UI-DESIGN.md §6.8）。端点与治理走既有 mcpGovernanceApi，
// 密钥走 apiKeyApi；本模块只补「调用审计」这一块——它是 GET /api/audit 的过滤视图，
// 不另设后端端点（auditToolCall 落 operation_logs：service/mcp_service.go:399-423）。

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
}

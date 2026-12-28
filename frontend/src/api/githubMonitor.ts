import api, { ApiResponse, extractBlobError } from '@/lib/api'

/** GitHub 泄露监控（迁移自 4zreco/internal/githubleak） */

export interface GitHubMonitorRule {
  id: number
  project_id: number
  name: string
  keywords: string[]
  enabled: boolean
  created_at: string
}

export interface GitHubFinding {
  id: string
  status: string
  rule_name: string
  keyword: string
  repository: string
  path: string
  line: number
  secret_type: string
  confidence: string
  severity: string
  /** H4 加固：API 不返回明文，只有脱敏摘录与首末锚点 */
  masked_excerpt: string
  html_url: string
  fingerprint?: string
  secret_key?: string
  verify_status?: string
  verify_evidence?: string
  source_updated_at?: string
  first_seen_at: string
  last_seen_at: string
  /** 兼容旧字段（历史响应） */
  first_seen?: string
  last_seen?: string
  /** 上下文打分（0-100）与逐条中文理由（研判工作台排序参考） */
  score?: number
  score_reasons?: string[]
  /** 处置审计：谁在何时以何理由改动状态（status.go 状态机落库） */
  status_changed_by?: string
  status_reason?: string
  status_changed_at?: string
}

/** 代码阅读器内容（GET /github-leaks/findings/:fid/content）：按 blob_sha 取原文后
 *  整体脱敏——命中值与其余可识别凭据形态均为 <redacted:...>；明文不进响应/不缓存/不落日志。 */
export interface GitHubFindingContent {
  id: string
  repository: string
  path: string
  line: number
  secret_type: string
  html_url: string
  content: string
  /** 超出 64KB 检测窗口被截断 */
  truncated: boolean
  /** 该命中指纹在窗口内复检成功 */
  matched: boolean
}

export interface GitHubFindingListParams {
  status?: string
  keyword?: string
  q?: string
  page?: number
  page_size?: number
}

export interface GitHubFindingsPage {
  items: GitHubFinding[]
  total: number
  page: number
  page_size: number
  total_pages: number
}

export interface GitHubMonitorSettings {
  project_id: number
  enabled: boolean
  token_configured: boolean
  interval_seconds?: number
  /** 高级误报治理与动态规则（迁移自 4zreco 设置面） */
  repo_max_age_days?: number
  lookback_days?: number
  boilerplate_repos?: number
  blob_rescan?: boolean
  max_blob_rescans_per_rule?: number
  extra_rules_path?: string
  notify_enabled?: boolean
  updated?: string
}

export interface GitHubMonitorOverview {
  settings: GitHubMonitorSettings
  rules: GitHubMonitorRule[]
  stats: Record<string, number>
  latest_run: Record<string, unknown>
  monitor_ready: boolean
  monitor_error: string
}

/** 误报抑制规则（迁移自 4zreco suppressions） */
export interface GitHubSuppression {
  id: string
  pattern_type: string
  pattern: string
  note: string
  created_by: string
  created_at: string
}

/** 规则精度统计（确认/误报/忽略与精确率） */
export interface GitHubRulePrecision {
  rule_name: string
  total: number
  confirmed: number
  false_positive: number
  ignored: number
  precision: number
  last_seen_at?: string
}

/** 历史噪音清理报告（preview/apply 同构） */
export interface GitHubCleanupReport {
  total: number
  matched: number
  deleted: number
  by_status: Record<string, number>
  by_type: Record<string, number>
  samples?: Array<Record<string, unknown>>
}

/** 命中分状态统计（全局页概览卡） */
export interface GitHubLeakStats {
  total: number
  new: number
  triaged: number
  false_positive: number
  resolved: number
  likely: number
  suspected: number
  /** 可视化扩展：severity 档位→条数 */
  severity?: Record<string, number>
  /** 近 30 天每日新增（按首次发现日，缺日补零） */
  trend?: { day: string; count: number }[]
  /** 打分直方四桶：<50（含未评分存量）/ 50-69 / 70-84 / 85+ */
  score_buckets?: number[]
}

/** 监控运行态（/github-monitor/runtime） */
export interface GitHubRuntimeStatus {
  enabled: boolean
  configured: boolean
  running: boolean
  last_run_at?: string
  next_run_at?: string
  last_status: string
  last_error: string
  last_warning: string
  rate_remaining: number
  rate_reset_at?: string
  interval_seconds: number
  request_interval_seconds: number
  request_timeout_seconds: number
  keywords: string[]
  query: string
  repo_max_age_days: number
  lookback_days: number
  rules?: Array<Record<string, unknown>>
  last_requests: number
  last_processed: number
  last_detected: number
  notify_enabled: boolean
}

export const githubMonitorApi = {
  overview: (projectId: number) =>
    api.get<unknown, ApiResponse<GitHubMonitorOverview>>(`/projects/${projectId}/github-monitor`),
  saveSettings: (
    projectId: number,
    body: {
      enabled: boolean
      token?: string
      interval_seconds?: number
      repo_max_age_days?: number
      lookback_days?: number
      boilerplate_repos?: number
      blob_rescan?: boolean
      max_blob_rescans_per_rule?: number
      extra_rules_path?: string
      notify_enabled?: boolean
    },
  ) =>
    api.put<unknown, ApiResponse<{ saved: boolean }>>(`/projects/${projectId}/github-monitor/settings`, body),
  createRule: (projectId: number, body: { name?: string; keywords: string[] }) =>
    api.post<unknown, ApiResponse<GitHubMonitorRule>>(`/projects/${projectId}/github-monitor/rules`, body),
  deleteRule: (projectId: number, ruleId: number) =>
    api.delete<unknown, ApiResponse<null>>(`/projects/${projectId}/github-monitor/rules/${ruleId}`),
  findings: (projectId: number, params: GitHubFindingListParams = {}) =>
    api.get<unknown, ApiResponse<GitHubFindingsPage>>(`/projects/${projectId}/github-monitor/findings`, { params }),
  updateFindingStatus: (projectId: number, findingId: string, status: string, reason?: string) =>
    api.put<unknown, ApiResponse<GitHubFinding>>(
      `/projects/${projectId}/github-monitor/findings/${findingId}/status`,
      { status, reason: reason || undefined },
    ),

  // ---- 全局运维（Run/Backfill/抑制/水线/规则精度/自动建规则/清理）----

  runtime: () => api.get<unknown, ApiResponse<GitHubRuntimeStatus>>('/github-monitor/runtime'),
  stats: () => api.get<unknown, ApiResponse<GitHubLeakStats>>('/github-monitor/stats'),

  // 全局命中（不带项目过滤）
  globalFindings: (params: GitHubFindingListParams = {}) =>
    api.get<unknown, ApiResponse<GitHubFindingsPage>>('/github-monitor/findings', { params }),
  // 处置流转（状态机 new→triaged/false_positive/resolved、终态仅可回 new，见 internal/githubleak/status.go）；
  // reason 记入处置审计；后端非法流转回 400、并发/迟到覆盖回 409。
  globalUpdateFindingStatus: (findingId: string, status: string, reason?: string) =>
    api.put<unknown, ApiResponse<GitHubFinding>>(`/github-monitor/findings/${findingId}/status`, {
      status,
      reason: reason || undefined,
    }),
  // 代码阅读器内容：按 blob_sha 取原文并整体脱敏（404=命中不存在或原文已删，400=监控未配置）
  findingContent: (findingId: string) =>
    api.get<unknown, ApiResponse<GitHubFindingContent>>(
      `/github-leaks/findings/${encodeURIComponent(findingId)}/content`,
    ),
  // 服务端 CSV 导出（/github-leaks/export.csv）：按筛选分页遍历（单页 100、上限 10 万行），
  // 单元格后端已做公式注入防护，明文 secret_value 永不导出。
  // blob 请求失败时拦截器 reject 的是 Blob（无 .message），经 extractBlobError
  // 解析出后端结构化 JSON 错误的 message 再抛，导出按钮的 toast 才带得走原因。
  exportFindingsCsv: async (params: Omit<GitHubFindingListParams, 'page' | 'page_size'> = {}) => {
    try {
      return await api.get('/github-leaks/export.csv', { params, responseType: 'blob' })
    } catch (err) {
      throw await extractBlobError(err, '导出失败')
    }
  },
  globalRecordVerifyResult: (findingId: string, body: { verify_status: string; verify_evidence?: string }) =>
    api.post<unknown, ApiResponse<{ verify_status: string }>>(
      `/github-monitor/findings/${findingId}/verify-result`,
      body,
    ),

  runNow: () => api.post<unknown, ApiResponse<{ accepted: boolean; busy?: boolean }>>('/github-monitor/run'),
  backfill: () => api.post<unknown, ApiResponse<{ filled: number }>>('/github-monitor/backfill'),
  listSuppressions: () =>
    api.get<unknown, ApiResponse<{ suppressions: GitHubSuppression[] }>>('/github-monitor/suppressions'),
  addSuppression: (body: { pattern_type: string; pattern: string; note?: string }) =>
    api.post<unknown, ApiResponse<{ created: boolean }>>('/github-monitor/suppressions', body),
  deleteSuppression: (id: string) =>
    api.delete<unknown, ApiResponse<{ deleted: boolean }>>(`/github-monitor/suppressions/${id}`),
  resetWaterline: (query?: string) =>
    api.post<unknown, ApiResponse<{ reset: number }>>('/github-monitor/waterline/reset', { query: query ?? '' }),
  rulePrecisionStats: () =>
    api.get<unknown, ApiResponse<{ rules: GitHubRulePrecision[] }>>('/github-monitor/rules/stats'),
  addAutoRules: (body: { domain?: string; org?: string }) =>
    api.post<unknown, ApiResponse<{ added: number }>>('/github-monitor/rules/auto', body),
  cleanupPreview: () => api.post<unknown, ApiResponse<GitHubCleanupReport>>('/github-monitor/cleanup/preview'),
  cleanupApply: () => api.post<unknown, ApiResponse<GitHubCleanupReport>>('/github-monitor/cleanup/apply'),

  // Token 池配置统一在「系统设置 → GitHub Token 池」（githubTokensApi）。
  // 全局页只读展示配额消耗，见 githubTokensApi.listReadOnly() 与 TokenPoolCard。
}

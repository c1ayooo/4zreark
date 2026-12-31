import api from '@/lib/api'
import type { ApiResponse } from '@/lib/api'

/** 敏感规则运营：规则 CRUD/启停/试跑、命中统计与原文回看。 */
export interface SensitiveRule {
  id: number
  name: string
  pattern: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info' | string
  color: string
  category: string
  description: string
  enabled: boolean
  builtin: boolean
  created_at: string
  updated_at: string
}

export interface SensitiveRulePatch {
  name?: string
  pattern?: string
  severity?: string
  color?: string
  category?: string
  description?: string
  enabled?: boolean
}

export interface SensitivePatternTestMatch {
  value: string
  start: number
  end: number
}

export interface SensitivePatternTestResult {
  matched: boolean
  count: number
  truncated: boolean
  pattern: string
  matches: SensitivePatternTestMatch[]
  duration_ms: number
}

export interface SensitivePatternStat {
  pattern: string
  name: string
  category: string
  severity: string
  color: string
  builtin: boolean
  configured: boolean
  hits: number
  matches: number
}

export interface SensitiveSeverityStat {
  severity: string
  hits: number
  matches: number
}

export interface SensitiveURLStat {
  url: string
  hits: number
  matches: number
}

export interface SensitiveRuleStats {
  total_hits: number
  total_matches: number
  by_pattern: SensitivePatternStat[]
  by_severity: SensitiveSeverityStat[]
  top_urls: SensitiveURLStat[]
  days: number
  project_id: number
  task_id: string
}

/** GET /sensitive-results/:result_id/body 返回的命中原文与受限响应体快照 */
export interface SensitiveResultBody {
  result_id: string
  task_id: string
  url: string
  target: string
  type: string
  pattern: string
  severity: string
  location: string
  matches: string[]
  context: string
  line: number
  body_excerpt: string
  body_truncated: boolean
  body_size: number
  body_captured: boolean
  capture_limit_bytes: number
  created_at: string
}

export const sensitiveRulesApi = {
  list: (params: { search?: string; enabled?: 'true' | 'false'; category?: string } = {}) =>
    api.get<unknown, ApiResponse<{ items: SensitiveRule[]; total: number }>>('/sensitive-rules', { params }),
  create: (body: SensitiveRulePatch) =>
    api.post<unknown, ApiResponse<SensitiveRule>>('/sensitive-rules', body),
  update: (id: number, body: SensitiveRulePatch) =>
    api.put<unknown, ApiResponse<SensitiveRule>>(`/sensitive-rules/${id}`, body),
  remove: (id: number) => api.delete<unknown, ApiResponse<{ id: number }>>(`/sensitive-rules/${id}`),
  toggle: (id: number, enabled?: boolean) =>
    api.post<unknown, ApiResponse<SensitiveRule>>(`/sensitive-rules/${id}/toggle`, enabled === undefined ? {} : { enabled }),
  refresh: () => api.post<unknown, ApiResponse<{ active: number }>>('/sensitive-rules/refresh'),
  test: (body: { pattern: string; text: string }) =>
    api.post<unknown, ApiResponse<SensitivePatternTestResult>>('/sensitive-rules/test', body),
  stats: (params: { project_id?: number; task_id?: string; days?: number } = {}) =>
    api.get<unknown, ApiResponse<SensitiveRuleStats>>('/sensitive-rules/stats', { params }),
  resultBody: (resultId: string, taskId?: string) =>
    api.get<unknown, ApiResponse<SensitiveResultBody>>(
      `/sensitive-results/${encodeURIComponent(resultId)}/body`,
      { params: taskId ? { task_id: taskId } : undefined }
    ),
}
